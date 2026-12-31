package store

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// gitDirFile returns a path inside st's .git directory.
func gitDirFile(st *Store, rel string) string {
	return filepath.Join(st.Dir(), ".git", filepath.FromSlash(rel))
}

func branchLock(t *testing.T, st *Store) string {
	t.Helper()
	entries, err := os.ReadDir(gitDirFile(st, "refs/heads"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("branches: %v %v", entries, err)
	}
	return "refs/heads/" + entries[0].Name() + ".lock"
}

// A lock a crash left behind does not block config writes; one another git
// process holds right now is waited for and never taken.
func TestGitLocksInTheWay(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) (*Store, *execGit) {
		t.Helper()
		st := newTestStore(t)
		if _, err := st.Save(ctx, sampleHost("app"), Author{}); err != nil {
			t.Fatal(err)
		}
		g := st.git.(*execGit)
		g.lockWait = 60 * time.Millisecond
		return st, g
	}
	plant := func(t *testing.T, st *Store, rel string, at time.Time) string {
		t.Helper()
		p := gitDirFile(st, rel)
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, name := range []string{"index.lock", "HEAD.lock", "branch"} {
		for when, at := range map[string]time.Time{"old": time.Now().Add(-gitStaleLockAge), "from a clock that was set back": time.Now().Add(time.Hour)} {
			t.Run(name+"/"+when, func(t *testing.T) {
				st, _ := setup(t)
				rel := name
				if name == "branch" {
					rel = branchLock(t, st)
				}
				lock := plant(t, st, rel, at)
				if _, err := st.Save(ctx, sampleHost("next"), Author{}); err != nil {
					t.Fatalf("a stale lock blocks the write: %v", err)
				}
				if _, err := os.Stat(lock); !os.IsNotExist(err) {
					t.Fatalf("the lock is still there: %v", err)
				}
			})
		}
	}
	t.Run("in use", func(t *testing.T) {
		st, _ := setup(t)
		lock := plant(t, st, "index.lock", time.Now())
		head := headOf(t, st)
		archive, err := st.Export(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for name, op := range map[string]func() error{
			"save":    func() error { _, err := st.Save(ctx, sampleHost("next"), Author{}); return err },
			"delete":  func() error { _, err := st.Delete(ctx, "ProxyHost", "app", Author{}); return err },
			"revert":  func() error { _, err := st.Revert(ctx, head, Author{}); return err },
			"restore": func() error { _, err := st.Restore(ctx, archive, Author{}); return err },
		} {
			if err := op(); !errors.Is(err, ErrRepoBusy) {
				t.Fatalf("%s: err = %v, want ErrRepoBusy", name, err)
			}
		}
		if _, err := os.Stat(lock); err != nil {
			t.Fatalf("the lock of a running git was taken: %v", err)
		}
		if err := os.Remove(lock); err != nil {
			t.Fatal(err)
		}
		if clean, err := st.git.IsClean(ctx); err != nil || !clean || headOf(t, st) != head {
			t.Fatalf("a refused write touched the repo: clean %v, %v", clean, err)
		}
	})
	t.Run("released while waiting", func(t *testing.T) {
		st, g := setup(t)
		g.lockWait = 10 * time.Second
		lock := plant(t, st, "index.lock", time.Now())
		time.AfterFunc(50*time.Millisecond, func() { _ = os.Remove(lock) })
		if _, err := st.Save(ctx, sampleHost("next"), Author{}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("left by a crash just before a restart", func(t *testing.T) {
		st, g := setup(t)
		lock := plant(t, st, "index.lock", time.Now())
		st = New(st.Dir(), g)
		if err := st.Init(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(lock); !os.IsNotExist(err) {
			t.Fatalf("startup left the lock: %v", err)
		}
		if _, err := st.Save(ctx, sampleHost("next"), Author{}); err != nil {
			t.Fatal(err)
		}
	})
}

// A git command that hangs is ended by its own timeout, and the write that ran
// it puts everything back.
func TestHangingGitIsEnded(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	hook := gitDirFile(st, "hooks/pre-commit")
	if err := os.MkdirAll(filepath.Dir(hook), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hook, []byte("#!/bin/sh\nsleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	st.git.(*execGit).stepTimeout = 300 * time.Millisecond
	start := time.Now()
	if _, err := st.Save(ctx, sampleHost("app"), Author{}); err == nil {
		t.Fatal("want the timeout reported")
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("took %v", d)
	}
	if clean, err := st.git.IsClean(ctx); err != nil || !clean {
		t.Fatalf("tree or index not put back: %v", err)
	}
	if err := os.Chmod(hook, 0o644); err != nil { // git skips a hook that is not executable
		t.Fatal(err)
	}
	st.git.(*execGit).stepTimeout = gitStepTimeout
	if _, err := st.Save(ctx, sampleHost("app"), Author{}); err != nil {
		t.Fatalf("the next write: %v", err)
	}
}

// A git read that hangs inside a write is ended at the limit too. The write runs
// on a context no request can cancel and holds the store lock, so nothing else
// would end it. The hang stands in for a dead disk or network mount.
func TestHangingGitReadInsideAWriteIsEnded(t *testing.T) {
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	hang := filepath.Join(bin, "hang") // holds the git command that hangs
	script := "#!/bin/sh\nif [ -e '" + hang + "' ]; then\n  read -r what < '" + hang + "'\n" +
		"  for a in \"$@\"; do [ \"$a\" = \"$what\" ] && exec sleep 30; done\nfi\nexec '" + realGit + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	for _, command := range []string{"status", "rev-parse", "diff-tree"} {
		t.Run(command, func(t *testing.T) {
			st := newTestStore(t)
			g := st.git.(*execGit)
			head := headOf(t, st)
			g.stepTimeout = 500 * time.Millisecond
			if err := os.WriteFile(hang, []byte(command+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			start := time.Now()
			if command == "diff-tree" { // a plain read
				_, err = st.Diff(ctx, "", head)
			} else {
				_, err = st.Save(ctx, sampleHost("app"), Author{})
			}
			if d := time.Since(start); err == nil || d > 15*time.Second {
				t.Fatalf("err = %v after %v, want an error at the limit", err, d)
			}
			if err := os.Remove(hang); err != nil {
				t.Fatal(err)
			}
			g.stepTimeout = gitStepTimeout
			if clean, err := st.git.IsClean(ctx); err != nil || !clean || headOf(t, st) != head {
				t.Fatalf("the repository is not as before: clean %v, %v", clean, err)
			}
			if _, err := st.Save(ctx, sampleHost("next"), Author{}); err != nil {
				t.Fatalf("the next write: %v", err)
			}
		})
	}
}

// A commit someone else lands while gpm commits moves HEAD and makes git refuse
// gpm's commit. That is not gpm's change being stored: it is committed on top,
// or, when that keeps happening, reported and rolled back.
func TestForeignCommitDuringACommit(t *testing.T) {
	ctx := context.Background()
	for _, times := range []string{"once", "always"} {
		t.Run(times, func(t *testing.T) {
			st := newTestStore(t)
			hook := gitDirFile(st, "hooks/pre-commit")
			if err := os.MkdirAll(filepath.Dir(hook), 0o755); err != nil {
				t.Fatal(err)
			}
			script := "#!/bin/sh\nset -e\n"
			if times == "once" {
				script += "[ ! -e .git/moved ] || exit 0\ntouch .git/moved\n"
			}
			script += "git update-ref HEAD \"$(git commit-tree 'HEAD^{tree}' -p HEAD -m foreign)\"\n"
			if err := os.WriteFile(hook, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			before := headOf(t, st)
			sha, err := st.Save(ctx, sampleHost("app"), Author{})
			head := headOf(t, st)
			if head == before {
				t.Fatal("fixture: the hook did not move HEAD")
			}
			log, lerr := st.RepoHistory(ctx, 1)
			if lerr != nil || len(log) != 1 {
				t.Fatalf("history: %v %v", log, lerr)
			}
			stored, serr := st.History(ctx, "ProxyHost", "app", 5)
			if serr != nil {
				t.Fatal(serr)
			}
			if times == "once" {
				if err != nil || sha != head || log[0].Message == "foreign" || len(stored) != 1 {
					t.Fatalf("sha %s err %v, HEAD %s is %q, commits of the host %d; want gpm's own commit on top", sha, err, head, log[0].Message, len(stored))
				}
			} else {
				if err == nil || len(stored) != 0 {
					t.Fatalf("sha %s err %v, commits of the host %d; want the failure reported", sha, err, len(stored))
				}
				if _, err := os.Stat(filepath.Join(st.Dir(), "proxy-hosts", "app.yaml")); !os.IsNotExist(err) {
					t.Fatalf("the file was not rolled back: %v", err)
				}
			}
			if clean, err := st.git.IsClean(ctx); err != nil || !clean {
				t.Fatalf("the tree does not match HEAD: %v", err)
			}
			if err := os.Chmod(hook, 0o644); err != nil { // git skips a hook that is not executable
				t.Fatal(err)
			}
			if _, err := st.Save(ctx, sampleHost("next"), Author{}); err != nil {
				t.Fatalf("the next write: %v", err)
			}
		})
	}
}
