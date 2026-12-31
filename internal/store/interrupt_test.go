//go:build unix

package store

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// interruptRepo is a config repo to interrupt writes on. It is built once and
// copied per case.
type interruptRepo struct {
	dir     string
	old     string // a commit before the hosts changed and the token was rotated
	archive []byte // of the tree at old
}

const interruptToken = "api-tokens/ci.yaml"

func newInterruptRepo(t *testing.T, hosts int) interruptRepo {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st := New(dir, NewExecGit(dir))
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.Init(ctx))
	batch := func(suffix string) []model.Object {
		var out []model.Object
		for i := range hosts {
			h := sampleHost(fmt.Sprintf("h%03d", i))
			h.Domains = []string{fmt.Sprintf("h%03d%s.example.com", i, suffix)}
			out = append(out, h)
		}
		return out
	}
	r := interruptRepo{dir: dir}
	_, err := st.SaveBatch(ctx, batch(""), "", Author{})
	must(err)
	_, err = st.Save(ctx, sampleHost("gone"), Author{})
	must(err)
	_, err = st.Save(ctx, sampleToken("ci", strings.Repeat("a", 64)), Author{})
	must(err)
	r.old = headOf(t, st)
	r.archive, err = st.Export(ctx)
	must(err)
	_, err = st.SaveBatch(ctx, batch("-new"), "", Author{})
	must(err)
	_, err = st.Delete(ctx, "ProxyHost", "gone", Author{})
	must(err)
	_, err = st.Save(ctx, sampleToken("ci", strings.Repeat("b", 64)), Author{}) // rotated
	must(err)
	must(os.Chmod(filepath.Join(dir, interruptToken), 0o600))
	must(os.Chmod(filepath.Join(dir, "proxy-hosts", "h001.yaml"), 0o600))
	return r
}

// open returns a store on a fresh copy of the repo.
func (r interruptRepo) open(t *testing.T) (*Store, *execGit) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "config")
	if out, err := exec.Command("cp", "-a", r.dir, dir).CombinedOutput(); err != nil {
		t.Fatalf("copy: %v %s", err, out)
	}
	g := NewExecGit(dir).(*execGit)
	return New(dir, g), g
}

type interruptOp struct {
	name string
	// tree: the write replaces files through git, so every mode is kept.
	tree bool
	run  func(ctx context.Context, st *Store, r interruptRepo) (string, error)
}

func interruptOps() []interruptOp {
	changed := func(name string) model.ProxyHost {
		h := sampleHost(name)
		h.Domains = []string{name + "-changed.example.com"}
		return h
	}
	return []interruptOp{
		{"save", false, func(ctx context.Context, st *Store, _ interruptRepo) (string, error) {
			return st.Save(ctx, changed("h001"), Author{})
		}},
		{"delete", false, func(ctx context.Context, st *Store, _ interruptRepo) (string, error) {
			return st.Delete(ctx, "ProxyHost", "h001", Author{})
		}},
		{"batch", false, func(ctx context.Context, st *Store, _ interruptRepo) (string, error) {
			return st.SaveBatch(ctx, []model.Object{changed("h001"), changed("added")}, "", Author{})
		}},
		{"apply batch", false, func(ctx context.Context, st *Store, _ interruptRepo) (string, error) {
			return st.ApplyBatch(ctx, []model.Object{changed("h001")}, []ObjectRef{{Kind: "ProxyHost", Name: "h002"}}, "", Author{}, nil)
		}},
		{"settings", false, func(ctx context.Context, st *Store, _ interruptRepo) (string, error) {
			s := model.DefaultSettings()
			s.AppName = "Edge"
			return st.SaveSettings(ctx, s, Author{})
		}},
		{"access-list ledger", false, func(ctx context.Context, st *Store, _ interruptRepo) (string, error) {
			return st.SaveAccessListSourceLedger(ctx, model.AccessListSourceLedger{
				Sources: []model.AccessListSourceEntry{accessLedgerEntry("lan", "feed", "192.0.2.0/24")}}, Author{}, "")
		}},
		{"revert", true, func(ctx context.Context, st *Store, r interruptRepo) (string, error) {
			return st.Revert(ctx, r.old, Author{})
		}},
		{"object revert", true, func(ctx context.Context, st *Store, r interruptRepo) (string, error) {
			return st.RevertObject(ctx, "ProxyHost", "h001", r.old, Author{})
		}},
		{"restore", true, func(ctx context.Context, st *Store, r interruptRepo) (string, error) {
			return st.Restore(ctx, r.archive, Author{})
		}},
	}
}

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = execEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func lockFiles(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(filepath.Join(dir, ".git"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(p, ".lock") {
			out = append(out, p)
		}
		return nil
	})
	return out
}

// checkWhole runs op and asserts what must hold after a write, whatever
// happened to it: HEAD, index and working tree agree, no lock is left, the
// rotated token stays, no file is readable to more users, the result reported
// is the one stored, and the next write works and commits only itself.
func checkWhole(t *testing.T, r interruptRepo, op interruptOp, st *Store, ctx context.Context) error {
	t.Helper()
	dir := st.Dir()
	before, modes := gitOut(t, dir, "rev-parse", "HEAD"), modesOf(t, dir)
	token, err := os.ReadFile(filepath.Join(dir, interruptToken))
	if err != nil {
		t.Fatal(err)
	}

	sha, opErr := op.run(ctx, st, r)

	assertWhole := func(when string) {
		t.Helper()
		if out := gitOut(t, dir, "status", "--porcelain"); out != "" {
			t.Errorf("%s: tree and index do not match HEAD:\n%s", when, out)
		}
		if out := gitOut(t, dir, "diff", "--cached", "--name-only", "HEAD"); out != "" {
			t.Errorf("%s: index does not match HEAD: %s", when, out)
		}
		if l := lockFiles(t, dir); len(l) != 0 {
			t.Errorf("%s: locks left: %v", when, l)
		}
		if b, err := os.ReadFile(filepath.Join(dir, interruptToken)); err != nil || string(b) != string(token) {
			t.Errorf("%s: the rotated token was not kept (%v)", when, err)
		}
	}
	assertWhole("after the write")

	head := gitOut(t, dir, "rev-parse", "HEAD")
	if opErr != nil && head != before {
		t.Errorf("the write reported %v but HEAD moved", opErr)
	}
	if opErr == nil && (head == before || sha != head) {
		t.Errorf("the write reported commit %q, HEAD was %s and is %s", sha, before, head)
	}
	now := modesOf(t, dir)
	for rel, mode := range now {
		want, known := modes[rel]
		switch {
		case known && (opErr != nil || op.tree) && mode != want:
			t.Errorf("%s: mode %v, want %v", rel, mode, want)
		case mode&^0o640 != 0:
			t.Errorf("%s: mode %v is wider than 0640", rel, mode)
		}
	}
	for sub := range map[string]bool{"proxy-hosts": true, "api-tokens": true} {
		if fi, err := os.Stat(filepath.Join(dir, sub)); err != nil || fi.Mode().Perm() != 0o750 {
			t.Errorf("%s: %v, want mode 0750", sub, err)
		}
	}

	if _, err := st.Save(context.Background(), sampleHost("next"), Author{}); err != nil {
		t.Errorf("the next write: %v", err)
	} else if files := gitOut(t, dir, "show", "--name-only", "--pretty=format:", "HEAD"); files != "proxy-hosts/next.yaml" {
		t.Errorf("the next write committed more than itself: %q", files)
	}
	assertWhole("after the next write")
	return opErr
}

// TestInterruptedWritesKeepTheRepoWhole interrupts every write at every git
// command it runs, with real git: by cancelling the request as the command
// starts or a moment later, and by killing that git process.
func TestInterruptedWritesKeepTheRepoWhole(t *testing.T) {
	umask022(t)
	repo := newInterruptRepo(t, 30)
	type hit struct {
		name string
		do   func(cancel context.CancelFunc, p *os.Process)
	}
	after := func(d time.Duration, f func()) { time.AfterFunc(d, f) }
	hits := []hit{
		{"cancelled as git starts", func(cancel context.CancelFunc, _ *os.Process) { cancel() }},
		{"cancelled 1ms into git", func(cancel context.CancelFunc, _ *os.Process) { after(time.Millisecond, cancel) }},
		{"cancelled 3ms into git", func(cancel context.CancelFunc, _ *os.Process) { after(3*time.Millisecond, cancel) }},
		{"git killed as it starts", func(_ context.CancelFunc, p *os.Process) { _ = p.Kill() }},
		{"git killed after 2ms", func(_ context.CancelFunc, p *os.Process) { after(2*time.Millisecond, func() { _ = p.Kill() }) }},
	}
	for _, op := range interruptOps() {
		// How many git commands the write runs when nothing interrupts it.
		st, g := repo.open(t)
		commands := 0
		g.onStart = func([]string, *os.Process) { commands++ }
		if _, err := op.run(context.Background(), st, repo); err != nil {
			t.Fatalf("%s: %v", op.name, err)
		}
		if commands < 3 {
			t.Fatalf("%s ran %d git commands; the hook does not see them", op.name, commands)
		}
		for _, h := range hits {
			for n := 1; n <= commands; n++ {
				t.Run(fmt.Sprintf("%s/%s/command %d", op.name, h.name, n), func(t *testing.T) {
					t.Parallel()
					st, g := repo.open(t)
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					seen := 0
					g.onStart = func(_ []string, p *os.Process) {
						if seen++; seen == n {
							h.do(cancel, p)
						}
					}
					_ = checkWhole(t, repo, op, st, ctx)
				})
			}
		}
	}
}

// TestCancelledAtAnyMoment cancels the writes at evenly spaced moments on a
// repo large enough for git to be busy in most of them.
func TestCancelledAtAnyMoment(t *testing.T) {
	umask022(t)
	repo := newInterruptRepo(t, 300)
	for _, op := range interruptOps() {
		if !op.tree && op.name != "save" {
			continue
		}
		st, _ := repo.open(t)
		start := time.Now()
		if _, err := op.run(context.Background(), st, repo); err != nil {
			t.Fatalf("%s: %v", op.name, err)
		}
		whole := time.Since(start)
		const points = 12
		for i := range points {
			t.Run(fmt.Sprintf("%s/%d of %d", op.name, i, points), func(t *testing.T) {
				st, _ := repo.open(t)
				ctx, cancel := context.WithTimeout(context.Background(), whole*time.Duration(i)/points)
				defer cancel()
				_ = checkWhole(t, repo, op, st, ctx)
			})
		}
	}
}

// A request that is cancelled before the write starts changes nothing.
func TestAlreadyCancelledWriteTouchesNothing(t *testing.T) {
	umask022(t)
	repo := newInterruptRepo(t, 3)
	for _, op := range interruptOps() {
		t.Run(op.name, func(t *testing.T) {
			st, g := repo.open(t)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			var mutating []string
			g.onStart = func(args []string, _ *os.Process) {
				if ctx.Err() != nil && slices.Contains([]string{"add", "commit", "read-tree", "checkout", "reset", "clean"}, args[0]) {
					mutating = append(mutating, args[0])
				}
			}
			once := sync.OnceFunc(func() {
				if len(mutating) != 0 {
					t.Errorf("git ran %v for a cancelled request", mutating)
				}
				g.onStart = nil
			})
			err := checkWhole(t, repo, interruptOp{op.name, op.tree, func(ctx context.Context, st *Store, r interruptRepo) (string, error) {
				defer once()
				return op.run(ctx, st, r)
			}}, st, ctx)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v, want context.Canceled", err)
			}
		})
	}
}
