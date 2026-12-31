//go:build unix

package store

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/Rake-Pro/go-proxy-manager/internal/model"
)

// umask022 sets the umask git writes files under in a default container.
func umask022(t *testing.T) {
	t.Helper()
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
}

func modesOf(t *testing.T, dir string) map[string]os.FileMode {
	t.Helper()
	out := map[string]os.FileMode{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Name() == ".git" {
			return fs.SkipDir
		}
		if !d.IsDir() {
			fi, err := d.Info()
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(dir, p)
			out[rel] = fi.Mode().Perm()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A revert, object revert or restore that is refused or that fails to commit
// leaves the content and the permissions of every
// file as they were (a cancelled one: TestInterruptedWritesKeepTheRepoWhole).
// One that succeeds never makes a file readable to more
// users than before.
func TestRevertAndRestoreKeepFileModes(t *testing.T) {
	ctx := context.Background()
	umask022(t)

	type env struct {
		st          *Store
		git         *failingCommitGit
		good, bad   string // commits; bad holds a config every rollback refuses
		goodA, badA []byte // the same trees as archives
		content     map[string]string
		modes       map[string]os.FileMode
	}
	setup := func(t *testing.T) *env {
		t.Helper()
		dir := t.TempDir()
		e := &env{git: &failingCommitGit{GitRepo: NewExecGit(dir)}}
		e.st = New(dir, e.git)
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		must(e.st.Init(ctx))
		_, err := e.st.Save(ctx, sampleHost("app"), Author{})
		must(err)
		_, err = e.st.Save(ctx, adminForwardAuth("idp"), Author{})
		must(err)
		e.good = headOf(t, e.st)
		e.goodA, err = e.st.Export(ctx)
		must(err)
		// The refused tree: an SSO-only login whose provider is forward-auth.
		_, s, err := e.st.Load(ctx)
		must(err)
		s.AdminAuth = model.AdminAuthSettings{Providers: []string{"idp"}, SSOOnly: true}
		s.ExternalBaseURL = "https://gpm.example.com"
		must(writeYAML(dir, filepath.Join(dir, settingsFile), s))
		e.bad = commitOutOfBand(t, e.st)
		e.badA, err = e.st.Export(ctx)
		must(err)
		_, err = e.st.Save(ctx, adminOIDC("idp"), Author{})
		must(err)
		changed := sampleHost("app")
		changed.Domains = []string{"changed.example.com"}
		_, err = e.st.Save(ctx, changed, Author{})
		must(err)
		_, err = e.st.Save(ctx, sampleToken("ci", strings.Repeat("a", 64)), Author{})
		must(err)

		for rel, mode := range map[string]os.FileMode{"api-tokens/ci.yaml": 0o600, "proxy-hosts/app.yaml": 0o600, "identity-providers/idp.yaml": 0o640, settingsFile: 0o640} {
			must(os.Chmod(filepath.Join(dir, rel), mode))
		}
		e.modes = modesOf(t, dir)
		e.content = map[string]string{}
		for rel := range e.modes {
			b, err := os.ReadFile(filepath.Join(dir, rel))
			must(err)
			e.content[rel] = string(b)
		}
		return e
	}

	ops := []struct {
		name   string
		refuse func(ctx context.Context, e *env) error
		good   func(ctx context.Context, e *env) error
	}{
		{"revert", func(ctx context.Context, e *env) error { _, err := e.st.Revert(ctx, e.bad, Author{}); return err },
			func(ctx context.Context, e *env) error { _, err := e.st.Revert(ctx, e.good, Author{}); return err }},
		{"object revert", func(ctx context.Context, e *env) error {
			_, err := e.st.RevertObject(ctx, "IdentityProvider", "idp", e.good, Author{})
			return err
		}, func(ctx context.Context, e *env) error {
			_, err := e.st.RevertObject(ctx, "ProxyHost", "app", e.good, Author{})
			return err
		}},
		{"restore", func(ctx context.Context, e *env) error { _, err := e.st.Restore(ctx, e.badA, Author{}); return err },
			func(ctx context.Context, e *env) error { _, err := e.st.Restore(ctx, e.goodA, Author{}); return err }},
	}
	unchanged := func(t *testing.T, e *env) {
		t.Helper()
		now := modesOf(t, e.st.Dir())
		for rel, mode := range e.modes {
			if now[rel] != mode {
				t.Errorf("%s: mode %v, want %v", rel, now[rel], mode)
			}
			if b, err := os.ReadFile(filepath.Join(e.st.Dir(), rel)); err != nil || string(b) != e.content[rel] {
				t.Errorf("%s: content changed (%v)", rel, err)
			}
		}
		if len(now) != len(e.modes) {
			t.Errorf("files = %v, want %v", now, e.modes)
		}
		if clean, err := e.git.IsClean(ctx); err != nil || !clean {
			t.Errorf("the tree is dirty (%v)", err)
		}
	}
	for _, op := range ops {
		t.Run(op.name+"/refused", func(t *testing.T) {
			e := setup(t)
			if err := op.refuse(ctx, e); err == nil || !strings.Contains(err.Error(), "refused") {
				t.Fatalf("err = %v, want a refusal", err)
			}
			unchanged(t, e)
		})
		// A token file edited or added by hand and not committed yet is a live
		// credential: going back to HEAD must not undo or delete it.
		t.Run(op.name+"/refused with uncommitted token files", func(t *testing.T) {
			e := setup(t)
			want := map[string]string{"ci.yaml": e.content["api-tokens/ci.yaml"] + "disabled: true\n", "new.yaml": ""}
			want["new.yaml"] = strings.Replace(e.content["api-tokens/ci.yaml"], "name: ci", "name: new", 1)
			for name, body := range want {
				if err := os.WriteFile(filepath.Join(e.st.Dir(), "api-tokens", name), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := op.refuse(ctx, e); err == nil {
				t.Fatal("want a refusal")
			}
			for name, body := range want {
				if b, err := os.ReadFile(filepath.Join(e.st.Dir(), "api-tokens", name)); err != nil || string(b) != body {
					t.Errorf("%s was not kept (%v)", name, err)
				}
				if m := modesOf(t, e.st.Dir())["api-tokens/"+name]; m != 0o600 {
					t.Errorf("%s: mode %v, want 0600", name, m)
				}
			}
		})
		t.Run(op.name+"/commit fails", func(t *testing.T) {
			e := setup(t)
			e.git.fail = true
			if err := op.good(ctx, e); err == nil {
				t.Fatal("the commit must fail")
			}
			unchanged(t, e)
		})
		if op.name != "restore" { // a restore writes the tree without git
			t.Run(op.name+"/git changes the tree and fails", func(t *testing.T) {
				e := setup(t)
				e.st.git = &failingRestoreGit{GitRepo: e.git}
				if err := op.good(ctx, e); err == nil || !strings.Contains(err.Error(), "restore failed half way") {
					t.Fatalf("err = %v, want git's failure", err)
				}
				unchanged(t, e)
			})
		}
		t.Run(op.name+"/succeeds", func(t *testing.T) {
			e := setup(t)
			if err := op.good(ctx, e); err != nil {
				t.Fatal(err)
			}
			for rel, mode := range modesOf(t, e.st.Dir()) {
				if want, known := e.modes[rel]; known && mode != want {
					t.Errorf("%s: mode %v, want %v", rel, mode, want)
				} else if !known && mode != 0o640 {
					t.Errorf("%s (new): mode %v, want 0640", rel, mode)
				}
			}
		})
	}
	// A file the reverted tree brings back has no recorded mode.
	t.Run("a file that comes back", func(t *testing.T) {
		e := setup(t)
		if _, err := e.st.Delete(ctx, "ProxyHost", "app", Author{}); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(e.st.Dir(), "proxy-hosts")); err != nil { // empty now
			t.Fatal(err)
		}
		if _, err := e.st.Revert(ctx, e.good, Author{}); err != nil {
			t.Fatal(err)
		}
		if got := modesOf(t, e.st.Dir())["proxy-hosts/app.yaml"]; got != 0o640 {
			t.Fatalf("mode %v, want 0640", got)
		}
		// Its directory was gone with its last file, so git made that too.
		if fi, err := os.Stat(filepath.Join(e.st.Dir(), "proxy-hosts")); err != nil || fi.Mode().Perm() != 0o750 {
			t.Fatalf("kind directory: %v, mode %v, want 0750", err, fi.Mode().Perm())
		}
	})
}

// failingRestoreGit reports the first tree change as failed after git made it.
type failingRestoreGit struct {
	GitRepo
	failed bool
}

func (g *failingRestoreGit) result(err error) error {
	if err != nil || g.failed {
		return err
	}
	g.failed = true
	return errors.New("restore failed half way")
}

func (g *failingRestoreGit) RestoreTree(ctx context.Context, treeish string) error {
	return g.result(g.GitRepo.RestoreTree(ctx, treeish))
}

func (g *failingRestoreGit) RestorePath(ctx context.Context, treeish, rel string) error {
	return g.result(g.GitRepo.RestorePath(ctx, treeish, rel))
}

// replaceFile swaps a finished file in. A reader that already has the old file
// open keeps the whole old content under its old mode, which an in-place write
// (or a later chmod) would change under it, and nobody who looks at the path
// ever sees partial content or another mode.
func TestReplaceFileIsAtomic(t *testing.T) {
	umask022(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "f.yaml")
	oldData, newData := bytes.Repeat([]byte("o"), 1<<20), bytes.Repeat([]byte("n"), 2<<20)

	if err := os.WriteFile(path, oldData, 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := replaceFile(path, newData, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(f); err != nil || !bytes.Equal(got, oldData) {
		t.Fatalf("the file was written in place: a reader with it open got %d bytes (%v)", len(got), err)
	}
	if fi, err := f.Stat(); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("the old file's mode changed (%v)", err)
	}

	// Creating the file: every look at the path finds nothing or all of it.
	for i := 0; i < 20; i++ {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		stop, seen := make(chan struct{}), make(chan string, 1)
		go func() {
			defer close(seen)
			for {
				if fi, err := os.Stat(path); err == nil && (fi.Mode().Perm() != 0o600 || fi.Size() != int64(len(newData))) {
					seen <- fi.Mode().String()
					return
				}
				select {
				case <-stop:
					return
				default:
				}
			}
		}()
		err := replaceFile(path, newData, 0o600)
		close(stop)
		if bad, ok := <-seen; ok {
			t.Fatalf("a partial file or a wider mode was visible: %s", bad)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".tmp-*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}
