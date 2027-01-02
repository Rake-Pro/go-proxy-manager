// Package store implements the git-backed configuration store: the declarative
// per-object YAML files are the source of truth, every UI/API save is a commit,
// and history/rollback come straight from git. A SQLite cache (added when
// runtime state needs persistence) is always rebuildable from these files.
package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/rs/zerolog/log"
)

// ErrPathNotInCommit is returned by RestorePath when the requested path does not
// exist in the target commit, so there is nothing to restore. A scoped revert
// maps this to a clear "object absent at that commit" error rather than silently
// deleting the object.
var ErrPathNotInCommit = errors.New("path not present in target commit")

// execEnv returns the process environment with git made deterministic and
// independent of any host-level/global git config.
func execEnv() []string {
	return append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		// A read (status) must not take index.lock to refresh the index: a read
		// may be cancelled at any time and would leave the lock behind.
		"GIT_OPTIONAL_LOCKS=0",
		// Stable English messages: error classification (e.g. RestorePath's
		// pathspec-miss mapping) matches on git's output text.
		"LC_ALL=C",
	)
}

// Author identifies who made a change (the SSO/admin identity, or the CLI).
type Author struct {
	Name  string
	Email string
}

func (a Author) normalised() Author {
	// The fields come from the principal (an IdP claim, a token name) and end
	// up in git's environment and commit header: drop control characters,
	// which make exec refuse the environment (NUL) or split history parsing,
	// and the angle brackets that delimit the email in the header.
	clean := func(s string) string {
		return strings.TrimSpace(strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || r == '<' || r == '>' {
				return -1
			}
			return r
		}, s))
	}
	a.Name, a.Email = clean(a.Name), clean(a.Email)
	// git refuses a name made only of the characters it strips from an
	// ident's ends (spaces and . , : ; < > " \ '), so such a name gets the
	// default instead of failing the commit.
	if strings.TrimFunc(a.Name, func(r rune) bool { return r <= ' ' || strings.ContainsRune(".,:;<>\"\\'", r) }) == "" {
		a.Name = "go-proxy-manager"
	}
	if a.Email == "" {
		a.Email = "gpm@localhost"
	}
	return a
}

// Commit is one entry from the git history of an object's file.
type Commit struct {
	Hash    string    `json:"hash"`
	Author  string    `json:"author"`
	Email   string    `json:"email"`
	Message string    `json:"message"`
	When    time.Time `json:"when"`
}

// GitRepo is the minimal git surface the config store needs. It is an interface
// so the exec-backed implementation can be swapped for a pure-Go one later
// without touching the store.
type GitRepo interface {
	// EnsureRepo initialises dir as a git repo if it is not one already.
	EnsureRepo(ctx context.Context) error
	// CommitAll stages every change under the repo and commits it. Returns the
	// new commit hash, or ("", nil) if there was nothing to commit.
	CommitAll(ctx context.Context, message string, author Author) (string, error)
	// Log returns up to limit commits touching path (relative to repo root);
	// an empty path returns repo-wide history.
	Log(ctx context.Context, path string, limit int) ([]Commit, error)
	// Head returns the current HEAD commit hash (empty for an unborn branch).
	Head(ctx context.Context) (string, error)
	// Diff returns the unified diff of the config between two commits. With an
	// empty from it is the diff one commit introduced (against its parent, or
	// against the empty tree for the root commit). Both arguments are passed
	// after the revision-only options and before "--", and the caller has
	// already shape-checked them as commit hashes, so an untrusted value can
	// never be read as a git option or a path.
	Diff(ctx context.Context, from, to string) (string, error)
	// RestoreTree makes the index and working tree match treeish exactly (files
	// absent from treeish are removed). It does NOT create a commit. Used to
	// roll the config back to a past commit (the caller then commits the result)
	// and to undo a failed restore.
	RestoreTree(ctx context.Context, treeish string) error
	// RestorePath restores a single tracked path (relative to the repo root) in
	// the working tree and index from treeish, leaving every other file untouched.
	// It does NOT create a commit. The path is always passed after a "--"
	// separator so an untrusted value can never be read as a git option. Returns
	// ErrPathNotInCommit when the path does not exist in treeish.
	RestorePath(ctx context.Context, treeish, rel string) error
	// ResetIndex makes the index match HEAD and leaves the working tree alone,
	// undoing the staging of a commit that failed.
	ResetIndex(ctx context.Context) error
	// HasCommit returns an error when treeish names no commit in the repo.
	HasCommit(ctx context.Context, treeish string) error
	// ClearLocks makes sure no lock file blocks the next write. It waits a
	// moment for one that is in use and removes one that is stale; with leftover
	// set (startup) whatever is still there after the wait is stale. It returns
	// ErrRepoBusy when a lock remains. The caller holds the store's write lock.
	ClearLocks(ctx context.Context, leftover bool) error
	// IsClean reports whether the working tree has no uncommitted changes.
	IsClean(ctx context.Context) (bool, error)
	// FetchRemote updates the remote-tracking refs from the configured remote.
	// It is the NETWORK half of a follower pull and touches neither the index
	// nor the working tree, so a caller can run it without holding a lock that
	// would otherwise be held for the whole round trip. It reports whether a
	// remote is configured at all (false = nothing to fetch, no error).
	FetchRemote(ctx context.Context) (bool, error)
	// MergeFFOnly fast-forwards the current branch onto its already-fetched
	// upstream; it never merges or rebases. This is the LOCAL half of a follower
	// pull. A diverged history is surfaced as an error for the caller to
	// resolve, never auto-merged or discarded.
	MergeFFOnly(ctx context.Context) error
}

// ErrRepoBusy is returned when another process holds a lock in the config repo.
// Nothing was changed; the same write works once that process is done.
var ErrRepoBusy = errors.New("the config repository is locked by another git process; retry in a moment")

const (
	// gitStepTimeout bounds one local git command, read or write. Inside a write
	// they run on a context no request can cancel and under the store's lock, so
	// this is what ends one that hangs.
	gitStepTimeout = 60 * time.Second
	// gitKillDelay is how long a git told to stop gets to remove its lock files
	// before it is killed.
	gitKillDelay = 5 * time.Second
	// gitLockWait is how long a write waits for a lock another process holds.
	gitLockWait = 5 * time.Second
	// gitStaleLockAge is the age from which a lock is a leftover. It is longer
	// than any git command of gpm can run (gitStepTimeout + gitKillDelay).
	gitStaleLockAge = 90 * time.Second
)

// execGit shells out to the system git binary. Real git semantics, zero added
// Go dependency; behind GitRepo so it stays swappable.
type execGit struct {
	dir string

	stepTimeout, lockWait, staleLockAge time.Duration
	// onStart, when set (tests), is called with every git process just started.
	onStart func(args []string, p *os.Process)

	// fetchMu serializes FetchRemote, which its caller deliberately runs without
	// the config-store lock (a network round trip must not block config reads).
	// It also guards hasRemote, the one-shot "a remote is configured" cache.
	fetchMu   sync.Mutex
	hasRemote bool
}

// NewExecGit returns a GitRepo backed by the git binary operating on dir.
func NewExecGit(dir string) GitRepo {
	return &execGit{dir: dir, stepTimeout: gitStepTimeout, lockWait: gitLockWait, staleLockAge: gitStaleLockAge}
}

// command prepares a git invocation. Fixed argv (no shell): literal git binary,
// repo dir from server config, args are internal literals from the GitRepo
// methods. A cancelled one is asked to stop first, so git removes its lock
// files, and killed only if it does not.
func (g *execGit) command(ctx context.Context, args ...string) *exec.Cmd {
	// Housekeeping runs inside the command that triggers it, never detached: no
	// git process of gpm outlives its command, which is what lets a lock found
	// between two commands be judged (see ClearLocks).
	argv := append([]string{"-C", g.dir, "-c", "gc.autoDetach=false", "-c", "maintenance.autoDetach=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", argv...) //noaikido
	// Every call runs under execEnv, so no git invocation reads the system
	// config or prompts.
	cmd.Env = execEnv()
	cmd.WaitDelay = gitKillDelay
	ownProcessGroup(cmd)
	return cmd
}

// wait starts cmd and waits for it. A git that did not end by itself has the
// processes it started ended too.
func (g *execGit) wait(cmd *exec.Cmd, args []string) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	if g.onStart != nil {
		g.onStart(args, cmd.Process)
	}
	err := cmd.Wait()
	if !endedByItself(err) {
		killProcessGroup(cmd)
	}
	return err
}

// endedByItself reports whether a git command ran to its own exit, successful
// or not, rather than being stopped or killed from outside.
func endedByItself(err error) bool {
	var exit *exec.ExitError
	return err == nil || errors.As(err, &exit) && exit.Exited()
}

// bounded gives ctx the time limit of one git command, unless it already has a
// deadline (a pull, a command of mutate).
func (g *execGit) bounded(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, g.stepTimeout)
}

func (g *execGit) run(ctx context.Context, env []string, args ...string) (string, error) {
	ctx, cancel := g.bounded(ctx)
	defer cancel()
	cmd := g.command(ctx, args...)
	if env != nil {
		cmd.Env = env
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := g.wait(cmd, args); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}

// mutate runs a git command that takes a lock in the repository. Callers hold
// the store's write lock, so no two of them overlap. When git is killed (its
// timeout, the out-of-memory killer) it leaves its locks behind. There was no
// lock when it started, and it and its children are gone, so what is there now
// was theirs and is removed.
func (g *execGit) mutate(ctx context.Context, env []string, args ...string) (string, error) {
	if err := g.ClearLocks(ctx, false); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, g.stepTimeout)
	defer cancel()
	out, err := g.run(ctx, env, args...)
	if !endedByItself(err) {
		for _, l := range g.locks() {
			g.removeLock(l, "a git command of gpm was killed and left it")
		}
	}
	return out, err
}

type lockFile struct {
	path string
	age  time.Duration
}

// locks lists the lock files that the commands of a config write can leave:
// the index, HEAD and the other files directly in .git, the local branches, and
// the one that would switch housekeeping off for good. Those a FetchRemote takes
// (remote-tracking refs, shallow.lock) are never looked at, because it runs
// without the store's write lock.
func (g *execGit) locks() []lockFile {
	gitDir := filepath.Join(g.dir, ".git")
	paths := []string{filepath.Join(gitDir, "objects", "maintenance.lock")}
	entries, _ := os.ReadDir(gitDir) // no .git: no locks
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".lock") && e.Name() != "shallow.lock" {
			paths = append(paths, filepath.Join(gitDir, e.Name()))
		}
	}
	_ = filepath.WalkDir(filepath.Join(gitDir, "refs", "heads"), func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ".lock") {
			paths = append(paths, path)
		}
		return nil
	})
	var out []lockFile
	for _, p := range paths {
		if fi, err := os.Lstat(p); err == nil {
			// Abs: a clock that was set back must not make a leftover look new for
			// ever.
			out = append(out, lockFile{p, time.Since(fi.ModTime()).Abs()})
		}
	}
	return out
}

func (g *execGit) removeLock(l lockFile, why string) {
	if err := os.Remove(l.path); err != nil && !os.IsNotExist(err) {
		log.Error().Err(err).Str("path", l.path).Msg("config store: could not remove a stale git lock")
		return
	}
	log.Warn().Str("path", l.path).Dur("age", l.age).Msg("config store: removed a stale git lock: " + why)
}

// ClearLocks implements GitRepo. A crash (power loss, a killed container) can
// leave a lock no process will ever remove, and git then refuses every write
// until someone deletes it by hand. Why removing one is safe:
//
//   - It is not gpm's. The caller holds the store's write lock, every git
//     command of gpm that takes one of these locks runs under it and has been
//     waited for, and none leaves a process behind (see command and wait).
//   - It is not another gpm's: a git command of gpm ends within gitStepTimeout
//     plus gitKillDelay, and only an older lock is removed. At startup the
//     previous process and its children are gone, so only the wait applies.
//   - That leaves an operator's own git command in the config directory that has
//     held the lock for that long, in practice "git commit -a" with its editor
//     open. Taking its lock costs no data: files, objects and refs are untouched,
//     the command reports that it could not write the index, and the next write
//     of gpm rebuilds the index with "git add -A".
func (g *execGit) ClearLocks(ctx context.Context, leftover bool) error {
	deadline := time.Now().Add(g.lockWait)
	for {
		busy := ""
		expired := !time.Now().Before(deadline)
		for _, l := range g.locks() {
			if l.age >= g.staleLockAge || leftover && expired {
				g.removeLock(l, "no git command of gpm is running")
			} else {
				busy = l.path
			}
		}
		if busy == "" {
			return nil
		}
		if expired {
			return fmt.Errorf("%w (%s)", ErrRepoBusy, busy)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (g *execGit) EnsureRepo(ctx context.Context) error {
	if out, err := g.run(ctx, nil, "rev-parse", "--is-inside-work-tree"); err == nil && out == "true" {
		return nil
	}
	if _, err := g.run(ctx, nil, "init", "-q"); err != nil {
		return err
	}
	// Ensure a committer identity exists locally so commits never fail on a
	// machine without global git config.
	_, _ = g.run(ctx, nil, "config", "user.name", "go-proxy-manager")
	_, _ = g.run(ctx, nil, "config", "user.email", "gpm@localhost")
	return nil
}

func (g *execGit) CommitAll(ctx context.Context, message string, author Author) (string, error) {
	if _, err := g.mutate(ctx, nil, "add", "-A"); err != nil {
		return "", err
	}
	clean, err := g.IsClean(ctx)
	if err != nil {
		return "", err
	}
	if clean {
		return "", nil // nothing to commit
	}
	a := author.normalised()
	// Author and committer set explicitly so the commit reflects the operator.
	env := append(execEnv(),
		"GIT_AUTHOR_NAME="+a.Name, "GIT_AUTHOR_EMAIL="+a.Email,
		"GIT_COMMITTER_NAME="+a.Name, "GIT_COMMITTER_EMAIL="+a.Email,
	)
	if _, err := g.mutate(ctx, env, "commit", "-q", "-m", message); err != nil {
		return "", err
	}
	return g.Head(ctx)
}

func (g *execGit) Log(ctx context.Context, path string, limit int) ([]Commit, error) {
	// NUL separates fields (%x00) and commits (-z): git can store neither in
	// an author, email or subject, so no stored value can shift the fields or
	// hide a commit, as a control byte in an older commit's author could.
	args := []string{"log", "-z", fmt.Sprintf("-n%d", limit), "--pretty=format:%H%x00%an%x00%ae%x00%aI%x00%s"}
	if path != "" {
		args = append(args, "--", path)
	}
	out, err := g.run(ctx, nil, args...)
	if err != nil {
		return nil, err
	}
	var commits []Commit
	if out == "" {
		return commits, nil
	}
	f := strings.Split(out, "\x00")
	for i := 0; i+5 <= len(f); i += 5 {
		when, _ := time.Parse(time.RFC3339, f[i+3])
		commits = append(commits, Commit{Hash: strings.TrimSpace(f[i]), Author: f[i+1], Email: f[i+2], When: when, Message: f[i+4]})
	}
	return commits, nil
}

// MaxDiffBytes caps what Diff reads from git: enough for any config change,
// small enough that a restore of a huge archive cannot buffer unbounded output.
// The caller sees a patch cut at this length and reports it as truncated.
const MaxDiffBytes = 2 << 20

func (g *execGit) Diff(ctx context.Context, from, to string) (string, error) {
	// --no-ext-diff, --no-textconv and --no-color: raw, parseable output
	// whatever the host's git config or .gitattributes say; the explicit
	// prefixes defeat diff.noprefix, since the file summary is parsed off
	// "a/" and "b/". -M: a renamed object file shows as a rename, not as a
	// delete plus an add.
	common := []string{"-M", "--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/"}
	var args []string
	if from == "" {
		// diff-tree -p --root shows exactly what one commit introduced, root
		// commit included; --cc keeps a merge commit from printing nothing.
		args = append([]string{"diff-tree", "-p", "--cc", "--root", "--no-commit-id"}, common...)
		args = append(args, to, "--")
	} else {
		args = append([]string{"diff"}, common...)
		args = append(args, from, to, "--")
	}
	// Not run(): a patch keeps its final newline (a trimmed one is not a valid
	// patch), and stdout is capped rather than buffered whole.
	ctx, cancel := g.bounded(ctx)
	defer cancel()
	cmd := g.command(ctx, args...)
	var stderr bytes.Buffer
	out := &cappedBuffer{max: MaxDiffBytes}
	cmd.Stdout = out
	cmd.Stderr = &stderr
	if err := g.wait(cmd, args); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out.buf.String(), nil
}

// cappedBuffer keeps the first max bytes written and discards the rest, so a
// child process can finish without the caller holding its whole output.
type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
		} else {
			c.buf.Write(p)
		}
	}
	return len(p), nil
}

func (g *execGit) Head(ctx context.Context) (string, error) {
	out, err := g.run(ctx, nil, "rev-parse", "HEAD")
	if err != nil {
		// Unborn branch (no commits yet) is not a hard error.
		if strings.Contains(err.Error(), "unknown revision") || strings.Contains(err.Error(), "ambiguous argument") {
			return "", nil
		}
		return "", err
	}
	return out, nil
}

func (g *execGit) RestoreTree(ctx context.Context, treeish string) error {
	// read-tree --reset -u sets the index AND working tree to match treeish,
	// removing tracked files that are not in it. No commit is made.
	if _, err := g.mutate(ctx, nil, "read-tree", "--reset", "-u", treeish); err != nil {
		return err
	}
	// read-tree leaves UNTRACKED files in place. A refused Restore writes the
	// uploaded archive's files to the working tree before staging (see
	// replaceConfigFiles); without this clean they would survive the rollback and
	// be picked up by the next disk load - e.g. a plaintext secret the restore was
	// refused for. clean -fd purges them so the working tree exactly matches
	// treeish (the hard-reset semantics this method promises).
	if _, err := g.mutate(ctx, nil, "clean", "-fd"); err != nil {
		return err
	}
	return nil
}

func (g *execGit) RestorePath(ctx context.Context, treeish, rel string) error {
	// checkout <treeish> -- <rel> rewrites only that path from the target commit;
	// the "--" separator makes rel a pathspec, never an option. If rel is not in
	// the commit, git fails with a "did not match" pathspec error, which we map to
	// the ErrPathNotInCommit sentinel so a scoped revert reports it cleanly.
	if _, err := g.mutate(ctx, nil, "checkout", treeish, "--", rel); err != nil {
		if strings.Contains(err.Error(), "did not match") ||
			strings.Contains(err.Error(), "does not exist") {
			return fmt.Errorf("%q at %s: %w", rel, treeish, ErrPathNotInCommit)
		}
		return err
	}
	return nil
}

func (g *execGit) ResetIndex(ctx context.Context) error {
	_, err := g.mutate(ctx, nil, "reset", "-q")
	return err
}

func (g *execGit) HasCommit(ctx context.Context, treeish string) error {
	_, err := g.run(ctx, nil, "rev-parse", "-q", "--verify", treeish+"^{commit}")
	return err
}

func (g *execGit) IsClean(ctx context.Context) (bool, error) {
	out, err := g.run(ctx, nil, "status", "--porcelain")
	if err != nil {
		return false, err
	}
	return out == "", nil
}

func (g *execGit) FetchRemote(ctx context.Context) (bool, error) {
	g.fetchMu.Lock()
	defer g.fetchMu.Unlock()
	if !g.hasRemote {
		if out, _ := g.run(ctx, execEnv(), "remote"); strings.TrimSpace(out) == "" {
			return false, nil // no remote configured; nothing to fetch
		}
		g.hasRemote = true
	}
	// No housekeeping: it would lock local branches, and this runs without the
	// store's write lock. The fast-forward that follows does it.
	//
	// execEnv() is what keeps GIT_TERMINAL_PROMPT=0 in force: without it a remote
	// that asks for credentials blocks this git process on a terminal prompt that
	// nothing will ever answer, and the caller's ctx deadline is the only thing
	// left to stop it.
	if _, err := g.run(ctx, nil, "-c", "gc.auto=0", "-c", "maintenance.auto=false", "fetch", "-q"); err != nil {
		return true, err
	}
	return true, nil
}

func (g *execGit) MergeFFOnly(ctx context.Context) error {
	if _, err := g.mutate(ctx, nil, "merge", "--ff-only", "-q", "@{u}"); err != nil {
		return fmt.Errorf("config repo diverged from remote (refusing to auto-merge or discard): %w", err)
	}
	return nil
}
