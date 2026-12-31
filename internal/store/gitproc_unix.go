//go:build unix

package store

import (
	"os/exec"
	"syscall"
)

// ownProcessGroup runs git in a process group of its own, so that stopping it
// reaches the processes it started too (housekeeping, ssh), and a Ctrl-C at the
// terminal gpm runs in does not reach a git in the middle of a write.
func ownProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
}

// killProcessGroup ends what is left of cmd's group.
func killProcessGroup(cmd *exec.Cmd) {
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
