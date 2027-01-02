//go:build !unix

package store

import "os/exec"

// Without process groups a cancelled git is killed directly, and mutate removes
// the locks it leaves.
func ownProcessGroup(*exec.Cmd) {}

func killProcessGroup(*exec.Cmd) {}
