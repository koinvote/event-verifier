//go:build !darwin && !linux

package cli

// flushInput does nothing here: the interactive mode is tested on macOS and
// Linux only (spec §5.4), and what a terminal elsewhere still holds is left
// to it.
func flushInput(fd int) {}
