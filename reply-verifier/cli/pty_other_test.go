//go:build !darwin && !linux

package cli_test

import "testing"

// The interactive tests (spec §7 D) run on macOS and Linux only: they need a
// pseudo-terminal. Windows consoles are not tested (spec §5.4, §10 item 5).
func TestInteractive(t *testing.T) {
	t.Skip("interactive tests need a pseudo-terminal (macOS or Linux)")
}
