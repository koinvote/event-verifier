package cli

import (
	"os"

	"golang.org/x/term"
)

// terminalWidth is the width in columns of the terminal f is, when f is a
// terminal and its width can be found (answer v2 spec 6.7 item 2): the
// output to a terminal narrower than 80 columns is laid out for it. A
// terminal that reports 0 columns tells nothing. A variable, so that tests
// can put another in its place.
var terminalWidth = func(f *os.File) (int, bool) {
	cols, _, err := term.GetSize(int(f.Fd()))
	if err != nil || cols <= 0 {
		return 0, false
	}
	return cols, true
}
