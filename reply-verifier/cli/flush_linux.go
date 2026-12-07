package cli

import "golang.org/x/sys/unix"

// flushInput discards what the terminal has received and not yet been read
// (tcflush(fd, TCIFLUSH)).
func flushInput(fd int) {
	_ = unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH)
}
