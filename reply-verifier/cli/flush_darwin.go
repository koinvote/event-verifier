package cli

import "golang.org/x/sys/unix"

// flushInput discards what the terminal has received and not yet been read:
// tcflush(fd, TCIFLUSH), which macOS implements as ioctl TIOCFLUSH with FREAD
// (1, sys/fcntl.h).
func flushInput(fd int) {
	_ = unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, 1)
}
