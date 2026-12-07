// Command verify-reply checks the Bitcoin signature of a Koinvote reply,
// offline, with the backend's own verification code (see README.md).
package main

import (
	_ "embed"
	"os"
	"strings"

	"koinvote/cli"
)

// toolVersion is printed by --version and stated in the README.
const toolVersion = "1.0.0"

// backendCommit is BACKEND_COMMIT, written by scripts/sync-from-backend.sh:
// the backend commit the copies under internal/pkg come from, its branch and
// its date.
//
//go:embed BACKEND_COMMIT
var backendCommit string

func main() {
	commit, _, _ := strings.Cut(backendCommit, "\n")
	os.Exit(cli.Run(cli.BuildInfo{Version: toolVersion, BackendCommit: strings.TrimSpace(commit)}, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
