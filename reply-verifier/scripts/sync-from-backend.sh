#!/bin/bash
#
# Copy internal/pkg/multisig, internal/pkg/signature and internal/pkg/replytext
# from a Koinvote backend checkout into reply-verifier, byte for byte, or check
# that the copies are still the backend's.
#
#   scripts/sync-from-backend.sh <backend checkout>          sync
#   scripts/sync-from-backend.sh --check <backend checkout>  compare; writes nothing
#
# Sync: (1) the backend checkout must be clean; its commit, branch and commit
# date are recorded. (2) No copied Go file may import a koinvote package other
# than internal/config, internal/pkg/multisig, internal/pkg/signature and
# internal/pkg/replytext (the rule of the backend's TestReplyVerifierManifest).
# (3) rsync -a --delete the three folders into reply-verifier/internal/pkg/;
# internal/config is never touched.
# (4) Set the module versions the backend's manifest records in
# reply-verifier's go.mod and run go mod tidy, which must not change them.
# (5) Write BACKEND_COMMIT. (6) go build, go vet and go test the module.
#
# --check does (1) and (2), compares the folders with diff instead of copying
# them, and compares the module versions instead of setting them. Run it before
# every release and paste its output into the pull request.
#
# Written for macOS's /bin/bash 3.2: no bash 4 syntax.

set -u
set -o pipefail

copied_dirs="internal/pkg/multisig internal/pkg/signature internal/pkg/replytext"
manifest="internal/pkg/multisig/testdata/reply-verifier-manifest.json"

usage() {
	echo "usage: $0 [--check] <backend checkout>" >&2
	exit 2
}

die() {
	echo "sync-from-backend: $*" >&2
	exit 1
}

mode=sync
if [ "${1:-}" = "--check" ]; then
	mode=check
	shift
fi
[ $# -eq 1 ] || usage
case "$1" in -*) usage ;; esac

for tool_needed in git go diff rsync; do
	command -v "$tool_needed" >/dev/null 2>&1 || die "$tool_needed is not installed"
done

tool=$(cd "$(dirname "$0")/.." && pwd -P) || die "cannot find reply-verifier from $0"
[ -f "$tool/go.mod" ] && [ -f "$tool/scripts/sync-helper.go" ] || die "$tool is not reply-verifier"
backend=$(cd "$1" 2>/dev/null && pwd -P) || die "cannot open $1"

helper() {
	(cd "$tool" && go run scripts/sync-helper.go "$@")
}

# --- 1. a clean backend checkout --------------------------------------------

top=$(git -C "$backend" rev-parse --show-toplevel 2>/dev/null) || die "$backend is not a git checkout"
top=$(cd "$top" && pwd -P) || die "cannot open $top"
[ "$top" = "$backend" ] || die "give the top folder of the backend checkout ($top), not $backend"
grep -Eq '^module[[:space:]]+"?koinvote"?[[:space:]]*$' "$backend/go.mod" 2>/dev/null ||
	die "$backend/go.mod is not the Koinvote backend's (module koinvote)"
for d in $copied_dirs; do
	[ -d "$backend/$d" ] || die "$backend has no $d"
done
[ -f "$backend/$manifest" ] || die "$backend has no $manifest (the backend's manifest test, reply-verifier spec §4.4)"

status=$(git -C "$backend" status --porcelain --untracked-files=all) || die "git status failed in $backend"
if [ -n "$status" ]; then
	echo "The backend checkout is not clean; commit, stash or remove these first:" >&2
	echo "$status" >&2
	exit 1
fi
# git status leaves out ignored files, which rsync would copy all the same.
ignored=$(git -C "$backend" status --porcelain --untracked-files=all --ignored -- $copied_dirs | grep '^!!')
if [ -n "$ignored" ]; then
	echo "The backend has files git ignores inside the copied folders; remove them first:" >&2
	echo "$ignored" >&2
	exit 1
fi

sha=$(git -C "$backend" rev-parse HEAD) || die "git rev-parse HEAD failed"
branch=$(git -C "$backend" symbolic-ref --short -q HEAD) || branch="(detached HEAD)"
commit_date=$(git -C "$backend" show -s --format=%cI HEAD) || die "git show failed"
echo "Backend: $backend"
echo "  commit $sha"
echo "  branch $branch"
echo "  date   $commit_date"

# --- 2. imports reply-verifier can carry ------------------------------------

found=$(helper imports "$backend" $copied_dirs)
case $? in
0) ;;
1)
	echo "reply-verifier cannot copy files that import these koinvote packages:" >&2
	echo "$found" >&2
	echo "Only koinvote/internal/config, koinvote/internal/pkg/multisig, koinvote/internal/pkg/signature and koinvote/internal/pkg/replytext exist here. Nothing was copied." >&2
	exit 1
	;;
*) die "could not read the imports of the backend's files" ;;
esac

# --- check: compare only ----------------------------------------------------

if [ "$mode" = check ]; then
	differ=0
	for d in $copied_dirs; do
		if [ ! -d "$tool/$d" ]; then
			echo "  $d is missing from reply-verifier"
			differ=1
			continue
		fi
		out=$(cd "$backend" && diff -rq "$d" "$tool/$d")
		case $? in
		0) ;;
		1)
			echo "$out"
			differ=1
			;;
		*) die "diff failed on $d" ;;
		esac
	done
	found=$(helper modules "$backend/$manifest" "$tool/go.mod")
	case $? in
	0) ;;
	1)
		echo "Module versions differ from the backend's manifest:"
		echo "$found"
		differ=1
		;;
	*) die "could not compare the module versions" ;;
	esac

	recorded=$(head -n 1 "$tool/BACKEND_COMMIT" 2>/dev/null)
	if [ "$recorded" != "$sha" ]; then
		echo "Note: BACKEND_COMMIT records ${recorded:-nothing}; the backend checkout is at $sha."
	fi
	if [ "$differ" -ne 0 ]; then
		echo "reply-verifier differs from the backend at $sha. Run without --check to sync."
		exit 1
	fi
	echo "No differences: reply-verifier's copies and module versions are the backend's at $sha."
	exit 0
fi

# --- 3. copy ----------------------------------------------------------------

mkdir -p "$tool/internal/pkg" || die "cannot create $tool/internal/pkg"
for d in $copied_dirs; do
	rsync -a --delete "$backend/$d/" "$tool/$d/" || die "rsync of $d failed"
done
echo "Copied $copied_dirs."

# --- 4. module versions -----------------------------------------------------

args=$(helper require-args "$backend/$manifest") || die "could not read the modules of $backend/$manifest"
for a in $args; do
	(cd "$tool" && go mod edit "-require=$a") || die "go mod edit -require=$a failed"
done
(cd "$tool" && go mod tidy) || die "go mod tidy failed"
found=$(helper modules "$backend/$manifest" "$tool/go.mod")
case $? in
0) ;;
1)
	echo "go mod tidy moved these modules away from the backend's versions:" >&2
	echo "$found" >&2
	exit 1
	;;
*) die "could not compare the module versions" ;;
esac
echo "Module versions set from the backend's manifest."

# --- 5. BACKEND_COMMIT ------------------------------------------------------

printf '%s\n%s\n%s\n' "$sha" "$branch" "$commit_date" >"$tool/BACKEND_COMMIT" || die "cannot write BACKEND_COMMIT"
echo "Wrote BACKEND_COMMIT."

# --- 6. build and test ------------------------------------------------------

(cd "$tool" && go build ./... && go vet ./... && go test ./...) || die "build or tests failed after the sync"
echo "Synced from $sha. Bump toolVersion in main.go and the README's Version line before opening the pull request."
