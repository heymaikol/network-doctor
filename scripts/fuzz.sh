#!/bin/sh
# Fuzz every target in the repository for a short time: ./scripts/fuzz.sh [fuzztime]
#
# The targets are found, not listed, so a new one is fuzzed from its first
# pull request on and a renamed one cannot drop out unnoticed.
set -u
cd "$(dirname "$0")/.." || exit 1
fuzztime=${1:-10s}
goos=$(go env GOOS)

# Not in one pipe: a search that broke off would look like a short list.
if ! found=$(git grep --untracked -hE --heading --full-name '^func Fuzz[A-Za-z0-9_]*\(' -- '*_test.go'); then
	echo "the search for fuzz targets failed or found none" >&2
	exit 1
fi
# One "package-directory name" line for each target.
targets=$(printf '%s\n' "$found" |
	awk '/^func / { sub(/^func /, ""); sub(/\(.*/, ""); print dir, $0; next }
	     { dir = $0; if (!sub(/\/[^\/]*$/, "", dir)) dir = "." }')
if [ -z "$targets" ]; then
	echo "no fuzz targets found" >&2
	exit 1
fi

group() { [ -z "${GITHUB_ACTIONS:-}" ] || echo "::$1"; }
failed=
while read -r dir name; do
	group "group::$name ./$dir"
	# -run='^$' starts fuzzing without replaying the package's unit tests.
	out=$(go test -run='^$' -fuzz="^$name\$" -fuzztime="$fuzztime" "./$dir" 2>&1)
	status=$?
	printf '%s\n' "$out"
	# go test calls a name that matches nothing a success. On Linux, where every
	# target is built, that is a target nobody runs. Elsewhere it is Linux code.
	case $out in *"no fuzz tests to fuzz"* | *"no test files"*)
		if [ "$goos" = linux ]; then status=1; else echo "$name is not built on $goos"; fi ;;
	esac
	group endgroup
	if [ "$status" -ne 0 ]; then
		failed="$failed $name"
		echo "FAILED $name in ./$dir"
		# The input that failed is worth more than the message, and a CI
		# machine is gone afterwards.
		git ls-files --others -- "$dir/testdata/fuzz/$name" 2>/dev/null | while read -r input; do
			echo "$input:"
			cat -v "$input"
		done
	fi
done <<EOF
$targets
EOF

echo "$(printf '%s\n' "$targets" | wc -l | tr -d ' ') targets, failed:${failed:- none}"
[ -z "$failed" ]
