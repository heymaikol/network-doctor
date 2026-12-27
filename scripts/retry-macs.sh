#!/bin/sh
# Ask GitHub again for hosted machines it never provided: ./scripts/retry-macs.sh [-n]
#
# A job that finds no free machine, almost always a Mac, is dropped after 15 to
# 35 minutes, and its run ends as failed or cancelled although nothing failed.
# This repeats such a run when a missing machine is its only problem. A job that
# had a machine is never repeated: a failure is for a person to read. -n only
# shows what would be repeated.
set -eu
repo=${GITHUB_REPOSITORY:-heymaikol/network-doctor}
attempts=5

# Only what someone still waits for, as "revision branch": open pull requests and
# main. An answer that fails ends the script: it repeats nothing it is not sure of.
wanted() {
	gh api --paginate "repos/$repo/pulls?state=open&per_page=100" --jq '.[].head | "\(.sha) \(.ref)"' &&
		gh api "repos/$repo/commits/main" --jq '"\(.sha) main"'
}
heads=$(wanted)

printf '%s\n' "$heads" | sort -u | while read -r sha branch; do
	# Asked for one by one: a list of the latest runs would lose an older request.
	runs=$(gh api "repos/$repo/actions/workflows/ci.yml/runs?head_sha=$sha&per_page=100" \
		--jq '.workflow_runs[] | "\(.id) \(.status) \(.conclusion) \(.run_attempt) \(.head_branch)"')
	# Runs come newest first. An older one of the same revision is history.
	while read -r run status conclusion attempt of; do
		[ "$of" != "$branch" ] || break
	done <<EOF
$runs
EOF
	[ "$of" = "$branch" ] || continue
	case "$status $conclusion" in "completed failure" | "completed cancelled") ;; *) continue ;; esac
	[ "$attempt" -lt "$attempts" ] || continue

	bad=$(gh api --paginate "repos/$repo/actions/runs/$run/jobs?per_page=100" \
		--jq '.jobs[] | select(.conclusion | IN("success", "skipped") | not) | "\(.id) \(.runner_id) \(.name)"')
	dropped=yes
	while read -r job runner name; do
		said=
		[ "$runner" != 0 ] || said=$(gh api "repos/$repo/check-runs/$job/annotations" --jq '.[].message') || said=
		case $said in
		*'was not acquired by Runner'*) ;;
		*)
			dropped="no, see $name"
			break
			;;
		esac
	done <<EOF
$bad
EOF
	if [ "$dropped" != yes ]; then
		echo "$branch: run $run is not repeated ($dropped)"
		continue
	fi
	# Looking took a while. Someone may have pushed or repeated the run since.
	now=$(gh api "repos/$repo/actions/runs/$run" --jq '"\(.status) \(.conclusion) \(.run_attempt)"')
	heads=$(wanted)
	if [ "$now" != "$status $conclusion $attempt" ] || ! printf '%s\n' "$heads" | grep -qxF "$sha $branch"; then
		echo "$branch: run $run is not repeated (it changed meanwhile)"
		continue
	fi
	echo "$branch: run $run got no machine, asking again (attempt $((attempt + 1)) of $attempts)"
	[ "${1:-}" = -n ] || gh api --method POST "repos/$repo/actions/runs/$run/rerun-failed-jobs" >/dev/null
done
