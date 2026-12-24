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

# Only revisions someone still waits for: open pull requests and main.
heads=$(gh api --paginate "repos/$repo/pulls?state=open&per_page=100" --jq '.[].head.sha'
	gh api "repos/$repo/commits/main" --jq .sha)
runs=$(gh api "repos/$repo/actions/workflows/ci.yml/runs?per_page=100" \
	--jq '.workflow_runs[] | "\(.id) \(.head_sha) \(.status) \(.conclusion) \(.run_attempt) \(.head_branch)"')

seen=
printf '%s\n' "$runs" | while read -r run sha status conclusion attempt branch; do
	case $heads in *"$sha"*) ;; *) continue ;; esac
	# Runs come newest first. An older one of the same revision is history.
	case $seen in *"$sha"*) continue ;; esac
	seen="$seen $sha"
	[ "$status" = completed ] && [ "$conclusion" != success ] && [ "$attempt" -lt "$attempts" ] || continue

	bad=$(gh api "repos/$repo/actions/runs/$run/jobs?per_page=100" \
		--jq '.jobs[] | select(.conclusion | IN("success", "skipped") | not) | "\(.id) \(.runner_id) \(.name)"')
	dropped=yes
	while read -r job runner name; do
		if [ "$runner" != 0 ] || ! gh api "repos/$repo/check-runs/$job/annotations" --jq '.[].message' |
			grep -q 'was not acquired by Runner'; then
			dropped="no, see $name"
			break
		fi
	done <<EOF
$bad
EOF
	if [ "$dropped" != yes ]; then
		echo "$branch: run $run is not repeated ($dropped)"
		continue
	fi
	echo "$branch: run $run got no machine, asking again (attempt $((attempt + 1)) of $attempts)"
	[ "${1:-}" = -n ] || gh api --method POST "repos/$repo/actions/runs/$run/rerun-failed-jobs" >/dev/null
done
