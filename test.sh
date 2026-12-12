#!/bin/sh
# Run the test suite. The access matrix runs as N parallel processes, one fixture each.
usage() {
	cat >&2 <<'USAGE'
Usage: ./test.sh [-j N] [all|matrix|rest]
  all     (default) rest, then matrix
  matrix  access-matrix suite only, sharded into N processes (default: nproc)
  rest    everything except the access matrix
USAGE
	exit 2
}
set -eu
cd "$(dirname "$0")"

N=$(nproc)
while getopts j: opt; do
	case $opt in
	j) N=$OPTARG ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
mode=${1:-all}
case $mode in all | matrix | rest) ;; *) usage ;; esac

# Steps chained with &&: set -e does not apply inside a function called from an && list.
run_rest() {
	cargo test --workspace --exclude cloudillo &&
	# shellcheck disable=SC2046 # test names never contain spaces
	cargo test -p cloudillo --lib --bins $(cd crates/cloudillo/tests && for t in *.rs */main.rs; do
		t=${t%.rs}; t=${t%/main}; [ "$t" = access_matrix ] || printf -- '--test %s ' "$t"; done) &&
	cargo test -p cloudillo --doc
}

tmp=
trap '[ -z "$tmp" ] || rm -rf "$tmp"' EXIT

run_matrix() {
	exe=$(cargo test -p cloudillo --test access_matrix --no-run --message-format=json \
		| jq -r 'select(.target.name == "access_matrix" and .executable != null) | .executable')
	[ -n "$exe" ] || { echo "access_matrix binary not found" >&2; return 1; }

	tmp=$(mktemp -d -p /dev/shm 2>/dev/null || mktemp -d)
	# The fixture's TempDir lives in a static and is never dropped; keep it inside $tmp.
	export TMPDIR="$tmp"

	# round-robin; balance by measured durations if shards finish unevenly
	"$exe" --list --format terse | sed -n 's/: test$//p' \
		| awk -v n="$N" -v d="$tmp" '{ print > (d "/shard." (NR-1)%n) }'

	for shard in "$tmp"/shard.*; do
		# shellcheck disable=SC2046 # test names never contain spaces
		( "$exe" --exact $(cat "$shard") >"$shard.log" 2>&1 || touch "$shard.failed" ) &
	done
	wait

	failed=0
	for shard in "$tmp"/shard.*[0-9]; do
		echo "$(basename "$shard"): $(grep '^test result:' "$shard.log" || echo 'no result line')"
	done
	for shard in "$tmp"/shard.*[0-9]; do
		[ -e "$shard.failed" ] || continue
		failed=1
		echo
		echo "=== $(basename "$shard") FAILED ==="
		if grep -q '^failures:$' "$shard.log"; then
			sed -n '/^failures:$/,$p' "$shard.log"
		else
			tail -n 200 "$shard.log"
		fi
	done
	return "$failed"
}

case $mode in
all) run_rest && run_matrix ;;
matrix) run_matrix ;;
rest) run_rest ;;
esac
