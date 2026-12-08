#!/usr/bin/env bash
# Run all signature benchmarks, write the Markdown report to a file, then print it.
#
# Usage: scripts/run-benches.sh [OUTPUT.md] [-- extra bench options]
#   OUTPUT.md defaults to results-<arch>.md in the repository root.
#   Extra options are passed to the bench, e.g. -- --iterations 200 --slow-iterations 10
set -euo pipefail

cd "$(dirname "$0")/.."

out="results-$(uname -m).md"
if [[ $# -gt 0 && "$1" != "--" ]]; then
  out="$1"
  shift
fi
[[ "${1:-}" == "--" ]] && shift

# The bench also prints the report to stdout; discard that copy and show the file instead.
cargo bench --locked --bench pq_signatures -- --output "$out" "$@" > /dev/null

echo "Report written to $out"
echo
cat "$out"
