#!/usr/bin/env bash
# Gives random input to the gate, and looks for an answer that must not be possible.
#   ./fuzz.sh        30 seconds for each test
#   ./fuzz.sh 10m    longer
# check.sh also runs these tests, but only with the inputs that are written down in them.
set -euo pipefail

cd "$(dirname "$0")"
time="${1:-30s}"
count=0

for package in $(go list ./...); do
  names="$(go test -list '^Fuzz' "$package")"
  # "go test -fuzz" takes only one test at a time.
  for name in $(grep '^Fuzz' <<< "$names" || true); do
    echo "==> $name"
    # Go makes each interesting input shorter, and needs up to a minute for each. In this time, it finds
    # nothing. So it may only try 100 times.
    go test -run '^$' -fuzz "^$name\$" -fuzztime "$time" -fuzzminimizetime 100x "$package"
    count=$((count + 1))
  done
done

if [[ "$count" -eq 0 ]]; then
  echo "there are no fuzz tests, and this must be a mistake" >&2
  exit 1
fi
echo "OK: $count fuzz tests have found nothing"
