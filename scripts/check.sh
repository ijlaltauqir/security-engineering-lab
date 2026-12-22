#!/usr/bin/env bash
# Lint and test one project, or all of them. CI runs the same script.
#   ./scripts/check.sh                 every project
#   ./scripts/check.sh 01-passaudit    one project
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
only="${1:-}"
checked=0

for dir in "$root"/projects/*/; do
  name="$(basename "$dir")"
  if [[ -n "$only" && "$only" != "$name" ]]; then continue; fi

  if [[ -f "$dir/pyproject.toml" ]]; then
    echo "==> $name (python)"
    cd "$dir"
    [[ -d .venv ]] || python3 -m venv .venv
    .venv/bin/pip install --quiet --disable-pip-version-check -e ".[dev]"
    .venv/bin/ruff check .
    .venv/bin/ruff format --check .
    .venv/bin/pytest -q
  elif [[ -f "$dir/go.mod" ]]; then
    echo "==> $name (go)"
    cd "$dir"
    test -z "$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
    go vet ./...
    go test -race ./...
  else
    continue
  fi
  checked=$((checked + 1))
done

if [[ "$checked" -eq 0 ]]; then
  echo "no project matched '${only:-*}'" >&2
  exit 1
fi
echo "OK: $checked project(s) passed"
