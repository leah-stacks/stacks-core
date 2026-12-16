#!/usr/bin/env bash
# Check that this harness tests the ML-DSA code the node ships.
#
# The harness is a standalone crate with its own Cargo.lock, so it can resolve
# different versions of `ml-dsa` or of the crates `ml-dsa` is built from than the
# workspace does. If it did, a clean harness run would say nothing about the
# node's verifier. This script lists every crate in the `ml-dsa` dependency
# closure as resolved by the workspace lockfile and fails unless the harness
# lockfile resolves each one to the same version.
#
# Versions only: feature flags on shared crates can still differ, because each
# lockfile unifies features across its own dependents.
#
# Usage (from anywhere in the repository): check-shipped-closure.sh
set -euo pipefail

tool_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$tool_dir/../../.." && pwd)"

closure() {
  (cd "$1" && cargo tree --locked -p ml-dsa -e normal --prefix none -f '{p}' 2>/dev/null) |
    sed -e 's/ (\*)$//' -e 's/ (proc-macro)$//' |
    sort -u
}

shipped="$(closure "$repo_root")"
vetted="$(closure "$tool_dir")"

if [ -z "$shipped" ] || [ -z "$vetted" ]; then
  echo "error: could not resolve the ml-dsa dependency closure" >&2
  exit 2
fi

missing="$(comm -23 <(printf '%s\n' "$shipped") <(printf '%s\n' "$vetted"))"
if [ -n "$missing" ]; then
  echo "The workspace ships these crates in the ml-dsa closure, but the vetting" >&2
  echo "harness resolves a different version (or none):" >&2
  printf '%s\n' "$missing" | sed 's/^/  /' >&2
  echo >&2
  echo "Harness lockfile has:" >&2
  for name in $(printf '%s\n' "$missing" | cut -d' ' -f1); do
    printf '%s\n' "$vetted" | grep "^$name " | sed 's/^/  /' >&2 || echo "  $name (absent)" >&2
  done
  echo >&2
  echo "Align contrib/tools/pq-signature-vetting/Cargo.lock with the workspace, e.g." >&2
  echo "  cargo update -p <crate>@<harness version> --precise <workspace version>" >&2
  exit 1
fi

echo "ml-dsa dependency closure matches the workspace lockfile:"
printf '%s\n' "$shipped" | sed 's/^/  /'
