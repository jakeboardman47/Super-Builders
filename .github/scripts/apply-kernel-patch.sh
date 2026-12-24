#!/bin/bash
# Apply a kernel or KernelSU patch and fail if it neither applies nor is
# already present. A reversed ioctl hunk must not be treated as success.
#
# Usage:
#   apply-kernel-patch.sh <patch-file> [directory] [fuzz]
set -euo pipefail

PATCH="${1:?patch file required}"
DIR="${2:-.}"
FUZZ="${3:-0}"
PATCH="$(realpath "$PATCH")"

if [ ! -s "$PATCH" ]; then
  echo "No patch at $PATCH"
  exit 0
fi

cd "$DIR"

if patch -p1 -F"$FUZZ" --no-backup-if-mismatch --forward --dry-run < "$PATCH" >/tmp/apply-kernel-patch.dry 2>&1; then
  patch -p1 -F"$FUZZ" --no-backup-if-mismatch --forward < "$PATCH"
  exit 0
fi

if patch -p1 -R --dry-run --force < "$PATCH" >/tmp/apply-kernel-patch.rev 2>&1; then
  echo "Patch already applied: $PATCH"
  exit 0
fi

echo "FATAL: patch failed: $PATCH" >&2
cat /tmp/apply-kernel-patch.dry >&2 || true
exit 1
