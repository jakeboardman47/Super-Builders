#!/bin/bash
# Fetch a KernelSU variant from its pinned commit and check that commit out.
# Floating branch setup.sh files have moved or disappeared; the pin is the
# source of truth for both the installer script and the checked-out tree.
#
# Usage:
#   setup-ksu.sh <variant> <version-dir> <kernel-root> [commit-override] [setup-arg]
#
# variant: KernelSU-Next | SukiSU | ReSukiSU | WKSU
set -euo pipefail

VARIANT="${1:?variant required}"
VERSION_DIR="${2:?version dir required}"
KERNEL_ROOT="${3:?kernel root required}"
OVERRIDE="${4:-}"
SETUP_ARG="${5:-}"

case "$VARIANT" in
  KernelSU-Next)
    REPO="KernelSU-Next/KernelSU-Next"
    PIN_FILE="kernelsu-next-pin.txt"
    KSU_DIR="KernelSU-Next"
    ;;
  SukiSU)
    REPO="SukiSU-Ultra/SukiSU-Ultra"
    PIN_FILE="sukisu-pin.txt"
    KSU_DIR="KernelSU"
    ;;
  ReSukiSU)
    REPO="ReSukiSU/ReSukiSU"
    PIN_FILE="resukisu-pin.txt"
    KSU_DIR="KernelSU"
    ;;
  WKSU)
    REPO="WildKernels/Wild_KSU"
    PIN_FILE="wksu-pin.txt"
    KSU_DIR="Wild_KSU"
    ;;
  *)
    echo "FATAL: unknown KernelSU variant '$VARIANT'" >&2
    exit 1
    ;;
esac

PIN_PATH="${GITHUB_WORKSPACE:-.}/$VERSION_DIR/$PIN_FILE"
PIN="$OVERRIDE"
if [ -z "$PIN" ] && [ -f "$PIN_PATH" ]; then
  PIN="$(tr -d '[:space:]' < "$PIN_PATH")"
fi
if [ -z "$PIN" ]; then
  echo "FATAL: no commit pin for $VARIANT in $PIN_PATH" >&2
  exit 1
fi

SETUP_URL="https://raw.githubusercontent.com/${REPO}/${PIN}/kernel/setup.sh"
SETUP_SH="$(mktemp)"
echo "Fetching $VARIANT setup.sh from $PIN"
curl -fLSs "$SETUP_URL" -o "$SETUP_SH"

# Pin commits understand a commit argument. Branch names such as stable,
# builtin, canary, and susfs-ksud are no longer reliable across variants.
ARG="${SETUP_ARG:-$PIN}"
case "$ARG" in
  stable|builtin|canary|susfs-ksud|main|dev|next)
    ARG="$PIN"
    ;;
esac

(
  cd "$KERNEL_ROOT"
  bash "$SETUP_SH" "$ARG"
)
rm -f "$SETUP_SH"

if [ ! -d "$KERNEL_ROOT/$KSU_DIR" ]; then
  echo "FATAL: $KSU_DIR not created by setup.sh" >&2
  exit 1
fi

(
  cd "$KERNEL_ROOT/$KSU_DIR"
  git fetch --depth=1 origin "$PIN" || git fetch origin
  git checkout --detach "$PIN"
  HEAD="$(git rev-parse HEAD)"
  case "$HEAD" in
    "$PIN"*) ;;
    *)
      echo "FATAL: expected $VARIANT at $PIN, found $HEAD" >&2
      exit 1
      ;;
  esac
  echo "Pinned $VARIANT to $(git rev-parse --short=7 HEAD)"
)

if [ -n "${GITHUB_ENV:-}" ]; then
  echo "KSU_DIR=$KSU_DIR" >> "$GITHUB_ENV"
fi
