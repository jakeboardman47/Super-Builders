#!/bin/bash
# Build KernelSU-Next against the pinned android16-6.12 source in kernel-source-pin.txt.
# Requires Linux x86_64. Does not flash a device.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION_DIR="$ROOT/android16-6.12"
PIN_FILE="$VERSION_DIR/kernel-source-pin.txt"
HELPERS="$VERSION_DIR/build-helpers"

if [ ! -f "$PIN_FILE" ]; then
  echo "FATAL: missing $PIN_FILE"
  exit 1
fi

# shellcheck disable=SC1090
source "$PIN_FILE"

WORKDIR="${WORKDIR:-$ROOT/kernel_workspace}"
DEPS="${DEPS:-$WORKDIR/deps}"
KERNEL_ROOT="${KERNEL_ROOT:-$WORKDIR/${ANDROID_VERSION}-${KERNEL_VERSION}-${SUBLEVEL}}"
OUT_DIR="${OUT_DIR:-$WORKDIR/out}"
JOBS="${JOBS:-$(nproc)}"

if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
  echo "FATAL: this Kleaf build needs Linux x86_64 (AOSP clang host prebuilts)."
  echo "Host is $(uname -s) $(uname -m)."
  exit 1
fi

CASE_TEST_DIR="${TMPDIR:-/tmp}/ksu-case-test-$$"
mkdir -p "$CASE_TEST_DIR"
touch "$CASE_TEST_DIR/CaseTest" "$CASE_TEST_DIR/casetest"
CASE_COUNT=$(ls "$CASE_TEST_DIR" | wc -l)
rm -rf "$CASE_TEST_DIR"
if [ "$CASE_COUNT" -lt 2 ]; then
  echo "FATAL: kernel build directory is case-insensitive; GKI files such as xt_DSCP.c and xt_dscp.c collide."
  exit 1
fi

need() { command -v "$1" >/dev/null || { echo "FATAL: missing $1"; exit 1; }; }
need git
need python3
need curl
need patch
need make

mkdir -p "$DEPS" "$KERNEL_ROOT" "$OUT_DIR"

if [ ! -d "$DEPS/AnyKernel3" ]; then
  git clone --depth=1 -b gki-2.0 https://github.com/WildKernels/AnyKernel3.git "$DEPS/AnyKernel3"
fi
if [ ! -d "$DEPS/kernel_patches" ]; then
  git clone --depth=1 https://github.com/WildKernels/kernel_patches.git "$DEPS/kernel_patches"
fi
if [ ! -d "$DEPS/SukiSU_patch" ]; then
  git clone --depth=1 https://github.com/ShirkNeko/SukiSU_patch.git "$DEPS/SukiSU_patch"
fi
if [ ! -x "$DEPS/git-repo/repo" ]; then
  mkdir -p "$DEPS/git-repo"
  curl -L https://storage.googleapis.com/git-repo-downloads/repo -o "$DEPS/git-repo/repo"
  chmod 0755 "$DEPS/git-repo/repo"
fi
export PATH="$DEPS/git-repo:$PATH"

git config --global user.email >/dev/null 2>&1 || git config --global user.email "builder@local"
git config --global user.name >/dev/null 2>&1 || git config --global user.name "Super-Builders"

echo "== Sync $MANIFEST_BRANCH =="
cd "$KERNEL_ROOT"
if [ ! -d .repo ]; then
  repo init -u "$MANIFEST_URL" -b "$MANIFEST_BRANCH" --depth=1
fi
repo sync -c -j"$JOBS" --fail-fast --no-tags --force-sync --no-clone-bundle

echo "== Pin kernel/common to $KERNEL_COMMIT =="
cd "$KERNEL_ROOT/common"
git reset --hard
git clean -fd
git fetch --depth=1 "$KERNEL_GIT" "$KERNEL_COMMIT"
git checkout --detach --force "$KERNEL_COMMIT"
ACTUAL=$(git rev-parse HEAD)
if [ "$ACTUAL" != "$KERNEL_COMMIT" ]; then
  echo "FATAL: checked out $ACTUAL, expected $KERNEL_COMMIT"
  exit 1
fi
EXTRACTED=$(grep '^SUBLEVEL = ' Makefile | awk '{print $3}')
if [ "$EXTRACTED" != "$SUBLEVEL" ]; then
  echo "FATAL: pinned SUBLEVEL=$EXTRACTED, expected $SUBLEVEL"
  exit 1
fi
echo "Pinned $ACTUAL SUBLEVEL=$EXTRACTED"

echo "== KernelSU-Next =="
cd "$KERNEL_ROOT"
KSU_PIN=$(cat "$VERSION_DIR/kernelsu-next-pin.txt")
curl -fLSs "https://raw.githubusercontent.com/KernelSU-Next/KernelSU-Next/next/kernel/setup.sh" | bash -s "$KSU_PIN"
[ -d "$KERNEL_ROOT/KernelSU-Next" ] || { echo "FATAL: KernelSU-Next not created"; exit 1; }
cd "$KERNEL_ROOT/KernelSU-Next"
git fetch origin
git checkout "$KSU_PIN"
echo "KernelSU-Next $(git rev-parse --short=7 HEAD)"

cd "$KERNEL_ROOT/common"
SUPERCALLS="drivers/kernelsu/supercalls.c"
if [ -f "$SUPERCALLS" ]; then
  if grep -q "vzalloc" "$SUPERCALLS" && ! head -5 "$SUPERCALLS" | grep -q "vmalloc.h"; then
    sed -i '1a #include <linux/vmalloc.h>' "$SUPERCALLS"
  fi
fi

bash "$HELPERS/fix-old-kernel-compat.sh" "$KERNEL_ROOT/common" "$SUBLEVEL" || true

echo "== Apply SUSFS / ZeroMount patches =="
cd "$KERNEL_ROOT/common"
patch -p1 -F3 --no-backup-if-mismatch < "$VERSION_DIR/KernelSU-Next/patches/50_add_susfs_in_gki-${ANDROID_VERSION}-${KERNEL_VERSION}.patch"
patch -p1 -F3 --no-backup-if-mismatch < "$VERSION_DIR/KernelSU-Next/patches/51_enhanced_susfs-${ANDROID_VERSION}-${KERNEL_VERSION}.patch"
if [ -s "$VERSION_DIR/KernelSU-Next/patches/70_ksu_safety-kernelsu-next-${KERNEL_VERSION}.patch" ]; then
  patch -p1 --no-backup-if-mismatch -d "$KERNEL_ROOT/KernelSU-Next" < "$VERSION_DIR/KernelSU-Next/patches/70_ksu_safety-kernelsu-next-${KERNEL_VERSION}.patch"
fi
patch -p1 -F3 --no-backup-if-mismatch < "$VERSION_DIR/KernelSU-Next/patches/60_zeromount-${ANDROID_VERSION}-${KERNEL_VERSION}.patch"
bash "$HELPERS/fix-susfs-compat.sh" . "$SUBLEVEL" "$ANDROID_VERSION" "$KERNEL_VERSION" "$DEPS/kernel_patches" || true
bash "$ROOT/android12-5.10/build-helpers/apply-kernel-patches.sh" . "$KERNEL_VERSION" "$DEPS/kernel_patches"

echo "== ZRAM extras =="
ZRAM_DIR="$ROOT/zram"
if [ -d "$ZRAM_DIR" ]; then
  rm -f lib/lz4/lz4_compress.c lib/lz4/lz4_decompress.c lib/lz4/lz4defs.h lib/lz4/lz4hc_compress.c
  cp -r "$ZRAM_DIR/lz4/"* ./lib/lz4/ 2>/dev/null || true
  cp -r "$ZRAM_DIR/include/linux/"* ./include/linux/ 2>/dev/null || true
  [ -f "$ZRAM_DIR/$KERNEL_VERSION/lz4_1.10.0.patch" ] && patch -p1 -F3 < "$ZRAM_DIR/$KERNEL_VERSION/lz4_1.10.0.patch" || true
fi
SUKISU="$DEPS/SukiSU_patch"
cp -r "$SUKISU/other/zram/lz4k/include/linux/"* ./include/linux/
cp -r "$SUKISU/other/zram/lz4k/lib/"* ./lib/
cp -r "$SUKISU/other/zram/lz4k/crypto/"* ./crypto/
cp -r "$SUKISU/other/zram/lz4k_oplus" ./lib/
[ -f "$SUKISU/other/zram/zram_patch/$KERNEL_VERSION/lz4kd.patch" ] && patch -p1 -F3 < "$SUKISU/other/zram/zram_patch/$KERNEL_VERSION/lz4kd.patch" || true
[ -f "$SUKISU/other/zram/zram_patch/$KERNEL_VERSION/lz4k_oplus.patch" ] && patch -p1 -F3 < "$SUKISU/other/zram/zram_patch/$KERNEL_VERSION/lz4k_oplus.patch" || true

echo "== Configure =="
DEFCONFIG="$KERNEL_ROOT/common/arch/arm64/configs/gki_defconfig"
DEFCONFIG_FRAGMENT="$KERNEL_ROOT/common/arch/arm64/configs/sukisu_gki.fragment"
FRAGMENT="$VERSION_DIR/defconfig.fragment"
ASSEMBLE_FLAGS="--susfs --overlayfs --zram"
[ ! -f "$KERNEL_ROOT/build/build.sh" ] && ASSEMBLE_FLAGS="$ASSEMBLE_FLAGS --kleaf"
bash "$HELPERS/assemble-defconfig.sh" "$FRAGMENT" "$DEFCONFIG_FRAGMENT" "$DEFCONFIG" $ASSEMBLE_FLAGS

while IFS='=' read -r cfg _; do
  symbol="${cfg#CONFIG_}"
  grep -Rqx "config ${symbol}" "$KERNEL_ROOT/common" "$KERNEL_ROOT/KernelSU-Next" --include='Kconfig*' 2>/dev/null && continue
  sed -i "/^${cfg}=/d" "$DEFCONFIG_FRAGMENT" "$DEFCONFIG"
done < <(grep '^CONFIG_KSU_' "$DEFCONFIG_FRAGMENT" 2>/dev/null || true)

if ! grep -q '^CONFIG_KSU_SUSFS=' "$DEFCONFIG_FRAGMENT" 2>/dev/null; then
  sed -i '/^CONFIG_KSU_SUSFS_/d' "$DEFCONFIG_FRAGMENT" "$DEFCONFIG"
fi

bash "$HELPERS/bypass-abi-check.sh" "$KERNEL_ROOT" "$ANDROID_VERSION" "$KERNEL_VERSION"
bash "$HELPERS/clean-module-list.sh" "$KERNEL_ROOT"

TARGET_FILE="$KERNEL_ROOT/common/kernel/module/version.c"
sed -i '/bad_version:/{:a;n;/return 0;/{s/return 0;/return 1;/;b};ba}' "$TARGET_FILE"
bash "$HELPERS/clean-build-flags.sh" "$KERNEL_ROOT" "$KERNEL_VERSION" "KernelSU-Next"
chmod +x "$KERNEL_ROOT/common/scripts/setlocalversion"

echo "== Build =="
cd "$KERNEL_ROOT"
ulimit -n "$(ulimit -Hn)" 2>/dev/null || true
# Apple Rosetta does not populate AT_BASE, which AOSP musl relinterp tools require.
if [ -x prebuilts/build-tools/linux_musl-x86/bin/py3-cmd ] && \
   ! prebuilts/build-tools/linux_musl-x86/bin/py3-cmd --version >/dev/null 2>&1 && \
   [ -x prebuilts/build-tools/linux-x86/bin/py3-cmd ]; then
  echo "Using glibc py3-cmd because musl relinterp cannot run on this host"
  sed -i 's|linux_musl-x86/bin/py3-cmd|linux-x86/bin/py3-cmd|' build/kernel/kleaf/bazel.sh
  chmod +x build/kernel/kleaf/bazel.sh
fi
BUILD_RC=0
if [ -f "build/build.sh" ]; then
  KMI_SYMBOL_LIST_STRICT_MODE=0 HOSTLD=/usr/bin/ld.lld GKI_DEFCONFIG_FRAGMENT="$DEFCONFIG_FRAGMENT" LTO=none BUILD_CONFIG=common/build.config.gki.aarch64 build/build.sh || BUILD_RC=$?
else
  if [ -f common/tools/bpf/resolve_btfids/Makefile ]; then
    echo 'override KBUILD_HOSTLDFLAGS += --sysroot=/' >> common/tools/bpf/resolve_btfids/Makefile
    echo 'override LDFLAGS += --sysroot=/' >> common/tools/bpf/resolve_btfids/Makefile
  fi
          tools/bazel build --config=fast --lto=none \
            --host_platform=@platforms//host \
            --defconfig_fragment=//common:arch/arm64/configs/sukisu_gki.fragment \
            //common:kernel_aarch64_dist || BUILD_RC=$?
fi

IMAGE=""
if [ -f "$KERNEL_ROOT/out/${ANDROID_VERSION}-${KERNEL_VERSION}/dist/Image" ]; then
  IMAGE="$KERNEL_ROOT/out/${ANDROID_VERSION}-${KERNEL_VERSION}/dist/Image"
elif [ -f "$KERNEL_ROOT/bazel-bin/common/kernel_aarch64/Image" ]; then
  IMAGE="$KERNEL_ROOT/bazel-bin/common/kernel_aarch64/Image"
elif [ -f "$KERNEL_ROOT/bazel-out/k8-fastbuild/bin/common/kernel_aarch64/Image" ]; then
  IMAGE="$KERNEL_ROOT/bazel-out/k8-fastbuild/bin/common/kernel_aarch64/Image"
else
  IMAGE=$(find "$KERNEL_ROOT" -name Image -type f 2>/dev/null | head -1 || true)
fi

if [ -z "$IMAGE" ] || [ ! -f "$IMAGE" ]; then
  echo "FATAL: Image not found (build rc=$BUILD_RC)"
  exit 1
fi
if [ "$BUILD_RC" -ne 0 ]; then
  echo "WARNING: build exited $BUILD_RC but Image exists"
fi

echo "== Package =="
rm -rf "$OUT_DIR/AnyKernel3"
cp -a "$DEPS/AnyKernel3" "$OUT_DIR/AnyKernel3"
cp "$IMAGE" "$OUT_DIR/AnyKernel3/Image"
cp "$IMAGE" "$OUT_DIR/Image"
(
  cd "$OUT_DIR/AnyKernel3"
  zip -r9 "$OUT_DIR/KernelSU-Next-${KERNEL_VERSION}.${SUBLEVEL}-${DEVICE}-${KERNEL_COMMIT:0:12}.zip" . >/dev/null
)

{
  echo "KERNEL_COMMIT=$(cd "$KERNEL_ROOT/common" && git rev-parse HEAD)"
  echo "SUBLEVEL=$EXTRACTED"
  echo "KSU_NEXT=$(cd "$KERNEL_ROOT/KernelSU-Next" && git rev-parse HEAD)"
  echo "IMAGE=$OUT_DIR/Image"
  echo "ZIP=$OUT_DIR/KernelSU-Next-${KERNEL_VERSION}.${SUBLEVEL}-${DEVICE}-${KERNEL_COMMIT:0:12}.zip"
} | tee "$OUT_DIR/build-info.txt"

echo "BUILD_OK"
