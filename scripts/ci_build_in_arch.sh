#!/usr/bin/env bash
set -euo pipefail

PROFILE="${PROFILE:-dev}"
BUILD_USB="${BUILD_USB:-false}"
GAOKUN_TAG="${GAOKUN_TAG:-v1.0.0}"
GBOS_WORK="${GBOS_WORK:-/work}"
OUT_DIR="${OUT_DIR:-/out}"
REPO_DIR="${REPO_DIR:-/repo}"
SELINUX_VER="3.12"

export GBOS_WORK

log() {
    printf '[ci-build] %s\n' "$*"
}

log "Installing Arch Linux dependencies..."
pacman -Syu --noconfirm --needed \
    android-tools \
    erofs-utils \
    dosfstools \
    mtools \
    e2fsprogs \
    zstd \
    util-linux \
    cpio \
    binutils \
    python \
    base-devel \
    flex \
    bison \
    curl

log "Building libsepol + secilc ${SELINUX_VER}..."
SRC_TMP="$(mktemp -d /tmp/secilc-build.XXXXXX)"
trap 'rm -rf "$SRC_TMP"' EXIT

curl -fsSL "https://github.com/SELinuxProject/selinux/releases/download/v${SELINUX_VER}/libsepol-${SELINUX_VER}.tar.gz" -o "$SRC_TMP/libsepol.tar.gz"
curl -fsSL "https://github.com/SELinuxProject/selinux/releases/download/v${SELINUX_VER}/secilc-${SELINUX_VER}.tar.gz" -o "$SRC_TMP/secilc.tar.gz"
tar -xf "$SRC_TMP/libsepol.tar.gz" -C "$SRC_TMP"
tar -xf "$SRC_TMP/secilc.tar.gz" -C "$SRC_TMP"

make -C "$SRC_TMP/libsepol-${SELINUX_VER}" -j"$(nproc)" PREFIX=/usr/local LIBDIR=/usr/local/lib
make -C "$SRC_TMP/libsepol-${SELINUX_VER}" install PREFIX=/usr/local LIBDIR=/usr/local/lib SHLIBDIR=/usr/local/lib
ldconfig

make -C "$SRC_TMP/secilc-${SELINUX_VER}" -j"$(nproc)" \
    CFLAGS="-O2 -I/usr/local/include" \
    LDFLAGS="-L/usr/local/lib -Wl,-rpath,/usr/local/lib" \
    secilc
install -m 0755 "$SRC_TMP/secilc-${SELINUX_VER}/secilc" /usr/local/bin/secilc
# secilc 没有 --version 选项（3.12 实测报 unrecognized option，配合 set -e 直接打挂整步），
# 改用 -h 打印首行做存在性校验。
secilc -h 2>&1 | head -1 || true

mkdir -p "$GBOS_WORK" "$OUT_DIR/release"

log "Step 1/6: Fetching gaokun-android (${GAOKUN_TAG})..."
python3 "$REPO_DIR/scripts/fetch_gaokun.py" --work "$GBOS_WORK" --tag "$GAOKUN_TAG"

log "Step 2/6: Fetching mica recovery partitions..."
python3 "$REPO_DIR/scripts/fetch_mica.py" --work "$GBOS_WORK"

log "Step 3/6: Extracting mica EROFS trees..."
python3 "$REPO_DIR/scripts/extract_mica.py" --work "$GBOS_WORK"

log "Step 4/6: Applying gaokun3 patches (profile=${PROFILE})..."
python3 "$REPO_DIR/scripts/apply_patches.py" --work "$GBOS_WORK" --profile "$PROFILE"

log "Step 5/6: Building ext4 images, super.img.zst, and boot.img..."
python3 "$REPO_DIR/scripts/build_images.py" \
    --work "$GBOS_WORK" \
    --gaokun-tag "$GAOKUN_TAG" \
    --profile "$PROFILE" \
    --out "$OUT_DIR/release"

log "Step 6/6: Verifying dual-boot release artifacts..."
python3 "$REPO_DIR/scripts/verify_release.py" \
    --work "$GBOS_WORK" \
    --dir "$OUT_DIR/release/$PROFILE" \
    --profile "$PROFILE"

if [ "$BUILD_USB" = "true" ]; then
    log "Building portable USB image (profile=${PROFILE})..."
    mkdir -p "$OUT_DIR/usb"
    python3 "$REPO_DIR/scripts/build_usb_image.py" \
        --work "$GBOS_WORK" \
        --gaokun-tag "$GAOKUN_TAG" \
        --profile "$PROFILE" \
        --out-dir "$OUT_DIR/usb"

    USB_IMG="$OUT_DIR/usb/gbos-gaokun3-usb-${PROFILE}.img"
    USB_ZST="${USB_IMG}.zst"
    log "Compressing ${USB_IMG} -> ${USB_ZST}..."
    zstd -T0 -6 --rm "$USB_IMG" -o "$USB_ZST"
    rm -f "${USB_IMG}.sha256"
    (
        cd "$OUT_DIR/usb"
        sha256sum "$(basename "$USB_ZST")" > "$(basename "$USB_ZST").sha256"
    )
fi

log "CI build complete. Outputs:"
ls -lh "$OUT_DIR/release/$PROFILE"
if [ "$BUILD_USB" = "true" ]; then
    ls -lh "$OUT_DIR/usb"
fi
