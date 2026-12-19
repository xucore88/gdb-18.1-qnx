#!/usr/bin/env bash
# Portable QNX Neutrino 8 (aarch64le) GDB build script.
#
# Usage:
#   QNX_SDP_ROOT=/path/to/qnx800 ./build-gdb-qnx.sh
#   ./build-gdb-qnx.sh --sdp-root /path/to/qnx800
#
# The QNX SDP directory is selected either by the QNX_SDP_ROOT shell variable
# ("macro") or by --sdp-root. No host-specific paths are hard-coded.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="$SCRIPT_DIR"

TARGET=aarch64-unknown-nto-qnx8.0.0
GMP_VERSION=6.3.0
MPFR_VERSION=4.2.1
GMP_URL="https://ftp.gnu.org/gnu/gmp/gmp-${GMP_VERSION}.tar.xz"
MPFR_URL="https://ftp.gnu.org/gnu/mpfr/mpfr-${MPFR_VERSION}.tar.xz"

# SDP root: QNX_SDP_ROOT (or SDP_ROOT) shell variable, overridable with --sdp-root.
SDP_ROOT="${QNX_SDP_ROOT:-${SDP_ROOT:-}}"
# Build directory defaults to a sibling of this source tree (same layout as before).
BUILD_DIR="${QNX_GDB_BUILD_DIR:-$SRC_DIR/../build-gdb-18.1-qnx}"
# Optional prebuilt static GMP/MPFR prefix containing include/ and lib/.
DEPS_PREFIX="${QNX_DEPS_PREFIX:-}"
# Cache/download directory for GMP/MPFR tarballs and builds.
DEPS_CACHE="${QNX_DEPS_CACHE:-}"
# Installation prefix inside the QNX target/image.
INSTALL_PREFIX="${QNX_GDB_PREFIX:-/usr}"
JOBS="${QNX_GDB_JOBS:-$(nproc 2>/dev/null || echo 4)}"
CLEAN=0
CONFIGURE_ONLY=0

usage() {
    cat <<USAGE
Portable native GDB build for QNX Neutrino 8 ($TARGET).

Usage: $(basename "$0") [options]

Options:
  --sdp-root DIR       QNX SDP root containing qnxsdp-env.sh
                       (can also be set with QNX_SDP_ROOT=/path/to/qnx800)
  --build-dir DIR      Out-of-tree build directory
                       (default: \$QNX_GDB_BUILD_DIR or <repo>/../build-gdb-18.1-qnx)
  --deps-prefix DIR    Prefix containing prebuilt QNX static GMP/MPFR
                       (include/gmp.h, include/mpfr.h, lib/libgmp.a, lib/libmpfr.a)
                       If omitted/missing, GMP $GMP_VERSION and MPFR $MPFR_VERSION
                       are cross-built automatically into <build-dir>/deps/nto-aarch64.
  --clean              Remove the build directory first (also forces reconfigure)
  --configure-only     Configure GDB (building dependencies if needed) and stop
  -j, --jobs N         Parallel make jobs (default: $JOBS)
  -h, --help           Show this help

Environment variables:
  QNX_SDP_ROOT         QNX SDP root (required unless auto-detected in HOME/qnx800,
                       /opt/qnx800 or /opt/qnx/qnx800)
  QNX_GDB_BUILD_DIR    Build directory
  QNX_DEPS_PREFIX      Prebuilt GMP/MPFR prefix
  QNX_DEPS_CACHE       Directory for downloaded tarballs and dependency builds
  GMP_TARBALL          Path to gmp-${GMP_VERSION}.tar.xz (offline use)
  MPFR_TARBALL         Path to mpfr-${MPFR_VERSION}.tar.xz (offline use)
  QNX_GDB_PREFIX       Install prefix passed to configure (default: /usr)
  QNX_GDB_JOBS         Number of parallel jobs
USAGE
}

die() {
    echo "ERROR: $*" >&2
    exit 1
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --sdp-root)
            [ "$#" -ge 2 ] || die "--sdp-root requires a directory"
            SDP_ROOT="$2"; shift 2 ;;
        --build-dir)
            [ "$#" -ge 2 ] || die "--build-dir requires a directory"
            BUILD_DIR="$2"; shift 2 ;;
        --deps-prefix)
            [ "$#" -ge 2 ] || die "--deps-prefix requires a directory"
            DEPS_PREFIX="$2"; shift 2 ;;
        --clean)
            CLEAN=1; shift ;;
        --configure-only)
            CONFIGURE_ONLY=1; shift ;;
        -j|--jobs)
            [ "$#" -ge 2 ] || die "$1 requires a number"
            JOBS="$2"; shift 2 ;;
        -h|--help)
            usage; exit 0 ;;
        *)
            die "unknown option '$1' (use --help)" ;;
    esac
done

case "$JOBS" in
    ''|*[!0-9]*) die "invalid job count: '$JOBS'" ;;
esac

# Auto-detect a few conventional SDP locations if the user did not specify one.
if [ -z "$SDP_ROOT" ]; then
    for cand in "$HOME/qnx800" "/opt/qnx800" "/opt/qnx/qnx800"; do
        if [ -f "$cand/qnxsdp-env.sh" ]; then
            SDP_ROOT="$cand"
            break
        fi
    done
fi
if [ -z "$SDP_ROOT" ]; then
    die "QNX SDP root is not configured. Set QNX_SDP_ROOT=/path/to/qnx800 or pass --sdp-root /path/to/qnx800"
fi
[ -d "$SDP_ROOT" ] || die "QNX SDP root does not exist: $SDP_ROOT"
[ -f "$SDP_ROOT/qnxsdp-env.sh" ] || die "qnxsdp-env.sh not found under QNX SDP root: $SDP_ROOT"
SDP_ROOT="$(cd "$SDP_ROOT" && pwd)"

if [ "$CLEAN" = 1 ]; then
    echo "Removing build directory: $BUILD_DIR"
    rm -rf "$BUILD_DIR"
fi
mkdir -p "$BUILD_DIR"
BUILD_DIR="$(cd "$BUILD_DIR" && pwd)"
if [ -z "$DEPS_CACHE" ]; then
    DEPS_CACHE="$BUILD_DIR/deps-cache"
fi
mkdir -p "$DEPS_CACHE"
DEPS_CACHE="$(cd "$DEPS_CACHE" && pwd)"

if [ -z "$DEPS_PREFIX" ]; then
    DEPS_PREFIX="$BUILD_DIR/deps/nto-aarch64"
fi

# Source the QNX SDP environment (it modifies PATH/QNX_HOST/QNX_TARGET/etc.).
echo "Using QNX SDP: $SDP_ROOT"
set +u
# shellcheck disable=SC1091
source "$SDP_ROOT/qnxsdp-env.sh" >/dev/null
set -u

command -v "$TARGET-gcc" >/dev/null 2>&1 || die "$TARGET-gcc not found after sourcing $SDP_ROOT/qnxsdp-env.sh"
command -v "$TARGET-g++" >/dev/null 2>&1 || die "$TARGET-g++ not found after sourcing $SDP_ROOT/qnxsdp-env.sh"

deps_ready() {
    local p="$1"
    [ -f "$p/include/gmp.h" ] && [ -f "$p/include/mpfr.h" ] && \
    [ -f "$p/lib/libgmp.a" ] && [ -f "$p/lib/libmpfr.a" ]
}

fetch_tarball() {
    local filename="$1" env_var="$2" url="$3"
    local env_path="${!env_var:-}"
    if [ -n "$env_path" ]; then
        [ -f "$env_path" ] || die "$env_var points to a missing file: $env_path"
        echo "$env_path"
        return 0
    fi
    local cand
    for cand in "$DEPS_CACHE/$filename" "$PWD/$filename" "$SRC_DIR/$filename"; do
        if [ -f "$cand" ]; then
            echo "$cand"
            return 0
        fi
    done
    mkdir -p "$DEPS_CACHE"
    local dest="$DEPS_CACHE/$filename"
    echo "Downloading $filename from $url ..." >&2
    if command -v curl >/dev/null 2>&1; then
        curl -fL --retry 3 -o "$dest.part" "$url"
        mv "$dest.part" "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -O "$dest.part" "$url"
        mv "$dest.part" "$dest"
    else
        die "Neither curl nor wget is available to download $filename; set $env_var=/path/to/$filename"
    fi
    echo "$dest"
}

build_gmp_mpfr() {
    local gmp_tarball mpfr_tarball gmp_src mpfr_src
    mkdir -p "$DEPS_PREFIX"
    DEPS_PREFIX="$(cd "$DEPS_PREFIX" && pwd)"

    if [ -n "${GMP_SRC:-}" ] && [ -d "${GMP_SRC}" ]; then
        gmp_src="$(cd "$GMP_SRC" && pwd)"
    else
        gmp_tarball="$(fetch_tarball "gmp-${GMP_VERSION}.tar.xz" GMP_TARBALL "$GMP_URL")"
        gmp_src="$DEPS_CACHE/gmp-${GMP_VERSION}"
        if [ ! -d "$gmp_src" ]; then
            tar -xf "$gmp_tarball" -C "$DEPS_CACHE"
        fi
    fi
    [ -d "$gmp_src" ] || die "GMP source directory not found: $gmp_src"

    if [ -n "${MPFR_SRC:-}" ] && [ -d "${MPFR_SRC}" ]; then
        mpfr_src="$(cd "$MPFR_SRC" && pwd)"
    else
        mpfr_tarball="$(fetch_tarball "mpfr-${MPFR_VERSION}.tar.xz" MPFR_TARBALL "$MPFR_URL")"
        mpfr_src="$DEPS_CACHE/mpfr-${MPFR_VERSION}"
        if [ ! -d "$mpfr_src" ]; then
            tar -xf "$mpfr_tarball" -C "$DEPS_CACHE"
        fi
    fi
    [ -d "$mpfr_src" ] || die "MPFR source directory not found: $mpfr_src"

    echo "Cross-building static GMP $GMP_VERSION -> $DEPS_PREFIX"
    (
        cd "$gmp_src"
        if [ ! -f Makefile ]; then
            CC="$TARGET-gcc" AR="$TARGET-ar" RANLIB="$TARGET-ranlib" \
            ./configure \
                --host="$TARGET" \
                --disable-shared --enable-static \
                --prefix="$DEPS_PREFIX"
        fi
        make -j"$JOBS"
        make install
    )

    echo "Cross-building static MPFR $MPFR_VERSION -> $DEPS_PREFIX"
    (
        cd "$mpfr_src"
        if [ ! -f Makefile ]; then
            CC="$TARGET-gcc" AR="$TARGET-ar" RANLIB="$TARGET-ranlib" \
            ./configure \
                --host="$TARGET" \
                --disable-shared --enable-static \
                --with-gmp="$DEPS_PREFIX" \
                --prefix="$DEPS_PREFIX"
        fi
        make -j"$JOBS"
        make install
    )
}

if ! deps_ready "$DEPS_PREFIX"; then
    echo "Static QNX GMP/MPFR not found under $DEPS_PREFIX; building them."
    build_gmp_mpfr
fi
deps_ready "$DEPS_PREFIX" || die "GMP/MPFR build completed but expected files are missing under $DEPS_PREFIX"
DEPS_PREFIX="$(cd "$DEPS_PREFIX" && pwd)"

mkdir -p "$BUILD_DIR"
cd "$BUILD_DIR"

if [ ! -f Makefile ]; then
    echo "Configuring GDB for $TARGET ..."
    "$SRC_DIR/configure" \
        --build=x86_64-pc-linux-gnu \
        --host="$TARGET" \
        --target="$TARGET" \
        --prefix="$INSTALL_PREFIX" \
        --disable-binutils --disable-gas --disable-ld --disable-gprof \
        --disable-gprofng --disable-gold --disable-sim --disable-libctf \
        --disable-nls --disable-werror --without-guile --with-python=no \
        --enable-tui=no --disable-libbacktrace \
        --with-gmp="$DEPS_PREFIX" \
        --with-mpfr="$DEPS_PREFIX"
else
    echo "Existing configuration found in $BUILD_DIR (use --clean to reconfigure)."
fi

if [ "$CONFIGURE_ONLY" = 1 ]; then
    echo "Configured: $BUILD_DIR"
    exit 0
fi

echo "Building GDB with -j$JOBS ..."
make -j"$JOBS" MAKEINFO=true all-gdb
echo "Built: $BUILD_DIR/gdb/gdb"
