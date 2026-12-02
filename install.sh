#!/usr/bin/env bash
# Build libfprint with the goodix5335 driver. Does not install.
set -euo pipefail

LIBFPRINT_COMMIT=66b1ada0d6b509d76ff7f4031ca34777c384d34b
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${1:-$HOME/libfprint-goodix5335-build}"
PREFIX="${PREFIX:-/usr/local}"
LIBDIR="${LIBDIR:-lib/x86_64-linux-gnu}"

if [ ! -d "$SRC/.git" ]; then
  git clone https://gitlab.freedesktop.org/libfprint/libfprint.git "$SRC"
fi
git -C "$SRC" checkout "$LIBFPRINT_COMMIT"

mkdir -p "$SRC/libfprint/drivers/goodix5335" "$SRC/libfprint/drivers/sigfm"
cp "$HERE"/drivers/goodix5335/* "$SRC/libfprint/drivers/goodix5335/"
cp "$HERE"/sigfm/sigfm.cpp "$HERE"/sigfm/sigfm.hpp "$SRC/libfprint/drivers/sigfm/"

PATCH="$HERE/patches/0001-register-goodix5335.patch"
if git -C "$SRC" apply --reverse --check "$PATCH" 2>/dev/null; then
  echo "meson patch already applied"
else
  git -C "$SRC" apply "$PATCH"
fi

rm -rf "$SRC/builddir"
meson setup "$SRC/builddir" "$SRC" --prefix="$PREFIX" --libdir="$LIBDIR" -Ddoc=false
ninja -C "$SRC/builddir"

echo
echo "Build OK. To install:"
echo "  sudo ninja -C $SRC/builddir install && sudo ldconfig"
echo "  sudo systemd-hwdb update && sudo udevadm control --reload && sudo udevadm trigger"
echo "  sudo systemctl restart fprintd"
