#!/usr/bin/env bash
# Packs an already built target/release into <out>:
#
#   licna-v<version>-linux-x86_64.tar.gz   the program, its module and menu entry
#   licna_<version>_amd64.deb              for Debian and Ubuntu
#
# Usage: scripts/package-linux.sh <version> <out>
# Needs dpkg-deb and objdump, so run it on Debian or Ubuntu.

set -euo pipefail
umask 022

[ $# -eq 2 ] || { echo "Usage: $0 <version> <out>" >&2; exit 2; }
version="$1"
mkdir -p "$2"
out="$(realpath "$2")"
cd "$(dirname "${BASH_SOURCE[0]}")/.."

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

files="$work/files"
mkdir "$files"
install -m755 target/release/card-bridge target/release/libcard_bridge_pkcs11.so "$files/"
install -m644 packaging/card-bridge.desktop LICENSE "$files/"
# The fonts for handwritten names are inside the program, under their own licence.
install -m644 documents/fonts/OFL.txt "$files/LICENSE-fonts"
tar -C "$files" --owner=0 --group=0 -czf "$out/licna-v$version-linux-x86_64.tar.gz" \
    card-bridge libcard_bridge_pkcs11.so card-bridge.desktop LICENSE LICENSE-fonts

# The oldest C library the files run with.
glibc="$(objdump -T "$files/card-bridge" "$files/libcard_bridge_pkcs11.so" \
    | grep -oE 'GLIBC_[0-9.]+' | sed 's/GLIBC_//' | sort -Vu | tail -n 1)"

deb="$work/deb"
# The program looks for the module next to itself.
install -Dm755 -t "$deb/usr/lib/licna" "$files/card-bridge"
install -Dm644 -t "$deb/usr/lib/licna" "$files/libcard_bridge_pkcs11.so"
install -d "$deb/usr/bin" "$deb/DEBIAN"
ln -s ../lib/licna/card-bridge "$deb/usr/bin/licna"
install -Dm644 -t "$deb/usr/share/applications" "$files/card-bridge.desktop"
install -Dm644 "$files/LICENSE" "$deb/usr/share/doc/licna/copyright"
install -Dm644 -t "$deb/usr/share/doc/licna" "$files/LICENSE-fonts"

# The window loads its input libraries and a font while running, so they are
# listed by hand. The fonts are ones it knows where to find. libnss3-tools has modutil, which sets up browsers.
cat > "$deb/DEBIAN/control" <<CONTROL
Package: licna
Version: $version
Architecture: amd64
Maintainer: LimitlessSoft <office@limitlesssoft.com>
Homepage: https://github.com/LimitlessSoft/limitless-licna
Section: utils
Priority: optional
Installed-Size: $(du -sk "$deb/usr" | cut -f1)
Depends: libc6 (>= $glibc), libgcc-s1, libpcsclite1, pcscd, libccid, libnss3-tools, fonts-dejavu-core | fonts-noto-core | fonts-liberation, libwayland-client0, libxkbcommon0, libxkbcommon-x11-0, libx11-6, libx11-xcb1, libxcb1, libxcursor1, libxi6
Recommends: xdg-desktop-portal
Description: Use Serbian ID cards in browsers and other programs
 Lična lets browsers and other programs use the certificates and keys on a
 Serbian ID card, and shows what is on the card.
CONTROL
dpkg-deb --root-owner-group --build "$deb" "$out/licna_${version}_amd64.deb"
