#!/usr/bin/env bash
# Builds and checks the licna-bin package for Arch Linux, and publishes it.
# Runs as root in a throwaway archlinux container.
#
# Usage: scripts/arch-ci.sh <version> [--tarball <file>] [--repo | --local <dir>] [--aur]
#
#   --tarball   use this file instead of downloading the published release
#   --repo      publish to our own pacman repository, which is the files of the
#               fixed `arch` release on GitHub. Needs PACKAGES_GPG_PRIVATE_KEY
#               and GH_TOKEN.
#   --local     write that repository to <dir> instead
#   --aur       push to the AUR. Needs AUR_SSH_PRIVATE_KEY.

set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$root/scripts/signing.sh"

usage() { sed -n '5p' "$0" >&2; exit 2; }
[ $# -ge 1 ] || usage
version="${1#v}"
shift
tarball="" repo=0 local_dir="" aur=0
while [ $# -gt 0 ]; do
    case "$1" in
        --tarball) tarball="${2:?}"; shift 2 ;;
        --repo) repo=1; shift ;;
        --local) repo=1; local_dir="${2:?}"; shift 2 ;;
        --aur) aur=1; shift ;;
        *) usage ;;
    esac
done
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || usage
[ "$(id -u)" = 0 ] || { echo "Run this as root in a throwaway Arch container; it adds a user" >&2; exit 1; }

pacman -Syu --noconfirm --needed base-devel git openssh namcap github-cli

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
chmod 755 "$work"
out="$work/licna-bin"
mkdir "$out"
source_name="licna-v$version-linux-x86_64.tar.gz"
if [ -n "$tarball" ]; then
    # makepkg uses a file that is already there instead of downloading it.
    cp "$tarball" "$out/$source_name"
    sum="$(sha256sum "$tarball" | cut -d' ' -f1)"
else
    curl -fsSL --retry 5 -o "$work/release.tar.gz" "https://github.com/$REPO/releases/download/v$version/$source_name"
    sum="$(sha256sum "$work/release.tar.gz" | cut -d' ' -f1)"
fi
sed -e "s/@PKGVER@/$version/" -e "s/@SHA256@/$sum/" "$root/packaging/arch/PKGBUILD" > "$out/PKGBUILD"

# makepkg refuses to run as root.
id builder >/dev/null 2>&1 || useradd -m builder
echo 'builder ALL=(ALL) NOPASSWD: /usr/bin/pacman' > /etc/sudoers.d/builder
chown -R builder: "$out"
(
    cd "$out"
    sudo -u builder sh -c 'makepkg --printsrcinfo > .SRCINFO'
    # Installs the dependencies too, so a package Arch has renamed fails here.
    sudo -u builder makepkg -sf --noconfirm
)
pkg="$(ls "$out"/licna-bin-*.pkg.tar.zst)"
pkgfile="$(basename "$pkg")"

# Warnings are advice: namcap can't see libraries that are loaded while running.
namcap "$out/PKGBUILD" "$pkg" | tee "$work/namcap"
if grep -q ' E: ' "$work/namcap"; then
    echo "namcap found errors" >&2
    exit 1
fi

pacman -U --noconfirm "$pkg"
missing="$(ldd /usr/lib/licna/card-bridge /usr/lib/licna/libcard_bridge_pkcs11.so | grep 'not found' || true)"
[ -z "$missing" ] || { echo "Missing libraries: $missing" >&2; exit 1; }
echo "licna-bin $version builds and installs"

publish_repo() {
    load_key "$work"
    local dir="$work/repo" up="$work/upload" f
    mkdir "$dir" "$up"
    cp "$pkg" "$dir/"
    (
        cd "$dir"
        gpg --batch --yes --local-user "$fpr" --detach-sign --no-armor "$pkgfile"
        repo-add --sign --key "$fpr" licna.db.tar.gz "$pkgfile"
    )
    # repo-add makes licna.db a link, which a release file can't be.
    cp "$dir/$pkgfile" "$dir/$pkgfile.sig" "$up/"
    for f in db files; do
        cp "$dir/licna.$f.tar.gz" "$up/licna.$f"
        cp "$dir/licna.$f.tar.gz.sig" "$up/licna.$f.sig"
    done
    gpg --batch --armor --export "$fpr" > "$up/licna.pub"

    if [ -n "$local_dir" ]; then
        mkdir -p "$local_dir"
        cp "$up"/* "$local_dir/"
        echo "Written to $local_dir, signed with $fpr"
        return
    fi

    ensure_release arch "Package repository for Arch Linux"
    # The package first and the database last, so pacman never sees a database
    # that names a file which isn't there yet.
    gh release upload arch --repo "$REPO" --clobber "$up/$pkgfile" "$up/$pkgfile.sig" "$up/licna.pub"
    gh release upload arch --repo "$REPO" --clobber "$up"/licna.{db,files}{,.sig}
    drop_old arch '\.pkg\.tar\.zst(\.sig)?$' "$pkgfile" "$pkgfile.sig"
    echo "Published $pkgfile to https://github.com/$REPO/releases/tag/arch"
}

publish_aur() {
    local ssh="$work/ssh"
    mkdir -m 700 "$ssh"
    (umask 077 && printf '%s\n' "$AUR_SSH_PRIVATE_KEY" > "$ssh/key")
    # The key aur.archlinux.org shows on its home page:
    # SHA256:RFzBCUItH9LZS0cKB5UE6ceAYhBD5C8GeOBip8Z11+4
    echo "aur.archlinux.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEuBKrPzbawxA/k2g6NcyV5jmqwJ2s+zpgZGZ7tpLIcN" > "$ssh/hosts"
    export GIT_SSH_COMMAND="ssh -i $ssh/key -o UserKnownHostsFile=$ssh/hosts -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes"
    # Empty the first time: the first push makes the package.
    git clone ssh://aur@aur.archlinux.org/licna-bin.git "$work/aur"
    cp "$out/PKGBUILD" "$out/.SRCINFO" "$work/aur/"
    cd "$work/aur"
    git add PKGBUILD .SRCINFO
    if git diff --cached --quiet; then
        echo "The AUR already has licna-bin $version"
        return
    fi
    git -c user.name="github-actions[bot]" -c user.email="github-actions[bot]@users.noreply.github.com" \
        commit -q -m "Update to $version"
    git push origin HEAD:master
}

if [ "$repo" = 1 ]; then publish_repo; fi
if [ "$aur" = 1 ]; then publish_aur; fi
