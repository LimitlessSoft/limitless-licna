#!/usr/bin/env bash
# Makes the signed apt repository, which is the files of the fixed `apt`
# release on GitHub. It holds one package: the newest.
#
# Usage: scripts/apt-ci.sh <file.deb> [--local <dir>]
#
#   --local   write the repository to <dir> instead of publishing it
#
# Needs PACKAGES_GPG_PRIVATE_KEY, apt-ftparchive and, to publish, GH_TOKEN.

set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/signing.sh"

deb="${1:?Usage: $0 <file.deb> [--local <dir>]}"
local_dir=""
[ "${2:-}" = "--local" ] && local_dir="${3:?--local needs a folder}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
load_key "$work"

repo="$work/repo"
mkdir "$repo"
cp "$deb" "$repo/"
name="$(basename "$deb")"
(
    cd "$repo"
    apt-ftparchive packages . > Packages
    gzip -9kn Packages
    # apt refuses updates when these names change, so they must stay.
    apt-ftparchive \
        -o APT::FTPArchive::Release::Origin=LimitlessSoft \
        -o APT::FTPArchive::Release::Label=Licna \
        -o APT::FTPArchive::Release::Suite=stable \
        -o APT::FTPArchive::Release::Codename=stable \
        -o APT::FTPArchive::Release::Architectures=amd64 \
        release . > "$work/Release"
    mv "$work/Release" Release
    gpg --batch --yes --local-user "$fpr" --clearsign -o InRelease Release
    gpg --batch --yes --local-user "$fpr" --armor --detach-sign -o Release.gpg Release
    gpg --batch --export "$fpr" > licna.gpg
)

if [ -n "$local_dir" ]; then
    mkdir -p "$local_dir"
    cp "$repo"/* "$local_dir/"
    echo "Written to $local_dir, signed with $fpr"
    exit
fi

ensure_release apt "Package repository for Debian and Ubuntu"
# The package first and the signed index last, so apt never sees an index that
# names a file which isn't there yet.
gh release upload apt --repo "$REPO" --clobber "$repo/$name" "$repo/licna.gpg"
gh release upload apt --repo "$REPO" --clobber "$repo/Packages" "$repo/Packages.gz"
gh release upload apt --repo "$REPO" --clobber "$repo/Release" "$repo/Release.gpg" "$repo/InRelease"
drop_old apt '\.deb$' "$name"
echo "Published $name to https://github.com/$REPO/releases/tag/apt"
