# Shared by arch-ci.sh and apt-ci.sh, which source it.

REPO="LimitlessSoft/limitless-licna"

# Loads the key from PACKAGES_GPG_PRIVATE_KEY into a keyring under $1 and sets
# $fpr to its fingerprint.
load_key() {
    [ -n "${PACKAGES_GPG_PRIVATE_KEY:-}" ] || { echo "PACKAGES_GPG_PRIVATE_KEY is not set" >&2; exit 1; }
    export GNUPGHOME="$1/gnupg"
    mkdir -m 700 "$GNUPGHOME"
    printf '%s\n' "$PACKAGES_GPG_PRIVATE_KEY" | gpg --batch --quiet --import
    fpr="$(gpg --batch --with-colons --list-secret-keys | awk -F: '/^fpr:/ && !f { f = $10 } END { print f }')"
    [ -n "$fpr" ] || { echo "PACKAGES_GPG_PRIVATE_KEY has no secret key" >&2; exit 1; }
}

# Makes the release that holds a package repository. Never "latest", and its
# tag isn't a version, so it doesn't count as a release of the program.
ensure_release() {
    local tag="$1" title="$2"
    gh release view "$tag" --repo "$REPO" >/dev/null 2>&1 && return
    gh release create "$tag" --repo "$REPO" --title "$title" --prerelease --latest=false \
        --notes "Updated by CI on every release. How to use it: https://github.com/$REPO#install. Signing key: \`$fpr\`."
}

# Deletes files that match the pattern $2 from release $1, except names after it.
drop_old() {
    local tag="$1" pattern="$2" asset keep
    shift 2
    gh release view "$tag" --repo "$REPO" --json assets -q '.assets[].name' > "$GNUPGHOME/assets"
    while read -r asset; do
        [[ "$asset" =~ $pattern ]] || continue
        for keep in "$@"; do [ "$asset" = "$keep" ] && continue 2; done
        gh release delete-asset "$tag" "$asset" --repo "$REPO" --yes
    done < "$GNUPGHOME/assets"
}
