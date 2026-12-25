#!/usr/bin/env bash
# Run once: makes the key that signs the apt and pacman repositories, stores it
# as the PACKAGES_GPG_PRIVATE_KEY secret on GitHub and puts its fingerprint in
# README.md.
#
# Usage: scripts/package-key.sh <backup-file> [--force]
#
#   <backup-file>  where to keep a copy of the secret key. GitHub can't show a
#                  secret again, so without it a lost secret means a new key.
#   --force        replace the key. Everyone who installed Lična has to add the
#                  new one before they get updates again.
#
# Needs gpg and gh, logged in.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
source scripts/signing.sh
secret=PACKAGES_GPG_PRIVATE_KEY

backup="${1:-}"
case "$backup" in
    "" | -*) sed -n '6p' "$0" >&2; exit 2 ;;
esac
[ ! -e "$backup" ] || { echo "$backup already exists" >&2; exit 1; }
secrets="$(gh secret list -R "$REPO" --json name -q '.[].name')"
if grep -qx "$secret" <<< "$secrets" && [ "${2:-}" != "--force" ]; then
    echo "$REPO already has $secret. Replacing it stops updates for everyone who installed Lična; use --force if you must" >&2
    exit 1
fi

# A throwaway keyring: the key never lands in your own.
GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
trap 'gpgconf --kill gpg-agent 2>/dev/null || true; rm -rf "$GNUPGHOME"' EXIT
gpg --batch --quiet --passphrase '' --quick-gen-key "Licna packages" ed25519 sign never
fpr="$(gpg --batch --with-colons --list-secret-keys | awk -F: '/^fpr:/ && !f { f = $10 } END { print f }')"

(umask 077 && gpg --batch --armor --export-secret-keys "$fpr" > "$backup")
gh secret set "$secret" -R "$REPO" < "$backup"
sed -i -E "s/(pacman-key --lsign-key ).*/\1$fpr/" README.md

echo "Fingerprint: $fpr"
echo "Commit README.md, and move $backup somewhere safe."
