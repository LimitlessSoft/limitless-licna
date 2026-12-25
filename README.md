https://limitlesssoft.com/en/applications/licna

# Lična

Middleware for smart ID cards. It lets browsers and other programs use the
certificates and keys on a card through:

- a **PKCS#11 library** (`pkcs11/`), for Firefox, Chrome and other programs that load such modules
- a **Windows smart card minidriver** (`minidriver/`), not yet built or tried on Windows
- a **local web API** (in `src/`), for apps the user has connected in the window

`core/` talks to the card, and `src/` is the window for managing it.

Lična works with the same ID cards as TrustEdgeID. It is an independent app, not
connected to the Serbian Ministry of Interior (MUP).

## Na srpskom

Lična je besplatan open source program za prijavu na eUpravu i eID ličnom kartom
i čitačem kartica na Linuxu. Radi sa kvalifikovanim elektronskim sertifikatom sa
lične karte.

Uputstvo za instalaciju i česta pitanja: https://limitlesssoft.rs/sr/aplikacije/licna

## Install

For 64-bit Intel and AMD computers. Afterwards, start Lična from the app menu
or with `licna`. Updates come with the rest of the system's.

**Debian 12, Ubuntu 22.04 and newer**

```sh
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://github.com/LimitlessSoft/limitless-licna/releases/download/apt/licna.gpg | sudo tee /etc/apt/keyrings/licna.gpg >/dev/null
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/licna.gpg] https://github.com/LimitlessSoft/limitless-licna/releases/download/apt ./" | sudo tee /etc/apt/sources.list.d/licna.list
sudo apt update && sudo apt install licna
```

**Arch, CachyOS and similar**

```sh
curl -fsSL https://github.com/LimitlessSoft/limitless-licna/releases/download/arch/licna.pub | sudo pacman-key --add -
sudo pacman-key --lsign-key 129EEB7DE7E4153503D1E5DFF6DF711A47A002B6
printf '\n[licna]\nServer = https://github.com/LimitlessSoft/limitless-licna/releases/download/arch\n' | sudo tee -a /etc/pacman.conf
sudo pacman -Syu licna-bin
```

The [latest release](https://github.com/LimitlessSoft/limitless-licna/releases/latest)
also has the `.deb` and a `.tar.gz` for other systems.

## Build and run (Linux)

Needs Rust, the PC/SC library (`pcsclite`) and a TrueType font such as Noto Sans
or DejaVu Sans, plus `ccid` for USB readers and NSS's `modutil` for the buttons
that set up browsers.

```sh
cargo build
./target/debug/card-bridge
```

Files and folders still use the project's first name, `card-bridge`.

## Test

```sh
cargo test --workspace
```

Tests only use a made-up practice card and never reach a real one. The browser
tests need NSS's `modutil`.

## Releases

Every push to `main` that changes more than `.md` files is tested and released
by `.github/workflows/release.yml`. The version goes up by one patch each time;
for a bigger step, raise `version` in `Cargo.toml`.

It publishes to the apt and pacman repositories once
`scripts/package-key.sh <backup-file>` has been run, and to the AUR once the
`AUR_SSH_PRIVATE_KEY` secret is set.

## Status

Lična works only with Serbian ID cards.

Logging in to a website from Firefox on Linux works with a real card. Chrome on
Linux has been tried only with the practice card. Edge, Brave, Vivaldi,
Chromium, LibreWolf, Zen, Waterfox and Floorp are set up the same way, but
haven't been tried. Flatpak and Snap browsers aren't supported yet. Changing
PINs, making or deleting keys, and everything on Windows have not been tried
with a real card.

## Warranty disclaimer

Lična is provided *as is*, without warranty of any kind. You use it at your own
risk: a mistake in it could lock or damage your card.

## License

[MIT](LICENSE). The window is made with
[limitless-ui](https://github.com/LimitlessSoft/limitless-ui), which is free in
open source projects like this one, under
[its own license](https://github.com/LimitlessSoft/limitless-ui/blob/master/LICENSE.md).
