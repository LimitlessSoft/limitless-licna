https://limitlesssoft.com/en/applications/licna

# Lična

Middleware for smart ID cards. It lets browsers and other programs use the
certificates and keys on a card through:

- a **PKCS#11 library** (`pkcs11/`), for Firefox and other programs that load such modules
- a **Windows smart card minidriver** (`minidriver/`), not yet built or tried on Windows
- a **local web API** (in `src/`), for apps the user has connected in the window

`core/` talks to the card, and `src/` is the window for managing it.

## Build and run (Linux)

Needs Rust and the PC/SC library (`pcsclite`), plus `ccid` for USB readers.

```sh
cargo build
./target/debug/card-bridge
```

Files and folders still use the project's first name, `card-bridge`.

## Test

```sh
cargo test --workspace
```

Tests only use a made-up practice card and never reach a real one. The Firefox
test needs NSS's `modutil`.

## Status

Logging in to a website from Firefox on Linux works with a real card. Changing
PINs, making or deleting keys, and everything on Windows have not been tried
with a real card.
