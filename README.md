https://limitlesssoft.com/en/applications/licna

# Lična

Middleware for smart ID cards. It lets browsers and other programs use the
certificates and keys on a card through:

- a **PKCS#11 library** (`pkcs11/`), for Firefox, Chrome and other programs that load such modules
- a **Windows smart card minidriver** (`minidriver/`), not part of the releases, and not yet loaded by Windows
- a **local web API** (in `src/`), for apps the user has connected in the window

It also **signs PDF documents** with the card (`documents/`, and a page in the
window). A name in handwriting, a picture of a signature or text can go anywhere
on the pages; if there is no signature yet when signing, the person clicks where
it goes. People can also put together a signature of their own from letters
and strokes; it is kept in the program's folder on their computer.

And it **checks the signatures** in a PDF: whether the document was changed, who
signed it, and whether their certificate was valid, wasn't revoked, and is from
a qualified issuer in Serbia. The document stays on the computer. Only the
number of the certificate is sent, to its issuer.

`core/` talks to the card, and `src/` is the window for managing it. The window
is in Serbian; the web API answers in English.

Lična works with the same ID cards as TrustEdgeID. It is an independent app, not
connected to the Serbian Ministry of Interior (MUP).

## Na srpskom

Lična je besplatan open source program za prijavu na eUpravu i eID ličnom kartom
i čitačem kartica na Linuxu i Windowsu. Radi sa kvalifikovanim elektronskim sertifikatom sa
lične karte. Istim sertifikatom potpisuje i PDF dokumente: ime ispisano rukopisom,
sliku potpisa ili tekst možete staviti bilo gde na stranu. Svoj potpis možete i da
složite od slova i poteza i sačuvate u programu.

Lična i proverava potpise u PDF dokumentima: da li je dokument menjan, ko ga je
potpisao i da li je sertifikat ispravan, prema državnoj listi izdavalaca.

Uputstvo za instalaciju i česta pitanja: https://limitlesssoft.rs/sr/aplikacije/licna

## Install

For 64-bit Intel and AMD computers.

**Windows 10 and 11**

Download [Licna.exe](https://github.com/LimitlessSoft/limitless-licna/releases/latest/download/Licna.exe)
and open it; there is nothing to install. It is not signed, so Windows may show
“Windows protected your PC”: choose *More info*, then *Run anyway*. For a new
version, download it again.

Signing and checking PDFs works as on Linux. Websites can use the card only in
Firefox, set up by hand with the steps on the “Pregledači” page. Chrome, Edge
and other browsers on Windows can't use it yet.

**Linux**

After these steps, start Lična from the app menu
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

## Build and run

On Linux it needs Rust, the PC/SC library (`pcsclite`) and a TrueType font such
as Noto Sans or DejaVu Sans, plus `ccid` for USB readers and NSS's `modutil` for
the buttons that set up browsers.

```sh
cargo build
./target/debug/card-bridge
```

On Windows it needs only Rust and the Visual Studio C++ build tools. To put the
PKCS#11 module inside the program, as the released `Licna.exe` has it, build
`card-bridge-pkcs11` first, set `LICNA_MODULE` to the full path of its `.dll`,
and build `card-bridge` with `--features one-file`.

Files and folders still use the project's first name, `card-bridge`.

With a PDF's name after it, the program opens that document for signing.

## Test

```sh
cargo test --workspace
```

Tests only use a made-up practice card and never reach a real one. The browser
tests need NSS's `modutil`.

## The trusted list

Signatures are checked against the ministry's list of qualified issuers, which
is built into the program (`documents/trust/rs.json`). A new list comes out at
least every six months. To update it:

```sh
curl -fLO https://www.mit.gov.rs/TrustedList/TSL-RS.xml
python3 -I scripts/update-trusted-list.py TSL-RS.xml
```

The script refuses a list whose signature is wrong and prints who signed it. Compare
that with the fingerprints named in the script before keeping the result.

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
PINs, making or deleting keys, signing documents, and everything on Windows have
not been tried with a real card.

Signed documents follow PAdES level B-B: they carry the signing certificate, but
no timestamp from a trusted service and no proof that the certificate wasn't
revoked. PDFs with a password or restrictions can't be signed.

Checking has been compared with `pdfsig` and OpenSSL on the test documents of the
European Commission's DSS project, but not on a document signed with a real
Serbian ID card. Signatures by issuers outside Serbia are shown as not
confirmed. The result is for information, and is not an official validation.

## Warranty disclaimer

Lična is provided *as is*, without warranty of any kind. You use it at your own
risk: a mistake in it could lock or damage your card.

## License

[MIT](LICENSE). The window is made with
[limitless-ui](https://github.com/LimitlessSoft/limitless-ui), which is free in
open source projects like this one, under
[its own license](https://github.com/LimitlessSoft/limitless-ui/blob/master/LICENSE.md).
The fonts in `documents/fonts/` are under the [SIL Open Font License](documents/fonts/OFL.txt).
