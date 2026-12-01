# open-gancho

Sign files (PDF first) with the Uruguayan electronic ID card (*cédula de identidad electrónica*), from the command line and a desktop app.

## How the cédula signs

- The chip is a Thales/Gemalto IAS-ECC applet with one **RSA-2048** signing key protected by the user **PIN** (4–8 digits; wrong attempts count down and can block the card).
- Its certificate is issued by **AC Ministerio del Interior**, chained to **AC Raíz Nacional de Uruguay** (AGESIC/UCE).
- By default `gancho` talks to the card **directly** over the operating system's smart-card service (PC/SC), sending the documented IAS-ECC commands (`SELECT → VERIFY → MSE:SET DST → PSO:HASH → PSO:CDS`). No vendor driver is needed: PC/SC is built into macOS and Windows, and on Linux it is the `pcscd` package.
- Alternatively it can go through a **PKCS#11** module: the official Thales *Classic Client* (`libgclib`, from gub.uy) or OpenSC's new `cedulauy` driver (`--backend pkcs11` or `--module PATH`).
- The card signs SHA-256 digests with PKCS#1 v1.5 padding.
- Before sending a PIN, `gancho` reads the retry counter (this costs no try) and refuses to use the last remaining try.

The command sequence follows AGESIC's technical documentation as written up in [firmauy's card protocol notes](https://github.com/carlosplanchon/firmauy/blob/main/docs/card-protocol.md).

## Layout

| Crate | Role |
|---|---|
| `gancho-core` | `Signer` trait, detached CMS (CAdES) signatures for any file, PAdES-B-B PDF signing and verification, CA path building. Has no card dependency, so it is tested with software keys. |
| `gancho-card` | Card access. `native`: direct PC/SC (`pcsc` crate), tested against a simulated card. `pkcs11`: through an installed module (`cryptoki`). Both implement `Signer`. |
| `gancho-cli` | The `gancho` binary. |
| `gancho-desktop` | Tauri 2 window (plain HTML in `ui/`, logic in Rust): card status, sign with PIN, verify. |

## Download

Installers for the desktop app (macOS `.dmg`, Windows `.msi`/`-setup.exe`, Linux `.deb`/`.rpm`/`.AppImage`) and the `gancho` command-line binaries are attached to each [GitHub Release](https://github.com/thistinct/gancho/releases). On Linux, also install `pcscd` (the `.deb` and `.rpm` pull it in).

To cut a release, set the same version in `crates/gancho-desktop/tauri.conf.json` and `crates/gancho-cli/Cargo.toml`, then push a tag `vX.Y.Z`. The `Release` workflow builds everything and attaches it to a draft release to publish by hand. Signing and notarization are optional; the secrets are listed at the top of `.github/workflows/release.yml`.

The desktop app updates itself from the latest published release: at startup it offers the new version, then downloads it, checks its signature and restarts. This needs an updater key pair (`tauri signer generate -w ~/.tauri/gancho.key`): the private key and its password go in the `TAURI_SIGNING_PRIVATE_KEY` and `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` secrets, the public key in the `TAURI_UPDATER_PUBKEY` repository variable. Without them releases build as before, with no auto-update. Local builds never check for updates.

## Try it

Install Rust (<https://rustup.rs>), plug in the reader, insert the cédula, then:

```sh
cargo run -p gancho -- devices     # readers and whether a card is inserted
cargo run -p gancho -- certs       # the signing certificate (no PIN needed)
cargo run -p gancho -- self-test   # asks for the PIN, signs a test message, verifies it
cargo run -p gancho -- sign samples/ejemplo.pdf   # writes samples/ejemplo-firmado.pdf
```

Several files sign with a single PIN entry: `gancho sign a.pdf b.pdf contrato.docx` signs each one next to its original, or into `--output-dir DIR`. Every path is checked before the PIN is asked for; a file that can't be signed is reported and the rest carry on, while a card, PIN, timestamp server or revocation check error stops the batch. In a mixed batch the PDF-only options apply to the PDFs.

`sign` also takes `-o OUT.pdf` (single file), `--reason "Conformidad"` and `--location "Montevideo"`. The issuing CA certificates are embedded so readers can connect the signer to the national root.

Add `--visible` for a signature box with your name and the date (bottom-left of the last page; `--page N` and `--rect x1,y1,x2,y2` in points move it).

**Signing time.** `--time local` (the default) records this computer's clock; verifiers show it as the time the signer claims. `--time tsa` has a timestamp server certify it instead (PAdES-B-T, needs internet); it uses `http://timestamp.digicert.com` unless `--tsa URL` names another (`--tsa` alone implies `--time tsa`).

**Long-term validity** (optional). `--lt` stores the certificates and their revocation status (an OCSP answer, or the CA's CRL) in the PDF's Document Security Store, so the signature can still be checked after the certificate expires and the CA stops answering for it (PAdES-B-LT together with `--time tsa`). The status of your own certificate is fetched before the card signs: if it is revoked, or the CA cannot be reached, nothing is signed. `gancho ltv FILE.pdf` adds the same data later to a PDF that is already signed, for every signature in it.

**Several signers.** Signing an already signed PDF adds another signature in an incremental update and keeps the earlier ones valid; each signer can choose `--lt` independently. A PDF certified by its author with "no changes allowed" is refused.

Any other kind of file (Word, Excel, images, ZIPs…) gets a detached signature in a separate `.p7s` file next to it, leaving the original untouched (CAdES-B-B, or B-T with `--time tsa`). `--detached` does the same for a PDF.

```sh
cargo run -p gancho -- sign contrato.docx   # writes contrato.docx.p7s
```

```sh
cargo run -p gancho -- verify samples/ejemplo-firmado.pdf   # no card needed
```

`verify` lists every signature in a PDF, oldest first, and checks each one's integrity, that whatever was added after it is only further signatures and validation data (new page content or a changed annotation fails it), the certificate path up to AC Raíz Nacional, the certificate dates at the signing time, any timestamp, and revocation against the data stored in the PDF (it fetches nothing; a revocation after a certified timestamp does not invalidate the signature). It also takes a `.p7s` (or the signed file, when its `.p7s` is next to it; `--data FILE` names the signed file otherwise); revocation is not checked for those. Both commands take `--ca FILE` (DER or PEM, repeatable) for extra CA certificates; a self-signed one passed to `verify` is trusted as a root.

### Desktop app

```sh
cargo run -p gancho-desktop
```

It shows the cédula's holder, validity and PIN tries; signs one or more files with a single PIN entry, next to each original or into a chosen folder: PDFs (reason, location, visible box optional; the time from the computer's clock or a timestamp server; long-term validity optional) as `-firmado.pdf`, with a page preview where you pick the page and drag or resize the visible box (drawn with pdf.js, vendored in `ui/vendor/pdfjs`, Apache-2.0); signs any other file into a `.p7s` next to it; and verifies signed PDFs and `.p7s` signatures. In a batch the visible box goes in the same spot on every PDF (on each one's last page unless you pick another). Files can be dropped onto the window (on Firmar they join the list to sign, on Verificar the file is checked). The installers register Gancho for PDFs, so "Open with › Gancho" in Finder, Explorer or the Linux file manager (or dropping a PDF on the Dock icon) adds it to the signing list; a second launch hands its files to the window that's already open. Gancho registers as an alternative PDF app and doesn't take over as the default viewer. macOS and Windows need nothing extra; Linux also needs `libwebkit2gtk-4.1-dev`. `cargo install tauri-cli` then `cargo tauri build` in `crates/gancho-desktop` makes an installable `.app`/`.dmg`.

On Linux, also install `pcscd` and the headers (`libpcsclite-dev` on Debian/Ubuntu).

To use a PKCS#11 driver instead, add `--backend pkcs11` (optionally with `--module PATH` or `GANCHO_PKCS11_MODULE`). Without a card, SoftHSM2 works as a stand-in there (`--module /usr/lib/softhsm/libsofthsm2.so`).

## Roadmap

1. **Card access** (done): `devices`, `certs`, `self-test`, directly or via PKCS#11.
2. **PDF signing, PAdES-B-B** (done): `sign`. Incremental update with a signature field, `/ByteRange` placeholder, `/SubFilter /ETSI.CAdES.detached`; detached CMS SignedData with `contentType`, `messageDigest` and `signingCertificateV2` signed attributes (`cms`, `x509-cert`, `lopdf`).
3. **Verification** (done): `verify`. Checks the CMS signature, the byte range, and the chain against the bundled ACRN and Ministerio del Interior CA certificates.
4. **Timestamps** (done): `sign --time tsa` (PAdES-B-T). **Long-term validation** (done): `sign --lt`, `ltv` (DSS with certificates, OCSP and CRLs; PAdES-B-LT). Archive timestamps (B-LTA) are not done.
5. **Visible signature** (done): `sign --visible`.
6. **Desktop app** (done, Tauri 2): pick file, show certificate, enter PIN, sign, verify.
7. **Packaging** (done): release builds per OS from CI.
8. **Any file type** (done): detached CAdES `.p7s` signatures, signed and verified by the CLI and the app; interoperable with `openssl cms`.
