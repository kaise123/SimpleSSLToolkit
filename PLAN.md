# SimpleSSLToolkit: implementation plan

A simple, self-contained GUI for everyday certificate work, first for Windows and since 1.2.0 for Linux too.

## Decisions

- **Stack:** C# on .NET 10 (LTS) with Avalonia (MVVM), so the same UI can run on Linux later.
- **Packaging:** two downloads built from the same code.
  - **Portable (primary):** one self-contained `.exe`, no install, no admin rights.
  - **Runtime-dependent (optional):** a much smaller `.exe` that uses the installed .NET runtime and rolls forward to newer versions, so Microsoft Update keeps the .NET layer patched.
- **No OpenSSL.** Cryptographic primitives come from Windows (CNG / crypt32) through .NET, and are patched by Windows Update. BouncyCastle covers the extra formats.
- **Storage:** a `Data` folder beside the exe (fallback `%LOCALAPPDATA%\SimpleSSLToolkit` if not writable). Each pending request and each certificate is its own dated folder of plain PEM files (`pending\<id>\`, `certificates\<id>\`); there is no separate index to fall out of step. Unencrypted by design: the tool is for trusted machines.
- **Per-request choice:** app library, or the Windows certificate store (Current User / Local Machine) on Windows.
- **Platform split:** all Windows-only code sits behind one interface; a Linux build hides the store options.

## Staying safe without rebuilds

1. **Replaceable BouncyCastle.** A copy is bundled in the exe. On start the app looks in `Data\lib` for a newer one and loads that instead. An "Update the key format library" button downloads the latest release from NuGet (fixed source), verifies the publisher's digital signature on the library, runs the app's built-in self-tests against it, and keeps it only if they pass. A "Revert to bundled" button undoes it. Updates are limited to the compatible version line.
2. **Editable defaults.** `Data\defaults.json` holds key types and sizes, hash algorithms, validity periods, minimum accepted strengths and the update URLs. Editable in a text editor and from the Settings screen. Invalid values fall back to the built-in ones with a visible warning.
3. **Runtime-dependent build** (see Packaging).
4. **"Check for updates"** button linking to the latest app release.

## Screens

Home is task-led ("What do you want to do?"), with a sidebar for the same items. Both are grouped: Create, Convert and store, Check.

| Screen | What it does | Shown by default | Behind "Advanced" |
|---|---|---|---|
| Request a certificate | Creates a CSR and its key | Domain name, extra names (SANs), organisation, country, where to store | Key type and size, hash, other subject fields, key usages |
| Pending requests | Lists open CSRs; drop the issued certificate on one to complete it | Copy / save CSR, complete, delete | Attach intermediates manually |
| My certificates | Library with expiry warnings | View, export, delete, import | Raw extension details |
| Convert | Drop any file; the app identifies it and offers target formats | Target format, password if needed | Legacy encryption, key encoding |
| Self-signed certificate | One-form creation | Name, extra names, validity | Key type, usages, extensions |
| Certificate Authority | Create a CA, then sign certificates or CSRs with it | CA name, validity; then the short self-signed form | Path length, intermediates, serial numbers |
| Check a server | Connects to a server, reads its certificate and chain, tests protocol versions and ciphers, and grades the installation | Name or IP address, port, recent servers | Service (STARTTLS kinds), server name (SNI), full cipher list, counting your own authorities as trusted; revocation on a button |
| Watch list | Looks at the certificates of a list of servers together, soonest to expire first | Name or IP address, port | |
| Windows store | Browse, import to and export from Windows stores | Store picker, search | Local Machine store (needs elevation) |
| Settings | Defaults, storage location, theme, crypto library and app updates | | |
| Help | Searchable index of every feature and term | | |

## In-app documentation (a hard requirement)

Nobody should need to leave the app to understand a field or a feature.

- **Every setting and option** has an "i" button and a hover popup with: what it does, when to change it, and the recommended value. This includes everything in Advanced dialogs and Settings.
- **Every screen** has a short header explaining what the feature is for, when you would use it, and what you get at the end.
- **Plain-language labels** with the technical term in brackets, e.g. "Domain name (Common Name)".
- **Format guide** on the Convert screen: what PEM, DER, PFX/P12, P7B, OpenSSH and PPK are, how they differ, and which products expect each.
- **Help screen** collects all of the above into one searchable glossary; each "i" popup links to its entry.
- **Results explain themselves:** after each task, a summary says what was created, where it is, and what to do next (e.g. "Send this CSR to your certificate provider").
- **Errors are plain language** with the likely cause and the fix.

How it is enforced:

- All help text lives in one resource file keyed by control ID, not scattered through the UI code.
- A shared `HelpTip` control renders the "i" button and hover popup consistently; it is keyboard and screen-reader reachable.
- A unit test fails the build if any input control, setting or screen has no help entry.

## Formats

- **Certificates:** PEM, DER, PFX/P12, P7B.
- **Keys:** PKCS#1 and PKCS#8 (encrypted or not), OpenSSH, PuTTY PPK v2 and v3.
- **Legacy option:** older PFX encryption (3DES / SHA-1) for devices that reject modern files.

## Defaults

RSA 2048 (ECDSA P-256 optional), SHA-256, domain name copied into the SANs automatically, self-signed validity 1 year, CA validity 10 years. Completing a request checks the issued certificate matches the pending key and builds the chain.

## Project layout

- `src/SimpleSSLToolkit.Core`: all certificate logic, no UI.
- `src/SimpleSSLToolkit.App`: Avalonia UI.
- `src/SimpleSSLToolkit.Windows`: certificate store integration.
- `tests/SimpleSSLToolkit.Tests`: round-trip tests for every format and flow, plus the help-coverage test.

## Build order

Each milestone ended with a runnable exe. Milestones 1 to 4 were released as preview 0.1.0; all nine are complete in 1.0.0.

1. **Skeleton (done):** solution, app shell and navigation, `HelpTip` control and help resource file, single-file publish.
2. **Core engine (done):** key generation, CSR, self-signed, CA signing, `defaults.json`, tests.
3. **Library and pending requests (done):** storage, the CSR form, completing a request.
4. **Convert and inspect (done):** format detection, conversions, format guide. Covers PEM, DER, PFX (modern and legacy), P7B, PKCS#8 and traditional keys, OpenSSH and PuTTY PPK keys (versions 2 and 3, RSA, ECDSA and Ed25519, with or without a password), SSH public keys, and old OpenSSL-encrypted PEM keys. BouncyCastle is carried inside the exe and a newer genuine copy in `Data\lib` is loaded instead, and Settings shows which copy is in use; the update button, signature check and self-tests come with milestone 7.
5. **Self-signed and CA screens (done):** self-signed certificates, root and intermediate authorities, issuing a certificate and signing a request (CSR) from an authority.
6. **Windows store (done):** browse and search the user and computer stores, install from My certificates (optionally with a non-exportable key), copy out into My certificates, remove, and a per-request choice to have Windows hold the private key so the finished certificate lands in the Personal store. All of it sits behind `ICertificateStore`, so other systems simply hide it.
7. **Settings and updates (done):** the standard choices in `defaults.json` are editable in Settings and take effect at once; "Update the key format library" fetches the newest same-major BouncyCastle from NuGet (fixed address), requires the publisher's Authenticode signature, the identity and version checks, and the self-tests run in a second copy of the toolkit (`--selftest`), then installs it to `Data\lib`; "Go back to the built-in copy" removes it; "Check for a newer toolkit" asks GitHub for the latest release and links to the downloads page. The signature is also checked each time a replacement is loaded.
8. **Help and polish (done):** the toolkit's own icon (drawn by `tools\make-icon.ps1`), joining a certificate and its key from two separate files in Convert with a key-match check, and removal of the placeholder screen. The Help screen, search and the help-coverage test cover every screen and option.
9. **Release (done):** version 1.0.0. `build.ps1` produces both downloads as zips; the steps are in the README.

Added after 1.0.0: Linux builds (1.2.0), adding and finding intermediate certificates (1.3.0), and the server checker (1.4.0). The checker writes its own TLS "hello" messages (`Core/Checker/TlsWire.cs`) so that it can ask about protocol versions and ciphers this computer would itself refuse; it never completes those handshakes. It does not test for specific vulnerabilities (Heartbleed, ROBOT and the like).

1.5.0 added to the checker: trust through the authorities kept in My certificates, comparing a server with a certificate from My certificates, looking at every address behind a name, revocation asked only on a button (`RevocationCheck.cs`, through the system's own chain engine), recent servers, the watch list (`ServerList.cs`, `Data\servers.json`), and a command-line mode (`CommandLine.cs`: `check` and `watch`, with exit codes) so that a scheduled task can do the watching; the toolkit itself never runs in the background. A dead address is now reported after about 7 seconds instead of 20. Releases are built and published by GitHub Actions when a version tag is pushed. 1.5.1 added Veeam Cloud Connect gateways (port 6180) to the services the checker can bring to TLS (`StartTls.cs`).

## Not done

Code signing of the exe (it needs a paid certificate), a published winget package (the manifest is generated by `tools/make-winget-manifest.ps1`, but it needs a licence to be named), other languages, Windows on ARM64, and choosing a licence.

## Assumptions

Light and dark theme following Windows, English only, x64 only for the first release, no licence chosen yet, exe not code-signed.
