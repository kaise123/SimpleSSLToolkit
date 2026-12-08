# Simple SSL Toolkit

A simple app for everyday certificate and key work on Windows and Linux, with nothing to install. Every screen and option is explained inside the app, so you should not need to look anything up.

**Status:** version 1.4.0. Everything in the [plan](PLAN.md) is built. Runs on Windows x64 and on Linux x64 and ARM64; the program is not code-signed.

## Download

Get a download from the [Releases](../../releases) page and unpack it anywhere you can write to.

| Download | Size | Needs |
|---|---|---|
| `SimpleSSLToolkit-<version>-win-x64-portable.zip` | about 45 MB | Nothing. This is the one most Windows users want. |
| `SimpleSSLToolkit-<version>-win-x64-needs-dotnet.zip` | about 15 MB | The [.NET 10 Desktop or base runtime](https://dotnet.microsoft.com/download/dotnet/10.0) installed. Windows Update then keeps the .NET part patched. |
| `SimpleSSLToolkit-<version>-linux-x64-portable.tar.gz` | about 43 MB | Nothing but a desktop. This is the one most Linux users want. |
| `SimpleSSLToolkit-<version>-linux-x64-needs-dotnet.tar.gz` | about 13 MB | The .NET 10 runtime from your distribution or from Microsoft. |
| `SimpleSSLToolkit-<version>-linux-arm64-…` | similar | The same two choices for 64-bit ARM (Raspberry Pi 4 and later, ARM servers and laptops). |

**Windows:** run `SimpleSSLToolkit.exe`. The app is not code-signed, so Windows SmartScreen may warn the first time; choose "More info", then "Run anyway".

**Linux:**

```sh
tar -xzf SimpleSSLToolkit-*-linux-x64-portable.tar.gz
./SimpleSSLToolkit/SimpleSSLToolkit
```

It needs a graphical desktop (X11, or Wayland through XWayland, which every mainstream desktop provides) with the usual `libX11`, `libICE`, `libSM` and `fontconfig` libraries. On Linux:

- the "Windows certificate store" screen and the choice to let Windows hold a key are left out; everything else works the same
- the `Data` folder and every private key file the toolkit saves are readable by you alone (mode 700 and 600), which is also what `ssh` insists on
- the public-authority check on exports uses the system's trusted roots (the `ca-certificates` package)
- the replaceable key-format library cannot be updated from inside the app, because the publisher's signature on the download can only be checked on Windows; a new toolkit release brings the new library instead

## What it does

- **Request a certificate:** create a request (CSR) and its private key with only the essential fields; the rest is in an optional Advanced window. The key can be kept in the toolkit or held by Windows.
- **Pending requests:** drop in the certificate your provider sent back and it is matched to its key and completed. Intermediate certificates sent separately (the "CA bundle") can be pasted into a box, chosen as a file or dropped together with the certificate. If Windows holds the key, the certificate is installed straight into the Windows Personal store.
- **My certificates:** a library of your certificates with expiry warnings, export, install in Windows and delete. It shows the intermediate certificates kept with each one and warns when one is missing.
- **Convert:** open any certificate or key file (choose, drop or paste). The app works out what it is and offers the formats it can become, with a guide to which products use which:
  - certificates: PEM, DER, PFX/P12 (modern or old-style protection), P7B
  - private keys: PKCS#8, traditional RSA/EC, OpenSSH, PuTTY PPK (versions 2 and 3), with or without a password
  - SSH public keys (`.pub`)
  - reads old OpenSSL password-protected keys and Ed25519 keys
  - joins a certificate and its key from two separate files (for example `.crt` and `.key` into a PFX), checking that they belong together
  - **quick exports** that write the set of files one kind of server wants and show the configuration lines to use: Windows / IIS (one PFX), Apache (certificate, key, chain), Nginx (full chain, key), HAProxy (one PEM)
  - **missing intermediates put right on the spot:** wherever one is missing (the export warning, My certificates), paste or choose the provider's file, or press "Find automatically": the toolkit looks among the certificates it and the system already hold, then downloads the issuer from the address written inside the certificate. Anything added is accepted only if it really signed the certificate below it
  - **checks before saving:** warns when the intermediate certificate is missing, when a root certificate is included that should not be, when unrelated certificates are in the file, when a certificate has expired and when the key does not match
- **Name, names covered and expiry first:** wherever a certificate is shown, its Common Name, its Subject Alternative Names and its expiry date are large and bold, with the time left.
- **Self-signed certificate:** one short form; everything else is optional.
- **Certificate Authority:** create your own root or intermediate authority, issue certificates from it, or sign a request (CSR) made elsewhere.
- **Check a server:** connect to a website or any other TLS service, by name or IP address and on any port, and see whether its certificate is installed correctly. It reads the certificate and the chain exactly as the server sends them, tests which protocol versions (SSL 2.0 to TLS 1.3) and cipher suites the server accepts, and gives a grade from A+ to F in the style of the public server tests, or T when the certificate is not trusted. Every finding is explained with what to change. Services that only start TLS when asked are supported: SMTP, IMAP, POP3, FTP, LDAP, PostgreSQL and Remote Desktop. A separate "server name" allows checking by IP address or behind a load balancer; the complete cipher list is optional; the report can be copied or saved, and the server's certificates opened in Convert.
- **Windows certificate store:** browse and search the stores of your user account and of the computer, install a certificate from the toolkit (optionally with a key that cannot be exported again), copy one out into the toolkit, or remove one. Changing the computer's stores needs "Run as administrator".
- **Settings:** light or dark theme, the standard key type, sizes, hash and validity periods, and the update buttons described below.
- **Help:** a searchable list of every screen, option and format. Every option also has an "i" button beside it.

## Where your files are kept

The app keeps everything in a `Data` folder next to the exe, so the whole folder can be copied to another machine. If that location is read-only, `%LOCALAPPDATA%\SimpleSSLToolkit` is used instead. Settings shows which.

**Private keys in the data folder are not encrypted.** This is deliberate: the toolkit is meant for a trusted admin machine, not as the final home of a deployed certificate. Treat the folder like a folder of passwords.

- `Data\pending\` and `Data\certificates\`: one dated folder per item, holding ordinary PEM files.
- `Data\defaults.json`: default key type and size, hash, validity periods and minimum strengths. Change them in Settings or in a text editor; invalid values are ignored with a warning in the app.
- `Data\settings.json`: theme.

## Staying up to date without a new build

- Certificates are handled by Windows itself, which Windows Update patches.
- SSH, PuTTY, Ed25519 and old OpenSSL key formats use the [BouncyCastle](https://www.bouncycastle.org/csharp/) library, built into the exe. Settings has an "Update the key format library" button that downloads the newest compatible release from NuGet, checks the publisher's digital signature, tests it and installs it to `Data\lib\`; "Go back to the built-in copy" undoes it. You can also put the official `BouncyCastle.Cryptography.dll` (the `net6.0` build from the NuGet package) there by hand. A replacement is used only if it is signed by its publisher, not older than the built-in copy and from the same major version. Settings shows which copy is in use, and why a replacement was refused.
- The "needs .NET" download uses the installed .NET runtime, including newer versions.
- Security-relevant defaults live in `Data\defaults.json` and can be raised from Settings.
- Settings can check GitHub for a newer toolkit. Apart from "Find automatically" for a missing intermediate and "Check a server", which talks only to the server you name, the toolkit only goes online when one of the update buttons is pressed.

## Build

Requires the .NET 10 SDK and PowerShell 7, on Windows or Linux. Either can build for both.

```powershell
.\build.ps1
```

This runs the tests and then writes to `publish/`, for each of `win-x64`, `linux-x64` and `linux-arm64` (choose with `-Runtime`):

- `<runtime>/portable/`: self-contained program
- `<runtime>/runtime/`: needs the .NET runtime
- `release/`: the downloads (`.zip` for Windows, `.tar.gz` for Linux so the program stays marked as runnable), each with this readme and the third-party notices

Every push is also built and tested on Windows and on Linux x64 and ARM64 by GitHub Actions (`.github/workflows/build.yml`), which starts the packaged Linux program on a virtual screen to check that it opens.

To run from source: `dotnet run --project src/SimpleSSLToolkit.App`.

### Layout

- `src/SimpleSSLToolkit.Core`: all certificate and key logic, and the help text (`Help/help.json`). No UI.
- `src/SimpleSSLToolkit.App`: the Avalonia user interface.
- `src/SimpleSSLToolkit.Windows`: Windows certificate store and key storage, behind the `ICertificateStore` interface in Core.
- `tests/SimpleSSLToolkit.Tests`: tests, including key files made by ssh-keygen and OpenSSL under `Fixtures/` (throwaway test keys, password `s3cret!`). A few tests install throwaway certificates in the current user's Windows store and remove them again; none touch the trusted root store.
- `tools/make-icon.ps1`: draws `Assets/app.ico`.

### Rules the tests enforce

- Every screen has a header and every input sits in a `Field` with an "i" button; every help ID used has an entry in `help.json`. Adding an option without help text fails the build.
- All use of BouncyCastle goes through `Formats/BouncyCastleBridge.cs`, so the replaceable library has one small surface. `SelfTests.cs` checks that surface against published test vectors; `SimpleSSLToolkit --selftest <folder> <version>` runs it against a library in a folder and exits with 0 on success.
- Tests never use the internet: downloads go through `IWebFetcher`. The app itself goes online only when a button is pressed: the two update checks in Settings, "Find automatically" for a missing intermediate, and "Check server". The server checker is tested against a TLS server the tests start on the local machine; on Windows that server's throwaway intermediate certificate is placed in the Intermediate store while a test runs and removed afterwards.

### Making a release

1. Set `<Version>` in `src/SimpleSSLToolkit.App/SimpleSSLToolkit.App.csproj` and update the status line above. "Check for a newer toolkit" compares this version with the tag of the latest GitHub release, so tag releases as `v` plus the version.
2. Run `.\build.ps1`. It refuses to publish if a test fails.
3. Start `publish\win-x64\portable\SimpleSSLToolkit.exe` once and try the changed screens, and check that the GitHub Actions run for the commit is green (it is the only place the Linux builds are run).
4. Commit, push, then create the release with the downloads:

```powershell
gh release create v1.2.0 (Get-ChildItem publish\release\*) --title "Simple SSL Toolkit 1.2.0" --notes-file notes.md
```

Add `--prerelease` for a preview; the in-app update check ignores pre-releases. If GitHub cannot be reached the check says so and points to the downloads page instead.

## Plan

[PLAN.md](PLAN.md) has the full design and the order it was built in. Possible next steps: a Linux build, code signing, and a licence. Third-party components are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). No licence has been chosen for the toolkit itself yet.
