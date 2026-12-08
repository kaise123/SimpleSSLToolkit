# Simple SSL Toolkit

A simple Windows app for everyday certificate and key work, with nothing to install. Every screen and option is explained inside the app, so you should not need to look anything up.

**Status:** early preview (0.1.0). The parts listed under "What works" are usable. Self-signed certificates, your own Certificate Authority and the Windows certificate store are not built yet; their screens say so.

## Download

Get a zip from the [Releases](../../releases) page and unzip it anywhere.

| Download | Size | Needs |
|---|---|---|
| `SimpleSSLToolkit-<version>-win-x64-portable.zip` | about 45 MB | Nothing. This is the one most people want. |
| `SimpleSSLToolkit-<version>-win-x64-needs-dotnet.zip` | about 15 MB | The [.NET 10 Desktop or base runtime](https://dotnet.microsoft.com/download/dotnet/10.0) installed. Windows Update then keeps the .NET part patched. |

Run `SimpleSSLToolkit.exe`. The app is not code-signed, so Windows SmartScreen may warn the first time; choose "More info", then "Run anyway".

## What works

- **Request a certificate:** create a request (CSR) and its private key with only the essential fields; the rest is in an optional Advanced window.
- **Pending requests:** drop in the certificate your provider sent back and it is matched to its key and completed.
- **My certificates:** a library of your certificates with expiry warnings, export and delete.
- **Convert:** open any certificate or key file (choose, drop or paste). The app works out what it is and offers the formats it can become, with a guide to which products use which:
  - certificates: PEM, DER, PFX/P12 (modern or old-style protection), P7B
  - private keys: PKCS#8, traditional RSA/EC, OpenSSH, PuTTY PPK (versions 2 and 3), with or without a password
  - SSH public keys (`.pub`)
  - reads old OpenSSL password-protected keys and Ed25519 keys
- **Help:** a searchable list of every screen, option and format.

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
- Settings can check GitHub for a newer toolkit. The toolkit only goes online when one of the update buttons is pressed.

## Build

Requires the .NET 10 SDK on Windows.

```powershell
.\build.ps1
```

This runs the tests and then writes to `publish\`:

- `portable\SimpleSSLToolkit.exe`: self-contained
- `runtime\SimpleSSLToolkit.exe`: needs the .NET runtime
- `release\*.zip`: the two downloads, each with this readme and the third-party notices

To run from source: `dotnet run --project src/SimpleSSLToolkit.App`.

### Layout

- `src/SimpleSSLToolkit.Core`: all certificate and key logic, and the help text (`Help/help.json`). No UI.
- `src/SimpleSSLToolkit.App`: the Avalonia user interface.
- `src/SimpleSSLToolkit.Windows`: Windows certificate store and key storage, behind the `ICertificateStore` interface in Core.
- `tests/SimpleSSLToolkit.Tests`: tests, including key files made by ssh-keygen and OpenSSL under `Fixtures/` (throwaway test keys, password `s3cret!`).

### Rules the tests enforce

- Every screen has a header and every input sits in a `Field` with an "i" button; every help ID used has an entry in `help.json`. Adding an option without help text fails the build.
- All use of BouncyCastle goes through `Formats/BouncyCastleBridge.cs`, so the replaceable library has one small surface.

### Making a release

1. Set `<Version>` in `src/SimpleSSLToolkit.App/SimpleSSLToolkit.App.csproj` and update the status line above.
2. Run `.\build.ps1`. It refuses to publish if a test fails.
3. Start `publish\portable\SimpleSSLToolkit.exe` once and try the changed screens.
4. Commit, push, then create the release with the zips:

```powershell
gh release create v0.1.0 (Get-ChildItem publish\release\*.zip) --title "Simple SSL Toolkit 0.1.0" --notes-file notes.md --prerelease
```

Drop `--prerelease` once the planned features are complete.

## Plan

[PLAN.md](PLAN.md) has the full design and what is left. Third-party components are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). No licence has been chosen for the toolkit itself yet.
