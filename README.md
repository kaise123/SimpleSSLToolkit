# Simple SSL Toolkit

A simple Windows app for everyday certificate work, with nothing to install.

**Status:** early development. The app shell, settings and in-app help are built; the certificate features are not yet.

## Planned features

- Create certificate requests (CSRs) and complete them when the certificate arrives
- Import, export and convert certificates and keys between formats
- Create self-signed certificates and your own Certificate Authority
- Read from and write to the Windows certificate store
- Every screen and option explained inside the app

See [PLAN.md](PLAN.md) for the full plan.

## Build

Requires the .NET 10 SDK.

```powershell
.\build.ps1
```

This runs the tests and writes two versions to `publish\`:

- `portable\SimpleSSLToolkit.exe`: self-contained, runs anywhere
- `runtime\SimpleSSLToolkit.exe`: smaller, needs the .NET runtime installed
