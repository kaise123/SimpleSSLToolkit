# Simple SSL Toolkit

A simple Windows app for everyday certificate work, with nothing to install.

**Status:** early development. You can create certificate requests, complete them when the certificate arrives, keep certificates in the built-in library, and convert between PEM, DER, PFX and P7B. Self-signed certificates, your own Certificate Authority, SSH key formats and the Windows store are still to come.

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
