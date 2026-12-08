# Writes the three files the Windows Package Manager (winget) needs to offer a published release,
# so that people can install with:  winget install kaise123.SimpleSSLToolkit
# A program installed that way is fetched by winget itself, which avoids the SmartScreen prompt
# that an unsigned download from a browser gets.
#
#   ./tools/make-winget-manifest.ps1 -License MIT
#
# It reads the version from the project, downloads that release's Windows portable zip from GitHub to
# take its SHA-256, and writes the manifest under publish/winget/. Nothing is sent anywhere: to publish,
# the folder is offered to https://github.com/microsoft/winget-pkgs as a pull request (see README.md).
param(
    # The licence the toolkit is offered under, e.g. MIT. winget does not accept a package without one.
    [Parameter(Mandatory)][string]$License,
    [string]$Version,
    [string]$Repository = 'kaise123/SimpleSSLToolkit',
    [string]$Identifier = 'kaise123.SimpleSSLToolkit',
    [string]$Publisher = 'kaise123',
    # Use a zip already on this computer instead of downloading it. It must be the published file, byte for byte.
    [string]$ZipPath
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
if (-not $Version) {
    [xml]$app = Get-Content (Join-Path $root 'src/SimpleSSLToolkit.App/SimpleSSLToolkit.App.csproj')
    $Version = @($app.Project.PropertyGroup.Version | Where-Object { $_ })[0]
}

$file = "SimpleSSLToolkit-$Version-win-x64-portable.zip"
$url = "https://github.com/$Repository/releases/download/v$Version/$file"
if ($ZipPath) {
    $zip = (Resolve-Path $ZipPath).Path
}
else {
    $zip = Join-Path ([IO.Path]::GetTempPath()) $file
    Write-Host "Downloading $url"
    Invoke-WebRequest $url -OutFile $zip
}
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash

$folder = Join-Path $root "publish/winget/$Identifier/$Version"
Remove-Item $folder -Recurse -Force -ErrorAction SilentlyContinue
New-Item $folder -ItemType Directory -Force | Out-Null
$schema = '1.10.0'
function Save([string]$Name, [string]$Kind, [string]$Text) {
    $head = "# yaml-language-server: `$schema=https://aka.ms/winget-manifest.$Kind.$schema.schema.json`n"
    [IO.File]::WriteAllText((Join-Path $folder $Name), ($head + $Text).Replace("`r`n", "`n"))
}

Save "$Identifier.yaml" 'version' @"
PackageIdentifier: $Identifier
PackageVersion: $Version
DefaultLocale: en-US
ManifestType: version
ManifestVersion: $schema
"@

# The zip holds one program that needs no installing: winget unpacks it and puts "SimpleSSLToolkit" on the PATH.
Save "$Identifier.installer.yaml" 'installer' @"
PackageIdentifier: $Identifier
PackageVersion: $Version
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
- RelativeFilePath: SimpleSSLToolkit.exe
  PortableCommandAlias: SimpleSSLToolkit
Installers:
- Architecture: x64
  InstallerUrl: $url
  InstallerSha256: $hash
ManifestType: installer
ManifestVersion: $schema
"@

Save "$Identifier.locale.en-US.yaml" 'defaultLocale' @"
PackageIdentifier: $Identifier
PackageVersion: $Version
PackageLocale: en-US
Publisher: $Publisher
PublisherUrl: https://github.com/$Publisher
PublisherSupportUrl: https://github.com/$Repository/issues
PackageName: Simple SSL Toolkit
PackageUrl: https://github.com/$Repository
License: $License
ShortDescription: A simple app for everyday certificate work - requests, self-signed certificates, your own authority, converting, and checking servers.
Description: |-
  Create certificate requests, self-signed certificates and your own certificate authority; keep
  certificates and keys together; convert between PEM, DER, PFX and other formats; and check the
  certificate and TLS settings of any server. Every option is explained in the program itself.
  It works offline and only goes online when you press a button that says so.
Tags:
- certificate
- csr
- pfx
- ssl
- tls
- x509
ReleaseNotesUrl: https://github.com/$Repository/releases/tag/v$Version
ManifestType: defaultLocale
ManifestVersion: $schema
"@

Write-Host "Written to $folder"
Get-ChildItem $folder | Select-Object Name, Length
Write-Host "Check it with:  winget validate --manifest `"$folder`""
