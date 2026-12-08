# Builds both downloads into .\publish
#   portable\SimpleSSLToolkit.exe  - self-contained, nothing to install
#   runtime\SimpleSSLToolkit.exe   - small, needs the .NET runtime installed
param([string]$Runtime = 'win-x64')

$ErrorActionPreference = 'Stop'
$project = Join-Path $PSScriptRoot 'src/SimpleSSLToolkit.App'
$out = Join-Path $PSScriptRoot 'publish'

dotnet test (Join-Path $PSScriptRoot 'SimpleSSLToolkit.slnx') -c Release -nologo -v q
if ($LASTEXITCODE) { throw 'Tests failed; not publishing.' }

$common = @('-c', 'Release', '-r', $Runtime, '-nologo', '-v', 'q',
            '-p:PublishSingleFile=true', '-p:DebugType=none')

dotnet publish $project @common --self-contained true `
    -p:EnableCompressionInSingleFile=true -o (Join-Path $out 'portable')
if ($LASTEXITCODE) { throw 'Portable publish failed.' }

dotnet publish $project @common --self-contained false -o (Join-Path $out 'runtime')
if ($LASTEXITCODE) { throw 'Runtime-dependent publish failed.' }

# Debug symbols for the native graphics libraries are not needed to run the app.
Get-ChildItem $out -Recurse -Filter *.pdb | Remove-Item

Get-ChildItem $out -Recurse -File |
    Select-Object @{n = 'File'; e = { $_.FullName.Substring($out.Length + 1) } },
                  @{n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } }
