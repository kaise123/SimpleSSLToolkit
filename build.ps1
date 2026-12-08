# Builds the downloads into ./publish, for each runtime asked for:
#   <runtime>/portable/   - self-contained, nothing to install
#   <runtime>/runtime/    - small, needs the .NET runtime installed
#   release/              - the files for a GitHub release:
#                           .zip for Windows, .tar.gz for Linux (keeps the "may run" mark on the program)
# Runs on Windows or Linux (PowerShell 7); either can build for both.
param(
    [string[]]$Runtime = @('win-x64', 'linux-x64', 'linux-arm64'),
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$project = Join-Path $PSScriptRoot 'src/SimpleSSLToolkit.App'
$out = Join-Path $PSScriptRoot 'publish'

if (-not $SkipTests) {
    dotnet test (Join-Path $PSScriptRoot 'SimpleSSLToolkit.slnx') -c Release -nologo -v q
    if ($LASTEXITCODE) { throw 'Tests failed; not publishing.' }
}

[xml]$app = Get-Content (Join-Path $project 'SimpleSSLToolkit.App.csproj')
$version = @($app.Project.PropertyGroup.Version | Where-Object { $_ })[0]
$documents = 'README.md', 'THIRD-PARTY-NOTICES.md' | ForEach-Object { Join-Path $PSScriptRoot $_ }

# A .tar.gz with everything in one folder and the program marked as runnable,
# whichever system the archive is made on.
function New-TarGz([string]$Destination, [string]$Program, [string[]]$Others) {
    Add-Type -AssemblyName System.Formats.Tar
    $file = [IO.File]::Create($Destination)
    $gzip = [IO.Compression.GZipStream]::new($file, [IO.Compression.CompressionLevel]::Optimal)
    $tar = [System.Formats.Tar.TarWriter]::new($gzip, [System.Formats.Tar.TarEntryFormat]::Pax, $false)
    try {
        foreach ($path in @($Program) + $Others) {
            $name = 'SimpleSSLToolkit/' + [IO.Path]::GetFileName($path)
            $entry = [System.Formats.Tar.PaxTarEntry]::new([System.Formats.Tar.TarEntryType]::RegularFile, $name)
            $entry.Mode = [IO.UnixFileMode]$(if ($path -eq $Program) { 493 } else { 420 })   # rwxr-xr-x, rw-r--r--
            $data = [IO.File]::OpenRead($path)
            try { $entry.DataStream = $data; $tar.WriteEntry($entry) } finally { $data.Dispose() }
        }
    }
    finally { $tar.Dispose(); $gzip.Dispose(); $file.Dispose() }
}

$release = Join-Path $out 'release'
Remove-Item $release -Recurse -Force -ErrorAction SilentlyContinue
New-Item $release -ItemType Directory -Force | Out-Null

foreach ($rid in $Runtime) {
    $windows = $rid.StartsWith('win')
    $programName = if ($windows) { 'SimpleSSLToolkit.exe' } else { 'SimpleSSLToolkit' }
    $common = @('-c', 'Release', '-r', $rid, '-nologo', '-v', 'q',
                '-p:PublishSingleFile=true', '-p:DebugType=none')
    $portable = Join-Path $out $rid 'portable'
    $small = Join-Path $out $rid 'runtime'
    Remove-Item $portable, $small -Recurse -Force -ErrorAction SilentlyContinue

    dotnet publish $project @common --self-contained true `
        -p:EnableCompressionInSingleFile=true -o $portable
    if ($LASTEXITCODE) { throw "Portable publish failed for $rid." }

    dotnet publish $project @common --self-contained false -o $small
    if ($LASTEXITCODE) { throw "Runtime-dependent publish failed for $rid." }

    # Debug symbols for the native graphics libraries are not needed to run the app.
    Get-ChildItem (Join-Path $out $rid) -Recurse -Filter *.pdb | Remove-Item

    # The downloads: just the program and the documents, never a Data folder left by a test run.
    foreach ($kind in @{ Folder = $portable; Name = 'portable' }, @{ Folder = $small; Name = 'needs-dotnet' }) {
        $program = Join-Path $kind.Folder $programName
        $name = Join-Path $release "SimpleSSLToolkit-$version-$rid-$($kind.Name)"
        if ($windows) { Compress-Archive -Path (@($program) + $documents) -DestinationPath "$name.zip" }
        else { New-TarGz "$name.tar.gz" $program $documents }
    }
}

Get-ChildItem $release -File |
    Select-Object @{n = 'File'; e = { $_.Name } },
                  @{n = 'MB'; e = { [math]::Round($_.Length / 1MB, 1) } }