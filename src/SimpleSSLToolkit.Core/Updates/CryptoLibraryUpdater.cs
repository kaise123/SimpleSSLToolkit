using System.IO.Compression;
using System.Text.Json;

namespace SimpleSSLToolkit.Core.Updates;

/// <param name="Updated">True when a new copy was put in place.</param>
/// <param name="Version">The version found, when there was one.</param>
/// <param name="Message">What happened, worded for the user.</param>
public sealed record LibraryUpdateResult(bool Updated, Version? Version, string Message);

/// <summary>
/// Brings the replaceable BouncyCastle library up to date from NuGet, the
/// publisher's official download site. A download is only kept when it is
/// signed by the publisher, passes the same checks as at start-up, and gives
/// right answers in the toolkit's self-tests.
/// </summary>
/// <param name="libDirectory">The data folder's "lib" folder.</param>
/// <param name="signatureRefusal">Returns why a file's publisher signature is not acceptable, or null when it is. Null where the system cannot check.</param>
/// <param name="selfTest">Runs the self-tests against the library in a folder, in a separate process. Returns what failed, or null.</param>
public sealed class CryptoLibraryUpdater(
    IWebFetcher web,
    string libDirectory,
    Func<string, string?>? signatureRefusal,
    Func<string, Version, Task<string?>> selfTest,
    Version? builtIn = null)
{
    // Fixed on purpose: this is not read from defaults.json, so editing that file cannot point the download elsewhere.
    public const string Source = "https://api.nuget.org/v3-flatcontainer/bouncycastle.cryptography/";
    private const string EntryInPackage = "lib/net6.0/" + CryptoLibrary.FileName;
    private const int MaxPackageBytes = 100 * 1024 * 1024;
    private const int MaxLibraryBytes = 50 * 1024 * 1024;

    private readonly Version _builtIn = builtIn ?? CryptoLibrary.BuiltInVersion;

    public string LibraryPath { get; } = Path.Combine(libDirectory, CryptoLibrary.FileName);

    /// <summary>True when a replacement copy is in the data folder, whether or not it is in use.</summary>
    public bool HasReplacement => File.Exists(LibraryPath);

    /// <summary>The newest published release this build of the toolkit can use, or null if none is newer than <paramref name="current"/>.</summary>
    /// <exception cref="DownloadException" />
    public async Task<Version?> FindNewerAsync(Version current, CancellationToken cancel = default)
    {
        var index = await web.GetAsync(Source + "index.json", 1024 * 1024, cancel).ConfigureAwait(false);
        List<Version> versions = [];
        try
        {
            using var document = JsonDocument.Parse(index);
            foreach (var item in document.RootElement.GetProperty("versions").EnumerateArray())
            {
                // Pre-releases ("2.8.0-beta.1") are skipped: Version.TryParse rejects them.
                if (Version.TryParse(item.GetString(), out var version) && version.Build >= 0 && version.Revision < 0)
                    versions.Add(version);
            }
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            throw new DownloadException("The list of library versions could not be understood.", inner: e);
        }

        // A different major version may not have the same programming interface.
        var best = versions.Where(v => v.Major == _builtIn.Major && v > current && v >= _builtIn).DefaultIfEmpty().Max();
        return best;
    }

    /// <summary>Downloads, checks and installs the newest usable release. Takes effect the next time the toolkit starts.</summary>
    public async Task<LibraryUpdateResult> UpdateAsync(Version current, IProgress<string>? progress = null, CancellationToken cancel = default)
    {
        if (signatureRefusal is null)
            return new(false, null, "The library cannot be updated here, because this system cannot check the publisher's signature on the download.");

        var candidateFolder = Path.Combine(libDirectory, "candidate");
        try
        {
            progress?.Report("Looking for a newer version…");
            var version = await FindNewerAsync(current, cancel).ConfigureAwait(false);
            if (version is null)
                return new(false, null, $"BouncyCastle {current} is the newest version this toolkit can use. Nothing was changed.");

            progress?.Report($"Downloading BouncyCastle {version}…");
            var name = $"bouncycastle.cryptography.{version}.nupkg";
            var package = await web.GetAsync($"{Source}{version}/{name}", MaxPackageBytes, cancel).ConfigureAwait(false);

            progress?.Report("Checking the download…");
            var library = Extract(package);
            if (library is null)
                return new(false, version, $"The download for version {version} does not contain a library this toolkit can use. Nothing was changed.");

            if (Directory.Exists(candidateFolder))
                Directory.Delete(candidateFolder, recursive: true);
            Directory.CreateDirectory(candidateFolder);
            var candidate = Path.Combine(candidateFolder, CryptoLibrary.FileName);
            await File.WriteAllBytesAsync(candidate, library, cancel).ConfigureAwait(false);

            if (signatureRefusal(candidate) is { } unsigned)
                return new(false, version, $"The download was rejected. {unsigned} Nothing was changed.");

            if (CryptoLibrary.CheckExternal(candidate, _builtIn, out var found) is { } refused)
                return new(false, version, $"The download was rejected. {refused} Nothing was changed.");
            if (found != version)
                return new(false, version, $"The download was rejected: it says it is version {found}, not {version}. Nothing was changed.");

            progress?.Report("Testing the new library…");
            if (await selfTest(candidateFolder, version).ConfigureAwait(false) is { } failed)
                return new(false, version, $"BouncyCastle {version} was downloaded but did not pass the toolkit's tests, so it was not installed. {failed}");

            Directory.CreateDirectory(libDirectory);
            File.Move(candidate, LibraryPath, overwrite: true);
            return new(true, version, $"BouncyCastle {version} is installed and tested. Restart the toolkit to start using it.");
        }
        catch (DownloadException e)
        {
            return new(false, null, $"The update could not be downloaded. {e.Message} Nothing was changed.");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return new(false, null, $"The update could not be installed: {e.Message} Nothing was changed.");
        }
        finally
        {
            try
            {
                if (Directory.Exists(candidateFolder))
                    Directory.Delete(candidateFolder, recursive: true);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // A leftover candidate folder is never loaded; it is replaced on the next attempt.
            }
        }
    }

    /// <summary>Removes the replacement copy so the built-in one is used from the next start.</summary>
    /// <returns>False when there was nothing to remove.</returns>
    public bool Revert()
    {
        if (!HasReplacement)
            return false;
        File.Delete(LibraryPath);
        return true;
    }

    private static byte[]? Extract(byte[] package)
    {
        using var archive = new ZipArchive(new MemoryStream(package), ZipArchiveMode.Read);
        var entry = archive.Entries.FirstOrDefault(e => string.Equals(e.FullName, EntryInPackage, StringComparison.OrdinalIgnoreCase));
        if (entry is null || entry.Length > MaxLibraryBytes)
            return null;

        using var stream = entry.Open();
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = stream.Read(chunk)) > 0)
        {
            // The declared size is not trusted on its own.
            if (buffer.Length + read > MaxLibraryBytes)
                return null;
            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }
}
