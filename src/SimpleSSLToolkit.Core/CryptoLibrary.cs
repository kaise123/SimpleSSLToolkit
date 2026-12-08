using System.Diagnostics;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.Loader;

namespace SimpleSSLToolkit.Core;

/// <summary>Which copy of the BouncyCastle library is in use, and why.</summary>
/// <param name="External">True when the copy in the data folder is used instead of the built-in one.</param>
/// <param name="Version">Version of the copy in use.</param>
/// <param name="Path">Where the external copy was looked for.</param>
/// <param name="Rejected">Why an external copy that was present was not used; null otherwise.</param>
public sealed record CryptoLibraryInfo(bool External, Version Version, string Path, string? Rejected);

/// <summary>
/// Supplies the BouncyCastle library, which handles the key formats Windows
/// itself does not (SSH, PuTTY, old OpenSSL protection, Ed25519).
/// A copy is built in. If a newer genuine copy is placed in the data folder at
/// lib\BouncyCastle.Cryptography.dll, that one is used instead, so the library
/// can be brought up to date without a new build of the toolkit.
/// </summary>
public static class CryptoLibrary
{
    public const string FileName = "BouncyCastle.Cryptography.dll";
    private const string AssemblyName = "BouncyCastle.Cryptography";

    // Identity of the official BouncyCastle builds.
    private static readonly byte[] PublicKeyToken = [0x07, 0x2e, 0xdc, 0xf4, 0xa5, 0x32, 0x89, 0x38];

    private static readonly object Gate = new();
    private static Assembly? _loaded;
    private static CryptoLibraryInfo? _info;

    /// <summary>The version carried inside the toolkit.</summary>
    public static Version BuiltInVersion { get; } = Version.Parse(
        typeof(CryptoLibrary).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .Single(a => a.Key == "BouncyCastleVersion").Value!);

    /// <summary>Folder searched for a replacement copy. Set before the library is first used.</summary>
    public static string? ExternalDirectory { get; set; }

    /// <summary>
    /// Checks the publisher's signature on a replacement copy: returns why it is not acceptable, or null.
    /// Set at start-up where the system can make the check; without it only the library's identity and version are checked.
    /// </summary>
    public static Func<string, string?>? SignatureRefusal { get; set; }

    /// <summary>The copy in use. Loads the library if nothing has needed it yet.</summary>
    public static CryptoLibraryInfo Current
    {
        get
        {
            lock (Gate)
            {
                Load(AssemblyLoadContext.Default);
                return _info!;
            }
        }
    }

#pragma warning disable CA2255 // The library must be resolvable before any code that uses it runs.
    [ModuleInitializer]
#pragma warning restore CA2255
    internal static void Register() => AssemblyLoadContext.Default.Resolving += (context, name) =>
    {
        if (!string.Equals(name.Name, AssemblyName, StringComparison.OrdinalIgnoreCase))
            return null;

        lock (Gate)
            return Load(context);
    };

    private static Assembly Load(AssemblyLoadContext context)
    {
        if (_loaded is not null)
            return _loaded;

        var path = Path.Combine(ExternalDirectory ?? Path.Combine(AppPaths.DataDirectory, "lib"), FileName);
        var rejected = CheckExternal(path, BuiltInVersion, out var version);
        if (rejected is null && version is not null)
            rejected = SignatureRefusal?.Invoke(path);

        if (rejected is null && version is not null)
        {
            try
            {
                // Read into memory so the file is not locked and can be replaced while the toolkit runs.
                _loaded = context.LoadFromStream(new MemoryStream(File.ReadAllBytes(path)));
                _info = new CryptoLibraryInfo(true, version, path, null);
                return _loaded;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or BadImageFormatException or FileLoadException)
            {
                rejected = $"It could not be loaded: {e.Message}";
            }
        }

        using var builtIn = typeof(CryptoLibrary).Assembly.GetManifestResourceStream(FileName)
                            ?? throw new InvalidOperationException("The built-in BouncyCastle library is missing from the toolkit.");
        _loaded = context.LoadFromStream(builtIn);
        _info = new CryptoLibraryInfo(false, BuiltInVersion, path, rejected);
        return _loaded;
    }

    /// <summary>
    /// Decides whether a replacement copy may be used. Returns null with a version when it may,
    /// null with no version when there is no file, and otherwise the reason it was refused.
    /// </summary>
    public static string? CheckExternal(string path, Version builtIn, out Version? version)
    {
        version = null;
        if (!File.Exists(path))
            return null;

        try
        {
            var name = System.Reflection.AssemblyName.GetAssemblyName(path);
            if (!string.Equals(name.Name, AssemblyName, StringComparison.Ordinal)
                || !(name.GetPublicKeyToken() ?? []).AsSpan().SequenceEqual(PublicKeyToken))
                return "It is not an official BouncyCastle library.";

            if (!TryParseVersion(FileVersionInfo.GetVersionInfo(path).FileVersion, out var found))
                return "Its version could not be read.";

            if (found < builtIn)
                return $"It is version {found}, which is older than the built-in version {builtIn}.";

            // A different major version may not have the same programming interface.
            if (found.Major != builtIn.Major)
                return $"It is version {found}; this build of the toolkit only works with version {builtIn.Major}.x.";

            version = found;
            return null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or BadImageFormatException or FileLoadException)
        {
            return "It is not a usable library file.";
        }
    }

    private static bool TryParseVersion(string? text, out Version version)
    {
        version = new Version(0, 0, 0);
        if (!Version.TryParse(text, out var parsed) || parsed.Build < 0)
            return false;

        version = new Version(parsed.Major, parsed.Minor, parsed.Build);
        return true;
    }
}
