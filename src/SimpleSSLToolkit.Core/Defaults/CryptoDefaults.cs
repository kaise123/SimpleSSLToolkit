using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using SimpleSSLToolkit.Core.Certificates;

namespace SimpleSSLToolkit.Core.Defaults;

/// <summary>
/// The choices the toolkit makes when the user does not open "Advanced".
/// Stored in defaults.json in the data folder so they can be raised in future
/// without a new build of the app.
/// </summary>
public sealed class CryptoDefaults
{
    public static readonly int[] RsaKeySizes = [2048, 3072, 4096, 8192];
    public static readonly string[] EcdsaCurves = ["P-256", "P-384", "P-521"];
    public static readonly string[] Hashes = ["SHA256", "SHA384", "SHA512"];
    public static readonly string[] KeyTypes = ["RSA", "ECDSA"];

    /// <summary>"RSA" or "ECDSA".</summary>
    public string KeyType { get; set; } = "RSA";

    public int RsaKeySize { get; set; } = 2048;

    /// <summary>"P-256", "P-384" or "P-521".</summary>
    public string EcdsaCurve { get; set; } = "P-256";

    /// <summary>"SHA256", "SHA384" or "SHA512".</summary>
    public string Hash { get; set; } = "SHA256";

    public int CertificateValidityDays { get; set; } = 365;

    public int AuthorityValidityDays { get; set; } = 3650;

    /// <summary>RSA keys smaller than this are refused, even from "Advanced".</summary>
    public int MinimumRsaKeySize { get; set; } = 2048;

    public string AppUpdateUrl { get; set; } = "https://github.com/kaise123/SimpleSSLToolkit/releases/latest";

    public string CryptoLibraryUrl { get; set; } = "https://www.nuget.org/packages/BouncyCastle.Cryptography";

    [JsonIgnore]
    public KeySpec DefaultKey => KeyType == "ECDSA"
        ? new KeySpec(KeyKind.Ecdsa, EcdsaCurve switch { "P-384" => 384, "P-521" => 521, _ => 256 })
        : new KeySpec(KeyKind.Rsa, RsaKeySize);

    [JsonIgnore]
    public HashAlgorithmName DefaultHash => new(Hash);

    /// <summary>
    /// Replaces anything invalid with the built-in value and says what it replaced.
    /// </summary>
    public IReadOnlyList<string> Normalise()
    {
        var builtIn = new CryptoDefaults();
        var warnings = new List<string>();

        void Fix(bool valid, string name, object? found, object replacement, Action apply)
        {
            if (valid)
                return;
            warnings.Add($"\"{name}\" was \"{found}\", which is not allowed. Using {replacement} instead.");
            apply();
        }

        Fix(MinimumRsaKeySize >= 2048 && RsaKeySizes.Contains(MinimumRsaKeySize),
            "minimumRsaKeySize", MinimumRsaKeySize, builtIn.MinimumRsaKeySize,
            () => MinimumRsaKeySize = builtIn.MinimumRsaKeySize);

        Fix(KeyTypes.Contains(KeyType), "keyType", KeyType, builtIn.KeyType, () => KeyType = builtIn.KeyType);

        var smallestAllowed = Math.Max(builtIn.RsaKeySize, MinimumRsaKeySize);
        Fix(RsaKeySizes.Contains(RsaKeySize) && RsaKeySize >= MinimumRsaKeySize,
            "rsaKeySize", RsaKeySize, smallestAllowed, () => RsaKeySize = smallestAllowed);

        Fix(EcdsaCurves.Contains(EcdsaCurve), "ecdsaCurve", EcdsaCurve, builtIn.EcdsaCurve,
            () => EcdsaCurve = builtIn.EcdsaCurve);

        Fix(Hashes.Contains(Hash), "hash", Hash, builtIn.Hash, () => Hash = builtIn.Hash);

        Fix(CertificateValidityDays is >= 1 and <= 36500, "certificateValidityDays", CertificateValidityDays,
            builtIn.CertificateValidityDays, () => CertificateValidityDays = builtIn.CertificateValidityDays);

        Fix(AuthorityValidityDays is >= 1 and <= 36500, "authorityValidityDays", AuthorityValidityDays,
            builtIn.AuthorityValidityDays, () => AuthorityValidityDays = builtIn.AuthorityValidityDays);

        Fix(IsHttps(AppUpdateUrl), "appUpdateUrl", AppUpdateUrl, builtIn.AppUpdateUrl,
            () => AppUpdateUrl = builtIn.AppUpdateUrl);

        Fix(IsHttps(CryptoLibraryUrl), "cryptoLibraryUrl", CryptoLibraryUrl, builtIn.CryptoLibraryUrl,
            () => CryptoLibraryUrl = builtIn.CryptoLibraryUrl);

        return warnings;
    }

    private static bool IsHttps(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps;
}

public sealed record DefaultsLoadResult(CryptoDefaults Defaults, IReadOnlyList<string> Warnings);

/// <summary>Reads and writes defaults.json in the data folder.</summary>
public sealed class DefaultsStore(string dataDirectory)
{
    public string FilePath { get; } = Path.Combine(dataDirectory, "defaults.json");

    /// <summary>
    /// Loads the defaults. A missing file is created with the built-in values so
    /// it is there to edit. A damaged file is left alone and reported.
    /// </summary>
    public DefaultsLoadResult Load()
    {
        if (!File.Exists(FilePath))
        {
            var fresh = new CryptoDefaults();
            Save(fresh);
            return new DefaultsLoadResult(fresh, []);
        }

        CryptoDefaults? loaded;
        try
        {
            using var stream = File.OpenRead(FilePath);
            loaded = JsonSerializer.Deserialize(stream, CoreJsonContext.Default.CryptoDefaults);
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
        {
            return new DefaultsLoadResult(new CryptoDefaults(),
                [$"defaults.json could not be read ({e.Message}). Using the built-in defaults."]);
        }

        if (loaded is null)
            return new DefaultsLoadResult(new CryptoDefaults(), ["defaults.json is empty. Using the built-in defaults."]);

        return new DefaultsLoadResult(loaded, loaded.Normalise());
    }

    public void Save(CryptoDefaults defaults)
    {
        Directory.CreateDirectory(dataDirectory);
        File.WriteAllText(FilePath, JsonSerializer.Serialize(defaults, CoreJsonContext.Default.CryptoDefaults));
    }
}
