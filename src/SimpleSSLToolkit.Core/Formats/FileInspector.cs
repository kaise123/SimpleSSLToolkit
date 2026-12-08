using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Library;

namespace SimpleSSLToolkit.Core.Formats;

/// <summary>What a file turned out to be.</summary>
public enum FileKind
{
    Unknown,
    PemCertificates,
    PemBundle,
    DerCertificate,
    P7b,
    Pfx,
    PrivateKey,
    CertificateRequest,
    PublicKey,
}

/// <summary>
/// Everything found in a file: at most one main certificate, the other
/// certificates that came with it, and at most one private key.
/// </summary>
public sealed class FileContents : IDisposable
{
    public FileKind Kind { get; init; }

    /// <summary>Plain-language name of the format, e.g. "PFX / PKCS#12 file".</summary>
    public string FormatName { get; init; } = "Unknown file";

    /// <summary>The certificate the file is "about": the one matching the key, or the end of the chain.</summary>
    public X509Certificate2? Certificate { get; init; }

    /// <summary>The other certificates, with the main certificate's issuers first, in order.</summary>
    public IReadOnlyList<X509Certificate2> Others { get; init; } = [];

    public AsymmetricAlgorithm? PrivateKey { get; init; }

    /// <summary>Set instead of <see cref="PrivateKey"/> when the key is Ed25519, which only SSH uses.</summary>
    public Ed25519Key? EdKey { get; init; }

    /// <summary>The label SSH and PuTTY key files carry, usually "user@machine".</summary>
    public string KeyComment { get; init; } = "";

    public bool HasPrivateKey => PrivateKey is not null || EdKey is not null;

    /// <summary>Set when the file is a certificate request.</summary>
    public string? RequestPem { get; init; }

    /// <summary>The file (or the key inside it) is protected and no password was given.</summary>
    public bool NeedsPassword { get; init; }

    /// <summary>A password was given but it did not open the file.</summary>
    public bool WrongPassword { get; init; }

    /// <summary>Something in the file could not be used, in plain language.</summary>
    public string? Problem { get; init; }

    public bool HasAnything => Certificate is not null || HasPrivateKey || RequestPem is not null;

    public void Dispose()
    {
        Certificate?.Dispose();
        foreach (var other in Others)
            other.Dispose();
        PrivateKey?.Dispose();
    }
}

/// <summary>Works out what a certificate or key file is and reads what is inside it.</summary>
public static partial class FileInspector
{
    private const X509KeyStorageFlags PfxFlags = X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable;

    public const string CombinedName = "Certificate and private key, from two files";

    /// <summary>
    /// Joins a certificate from one file with its private key from another,
    /// as providers often deliver them. Either may be given first. The inputs
    /// are left untouched and can be disposed afterwards.
    /// </summary>
    /// <exception cref="CertificateInputException">The two do not make a pair; the message says why.</exception>
    public static FileContents Combine(FileContents first, FileContents second)
    {
        var (certificates, keys) = first.Certificate is not null && !first.HasPrivateKey ? (first, second) : (second, first);

        if (certificates.Certificate is null)
            throw new CertificateInputException("File", "Neither file contains a certificate. One file must hold the certificate and the other its private key.");
        if (keys.EdKey is not null)
            throw new CertificateInputException("File", "That file holds an Ed25519 key. Those are used for SSH logins and cannot belong to a certificate.");
        if (keys.PrivateKey is not { } key)
            throw new CertificateInputException("File", keys.Certificate is not null
                ? "That file contains a certificate but no private key. Choose the file that holds the private key, often named .key or .pem."
                : "That file does not contain a private key.");
        if (certificates.PrivateKey is not null)
            throw new CertificateInputException("File", "Both files contain a private key. One file must hold only the certificate.");

        var all = new List<X509Certificate2> { certificates.Certificate };
        all.AddRange(certificates.Others);
        var match = all.FirstOrDefault(c => CertificateEngine.KeyMatches(c, key))
                    ?? throw new CertificateInputException("File",
                        "This private key does not belong to this certificate. Each certificate works only with the key that was made alongside its request. Check that both files are for the same name and were made at the same time.");

        // The matched certificate may not be the one the file led with, so let the usual ordering decide what follows it.
        var copies = all.Select(c => X509CertificateLoader.LoadCertificate(c.RawData)).ToList();
        return Build(certificates.Kind, CombinedName, copies, KeyTools.ToPortable(key));
    }

    /// <summary>
    /// The same contents with more certificates beside the main one, sorted into its chain.
    /// The input is left untouched and can be disposed afterwards.
    /// </summary>
    public static FileContents WithCertificates(FileContents contents, IEnumerable<X509Certificate2> more)
    {
        if (contents.Certificate is not { } main)
            throw new CertificateInputException("File", "There is no certificate open to add intermediate certificates to.");

        var copies = new[] { main }.Concat(contents.Others).Concat(more)
            .DistinctBy(c => c.Thumbprint)
            .Select(c => X509CertificateLoader.LoadCertificate(c.RawData)).ToList();
        var key = contents.PrivateKey is { } held ? KeyTools.ToPortable(held) : null;

        // Keep the same main certificate even when it has no key to pick it out by.
        var built = Build(contents.Kind, contents.FormatName, copies, key, edKey: contents.EdKey, comment: contents.KeyComment);
        if (built.Certificate is { } picked && picked.Thumbprint == main.Thumbprint)
            return built;

        var same = copies.First(c => c.Thumbprint == main.Thumbprint);
        var others = copies.Where(c => !ReferenceEquals(c, same)).ToList();
        var chain = LibraryStore.OrderChain(same, others);
        return new FileContents
        {
            Kind = built.Kind,
            FormatName = built.FormatName,
            Certificate = same,
            Others = [.. chain, .. others.Where(c => !chain.Contains(c))],
            PrivateKey = built.PrivateKey,
            EdKey = built.EdKey,
            KeyComment = built.KeyComment,
        };
    }

    public static FileContents Inspect(byte[] content, string? password = null)
    {
        if (string.IsNullOrEmpty(password))
            password = null;

        var text = DecodeText(content);
        if (text is not null && SshKeys.LooksLikePpk(text))
            return FromSshKey("PuTTY private key (PPK)", SshKeys.ReadPpk(text, password));

        if (text is not null && SshKeys.LooksLikePublicLine(text))
            return new FileContents
            {
                Kind = FileKind.PublicKey,
                FormatName = "SSH public key",
                Problem = "This is the public half of an SSH key. It is the part you give to servers, and it is already in the form they want. " +
                          "To convert an SSH key, open its private key file instead.",
            };

        if (text is not null && text.Contains("-----BEGIN", StringComparison.Ordinal))
            return InspectPem(text, password);

        return InspectBinary(content, password)
               ?? (text is not null && TryDecodeBase64(text, out var decoded) ? InspectBinary(decoded, password) : null)
               ?? new FileContents
               {
                   Problem = "This is not a certificate or key file the toolkit recognises. " +
                             "It reads PEM, DER, PFX/P12 and P7B certificates, and PKCS#8, PKCS#1, EC, OpenSSH and PuTTY private keys.",
               };
    }

    // ---- PEM --------------------------------------------------------------

    private static FileContents InspectPem(string text, string? password)
    {
        var certificates = new List<X509Certificate2>();
        AsymmetricAlgorithm? key = null;
        string? request = null;
        string? problem = null;
        var needsPassword = false;
        var wrongPassword = false;
        var sawPublicKey = false;
        var keyFormat = "";

        Ed25519Key? edKey = null;
        var comment = "";
        string? keyName = null;

        // OpenSSL's old password protection adds header lines that the standard reader skips over.
        if (LegacyEncryptedKey().Match(text) is { Success: true } legacy)
        {
            keyFormat = "traditional, old-style password protection";
            if (password is null)
            {
                needsPassword = true;
            }
            else
            {
                try
                {
                    if (BouncyCastleBridge.OpenLegacyPem(legacy.Value, password) is { } opened)
                        key = ImportKey(rsa => rsa.ImportPkcs8PrivateKey(opened, out _), ec => ec.ImportPkcs8PrivateKey(opened, out _));
                    wrongPassword = key is null;
                }
                catch (NotSupportedException)
                {
                    problem = "The private key in this file is of a type the toolkit does not support (only RSA and ECDSA).";
                }
            }
        }

        var remaining = text.AsSpan();
        while (PemEncoding.TryFind(remaining, out var fields))
        {
            var label = remaining[fields.Label].ToString();
            var hasData = TryDecodeBase64(remaining[fields.Base64Data].ToString(), out var der);
            var block = remaining[fields.Location].ToString();
            remaining = remaining[fields.Location.End..];
            if (!hasData)
                continue;

            switch (label)
            {
                case "CERTIFICATE" or "X509 CERTIFICATE" or "TRUSTED CERTIFICATE":
                    TryAddCertificate(der, certificates);
                    break;
                case "PKCS7" or "CMS":
                    TryAddBundle(der, certificates);
                    break;
                case "CERTIFICATE REQUEST" or "NEW CERTIFICATE REQUEST":
                    request ??= block;
                    break;
                case "PUBLIC KEY" or "RSA PUBLIC KEY":
                    sawPublicKey = true;
                    break;
                case "PRIVATE KEY" when key is null && edKey is null:
                    (key, edKey) = ReadPkcs8(der, null);
                    keyFormat = "PKCS#8";
                    break;
                case SshKeys.OpenSshLabel when key is null && edKey is null:
                    var ssh = SshKeys.ReadOpenSsh(der, password);
                    (key, edKey, comment) = (ssh.Key, ssh.EdKey, ssh.Comment);
                    needsPassword |= ssh.NeedsPassword;
                    wrongPassword |= ssh.WrongPassword;
                    problem ??= ssh.Problem;
                    keyName = SshKeys.OpenSshName;
                    break;
                case "RSA PRIVATE KEY" when key is null:
                    key = ImportKey(rsa => rsa.ImportRSAPrivateKey(der, out _), null);
                    keyFormat = "traditional RSA";
                    break;
                case "EC PRIVATE KEY" when key is null:
                    key = ImportKey(null, ec => ec.ImportECPrivateKey(der, out _));
                    keyFormat = "traditional EC";
                    break;
                case "ENCRYPTED PRIVATE KEY" when key is null && edKey is null:
                    keyFormat = "password-protected PKCS#8";
                    if (password is null)
                    {
                        needsPassword = true;
                    }
                    else
                    {
                        (key, edKey) = ReadPkcs8(der, password);
                        wrongPassword = key is null && edKey is null;
                    }

                    break;
            }
        }

        var hasKey = key is not null || edKey is not null || needsPassword || wrongPassword || keyName is not null;
        var (kind, name) = (certificates.Count, hasKey, request) switch
        {
            (> 0, true, _) => (FileKind.PemBundle, "PEM file with a certificate and its private key"),
            (1, false, _) => (FileKind.PemCertificates, "PEM certificate"),
            (> 1, false, _) => (FileKind.PemCertificates, $"PEM file with {certificates.Count} certificates"),
            (0, true, _) => (FileKind.PrivateKey, keyName ?? $"Private key ({keyFormat}, PEM)"),
            (0, false, not null) => (FileKind.CertificateRequest, "Certificate request (CSR)"),
            _ when sawPublicKey => (FileKind.PublicKey, "Public key"),
            _ => (FileKind.Unknown, "Unknown file"),
        };

        if (kind == FileKind.PublicKey)
            problem ??= "This is a public key on its own. There is nothing to convert it to; certificates and private keys are what servers need.";
        else if (kind == FileKind.Unknown)
            problem ??= "This text has BEGIN and END lines but nothing inside that the toolkit recognises.";

        return Build(kind, name, certificates, key, request, needsPassword, wrongPassword, problem, edKey, comment);
    }

    // ---- Binary -----------------------------------------------------------

    private static FileContents? InspectBinary(byte[] der, string? password)
    {
        var certificates = new List<X509Certificate2>();

        if (TryAddCertificate(der, certificates))
            return Build(FileKind.DerCertificate, "DER certificate (binary)", certificates);

        if (TryAddBundle(der, certificates))
            return Build(FileKind.P7b, "P7B / PKCS#7 certificate bundle", certificates);

        if (IsPfx(der))
            return InspectPfx(der, password);

        try
        {
            // Loading checks it really is a request; the text form is just the same bytes in PEM.
            CertificateRequest.LoadSigningRequest(der, HashAlgorithmName.SHA256);
            return Build(FileKind.CertificateRequest, "Certificate request (CSR, binary)", [], request: PemEncoding.WriteString("CERTIFICATE REQUEST", der));
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
        }

        if (ReadPkcs8(der, null) is var (pkcs8, edPkcs8) && (pkcs8 is not null || edPkcs8 is not null))
            return Build(FileKind.PrivateKey, "Private key (PKCS#8, binary)", [], pkcs8, edKey: edPkcs8);

        if (ImportKey(rsa => rsa.ImportRSAPrivateKey(der, out _), ec => ec.ImportECPrivateKey(der, out _)) is { } traditional)
            return Build(FileKind.PrivateKey, "Private key (traditional, binary)", [], traditional);

        if (LooksLikeEncryptedPkcs8(der))
        {
            const string name = "Private key (password-protected PKCS#8, binary)";
            if (password is null)
                return Build(FileKind.PrivateKey, name, [], needsPassword: true);

            var (key, edKey) = ReadPkcs8(der, password);
            return Build(FileKind.PrivateKey, name, [], key, wrongPassword: key is null && edKey is null, edKey: edKey);
        }

        return null;
    }

    private static FileContents InspectPfx(byte[] der, string? password)
    {
        const string name = "PFX / PKCS#12 file";
        X509Certificate2Collection collection;
        try
        {
            collection = X509CertificateLoader.LoadPkcs12Collection(der, password, PfxFlags);
        }
        catch (CryptographicException)
        {
            return Build(FileKind.Pfx, name, [], needsPassword: password is null, wrongPassword: password is not null);
        }

        // Re-read everything as plain public certificates plus one portable key, so
        // nothing downstream depends on how Windows happened to load the file.
        var certificates = new List<X509Certificate2>();
        AsymmetricAlgorithm? key = null;
        string? problem = null;
        foreach (var loaded in collection)
        {
            if (loaded.HasPrivateKey && key is null)
            {
                try
                {
                    using var original = (AsymmetricAlgorithm?)loaded.GetRSAPrivateKey() ?? loaded.GetECDsaPrivateKey();
                    if (original is null)
                        problem = "The private key in this file uses a key type the toolkit does not support (only RSA and ECDSA).";
                    else
                        key = KeyTools.ToPortable(original);
                }
                catch (CryptographicException)
                {
                    problem = "The private key in this file could not be read.";
                }
            }

            certificates.Add(X509CertificateLoader.LoadCertificate(loaded.RawData));
            loaded.Dispose();
        }

        return Build(FileKind.Pfx, name, certificates, key, problem: problem);
    }

    private static bool IsPfx(byte[] der)
    {
        try
        {
            Pkcs12Info.Decode(der, out _, skipCopy: true);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <summary>EncryptedPrivateKeyInfo is SEQUENCE { SEQUENCE { OID, ... }, OCTET STRING }.</summary>
    private static bool LooksLikeEncryptedPkcs8(byte[] der)
    {
        try
        {
            var outer = new AsnReader(der, AsnEncodingRules.BER).ReadSequence();
            var algorithm = outer.ReadSequence();
            algorithm.ReadObjectIdentifier();
            outer.ReadOctetString();
            return !outer.HasData;
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    // ---- Assembly ---------------------------------------------------------

    private static FileContents Build(
        FileKind kind, string name, List<X509Certificate2> certificates, AsymmetricAlgorithm? key = null,
        string? request = null, bool needsPassword = false, bool wrongPassword = false, string? problem = null,
        Ed25519Key? edKey = null, string comment = "")
    {
        var main = PickMain(certificates, key);
        var others = certificates.Where(c => !ReferenceEquals(c, main)).ToList();
        var chain = main is null ? [] : LibraryStore.OrderChain(main, others);

        return new FileContents
        {
            Kind = kind,
            FormatName = name,
            Certificate = main,
            // The chain first, in order, then anything unrelated that was also in the file.
            Others = [.. chain, .. others.Where(c => !chain.Contains(c))],
            PrivateKey = key,
            EdKey = edKey,
            KeyComment = comment,
            RequestPem = request,
            NeedsPassword = needsPassword,
            WrongPassword = wrongPassword,
            Problem = problem,
        };
    }

    private static X509Certificate2? PickMain(List<X509Certificate2> certificates, AsymmetricAlgorithm? key)
    {
        if (certificates.Count == 0)
            return null;

        if (key is not null && certificates.FirstOrDefault(c => CertificateEngine.KeyMatches(c, key)) is { } matching)
            return matching;

        // Otherwise the end of the chain: a certificate that did not sign any of the others.
        var ends = certificates.Where(c => !certificates.Any(o =>
            !ReferenceEquals(o, c) && o.IssuerName.RawData.AsSpan().SequenceEqual(c.SubjectName.RawData))).ToList();
        return ends.FirstOrDefault(c => !CertificateInfo.IsAuthority(c)) ?? ends.FirstOrDefault() ?? certificates[0];
    }

    private static bool TryAddCertificate(byte[] der, List<X509Certificate2> found)
    {
        try
        {
            found.Add(X509CertificateLoader.LoadCertificate(der));
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool TryAddBundle(byte[] der, List<X509Certificate2> found)
    {
        try
        {
            var bundle = new SignedCms();
            bundle.Decode(der);
            found.AddRange(bundle.Certificates);
            return bundle.Certificates.Count > 0;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static FileContents FromSshKey(string name, SshKeyResult result) => new()
    {
        Kind = FileKind.PrivateKey,
        FormatName = name,
        PrivateKey = result.Key,
        EdKey = result.EdKey,
        KeyComment = result.Comment,
        NeedsPassword = result.NeedsPassword,
        WrongPassword = result.WrongPassword,
        Problem = result.Problem,
    };

    private const string Ed25519Oid = "1.3.101.112";

    /// <summary>Reads a PKCS#8 key, protected or not. Both results are null when it cannot be read.</summary>
    private static (AsymmetricAlgorithm? Key, Ed25519Key? EdKey) ReadPkcs8(byte[] der, string? password)
    {
        var key = password is null
            ? ImportKey(rsa => rsa.ImportPkcs8PrivateKey(der, out _), ec => ec.ImportPkcs8PrivateKey(der, out _))
            : ImportKey(rsa => rsa.ImportEncryptedPkcs8PrivateKey(password, der, out _), ec => ec.ImportEncryptedPkcs8PrivateKey(password, der, out _));
        if (key is not null)
            return (key, null);

        try
        {
            var info = password is null
                ? Pkcs8PrivateKeyInfo.Decode(der, out _, skipCopy: true)
                : Pkcs8PrivateKeyInfo.DecryptAndDecode(password, der, out _);
            if (info.AlgorithmId.Value == Ed25519Oid)
            {
                var seed = new AsnReader(info.PrivateKeyBytes, AsnEncodingRules.BER).ReadOctetString();
                if (seed.Length == 32)
                    return (null, new Ed25519Key(seed, BouncyCastleBridge.Ed25519PublicKey(seed)));
            }
        }
        catch (Exception e) when (e is CryptographicException or AsnContentException)
        {
        }

        return (null, null);
    }

    [System.Text.RegularExpressions.GeneratedRegex(@"-----BEGIN (RSA|EC|DSA) PRIVATE KEY-----\s*Proc-Type: 4,ENCRYPTED[\s\S]*?-----END \1 PRIVATE KEY-----")]
    private static partial System.Text.RegularExpressions.Regex LegacyEncryptedKey();

    private static AsymmetricAlgorithm? ImportKey(Action<RSA>? importRsa, Action<ECDsa>? importEc)
    {
        if (importRsa is not null)
        {
            var rsa = RSA.Create();
            try
            {
                importRsa(rsa);
                return rsa;
            }
            catch (CryptographicException)
            {
                rsa.Dispose();
            }
        }

        if (importEc is not null)
        {
            var ec = ECDsa.Create();
            try
            {
                importEc(ec);
                return ec;
            }
            catch (CryptographicException)
            {
                ec.Dispose();
            }
        }

        return null;
    }

    private static bool TryDecodeBase64(string text, out byte[] bytes)
    {
        var compact = new string(text.Where(c => !char.IsWhiteSpace(c)).ToArray());
        var buffer = new byte[compact.Length];
        if (compact.Length >= 16 && Convert.TryFromBase64String(compact, buffer, out var written))
        {
            bytes = buffer[..written];
            return true;
        }

        bytes = [];
        return false;
    }

    private static string? DecodeText(byte[] content)
    {
        if (content.Length >= 2 && ((content[0] == 0xFF && content[1] == 0xFE) || (content[0] == 0xFE && content[1] == 0xFF)))
        {
            using var reader = new StreamReader(new MemoryStream(content), Encoding.Unicode, detectEncodingFromByteOrderMarks: true);
            return reader.ReadToEnd();
        }

        return content.Any(b => b == 0) ? null : Encoding.UTF8.GetString(content).TrimStart('﻿');
    }
}

public static class KeyTools
{
    /// <summary>
    /// Copies a private key into an ordinary in-memory key. Keys loaded by
    /// Windows from a PFX sometimes refuse a plain export; this goes through a
    /// protected export instead when that happens.
    /// </summary>
    public static AsymmetricAlgorithm ToPortable(AsymmetricAlgorithm key)
    {
        AsymmetricAlgorithm copy = key is RSA ? RSA.Create() : ECDsa.Create();
        try
        {
            try
            {
                copy.ImportPkcs8PrivateKey(key.ExportPkcs8PrivateKey(), out _);
            }
            catch (CryptographicException)
            {
                const string transit = "transit";
                var wrapped = key.ExportEncryptedPkcs8PrivateKey(
                    transit, new PbeParameters(PbeEncryptionAlgorithm.TripleDes3KeyPkcs12, HashAlgorithmName.SHA1, 1));
                copy.ImportEncryptedPkcs8PrivateKey(transit, wrapped, out _);
            }

            return copy;
        }
        catch
        {
            copy.Dispose();
            throw;
        }
    }
}
