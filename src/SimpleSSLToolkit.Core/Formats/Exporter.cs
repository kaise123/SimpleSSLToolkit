using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SimpleSSLToolkit.Core.Certificates;

namespace SimpleSSLToolkit.Core.Formats;

public enum ExportFormat
{
    /// <summary>Certificate as PEM text (.crt), optionally followed by its chain.</summary>
    PemCertificate,

    /// <summary>Certificate, chain and private key together in one PEM file.</summary>
    PemWithKey,

    /// <summary>Certificate alone in binary form (.cer).</summary>
    DerCertificate,

    /// <summary>Certificate and chain, no key (.p7b).</summary>
    P7b,

    /// <summary>Certificate, chain and private key in one password-protected file (.pfx).</summary>
    Pfx,

    /// <summary>Private key alone, modern encoding, optionally password-protected (.key).</summary>
    KeyPkcs8,

    /// <summary>Private key alone in the older RSA / EC encoding, never password-protected (.key).</summary>
    KeyTraditional,

    /// <summary>Private key in OpenSSH's own format, optionally password-protected.</summary>
    OpenSshKey,

    /// <summary>Private key as a PuTTY .ppk file, optionally password-protected.</summary>
    PuttyKey,

    /// <summary>The public half as one line for an authorized_keys file (.pub).</summary>
    SshPublicKey,
}

public sealed record ExportOptions(ExportFormat Format)
{
    /// <summary>Required for PFX. Optional for PKCS#8 keys and the combined PEM, where it protects the key.</summary>
    public string? Password { get; init; }

    /// <summary>Add the intermediate certificates, where the format can hold them.</summary>
    public bool IncludeChain { get; init; } = true;

    /// <summary>
    /// PFX: use the old 3DES/SHA-1 protection that old Windows and Java versions need.
    /// PuTTY: write the version 2 layout that PuTTY before 0.75 needs.
    /// </summary>
    public bool LegacyEncryption { get; init; }
}

/// <param name="Extension">Without the dot, e.g. "pfx".</param>
public sealed record ExportedFile(string Extension, byte[] Content);

/// <summary>Writes a certificate, its chain and its key in any supported format.</summary>
public static class Exporter
{
    // Strong, widely supported protection for a key in a PEM file.
    private static readonly PbeParameters KeyProtection = new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100_000);

    /// <summary>The formats this content can be turned into, most commonly wanted first.</summary>
    public static IReadOnlyList<ExportFormat> Available(FileContents contents)
    {
        var formats = new List<ExportFormat>();
        var hasCertificate = contents.Certificate is not null;
        var hasKey = contents.PrivateKey is not null;
        // SSH formats are for a key on its own. Next to a certificate they would only be clutter.
        var hasSshKey = !hasCertificate
                        && (contents.EdKey is not null || contents.PrivateKey is RSA or ECDsa { KeySize: 256 or 384 or 521 });

        if (hasCertificate && hasKey) formats.Add(ExportFormat.Pfx);
        if (hasCertificate) formats.Add(ExportFormat.PemCertificate);
        if (hasCertificate && hasKey) formats.Add(ExportFormat.PemWithKey);
        if (hasCertificate) formats.Add(ExportFormat.DerCertificate);
        if (hasCertificate) formats.Add(ExportFormat.P7b);
        if (hasKey) formats.Add(ExportFormat.KeyPkcs8);
        if (hasKey) formats.Add(ExportFormat.KeyTraditional);
        // Whichever SSH format the key is not already in comes first.
        if (hasSshKey)
            formats.AddRange(contents.FormatName == SshKeys.OpenSshName
                ? [ExportFormat.PuttyKey, ExportFormat.OpenSshKey]
                : [ExportFormat.OpenSshKey, ExportFormat.PuttyKey]);
        if (contents.EdKey is not null) formats.Add(ExportFormat.KeyPkcs8);
        if (hasSshKey) formats.Add(ExportFormat.SshPublicKey);
        return formats;
    }

    public static bool CanHoldChain(ExportFormat format) =>
        format is ExportFormat.PemCertificate or ExportFormat.PemWithKey or ExportFormat.P7b or ExportFormat.Pfx;

    public static bool TakesPassword(ExportFormat format) =>
        format is ExportFormat.Pfx or ExportFormat.KeyPkcs8 or ExportFormat.PemWithKey or ExportFormat.OpenSshKey or ExportFormat.PuttyKey;

    public static bool RequiresPassword(ExportFormat format) => format is ExportFormat.Pfx;

    /// <summary>Formats with an older variant for old systems.</summary>
    public static bool HasLegacyVariant(ExportFormat format) => format is ExportFormat.Pfx or ExportFormat.PuttyKey;

    /// <exception cref="CertificateInputException">The content cannot be written in that format, or a required password is missing.</exception>
    public static ExportedFile Export(FileContents contents, ExportOptions options)
    {
        if (!Available(contents).Contains(options.Format))
            throw new CertificateInputException("Format", "This file does not contain what that format needs.");

        var password = string.IsNullOrEmpty(options.Password) ? null : options.Password;
        if (RequiresPassword(options.Format) && password is null)
            throw new CertificateInputException("Password",
                "A PFX file needs a password. It protects the private key inside, and you will be asked for it when you import the file.");

        var certificate = contents.Certificate;
        var key = contents.PrivateKey;
        // Only the certificate's real issuers belong in the output, not unrelated extras.
        var chain = options.IncludeChain && certificate is not null
            ? Library.LibraryStore.OrderChain(certificate, contents.Others.ToList())
            : [];

        return options.Format switch
        {
            ExportFormat.PemCertificate => new ExportedFile(chain.Count > 0 ? "pem" : "crt", Ascii(CertificateFile.ToPem([certificate!, .. chain]))),
            ExportFormat.PemWithKey => new ExportedFile("pem", Ascii(CertificateFile.ToPem([certificate!, .. chain]) + Pkcs8Pem(key!, password) + "\n")),
            ExportFormat.DerCertificate => new ExportedFile("cer", certificate!.RawData),
            ExportFormat.P7b => new ExportedFile("p7b", new X509Certificate2Collection((X509Certificate2[])[certificate!, .. chain]).Export(X509ContentType.Pkcs7)!),
            ExportFormat.Pfx => new ExportedFile("pfx", Pfx(certificate!, key!, chain, password!, options.LegacyEncryption)),
            ExportFormat.KeyPkcs8 when contents.EdKey is { } ed => new ExportedFile("key", Ascii(Ed25519Pkcs8Pem(ed, password) + "\n")),
            ExportFormat.KeyPkcs8 => new ExportedFile("key", Ascii(Pkcs8Pem(key!, password) + "\n")),
            ExportFormat.OpenSshKey => new ExportedFile("key", Utf8(SshKeys.WriteOpenSsh(key, contents.EdKey, contents.KeyComment, password))),
            ExportFormat.PuttyKey => new ExportedFile("ppk", Utf8(SshKeys.WritePpk(key, contents.EdKey, contents.KeyComment, password, options.LegacyEncryption))),
            ExportFormat.SshPublicKey => new ExportedFile("pub", Utf8(SshKeys.PublicLine(key, contents.EdKey, contents.KeyComment) + "\n")),
            ExportFormat.KeyTraditional => new ExportedFile("key", Ascii(TraditionalPem(key!) + "\n")),
            _ => throw new ArgumentOutOfRangeException(nameof(options)),
        };
    }

    private static byte[] Ascii(string text) => Encoding.ASCII.GetBytes(text);

    private static byte[] Utf8(string text) => new UTF8Encoding(false).GetBytes(text);

    private static string Ed25519Pkcs8Pem(Ed25519Key key, string? password)
    {
        // The key itself is an OCTET STRING holding the 32-byte seed.
        var info = new System.Security.Cryptography.Pkcs.Pkcs8PrivateKeyInfo(new Oid("1.3.101.112"), null, (byte[])[0x04, 0x20, .. key.Seed]);
        return password is null
            ? PemEncoding.WriteString("PRIVATE KEY", info.Encode())
            : PemEncoding.WriteString("ENCRYPTED PRIVATE KEY", info.Encrypt(password, KeyProtection));
    }

    private static string Pkcs8Pem(AsymmetricAlgorithm key, string? password) =>
        password is null ? key.ExportPkcs8PrivateKeyPem() : key.ExportEncryptedPkcs8PrivateKeyPem(password, KeyProtection);

    private static string TraditionalPem(AsymmetricAlgorithm key) => key switch
    {
        RSA rsa => rsa.ExportRSAPrivateKeyPem(),
        ECDsa ec => ec.ExportECPrivateKeyPem(),
        _ => throw new CertificateInputException("Format", "This key type has no traditional format."),
    };

    private static byte[] Pfx(X509Certificate2 certificate, AsymmetricAlgorithm key, List<X509Certificate2> chain, string password, bool legacy)
    {
        using var withKey = key switch
        {
            RSA rsa => certificate.CopyWithPrivateKey(rsa),
            ECDsa ec => certificate.CopyWithPrivateKey(ec),
            _ => throw new CertificateInputException("Format", "This key type cannot be put in a PFX file."),
        };

        var collection = new X509Certificate2Collection((X509Certificate2[])[withKey, .. chain]);
        return collection.ExportPkcs12(
            legacy ? Pkcs12ExportPbeParameters.Pkcs12TripleDesSha1 : Pkcs12ExportPbeParameters.Pbes2Aes256Sha256,
            password);
    }
}
