using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Defaults;
using SimpleSSLToolkit.Core.Formats;

namespace SimpleSSLToolkit.Tests;

public sealed class ConversionTests : IDisposable
{
    private static readonly CertificateEngine Engine = new(new CryptoDefaults());

    private readonly X509Certificate2 _root;
    private readonly X509Certificate2 _unrelated;

    public ConversionTests()
    {
        _root = Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo("Test Root CA")) { Key = new KeySpec(KeyKind.Ecdsa, 256) });
        _unrelated = Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo("Unrelated CA")) { Key = new KeySpec(KeyKind.Ecdsa, 256) });
    }

    public void Dispose()
    {
        _root.Dispose();
        _unrelated.Dispose();
    }

    public static TheoryData<KeyKind, int> Keys => new() { { KeyKind.Rsa, 2048 }, { KeyKind.Ecdsa, 256 }, { KeyKind.Ecdsa, 384 } };

    /// <summary>A certificate with its key and its chain, as the toolkit would hold it.</summary>
    private FileContents Source(KeyKind kind = KeyKind.Ecdsa, int size = 256, bool withKey = true, bool withChain = true)
    {
        using var issued = Engine.Issue(_root, new CertificateDetails(new SubjectInfo("www.example.com")) { Key = new KeySpec(kind, size) });
        var pem = issued.ExportCertificatePem() + "\n"
                  + (withChain ? _root.ExportCertificatePem() + "\n" : "")
                  + (withKey ? CertificateEngine.ExportPrivateKeyPem(issued) + "\n" : "");
        return FileInspector.Inspect(Encoding.ASCII.GetBytes(pem));
    }

    private static FileContents Convert(FileContents source, ExportFormat format, string? password = null, bool chain = true, bool legacy = false, string? reopenWith = null)
    {
        var file = Exporter.Export(source, new ExportOptions(format) { Password = password, IncludeChain = chain, LegacyEncryption = legacy });
        return FileInspector.Inspect(file.Content, reopenWith ?? password);
    }

    private static void AssertSameKey(FileContents expected, FileContents actual) =>
        Assert.Equal(expected.PrivateKey!.ExportSubjectPublicKeyInfo(), actual.PrivateKey!.ExportSubjectPublicKeyInfo());

    // ---- Every format, there and back ------------------------------------

    [Theory]
    [MemberData(nameof(Keys))]
    public void Pfx_carries_certificate_chain_and_key(KeyKind kind, int size)
    {
        using var source = Source(kind, size);

        using var result = Convert(source, ExportFormat.Pfx, "s3cret!");

        Assert.Equal(FileKind.Pfx, result.Kind);
        Assert.Equal(source.Certificate!.Thumbprint, result.Certificate!.Thumbprint);
        Assert.Equal("Test Root CA", CertificateInfo.DisplayName(Assert.Single(result.Others).SubjectName));
        AssertSameKey(source, result);
        Assert.True(CertificateEngine.KeyMatches(result.Certificate, result.PrivateKey!));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Pfx_protection_style_follows_the_legacy_option(bool legacy)
    {
        using var source = Source(KeyKind.Rsa, 2048);

        var file = Exporter.Export(source, new ExportOptions(ExportFormat.Pfx) { Password = "pw", LegacyEncryption = legacy });

        var info = System.Security.Cryptography.Pkcs.Pkcs12Info.Decode(file.Content, out _);
        Assert.Equal(System.Security.Cryptography.Pkcs.Pkcs12IntegrityMode.Password, info.IntegrityMode);
        // 1.2.840.113549.1.12.1.3 is the old 3DES scheme; 1.2.840.113549.1.5.13 is modern PBES2.
        var hex = System.Convert.ToHexString(file.Content);
        Assert.Equal(legacy, hex.Contains("2A864886F70D010C0103"));
        Assert.Equal(!legacy, hex.Contains("2A864886F70D01050D"));

        using var reopened = FileInspector.Inspect(file.Content, "pw");
        AssertSameKey(source, reopened);
    }

    [Fact]
    public void Pfx_needs_a_password_to_make_and_to_open()
    {
        using var source = Source();

        var error = Assert.Throws<CertificateInputException>(() => Exporter.Export(source, new ExportOptions(ExportFormat.Pfx)));
        Assert.Equal("Password", error.Field);

        var file = Exporter.Export(source, new ExportOptions(ExportFormat.Pfx) { Password = "right" });

        using var noPassword = FileInspector.Inspect(file.Content);
        Assert.Equal(FileKind.Pfx, noPassword.Kind);
        Assert.True(noPassword.NeedsPassword);
        Assert.False(noPassword.HasAnything);

        using var wrong = FileInspector.Inspect(file.Content, "wrong");
        Assert.True(wrong.WrongPassword);
        Assert.False(wrong.NeedsPassword);

        using var right = FileInspector.Inspect(file.Content, "right");
        Assert.True(right.HasAnything);
        Assert.False(right.NeedsPassword || right.WrongPassword);
    }

    [Theory]
    [InlineData(true, "pem", 1)]
    [InlineData(false, "crt", 0)]
    public void Pem_certificate_optionally_includes_the_chain(bool chain, string extension, int others)
    {
        using var source = Source();

        var file = Exporter.Export(source, new ExportOptions(ExportFormat.PemCertificate) { IncludeChain = chain });
        using var result = FileInspector.Inspect(file.Content);

        Assert.Equal(extension, file.Extension);
        Assert.StartsWith("-----BEGIN CERTIFICATE-----", Encoding.ASCII.GetString(file.Content));
        Assert.Equal(FileKind.PemCertificates, result.Kind);
        Assert.Equal(source.Certificate!.Thumbprint, result.Certificate!.Thumbprint);
        Assert.Equal(others, result.Others.Count);
        Assert.Null(result.PrivateKey);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("pw")]
    public void Combined_pem_holds_everything_with_the_key_optionally_protected(string? password)
    {
        using var source = Source(KeyKind.Rsa, 2048);

        var file = Exporter.Export(source, new ExportOptions(ExportFormat.PemWithKey) { Password = password });
        var text = Encoding.ASCII.GetString(file.Content);
        using var result = FileInspector.Inspect(file.Content, password);

        Assert.Contains(password is null ? "-----BEGIN PRIVATE KEY-----" : "-----BEGIN ENCRYPTED PRIVATE KEY-----", text);
        Assert.Equal(FileKind.PemBundle, result.Kind);
        Assert.Equal(source.Certificate!.Thumbprint, result.Certificate!.Thumbprint);
        Assert.Single(result.Others);
        AssertSameKey(source, result);

        if (password is not null)
        {
            using var locked = FileInspector.Inspect(file.Content);
            Assert.True(locked.NeedsPassword);
            Assert.NotNull(locked.Certificate); // The certificate is readable without the password.
            Assert.Null(locked.PrivateKey);
        }
    }

    [Fact]
    public void Der_holds_only_the_certificate()
    {
        using var source = Source();

        var file = Exporter.Export(source, new ExportOptions(ExportFormat.DerCertificate));
        using var result = FileInspector.Inspect(file.Content);

        Assert.Equal("cer", file.Extension);
        Assert.Equal(source.Certificate!.RawData, file.Content);
        Assert.Equal(FileKind.DerCertificate, result.Kind);
        Assert.Empty(result.Others);
    }

    [Fact]
    public void P7b_holds_certificate_and_chain_but_never_the_key()
    {
        using var source = Source();

        using var result = Convert(source, ExportFormat.P7b);

        Assert.Equal(FileKind.P7b, result.Kind);
        Assert.Equal(source.Certificate!.Thumbprint, result.Certificate!.Thumbprint);
        Assert.Single(result.Others);
        Assert.Null(result.PrivateKey);
    }

    [Theory]
    [MemberData(nameof(Keys))]
    public void Keys_convert_between_modern_and_traditional_encodings(KeyKind kind, int size)
    {
        using var source = Source(kind, size);
        var traditionalLabel = kind == KeyKind.Rsa ? "-----BEGIN RSA PRIVATE KEY-----" : "-----BEGIN EC PRIVATE KEY-----";

        var traditional = Exporter.Export(source, new ExportOptions(ExportFormat.KeyTraditional));
        Assert.StartsWith(traditionalLabel, Encoding.ASCII.GetString(traditional.Content));
        using var fromTraditional = FileInspector.Inspect(traditional.Content);
        Assert.Equal(FileKind.PrivateKey, fromTraditional.Kind);
        AssertSameKey(source, fromTraditional);

        // ...and back to the modern encoding from a file that holds only the key.
        var modern = Exporter.Export(fromTraditional, new ExportOptions(ExportFormat.KeyPkcs8));
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", Encoding.ASCII.GetString(modern.Content));
        using var fromModern = FileInspector.Inspect(modern.Content);
        AssertSameKey(source, fromModern);

        var locked = Exporter.Export(source, new ExportOptions(ExportFormat.KeyPkcs8) { Password = "pw" });
        Assert.StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----", Encoding.ASCII.GetString(locked.Content));
        using var wrong = FileInspector.Inspect(locked.Content, "nope");
        Assert.True(wrong.WrongPassword);
        using var opened = FileInspector.Inspect(locked.Content, "pw");
        AssertSameKey(source, opened);
    }

    // ---- What is on offer --------------------------------------------------

    [Fact]
    public void Only_formats_the_content_can_fill_are_offered()
    {
        using var full = Source();
        using var certificateOnly = Source(withKey: false);
        using var keyOnly = FileInspector.Inspect(Exporter.Export(full, new ExportOptions(ExportFormat.KeyPkcs8)).Content);

        Assert.Equal(
            [ExportFormat.Pfx, ExportFormat.PemCertificate, ExportFormat.PemWithKey, ExportFormat.DerCertificate, ExportFormat.P7b, ExportFormat.KeyPkcs8, ExportFormat.KeyTraditional],
            Exporter.Available(full));
        Assert.Equal([ExportFormat.PemCertificate, ExportFormat.DerCertificate, ExportFormat.P7b], Exporter.Available(certificateOnly));
        Assert.Equal([ExportFormat.KeyPkcs8, ExportFormat.KeyTraditional, ExportFormat.OpenSshKey, ExportFormat.PuttyKey, ExportFormat.SshPublicKey], Exporter.Available(keyOnly));

        Assert.Throws<CertificateInputException>(() => Exporter.Export(certificateOnly, new ExportOptions(ExportFormat.Pfx) { Password = "pw" }));
        Assert.Throws<CertificateInputException>(() => Exporter.Export(keyOnly, new ExportOptions(ExportFormat.DerCertificate)));
    }

    // ---- Reading whatever turns up ----------------------------------------

    [Fact]
    public void The_main_certificate_is_found_whatever_the_order()
    {
        using var issued = Engine.Issue(_root, new CertificateDetails(new SubjectInfo("www.example.com")) { Key = new KeySpec(KeyKind.Ecdsa, 256) });
        var jumbled = _unrelated.ExportCertificatePem() + "\n" + _root.ExportCertificatePem() + "\n" + issued.ExportCertificatePem();

        using var withoutKey = FileInspector.Inspect(Encoding.ASCII.GetBytes(jumbled));
        Assert.Equal("PEM file with 3 certificates", withoutKey.FormatName);
        Assert.Equal(issued.Thumbprint, withoutKey.Certificate!.Thumbprint);
        Assert.Equal(["CN=Test Root CA", "CN=Unrelated CA"], withoutKey.Others.Select(c => c.Subject));

        // Unrelated certificates are read, but never written into an exported chain.
        using var exported = Convert(withoutKey, ExportFormat.P7b);
        Assert.Equal("CN=Test Root CA", Assert.Single(exported.Others).Subject);

        // With a key present, the certificate that matches it wins even if it is an authority.
        var rootWithKey = jumbled + "\n" + CertificateEngine.ExportPrivateKeyPem(_root);
        using var withKey = FileInspector.Inspect(Encoding.ASCII.GetBytes(rootWithKey));
        Assert.Equal(_root.Thumbprint, withKey.Certificate!.Thumbprint);
    }

    [Fact]
    public void Requests_public_keys_and_rubbish_are_named_for_what_they_are()
    {
        var request = Engine.CreateRequest(new CertificateDetails(new SubjectInfo("www.example.com")) { Key = new KeySpec(KeyKind.Ecdsa, 256) });
        using var csr = FileInspector.Inspect(Encoding.ASCII.GetBytes(request.CsrPem));
        Assert.Equal(FileKind.CertificateRequest, csr.Kind);
        Assert.NotNull(csr.RequestPem);
        Assert.Empty(Exporter.Available(csr));

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var publicKey = FileInspector.Inspect(Encoding.ASCII.GetBytes(key.ExportSubjectPublicKeyInfoPem()));
        Assert.Equal(FileKind.PublicKey, publicKey.Kind);
        Assert.Contains("public key on its own", publicKey.Problem);

        foreach (var rubbish in new[] { Array.Empty<byte>(), "hello world"u8.ToArray(), new byte[] { 0x30, 0x03, 0x02, 0x01, 0x00 }, "-----BEGIN NOTHING-----\nAAAA\n-----END NOTHING-----"u8.ToArray() })
        {
            using var result = FileInspector.Inspect(rubbish);
            Assert.Equal(FileKind.Unknown, result.Kind);
            Assert.False(result.HasAnything);
            Assert.NotNull(result.Problem);
        }
    }

    [Fact]
    public void Old_style_encrypted_keys_ask_for_their_password()
    {
        const string legacy = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123456789ABCDEF0123456789ABCDEF\n\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-----END RSA PRIVATE KEY-----\n";

        using var result = FileInspector.Inspect(Encoding.ASCII.GetBytes(legacy));

        Assert.Null(result.PrivateKey);
        Assert.True(result.NeedsPassword);
        Assert.Equal(FileKind.PrivateKey, result.Kind);
    }

    [Fact]
    public void Binary_keys_and_requests_are_recognised()
    {
        using var rsa = RSA.Create(2048);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=binary.example.com", ec, HashAlgorithmName.SHA256);

        using var pkcs8 = FileInspector.Inspect(rsa.ExportPkcs8PrivateKey());
        using var pkcs1 = FileInspector.Inspect(rsa.ExportRSAPrivateKey());
        using var sec1 = FileInspector.Inspect(ec.ExportECPrivateKey());
        using var csr = FileInspector.Inspect(request.CreateSigningRequest());
        var encrypted = ec.ExportEncryptedPkcs8PrivateKey("pw", new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000));
        using var locked = FileInspector.Inspect(encrypted);
        using var opened = FileInspector.Inspect(encrypted, "pw");

        Assert.Equal("Private key (PKCS#8, binary)", pkcs8.FormatName);
        Assert.Equal("Private key (traditional, binary)", pkcs1.FormatName);
        Assert.IsAssignableFrom<RSA>(pkcs1.PrivateKey);
        Assert.IsAssignableFrom<ECDsa>(sec1.PrivateKey);
        Assert.Equal(FileKind.CertificateRequest, csr.Kind);
        Assert.True(locked.NeedsPassword);
        Assert.NotNull(opened.PrivateKey);
    }

    [Fact]
    public void A_pfx_made_by_windows_itself_can_be_read()
    {
        using var source = Source(KeyKind.Rsa, 2048);
        using var withKey = source.Certificate!.CopyWithPrivateKey((RSA)source.PrivateKey!);
        var windowsPfx = withKey.Export(X509ContentType.Pfx, "pw")!;

        using var result = FileInspector.Inspect(windowsPfx, "pw");

        Assert.Equal(source.Certificate!.Thumbprint, result.Certificate!.Thumbprint);
        AssertSameKey(source, result);
    }
}
