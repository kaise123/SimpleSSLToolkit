using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Defaults;

namespace SimpleSSLToolkit.Tests;

public class CertificateEngineTests
{
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuth = "1.3.6.1.5.5.7.3.2";
    private const string CodeSigning = "1.3.6.1.5.5.7.3.3";

    private static readonly CertificateEngine Engine = new(new CryptoDefaults());

    private static readonly KeySpec Rsa = new(KeyKind.Rsa, 2048);
    private static readonly KeySpec Ecdsa = new(KeyKind.Ecdsa, 256);

    public static TheoryData<KeyKind, int> KeyTypes => new()
    {
        { KeyKind.Rsa, 2048 }, { KeyKind.Rsa, 3072 }, { KeyKind.Ecdsa, 256 }, { KeyKind.Ecdsa, 384 }, { KeyKind.Ecdsa, 521 },
    };

    private static CertificateDetails Site(string name = "www.example.com", KeySpec? key = null) =>
        new(new SubjectInfo(name)) { Key = key };

    private static X509Certificate2 Authority(KeySpec? key = null, int? pathLength = null, int? days = null) =>
        Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo("Test Root CA") { Organization = "Example Ltd", Country = "GB" })
        {
            Key = key, PathLength = pathLength, ValidDays = days,
        });

    private static T Extension<T>(X509Certificate2 certificate) where T : X509Extension =>
        certificate.Extensions.OfType<T>().Single();

    private static string[] Usages(X509Certificate2 certificate) =>
        Extension<X509EnhancedKeyUsageExtension>(certificate).EnhancedKeyUsages.Cast<Oid>().Select(o => o.Value!).ToArray();

    private static string[] DnsNames(X509Certificate2 certificate) =>
        Extension<X509SubjectAlternativeNameExtension>(certificate).EnumerateDnsNames().ToArray();

    /// <summary>Asks the operating system to verify the certificate against the given root.</summary>
    private static void AssertTrustedBy(X509Certificate2 certificate, X509Certificate2 root)
    {
        using var publicRoot = X509CertificateLoader.LoadCertificate(root.RawData);
        using var publicLeaf = X509CertificateLoader.LoadCertificate(certificate.RawData);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(publicRoot);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;

        Assert.True(chain.Build(publicLeaf), string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation.Trim())));
    }

    // ---- Requests ---------------------------------------------------------

    [Theory]
    [MemberData(nameof(KeyTypes))]
    public void Request_is_valid_and_matches_its_key(KeyKind kind, int size)
    {
        var result = Engine.CreateRequest(new CertificateDetails(new SubjectInfo("www.example.com")
        {
            Organization = "Example Ltd", OrganizationalUnit = "IT", Locality = "London", State = "Greater London", Country = "gb",
        })
        {
            AlternativeNames = ["example.com", "10.0.0.5"],
            Key = new KeySpec(kind, size),
        });

        Assert.StartsWith("-----BEGIN CERTIFICATE REQUEST-----", result.CsrPem);
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", result.PrivateKeyPem);

        // Loading verifies the request's signature.
        var loaded = CertificateRequest.LoadSigningRequestPem(result.CsrPem, HashAlgorithmName.SHA256,
            CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);

        // Stored in the conventional order: country first, the name itself last.
        Assert.Equal(
            ["GB", "Greater London", "London", "Example Ltd", "IT", "www.example.com"],
            loaded.SubjectName.EnumerateRelativeDistinguishedNames(reversed: false).Select(n => n.GetSingleElementValue()));

        var names = loaded.CertificateExtensions.OfType<X509SubjectAlternativeNameExtension>().Single();
        Assert.Equal(["www.example.com", "example.com"], names.EnumerateDnsNames());
        Assert.Equal([IPAddress.Parse("10.0.0.5")], names.EnumerateIPAddresses());

        using var key = CertificateEngine.LoadPrivateKey(result.PrivateKeyPem);
        Assert.Equal(size, key.KeySize);
        Assert.Equal(loaded.PublicKey.ExportSubjectPublicKeyInfo(), key.ExportSubjectPublicKeyInfo());
    }

    [Fact]
    public void Each_request_gets_a_new_key()
    {
        Assert.NotEqual(Engine.CreateRequest(Site()).PrivateKeyPem, Engine.CreateRequest(Site()).PrivateKeyPem);
    }

    // ---- Self-signed ------------------------------------------------------

    [Theory]
    [MemberData(nameof(KeyTypes))]
    public void Self_signed_certificate_is_complete(KeyKind kind, int size)
    {
        using var certificate = Engine.CreateSelfSigned(Site(key: new KeySpec(kind, size)) with { AlternativeNames = ["*.example.com"] }, validDays: 90);

        Assert.Equal(certificate.Subject, certificate.Issuer);
        Assert.True(certificate.HasPrivateKey);
        Assert.Equal(90, (certificate.NotAfter - certificate.NotBefore).TotalDays, precision: 3);
        Assert.InRange(certificate.NotBefore.ToUniversalTime(), DateTime.UtcNow.AddMinutes(-10), DateTime.UtcNow);

        Assert.Equal(["www.example.com", "*.example.com"], DnsNames(certificate));
        Assert.Equal([ServerAuth], Usages(certificate));
        Assert.False(Extension<X509BasicConstraintsExtension>(certificate).CertificateAuthority);
        Assert.True(Extension<X509KeyUsageExtension>(certificate).KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature));

        AssertTrustedBy(certificate, certificate);

        // The private key can be exported and belongs to the certificate.
        using var key = CertificateEngine.LoadPrivateKey(CertificateEngine.ExportPrivateKeyPem(certificate));
        Assert.True(CertificateEngine.KeyMatches(certificate, key));
    }

    [Fact]
    public void Defaults_decide_key_and_validity_when_nothing_is_chosen()
    {
        var engine = new CertificateEngine(new CryptoDefaults { KeyType = "ECDSA", EcdsaCurve = "P-384", Hash = "SHA384", CertificateValidityDays = 30 });

        using var certificate = engine.CreateSelfSigned(Site());

        Assert.Equal(384, certificate.GetECDsaPublicKey()!.KeySize);
        Assert.Equal("1.2.840.10045.4.3.3", certificate.SignatureAlgorithm.Value); // ECDSA with SHA-384
        Assert.Equal(30, (certificate.NotAfter - certificate.NotBefore).TotalDays, precision: 3);
    }

    [Theory]
    [InlineData(CertificatePurpose.Server, new[] { ServerAuth })]
    [InlineData(CertificatePurpose.Client, new[] { ClientAuth })]
    [InlineData(CertificatePurpose.ServerAndClient, new[] { ServerAuth, ClientAuth })]
    [InlineData(CertificatePurpose.CodeSigning, new[] { CodeSigning })]
    public void Purpose_sets_the_usages(CertificatePurpose purpose, string[] expected)
    {
        using var certificate = Engine.CreateSelfSigned(Site(key: Ecdsa) with { Purpose = purpose });

        Assert.Equal(expected, Usages(certificate));
    }

    [Fact]
    public void Non_server_certificates_may_have_a_plain_name_and_no_host_names()
    {
        using var certificate = Engine.CreateSelfSigned(
            new CertificateDetails(new SubjectInfo("Jane Smith") { Email = "jane@example.com" }) { Purpose = CertificatePurpose.Client, Key = Ecdsa });

        Assert.Contains("CN=Jane Smith", certificate.Subject);
        Assert.Empty(certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>());
    }

    [Fact]
    public void Serial_numbers_are_positive_and_unique()
    {
        var serials = Enumerable.Range(0, 20).Select(_ =>
        {
            using var certificate = Engine.CreateSelfSigned(Site(key: Ecdsa));
            return certificate.SerialNumberBytes.ToArray();
        }).ToList();

        Assert.All(serials, s => Assert.InRange(s[0], (byte)0x01, (byte)0x7F));
        Assert.Equal(20, serials.Select(Convert.ToHexString).Distinct().Count());
    }

    // ---- Authority --------------------------------------------------------

    [Fact]
    public void Authority_can_sign_and_is_marked_as_one()
    {
        using var authority = Authority(pathLength: 0);

        var constraints = Extension<X509BasicConstraintsExtension>(authority);
        Assert.True(constraints.CertificateAuthority);
        Assert.True(constraints.Critical);
        Assert.True(constraints.HasPathLengthConstraint);
        Assert.Equal(0, constraints.PathLengthConstraint);
        Assert.True(Extension<X509KeyUsageExtension>(authority).KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign));
        Assert.Equal(3650, (authority.NotAfter - authority.NotBefore).TotalDays, precision: 3);
        Assert.True(authority.HasPrivateKey);
        AssertTrustedBy(authority, authority);
    }

    [Theory]
    [InlineData(KeyKind.Rsa, 2048, KeyKind.Rsa, 2048)]
    [InlineData(KeyKind.Rsa, 2048, KeyKind.Ecdsa, 256)]
    [InlineData(KeyKind.Ecdsa, 384, KeyKind.Rsa, 2048)]
    [InlineData(KeyKind.Ecdsa, 256, KeyKind.Ecdsa, 384)]
    public void Issued_certificate_chains_to_its_authority(KeyKind caKind, int caSize, KeyKind kind, int size)
    {
        using var authority = Authority(new KeySpec(caKind, caSize));
        using var certificate = Engine.Issue(authority, Site("server01", new KeySpec(kind, size)) with { AlternativeNames = ["192.168.1.10"] });

        Assert.Equal(authority.Subject, certificate.Issuer);
        Assert.True(certificate.HasPrivateKey);
        Assert.False(Extension<X509BasicConstraintsExtension>(certificate).CertificateAuthority);
        Assert.Equal(["server01"], DnsNames(certificate));
        Assert.Equal(
            Extension<X509SubjectKeyIdentifierExtension>(authority).SubjectKeyIdentifierBytes.ToArray(),
            Extension<X509AuthorityKeyIdentifierExtension>(certificate).KeyIdentifier!.Value.ToArray());

        AssertTrustedBy(certificate, authority);

        using var other = Authority(Ecdsa);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(X509CertificateLoader.LoadCertificate(other.RawData));
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        Assert.False(chain.Build(X509CertificateLoader.LoadCertificate(certificate.RawData)), "A different authority must not be trusted.");
    }

    [Fact]
    public void Signing_a_request_uses_the_requesters_key_and_names()
    {
        using var authority = Authority();
        var request = Engine.CreateRequest(Site("intranet.example.com", Ecdsa) with { AlternativeNames = ["wiki.example.com"] });

        using var certificate = Engine.IssueFromRequest(authority, request.CsrPem, validDays: 30);

        Assert.False(certificate.HasPrivateKey);
        Assert.Contains("CN=intranet.example.com", certificate.Subject);
        Assert.Equal(["intranet.example.com", "wiki.example.com"], DnsNames(certificate));
        AssertTrustedBy(certificate, authority);

        using var key = CertificateEngine.LoadPrivateKey(request.PrivateKeyPem);
        Assert.True(CertificateEngine.KeyMatches(certificate, key));

        using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.False(CertificateEngine.KeyMatches(certificate, stranger));
    }

    [Fact]
    public void A_request_cannot_make_itself_an_authority()
    {
        using var authority = Authority();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var greedy = new CertificateRequest("CN=evil.example.com", key, HashAlgorithmName.SHA256);
        greedy.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        greedy.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));

        using var certificate = Engine.IssueFromRequest(authority, greedy.CreateSigningRequestPem());

        Assert.False(Extension<X509BasicConstraintsExtension>(certificate).CertificateAuthority);
        Assert.False(Extension<X509KeyUsageExtension>(certificate).KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign));
        Assert.Equal(["evil.example.com"], DnsNames(certificate));
    }

    [Fact]
    public void An_altered_request_is_refused()
    {
        using var authority = Authority(Ecdsa);
        var pem = Engine.CreateRequest(Site(key: Ecdsa)).CsrPem;
        var fields = PemEncoding.Find(pem);
        var der = Convert.FromBase64String(pem[fields.Base64Data]);
        der[40] ^= 0x01; // Inside the subject name, which the signature covers.
        var altered = PemEncoding.WriteString("CERTIFICATE REQUEST", der);

        var error = Assert.Throws<CertificateInputException>(() => Engine.IssueFromRequest(authority, altered));
        Assert.Equal("Request", error.Field);
        Assert.Throws<CertificateInputException>(() => Engine.IssueFromRequest(authority, "not a request"));
    }

    [Fact]
    public void A_request_with_a_weak_key_is_refused()
    {
        using var authority = Authority(Ecdsa);
        using var weak = RSA.Create(1024);
        var request = new CertificateRequest("CN=old.example.com", weak, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var error = Assert.Throws<CertificateInputException>(() => Engine.IssueFromRequest(authority, request.CreateSigningRequestPem()));
        Assert.Contains("1024", error.Message);
    }

    [Fact]
    public void An_ordinary_certificate_cannot_sign()
    {
        using var ordinary = Engine.CreateSelfSigned(Site(key: Ecdsa));

        var error = Assert.Throws<CertificateInputException>(() => Engine.Issue(ordinary, Site("other.example.com", Ecdsa)));
        Assert.Equal("Authority", error.Field);
    }

    [Fact]
    public void An_authority_without_its_key_cannot_sign()
    {
        using var authority = Authority(Ecdsa);
        using var publicOnly = X509CertificateLoader.LoadCertificate(authority.RawData);

        var error = Assert.Throws<CertificateInputException>(() => Engine.Issue(publicOnly, Site(key: Ecdsa)));
        Assert.Equal("Authority", error.Field);
    }

    [Fact]
    public void A_certificate_cannot_outlive_its_authority()
    {
        using var authority = Authority(Ecdsa, days: 100);

        var error = Assert.Throws<CertificateInputException>(() => Engine.Issue(authority, Site(key: Ecdsa), validDays: 365));
        Assert.Equal("ValidDays", error.Field);
        Assert.Matches("Choose (99|100) days or fewer", error.Message);

        using var fits = Engine.Issue(authority, Site(key: Ecdsa), validDays: 99);
        AssertTrustedBy(fits, authority);
    }

    [Fact]
    public void An_expired_authority_cannot_sign()
    {
        var lastYear = new CertificateEngine(new CryptoDefaults(), new FixedClock(DateTimeOffset.UtcNow.AddYears(-1)));
        using var authority = lastYear.CreateAuthority(new AuthorityDetails(new SubjectInfo("Old CA")) { Key = Ecdsa, ValidDays = 30 });

        var error = Assert.Throws<CertificateInputException>(() => Engine.Issue(authority, Site(key: Ecdsa), validDays: 1));
        Assert.Contains("expired", error.Message);
    }

    // ---- Input checks -----------------------------------------------------

    [Theory]
    [InlineData("", "CommonName")]
    [InlineData("   ", "CommonName")]
    [InlineData("my server", "CommonName")]
    [InlineData("under_score.example.com", "CommonName")]
    [InlineData("-bad.example.com", "CommonName")]
    [InlineData("a..example.com", "CommonName")]
    [InlineData("www.*.example.com", "CommonName")]
    [InlineData("999.1.1.1", "CommonName")]
    public void Bad_server_names_are_refused(string name, string field)
    {
        var error = Assert.Throws<CertificateInputException>(() => Engine.CreateRequest(Site(name, Ecdsa)));
        Assert.Equal(field, error.Field);
    }

    [Fact]
    public void Bad_details_are_refused_with_the_field_named()
    {
        static string FieldOf(Action act) => Assert.Throws<CertificateInputException>(act).Field;

        Assert.Equal("AlternativeNames", FieldOf(() => Engine.CreateRequest(Site(key: Ecdsa) with { AlternativeNames = ["not a name"] })));
        Assert.Equal("Country", FieldOf(() => Engine.CreateRequest(new CertificateDetails(new SubjectInfo("a.example.com") { Country = "GBR" }))));
        Assert.Equal("Email", FieldOf(() => Engine.CreateRequest(new CertificateDetails(new SubjectInfo("a.example.com") { Email = "nobody" }))));
        Assert.Equal("Key", FieldOf(() => Engine.CreateRequest(Site(key: new KeySpec(KeyKind.Rsa, 1024)))));
        Assert.Equal("Key", FieldOf(() => Engine.CreateRequest(Site(key: new KeySpec(KeyKind.Rsa, 2000)))));
        Assert.Equal("Key", FieldOf(() => Engine.CreateRequest(Site(key: new KeySpec(KeyKind.Ecdsa, 123)))));
        Assert.Equal("Hash", FieldOf(() => Engine.CreateRequest(Site(key: Ecdsa) with { Hash = HashAlgorithmName.SHA1 })));
        Assert.Equal("ValidDays", FieldOf(() => Engine.CreateSelfSigned(Site(key: Ecdsa), validDays: 0)));
        Assert.Equal("PathLength", FieldOf(() => Authority(Ecdsa, pathLength: -1)));
        Assert.Equal("PrivateKey", FieldOf(() => CertificateEngine.LoadPrivateKey("nonsense")));
    }

    [Fact]
    public void Raising_the_minimum_key_size_is_enforced()
    {
        var strict = new CertificateEngine(new CryptoDefaults { MinimumRsaKeySize = 3072, RsaKeySize = 3072 });

        Assert.Throws<CertificateInputException>(() => strict.CreateRequest(Site(key: Rsa)));
    }

    [Theory]
    [InlineData("WWW.Example.COM", NameKind.Dns, "www.example.com")]
    [InlineData(" example.com. ", NameKind.Dns, "example.com")]
    [InlineData("*.example.com", NameKind.Dns, "*.example.com")]
    [InlineData("localhost", NameKind.Dns, "localhost")]
    [InlineData("bücher.example", NameKind.Dns, "xn--bcher-kva.example")]
    [InlineData(" 192.168.1.10 ", NameKind.IpAddress, "192.168.1.10")]
    [InlineData("2001:DB8::1", NameKind.IpAddress, "2001:db8::1")]
    public void Names_are_tidied_into_standard_form(string input, NameKind kind, string expected)
    {
        Assert.Equal(new HostName(kind, expected), NameRules.Parse(input));
    }

    [Theory]
    [InlineData("1")]
    [InlineData("1.2.3")]
    [InlineData("*")]
    [InlineData("*.")]
    [InlineData("192.168.001.010")]
    [InlineData("exa mple.com")]
    [InlineData("http://example.com")]
    [InlineData(null)]
    public void Things_that_are_not_names_are_rejected(string? input)
    {
        // "1" and "1.2.3" are valid single labels or host names in DNS terms, so only the rest must be null.
        var parsed = NameRules.Parse(input);
        if (input is "1" or "1.2.3")
            Assert.Equal(NameKind.Dns, parsed!.Kind);
        else
            Assert.Null(parsed);
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
