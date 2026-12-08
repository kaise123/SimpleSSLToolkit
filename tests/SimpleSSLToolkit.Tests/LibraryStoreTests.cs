using System.Security.Cryptography.X509Certificates;
using System.Text;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Defaults;
using SimpleSSLToolkit.Core.Library;

namespace SimpleSSLToolkit.Tests;

public sealed class LibraryStoreTests : IDisposable
{
    private static readonly CertificateEngine Engine = new(new CryptoDefaults { KeyType = "ECDSA" });

    private readonly string _temp = Directory.CreateTempSubdirectory("sslkit-library-").FullName;
    private readonly LibraryStore _library;
    private readonly X509Certificate2 _root;
    private readonly X509Certificate2 _otherRoot;

    public LibraryStoreTests()
    {
        _library = new LibraryStore(_temp);
        _root = Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo("Test Root CA")));
        _otherRoot = Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo("Unrelated CA")));
    }

    public void Dispose()
    {
        _root.Dispose();
        _otherRoot.Dispose();
        Directory.Delete(_temp, recursive: true);
    }

    private PendingRequest Request(string name, params string[] extra)
    {
        var result = Engine.CreateRequest(new CertificateDetails(new SubjectInfo(name)) { AlternativeNames = extra });
        return _library.AddPending(result);
    }

    /// <summary>Plays the provider: signs the pending request and returns the certificate.</summary>
    private X509Certificate2 Sign(PendingRequest pending) =>
        Engine.IssueFromRequest(_root, File.ReadAllText(pending.CsrPath));

    private static byte[] Pem(params X509Certificate2[] certificates) =>
        Encoding.ASCII.GetBytes(CertificateFile.ToPem(certificates));

    [Fact]
    public void Pending_request_is_saved_as_plain_files_and_listed()
    {
        var pending = Request("www.example.com", "example.com", "10.0.0.5");

        Assert.Equal("www.example.com", pending.Name);
        Assert.Equal(["www.example.com", "example.com", "10.0.0.5"], pending.Names);
        Assert.Equal("ECDSA P-256", pending.KeyDescription);
        Assert.InRange(pending.Created, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddSeconds(1));
        Assert.Matches(@"^\d{8}-\d{6}-www\.example\.com-[0-9a-f]{4}$", pending.Id);

        Assert.StartsWith("-----BEGIN CERTIFICATE REQUEST-----", File.ReadAllText(pending.CsrPath));
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", File.ReadAllText(pending.KeyPath));

        // A fresh store over the same folder sees the same thing: nothing is held only in memory.
        Assert.Equal(pending.Id, Assert.Single(new LibraryStore(_temp).ListPending()).Id);
    }

    [Fact]
    public void Wildcard_names_get_a_safe_folder_name()
    {
        Assert.Contains("-wildcard.example.com-", Request("*.example.com").Id);
    }

    [Fact]
    public void Completing_moves_the_request_into_the_library_with_its_key()
    {
        var pending = Request("www.example.com");
        var keyPem = File.ReadAllText(pending.KeyPath);
        using var issued = Sign(pending);

        var result = _library.Complete(Pem(issued));

        Assert.Equal("www.example.com", result.RequestName);
        Assert.Empty(_library.ListPending());
        Assert.False(Directory.Exists(pending.Folder));

        var stored = Assert.Single(_library.ListCertificates());
        Assert.Equal(result.Certificate, stored with { Names = result.Certificate.Names });
        Assert.Equal("www.example.com", stored.Name);
        Assert.Equal("Test Root CA", stored.Issuer);
        Assert.Equal(["www.example.com"], stored.Names);
        Assert.True(stored.HasPrivateKey);
        Assert.False(stored.IsAuthority);
        Assert.False(stored.IsSelfSigned);
        Assert.Equal(0, stored.ChainLength);
        Assert.Equal(issued.Thumbprint, stored.Sha1Thumbprint);
        Assert.Equal(64, stored.Sha256Fingerprint.Length);
        Assert.Equal(issued.NotAfter.ToUniversalTime(), stored.NotAfter.UtcDateTime);

        Assert.Equal(keyPem, File.ReadAllText(stored.KeyPath));
        using var saved = X509Certificate2.CreateFromPemFile(stored.CertificatePath, stored.KeyPath);
        Assert.True(saved.HasPrivateKey);
        Assert.Equal(issued.Thumbprint, saved.Thumbprint);
    }

    [Fact]
    public void The_matching_request_is_found_among_several()
    {
        var first = Request("one.example.com");
        var second = Request("two.example.com");
        var third = Request("three.example.com");
        using var issued = Sign(second);

        var result = _library.Complete(Pem(issued));

        Assert.Equal("two.example.com", result.RequestName);
        Assert.Equal([third.Id, first.Id], _library.ListPending().Select(p => p.Id).Order().Reverse());
    }

    [Fact]
    public void A_bundle_in_any_order_is_sorted_into_certificate_and_chain()
    {
        // Root -> intermediate -> certificate, delivered jumbled with an unrelated certificate.
        using var intermediateKey = Engine.GenerateKey();
        var intermediateRequest = new CertificateRequest("CN=Test Intermediate CA", (System.Security.Cryptography.ECDsa)intermediateKey, System.Security.Cryptography.HashAlgorithmName.SHA256);
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var intermediatePublic = intermediateRequest.Create(_root, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(30), [1, 2, 3, 4]);
        using var intermediate = intermediatePublic.CopyWithPrivateKey((System.Security.Cryptography.ECDsa)intermediateKey);

        var pending = Request("deep.example.com");
        using var issued = Engine.IssueFromRequest(intermediate, File.ReadAllText(pending.CsrPath), validDays: 10);

        var stored = _library.Complete(Pem(_root, _otherRoot, issued, intermediate)).Certificate;

        Assert.Equal("deep.example.com", stored.Name);
        Assert.Equal(2, stored.ChainLength);
        var chain = CertificateFile.ReadCertificates(File.ReadAllBytes(stored.ChainPath));
        Assert.Equal(["CN=Test Intermediate CA", "CN=Test Root CA"], chain.Select(c => c.Subject));
        Assert.Single(CertificateFile.ReadCertificates(File.ReadAllBytes(stored.CertificatePath)));
    }

    public static TheoryData<string> Formats => ["pem", "der", "p7b", "p7b-pem", "utf16-pem", "bare-base64", "pem-with-notes"];

    [Theory]
    [MemberData(nameof(Formats))]
    public void Certificates_are_accepted_in_every_form_providers_send(string format)
    {
        var pending = Request("www.example.com");
        using var issued = Sign(pending);
        using var rootPublic = X509CertificateLoader.LoadCertificate(_root.RawData);
        var p7b = new X509Certificate2Collection { issued, rootPublic }.Export(X509ContentType.Pkcs7)!;

        var file = format switch
        {
            "pem" => Pem(issued),
            "der" => issued.RawData,
            "p7b" => p7b,
            "p7b-pem" => Encoding.ASCII.GetBytes(System.Security.Cryptography.PemEncoding.WriteString("PKCS7", p7b)),
            "utf16-pem" => [.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes(issued.ExportCertificatePem())],
            "bare-base64" => Encoding.ASCII.GetBytes(Convert.ToBase64String(issued.RawData, Base64FormattingOptions.InsertLineBreaks)),
            "pem-with-notes" => Encoding.UTF8.GetBytes("﻿Your certificate is below.\r\n\r\n" + issued.ExportCertificatePem() + "\r\nThank you.\r\n"),
            _ => throw new ArgumentOutOfRangeException(nameof(format)),
        };

        var stored = _library.Complete(file).Certificate;

        Assert.Equal(issued.Thumbprint, stored.Sha1Thumbprint);
        Assert.Equal(format.StartsWith("p7b") ? 1 : 0, stored.ChainLength);
    }

    [Fact]
    public void A_certificate_for_something_else_is_refused_and_nothing_changes()
    {
        var pending = Request("www.example.com");
        using var unrelated = Engine.CreateSelfSigned(new CertificateDetails(new SubjectInfo("other.example.com")));

        var error = Assert.Throws<CertificateInputException>(() => _library.Complete(Pem(unrelated)));
        Assert.Contains("does not belong to any pending request", error.Message);

        // The provider's CA bundle alone is the classic wrong file.
        Assert.Throws<CertificateInputException>(() => _library.Complete(Pem(_root)));

        Assert.Equal(pending.Id, Assert.Single(_library.ListPending()).Id);
        Assert.Empty(_library.ListCertificates());
    }

    [Theory]
    [InlineData("")]
    [InlineData("hello")]
    [InlineData("-----BEGIN CERTIFICATE-----\nnot base64 at all\n-----END CERTIFICATE-----")]
    [InlineData("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----")]
    public void Files_that_are_not_certificates_are_refused(string content)
    {
        Request("www.example.com");

        var error = Assert.Throws<CertificateInputException>(() => _library.Complete(Encoding.UTF8.GetBytes(content)));
        Assert.Contains("does not contain a certificate", error.Message);
        Assert.Single(_library.ListPending());
    }

    [Fact]
    public void Deleting_a_request_removes_its_key()
    {
        var keep = Request("keep.example.com");
        var remove = Request("remove.example.com");

        _library.DeletePending(remove.Id);

        Assert.False(Directory.Exists(remove.Folder));
        Assert.Equal(keep.Id, Assert.Single(_library.ListPending()).Id);
    }

    [Fact]
    public void Certificates_can_be_added_directly_and_deleted()
    {
        using var selfSigned = Engine.CreateSelfSigned(new CertificateDetails(new SubjectInfo("lab.example.com")));
        using var rootPublic = X509CertificateLoader.LoadCertificate(_root.RawData);

        var withKey = _library.AddCertificate(selfSigned);
        var authority = _library.AddCertificate(rootPublic);

        Assert.True(withKey.HasPrivateKey);
        Assert.True(withKey.IsSelfSigned);
        Assert.False(authority.HasPrivateKey);
        Assert.True(authority.IsAuthority);
        Assert.False(File.Exists(authority.KeyPath));
        Assert.Equal(2, _library.ListCertificates().Count);

        _library.DeleteCertificate(withKey.Id);

        Assert.Equal(authority.Id, Assert.Single(_library.ListCertificates()).Id);
    }

    [Theory]
    [InlineData("..")]
    [InlineData("..\\..\\elsewhere")]
    [InlineData("sub/folder")]
    [InlineData("")]
    public void Delete_cannot_be_pointed_outside_the_library(string id)
    {
        Assert.Throws<ArgumentException>(() => _library.DeletePending(id));
        Assert.Throws<ArgumentException>(() => _library.DeleteCertificate(id));
        Assert.True(Directory.Exists(_temp));
    }

    [Fact]
    public void Damaged_folders_are_skipped_not_fatal()
    {
        var good = Request("good.example.com");
        var broken = Request("broken.example.com");
        File.WriteAllText(broken.CsrPath, "rubbish");
        Directory.CreateDirectory(Path.Combine(_library.CertificatesDirectory, "empty-folder"));

        Assert.Equal(good.Id, Assert.Single(_library.ListPending()).Id);
        Assert.Empty(_library.ListCertificates());
    }
}
