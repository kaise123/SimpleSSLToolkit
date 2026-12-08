using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.App.ViewModels;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Defaults;
using SimpleSSLToolkit.Core.Library;

namespace SimpleSSLToolkit.Tests;

public sealed class AuthorityScreenTests : IDisposable
{
    private readonly TestEnvironment _app = new();

    public void Dispose() => _app.Dispose();

    private StoredCertificate Stored(string name) => _app.Services.Library.ListCertificates().Single(c => c.Name == name);

    private static X509Certificate2 Load(StoredCertificate stored) =>
        CertificateFile.ReadCertificates(File.ReadAllBytes(stored.CertificatePath))[0];

    /// <summary>True when the certificate chains to the given root and nothing else is wrong with it.</summary>
    private static bool ChainsTo(StoredCertificate stored, StoredCertificate root)
    {
        using var certificate = Load(stored);
        using var rootCertificate = Load(root);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(rootCertificate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        foreach (var extra in LibraryStore.LoadChain(stored))
            chain.ChainPolicy.ExtraStore.Add(extra);
        return chain.Build(certificate);
    }

    private async Task<AuthorityViewModel> WithAuthorityAsync(string name = "Test Root CA")
    {
        var screen = _app.Open<AuthorityViewModel>();
        screen.StartCreateCommand.Execute(null);
        screen.AuthorityForm.CommonName = name;
        screen.AuthorityForm.SelectedKey = screen.AuthorityForm.KeyOptions.Single(k => k.Spec == new KeySpec(KeyKind.Ecdsa, 256));
        await screen.CreateAuthorityCommand.ExecuteAsync(null);
        Assert.Null(screen.ErrorMessage);
        return screen;
    }

    // ---- Self-signed ------------------------------------------------------

    [Fact]
    public async Task Self_signed_certificate_needs_only_a_name_and_lands_in_the_library()
    {
        var screen = _app.Open<SelfSignedViewModel>();
        Assert.Equal("365", screen.ValidDays);
        screen.Form.CommonName = "intranet.example.com";

        await screen.CreateCommand.ExecuteAsync(null);

        Assert.Null(screen.ErrorMessage);
        Assert.True(screen.IsDone);
        Assert.Equal("Certificate for intranet.example.com created", screen.DoneTitle);
        var stored = Stored("intranet.example.com");
        Assert.True(stored.HasPrivateKey);
        Assert.True(stored.IsSelfSigned);
        Assert.False(stored.IsAuthority);
        Assert.Equal(["intranet.example.com"], stored.Names);
        Assert.InRange((stored.NotAfter - stored.NotBefore).TotalDays, 364.9, 365.1);
        Assert.Equal(3, screen.DoneLines.Count);
    }

    [Fact]
    public async Task Self_signed_validity_and_advanced_choices_are_used()
    {
        var screen = _app.Open<SelfSignedViewModel>();
        screen.Form.CommonName = "lab.example.com";
        screen.Form.AlternativeNames = "10.0.0.5";
        screen.Form.SelectedKey = screen.Form.KeyOptions.Single(k => k.Spec == new KeySpec(KeyKind.Ecdsa, 384));
        screen.ValidDays = " 30 ";

        await screen.CreateCommand.ExecuteAsync(null);

        var stored = Stored("lab.example.com");
        Assert.InRange((stored.NotAfter - stored.NotBefore).TotalDays, 29.9, 30.1);
        Assert.Equal(["lab.example.com", "10.0.0.5"], stored.Names);
        Assert.Contains("384", stored.KeyDescription);
    }

    [Theory]
    [InlineData("", "365", "A name is required")]
    [InlineData("ok.example.com", "a year", "whole number of days")]
    [InlineData("ok.example.com", "0", "between 1 and 36500")]
    public async Task Self_signed_mistakes_are_explained_and_nothing_is_saved(string name, string days, string expected)
    {
        var screen = _app.Open<SelfSignedViewModel>();
        screen.Form.CommonName = name;
        screen.ValidDays = days;

        await screen.CreateCommand.ExecuteAsync(null);

        Assert.Contains(expected, screen.ErrorMessage);
        Assert.False(screen.IsDone);
        Assert.Empty(_app.Services.Library.ListCertificates());
    }

    [Fact]
    public async Task Self_signed_result_can_be_exported_and_another_made()
    {
        StoredCertificate? exported = null;
        var screen = new SelfSignedViewModel(_app.Services, _app.Interaction, _ => { }, c => { exported = c; return Task.CompletedTask; });
        screen.Form.CommonName = "one.example.com";
        await screen.CreateCommand.ExecuteAsync(null);

        await screen.ExportCommand.ExecuteAsync(null);
        screen.AnotherCommand.Execute(null);

        Assert.Equal("one.example.com", exported?.Name);
        Assert.True(screen.IsEditing);
        Assert.Equal("", screen.Form.CommonName);
    }

    // ---- Authorities ------------------------------------------------------

    [Fact]
    public async Task Creating_an_authority_needs_only_a_name()
    {
        var screen = _app.Open<AuthorityViewModel>();
        Assert.False(screen.HasAuthorities);
        Assert.True(screen.IsOverview);

        screen.StartCreateCommand.Execute(null);
        Assert.Equal("3650", screen.AuthorityValidDays);
        screen.AuthorityForm.CommonName = "Example Ltd Internal CA";
        await screen.CreateAuthorityCommand.ExecuteAsync(null);

        Assert.Null(screen.ErrorMessage);
        Assert.True(screen.IsDone);
        Assert.True(screen.ResultIsAuthority);
        var stored = Stored("Example Ltd Internal CA");
        Assert.True(stored is { IsAuthority: true, IsSelfSigned: true, HasPrivateKey: true });
        Assert.InRange((stored.NotAfter - stored.NotBefore).TotalDays, 3649.9, 3650.1);
        Assert.Equal("Example Ltd Internal CA", screen.Selected?.Name);
        Assert.Contains("Root authority", screen.Selected!.Facts);
    }

    [Fact]
    public async Task Issued_certificate_has_its_key_and_chains_to_the_authority()
    {
        var screen = await WithAuthorityAsync();
        screen.BackCommand.Execute(null);
        screen.StartIssueCommand.Execute(null);
        Assert.Equal("Signing with: Test Root CA", screen.WorkingWith);
        screen.Form.CommonName = "server.example.com";
        screen.Form.AlternativeNames = "www.example.com";
        screen.ValidDays = "90";

        await screen.IssueCommand.ExecuteAsync(null);

        Assert.Null(screen.ErrorMessage);
        Assert.Equal("Certificate for server.example.com issued", screen.DoneTitle);
        Assert.False(screen.ResultIsAuthority);
        var stored = Stored("server.example.com");
        Assert.True(stored.HasPrivateKey);
        Assert.Equal("Test Root CA", stored.Issuer);
        Assert.Equal(1, stored.ChainLength);
        Assert.Equal(["server.example.com", "www.example.com"], stored.Names);
        Assert.True(ChainsTo(stored, Stored("Test Root CA")));
    }

    [Fact]
    public async Task Signing_a_request_gives_a_certificate_without_a_key()
    {
        var screen = await WithAuthorityAsync();
        var request = new CertificateEngine(new CryptoDefaults()).CreateRequest(
            new CertificateDetails(new SubjectInfo("device.example.com")) { Key = new KeySpec(KeyKind.Ecdsa, 256) });
        screen.BackCommand.Execute(null);
        screen.StartSignCommand.Execute(null);

        _app.Interaction.Clipboard = request.CsrPem;
        await screen.PasteRequestCommand.ExecuteAsync(null);
        await screen.SignCommand.ExecuteAsync(null);

        Assert.Null(screen.ErrorMessage);
        var stored = Stored("device.example.com");
        Assert.False(stored.HasPrivateKey);
        Assert.True(ChainsTo(stored, Stored("Test Root CA")));
        using var key = CertificateEngine.LoadPrivateKey(request.PrivateKeyPem);
        using var certificate = Load(stored);
        Assert.True(CertificateEngine.KeyMatches(certificate, key));
        Assert.Contains(screen.DoneLines, l => l.Contains("stays with whoever made the request"));
    }

    [Fact]
    public async Task A_request_can_be_chosen_as_a_binary_file_and_rubbish_is_refused()
    {
        var screen = await WithAuthorityAsync();
        var request = new CertificateEngine(new CryptoDefaults()).CreateRequest(new CertificateDetails(new SubjectInfo("bin.example.com")));
        var der = Convert.FromBase64String(request.CsrPem[PemEncoding.Find(request.CsrPem).Base64Data]);
        screen.BackCommand.Execute(null);
        screen.StartSignCommand.Execute(null);

        _app.Interaction.FileToPick = new PickedFile("notes.txt", Encoding.ASCII.GetBytes("hello"));
        await screen.ChooseRequestFileCommand.ExecuteAsync(null);
        Assert.Contains("notes.txt is not a certificate request", screen.ErrorMessage);

        screen.RequestText = "nonsense";
        await screen.SignCommand.ExecuteAsync(null);
        Assert.Contains("That is not a certificate request", screen.ErrorMessage);
        Assert.True(screen.IsSigning);

        _app.Interaction.FileToPick = new PickedFile("device.csr", der);
        await screen.ChooseRequestFileCommand.ExecuteAsync(null);
        Assert.Null(screen.ErrorMessage);
        Assert.StartsWith("-----BEGIN CERTIFICATE REQUEST-----", screen.RequestText);
        await screen.SignCommand.ExecuteAsync(null);
        Assert.True(Stored("bin.example.com") is { HasPrivateKey: false });
    }

    [Fact]
    public async Task An_intermediate_is_signed_by_its_parent_and_its_certificates_chain_to_the_root()
    {
        var screen = await WithAuthorityAsync("Root CA");
        screen.BackCommand.Execute(null);
        screen.StartCreateCommand.Execute(null);
        screen.AuthorityForm.CommonName = "Issuing CA";
        screen.SelectedParent = screen.ParentOptions.Single(p => p.Certificate?.Name == "Root CA");
        screen.PathLength = "0";
        screen.AuthorityValidDays = "1825";
        await screen.CreateAuthorityCommand.ExecuteAsync(null);

        Assert.Null(screen.ErrorMessage);
        var intermediate = Stored("Issuing CA");
        Assert.True(intermediate is { IsAuthority: true, IsSelfSigned: false, Issuer: "Root CA", ChainLength: 1 });
        Assert.Contains(screen.DoneLines, l => l.Contains("signed by Root CA"));
        Assert.Equal("Issuing CA", screen.Selected?.Name);
        Assert.Contains("Intermediate authority, signed by Root CA", screen.Selected!.Facts);

        screen.BackCommand.Execute(null);
        screen.StartIssueCommand.Execute(null);
        screen.Form.CommonName = "leaf.example.com";
        await screen.IssueCommand.ExecuteAsync(null);

        var leaf = Stored("leaf.example.com");
        Assert.Equal(2, leaf.ChainLength);
        Assert.True(ChainsTo(leaf, Stored("Root CA")));

        // The intermediate was limited to ordinary certificates, so it cannot sign another authority.
        screen.BackCommand.Execute(null);
        screen.StartCreateCommand.Execute(null);
        screen.AuthorityForm.CommonName = "Too Deep CA";
        screen.SelectedParent = screen.ParentOptions.Single(p => p.Certificate?.Name == "Issuing CA");
        await screen.CreateAuthorityCommand.ExecuteAsync(null);
        Assert.Contains("cannot sign another authority", screen.ErrorMessage);
    }

    [Theory]
    [InlineData("", "3650", "", "A name is required")]
    [InlineData("Some CA", "ten years", "", "whole number of days")]
    [InlineData("Some CA", "3650", "two", "number of levels")]
    public async Task Authority_mistakes_are_explained(string name, string days, string levels, string expected)
    {
        var screen = _app.Open<AuthorityViewModel>();
        screen.StartCreateCommand.Execute(null);
        screen.AuthorityForm.CommonName = name;
        screen.AuthorityValidDays = days;
        screen.PathLength = levels;

        await screen.CreateAuthorityCommand.ExecuteAsync(null);

        Assert.Contains(expected, screen.ErrorMessage);
        Assert.True(screen.IsCreating);
        Assert.Empty(_app.Services.Library.ListCertificates());
    }

    [Fact]
    public async Task A_certificate_cannot_outlast_its_authority_and_the_limit_is_stated()
    {
        var screen = await WithAuthorityAsync();
        screen.BackCommand.Execute(null);
        screen.StartIssueCommand.Execute(null);
        screen.Form.CommonName = "long.example.com";
        screen.ValidDays = "5000";

        await screen.IssueCommand.ExecuteAsync(null);

        Assert.Matches(@"Choose (3649|3650) days or fewer", screen.ErrorMessage);
        Assert.True(screen.IsIssuing);
    }

    [Fact]
    public async Task The_authority_certificate_is_saved_without_its_key()
    {
        var screen = await WithAuthorityAsync();
        screen.BackCommand.Execute(null);

        await screen.SaveAuthorityCertificateCommand.ExecuteAsync(null);

        var (name, text) = _app.Interaction.Saved.Single();
        Assert.Equal("Test Root CA.crt", name);
        Assert.StartsWith("-----BEGIN CERTIFICATE-----", text);
        Assert.DoesNotContain("PRIVATE KEY", text);
        Assert.Contains("does not contain the private key", screen.StatusMessage);
    }

    [Fact]
    public async Task Only_authorities_with_their_key_are_listed_and_the_screen_resets_when_reopened()
    {
        var screen = await WithAuthorityAsync();
        using (var foreign = new CertificateEngine(new CryptoDefaults()).CreateAuthority(new AuthorityDetails(new SubjectInfo("Someone Else CA"))))
        using (var publicOnly = X509CertificateLoader.LoadCertificate(foreign.RawData))
            _app.Services.Library.AddCertificate(publicOnly);

        _app.Open<LibraryViewModel>();
        screen = _app.Open<AuthorityViewModel>();

        Assert.True(screen.IsOverview);
        Assert.Equal(["Test Root CA"], screen.Authorities.Select(a => a.Name));
        Assert.Equal(2, screen.ParentOptions.Count);
    }
}
