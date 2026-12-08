using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.App.ViewModels;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Defaults;
using SimpleSSLToolkit.Core.Formats;

namespace SimpleSSLToolkit.Tests;

/// <summary>Pretends chosen roots are ones every device already has.</summary>
public sealed class FakeTrustedRoots(params X509Certificate2[] roots) : ITrustedRoots
{
    public bool Contains(X509Certificate2 certificate) => roots.Any(r => r.Thumbprint == certificate.Thumbprint);

    public bool ContainsName(X500DistinguishedName name) => roots.Any(r => r.SubjectName.RawData.AsSpan().SequenceEqual(name.RawData));
}

/// <summary>Warnings about what is missing or should not be there, and the ready-made exports for each server.</summary>
public sealed class ExportCheckTests : IDisposable
{
    private static readonly CertificateEngine Engine = new(new CryptoDefaults { KeyType = "ECDSA" });

    private readonly X509Certificate2 _root = Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo("Big Public Root")));
    private readonly X509Certificate2 _intermediate;
    private readonly X509Certificate2 _leaf;
    private readonly X509Certificate2 _stranger = Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo("Unrelated CA")));
    private readonly string _keyPem;
    private readonly string _folder = Directory.CreateTempSubdirectory("sslkit-export-").FullName;
    private readonly TestEnvironment _app = new();

    public ExportCheckTests()
    {
        // Shorter than the root, as real intermediates are: one that would outlast its root is refused.
        _intermediate = Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo("Big Public Issuing CA")) { ValidDays = 1825 }, _root);
        var request = Engine.CreateRequest(new CertificateDetails(new SubjectInfo("shop.example.com")) { AlternativeNames = ["www.shop.example.com"] });
        _leaf = Engine.IssueFromRequest(_intermediate, request.CsrPem);
        _keyPem = request.PrivateKeyPem;
    }

    public void Dispose()
    {
        foreach (var certificate in new[] { _root, _intermediate, _leaf, _stranger })
            certificate.Dispose();
        Directory.Delete(_folder, recursive: true);
        _app.Dispose();
    }

    private FakeTrustedRoots Public => new(_root);

    private static FakeTrustedRoots Nothing => new();

    private byte[] Bundle(bool key = true, params X509Certificate2[] certificates) =>
        Encoding.ASCII.GetBytes(string.Join("\n", certificates.Select(c => c.ExportCertificatePem())) + "\n" + (key ? _keyPem + "\n" : ""));

    private FileContents Open(bool key = true, params X509Certificate2[] certificates) => FileInspector.Inspect(Bundle(key, certificates));

    private static List<string> Subjects(byte[] pem) =>
        [.. FileInspector.Inspect(pem) is var c ? new[] { c.Certificate! }.Concat(c.Others).Select(x => CertificateInfo.DisplayName(x.SubjectName)) : []];

    // ---- What is missing, and what should not be there ---------------------

    [Fact]
    public void A_complete_chain_from_a_public_authority_raises_nothing()
    {
        using var contents = Open(true, _leaf, _intermediate);
        var report = ChainCheck.Analyse(contents, Public);

        Assert.Empty(report.Findings);
        Assert.Equal(["Big Public Issuing CA"], report.Intermediates.Select(c => CertificateInfo.DisplayName(c.SubjectName)));
        Assert.False(report.HasRoot);
    }

    [Fact]
    public void A_missing_intermediate_is_a_serious_warning_that_names_it()
    {
        using var contents = Open(true, _leaf);
        var finding = Assert.Single(ChainCheck.Analyse(contents, Public).Findings);

        Assert.Equal(ChainIssue.MissingIntermediate, finding.Issue);
        Assert.True(finding.Serious);
        Assert.StartsWith("The intermediate certificate is missing. \"shop.example.com\" was issued by \"Big Public Issuing CA\", which is not in this file.", finding.Message);
        Assert.Contains("from your certificate provider", finding.Message);
    }

    [Fact]
    public void A_certificate_issued_straight_from_a_trusted_root_needs_nothing_more()
    {
        using var direct = Engine.Issue(_root, new CertificateDetails(new SubjectInfo("direct.example.com")));
        using var contents = FileInspector.Inspect(Encoding.ASCII.GetBytes(direct.ExportCertificatePem()));

        Assert.Empty(ChainCheck.Analyse(contents, Public).Findings);
        Assert.Equal(ChainIssue.MissingIntermediate, Assert.Single(ChainCheck.Analyse(contents, Nothing).Findings).Issue);
    }

    [Fact]
    public void A_public_root_in_the_bundle_is_flagged_as_something_that_should_not_be_there()
    {
        using var contents = Open(true, _leaf, _intermediate, _root);
        var report = ChainCheck.Analyse(contents, Public);
        var finding = Assert.Single(report.Findings);

        Assert.Equal(ChainIssue.TrustedRootIncluded, finding.Issue);
        Assert.False(finding.Serious);
        Assert.StartsWith("The root certificate \"Big Public Root\" is included, and it should not be.", finding.Message);
        Assert.True(report.RootIsTrusted);
        Assert.Single(report.Intermediates);
    }

    [Fact]
    public void A_private_root_in_the_bundle_is_explained_differently()
    {
        using var contents = Open(true, _leaf, _intermediate, _root);
        var report = ChainCheck.Analyse(contents, Nothing);

        var finding = Assert.Single(report.Findings);
        Assert.Equal(ChainIssue.PrivateRootIncluded, finding.Issue);
        Assert.Contains("probably your own authority's", finding.Message);
        Assert.False(report.RootIsTrusted);
    }

    [Fact]
    public void A_chain_that_stops_before_an_unknown_root_is_mentioned_but_not_alarming()
    {
        using var contents = Open(true, _leaf, _intermediate);
        var finding = Assert.Single(ChainCheck.Analyse(contents, Nothing).Findings);

        Assert.Equal(ChainIssue.ChainStopsShort, finding.Issue);
        Assert.False(finding.Serious);
        Assert.Contains("It ends at \"Big Public Issuing CA\", issued by \"Big Public Root\"", finding.Message);
    }

    [Fact]
    public void Unrelated_certificates_and_expiry_are_reported()
    {
        using var contents = Open(true, _leaf, _intermediate, _stranger);
        var later = new FixedClock(DateTimeOffset.UtcNow.AddYears(2));
        var issues = ChainCheck.Analyse(contents, Public, later).Findings;

        Assert.Equal([ChainIssue.Expired, ChainIssue.UnrelatedCertificates], issues.Select(f => f.Issue));
        Assert.StartsWith("This certificate expired on ", issues[0].Message);
        Assert.StartsWith("1 certificate in this file is not part of the chain for \"shop.example.com\"", issues[1].Message);

        var muchLater = new FixedClock(DateTimeOffset.UtcNow.AddYears(11));
        Assert.Contains(ChainCheck.Analyse(contents, Public, muchLater).Findings, f => f.Issue == ChainIssue.IntermediateExpired);
        Assert.Contains(ChainCheck.Analyse(contents, Public, new FixedClock(DateTimeOffset.UtcNow.AddDays(-30))).Findings, f => f.Issue == ChainIssue.NotYetValid);
    }

    [Fact]
    public void A_key_for_a_different_certificate_is_a_serious_warning()
    {
        var other = Engine.CreateRequest(new CertificateDetails(new SubjectInfo("shop.example.com")));
        using var contents = FileInspector.Inspect(Encoding.ASCII.GetBytes(
            _leaf.ExportCertificatePem() + "\n" + _intermediate.ExportCertificatePem() + "\n" + other.PrivateKeyPem + "\n"));

        var finding = Assert.Single(ChainCheck.Analyse(contents, Public).Findings);
        Assert.Equal(ChainIssue.KeyDoesNotMatch, finding.Issue);
        Assert.True(finding.Serious);
        Assert.False(Exporter.CanUsePresets(contents));
    }

    [Fact]
    public void Self_signed_certificates_and_keys_alone_raise_nothing()
    {
        using var selfSigned = Engine.CreateSelfSigned(new CertificateDetails(new SubjectInfo("lonely.example.com")));
        using var contents = FileInspector.Inspect(Encoding.ASCII.GetBytes(selfSigned.ExportCertificatePem()));
        Assert.Empty(ChainCheck.Analyse(contents, Nothing).Findings);

        using var keyOnly = FileInspector.Inspect(Encoding.ASCII.GetBytes(_keyPem));
        Assert.Same(ChainReport.Empty, ChainCheck.Analyse(keyOnly, Nothing));
    }

    [Fact]
    public void The_root_can_be_left_out_of_a_single_format()
    {
        using var contents = Open(true, _leaf, _intermediate, _root);

        var with = Exporter.Export(contents, new ExportOptions(ExportFormat.PemCertificate));
        var without = Exporter.Export(contents, new ExportOptions(ExportFormat.PemCertificate) { IncludeRoot = false });

        Assert.Equal(["shop.example.com", "Big Public Issuing CA", "Big Public Root"], Subjects(with.Content));
        Assert.Equal(["shop.example.com", "Big Public Issuing CA"], Subjects(without.Content));

        using var pfx = FileInspector.Inspect(Exporter.Export(contents, new ExportOptions(ExportFormat.Pfx) { IncludeRoot = false, Password = "p" }).Content, "p");
        Assert.Single(pfx.Others);
    }

    // ---- Ready-made exports -------------------------------------------------

    [Fact]
    public void Nginx_gets_a_full_chain_file_and_a_key_without_the_root()
    {
        using var contents = Open(true, _leaf, _stranger, _root, _intermediate); // Out of order, with extras.
        var export = Exporter.ExportFor(contents, ExportPreset.Nginx, null, Public);

        Assert.Equal([".fullchain.pem", ".key"], export.Files.Select(f => f.Suffix));
        Assert.Equal(["shop.example.com", "Big Public Issuing CA"], Subjects(export.Files[0].Content));
        Assert.Equal("The certificate and its intermediate certificate, in the order Nginx wants.", export.Files[0].Holds);
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", Encoding.ASCII.GetString(export.Files[1].Content));
        Assert.True(export.KeyUnprotected);
        Assert.Equal("ssl_certificate     /etc/ssl/shop.fullchain.pem;\nssl_certificate_key /etc/ssl/shop.key;", string.Format(export.Setup, "/etc/ssl/shop"));
    }

    [Fact]
    public void Apache_gets_three_files_or_two_when_there_is_no_chain()
    {
        using var contents = Open(true, _leaf, _intermediate, _root);
        var export = Exporter.ExportFor(contents, ExportPreset.Apache, null, Public);

        Assert.Equal([".crt", ".key", ".chain.crt"], export.Files.Select(f => f.Suffix));
        Assert.Equal(["shop.example.com"], Subjects(export.Files[0].Content));
        Assert.Equal(["Big Public Issuing CA"], Subjects(export.Files[2].Content));
        Assert.Contains("SSLCertificateChainFile", export.Setup);

        using var alone = Open(true, _leaf);
        var two = Exporter.ExportFor(alone, ExportPreset.Apache, null, Public);
        Assert.Equal([".crt", ".key"], two.Files.Select(f => f.Suffix));
        Assert.DoesNotContain("SSLCertificateChainFile", two.Setup);
    }

    [Fact]
    public void HAProxy_gets_one_file_with_everything_in_order()
    {
        using var contents = Open(true, _leaf, _intermediate, _root);
        var file = Assert.Single(Exporter.ExportFor(contents, ExportPreset.HaProxy, null, Public).Files);

        using var read = FileInspector.Inspect(file.Content);
        Assert.Equal(".pem", file.Suffix);
        Assert.Equal(_leaf.Thumbprint, read.Certificate!.Thumbprint);
        Assert.Equal(_intermediate.Thumbprint, Assert.Single(read.Others).Thumbprint);
        Assert.True(CertificateEngine.KeyMatches(read.Certificate, read.PrivateKey!));
    }

    [Fact]
    public void Windows_gets_a_pfx_that_carries_a_private_root_but_not_a_public_one()
    {
        using var contents = Open(true, _leaf, _intermediate, _root);
        var error = Assert.Throws<CertificateInputException>(() => Exporter.ExportFor(contents, ExportPreset.Windows, "", Public));
        Assert.StartsWith("A PFX file needs a password.", error.Message);

        var publicExport = Exporter.ExportFor(contents, ExportPreset.Windows, "pw", Public);
        using var withoutRoot = FileInspector.Inspect(Assert.Single(publicExport.Files).Content, "pw");
        Assert.Equal(_intermediate.Thumbprint, Assert.Single(withoutRoot.Others).Thumbprint);
        Assert.NotNull(withoutRoot.PrivateKey);
        Assert.False(publicExport.KeyUnprotected);

        using var withRoot = FileInspector.Inspect(Exporter.ExportFor(contents, ExportPreset.Windows, "pw", Nothing).Files[0].Content, "pw");
        Assert.Equal(2, withRoot.Others.Count);
    }

    [Fact]
    public void Presets_need_a_certificate_with_its_key()
    {
        using var noKey = Open(false, _leaf, _intermediate);
        Assert.False(Exporter.CanUsePresets(noKey));
        Assert.Throws<CertificateInputException>(() => Exporter.ExportFor(noKey, ExportPreset.Nginx, null, Public));
    }

    // ---- Through the Convert screen ----------------------------------------

    private async Task<ConvertViewModel> ScreenAsync(byte[] content, ITrustedRoots trust)
    {
        var screen = new ConvertViewModel(_app.Services, _app.Interaction, _ => { }, trust);
        await screen.LoadAsync("bundle.pem", content);
        return screen;
    }

    [Fact]
    public async Task The_screen_warns_and_leaves_a_public_root_out_unless_asked()
    {
        var screen = await ScreenAsync(Bundle(true, _leaf, _intermediate, _root), Public);

        Assert.True(screen.HasFindings);
        Assert.Equal(ChainIssue.TrustedRootIncluded, Assert.Single(screen.Findings).Issue);
        Assert.False(screen.IncludeRoot);
        screen.SelectedTarget = screen.Targets.Single(t => t.Format == ExportFormat.PemCertificate);
        Assert.True(screen.ShowIncludeRoot);

        await screen.SaveCommand.ExecuteAsync(null);
        Assert.Equal(["shop.example.com", "Big Public Issuing CA"], Subjects(_app.Interaction.SavedFiles.Last().Content));

        screen.IncludeRoot = true;
        await screen.SaveCommand.ExecuteAsync(null);
        Assert.Equal(3, Subjects(_app.Interaction.SavedFiles.Last().Content).Count);

        screen.IncludeChain = false;
        Assert.False(screen.ShowIncludeRoot);

        // A private root stays in by default, as before.
        var own = await ScreenAsync(Bundle(true, _leaf, _intermediate, _root), Nothing);
        Assert.True(own.IncludeRoot);
    }

    [Fact]
    public async Task A_missing_intermediate_is_shown_and_cleared_by_start_again()
    {
        var screen = await ScreenAsync(Bundle(true, _leaf), Public);

        Assert.True(Assert.Single(screen.Findings).Serious);
        Assert.Equal("shop.example.com", screen.Headline?.Name);
        Assert.Equal(["shop.example.com", "www.shop.example.com"], screen.Headline!.Names);
        Assert.False(screen.ShowIncludeRoot);

        screen.ClearCommand.Execute(null);
        Assert.False(screen.HasFindings);
        Assert.False(screen.HasHeadline);
        Assert.False(screen.CanQuickExport);
    }

    [Fact]
    public async Task Quick_export_writes_the_files_and_shows_how_to_use_them()
    {
        var screen = await ScreenAsync(Bundle(true, _leaf, _intermediate, _root), Public);
        Assert.True(screen.CanQuickExport);

        // Cancelling the folder choice does nothing.
        await screen.QuickExportCommand.ExecuteAsync("Nginx");
        Assert.Null(screen.StatusMessage);
        Assert.Empty(Directory.GetFiles(_folder));

        _app.Interaction.FolderToPick = _folder;
        await screen.QuickExportCommand.ExecuteAsync("Nginx");

        Assert.Null(screen.ErrorMessage);
        Assert.Equal(["shop.example.com.fullchain.pem", "shop.example.com.key"], Directory.GetFiles(_folder).Select(Path.GetFileName).Order());
        Assert.StartsWith($"Saved 2 files for Nginx in {_folder}. The private key is saved without a password", screen.StatusMessage);
        Assert.Equal(2, screen.QuickFiles.Count);
        Assert.StartsWith("shop.example.com.fullchain.pem: The certificate and its intermediate certificate", screen.QuickFiles[0]);
        Assert.Contains($"ssl_certificate     {Path.Combine(_folder, "shop.example.com")}.fullchain.pem;", screen.QuickSetup);
        Assert.Equal(2, Subjects(File.ReadAllBytes(Path.Combine(_folder, "shop.example.com.fullchain.pem"))).Count);

        // A second export into the same folder never overwrites.
        var before = File.ReadAllBytes(Path.Combine(_folder, "shop.example.com.key"));
        await screen.QuickExportCommand.ExecuteAsync("Apache");
        Assert.StartsWith("Nothing was saved: shop.example.com.key already exists in that folder.", screen.ErrorMessage);
        Assert.False(File.Exists(Path.Combine(_folder, "shop.example.com.crt")));
        Assert.Equal(before, File.ReadAllBytes(Path.Combine(_folder, "shop.example.com.key")));
        Assert.False(screen.HasQuickSetup);

        // Windows needs its password first.
        await screen.QuickExportCommand.ExecuteAsync("Windows");
        Assert.StartsWith("A PFX file needs a password.", screen.ErrorMessage);
        screen.QuickPassword = "import-me";
        await screen.QuickExportCommand.ExecuteAsync("Windows");
        Assert.Null(screen.ErrorMessage);
        Assert.StartsWith($"Saved 1 file for Windows / IIS in {_folder}.", screen.StatusMessage);
        Assert.DoesNotContain("without a password", screen.StatusMessage);
        using var pfx = FileInspector.Inspect(File.ReadAllBytes(Path.Combine(_folder, "shop.example.com.pfx")), "import-me");
        Assert.Equal(_leaf.Thumbprint, pfx.Certificate!.Thumbprint);
    }

    [Fact]
    public async Task Quick_export_is_not_offered_without_the_key()
    {
        var screen = await ScreenAsync(Bundle(false, _leaf, _intermediate), Public);
        Assert.False(screen.CanQuickExport);
        Assert.True(screen.CanAddSecondFile);

        await screen.JoinAsync("shop.key", Encoding.ASCII.GetBytes(_keyPem), null);
        Assert.True(screen.CanQuickExport);
    }

    [Theory]
    [InlineData(400, ExpiryState.Valid, "400 days left")]
    [InlineData(900, ExpiryState.Valid, "2 years left")]
    [InlineData(12, ExpiryState.ExpiresSoon, "12 days left")]
    [InlineData(1, ExpiryState.ExpiresSoon, "Expires tomorrow")]
    [InlineData(-1, ExpiryState.Expired, "Expired yesterday")]
    [InlineData(-40, ExpiryState.Expired, "Expired 40 days ago")]
    public void The_headline_says_how_long_is_left(int daysFromNow, ExpiryState state, string note)
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var headline = new CertificateHeadline("a.example.com", ["a.example.com"], now.AddDays(-10), now.AddDays(daysFromNow).AddHours(daysFromNow < 0 ? -1 : 1), now);

        Assert.Equal(state, headline.State);
        Assert.Equal(note, headline.ExpiryNote);
        Assert.Equal("1 name", headline.NamesCount);

        var early = new CertificateHeadline("a.example.com", [], now.AddDays(3), now.AddDays(30), now);
        Assert.Equal(ExpiryState.NotYetValid, early.State);
        Assert.True(early.HasNoNames);
    }

    [Fact]
    public void The_sidebar_shows_the_version_and_credit()
    {
        Assert.Equal("Version 0.5.0", _app.Main.VersionText);
        Assert.False(string.IsNullOrWhiteSpace(_app.Main.CreditText));
    }

    private sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
