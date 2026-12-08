using System.Text;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.App.ViewModels;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Formats;

namespace SimpleSSLToolkit.Tests;

public sealed class ConvertScreenTests : IDisposable
{
    private readonly TestEnvironment _app = new();
    private readonly byte[] _fullPem;
    private readonly string _thumbprint;

    public ConvertScreenTests()
    {
        var ecdsa = new KeySpec(KeyKind.Ecdsa, 256);
        using var root = _app.Services.Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo("Test Root CA")) { Key = ecdsa });
        using var issued = _app.Services.Engine.Issue(root, new CertificateDetails(new SubjectInfo("www.example.com")) { Key = ecdsa, AlternativeNames = ["example.com"] });
        _thumbprint = issued.Thumbprint;
        _fullPem = Encoding.ASCII.GetBytes(
            issued.ExportCertificatePem() + "\n" + root.ExportCertificatePem() + "\n" + CertificateEngine.ExportPrivateKeyPem(issued) + "\n");
    }

    public void Dispose() => _app.Dispose();

    private async Task<ConvertViewModel> OpenAsync(byte[] content, string name = "bundle.pem")
    {
        var screen = _app.Open<ConvertViewModel>();
        _app.Interaction.FileToPick = new PickedFile(name, content);
        await screen.ChooseFileCommand.ExecuteAsync(null);
        return screen;
    }

    [Fact]
    public async Task A_protected_ssh_key_is_unlocked_and_saved_for_PuTTY()
    {
        var file = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Fixtures", "ed25519-locked.openssh"));
        var screen = await OpenAsync(file, "id_ed25519");

        Assert.Equal("OpenSSH private key", screen.FormatName);
        Assert.True(screen.NeedsPassword);
        Assert.False(screen.HasTargets);

        screen.OpenPassword = "s3cret!";
        await screen.UnlockCommand.ExecuteAsync(null);

        Assert.False(screen.NeedsPassword);
        Assert.Contains(screen.ContentLines, l => l.StartsWith("Private key: Ed25519"));
        Assert.Contains("Label: user@test", screen.ContentLines);
        Assert.False(screen.CanAddToLibrary);

        screen.SelectedTarget = screen.Targets.Single(t => t.Format == ExportFormat.PuttyKey);
        Assert.True(screen.ShowLegacy);
        Assert.True(screen.ShowExportPassword);
        Assert.False(screen.ShowIncludeChain);
        await screen.SaveCommand.ExecuteAsync(null);

        var saved = _app.Interaction.SavedFiles.Last();
        Assert.Equal("private-key.ppk", saved.Name);
        Assert.StartsWith("PuTTY-User-Key-File-3: ssh-ed25519", Encoding.UTF8.GetString(saved.Content));
        Assert.Null(screen.ErrorMessage);
    }

    private async Task<byte[]> SaveAsync(ConvertViewModel screen, ExportFormat format, string? password = null)
    {
        screen.SelectedTarget = screen.Targets.Single(t => t.Format == format);
        screen.ExportPassword = password ?? "";
        await screen.SaveCommand.ExecuteAsync(null);
        return _app.Interaction.SavedFiles.Last().Content;
    }

    [Fact]
    public async Task An_opened_file_is_described_and_every_fitting_format_is_offered()
    {
        var screen = await OpenAsync(_fullPem);

        Assert.True(screen.HasSource);
        Assert.Equal("bundle.pem", screen.SourceName);
        Assert.Equal("PEM file with a certificate and its private key", screen.FormatName);
        Assert.False(screen.HasError);
        Assert.Equal(3, screen.ContentLines.Count);
        // The three things people look for are shown large, apart from the rest.
        Assert.Equal("www.example.com", screen.Headline!.Name);
        Assert.Equal(["www.example.com", "example.com"], screen.Headline.Names);
        Assert.Equal("2 names", screen.Headline.NamesCount);
        Assert.True(screen.Headline.IsFine);
        Assert.EndsWith(" days left", screen.Headline.ExpiryNote);
        Assert.Equal("Certificate, issued by Test Root CA", screen.ContentLines[0]);
        Assert.Equal("1 other certificate: Test Root CA", screen.ContentLines[1]);
        Assert.Equal("Private key: ECDSA P-256", screen.ContentLines[2]);

        Assert.True(screen.HasTargets);
        Assert.Equal(7, screen.Targets.Count);
        Assert.Equal(ExportFormat.Pfx, screen.SelectedTarget!.Format);
        Assert.Equal("PFX / P12 (.pfx, .p12)", screen.SelectedTarget.Title);
        Assert.StartsWith("Used by: Windows, IIS", screen.SelectedTarget.UsedBy);
        Assert.True(screen.CanAddToLibrary);
    }

    [Fact]
    public async Task Options_appear_only_for_formats_that_use_them()
    {
        var screen = await OpenAsync(_fullPem);

        (bool Chain, bool Password, bool Legacy) Shown(ExportFormat format)
        {
            screen.SelectedTarget = screen.Targets.Single(t => t.Format == format);
            return (screen.ShowIncludeChain, screen.ShowExportPassword, screen.ShowLegacy);
        }

        Assert.Equal((true, true, true), Shown(ExportFormat.Pfx));
        Assert.StartsWith("Required.", screen.PasswordNote);
        Assert.Equal((true, false, false), Shown(ExportFormat.PemCertificate));
        Assert.Equal((true, true, false), Shown(ExportFormat.PemWithKey));
        Assert.StartsWith("Optional.", screen.PasswordNote);
        Assert.Equal((false, false, false), Shown(ExportFormat.DerCertificate));
        Assert.Equal((true, false, false), Shown(ExportFormat.P7b));
        Assert.Equal((false, true, false), Shown(ExportFormat.KeyPkcs8));
        Assert.Equal((false, false, false), Shown(ExportFormat.KeyTraditional));
    }

    [Fact]
    public async Task Pem_to_pfx_and_back_again_through_the_screen()
    {
        var screen = await OpenAsync(_fullPem);

        // Forgetting the password is explained, and nothing is saved.
        screen.SelectedTarget = screen.Targets.Single(t => t.Format == ExportFormat.Pfx);
        await screen.SaveCommand.ExecuteAsync(null);
        Assert.Contains("A PFX file needs a password", screen.ErrorMessage);
        Assert.Empty(_app.Interaction.SavedFiles);

        var pfx = await SaveAsync(screen, ExportFormat.Pfx, "s3cret");
        Assert.False(screen.HasError);
        Assert.Equal("www.example.com.pfx", _app.Interaction.SavedFiles.Last().Name);
        Assert.Equal("Saved as PFX / P12 (.pfx, .p12). The original file was not changed.", screen.StatusMessage);

        // Open the PFX: it asks for the password, rejects a wrong one, accepts the right one.
        screen = await OpenAsync(pfx, "www.example.com.pfx");
        Assert.Equal("PFX / PKCS#12 file", screen.FormatName);
        Assert.True(screen.NeedsPassword);
        Assert.False(screen.HasTargets);
        Assert.False(screen.HasError);

        screen.OpenPassword = "wrong";
        await screen.UnlockCommand.ExecuteAsync(null);
        Assert.True(screen.NeedsPassword);
        Assert.Contains("did not open the file", screen.ErrorMessage);

        screen.OpenPassword = "s3cret";
        await screen.UnlockCommand.ExecuteAsync(null);
        Assert.False(screen.NeedsPassword);
        Assert.False(screen.HasError);
        Assert.Equal("", screen.OpenPassword);
        Assert.Equal(7, screen.Targets.Count);
        Assert.True(screen.CanAddToLibrary);

        var pem = await SaveAsync(screen, ExportFormat.PemWithKey);
        using var roundTrip = FileInspector.Inspect(pem);
        Assert.Equal(_thumbprint, roundTrip.Certificate!.Thumbprint);
        Assert.NotNull(roundTrip.PrivateKey);
        Assert.Single(roundTrip.Others);
        Assert.Equal("www.example.com.pem", _app.Interaction.SavedFiles.Last().Name);
    }

    [Fact]
    public async Task Leaving_the_chain_out_is_respected()
    {
        var screen = await OpenAsync(_fullPem);
        screen.IncludeChain = false;

        using var result = FileInspector.Inspect(await SaveAsync(screen, ExportFormat.P7b));

        Assert.Empty(result.Others);
    }

    [Fact]
    public async Task Cancelling_the_save_dialog_reports_nothing()
    {
        var screen = await OpenAsync(_fullPem);
        _app.Interaction.AcceptSave = false;

        screen.SelectedTarget = screen.Targets.Single(t => t.Format == ExportFormat.DerCertificate);
        await screen.SaveCommand.ExecuteAsync(null);

        Assert.False(screen.HasStatus);
        Assert.False(screen.HasError);
    }

    [Fact]
    public async Task A_key_on_its_own_offers_only_key_formats()
    {
        var screen = await OpenAsync(_fullPem);
        var keyFile = await SaveAsync(screen, ExportFormat.KeyTraditional);
        Assert.Equal("www.example.com.key", _app.Interaction.SavedFiles.Last().Name);

        screen = await OpenAsync(keyFile, "server.key");

        Assert.Equal("Private key (traditional EC, PEM)", screen.FormatName);
        Assert.Equal(["Private key: ECDSA P-256"], screen.ContentLines);
        Assert.Equal(
            [ExportFormat.KeyPkcs8, ExportFormat.KeyTraditional, ExportFormat.OpenSshKey, ExportFormat.PuttyKey, ExportFormat.SshPublicKey],
            screen.Targets.Select(t => t.Format));
        Assert.False(screen.CanAddToLibrary);

        await SaveAsync(screen, ExportFormat.KeyPkcs8, "pw");
        Assert.Equal("private-key.key", _app.Interaction.SavedFiles.Last().Name);
        Assert.StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----", _app.Interaction.Saved.Last().Text);
    }

    [Fact]
    public async Task Things_that_cannot_be_converted_are_explained()
    {
        var screen = await OpenAsync("not a certificate"u8.ToArray(), "notes.txt");
        Assert.True(screen.HasSource);
        Assert.Contains("not a certificate or key file the toolkit recognises", screen.ErrorMessage);
        Assert.False(screen.HasTargets);

        var request = _app.Services.Engine.CreateRequest(new CertificateDetails(new SubjectInfo("www.example.com")) { Key = new KeySpec(KeyKind.Ecdsa, 256) });
        screen = await OpenAsync(Encoding.ASCII.GetBytes(request.CsrPem), "request.csr");
        Assert.Equal("Certificate request (CSR)", screen.FormatName);
        Assert.Contains("It is not converted", Assert.Single(screen.ContentLines));
        Assert.False(screen.HasTargets);
        Assert.False(screen.HasError);

        _app.Interaction.Clipboard = "";
        await screen.PasteCommand.ExecuteAsync(null);
        Assert.False(screen.HasSource);
        Assert.Contains("no text on the clipboard", screen.ErrorMessage);
    }

    [Fact]
    public async Task Pasted_text_works_and_start_again_clears_everything()
    {
        var screen = _app.Open<ConvertViewModel>();
        _app.Interaction.Clipboard = Encoding.ASCII.GetString(_fullPem);

        await screen.PasteCommand.ExecuteAsync(null);
        Assert.Equal("Pasted text", screen.SourceName);
        Assert.True(screen.HasTargets);

        screen.ExportPassword = "pw";
        screen.ClearCommand.Execute(null);

        Assert.False(screen.HasSource);
        Assert.False(screen.HasTargets);
        Assert.Empty(screen.ContentLines);
        Assert.Equal("", screen.ExportPassword);
        Assert.Null(screen.SelectedTarget);
    }

    [Fact]
    public async Task A_file_can_be_added_to_my_certificates_and_exported_from_there()
    {
        var screen = await OpenAsync(_fullPem);

        screen.AddToLibraryCommand.Execute(null);

        Assert.Equal("www.example.com was added to My certificates with its private key.", screen.StatusMessage);
        Assert.True(screen.JustAddedToLibrary);
        Assert.False(screen.CanAddToLibrary); // Not offered twice.
        var stored = Assert.Single(_app.Services.Library.ListCertificates());
        Assert.True(stored.HasPrivateKey);
        Assert.Equal(1, stored.ChainLength);
        Assert.Equal(_thumbprint, stored.Sha1Thumbprint);

        // From My certificates, "Export or convert" opens the same screen with it loaded.
        screen.ShowLibraryCommand.Execute(null);
        var library = Assert.IsType<LibraryViewModel>(_app.Main.CurrentPage);
        await library.ExportCommand.ExecuteAsync(null);

        screen = Assert.IsType<ConvertViewModel>(_app.Main.CurrentPage);
        Assert.Equal("www.example.com (from My certificates)", screen.SourceName);
        Assert.Equal(7, screen.Targets.Count);
        Assert.False(screen.CanAddToLibrary); // Already there.

        using var pfx = FileInspector.Inspect(await SaveAsync(screen, ExportFormat.Pfx, "pw"), "pw");
        Assert.Equal(_thumbprint, pfx.Certificate!.Thumbprint);
        Assert.NotNull(pfx.PrivateKey);
        Assert.Single(pfx.Others);
    }

    [Fact]
    public async Task A_certificate_without_its_key_is_added_without_one()
    {
        var screen = await OpenAsync(_fullPem);
        var certificateOnly = await SaveAsync(screen, ExportFormat.DerCertificate);

        screen = await OpenAsync(certificateOnly, "www.example.com.cer");
        Assert.Equal("DER certificate (binary)", screen.FormatName);
        Assert.Contains("Private key: none in this file", screen.ContentLines);
        screen.AddToLibraryCommand.Execute(null);

        Assert.EndsWith("No private key came with it.", screen.StatusMessage);
        Assert.False(Assert.Single(_app.Services.Library.ListCertificates()).HasPrivateKey);

        // The empty library's "Add an existing file" button leads here.
        _app.Open<LibraryViewModel>().ImportFileCommand.Execute(null);
        Assert.IsType<ConvertViewModel>(_app.Main.CurrentPage);
    }

    // ---- A certificate and its key in two files ---------------------------

    private async Task JoinAsync(ConvertViewModel screen, byte[] content, string name)
    {
        _app.Interaction.FileToPick = new PickedFile(name, content);
        await screen.AddSecondFileCommand.ExecuteAsync(null);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_certificate_and_its_key_from_two_files_are_joined_in_either_order(bool certificateFirst)
    {
        var screen = await OpenAsync(_fullPem);
        var certificates = await SaveAsync(screen, ExportFormat.PemCertificate);
        var key = await SaveAsync(screen, ExportFormat.KeyPkcs8);

        screen = certificateFirst ? await OpenAsync(certificates, "site.crt") : await OpenAsync(key, "site.key");
        Assert.True(screen.CanAddSecondFile);
        Assert.Equal(certificateFirst ? "Add its private key file…" : "Add its certificate file…", screen.SecondFileButton);
        Assert.DoesNotContain(screen.Targets, t => t.Format == ExportFormat.Pfx);

        await (certificateFirst ? JoinAsync(screen, key, "site.key") : JoinAsync(screen, certificates, "site.crt"));

        Assert.Null(screen.ErrorMessage);
        Assert.Equal(FileInspector.CombinedName, screen.FormatName);
        Assert.Equal(certificateFirst ? "site.crt + site.key" : "site.key + site.crt", screen.SourceName);
        Assert.StartsWith("The private key belongs to the certificate.", screen.StatusMessage);
        Assert.Equal("www.example.com", screen.Headline?.Name);
        Assert.Equal("Certificate, issued by Test Root CA", screen.ContentLines[0]);
        Assert.Contains("1 other certificate: Test Root CA", screen.ContentLines);
        Assert.Contains("Private key: ECDSA P-256", screen.ContentLines);
        Assert.False(screen.CanAddSecondFile);
        Assert.Equal(ExportFormat.Pfx, screen.Targets[0].Format);

        using var pfx = FileInspector.Inspect(await SaveAsync(screen, ExportFormat.Pfx, "pfx-pass"), "pfx-pass");
        Assert.Equal(_thumbprint, pfx.Certificate!.Thumbprint);
        Assert.True(CertificateEngine.KeyMatches(pfx.Certificate, pfx.PrivateKey!));
        Assert.Single(pfx.Others);

        screen.AddToLibraryCommand.Execute(null);
        Assert.True(Assert.Single(_app.Services.Library.ListCertificates()).HasPrivateKey);
    }

    [Fact]
    public async Task A_password_protected_key_file_is_unlocked_before_joining()
    {
        var screen = await OpenAsync(_fullPem);
        var certificate = await SaveAsync(screen, ExportFormat.DerCertificate);
        var lockedKey = await SaveAsync(screen, ExportFormat.KeyPkcs8, "key-pass");

        screen = await OpenAsync(certificate, "site.cer");
        await JoinAsync(screen, lockedKey, "site.key");

        Assert.True(screen.NeedsPassword);
        Assert.Equal("site.key is protected by a password. Enter it below to add it.", screen.ErrorMessage);
        Assert.Equal("DER certificate (binary)", screen.FormatName);

        screen.OpenPassword = "wrong";
        await screen.UnlockCommand.ExecuteAsync(null);
        Assert.True(screen.NeedsPassword);
        Assert.Equal("That password did not open the file. Check it and try again.", screen.ErrorMessage);

        screen.OpenPassword = "key-pass";
        await screen.UnlockCommand.ExecuteAsync(null);
        Assert.False(screen.NeedsPassword);
        Assert.Null(screen.ErrorMessage);
        Assert.Equal("", screen.OpenPassword);
        Assert.Equal(FileInspector.CombinedName, screen.FormatName);
        Assert.Contains(screen.Targets, t => t.Format == ExportFormat.Pfx);
    }

    [Fact]
    public async Task A_key_that_does_not_belong_is_refused_and_the_first_file_stays_open()
    {
        var screen = await OpenAsync(_fullPem);
        var certificate = await SaveAsync(screen, ExportFormat.PemCertificate);
        var strangerKey = Encoding.ASCII.GetBytes(_app.Services.Engine.CreateRequest(
            new CertificateDetails(new SubjectInfo("www.example.com")) { Key = new KeySpec(KeyKind.Ecdsa, 256) }).PrivateKeyPem);

        screen = await OpenAsync(certificate, "site.crt");
        await JoinAsync(screen, strangerKey, "other.key");

        Assert.StartsWith("This private key does not belong to this certificate.", screen.ErrorMessage);
        Assert.Equal("site.crt", screen.SourceName);
        Assert.True(screen.CanAddSecondFile);
        Assert.Contains("Private key: none in this file", screen.ContentLines);

        // The wrong kind of second file is explained too.
        await JoinAsync(screen, certificate, "again.crt");
        Assert.StartsWith("That file contains a certificate but no private key.", screen.ErrorMessage);

        await JoinAsync(screen, File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Fixtures", "ed25519-plain.openssh")), "id_ed25519");
        Assert.StartsWith("That file holds an Ed25519 key.", screen.ErrorMessage);

        await JoinAsync(screen, "hello"u8.ToArray(), "notes.txt");
        Assert.NotNull(screen.ErrorMessage);
        Assert.Equal("site.crt", screen.SourceName);
    }

    [Fact]
    public async Task Complete_files_and_requests_do_not_offer_a_second_file()
    {
        var screen = await OpenAsync(_fullPem);
        Assert.False(screen.CanAddSecondFile);

        var request = _app.Services.Engine.CreateRequest(new CertificateDetails(new SubjectInfo("www.example.com")) { Key = new KeySpec(KeyKind.Ecdsa, 256) });
        screen = await OpenAsync(Encoding.ASCII.GetBytes(request.CsrPem), "site.csr");
        Assert.False(screen.CanAddSecondFile);

        screen.ClearCommand.Execute(null);
        Assert.False(screen.CanAddSecondFile);
    }

    [Fact]
    public void Every_format_on_offer_has_a_guide_entry()
    {
        foreach (var format in Enum.GetValues<ExportFormat>())
        {
            var option = new TargetOption(format);
            Assert.NotNull(Core.Help.HelpCatalog.Default.Find(option.HelpId));
            Assert.StartsWith("Used by: ", option.UsedBy);
        }
    }
}
