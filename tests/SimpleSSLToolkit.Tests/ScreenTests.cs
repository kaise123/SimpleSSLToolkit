using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.App.ViewModels;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Defaults;
using SimpleSSLToolkit.Core.Library;

namespace SimpleSSLToolkit.Tests;

/// <summary>Drives the screens' logic the way a user would, without a window.</summary>
public sealed class ScreenTests : IDisposable
{
    private readonly TestEnvironment _app = new();
    private readonly X509Certificate2 _provider =
        new CertificateEngine(new CryptoDefaults { KeyType = "ECDSA" }).CreateAuthority(new AuthorityDetails(new SubjectInfo("Pretend Provider CA")));

    public void Dispose()
    {
        _provider.Dispose();
        _app.Dispose();
    }

    private async Task<RequestViewModel> CreateRequestAsync(string name, Action<CertificateFormViewModel>? adjust = null)
    {
        var screen = _app.Open<RequestViewModel>();
        if (screen.IsDone)
            screen.AnotherCommand.Execute(null);
        screen.Form.CommonName = name;
        // ECDSA keeps the tests quick; the default RSA path is covered separately.
        screen.Form.SelectedKey = screen.Form.KeyOptions.Single(k => k.Spec == new KeySpec(KeyKind.Ecdsa, 256));
        adjust?.Invoke(screen.Form);
        await screen.CreateCommand.ExecuteAsync(null);
        return screen;
    }

    /// <summary>Plays the provider: signs the request text and returns the certificate as PEM bytes.</summary>
    private byte[] Issue(string csrPem, int days = 365)
    {
        using var certificate = _app.Services.Engine.IssueFromRequest(_provider, csrPem, validDays: days);
        return Encoding.ASCII.GetBytes(certificate.ExportCertificatePem());
    }

    // ---- Request a certificate -------------------------------------------

    [Fact]
    public async Task Creating_a_request_with_only_a_domain_name_works()
    {
        var screen = _app.Open<RequestViewModel>();
        Assert.True(screen.IsEditing);
        Assert.StartsWith("Using the standard options (RSA 2048-bit key, SHA-256)", screen.Form.AdvancedSummary);

        screen.Form.CommonName = "www.example.com";
        await screen.CreateCommand.ExecuteAsync(null);

        Assert.Null(screen.ErrorMessage);
        Assert.True(screen.IsDone);
        Assert.Equal("Request for www.example.com created", screen.DoneTitle);
        Assert.StartsWith("-----BEGIN CERTIFICATE REQUEST-----", screen.CsrPem);

        var pending = Assert.Single(_app.Services.Library.ListPending());
        Assert.Equal("RSA 2048", pending.KeyDescription);
        Assert.Equal(["www.example.com"], pending.Names);
    }

    [Fact]
    public async Task Every_field_reaches_the_request()
    {
        var screen = await CreateRequestAsync("www.example.com", form =>
        {
            form.AlternativeNames = "example.com\r\nmail.example.com, 10.0.0.5";
            form.Organization = "Example Ltd";
            form.Country = "gb";
            form.Department = "IT";
            form.Locality = "London";
            form.State = "Greater London";
            form.Email = "admin@example.com";
            form.SelectedHash = form.HashOptions.Single(h => h.Value == HashAlgorithmName.SHA384);
        });

        Assert.Null(screen.ErrorMessage);
        var pending = Assert.Single(_app.Services.Library.ListPending());
        Assert.Equal(["www.example.com", "example.com", "mail.example.com", "10.0.0.5"], pending.Names);
        Assert.Equal("ECDSA P-256", pending.KeyDescription);
        foreach (var part in new[] { "CN=www.example.com", "O=Example Ltd", "C=GB", "OU=IT", "L=London", "S=Greater London", "E=admin@example.com" })
            Assert.Contains(part, pending.Subject);
    }

    [Theory]
    [InlineData("", "A name is required.")]
    [InlineData("my server", "is not a valid domain name or IP address")]
    public async Task Mistakes_are_explained_and_nothing_is_saved(string name, string expected)
    {
        var screen = await CreateRequestAsync(name);

        Assert.Contains(expected, screen.ErrorMessage);
        Assert.True(screen.IsEditing);
        Assert.Empty(_app.Services.Library.ListPending());

        // Fixing the mistake clears the message.
        screen.Form.CommonName = "www.example.com";
        await screen.CreateCommand.ExecuteAsync(null);
        Assert.Null(screen.ErrorMessage);
        Assert.True(screen.IsDone);
    }

    [Fact]
    public async Task The_finished_request_can_be_copied_saved_and_followed_by_another()
    {
        var screen = await CreateRequestAsync("*.example.com");

        await screen.CopyCommand.ExecuteAsync(null);
        Assert.Equal(screen.CsrPem, _app.Interaction.Clipboard);
        Assert.StartsWith("Copied", screen.Notice);

        await screen.SaveCommand.ExecuteAsync(null);
        Assert.Equal(("wildcard.example.com.csr", screen.CsrPem!), Assert.Single(_app.Interaction.Saved));

        screen.ShowPendingCommand.Execute(null);
        Assert.IsType<PendingViewModel>(_app.Main.CurrentPage);

        screen.AnotherCommand.Execute(null);
        Assert.True(screen.IsEditing);
        Assert.Equal("", screen.Form.CommonName);
        Assert.Null(screen.CsrPem);
    }

    [Fact]
    public async Task Advanced_options_open_are_summarised_and_can_be_reset()
    {
        var screen = _app.Open<RequestViewModel>();
        var form = screen.Form;

        await screen.AdvancedCommand.ExecuteAsync(null);
        Assert.Equal(1, _app.Interaction.AdvancedShown);

        form.SelectedPurpose = form.PurposeOptions.Single(p => p.Value == CertificatePurpose.Client);
        form.SelectedKey = form.KeyOptions.Single(k => k.Label == "ECDSA P-384");
        form.Locality = "London";
        Assert.Equal("Advanced options changed: client (identifies a user or device), ECDSA P-384 key, 1 extra detail.", form.AdvancedSummary);
        Assert.Equal(CertificatePurpose.Client, form.ToDetails().Purpose);

        form.ResetAdvancedCommand.Execute(null);
        Assert.StartsWith("Using the standard options", form.AdvancedSummary);
        Assert.Equal(new KeySpec(KeyKind.Rsa, 2048), form.ToDetails().Key);
    }

    [Fact]
    public void Key_choices_respect_the_minimum_in_defaults()
    {
        using var strict = new TestEnvironment(dir =>
            File.WriteAllText(Path.Combine(dir, "defaults.json"), """{ "minimumRsaKeySize": 3072, "rsaKeySize": 4096 }"""));

        var form = strict.Page<RequestViewModel>().Form;

        Assert.DoesNotContain(form.KeyOptions, k => k.Label == "RSA 2048-bit");
        Assert.Equal("RSA 4096-bit", form.SelectedKey.Label);
        Assert.False(strict.Main.HasStartupWarning);
    }

    [Fact]
    public void Problems_in_defaults_are_shown_at_start_up()
    {
        using var broken = new TestEnvironment(dir => File.WriteAllText(Path.Combine(dir, "defaults.json"), """{ "hash": "MD5" }"""));

        Assert.True(broken.Main.HasStartupWarning);
        Assert.Contains("\"hash\" was \"MD5\"", broken.Main.StartupWarning);
        Assert.False(_app.Main.HasStartupWarning);
    }

    // ---- Pending requests -------------------------------------------------

    [Fact]
    public async Task Pending_screen_lists_requests_and_refreshes_when_opened()
    {
        var pending = _app.Open<PendingViewModel>();
        Assert.True(pending.IsEmpty);

        await CreateRequestAsync("one.example.com");
        await CreateRequestAsync("two.example.com", f => f.AlternativeNames = "alt.example.com");
        pending = _app.Open<PendingViewModel>();

        Assert.False(pending.IsEmpty);
        Assert.Equal(["one.example.com", "two.example.com"], pending.Items.Select(i => i.Name).Order());
        var two = pending.Items.Single(i => i.Name == "two.example.com");
        Assert.Equal("Covers: two.example.com, alt.example.com", two.Covers);
        Assert.Contains("ECDSA P-256 key", two.Facts);
    }

    [Fact]
    public async Task Choosing_the_providers_file_completes_the_right_request()
    {
        await CreateRequestAsync("one.example.com");
        var second = await CreateRequestAsync("two.example.com");
        var pending = _app.Open<PendingViewModel>();
        _app.Interaction.FileToPick = new PickedFile("two.crt", Issue(second.CsrPem!));

        await pending.ChooseFileCommand.ExecuteAsync(null);

        Assert.False(pending.StatusIsError);
        Assert.StartsWith("Done. The certificate for two.example.com is complete", pending.StatusMessage);
        Assert.True(pending.JustCompleted);
        Assert.Equal("one.example.com", Assert.Single(pending.Items).Name);

        pending.ShowLibraryCommand.Execute(null);
        var library = Assert.IsType<LibraryViewModel>(_app.Main.CurrentPage);
        Assert.Equal("two.example.com", Assert.Single(library.Items).Name);
    }

    [Fact]
    public async Task Pasting_certificate_text_completes_a_request()
    {
        var request = await CreateRequestAsync("www.example.com");
        var pending = _app.Open<PendingViewModel>();

        _app.Interaction.Clipboard = "  ";
        await pending.PasteCommand.ExecuteAsync(null);
        Assert.True(pending.StatusIsError);
        Assert.Contains("no text on the clipboard", pending.StatusMessage);

        _app.Interaction.Clipboard = "Dear customer,\r\n" + Encoding.ASCII.GetString(Issue(request.CsrPem!));
        await pending.PasteCommand.ExecuteAsync(null);

        Assert.False(pending.StatusIsError);
        Assert.True(pending.IsEmpty);
        Assert.Single(_app.Services.Library.ListCertificates());
    }

    [Fact]
    public async Task The_wrong_file_is_explained_and_the_request_stays()
    {
        await CreateRequestAsync("www.example.com");
        var pending = _app.Open<PendingViewModel>();

        await pending.CompleteAsync(Encoding.ASCII.GetBytes(_provider.ExportCertificatePem()));
        Assert.True(pending.StatusIsError);
        Assert.Contains("does not belong to any pending request", pending.StatusMessage);
        Assert.False(pending.JustCompleted);

        await pending.CompleteAsync([1, 2, 3]);
        Assert.Contains("does not contain a certificate", pending.StatusMessage);

        Assert.Single(pending.Items);

        // Cancelling the file dialog changes nothing.
        _app.Interaction.FileToPick = null;
        pending.OnShown();
        await pending.ChooseFileCommand.ExecuteAsync(null);
        Assert.False(pending.HasStatus);
    }

    [Fact]
    public async Task A_request_is_only_deleted_after_confirming()
    {
        await CreateRequestAsync("www.example.com");
        var item = _app.Open<PendingViewModel>().Items.Single();

        item.AskDeleteCommand.Execute(null);
        Assert.True(item.IsConfirmingDelete);
        item.CancelDeleteCommand.Execute(null);
        Assert.False(item.IsConfirmingDelete);
        Assert.Single(_app.Services.Library.ListPending());

        item.AskDeleteCommand.Execute(null);
        item.ConfirmDeleteCommand.Execute(null);

        var pending = _app.Page<PendingViewModel>();
        Assert.True(pending.IsEmpty);
        Assert.Contains("were deleted", pending.StatusMessage);
        Assert.Empty(_app.Services.Library.ListPending());
    }

    [Fact]
    public async Task A_waiting_request_can_be_copied_saved_and_shown_again()
    {
        var request = await CreateRequestAsync("www.example.com");
        var item = _app.Open<PendingViewModel>().Items.Single();

        await item.CopyCommand.ExecuteAsync(null);
        Assert.Equal(request.CsrPem, _app.Interaction.Clipboard);

        await item.SaveCommand.ExecuteAsync(null);
        Assert.Equal("www.example.com.csr", Assert.Single(_app.Interaction.Saved).Name);

        item.ShowFilesCommand.Execute(null);
        Assert.Equal(item.Request.Folder, Assert.Single(_app.Interaction.OpenedFolders));
    }

    // ---- My certificates --------------------------------------------------

    [Fact]
    public async Task Library_shows_details_and_deletes_after_confirming()
    {
        var request = await CreateRequestAsync("www.example.com", f => f.AlternativeNames = "example.com");
        await _app.Open<PendingViewModel>().CompleteAsync(Issue(request.CsrPem!));

        var library = _app.Open<LibraryViewModel>();
        var item = Assert.Single(library.Items);
        Assert.Same(item, library.Selected);
        Assert.Equal("Issued by Pretend Provider CA", item.IssuerText);
        Assert.Equal(ExpiryState.Valid, item.State);
        Assert.StartsWith("Private key held here", item.KeyText);

        string Detail(string label) => item.Details.Single(d => d.Label == label).Value;
        Assert.Equal("Certificate", Detail("Type"));
        Assert.Equal(["www.example.com", "example.com"], library.Selected!.Headline.Names);
        Assert.Equal("Yes, held here", Detail("Private key"));
        Assert.Equal("ECDSA P-256", Detail("Key"));
        Assert.Equal(40, Detail("Thumbprint (SHA-1, as Windows shows it)").Length);

        library.ShowFilesCommand.Execute(null);
        Assert.Equal(item.Certificate.Folder, _app.Interaction.OpenedFolders.Last());

        library.AskDeleteCommand.Execute(null);
        Assert.True(library.IsConfirmingDelete);
        library.CancelDeleteCommand.Execute(null);
        Assert.Single(_app.Services.Library.ListCertificates());

        library.AskDeleteCommand.Execute(null);
        library.ConfirmDeleteCommand.Execute(null);

        Assert.True(library.IsEmpty);
        Assert.False(library.HasSelection);
        Assert.Equal("www.example.com was deleted.", library.StatusMessage);
        Assert.Empty(_app.Services.Library.ListCertificates());
    }

    [Theory]
    [InlineData(400, ExpiryState.Valid, "Valid until ")]
    [InlineData(30, ExpiryState.ExpiresSoon, "Expires in 30 days (")]
    [InlineData(1, ExpiryState.ExpiresSoon, "Expires tomorrow (")]
    [InlineData(0, ExpiryState.ExpiresSoon, "Expires today (")]
    [InlineData(-1, ExpiryState.Expired, "Expired on ")]
    public void Expiry_is_described_in_plain_words(int daysLeft, ExpiryState state, string text)
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var certificate = new StoredCertificate("id", "folder", "www.example.com", "CN=www.example.com", "Some CA", [], "RSA 2048",
            now.AddDays(-10), now.AddDays(daysLeft).AddHours(1), "01", "AA", "BB", true, false, false, 0, now);

        var item = new LibraryItemViewModel(certificate, now);

        Assert.Equal(state, item.State);
        Assert.StartsWith(text, item.ExpiryText);
        Assert.Equal(state != ExpiryState.Valid, item.NeedsAttention);
    }

    [Fact]
    public void A_certificate_from_the_future_is_flagged()
    {
        var now = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
        var certificate = new StoredCertificate("id", "folder", "x", "CN=x", "x", [], "RSA 2048",
            now.AddDays(2), now.AddDays(30), "01", "AA", "BB", false, true, true, 0, now);

        var item = new LibraryItemViewModel(certificate, now);

        Assert.Equal(ExpiryState.NotYetValid, item.State);
        Assert.Equal("Certificate Authority", item.Kind);
        Assert.Equal("Self-signed", item.IssuerText);
        Assert.StartsWith("No private key here", item.KeyText);
    }

    [Theory]
    [InlineData("www.example.com", "csr", "www.example.com.csr")]
    [InlineData("*.example.com", "csr", "wildcard.example.com.csr")]
    [InlineData("a/b\\c:d", "crt", "a-b-c-d.crt")]
    [InlineData("...", "crt", "certificate.crt")]
    public void File_names_are_made_safe(string name, string extension, string expected)
    {
        Assert.Equal(expected, FileNames.For(name, extension));
    }
}
