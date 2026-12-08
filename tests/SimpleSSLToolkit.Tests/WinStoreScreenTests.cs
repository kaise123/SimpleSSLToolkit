using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SimpleSSLToolkit.App.ViewModels;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Defaults;
using SimpleSSLToolkit.Core.Library;
using SimpleSSLToolkit.Core.Platform;

namespace SimpleSSLToolkit.Tests;

/// <summary>The Windows store features, driven through the screens against an in-memory store.</summary>
public sealed class WinStoreScreenTests : IDisposable
{
    private static readonly CertificateEngine Quick = new(new CryptoDefaults { KeyType = "ECDSA" });

    private readonly TestEnvironment _app = new();
    private readonly X509Certificate2 _root = Quick.CreateAuthority(new AuthorityDetails(new SubjectInfo("Store Test Root")));

    private FakeStore Store => _app.Store!;

    public void Dispose()
    {
        _root.Dispose();
        _app.Dispose();
    }

    private StoredCertificate AddToLibrary(string name)
    {
        using var certificate = Quick.CreateSelfSigned(new CertificateDetails(new SubjectInfo(name)));
        return _app.Services.Library.AddCertificate(certificate);
    }

    private async Task<RequestViewModel> RequestInWindowsAsync(string name, bool machine)
    {
        var screen = _app.Open<RequestViewModel>();
        screen.Form.CommonName = name;
        screen.Form.SelectedKey = screen.Form.KeyOptions.Single(k => k.Spec == new KeySpec(KeyKind.Ecdsa, 256));
        screen.KeyLocation = screen.KeyLocations.Single(l => l.Machine == machine);
        await screen.CreateCommand.ExecuteAsync(null);
        return screen;
    }

    // ---- Requests whose key Windows holds --------------------------------

    [Fact]
    public async Task A_request_can_keep_its_key_in_Windows_and_completes_into_the_Personal_store()
    {
        var screen = await RequestInWindowsAsync("iis.example.com", machine: false);

        Assert.Null(screen.ErrorMessage);
        Assert.True(screen.CanChooseKeyLocation);
        Assert.Contains("held by Windows", screen.KeyNote);
        var pending = Assert.Single(_app.Services.Library.ListPending());
        Assert.NotNull(pending.SystemKey);
        Assert.False(File.Exists(pending.KeyPath));
        Assert.Single(Store.Keys);

        var list = _app.Open<PendingViewModel>();
        Assert.Contains("held by Windows (your user account)", Assert.Single(list.Items).Facts);

        using var issued = Quick.IssueFromRequest(_root, screen.CsrPem!);
        await list.CompleteAsync(Encoding.ASCII.GetBytes(issued.ExportCertificatePem()));

        Assert.False(list.StatusIsError, list.StatusMessage);
        Assert.Contains("installed in the Windows Personal store", list.StatusMessage);
        var held = Assert.Single(Store.Contents(StoreLocationKind.CurrentUser, StoreKind.Personal));
        Assert.Equal(issued.Thumbprint, held.Certificate.Thumbprint);
        Assert.Equal(pending.SystemKey!.Name, held.KeyName);

        // The toolkit keeps a copy for expiry warnings, but the key stays in Windows.
        var stored = Assert.Single(_app.Services.Library.ListCertificates());
        Assert.False(stored.HasPrivateKey);
        Assert.Empty(_app.Services.Library.ListPending());
        Assert.Single(Store.Keys);
    }

    [Fact]
    public async Task A_computer_key_needs_administrator_rights_and_leaves_nothing_behind_when_refused()
    {
        var screen = await RequestInWindowsAsync("iis.example.com", machine: true);

        Assert.Contains("administrator", screen.ErrorMessage);
        Assert.True(screen.IsEditing);
        Assert.Empty(_app.Services.Library.ListPending());
        Assert.Empty(Store.Keys);

        Store.IsElevated = true;
        await screen.CreateCommand.ExecuteAsync(null);
        Assert.Null(screen.ErrorMessage);
        Assert.True(Assert.Single(_app.Services.Library.ListPending()).SystemKey!.Machine);
    }

    [Fact]
    public async Task Deleting_a_pending_request_deletes_its_Windows_key()
    {
        await RequestInWindowsAsync("gone.example.com", machine: false);
        var list = _app.Open<PendingViewModel>();

        list.Delete(Assert.Single(list.Items));

        Assert.Empty(Store.Keys);
        Assert.Empty(_app.Services.Library.ListPending());
    }

    [Fact]
    public async Task A_certificate_for_a_different_key_is_not_installed()
    {
        await RequestInWindowsAsync("iis.example.com", machine: false);
        var other = Quick.CreateRequest(new CertificateDetails(new SubjectInfo("iis.example.com")));
        using var wrong = Quick.IssueFromRequest(_root, other.CsrPem);

        var list = _app.Open<PendingViewModel>();
        await list.CompleteAsync(Encoding.ASCII.GetBytes(wrong.ExportCertificatePem()));

        Assert.True(list.StatusIsError);
        Assert.Empty(Store.Contents(StoreLocationKind.CurrentUser, StoreKind.Personal));
        Assert.Single(_app.Services.Library.ListPending());
    }

    [Fact]
    public void Without_a_system_store_the_choices_are_hidden()
    {
        using var plain = new TestEnvironment(withStore: false);

        Assert.False(plain.Page<RequestViewModel>().CanChooseKeyLocation);
        Assert.False(plain.Page<LibraryViewModel>().CanInstall);
        Assert.DoesNotContain(plain.Main.Pages, p => p is WinStoreViewModel);
        Assert.Contains(_app.Main.Pages, p => p is WinStoreViewModel);
    }

    // ---- Browsing and moving certificates --------------------------------

    [Fact]
    public void Installing_from_the_library_puts_the_certificate_and_key_in_Personal()
    {
        var stored = AddToLibrary("site.example.com");
        var screen = _app.Open<WinStoreViewModel>();
        Assert.Equal("This store is empty.", screen.CountText);
        Assert.False(screen.CanInstall);

        screen.InstallSource = screen.LibraryChoices.Single();
        Assert.True(screen.CanChooseExportable);
        Assert.Contains("with its private key. That is the usual place for it.", screen.InstallHint);
        screen.InstallCommand.Execute(null);

        Assert.False(screen.StatusIsError, screen.StatusMessage);
        Assert.Equal("site.example.com is now in Personal with its private key.", screen.StatusMessage);
        var held = Assert.Single(Store.Contents(StoreLocationKind.CurrentUser, StoreKind.Personal));
        Assert.NotNull(held.Pkcs8);
        Assert.True(held.Exportable);
        Assert.Equal(stored.Sha1Thumbprint.Replace(":", "").Replace(" ", ""), held.Certificate.Thumbprint, ignoreCase: true);
        Assert.Equal("site.example.com", screen.Selected?.Name);
        Assert.Equal("1 certificate", screen.CountText);
    }

    [Fact]
    public void Only_the_Personal_store_receives_the_key()
    {
        AddToLibrary("peer.example.com");
        var screen = _app.Open<WinStoreViewModel>();
        screen.SelectedStore = screen.Stores.Single(s => s.Id == "TrustedPeople");
        screen.InstallSource = screen.LibraryChoices.Single();

        Assert.False(screen.CanChooseExportable);
        Assert.Contains("without its private key", screen.InstallHint);
        Assert.Contains("The usual place for this kind of certificate is Personal", screen.InstallHint);
        screen.InstallCommand.Execute(null);

        Assert.Null(Assert.Single(Store.Contents(StoreLocationKind.CurrentUser, "TrustedPeople")).Pkcs8);
        Assert.Empty(Store.Contents(StoreLocationKind.CurrentUser, StoreKind.Personal));
    }

    [Fact]
    public void A_key_installed_as_not_exportable_stays_behind_when_copied_out()
    {
        AddToLibrary("locked.example.com");
        var screen = _app.Open<WinStoreViewModel>();
        screen.InstallSource = screen.LibraryChoices.Single();
        screen.Exportable = false;
        screen.InstallCommand.Execute(null);
        Assert.Contains("will not let anyone export again", screen.StatusMessage);

        _app.Services.Library.DeleteCertificate(_app.Services.Library.ListCertificates().Single().Id);
        screen.CopyToLibraryCommand.Execute(null);

        Assert.Contains("not exportable", screen.StatusMessage);
        Assert.False(Assert.Single(_app.Services.Library.ListCertificates()).HasPrivateKey);
    }

    [Fact]
    public void Copying_out_brings_the_key_and_leaves_Windows_unchanged()
    {
        using var certificate = Quick.CreateSelfSigned(new CertificateDetails(new SubjectInfo("from-windows.example.com")));
        using var key = certificate.GetECDsaPrivateKey()!;
        Store.Install(certificate, key, [], StoreLocationKind.CurrentUser, StoreKind.Personal, exportable: true);

        var screen = _app.Open<WinStoreViewModel>();
        Assert.Equal("Windows holds the private key for this certificate.", screen.Selected!.KeyText);
        screen.CopyToLibraryCommand.Execute(null);

        Assert.Equal("from-windows.example.com was copied to My certificates with its private key. The copy in Windows is unchanged.", screen.StatusMessage);
        var stored = Assert.Single(_app.Services.Library.ListCertificates());
        Assert.True(stored.HasPrivateKey);
        using var loaded = LibraryStore.LoadWithKey(stored);
        Assert.Equal(certificate.Thumbprint, loaded.Thumbprint);
        Assert.Single(Store.Contents(StoreLocationKind.CurrentUser, StoreKind.Personal));
        Assert.Single(screen.LibraryChoices);
    }

    [Fact]
    public void Removing_asks_first_and_warns_harder_about_authorities()
    {
        Store.Install(_root, null, [], StoreLocationKind.CurrentUser, StoreKind.TrustedRoot, exportable: true);
        var screen = _app.Open<WinStoreViewModel>();
        screen.SelectedStore = screen.Stores.Single(s => s.Id == StoreKind.TrustedRoot);

        screen.AskRemoveCommand.Execute(null);
        Assert.True(screen.IsConfirmingRemove);
        Assert.Contains("Every certificate it issued stops being trusted", screen.RemoveWarning);
        screen.CancelRemoveCommand.Execute(null);
        Assert.Single(screen.Entries);

        screen.AskRemoveCommand.Execute(null);
        screen.ConfirmRemoveCommand.Execute(null);

        Assert.Equal("Store Test Root was removed from Trusted Root Certification Authorities.", screen.StatusMessage);
        Assert.Empty(screen.Entries);
        Assert.False(screen.IsConfirmingRemove);
        Assert.False(screen.HasSelection);
    }

    [Fact]
    public void The_computer_stores_can_be_read_but_not_changed_without_administrator_rights()
    {
        Store.IsElevated = true;
        Store.Install(_root, null, [], StoreLocationKind.LocalMachine, StoreKind.Personal, exportable: true);
        Store.IsElevated = false;
        AddToLibrary("site.example.com");

        var screen = _app.Open<WinStoreViewModel>();
        Assert.False(screen.NeedsElevation);
        screen.SelectedLocation = screen.Locations.Single(l => l.Kind == StoreLocationKind.LocalMachine);

        Assert.True(screen.NeedsElevation);
        Assert.Single(screen.Entries);

        screen.InstallSource = screen.LibraryChoices.Single();
        screen.InstallCommand.Execute(null);
        Assert.True(screen.StatusIsError);
        Assert.Contains("administrator", screen.StatusMessage);

        screen.AskRemoveCommand.Execute(null);
        screen.ConfirmRemoveCommand.Execute(null);
        Assert.True(screen.StatusIsError);
        Assert.Single(screen.Entries);
    }

    [Fact]
    public void Search_narrows_the_list_by_name_issuer_or_thumbprint()
    {
        using var a = Quick.CreateSelfSigned(new CertificateDetails(new SubjectInfo("alpha.example.com")));
        using var b = Quick.CreateSelfSigned(new CertificateDetails(new SubjectInfo("beta.example.org")));
        Store.Install(a, null, [], StoreLocationKind.CurrentUser, StoreKind.Personal, true);
        Store.Install(b, null, [], StoreLocationKind.CurrentUser, StoreKind.Personal, true);
        var screen = _app.Open<WinStoreViewModel>();
        Assert.Equal("2 certificates", screen.CountText);

        screen.Search = "BETA";
        Assert.Equal("beta.example.org", Assert.Single(screen.Entries).Name);
        Assert.Equal("Showing 1 of 2 certificates", screen.CountText);

        screen.Search = a.Thumbprint[..10].ToLowerInvariant();
        Assert.Equal("alpha.example.com", Assert.Single(screen.Entries).Name);

        screen.Search = "example nothing";
        Assert.Empty(screen.Entries);

        screen.Search = "";
        Assert.Equal(2, screen.Entries.Count);
    }

    [Fact]
    public void The_library_button_opens_the_store_screen_ready_to_install()
    {
        _app.Services.Library.AddCertificate(_root);
        AddToLibrary("site.example.com");
        var library = _app.Open<LibraryViewModel>();
        Assert.True(library.CanInstall);
        library.Selected = library.Items.Single(i => i.Name == "Store Test Root");

        library.InstallCommand.Execute(null);

        var screen = Assert.IsType<WinStoreViewModel>(_app.Main.CurrentPage);
        Assert.Equal("Store Test Root", screen.InstallSource?.Name);
        Assert.Equal(StoreKind.TrustedRoot, screen.SelectedStore.Id);
        Assert.Contains("That is the usual place for it.", screen.InstallHint);
        Assert.Contains("Windows will ask you to confirm", screen.InstallHint);
    }

    [Fact]
    public void Intermediates_stored_with_a_certificate_go_to_the_intermediate_store_but_roots_do_not()
    {
        using var intermediate = Quick.CreateAuthority(new AuthorityDetails(new SubjectInfo("Store Test Issuing CA")) { ValidDays = 1825 }, _root);
        var request = Quick.CreateRequest(new CertificateDetails(new SubjectInfo("chained.example.com")));
        using var issued = Quick.IssueFromRequest(intermediate, request.CsrPem);
        using var key = ECDsa.Create();
        key.ImportFromPem(request.PrivateKeyPem);
        _app.Services.Library.AddCertificate(issued, key, [intermediate, _root]);

        var screen = _app.Open<WinStoreViewModel>();
        screen.InstallSource = screen.LibraryChoices.Single();
        screen.InstallCommand.Execute(null);

        Assert.False(screen.StatusIsError, screen.StatusMessage);
        Assert.Equal("Store Test Issuing CA", StoreEntry.From(Assert.Single(Store.Contents(StoreLocationKind.CurrentUser, StoreKind.Intermediate)).Certificate).Name);
        Assert.Empty(Store.Contents(StoreLocationKind.CurrentUser, StoreKind.TrustedRoot));
    }
}
