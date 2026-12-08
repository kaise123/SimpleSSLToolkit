using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SimpleSSLToolkit.App.ViewModels;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Defaults;
using SimpleSSLToolkit.Core.Formats;
using SimpleSSLToolkit.Core.Library;

namespace SimpleSSLToolkit.Tests;

/// <summary>Giving a certificate its intermediates: supplied by the user, matched from what is known, or downloaded.</summary>
public sealed class IntermediateTests : IDisposable
{
    private const string IssuerAddress = "http://ca.example.test/issuing.crt";
    private static readonly CertificateEngine Engine = new(new CryptoDefaults { KeyType = "ECDSA" });

    private readonly X509Certificate2 _root = Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo("Big Public Root")));
    private readonly X509Certificate2 _intermediate;
    private readonly X509Certificate2 _impostor;
    private readonly X509Certificate2 _stranger = Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo("Unrelated CA")));
    private readonly FakeWeb _web = new();
    private readonly List<IDisposable> _made = [];
    private TestEnvironment? _app;

    public IntermediateTests()
    {
        _intermediate = Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo("Big Public Issuing CA")) { ValidDays = 1825 }, _root);
        // Same name, different key: only the signature can tell them apart.
        _impostor = Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo("Big Public Issuing CA")) { ValidDays = 1825 }, _stranger);
    }

    public void Dispose()
    {
        foreach (var one in _made)
            one.Dispose();
        foreach (var certificate in new[] { _root, _intermediate, _impostor, _stranger })
            certificate.Dispose();
        _app?.Dispose();
    }

    private FakeTrustedRoots Public => new(_root);

    /// <summary>An app where the test root is trusted, as a public authority's would be.</summary>
    private TestEnvironment App(params X509Certificate2[] known) =>
        _app ??= new TestEnvironment(web: _web, trusted: Public, known: new FakeKnownCertificates(known));

    private static byte[] Pem(params X509Certificate2[] certificates) =>
        Encoding.ASCII.GetBytes(string.Join("\n", certificates.Select(c => c.ExportCertificatePem())) + "\n");

    private static string Text(params X509Certificate2[] certificates) => Encoding.ASCII.GetString(Pem(certificates));

    /// <summary>A request waiting in the library and the certificate the intermediate issued for it.</summary>
    private X509Certificate2 Issue(LibraryStore library, string name = "shop.example.com")
    {
        var pending = library.AddPending(Engine.CreateRequest(new CertificateDetails(new SubjectInfo(name))));
        var issued = Engine.IssueFromRequest(_intermediate, File.ReadAllText(pending.CsrPath), validDays: 90);
        _made.Add(issued);
        return issued;
    }

    /// <summary>A certificate that names where its issuer's certificate can be downloaded, as public ones do.</summary>
    private X509Certificate2 WithIssuerAddress(out ECDsa key)
    {
        key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        _made.Add(key);
        var request = new CertificateRequest("CN=download.example.com", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(null, [IssuerAddress]));
        var issued = request.Create(_intermediate, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(30), [1, 2, 3, 4]);
        _made.Add(issued);
        return issued;
    }

    // ---- Finding the right certificates -----------------------------------------

    [Fact]
    public void Only_the_certificate_that_really_signed_is_accepted()
    {
        using var library = new TestEnvironment();
        var leaf = Issue(library.Services.Library);

        Assert.True(ChainBuilder.IsSignedBy(leaf, _intermediate));
        Assert.False(ChainBuilder.IsSignedBy(leaf, _impostor));
        Assert.True(ChainBuilder.IsSignedBy(_intermediate, _root));

        var added = ChainBuilder.Extend(leaf, [], [_impostor, _stranger, _intermediate], Public);
        Assert.Same(_intermediate, Assert.Single(added));
        Assert.Empty(ChainBuilder.Extend(leaf, [], [_impostor, _stranger], Public));
    }

    [Fact]
    public void A_trusted_root_is_not_added_but_a_private_one_is()
    {
        using var library = new TestEnvironment();
        var leaf = Issue(library.Services.Library);

        Assert.Equal([_intermediate], ChainBuilder.Extend(leaf, [], [_root, _intermediate], Public));
        Assert.Equal([_intermediate, _root], ChainBuilder.Extend(leaf, [], [_root, _intermediate], new FakeTrustedRoots()));

        Assert.Equal("Big Public Issuing CA", ChainBuilder.MissingIssuer(leaf, [], Public));
        Assert.Null(ChainBuilder.MissingIssuer(leaf, [_intermediate], Public));
        Assert.Equal("Big Public Root", ChainBuilder.MissingIssuer(leaf, [_intermediate], new FakeTrustedRoots()));
        Assert.Null(ChainBuilder.MissingIssuer(_root, [], new FakeTrustedRoots()));
    }

    [Fact]
    public async Task What_is_already_on_the_computer_is_used_before_the_internet()
    {
        var leaf = WithIssuerAddress(out _);

        var search = await ChainBuilder.FindAsync(leaf, [], [_stranger, _intermediate], _web, Public);

        Assert.True(search.Complete);
        Assert.Equal(_intermediate.Thumbprint, Assert.Single(search.Added).Thumbprint);
        Assert.Contains("already on this computer", search.Message);
        Assert.Empty(_web.Asked);
        search.Added[0].Dispose();
    }

    [Fact]
    public async Task The_issuer_is_downloaded_from_the_address_in_the_certificate()
    {
        var leaf = WithIssuerAddress(out _);
        _web.Pages[IssuerAddress] = _intermediate.RawData; // Authorities publish the bare DER file.

        var search = await ChainBuilder.FindAsync(leaf, [], [], _web, Public);

        Assert.True(search.Complete);
        Assert.Equal(_intermediate.Thumbprint, Assert.Single(search.Added).Thumbprint);
        Assert.Contains("ca.example.test", search.Message);
        Assert.Equal([IssuerAddress], _web.AskedAllowingHttp);
        search.Added[0].Dispose();
    }

    [Fact]
    public async Task A_download_that_did_not_sign_the_certificate_is_thrown_away()
    {
        var leaf = WithIssuerAddress(out _);
        _web.Pages[IssuerAddress] = _impostor.RawData;

        var wrong = await ChainBuilder.FindAsync(leaf, [], [], _web, Public);
        Assert.False(wrong.Complete);
        Assert.Empty(wrong.Added);
        Assert.Contains("is not the certificate that issued", wrong.Message);

        _web.Pages[IssuerAddress] = "<html>not found</html>"u8.ToArray();
        var rubbish = await ChainBuilder.FindAsync(leaf, [], [], _web, Public);
        Assert.Empty(rubbish.Added);
        Assert.Contains("did not send a certificate", rubbish.Message);

        _web.Pages.Clear();
        var offline = await ChainBuilder.FindAsync(leaf, [], [], _web, Public);
        Assert.Empty(offline.Added);
        Assert.Contains("add it here", offline.Message);
    }

    [Fact]
    public async Task A_certificate_with_no_address_for_its_issuer_says_so()
    {
        using var library = new TestEnvironment();
        var leaf = Issue(library.Services.Library);

        var search = await ChainBuilder.FindAsync(leaf, [], [], _web, Public);

        Assert.False(search.Complete);
        Assert.Contains("does not say where its issuer's certificate can be downloaded", search.Message);
        Assert.Empty(_web.Asked);

        var complete = await ChainBuilder.FindAsync(leaf, [_intermediate], [], _web, Public);
        Assert.True(complete.Complete);
        Assert.Empty(complete.Added);
    }

    // ---- Completing a request ---------------------------------------------------

    [Fact]
    public void Completing_keeps_intermediates_supplied_separately()
    {
        var library = App().Services.Library;
        var leaf = Issue(library);

        var result = library.Complete(Pem(leaf), [_stranger, _intermediate], [], Public);

        Assert.Equal(1, result.Certificate.ChainLength);
        Assert.Equal(0, result.FoundAutomatically);
        Assert.False(result.SuppliedUnused);
        Assert.Null(result.MissingIssuer);
        Assert.Equal(_intermediate.Thumbprint, Assert.Single(LibraryStore.LoadChain(result.Certificate)).Thumbprint);
    }

    [Fact]
    public void Completing_finds_a_missing_intermediate_among_known_certificates()
    {
        var library = App().Services.Library;
        var leaf = Issue(library);

        var result = library.Complete(Pem(leaf), null, [_impostor, _intermediate], Public);

        Assert.Equal(1, result.Certificate.ChainLength);
        Assert.Equal(1, result.FoundAutomatically);
        Assert.Null(result.MissingIssuer);
    }

    [Fact]
    public void Completing_says_what_is_missing_and_what_was_not_used()
    {
        var library = App().Services.Library;
        var leaf = Issue(library);

        var result = library.Complete(Pem(leaf), [_stranger], [], Public);

        Assert.Equal(0, result.Certificate.ChainLength);
        Assert.True(result.SuppliedUnused);
        Assert.Equal("Big Public Issuing CA", result.MissingIssuer);
    }

    [Fact]
    public void A_certificate_from_the_users_own_authority_gets_its_chain_from_the_library()
    {
        var library = App().Services.Library;
        library.AddCertificate(_intermediate, [_root]); // The authority is kept in My certificates.
        var leaf = Issue(library);

        var result = library.Complete(Pem(leaf), null, null, new FakeTrustedRoots());

        Assert.Equal(2, result.Certificate.ChainLength);
        Assert.Equal(2, result.FoundAutomatically);
        Assert.Null(result.MissingIssuer);
    }

    [Fact]
    public void Intermediates_can_be_added_to_a_stored_certificate_later()
    {
        var library = App().Services.Library;
        var stored = library.Complete(Pem(Issue(library)), null, [], Public).Certificate;
        Assert.Equal(0, stored.ChainLength);

        var same = library.AddIntermediates(stored, [_stranger]);
        Assert.Equal(0, same.ChainLength);

        var updated = library.AddIntermediates(stored, [_intermediate, _stranger]);
        Assert.Equal(1, updated.ChainLength);
        Assert.Equal(stored.Id, updated.Id);
        Assert.True(updated.HasPrivateKey);
        Assert.Equal(1, library.ListCertificates().Single().ChainLength);
    }

    // ---- The Pending screen -----------------------------------------------------

    [Fact]
    public async Task The_pending_screen_takes_intermediates_from_its_box()
    {
        var leaf = Issue(App().Services.Library);
        var screen = App().Open<PendingViewModel>();
        screen.Intermediates.Text = Text(_intermediate);

        await screen.CompleteAsync(Pem(leaf));

        Assert.True(screen.JustCompleted);
        Assert.False(screen.StatusIsError);
        Assert.Contains("Its intermediate certificate was kept with it.", screen.StatusMessage);
        Assert.DoesNotContain("still missing", screen.StatusMessage);
        Assert.Equal("", screen.Intermediates.Text);
        Assert.Equal(1, App().Services.Library.ListCertificates().Single().ChainLength);
    }

    [Fact]
    public async Task Files_given_together_are_sorted_into_certificate_and_intermediates()
    {
        var leaf = Issue(App().Services.Library);
        var screen = App().Open<PendingViewModel>();

        // The bundle first: it completes nothing by itself but belongs with the certificate.
        await screen.CompleteAsync([Pem(_intermediate, _root), Pem(leaf)]);

        Assert.True(screen.JustCompleted);
        // Everything the provider sent is kept, root included; exports leave a trusted root out.
        Assert.Equal(2, App().Services.Library.ListCertificates().Single().ChainLength);
        Assert.DoesNotContain("still missing", screen.StatusMessage);
    }

    [Fact]
    public async Task The_pending_screen_says_when_the_intermediate_is_still_missing()
    {
        var leaf = Issue(App().Services.Library);
        var screen = App().Open<PendingViewModel>();
        screen.Intermediates.Text = Text(_stranger);

        await screen.CompleteAsync(Pem(leaf));

        Assert.True(screen.JustCompleted);
        Assert.Contains("do not belong to this certificate", screen.StatusMessage);
        Assert.Contains("still missing: the intermediate certificate of \"Big Public Issuing CA\"", screen.StatusMessage);
    }

    [Fact]
    public async Task An_intermediate_the_computer_already_has_is_used_without_asking()
    {
        var leaf = Issue(App(_intermediate).Services.Library);
        var screen = App().Open<PendingViewModel>();

        await screen.CompleteAsync(Pem(leaf));

        Assert.Contains("it was found among the certificates already on this computer", screen.StatusMessage);
        Assert.Empty(_web.Asked); // Nothing is downloaded without the user asking.
    }

    [Fact]
    public async Task Text_in_the_box_that_is_not_a_certificate_stops_the_completion()
    {
        var leaf = Issue(App().Services.Library);
        var screen = App().Open<PendingViewModel>();
        screen.Intermediates.Text = "this is not a certificate";

        await screen.CompleteAsync(Pem(leaf));

        Assert.False(screen.JustCompleted);
        Assert.True(screen.StatusIsError);
        Assert.Contains("intermediate certificates box", screen.StatusMessage);
        Assert.Single(App().Services.Library.ListPending());
    }

    [Fact]
    public void Choosing_a_file_puts_its_certificates_in_the_box_whatever_its_format()
    {
        var input = new IntermediatesInput(App().Interaction);

        input.AddFile("bundle.p7b", new X509Certificate2Collection(new[] { _intermediate, _root }).Export(X509ContentType.Pkcs7)!);
        Assert.False(input.NoteIsError);
        Assert.Contains("2 certificates from bundle.p7b", input.Note);
        var read = input.Read();
        Assert.Equal(2, read.Count);
        foreach (var one in read)
            one.Dispose();

        input.AddFile("notes.txt", "hello"u8.ToArray());
        Assert.True(input.NoteIsError);
        Assert.Contains("does not contain any certificates", input.Note);

        input.Clear();
        Assert.Empty(input.Read());
        Assert.False(input.HasNote);
    }

    // ---- My certificates --------------------------------------------------------

    [Fact]
    public void My_certificates_warns_about_a_missing_intermediate_and_takes_one()
    {
        var library = App().Services.Library;
        library.Complete(Pem(Issue(library)), null, [], Public);
        var screen = App().Open<LibraryViewModel>();

        Assert.True(screen.ChainIsIncomplete);
        Assert.Equal("None stored.", screen.ChainText);
        Assert.Contains("\"Big Public Issuing CA\"", screen.ChainWarning);

        screen.AddIntermediatesCommand.Execute(null);
        Assert.True(screen.ChainMessageIsError);
        Assert.Contains("box first", screen.ChainMessage);

        screen.Intermediates.Text = Text(_impostor);
        screen.AddIntermediatesCommand.Execute(null);
        Assert.True(screen.ChainMessageIsError);
        Assert.Contains("nothing was added", screen.ChainMessage);
        Assert.True(screen.ChainIsIncomplete);

        screen.Intermediates.Text = Text(_intermediate, _root);
        screen.AddIntermediatesCommand.Execute(null);
        Assert.False(screen.ChainMessageIsError);
        Assert.Contains("Added \"Big Public Issuing CA\"", screen.ChainMessage);
        Assert.False(screen.ChainIsIncomplete);
        Assert.Equal("1 stored: Big Public Issuing CA", screen.ChainText);
        Assert.Equal("", screen.Intermediates.Text);
    }

    [Fact]
    public async Task My_certificates_can_find_the_intermediate_by_itself()
    {
        var library = App(_intermediate).Services.Library;
        library.Complete(Pem(Issue(library)), null, [], Public);
        var screen = App().Open<LibraryViewModel>();
        Assert.True(screen.ChainIsIncomplete);

        await screen.FindIntermediatesCommand.ExecuteAsync(null);

        Assert.False(screen.ChainMessageIsError);
        Assert.Contains("already on this computer", screen.ChainMessage);
        Assert.False(screen.ChainIsIncomplete);
        Assert.False(screen.IsSearching);
    }

    [Fact]
    public void A_self_signed_certificate_needs_no_intermediates()
    {
        App().Services.Library.AddCertificate(_stranger);
        var screen = App().Open<LibraryViewModel>();

        Assert.False(screen.ChainIsIncomplete);
        Assert.StartsWith("None needed", screen.ChainText);
    }

    // ---- Convert: importing and exporting ---------------------------------------

    [Fact]
    public async Task The_missing_intermediate_warning_offers_to_add_it()
    {
        var leaf = WithIssuerAddress(out var key);
        var screen = App().Open<ConvertViewModel>();
        await screen.LoadAsync("site.pem", Encoding.ASCII.GetBytes(leaf.ExportCertificatePem() + "\n" + key.ExportPkcs8PrivateKeyPem() + "\n"));

        Assert.True(screen.CanAddIntermediates);
        Assert.Contains(screen.Findings, f => f.Issue == ChainIssue.MissingIntermediate);

        screen.Intermediates.Text = Text(_stranger);
        screen.AddIntermediatesCommand.Execute(null);
        Assert.Contains("nothing was added", screen.ErrorMessage);
        Assert.True(screen.CanAddIntermediates);

        screen.Intermediates.Text = Text(_intermediate);
        screen.AddIntermediatesCommand.Execute(null);

        Assert.Null(screen.ErrorMessage);
        Assert.False(screen.CanAddIntermediates);
        Assert.DoesNotContain(screen.Findings, f => f.Issue == ChainIssue.MissingIntermediate);
        Assert.Contains("included in whatever you save", screen.IntermediatesNote);
        Assert.True(screen.CanQuickExport); // The key is still with it.

        // What is saved now carries the intermediate, and so does what goes into the library.
        screen.SelectedTarget = screen.Targets.Single(t => t.Format == ExportFormat.PemCertificate);
        await screen.SaveCommand.ExecuteAsync(null);
        using (var saved = FileInspector.Inspect(App().Interaction.SavedFiles.Last().Content))
            Assert.Equal(_intermediate.Thumbprint, Assert.Single(saved.Others).Thumbprint);

        screen.AddToLibraryCommand.Execute(null);
        var stored = App().Services.Library.ListCertificates().Single();
        Assert.Equal(1, stored.ChainLength);
        Assert.True(stored.HasPrivateKey);
    }

    [Fact]
    public async Task Convert_can_download_the_intermediate()
    {
        var leaf = WithIssuerAddress(out _);
        _web.Pages[IssuerAddress] = _intermediate.RawData;
        var screen = App().Open<ConvertViewModel>();
        await screen.LoadAsync("site.crt", Pem(leaf));

        await screen.FindIntermediatesCommand.ExecuteAsync(null);

        Assert.Null(screen.ErrorMessage);
        Assert.False(screen.CanAddIntermediates);
        Assert.Contains("downloading from ca.example.test", screen.IntermediatesNote);
        Assert.False(screen.IsSearching);
    }

    [Fact]
    public async Task Convert_explains_when_nothing_can_be_found()
    {
        var leaf = WithIssuerAddress(out _);
        var screen = App().Open<ConvertViewModel>();
        await screen.LoadAsync("site.crt", Pem(leaf));

        await screen.FindIntermediatesCommand.ExecuteAsync(null);

        Assert.Contains("could not be found automatically", screen.ErrorMessage);
        Assert.True(screen.CanAddIntermediates);
    }

    [Fact]
    public async Task Intermediates_added_while_exporting_from_the_library_are_kept_there()
    {
        var library = App().Services.Library;
        var stored = library.Complete(Pem(Issue(library)), null, [], Public).Certificate;
        var screen = App().Open<ConvertViewModel>();
        await screen.LoadFromLibraryAsync(stored);
        Assert.True(screen.CanAddIntermediates);

        screen.Intermediates.Text = Text(_intermediate);
        screen.AddIntermediatesCommand.Execute(null);

        Assert.Contains("kept with it in My certificates too", screen.IntermediatesNote);
        Assert.Equal(1, library.ListCertificates().Single().ChainLength);
        Assert.False(screen.CanAddToLibrary);
    }
}