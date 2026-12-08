using System.IO.Compression;
using System.Text;
using SimpleSSLToolkit.App.ViewModels;
using SimpleSSLToolkit.Core;
using SimpleSSLToolkit.Core.Updates;
using SimpleSSLToolkit.Windows;

namespace SimpleSSLToolkit.Tests;

/// <summary>Answers downloads from memory and records what was asked for.</summary>
public sealed class FakeWeb : IWebFetcher
{
    public Dictionary<string, byte[]> Pages { get; } = [];
    public List<string> Asked { get; } = [];
    public DownloadException? Failure { get; set; }

    public void Add(string url, string text) => Pages[url] = Encoding.UTF8.GetBytes(text);

    /// <summary>Addresses asked for with plain http allowed.</summary>
    public List<string> AskedAllowingHttp { get; } = [];

    public Task<byte[]> GetAsync(string url, int maxBytes, bool allowHttp, CancellationToken cancel = default)
    {
        Asked.Add(url);
        if (allowHttp)
            AskedAllowingHttp.Add(url);
        else if (!url.StartsWith("https://", StringComparison.Ordinal))
            throw new DownloadException("Only secure (https) addresses are used for updates.");
        if (Failure is not null)
            throw Failure;
        return Pages.TryGetValue(url, out var content)
            ? Task.FromResult(content)
            : throw new DownloadException("nothing at that address.", notFound: true);
    }
}

public sealed class UpdateTests : IDisposable
{
    private static readonly Version BuiltIn = CryptoLibrary.BuiltInVersion;

    /// <summary>The genuine, publisher-signed library, as restored by NuGet for this build.</summary>
    private static readonly string GenuineLibrary = Path.Combine(
        Environment.GetEnvironmentVariable("NUGET_PACKAGES") ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".nuget", "packages"),
        "bouncycastle.cryptography", BuiltIn.ToString(), "lib", "net6.0", CryptoLibrary.FileName);

    private readonly string _folder = Directory.CreateTempSubdirectory("sslkit-update-").FullName;
    private readonly FakeWeb _web = new();
    private readonly List<string> _tested = [];
    private string? _selfTestFailure;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private string Lib => Path.Combine(_folder, "lib");

    private static byte[] Package(byte[] library, string entry = "lib/net6.0/BouncyCastle.Cryptography.dll")
    {
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        {
            using var stream = zip.CreateEntry(entry).Open();
            stream.Write(library);
        }

        return buffer.ToArray();
    }

    /// <param name="pretendBuiltIn">An older "built-in" version, so the genuine library counts as an update.</param>
    private CryptoLibraryUpdater Updater(Version? pretendBuiltIn = null, Func<string, string?>? signature = null, bool canCheckSignature = true) => new(
        _web, Lib,
        canCheckSignature ? signature ?? (_ => null) : null,
        (folder, version) =>
        {
            _tested.Add($"{version}:{File.Exists(Path.Combine(folder, CryptoLibrary.FileName))}");
            return Task.FromResult(_selfTestFailure);
        },
        pretendBuiltIn ?? new Version(BuiltIn.Major, 0, 0));

    private void Publish(params string[] versions) =>
        _web.Add(CryptoLibraryUpdater.Source + "index.json", "{\"versions\":[" + string.Join(",", versions.Select(v => $"\"{v}\"")) + "]}");

    private void PublishGenuine()
    {
        Publish("1.9.0", "2.0.0", BuiltIn.ToString());
        _web.Pages[$"{CryptoLibraryUpdater.Source}{BuiltIn}/bouncycastle.cryptography.{BuiltIn}.nupkg"] = Package(File.ReadAllBytes(GenuineLibrary));
    }

    // ---- Choosing a version -----------------------------------------------

    [Fact]
    public async Task The_newest_stable_release_of_the_same_major_version_is_chosen()
    {
        Publish("1.9.0", "2.0.0", "2.4.0", "2.10.1", "2.11.0-beta.2", "3.0.1", "junk");
        var updater = Updater(new Version(2, 4, 0));

        Assert.Equal(new Version(2, 10, 1), await updater.FindNewerAsync(new Version(2, 4, 0)));
        Assert.Null(await updater.FindNewerAsync(new Version(2, 10, 1)));
        Assert.Equal([CryptoLibraryUpdater.Source + "index.json", CryptoLibraryUpdater.Source + "index.json"], _web.Asked);
    }

    [Fact]
    public async Task Nothing_older_than_the_built_in_copy_is_offered()
    {
        Publish("2.0.0", "2.1.0");
        Assert.Null(await Updater(new Version(2, 4, 0)).FindNewerAsync(new Version(2, 0, 0)));
    }

    [Fact]
    public async Task A_list_that_makes_no_sense_is_reported()
    {
        _web.Add(CryptoLibraryUpdater.Source + "index.json", "<html>proxy login</html>");
        var result = await Updater().UpdateAsync(new Version(2, 0, 0));

        Assert.False(result.Updated);
        Assert.Contains("could not be understood", result.Message);
        Assert.Contains("Nothing was changed", result.Message);
    }

    // ---- Installing ---------------------------------------------------------

    [Fact]
    public async Task A_genuine_newer_library_is_tested_and_installed()
    {
        if (!File.Exists(GenuineLibrary))
            return;
        PublishGenuine();
        var steps = new List<string>();
        var updater = Updater();

        var result = await updater.UpdateAsync(new Version(BuiltIn.Major, 0, 0), new ImmediateProgress(steps.Add));

        Assert.True(result.Updated, result.Message);
        Assert.Equal(BuiltIn, result.Version);
        Assert.Equal($"BouncyCastle {BuiltIn} is installed and tested. Restart the toolkit to start using it.", result.Message);
        Assert.Equal([$"{BuiltIn}:True"], _tested);
        Assert.Equal(File.ReadAllBytes(GenuineLibrary), File.ReadAllBytes(updater.LibraryPath));
        Assert.True(updater.HasReplacement);
        Assert.False(Directory.Exists(Path.Combine(Lib, "candidate")));
        Assert.Equal(["Looking for a newer version…", $"Downloading BouncyCastle {BuiltIn}…", "Checking the download…", "Testing the new library…"], steps);

        Assert.True(updater.Revert());
        Assert.False(updater.HasReplacement);
        Assert.False(updater.Revert());
    }

    [Fact]
    public async Task Being_up_to_date_downloads_nothing()
    {
        Publish(BuiltIn.ToString());
        var result = await Updater().UpdateAsync(BuiltIn);

        Assert.False(result.Updated);
        Assert.Contains("is the newest version this toolkit can use", result.Message);
        Assert.Single(_web.Asked);
        Assert.False(Directory.Exists(Lib));
    }

    [Fact]
    public async Task A_library_that_fails_the_self_tests_is_not_installed()
    {
        if (!File.Exists(GenuineLibrary))
            return;
        PublishGenuine();
        _selfTestFailure = "Ed25519 public key: wrong result.";
        var updater = Updater();

        var result = await updater.UpdateAsync(new Version(BuiltIn.Major, 0, 0));

        Assert.False(result.Updated);
        Assert.Contains("did not pass the toolkit's tests", result.Message);
        Assert.Contains("Ed25519 public key: wrong result.", result.Message);
        Assert.False(updater.HasReplacement);
        Assert.False(Directory.Exists(Path.Combine(Lib, "candidate")));
    }

    [Fact]
    public async Task A_download_without_the_publishers_signature_is_rejected_before_anything_runs()
    {
        if (!File.Exists(GenuineLibrary))
            return;
        PublishGenuine();
        var updater = Updater(signature: _ => "It has no publisher's signature.");

        var result = await updater.UpdateAsync(new Version(BuiltIn.Major, 0, 0));

        Assert.False(result.Updated);
        Assert.Equal("The download was rejected. It has no publisher's signature. Nothing was changed.", result.Message);
        Assert.Empty(_tested);
        Assert.False(updater.HasReplacement);
    }

    [Fact]
    public async Task A_file_that_is_not_the_library_is_rejected()
    {
        Publish("2.9.9");
        _web.Pages[$"{CryptoLibraryUpdater.Source}2.9.9/bouncycastle.cryptography.2.9.9.nupkg"] = Package(typeof(UpdateTests).Assembly.Location is { Length: > 0 } self ? File.ReadAllBytes(self) : [1, 2, 3]);
        var updater = Updater();

        var result = await updater.UpdateAsync(new Version(2, 0, 0));

        Assert.False(result.Updated);
        Assert.Contains("It is not an official BouncyCastle library.", result.Message);
        Assert.Empty(_tested);
        Assert.False(updater.HasReplacement);
    }

    [Fact]
    public async Task A_package_without_a_usable_library_or_that_is_not_a_package_changes_nothing()
    {
        Publish("2.9.9");
        var address = $"{CryptoLibraryUpdater.Source}2.9.9/bouncycastle.cryptography.2.9.9.nupkg";

        _web.Pages[address] = Package([1, 2, 3], "lib/net461/BouncyCastle.Cryptography.dll");
        Assert.Contains("does not contain a library this toolkit can use", (await Updater().UpdateAsync(new Version(2, 0, 0))).Message);

        _web.Pages[address] = Encoding.ASCII.GetBytes("not a zip file");
        var result = await Updater().UpdateAsync(new Version(2, 0, 0));
        Assert.False(result.Updated);
        Assert.Contains("Nothing was changed", result.Message);
    }

    [Fact]
    public async Task Without_a_way_to_check_signatures_no_update_is_attempted()
    {
        var result = await Updater(canCheckSignature: false).UpdateAsync(new Version(2, 0, 0));

        Assert.False(result.Updated);
        Assert.Contains("cannot check the publisher's signature", result.Message);
        Assert.Empty(_web.Asked);
    }

    [Fact]
    public async Task Being_offline_is_explained()
    {
        _web.Failure = new DownloadException("Could not reach api.nuget.org. Check that this machine has internet access.");
        var result = await Updater().UpdateAsync(new Version(2, 0, 0));

        Assert.Equal("The update could not be downloaded. Could not reach api.nuget.org. Check that this machine has internet access. Nothing was changed.", result.Message);
    }

    // ---- The publisher's signature (real Windows check) ---------------------

    [Fact]
    public void The_genuine_library_carries_its_publishers_signature_and_an_altered_copy_does_not()
    {
        if (!OperatingSystem.IsWindows() || !File.Exists(GenuineLibrary))
            return;

        Assert.Null(PublisherSignature.BouncyCastleRefusal(GenuineLibrary));
        Assert.Equal("It is signed by \"Legion of the Bouncy Castle Inc.\", not by Somebody Else.", PublisherSignature.Refusal(GenuineLibrary, "Somebody Else"));

        var altered = Path.Combine(_folder, CryptoLibrary.FileName);
        var bytes = File.ReadAllBytes(GenuineLibrary);
        bytes[bytes.Length / 2] ^= 0x01;
        File.WriteAllBytes(altered, bytes);
        Assert.Equal("It has been altered since its publisher signed it.", PublisherSignature.BouncyCastleRefusal(altered));

        var unsigned = Path.Combine(_folder, "unsigned.dll");
        File.Copy(typeof(UpdateTests).Assembly.Location, unsigned);
        Assert.Equal("It has no publisher's signature.", PublisherSignature.BouncyCastleRefusal(unsigned));
    }

    // ---- Self-tests ---------------------------------------------------------

    [Fact]
    public void The_self_tests_pass_with_the_library_in_use() => Assert.Empty(SelfTests.Run());

    // ---- Is there a newer toolkit? ------------------------------------------

    private const string Releases = "https://github.com/example/toolkit/releases/latest";
    private const string Api = "https://api.github.com/repos/example/toolkit/releases/latest";

    [Theory]
    [InlineData("v0.3.0", "0.2.0", AppUpdateState.NewerAvailable, "Version 0.3.0 is available; you have 0.2.0.")]
    [InlineData("v0.2.0", "0.2.0", AppUpdateState.UpToDate, "You have the newest version (0.2.0).")]
    [InlineData("0.1.9", "0.2.0.0", AppUpdateState.UpToDate, "You have the newest version (0.2.0).")]
    [InlineData("nightly", "0.2.0", AppUpdateState.Unknown, "cannot compare")]
    public async Task The_newest_release_is_compared_with_this_one(string tag, string current, AppUpdateState expected, string message)
    {
        _web.Add(Api, $"{{\"tag_name\":\"{tag}\",\"name\":\"whatever\"}}");
        var result = await AppUpdateCheck.CheckAsync(_web, Releases, Version.Parse(current));

        Assert.Equal(expected, result.State);
        Assert.Contains(message, result.Message);
        Assert.Equal([Api], _web.Asked);
    }

    [Fact]
    public async Task A_check_that_cannot_be_made_points_to_the_downloads_page()
    {
        var hidden = await AppUpdateCheck.CheckAsync(_web, Releases, new Version(0, 2, 0));
        Assert.Equal(AppUpdateState.Unknown, hidden.State);
        Assert.Contains("Open the downloads page", hidden.Message);

        var elsewhere = await AppUpdateCheck.CheckAsync(_web, "https://example.com/downloads", new Version(0, 2, 0));
        Assert.Equal(AppUpdateState.Unknown, elsewhere.State);
        Assert.Single(_web.Asked);

        _web.Add(Api, "[]");
        Assert.Contains("could not be understood", (await AppUpdateCheck.CheckAsync(_web, Releases, new Version(0, 2, 0))).Message);
    }

    [Fact]
    public async Task The_fetcher_refuses_addresses_that_are_not_https()
    {
        var error = await Assert.ThrowsAsync<DownloadException>(() => new HttpWebFetcher().GetAsync("http://example.com/x", 10));
        Assert.Contains("secure (https)", error.Message);
        await Assert.ThrowsAsync<DownloadException>(() => new HttpWebFetcher().GetAsync("file:///C:/Windows/win.ini", 10));
    }

    private sealed class ImmediateProgress(Action<string> report) : IProgress<string>
    {
        public void Report(string value) => report(value);
    }
}

/// <summary>The Settings screen: standard choices and the update buttons.</summary>
public sealed class SettingsScreenTests : IDisposable
{
    private readonly FakeWeb _web = new();
    private readonly TestEnvironment _app;

    public SettingsScreenTests() => _app = new TestEnvironment(web: _web);

    public void Dispose() => _app.Dispose();

    private string DefaultsFile => File.ReadAllText(Path.Combine(_app.DataDirectory, "defaults.json"));

    [Fact]
    public void The_boxes_start_with_the_current_choices()
    {
        var screen = _app.Open<SettingsViewModel>();

        Assert.Equal("RSA", screen.SelectedKeyType?.Value);
        Assert.Equal(2048, screen.SelectedRsaSize);
        Assert.Equal([2048, 3072, 4096, 8192], screen.RsaSizes);
        Assert.Equal("P-256", screen.SelectedCurve?.Value);
        Assert.Equal("SHA-256", screen.SelectedHash?.Label);
        Assert.Equal("365", screen.CertificateDays);
        Assert.Equal("3650", screen.AuthorityDays);
        Assert.Equal(2048, screen.SelectedMinimumRsa);
        Assert.False(screen.HasDefaultsMessage);
    }

    [Fact]
    public async Task A_changed_choice_is_saved_and_used_by_the_other_screens_straight_away()
    {
        var request = _app.Open<RequestViewModel>();
        var selfSigned = _app.Open<SelfSignedViewModel>();
        Assert.StartsWith("Using the standard options (RSA 2048-bit key, SHA-256)", request.Form.AdvancedSummary);

        var screen = _app.Open<SettingsViewModel>();
        screen.SelectedKeyType = screen.KeyTypes.Single(k => k.Value == "ECDSA");
        screen.SelectedCurve = screen.Curves.Single(c => c.Value == "P-384");
        screen.SelectedHash = screen.Hashes.Single(h => h.Value == "SHA384");
        screen.CertificateDays = "90";
        screen.AuthorityDays = " 1825 ";

        Assert.False(screen.DefaultsMessageIsError);
        Assert.StartsWith("Saved.", screen.DefaultsMessage);
        Assert.Contains("\"KeyType\":\"ECDSA\"", DefaultsFile.Replace(" ", ""), StringComparison.OrdinalIgnoreCase);

        // A fresh start reads the same values back.
        using (var again = new TestEnvironment(d => File.Copy(Path.Combine(_app.DataDirectory, "defaults.json"), Path.Combine(d, "defaults.json"))))
        {
            Assert.Empty(again.Services.DefaultsWarnings);
            Assert.Equal(("ECDSA", "P-384", "SHA384", 90, 1825),
                (again.Services.Defaults.KeyType, again.Services.Defaults.EcdsaCurve, again.Services.Defaults.Hash,
                    again.Services.Defaults.CertificateValidityDays, again.Services.Defaults.AuthorityValidityDays));
        }

        request = _app.Open<RequestViewModel>();
        Assert.StartsWith("Using the standard options (ECDSA P-384 key, SHA-384)", request.Form.AdvancedSummary);
        request.Form.CommonName = "www.example.com";
        await request.CreateCommand.ExecuteAsync(null);
        Assert.Equal("ECDSA P-384", Assert.Single(_app.Services.Library.ListPending()).KeyDescription);

        selfSigned = _app.Open<SelfSignedViewModel>();
        Assert.Equal("90", selfSigned.ValidDays);
        var authority = _app.Open<AuthorityViewModel>();
        Assert.Equal("1825", authority.AuthorityValidDays);
        Assert.Equal("90", authority.ValidDays);
    }

    [Fact]
    public void Choices_made_on_purpose_in_a_form_survive_a_change_of_standard()
    {
        var request = _app.Open<RequestViewModel>();
        request.Form.SelectedKey = request.Form.KeyOptions.Single(k => k.Label == "RSA 4096-bit");
        var selfSigned = _app.Open<SelfSignedViewModel>();
        selfSigned.ValidDays = "30";

        var screen = _app.Open<SettingsViewModel>();
        screen.SelectedKeyType = screen.KeyTypes.Single(k => k.Value == "ECDSA");
        screen.CertificateDays = "90";

        Assert.Equal("RSA 4096-bit", _app.Open<RequestViewModel>().Form.SelectedKey.Label);
        Assert.Contains("RSA 4096-bit key", request.Form.AdvancedSummary);
        Assert.Equal("30", _app.Open<SelfSignedViewModel>().ValidDays);
    }

    [Theory]
    [InlineData("")]
    [InlineData("0")]
    [InlineData("ten")]
    [InlineData("40000")]
    [InlineData("-5")]
    public void An_impossible_number_of_days_is_not_saved(string text)
    {
        var screen = _app.Open<SettingsViewModel>();
        screen.CertificateDays = text;

        Assert.True(screen.DefaultsMessageIsError);
        Assert.StartsWith("Not saved yet", screen.DefaultsMessage);
        Assert.Equal(365, _app.Services.Defaults.CertificateValidityDays);

        screen.CertificateDays = "30";
        Assert.False(screen.DefaultsMessageIsError);
        Assert.Equal(30, _app.Services.Defaults.CertificateValidityDays);
    }

    [Fact]
    public void Raising_the_minimum_raises_the_standard_size_and_removes_small_keys_everywhere()
    {
        var screen = _app.Open<SettingsViewModel>();
        screen.SelectedMinimumRsa = 3072;

        Assert.Equal([3072, 4096, 8192], screen.RsaSizes);
        Assert.Equal(3072, screen.SelectedRsaSize);
        Assert.Equal((3072, 3072), (_app.Services.Defaults.MinimumRsaKeySize, _app.Services.Defaults.RsaKeySize));

        var form = _app.Open<RequestViewModel>().Form;
        Assert.DoesNotContain(form.KeyOptions, k => k.Label == "RSA 2048-bit");
        Assert.Equal("RSA 3072-bit", form.SelectedKey.Label);
        Assert.StartsWith("Using the standard options (RSA 3072-bit key", form.AdvancedSummary);

        _app.Open<SettingsViewModel>().RestoreDefaultsCommand.Execute(null);
        Assert.Equal("The toolkit's own standard choices are back in place.", screen.DefaultsMessage);
        Assert.Equal([2048, 3072, 4096, 8192], screen.RsaSizes);
        Assert.Equal((2048, 2048), (_app.Services.Defaults.MinimumRsaKeySize, _app.Services.Defaults.RsaKeySize));
        Assert.Contains(_app.Open<RequestViewModel>().Form.KeyOptions, k => k.Label == "RSA 2048-bit");
    }

    [Fact]
    public async Task Checking_for_a_newer_toolkit_reports_what_it_found_and_can_open_the_page()
    {
        var screen = _app.Open<SettingsViewModel>();
        Assert.Equal("Simple SSL Toolkit 0.5.0", screen.AppVersionText);
        var api = AppUpdateCheck.ApiAddress(_app.Services.Defaults.AppUpdateUrl)!;

        await screen.CheckForUpdatesCommand.ExecuteAsync(null);
        Assert.Contains("Open the downloads page", screen.UpdateMessage);

        _web.Add(api, "{\"tag_name\":\"v0.6.0\"}");
        await screen.CheckForUpdatesCommand.ExecuteAsync(null);
        Assert.StartsWith("Version 0.6.0 is available; you have 0.5.0.", screen.UpdateMessage);
        Assert.False(screen.IsBusy);

        screen.OpenDownloadsCommand.Execute(null);
        Assert.Equal([_app.Services.Defaults.AppUpdateUrl], _app.Interaction.OpenedLinks);
    }

    [Fact]
    public async Task The_library_buttons_report_the_outcome()
    {
        var screen = _app.Open<SettingsViewModel>();
        Assert.False(screen.CanRevertLibrary);

        _web.Add(CryptoLibraryUpdater.Source + "index.json", $"{{\"versions\":[\"{CryptoLibrary.BuiltInVersion}\"]}}");
        await screen.UpdateLibraryCommand.ExecuteAsync(null);
        Assert.Contains("is the newest version this toolkit can use", screen.LibraryMessage);
        Assert.False(screen.LibraryMessageIsError);
        Assert.False(screen.IsBusy);

        screen.RevertLibraryCommand.Execute(null);
        Assert.Equal("There is no replacement to remove; the built-in copy is in use.", screen.LibraryMessage);

        // A copy placed by hand can be removed from here too.
        Directory.CreateDirectory(_app.Services.LibraryDirectory);
        File.WriteAllText(Path.Combine(_app.Services.LibraryDirectory, CryptoLibrary.FileName), "placed by hand");
        screen.RevertLibraryCommand.Execute(null);
        Assert.StartsWith("The replacement was removed.", screen.LibraryMessage);
        Assert.False(File.Exists(Path.Combine(_app.Services.LibraryDirectory, CryptoLibrary.FileName)));
    }
}
