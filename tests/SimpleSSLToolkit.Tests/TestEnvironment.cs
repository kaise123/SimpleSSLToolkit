using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.App.ViewModels;

namespace SimpleSSLToolkit.Tests;

/// <summary>Stands in for the desktop: records what the screens asked for and returns canned answers.</summary>
public sealed class FakeInteraction : IInteraction
{
    public string? Clipboard { get; set; }
    public PickedFile? FileToPick { get; set; }
    public bool AcceptSave { get; set; } = true;
    public List<(string Name, string Text)> Saved { get; } = [];
    public List<string> OpenedFolders { get; } = [];
    public int AdvancedShown { get; private set; }

    public Task CopyTextAsync(string text)
    {
        Clipboard = text;
        return Task.CompletedTask;
    }

    public Task<string?> ReadClipboardTextAsync() => Task.FromResult(Clipboard);

    public List<(string Name, byte[] Content)> SavedFiles { get; } = [];

    public Task<bool> SaveFileAsync(string title, string suggestedName, byte[] content)
    {
        if (AcceptSave)
        {
            SavedFiles.Add((suggestedName, content));
            Saved.Add((suggestedName, System.Text.Encoding.Latin1.GetString(content)));
        }

        return Task.FromResult(AcceptSave);
    }

    public Task<PickedFile?> PickFileAsync(string title) => Task.FromResult(FileToPick);

    public string? FolderToPick { get; set; }

    public Task<string?> PickFolderAsync(string title) => Task.FromResult(FolderToPick);

    public Task ShowAdvancedOptionsAsync(CertificateFormViewModel form)
    {
        AdvancedShown++;
        return Task.CompletedTask;
    }

    public void OpenFolder(string path) => OpenedFolders.Add(path);

    public List<string> OpenedLinks { get; } = [];

    public void OpenLink(string url) => OpenedLinks.Add(url);
}

/// <summary>Stands in for the intermediate certificates the operating system holds.</summary>
public sealed class FakeKnownCertificates(params System.Security.Cryptography.X509Certificates.X509Certificate2[] certificates)
    : SimpleSSLToolkit.Core.Formats.IKnownCertificates
{
    public IReadOnlyList<System.Security.Cryptography.X509Certificates.X509Certificate2> All() => certificates;
}

/// <summary>A complete app (minus the window) over a throwaway data folder.</summary>
public sealed class TestEnvironment : IDisposable
{
    public TestEnvironment(
        Action<string>? prepareDataDirectory = null, bool withStore = true, SimpleSSLToolkit.Core.Updates.IWebFetcher? web = null,
        SimpleSSLToolkit.Core.Formats.ITrustedRoots? trusted = null, SimpleSSLToolkit.Core.Formats.IKnownCertificates? known = null)
    {
        DataDirectory = Directory.CreateTempSubdirectory("sslkit-app-").FullName;
        prepareDataDirectory?.Invoke(DataDirectory);
        Store = withStore ? new FakeStore() : null;
        Services = new ToolkitServices(DataDirectory, Store)
        {
            // Tests never touch the internet or start other programs.
            Web = web ?? new FakeWeb(),
            SignatureRefusal = _ => null,
            LibrarySelfTest = (_, _) => Task.FromResult<string?>(null),
            AppVersion = new Version(0, 5, 0, 0),
            // Nor depend on which intermediates this machine happens to hold.
            KnownIntermediates = known ?? new FakeKnownCertificates(),
            TrustedRoots = trusted ?? SimpleSSLToolkit.Core.Formats.SystemTrustedRoots.Instance,
            CheckRevocation = (_, _, _) => Task.FromResult(Revocation),
        };
        Main = new MainViewModel(Services, Interaction);
    }

    public string DataDirectory { get; }

    /// <summary>What the certificate's authority "answers" when asked about revocation. Nothing goes online.</summary>
    public SimpleSSLToolkit.Core.Checker.RevocationResult Revocation { get; set; } =
        new(SimpleSSLToolkit.Core.Checker.RevocationState.Good, "The authority was asked just now and has not revoked this certificate.");

    /// <summary>Stands in for the Windows certificate store; null to act like a system without one.</summary>
    public FakeStore? Store { get; }
    public ToolkitServices Services { get; }
    public FakeInteraction Interaction { get; } = new();
    public MainViewModel Main { get; }

    public T Page<T>() where T : PageViewModel => Main.Pages.OfType<T>().Single();

    /// <summary>Opens a screen the way the sidebar does.</summary>
    public T Open<T>() where T : PageViewModel
    {
        var page = Page<T>();
        Main.CurrentPage = page;
        return page;
    }

    public void Dispose() => Directory.Delete(DataDirectory, recursive: true);
}
