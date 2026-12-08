using System.Collections.Generic;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Defaults;
using SimpleSSLToolkit.Core.Library;
using SimpleSSLToolkit.Core.Settings;

namespace SimpleSSLToolkit.App.Services;

/// <summary>Everything the screens share, all rooted in one data folder.</summary>
public sealed class ToolkitServices
{
    public ToolkitServices(string dataDirectory, SimpleSSLToolkit.Core.Platform.ICertificateStore? systemStore = null)
    {
        DataDirectory = dataDirectory;
        SettingsStore = new SettingsStore(dataDirectory);
        Settings = SettingsStore.Load();

        var defaults = new DefaultsStore(dataDirectory).Load();
        Defaults = defaults.Defaults;
        DefaultsWarnings = defaults.Warnings;

        Engine = new CertificateEngine(Defaults);
        SystemStore = systemStore;
        Library = new LibraryStore(dataDirectory, systemStore: systemStore);
        Servers = new SimpleSSLToolkit.Core.Checker.ServerList(dataDirectory);
    }

    // ---- Checking servers ---------------------------------------------------

    /// <summary>The watch list and the servers checked lately.</summary>
    public SimpleSSLToolkit.Core.Checker.ServerList Servers { get; }

    /// <summary>Asks a certificate's authority whether it has been revoked. Replaced in tests, which stay offline.</summary>
    public System.Func<System.Security.Cryptography.X509Certificates.X509Certificate2,
        IReadOnlyList<System.Security.Cryptography.X509Certificates.X509Certificate2>,
        System.Threading.CancellationToken,
        System.Threading.Tasks.Task<SimpleSSLToolkit.Core.Checker.RevocationResult>> CheckRevocation { get; init; } =
        SimpleSSLToolkit.Core.Checker.RevocationCheck.CheckAsync;

    /// <summary>
    /// The self-signed certificates kept in My certificates: the user's own authorities and
    /// self-signed certificates, which a server check may count as trusted. The caller disposes them.
    /// </summary>
    public System.Security.Cryptography.X509Certificates.X509Certificate2Collection OwnRoots() => OwnRoots(Library);

    public static System.Security.Cryptography.X509Certificates.X509Certificate2Collection OwnRoots(LibraryStore library)
    {
        var roots = new System.Security.Cryptography.X509Certificates.X509Certificate2Collection();
        foreach (var one in library.KnownCertificates())
        {
            if (CertificateInfo.IsSelfSigned(one) && !System.Linq.Enumerable.Any(roots, r => System.MemoryExtensions.SequenceEqual<byte>(r.RawData, one.RawData)))
                roots.Add(one);
            else
                one.Dispose();
        }

        return roots;
    }

    public string DataDirectory { get; }
    public SettingsStore SettingsStore { get; }
    public AppSettings Settings { get; }
    public CryptoDefaults Defaults { get; }

    /// <summary>Problems found in defaults.json at start-up, in plain language.</summary>
    public IReadOnlyList<string> DefaultsWarnings { get; }

    public CertificateEngine Engine { get; }
    public LibraryStore Library { get; }

    /// <summary>The Windows certificate store. Null on other systems, where those features are hidden.</summary>
    public SimpleSSLToolkit.Core.Platform.ICertificateStore? SystemStore { get; }

    /// <summary>Writes the standard choices to defaults.json. They are already in effect: every screen shares this one object.</summary>
    public void SaveDefaults() => new DefaultsStore(DataDirectory).Save(Defaults);

    // ---- Intermediate certificates ----------------------------------------

    /// <summary>The roots this computer trusts: a chain that reaches one of them is complete.</summary>
    public SimpleSSLToolkit.Core.Formats.ITrustedRoots TrustedRoots { get; init; } = SimpleSSLToolkit.Core.Formats.SystemTrustedRoots.Instance;

    /// <summary>Intermediate certificates the operating system already holds.</summary>
    public SimpleSSLToolkit.Core.Formats.IKnownCertificates KnownIntermediates { get; init; } = SimpleSSLToolkit.Core.Formats.SystemIntermediates.Instance;

    /// <summary>
    /// Looks for a certificate's missing intermediates: in My certificates, in the system's own
    /// store, and then by downloading from the address the certificate names for its issuer.
    /// </summary>
    public async System.Threading.Tasks.Task<SimpleSSLToolkit.Core.Formats.ChainSearch> FindIntermediatesAsync(
        System.Security.Cryptography.X509Certificates.X509Certificate2 certificate,
        IReadOnlyList<System.Security.Cryptography.X509Certificates.X509Certificate2> have,
        SimpleSSLToolkit.Core.Formats.ITrustedRoots? trusted = null)
    {
        var mine = Library.KnownCertificates();
        try
        {
            return await System.Threading.Tasks.Task.Run(() => SimpleSSLToolkit.Core.Formats.ChainBuilder.FindAsync(
                certificate, have, [.. mine, .. KnownIntermediates.All()], Web, trusted ?? TrustedRoots));
        }
        finally
        {
            foreach (var one in mine)
                one.Dispose();
        }
    }

    // ---- Updates ----------------------------------------------------------

    public SimpleSSLToolkit.Core.Updates.IWebFetcher Web { get; init; } = new SimpleSSLToolkit.Core.Updates.HttpWebFetcher();

    /// <summary>Checks the publisher's signature on a downloaded library. Null where the system cannot.</summary>
    public System.Func<string, string?>? SignatureRefusal { get; init; }

    /// <summary>Runs the self-tests against a library in a folder. Returns what failed, or null.</summary>
    public System.Func<string, System.Version, System.Threading.Tasks.Task<string?>> LibrarySelfTest { get; init; } = SelfTestProcess.RunAsync;

    public System.Version AppVersion { get; init; } = typeof(ToolkitServices).Assembly.GetName().Version ?? new System.Version(0, 0, 0);

    public string LibraryDirectory => System.IO.Path.Combine(DataDirectory, "lib");

    public SimpleSSLToolkit.Core.Updates.CryptoLibraryUpdater CreateLibraryUpdater() =>
        new(Web, LibraryDirectory, SignatureRefusal, LibrarySelfTest);
}
