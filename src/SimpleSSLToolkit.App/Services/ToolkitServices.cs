using System.Collections.Generic;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Defaults;
using SimpleSSLToolkit.Core.Library;
using SimpleSSLToolkit.Core.Settings;

namespace SimpleSSLToolkit.App.Services;

/// <summary>Everything the screens share, all rooted in one data folder.</summary>
public sealed class ToolkitServices
{
    public ToolkitServices(string dataDirectory)
    {
        DataDirectory = dataDirectory;
        SettingsStore = new SettingsStore(dataDirectory);
        Settings = SettingsStore.Load();

        var defaults = new DefaultsStore(dataDirectory).Load();
        Defaults = defaults.Defaults;
        DefaultsWarnings = defaults.Warnings;

        Engine = new CertificateEngine(Defaults);
        Library = new LibraryStore(dataDirectory);
    }

    public string DataDirectory { get; }
    public SettingsStore SettingsStore { get; }
    public AppSettings Settings { get; }
    public CryptoDefaults Defaults { get; }

    /// <summary>Problems found in defaults.json at start-up, in plain language.</summary>
    public IReadOnlyList<string> DefaultsWarnings { get; }

    public CertificateEngine Engine { get; }
    public LibraryStore Library { get; }
}
