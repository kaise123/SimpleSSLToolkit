using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.Core;
using SimpleSSLToolkit.Core.Defaults;
using SimpleSSLToolkit.Core.Help;
using SimpleSSLToolkit.Core.Updates;

namespace SimpleSSLToolkit.App.ViewModels;

/// <summary>The task picker shown on start.</summary>
public partial class HomeViewModel(IReadOnlyList<PageViewModel> tasks, Action<PageViewModel> navigate, IReadOnlyList<TaskGroup>? groups = null)
    : PageViewModel("screen.home")
{
    public IReadOnlyList<PageViewModel> Tasks { get; } = tasks;

    /// <summary>The same tasks under their headings.</summary>
    public IReadOnlyList<TaskGroup> Groups { get; } = groups ?? [new TaskGroup("", tasks)];

    [RelayCommand]
    private void Open(PageViewModel page) => navigate(page);
}


public sealed record ThemeOption(string Value, string Label);

public sealed record ChoiceOption(string Value, string Label);

public partial class SettingsViewModel : PageViewModel
{
    private readonly ToolkitServices _services;
    private readonly IInteraction? _interaction;
    private readonly Action<string>? _applyTheme;

    public SettingsViewModel(ToolkitServices services, IInteraction? interaction = null, Action<string>? applyTheme = null)
        : base("screen.settings")
    {
        _services = services;
        _interaction = interaction;
        _applyTheme = applyTheme;
        SelectedTheme = Themes.FirstOrDefault(t => t.Value == services.Settings.Theme) ?? Themes[0];
        _updater = services.CreateLibraryUpdater();
        LoadDefaults();
    }

    // ---- Standard choices (defaults.json) ---------------------------------

    private readonly CryptoLibraryUpdater _updater;
    private bool _loading;

    public IReadOnlyList<ChoiceOption> KeyTypes { get; } =
    [
        new("RSA", "RSA (works with everything)"),
        new("ECDSA", "ECDSA (smaller and faster)"),
    ];

    public IReadOnlyList<ChoiceOption> Curves { get; } = [.. CryptoDefaults.EcdsaCurves.Select(c => new ChoiceOption(c, c))];

    public IReadOnlyList<ChoiceOption> Hashes { get; } = [.. CryptoDefaults.Hashes.Select(h => new ChoiceOption(h, h.Replace("SHA", "SHA-")))];

    /// <summary>8192 is left out: as a minimum it would make every key painfully slow.</summary>
    public IReadOnlyList<int> MinimumRsaSizes { get; } = [.. CryptoDefaults.RsaKeySizes.Where(s => s <= 4096)];

    public ObservableCollection<int> RsaSizes { get; } = [];

    [ObservableProperty]
    public partial ChoiceOption? SelectedKeyType { get; set; }

    [ObservableProperty]
    public partial int SelectedRsaSize { get; set; }

    [ObservableProperty]
    public partial ChoiceOption? SelectedCurve { get; set; }

    [ObservableProperty]
    public partial ChoiceOption? SelectedHash { get; set; }

    [ObservableProperty]
    public partial int SelectedMinimumRsa { get; set; }

    [ObservableProperty]
    public partial string CertificateDays { get; set; } = "";

    [ObservableProperty]
    public partial string AuthorityDays { get; set; } = "";

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasDefaultsMessage))]
    public partial string? DefaultsMessage { get; set; }

    [ObservableProperty]
    public partial bool DefaultsMessageIsError { get; set; }

    public bool HasDefaultsMessage => DefaultsMessage is not null;

    private void LoadDefaults()
    {
        _loading = true;
        var d = _services.Defaults;
        FillRsaSizes(d.MinimumRsaKeySize);
        SelectedKeyType = KeyTypes.First(k => k.Value == d.KeyType);
        SelectedRsaSize = d.RsaKeySize;
        SelectedCurve = Curves.First(c => c.Value == d.EcdsaCurve);
        SelectedHash = Hashes.First(h => h.Value == d.Hash);
        SelectedMinimumRsa = d.MinimumRsaKeySize;
        CertificateDays = d.CertificateValidityDays.ToString(CultureInfo.InvariantCulture);
        AuthorityDays = d.AuthorityValidityDays.ToString(CultureInfo.InvariantCulture);
        _loading = false;
    }

    private void FillRsaSizes(int minimum)
    {
        RsaSizes.Clear();
        foreach (var size in CryptoDefaults.RsaKeySizes.Where(s => s >= minimum))
            RsaSizes.Add(size);
    }

    partial void OnSelectedKeyTypeChanged(ChoiceOption? value) => StoreDefaults();

    partial void OnSelectedRsaSizeChanged(int value) => StoreDefaults();

    partial void OnSelectedCurveChanged(ChoiceOption? value) => StoreDefaults();

    partial void OnSelectedHashChanged(ChoiceOption? value) => StoreDefaults();

    partial void OnCertificateDaysChanged(string value) => StoreDefaults();

    partial void OnAuthorityDaysChanged(string value) => StoreDefaults();

    partial void OnSelectedMinimumRsaChanged(int value)
    {
        if (_loading || value == 0)
            return;

        // Raising the minimum takes smaller sizes off the list, and the standard size with them.
        _loading = true;
        var size = Math.Max(SelectedRsaSize, value);
        FillRsaSizes(value);
        SelectedRsaSize = size;
        _loading = false;
        StoreDefaults();
    }

    private static bool TryDays(string text, out int days) =>
        int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out days) && days is >= 1 and <= 36500;

    /// <summary>Saves the boxes to defaults.json as soon as they all hold something valid.</summary>
    private void StoreDefaults()
    {
        // A list being refilled reports "nothing selected" for a moment; that is not a choice.
        if (_loading || SelectedKeyType is null || SelectedCurve is null || SelectedHash is null || SelectedRsaSize == 0 || SelectedMinimumRsa == 0)
            return;

        if (!TryDays(CertificateDays, out var certificateDays) || !TryDays(AuthorityDays, out var authorityDays))
        {
            DefaultsMessageIsError = true;
            DefaultsMessage = "Not saved yet: \"valid for\" must be a whole number of days between 1 and 36500.";
            return;
        }

        var d = _services.Defaults;
        d.KeyType = SelectedKeyType.Value;
        d.RsaKeySize = SelectedRsaSize;
        d.EcdsaCurve = SelectedCurve.Value;
        d.Hash = SelectedHash.Value;
        d.MinimumRsaKeySize = SelectedMinimumRsa;
        d.CertificateValidityDays = certificateDays;
        d.AuthorityValidityDays = authorityDays;

        try
        {
            _services.SaveDefaults();
            DefaultsMessageIsError = false;
            DefaultsMessage = "Saved. New certificates and requests use these choices from now on.";
        }
        catch (Exception e) when (e is System.IO.IOException or UnauthorizedAccessException)
        {
            DefaultsMessageIsError = true;
            DefaultsMessage = $"These choices apply until the toolkit closes, but could not be saved: {e.Message}";
        }
    }

    [RelayCommand]
    private void RestoreDefaults()
    {
        var builtIn = new CryptoDefaults();
        var d = _services.Defaults;
        (d.KeyType, d.RsaKeySize, d.EcdsaCurve, d.Hash) = (builtIn.KeyType, builtIn.RsaKeySize, builtIn.EcdsaCurve, builtIn.Hash);
        (d.MinimumRsaKeySize, d.CertificateValidityDays, d.AuthorityValidityDays) =
            (builtIn.MinimumRsaKeySize, builtIn.CertificateValidityDays, builtIn.AuthorityValidityDays);
        LoadDefaults();
        StoreDefaults();
        if (!DefaultsMessageIsError)
            DefaultsMessage = "The toolkit's own standard choices are back in place.";
    }

    // ---- Updates ----------------------------------------------------------

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasLibraryMessage))]
    public partial string? LibraryMessage { get; set; }

    [ObservableProperty]
    public partial bool LibraryMessageIsError { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasUpdateMessage))]
    public partial string? UpdateMessage { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsIdle))]
    public partial bool IsBusy { get; set; }

    public bool IsIdle => !IsBusy;

    public bool HasLibraryMessage => LibraryMessage is not null;

    public bool HasUpdateMessage => UpdateMessage is not null;

    /// <summary>A replacement copy is in the data folder, so there is something to go back from.</summary>
    public bool CanRevertLibrary => _updater.HasReplacement;

    public string AppVersionText => $"Simple SSL Toolkit {_services.AppVersion.ToString(3)}";

    /// <summary>The version an update must beat: a replacement installed moments ago counts, though it is not loaded yet.</summary>
    private Version LibraryVersionInPlace() =>
        CryptoLibrary.CheckExternal(_updater.LibraryPath, CryptoLibrary.BuiltInVersion, out var waiting) is null && waiting is not null
            ? waiting
            : CryptoLibrary.Current.Version;

    [RelayCommand]
    private async Task UpdateLibraryAsync()
    {
        if (IsBusy)
            return;

        IsBusy = true;
        LibraryMessageIsError = false;
        try
        {
            // Progress arrives a moment after it is reported, so a late step must not replace the outcome.
            var gate = new object();
            var finished = false;
            var progress = new Progress<string>(step =>
            {
                lock (gate)
                {
                    if (!finished)
                        LibraryMessage = step;
                }
            });
            var result = await Task.Run(() => _updater.UpdateAsync(LibraryVersionInPlace(), progress));
            lock (gate)
            {
                finished = true;
                LibraryMessageIsError = !result.Updated && result.Version is not null;
                LibraryMessage = result.Message;
            }
        }
        finally
        {
            IsBusy = false;
            OnPropertyChanged(nameof(CanRevertLibrary));
        }
    }

    [RelayCommand]
    private void RevertLibrary()
    {
        try
        {
            LibraryMessageIsError = false;
            LibraryMessage = _updater.Revert()
                ? CryptoLibrary.Current.External
                    ? $"The replacement was removed. Restart the toolkit to go back to the built-in BouncyCastle {CryptoLibrary.BuiltInVersion}."
                    : "The replacement was removed. The built-in copy stays in use."
                : "There is no replacement to remove; the built-in copy is in use.";
        }
        catch (Exception e) when (e is System.IO.IOException or UnauthorizedAccessException)
        {
            LibraryMessageIsError = true;
            LibraryMessage = $"The replacement could not be removed: {e.Message}";
        }

        OnPropertyChanged(nameof(CanRevertLibrary));
    }

    [RelayCommand]
    private async Task CheckForUpdatesAsync()
    {
        if (IsBusy)
            return;

        IsBusy = true;
        UpdateMessage = "Checking…";
        try
        {
            var result = await Task.Run(() => AppUpdateCheck.CheckAsync(_services.Web, _services.Defaults.AppUpdateUrl, _services.AppVersion));
            UpdateMessage = result.Message;
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand]
    private void OpenDownloads() => _interaction?.OpenLink(_services.Defaults.AppUpdateUrl);

    public IReadOnlyList<ThemeOption> Themes { get; } =
    [
        new("System", "Follow Windows"),
        new("Light", "Light"),
        new("Dark", "Dark"),
    ];

    [ObservableProperty]
    public partial ThemeOption SelectedTheme { get; set; }

    public string DataFolder => _services.DataDirectory;

    /// <summary>Which copy of the BouncyCastle library is in use.</summary>
    public string CryptoLibraryText
    {
        get
        {
            var info = SimpleSSLToolkit.Core.CryptoLibrary.Current;
            return $"BouncyCastle {info.Version} " + (info.External ? "(replacement from the data folder)" : "(built in)");
        }
    }

    /// <summary>Set when a replacement copy was found but refused.</summary>
    public string? CryptoLibraryProblem =>
        SimpleSSLToolkit.Core.CryptoLibrary.Current is { Rejected: { } reason, Path: var path }
            ? $"A replacement was found at {path} but was not used. {reason}"
            : null;

    public bool HasCryptoLibraryProblem => CryptoLibraryProblem is not null;

    partial void OnSelectedThemeChanged(ThemeOption value)
    {
        if (value is null || value.Value == _services.Settings.Theme)
            return;
        _services.Settings.Theme = value.Value;
        _applyTheme?.Invoke(value.Value);
        _services.SettingsStore.Save(_services.Settings);
    }

    [RelayCommand]
    private void OpenDataFolder() => _interaction?.OpenFolder(DataFolder);
}

public sealed record HelpTopic(string Id, HelpEntry Entry);

public partial class HelpViewModel : PageViewModel
{
    private readonly List<HelpTopic> _all;

    public HelpViewModel() : base("screen.help")
    {
        _all = HelpCatalog.Default.Entries
            .Select(p => new HelpTopic(p.Key, p.Value))
            .OrderBy(t => t.Entry.Title, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
        Results = new ObservableCollection<HelpTopic>(_all);
    }

    public ObservableCollection<HelpTopic> Results { get; }

    [ObservableProperty]
    public partial string Search { get; set; } = "";

    [ObservableProperty]
    public partial bool HasNoResults { get; set; }

    partial void OnSearchChanged(string value)
    {
        var term = value.Trim();
        Results.Clear();
        foreach (var topic in _all.Where(t => Matches(t.Entry, term)))
            Results.Add(topic);
        HasNoResults = Results.Count == 0;
    }

    private static bool Matches(HelpEntry e, string term) =>
        term.Length == 0 ||
        new[] { e.Title, e.Text, e.Summary, e.When, e.Recommended, e.Result }
            .Any(s => s?.Contains(term, StringComparison.CurrentCultureIgnoreCase) == true);
}
