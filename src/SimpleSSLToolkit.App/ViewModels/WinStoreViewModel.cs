using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Library;
using SimpleSSLToolkit.Core.Platform;

namespace SimpleSSLToolkit.App.ViewModels;

public sealed record StoreLocationOption(StoreLocationKind Kind, string Label);

/// <summary>One certificate in the Windows store, worded for the list and the details pane.</summary>
public sealed class StoreEntryViewModel
{
    public StoreEntryViewModel(StoreEntry entry, DateTimeOffset now)
    {
        Entry = entry;
        var until = entry.NotAfter.ToLocalTime().ToString("d MMMM yyyy");
        var daysLeft = (int)Math.Floor((entry.NotAfter - now).TotalDays);
        NeedsAttention = now >= entry.NotAfter || daysLeft <= LibraryItemViewModel.SoonDays;
        ExpiryText = now < entry.NotBefore
            ? $"Not valid until {entry.NotBefore.ToLocalTime():d MMMM yyyy}"
            : now >= entry.NotAfter
                ? $"Expired on {until}"
                : daysLeft <= LibraryItemViewModel.SoonDays ? $"Expires in {Math.Max(daysLeft, 0)} days ({until})" : $"Valid until {until}";
        Headline = new CertificateHeadline(entry.Name, entry.Names, entry.NotBefore, entry.NotAfter, now);
        IssuerText = entry.IsSelfSigned ? "Self-signed" : $"Issued by {entry.Issuer}";
        KeyText = entry.HasPrivateKey
            ? "Windows holds the private key for this certificate."
            : "Windows has no private key for this certificate.";

        Details =
        [
            new("Type", entry.IsAuthority ? "Certificate Authority" : "Certificate"),
            new("Issued by", entry.IsSelfSigned ? "Itself (self-signed)" : entry.Issuer),

            new("Valid from", entry.NotBefore.ToLocalTime().ToString("d MMMM yyyy HH:mm")),
            new("Valid until", entry.NotAfter.ToLocalTime().ToString("d MMMM yyyy HH:mm")),
            new("Key", entry.KeyDescription),
            new("Full subject", entry.Subject),
            new("Thumbprint (SHA-1, as Windows shows it)", entry.Thumbprint),
        ];
    }

    public StoreEntry Entry { get; }
    public CertificateHeadline Headline { get; }
    public string Name => Entry.Name;
    public string IssuerText { get; }
    public string ExpiryText { get; }
    public string KeyText { get; }
    public bool NeedsAttention { get; }
    public IReadOnlyList<DetailLine> Details { get; }
}

/// <summary>Browses the Windows certificate stores and moves certificates between them and the toolkit.</summary>
public partial class WinStoreViewModel : PageViewModel
{
    private readonly ToolkitServices _services;
    private readonly ICertificateStore? _store;
    private readonly TimeProvider _clock;
    private List<StoreEntryViewModel> _all = [];

    public WinStoreViewModel(ToolkitServices services, TimeProvider? clock = null) : base("screen.winstore")
    {
        _services = services;
        _store = services.SystemStore;
        _clock = clock ?? TimeProvider.System;
        SelectedLocation = Locations[0];
        SelectedStore = Stores[0];
    }

    public IReadOnlyList<StoreLocationOption> Locations { get; } =
    [
        new(StoreLocationKind.CurrentUser, "My user account"),
        new(StoreLocationKind.LocalMachine, "This computer (all users)"),
    ];

    public IReadOnlyList<StoreKind> Stores => StoreKind.All;

    public ObservableCollection<StoreEntryViewModel> Entries { get; } = [];

    public ObservableCollection<StoredCertificate> LibraryChoices { get; } = [];

    /// <summary>False on systems without a certificate store the toolkit can reach.</summary>
    public bool IsAvailable => _store is not null;

    public bool IsUnavailable => !IsAvailable;

    [ObservableProperty, NotifyPropertyChangedFor(nameof(NeedsElevation))]
    public partial StoreLocationOption SelectedLocation { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(StorePurpose))]
    public partial StoreKind SelectedStore { get; set; }

    [ObservableProperty]
    public partial string Search { get; set; } = "";

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasSelection))]
    public partial StoreEntryViewModel? Selected { get; set; }

    [ObservableProperty]
    public partial string CountText { get; set; } = "";

    [ObservableProperty]
    public partial bool IsConfirmingRemove { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasStatus))]
    public partial string? StatusMessage { get; set; }

    [ObservableProperty]
    public partial bool StatusIsError { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(InstallHint)), NotifyPropertyChangedFor(nameof(CanInstall)), NotifyPropertyChangedFor(nameof(CanChooseExportable))]
    public partial StoredCertificate? InstallSource { get; set; }

    [ObservableProperty]
    public partial bool Exportable { get; set; } = true;

    public bool HasSelection => Selected is not null;

    public bool HasStatus => StatusMessage is not null;

    public bool HasLibraryChoices => LibraryChoices.Count > 0;

    public bool HasNoLibraryChoices => !HasLibraryChoices;

    public bool CanInstall => InstallSource is not null;

    public string StorePurpose => SelectedStore?.Purpose ?? "";

    /// <summary>The computer's stores can be read by anyone but changed only by an administrator.</summary>
    public bool NeedsElevation => _store is { IsElevated: false } && SelectedLocation?.Kind == StoreLocationKind.LocalMachine;

    /// <summary>The key only goes into the Personal store, so the choice only matters there.</summary>
    public bool CanChooseExportable => InstallSource is { HasPrivateKey: true } && SelectedStore?.Id == StoreKind.Personal;

    public string RemoveWarning => SelectedStore?.Id switch
    {
        StoreKind.TrustedRoot or StoreKind.Intermediate =>
            "Remove this authority from Windows? Every certificate it issued stops being trusted on this machine, which can break websites, updates and sign-ins. Only remove an authority you added yourself.",
        _ when Selected?.Entry.HasPrivateKey == true =>
            "Remove this certificate from Windows? Software using it, such as an IIS site, stops working. Its private key is no longer reachable afterwards, so copy it to My certificates first if you may need it again.",
        _ => "Remove this certificate from Windows? Software that relies on it stops trusting or using it.",
    };

    public string InstallHint
    {
        get
        {
            if (InstallSource is not { } source || SelectedStore is not { } store)
                return "";

            var suggested = SuggestedStore(source);
            var into = $"It will be installed in {store.Label} for {(SelectedLocation.Kind == StoreLocationKind.LocalMachine ? "this computer" : "your user account")}";
            var key = source.HasPrivateKey
                ? store.Id == StoreKind.Personal ? ", with its private key." : ", without its private key: only the Personal store keeps keys."
                : ".";
            var advice = suggested.Id == store.Id
                ? " That is the usual place for it."
                : $" The usual place for this kind of certificate is {suggested.Label}; choose that store above if this is not what you meant.";
            var root = store.Id == StoreKind.TrustedRoot && SelectedLocation.Kind == StoreLocationKind.CurrentUser
                ? " Windows will ask you to confirm, because this machine will then trust everything that authority signs."
                : "";
            return into + key + advice + root;
        }
    }

    public static StoreKind SuggestedStore(StoredCertificate certificate)
    {
        var id = certificate.IsAuthority
            ? certificate.IsSelfSigned ? StoreKind.TrustedRoot : StoreKind.Intermediate
            : certificate.HasPrivateKey ? StoreKind.Personal : "TrustedPeople";
        return StoreKind.All.First(s => s.Id == id);
    }

    /// <summary>Opens the screen ready to install a certificate from the toolkit.</summary>
    public void Prepare(StoredCertificate certificate)
    {
        if (!IsAvailable)
            return;

        SelectedStore = SuggestedStore(certificate);
        ReloadLibrary();
        InstallSource = LibraryChoices.FirstOrDefault(c => c.Id == certificate.Id);
    }

    public override void OnShown()
    {
        StatusMessage = null;
        ReloadLibrary();
        Reload();
    }

    partial void OnSelectedLocationChanged(StoreLocationOption value) => StoreChanged();

    partial void OnSelectedStoreChanged(StoreKind value) => StoreChanged();

    partial void OnSearchChanged(string value) => ApplyFilter(Selected?.Entry.Thumbprint);

    partial void OnSelectedChanged(StoreEntryViewModel? value)
    {
        IsConfirmingRemove = false;
        OnPropertyChanged(nameof(RemoveWarning));
    }

    private void StoreChanged()
    {
        OnPropertyChanged(nameof(InstallHint));
        OnPropertyChanged(nameof(CanChooseExportable));
        OnPropertyChanged(nameof(RemoveWarning));
        if (SelectedLocation is not null && SelectedStore is not null)
            Reload();
    }

    private void ReloadLibrary()
    {
        var keep = InstallSource?.Id;
        LibraryChoices.Clear();
        foreach (var certificate in _services.Library.ListCertificates())
            LibraryChoices.Add(certificate);
        InstallSource = LibraryChoices.FirstOrDefault(c => c.Id == keep);
        OnPropertyChanged(nameof(HasLibraryChoices));
        OnPropertyChanged(nameof(HasNoLibraryChoices));
    }

    [RelayCommand]
    public void Reload()
    {
        if (_store is null)
            return;

        var keep = Selected?.Entry.Thumbprint;
        try
        {
            var now = _clock.GetUtcNow();
            _all = _store.List(SelectedLocation.Kind, SelectedStore.Id).Select(e => new StoreEntryViewModel(e, now)).ToList();
        }
        catch (StoreAccessException e)
        {
            _all = [];
            Report(e.Message, isError: true);
        }

        ApplyFilter(keep);
    }

    private void ApplyFilter(string? keepThumbprint)
    {
        var words = (Search ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var shown = _all.Where(e => words.All(w => Matches(e.Entry, w))).ToList();

        Entries.Clear();
        foreach (var entry in shown)
            Entries.Add(entry);

        CountText = _all.Count == 0
            ? "This store is empty."
            : shown.Count == _all.Count
                ? $"{_all.Count} certificate{(_all.Count == 1 ? "" : "s")}"
                : $"Showing {shown.Count} of {_all.Count} certificates";
        Selected = Entries.FirstOrDefault(e => e.Entry.Thumbprint == keepThumbprint) ?? Entries.FirstOrDefault();
    }

    private static bool Matches(StoreEntry entry, string word) =>
        entry.Name.Contains(word, StringComparison.CurrentCultureIgnoreCase)
        || entry.Issuer.Contains(word, StringComparison.CurrentCultureIgnoreCase)
        || entry.Subject.Contains(word, StringComparison.CurrentCultureIgnoreCase)
        || entry.Thumbprint.Contains(word.Replace(":", ""), StringComparison.OrdinalIgnoreCase)
        || entry.Names.Any(n => n.Contains(word, StringComparison.CurrentCultureIgnoreCase));

    /// <summary>Copies the selected certificate, and its key when Windows lets it out, into My certificates.</summary>
    [RelayCommand]
    private void CopyToLibrary()
    {
        if (_store is null || Selected is not { } item)
            return;

        try
        {
            using var export = _store.Export(SelectedLocation.Kind, SelectedStore.Id, item.Entry.Thumbprint);
            _services.Library.AddCertificate(export.Certificate, export.PrivateKey, export.Chain);
            var key = export.PrivateKey is not null
                ? " with its private key"
                : export.KeyLocked
                    ? ". Its private key stayed behind: it was installed in Windows as not exportable, so it cannot be copied out"
                    : item.Entry.HasPrivateKey ? ". Its private key is of a kind the toolkit cannot copy, so only the certificate was taken" : "";
            Report($"{item.Name} was copied to My certificates{key}. The copy in Windows is unchanged.");
            ReloadLibrary();
        }
        catch (Exception e) when (e is StoreAccessException or IOException or UnauthorizedAccessException or CryptographicException)
        {
            Report($"{item.Name} could not be copied: {e.Message}", isError: true);
        }
    }

    [RelayCommand]
    private void AskRemove() => IsConfirmingRemove = Selected is not null;

    [RelayCommand]
    private void CancelRemove() => IsConfirmingRemove = false;

    [RelayCommand]
    private void ConfirmRemove()
    {
        if (_store is null || Selected is not { } item)
            return;

        try
        {
            _store.Remove(SelectedLocation.Kind, SelectedStore.Id, item.Entry.Thumbprint);
            Report($"{item.Name} was removed from {SelectedStore.Label}.");
        }
        catch (StoreAccessException e)
        {
            Report($"{item.Name} was not removed. {e.Message}", isError: true);
        }

        IsConfirmingRemove = false;
        Reload();
    }

    /// <summary>Installs the chosen toolkit certificate in the store being shown.</summary>
    [RelayCommand]
    private void Install()
    {
        if (_store is null || InstallSource is not { } source)
            return;

        try
        {
            using var certificate = LibraryStore.LoadWithKey(source);
            var chain = LibraryStore.LoadChain(source);
            try
            {
                var withKey = SelectedStore.Id == StoreKind.Personal && certificate.HasPrivateKey;
                using var key = withKey ? (AsymmetricAlgorithm?)certificate.GetRSAPrivateKey() ?? certificate.GetECDsaPrivateKey() : null;
                _store.Install(certificate, key, chain, SelectedLocation.Kind, SelectedStore.Id, Exportable);

                var keyText = key is null
                    ? ""
                    : Exportable ? " with its private key" : " with its private key, which Windows will not let anyone export again";
                Report($"{source.Name} is now in {SelectedStore.Label}{keyText}.");
                Reload();
                Selected = Entries.FirstOrDefault(e => string.Equals(e.Entry.Thumbprint, certificate.Thumbprint, StringComparison.OrdinalIgnoreCase)) ?? Selected;
            }
            finally
            {
                foreach (var link in chain)
                    link.Dispose();
            }
        }
        catch (Exception e) when (e is StoreAccessException or CertificateInputException or IOException or UnauthorizedAccessException or CryptographicException)
        {
            Report($"{source.Name} was not installed. {e.Message}", isError: true);
        }
    }

    private void Report(string message, bool isError = false)
    {
        StatusIsError = isError;
        StatusMessage = message;
    }
}
