using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.Core.Library;

namespace SimpleSSLToolkit.App.ViewModels;

public sealed record DetailLine(string Label, string Value);

public enum ExpiryState
{
    Valid,
    ExpiresSoon,
    Expired,
    NotYetValid,
}

public sealed class LibraryItemViewModel
{
    public const int SoonDays = 30;

    public LibraryItemViewModel(StoredCertificate certificate, DateTimeOffset now)
    {
        Certificate = certificate;
        var daysLeft = (int)Math.Floor((certificate.NotAfter - now).TotalDays);
        var until = certificate.NotAfter.ToLocalTime().ToString("d MMMM yyyy");

        (State, ExpiryText) = now < certificate.NotBefore
            ? (ExpiryState.NotYetValid, $"Not valid until {certificate.NotBefore.ToLocalTime():d MMMM yyyy}")
            : now >= certificate.NotAfter
                ? (ExpiryState.Expired, $"Expired on {until}")
                : daysLeft <= SoonDays
                    ? (ExpiryState.ExpiresSoon, daysLeft <= 0 ? $"Expires today ({until})" : daysLeft == 1 ? $"Expires tomorrow ({until})" : $"Expires in {daysLeft} days ({until})")
                    : (ExpiryState.Valid, $"Valid until {until}");

        Headline = new CertificateHeadline(certificate.Name, certificate.Names, certificate.NotBefore, certificate.NotAfter, now);
        Kind = certificate.IsAuthority ? "Certificate Authority" : "Certificate";
        IssuerText = certificate.IsSelfSigned ? "Self-signed" : $"Issued by {certificate.Issuer}";
        KeyText = certificate.HasPrivateKey
            ? "Private key held here, so it can be installed on a server."
            : "No private key here. It can be shared freely but cannot be installed as a server's own certificate.";

        Details =
        [
            new("Type", Kind),
            new("Issued by", certificate.IsSelfSigned ? "Itself (self-signed)" : certificate.Issuer),
            new("Valid from", certificate.NotBefore.ToLocalTime().ToString("d MMMM yyyy HH:mm")),
            new("Valid until", certificate.NotAfter.ToLocalTime().ToString("d MMMM yyyy HH:mm")),
            new("Key", certificate.KeyDescription),
            new("Private key", certificate.HasPrivateKey ? "Yes, held here" : "No"),
            new("Intermediate certificates", certificate.ChainLength == 0 ? "None stored" : certificate.ChainLength.ToString()),
            new("Full subject", certificate.Subject),
            new("Serial number", certificate.SerialNumber),
            new("Thumbprint (SHA-1, as Windows shows it)", certificate.Sha1Thumbprint),
            new("Fingerprint (SHA-256)", certificate.Sha256Fingerprint),
        ];
    }

    public StoredCertificate Certificate { get; }
    public CertificateHeadline Headline { get; }
    public string Name => Certificate.Name;
    public string Kind { get; }
    public string IssuerText { get; }
    public string KeyText { get; }
    public ExpiryState State { get; }
    public string ExpiryText { get; }
    public bool NeedsAttention => State is ExpiryState.Expired or ExpiryState.ExpiresSoon;
    public IReadOnlyList<DetailLine> Details { get; }
}

/// <summary>The toolkit's own collection of certificates.</summary>
public partial class LibraryViewModel(ToolkitServices services, IInteraction interaction, Action<string> navigate, Func<StoredCertificate, System.Threading.Tasks.Task>? export = null, Action<StoredCertificate>? install = null, TimeProvider? clock = null)
    : PageViewModel("screen.library")
{
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    public ObservableCollection<LibraryItemViewModel> Items { get; } = [];

    [ObservableProperty]
    public partial bool IsEmpty { get; set; } = true;

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasSelection))]
    public partial LibraryItemViewModel? Selected { get; set; }

    [ObservableProperty]
    public partial bool IsConfirmingDelete { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasStatus))]
    public partial string? StatusMessage { get; set; }

    public bool HasSelection => Selected is not null;

    public bool HasStatus => StatusMessage is not null;

    public override void OnShown()
    {
        StatusMessage = null;
        Reload();
    }

    public void Reload()
    {
        var keep = Selected?.Certificate.Id;
        var now = _clock.GetUtcNow();
        Items.Clear();
        foreach (var certificate in services.Library.ListCertificates())
            Items.Add(new LibraryItemViewModel(certificate, now));

        IsEmpty = Items.Count == 0;
        Selected = Items.FirstOrDefault(i => i.Certificate.Id == keep) ?? Items.FirstOrDefault();
    }

    partial void OnSelectedChanged(LibraryItemViewModel? value) => IsConfirmingDelete = false;

    [RelayCommand]
    private void ShowFiles()
    {
        if (Selected is { } item)
            interaction.OpenFolder(item.Certificate.Folder);
    }

    /// <summary>Opens the selected certificate in the Convert screen, ready to save in another format.</summary>
    [RelayCommand]
    private async System.Threading.Tasks.Task ExportAsync()
    {
        if (Selected is { } item && export is not null)
            await export(item.Certificate);
    }

    /// <summary>Only where there is a system certificate store to install into.</summary>
    public bool CanInstall => install is not null;

    [RelayCommand]
    private void Install()
    {
        if (Selected is { } item)
            install?.Invoke(item.Certificate);
    }

    [RelayCommand]
    private void ImportFile() => navigate("screen.convert");

    [RelayCommand]
    private void AskDelete() => IsConfirmingDelete = Selected is not null;

    [RelayCommand]
    private void CancelDelete() => IsConfirmingDelete = false;

    [RelayCommand]
    private void ConfirmDelete()
    {
        if (Selected is not { } item)
            return;
        try
        {
            services.Library.DeleteCertificate(item.Certificate.Id);
            StatusMessage = $"{item.Name} was deleted.";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            StatusMessage = $"{item.Name} could not be deleted: {e.Message}";
        }

        Selected = null;
        Reload();
    }

    [RelayCommand]
    private void NewRequest() => navigate("screen.request");
}
