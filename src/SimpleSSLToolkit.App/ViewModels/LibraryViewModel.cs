using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Formats;
using SimpleSSLToolkit.Core.Library;
using System.Security.Cryptography.X509Certificates;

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
public partial class LibraryViewModel(ToolkitServices services, IInteraction interaction, Action<string> navigate, Func<StoredCertificate, System.Threading.Tasks.Task>? export = null, Action<StoredCertificate>? install = null, TimeProvider? clock = null, Action<StoredCertificate>? checkServer = null)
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

    partial void OnSelectedChanged(LibraryItemViewModel? value)
    {
        IsConfirmingDelete = false;
        Intermediates.Clear();
        ChainMessage = null;
        RefreshChain();
    }

    // ---- Intermediate certificates ------------------------------------------

    /// <summary>Intermediate certificates to add to the selected certificate.</summary>
    public IntermediatesInput Intermediates { get; } = new(interaction);

    /// <summary>What is stored with the selected certificate, in a sentence.</summary>
    [ObservableProperty]
    public partial string ChainText { get; set; } = "";

    /// <summary>Why the chain is incomplete; null when nothing is missing.</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(ChainIsIncomplete))]
    public partial string? ChainWarning { get; set; }

    public bool ChainIsIncomplete => ChainWarning is not null;

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasChainMessage))]
    public partial string? ChainMessage { get; set; }

    [ObservableProperty]
    public partial bool ChainMessageIsError { get; set; }

    public bool HasChainMessage => ChainMessage is not null;

    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsNotSearching))]
    public partial bool IsSearching { get; set; }

    public bool IsNotSearching => !IsSearching;

    /// <summary>The selected certificate and its stored chain, loaded for a moment's work.</summary>
    private T? WithChain<T>(Func<StoredCertificate, X509Certificate2, IReadOnlyList<X509Certificate2>, T> work)
    {
        if (Selected is not { } item)
            return default;

        IReadOnlyList<X509Certificate2> loaded = [];
        try
        {
            loaded = [.. CertificateFile.ReadCertificates(File.ReadAllBytes(item.Certificate.CertificatePath)), .. LibraryStore.LoadChain(item.Certificate)];
            return work(item.Certificate, loaded[0], [.. loaded.Skip(1)]);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CertificateInputException)
        {
            return default;
        }
        finally
        {
            foreach (var one in loaded)
                one.Dispose();
        }
    }

    private void RefreshChain()
    {
        var (text, warning) = WithChain((_, certificate, chain) =>
        {
            var names = string.Join(", ", chain.Select(c => CertificateInfo.DisplayName(c.SubjectName)));
            var missing = ChainBuilder.MissingIssuer(certificate, chain, services.TrustedRoots);
            var stored = chain.Count switch
            {
                0 when CertificateInfo.IsSelfSigned(certificate) => "None needed: this certificate is self-signed.",
                0 when missing is null => "None needed: this certificate was issued directly by a root this computer trusts.",
                0 => "None stored.",
                1 => $"1 stored: {names}",
                var n => $"{n} stored, nearest first: {names}",
            };
            return (stored, missing is null
                ? null
                : $"The certificate of \"{missing}\", which issued {(chain.Count == 0 ? "this certificate" : "the last of those")}, is missing. " +
                  "A server must send it along with your certificate, or many browsers, phones and programs will not trust it. Let the toolkit look for it, or add it below.");
        });
        ChainText = text ?? "";
        ChainWarning = warning;
    }

    private void ShowChainResult(string message, bool isError)
    {
        var id = Selected?.Certificate.Id;
        Reload(); // Selecting again clears the message, so it is set afterwards.
        if (Selected?.Certificate.Id == id)
        {
            ChainMessage = message;
            ChainMessageIsError = isError;
        }
    }

    [RelayCommand]
    private void AddIntermediates()
    {
        ChainMessage = null;
        IReadOnlyList<X509Certificate2> typed;
        try
        {
            typed = Intermediates.Read();
        }
        catch (CertificateInputException e)
        {
            (ChainMessage, ChainMessageIsError) = (e.Message, true);
            return;
        }

        try
        {
            if (typed.Count == 0)
            {
                (ChainMessage, ChainMessageIsError) = ("Put the intermediate certificates in the box first: paste their text or choose their file.", true);
                return;
            }

            var result = WithChain((stored, certificate, chain) =>
            {
                var useful = ChainBuilder.Extend(certificate, chain, typed, services.TrustedRoots);
                if (useful.Count == 0)
                    return ($"None of those is the certificate of \"{ChainBuilder.MissingIssuer(certificate, chain, services.TrustedRoots)}\", which is the one that is missing, so nothing was added. Check that the file is the intermediate (CA bundle) from this certificate's provider.", true);

                services.Library.AddIntermediates(stored, useful);
                return ("Added " + string.Join(", ", useful.Select(c => $"\"{CertificateInfo.DisplayName(c.SubjectName)}\"")) + ". It is kept with the certificate and included when you export it.", false);
            });
            Intermediates.Clear();
            ShowChainResult(result.Item1 ?? "The certificate's files could not be read.", result.Item1 is null || result.Item2);
        }
        finally
        {
            foreach (var one in typed)
                one.Dispose();
        }
    }

    /// <summary>Looks on this computer, then downloads from the address the certificate names for its issuer.</summary>
    [RelayCommand]
    private async System.Threading.Tasks.Task FindIntermediatesAsync()
    {
        if (Selected is not { } item || IsSearching)
            return;

        IsSearching = true;
        ChainMessage = null;
        IReadOnlyList<X509Certificate2> loaded = [];
        try
        {
            loaded = [.. CertificateFile.ReadCertificates(File.ReadAllBytes(item.Certificate.CertificatePath)), .. LibraryStore.LoadChain(item.Certificate)];
            var search = await services.FindIntermediatesAsync(loaded[0], [.. loaded.Skip(1)]);
            if (search.Added.Count > 0)
                services.Library.AddIntermediates(item.Certificate, search.Added);
            foreach (var one in search.Added)
                one.Dispose();
            ShowChainResult(search.Message, isError: !search.Complete);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CertificateInputException)
        {
            (ChainMessage, ChainMessageIsError) = ($"The certificate's files could not be read or changed: {e.Message}", true);
        }
        finally
        {
            foreach (var one in loaded)
                one.Dispose();
            IsSearching = false;
        }
    }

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

    /// <summary>Only where there is a server check to hand the certificate to.</summary>
    public bool CanCheckServer => checkServer is not null;

    /// <summary>Opens Check a server, set up to say whether a server is presenting this very certificate.</summary>
    [RelayCommand]
    private void CheckServer()
    {
        if (Selected is { } item)
            checkServer?.Invoke(item.Certificate);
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
