using System;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Formats;
using SimpleSSLToolkit.Core.Help;
using SimpleSSLToolkit.Core.Library;

namespace SimpleSSLToolkit.App.ViewModels;

/// <summary>One format a file can be converted to, with its entry from the format guide.</summary>
public sealed class TargetOption(ExportFormat format)
{
    public ExportFormat Format { get; } = format;

    public string HelpId { get; } = format switch
    {
        ExportFormat.Pfx => "format.pfx",
        ExportFormat.PemCertificate => "format.pem",
        ExportFormat.PemWithKey => "format.pemWithKey",
        ExportFormat.DerCertificate => "format.der",
        ExportFormat.P7b => "format.p7b",
        ExportFormat.KeyPkcs8 => "format.keyPkcs8",
        ExportFormat.KeyTraditional => "format.keyTraditional",
        ExportFormat.OpenSshKey => "format.openSsh",
        ExportFormat.PuttyKey => "format.putty",
        ExportFormat.SshPublicKey => "format.sshPublic",
        _ => throw new ArgumentOutOfRangeException(nameof(format)),
    };

    public HelpEntry Help => HelpCatalog.Default.Get(HelpId);

    public string Title => Help.Title;

    /// <summary>"Used by: ..." line shown under the title.</summary>
    public string UsedBy => Help.When ?? "";
}

/// <summary>
/// Opens any certificate or key file, says what it is, and saves it in
/// another format. Also the way into and out of My certificates.
/// </summary>
public partial class ConvertViewModel(ToolkitServices services, IInteraction interaction, Action<string> navigate)
    : PageViewModel("screen.convert")
{
    private byte[]? _sourceBytes;
    private FileContents? _contents;
    private bool _fromLibrary;

    public ObservableCollection<string> ContentLines { get; } = [];

    public ObservableCollection<TargetOption> Targets { get; } = [];

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasSource))]
    public partial string? SourceName { get; set; }

    [ObservableProperty]
    public partial string? FormatName { get; set; }

    [ObservableProperty]
    public partial bool NeedsPassword { get; set; }

    [ObservableProperty]
    public partial string OpenPassword { get; set; } = "";

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasError))]
    public partial string? ErrorMessage { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasStatus))]
    public partial string? StatusMessage { get; set; }

    [ObservableProperty]
    public partial bool JustAddedToLibrary { get; set; }

    [ObservableProperty]
    public partial bool HasTargets { get; set; }

    [ObservableProperty]
    public partial bool CanAddToLibrary { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowIncludeChain)), NotifyPropertyChangedFor(nameof(ShowExportPassword)), NotifyPropertyChangedFor(nameof(ShowLegacy))]
    [NotifyPropertyChangedFor(nameof(HasSelectedTarget)), NotifyPropertyChangedFor(nameof(PasswordNote))]
    public partial TargetOption? SelectedTarget { get; set; }

    [ObservableProperty]
    public partial bool IncludeChain { get; set; } = true;

    [ObservableProperty]
    public partial string ExportPassword { get; set; } = "";

    [ObservableProperty]
    public partial bool LegacyEncryption { get; set; }

    public bool HasSource => SourceName is not null;

    public bool HasError => ErrorMessage is not null;

    public bool HasStatus => StatusMessage is not null;

    public bool HasSelectedTarget => SelectedTarget is not null;

    public bool ShowIncludeChain => SelectedTarget is { } target && Exporter.CanHoldChain(target.Format)
                                    && _contents is { Certificate: not null, Others.Count: > 0 };

    public bool ShowExportPassword => SelectedTarget is { } target && Exporter.TakesPassword(target.Format);

    public bool ShowLegacy => SelectedTarget is { } target && Exporter.HasLegacyVariant(target.Format);

    public string PasswordNote => SelectedTarget is { } target && Exporter.RequiresPassword(target.Format)
        ? "Required. You will be asked for it when you import the file."
        : "Optional. Leave empty to save the private key unprotected.";

    // ---- Opening a file ---------------------------------------------------

    /// <summary>Opens a file's content, replacing whatever was open before.</summary>
    public async Task LoadAsync(string name, byte[] content, bool fromLibrary = false)
    {
        Clear();
        _sourceBytes = content;
        SourceName = name;
        _fromLibrary = fromLibrary;
        await InspectAsync(password: null);
    }

    public Task LoadFromLibraryAsync(StoredCertificate certificate) =>
        LoadAsync($"{certificate.Name} (from My certificates)", LibraryStore.ReadAsPem(certificate), fromLibrary: true);

    private async Task InspectAsync(string? password)
    {
        if (_sourceBytes is not { } bytes)
            return;

        var contents = await Task.Run(() => FileInspector.Inspect(bytes, password));
        _contents?.Dispose();
        _contents = contents;

        FormatName = contents.FormatName;
        NeedsPassword = contents.NeedsPassword || contents.WrongPassword;
        ErrorMessage = contents.WrongPassword
            ? "That password did not open the file. Check it and try again."
            : contents.Problem;

        ContentLines.Clear();
        foreach (var line in Describe(contents))
            ContentLines.Add(line);

        Targets.Clear();
        foreach (var format in Exporter.Available(contents))
            Targets.Add(new TargetOption(format));
        HasTargets = Targets.Count > 0;
        SelectedTarget = Targets.FirstOrDefault();
        CanAddToLibrary = !_fromLibrary && contents.Certificate is not null;
    }

    private static System.Collections.Generic.IEnumerable<string> Describe(FileContents contents)
    {
        if (contents.Certificate is { } certificate)
        {
            var issuer = CertificateInfo.IsSelfSigned(certificate) ? "self-signed" : "issued by " + CertificateInfo.DisplayName(certificate.IssuerName);
            var kind = CertificateInfo.IsAuthority(certificate) ? "Certificate Authority" : "Certificate";
            yield return $"{kind}: {CertificateInfo.DisplayName(certificate.SubjectName)}, {issuer}, valid until {certificate.NotAfter:d MMMM yyyy}";

            var names = CertificateInfo.Names(certificate.Extensions);
            if (names.Count > 0)
                yield return "Covers: " + string.Join(", ", names);
        }

        if (contents.Others.Count > 0)
            yield return (contents.Others.Count == 1 ? "1 other certificate: " : $"{contents.Others.Count} other certificates: ")
                         + string.Join(", ", contents.Others.Select(c => CertificateInfo.DisplayName(c.SubjectName)));

        if (contents.PrivateKey is { } key)
            yield return "Private key: " + (key is RSA rsa ? $"RSA {rsa.KeySize}" : $"ECDSA P-{key.KeySize}")
                         + (contents.Certificate is null || CertificateEngine.KeyMatches(contents.Certificate, key) ? "" : " (it does not belong to the certificate in this file)");
        else if (contents.EdKey is not null)
            yield return "Private key: Ed25519. This type is used for SSH logins; it cannot be used for certificates.";
        else if ((contents.NeedsPassword || contents.WrongPassword) && contents.Certificate is null && contents.Kind == FileKind.Pfx)
            yield return "This file is locked. Enter its password below to see what is inside.";
        else if (contents.NeedsPassword || contents.WrongPassword)
            yield return "Private key: locked. Enter the password below to open it.";
        else if (contents.Certificate is not null)
            yield return "Private key: none in this file";

        if (contents.KeyComment.Length > 0)
            yield return "Label: " + contents.KeyComment;

        if (contents.RequestPem is not null)
            yield return "A request is something you send to a certificate provider. It is not converted; send it as it is.";
    }

    [RelayCommand]
    private async Task ChooseFileAsync()
    {
        if (await interaction.PickFileAsync("Choose a certificate or key file") is { } file)
            await LoadAsync(file.Name, file.Content);
    }

    [RelayCommand]
    private async Task PasteAsync()
    {
        var text = await interaction.ReadClipboardTextAsync();
        if (string.IsNullOrWhiteSpace(text))
        {
            Clear();
            ErrorMessage = "There is no text on the clipboard. Copy the certificate or key text first, including the BEGIN and END lines.";
        }
        else
        {
            await LoadAsync("Pasted text", Encoding.UTF8.GetBytes(text));
        }
    }

    [RelayCommand]
    private async Task UnlockAsync()
    {
        await InspectAsync(OpenPassword);
        if (!NeedsPassword)
            OpenPassword = "";
    }

    [RelayCommand]
    private void Clear()
    {
        _contents?.Dispose();
        _contents = null;
        _sourceBytes = null;
        SourceName = null;
        FormatName = null;
        NeedsPassword = false;
        OpenPassword = "";
        ExportPassword = "";
        LegacyEncryption = false;
        IncludeChain = true;
        ErrorMessage = null;
        StatusMessage = null;
        JustAddedToLibrary = false;
        CanAddToLibrary = false;
        ContentLines.Clear();
        Targets.Clear();
        HasTargets = false;
        SelectedTarget = null;
    }

    // ---- Saving -----------------------------------------------------------

    [RelayCommand]
    private async Task SaveAsync()
    {
        if (_contents is not { } contents || SelectedTarget is not { } target)
            return;

        ErrorMessage = null;
        StatusMessage = null;
        JustAddedToLibrary = false;
        try
        {
            var options = new ExportOptions(target.Format)
            {
                Password = ExportPassword,
                IncludeChain = IncludeChain,
                LegacyEncryption = LegacyEncryption,
            };
            var file = await Task.Run(() => Exporter.Export(contents, options));
            var name = contents.Certificate is { } certificate ? CertificateInfo.DisplayName(certificate.SubjectName) : "private-key";
            if (await interaction.SaveFileAsync($"Save as {target.Title}", FileNames.For(name, file.Extension), file.Content))
                StatusMessage = $"Saved as {target.Title}. The original file was not changed.";
        }
        catch (CertificateInputException e)
        {
            ErrorMessage = e.Message;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException)
        {
            ErrorMessage = $"The file could not be saved: {e.Message}";
        }
    }

    [RelayCommand]
    private void AddToLibrary()
    {
        if (_contents is not { Certificate: { } certificate } contents)
            return;

        ErrorMessage = null;
        try
        {
            var key = contents.PrivateKey is { } k && CertificateEngine.KeyMatches(certificate, k) ? k : null;
            var stored = services.Library.AddCertificate(certificate, key, contents.Others);
            StatusMessage = $"{stored.Name} was added to My certificates" + (stored.HasPrivateKey ? " with its private key." : ". No private key came with it.");
            JustAddedToLibrary = true;
            CanAddToLibrary = false;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CertificateInputException)
        {
            ErrorMessage = $"It could not be added: {e.Message}";
        }
    }

    [RelayCommand]
    private void ShowLibrary() => navigate("screen.library");
}
