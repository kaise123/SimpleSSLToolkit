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
public partial class ConvertViewModel(
    ToolkitServices services, IInteraction interaction, Action<string> navigate, ITrustedRoots? trustedRoots = null, TimeProvider? clock = null)
    : PageViewModel("screen.convert")
{
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private ChainReport _chain = ChainReport.Empty;

    /// <summary>Things about the certificate and its chain the user should know before saving.</summary>
    public ObservableCollection<ChainFinding> Findings { get; } = [];

    /// <summary>The files the last quick export wrote, each with what it holds.</summary>
    public ObservableCollection<string> QuickFiles { get; } = [];

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasHeadline))]
    public partial CertificateHeadline? Headline { get; set; }

    public bool HasHeadline => Headline is not null;

    [ObservableProperty]
    public partial bool HasFindings { get; set; }

    /// <summary>Quick exports need a certificate together with its own key.</summary>
    [ObservableProperty]
    public partial bool CanQuickExport { get; set; }

    [ObservableProperty]
    public partial string QuickPassword { get; set; } = "";

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasQuickSetup))]
    public partial string? QuickSetup { get; set; }

    public bool HasQuickSetup => QuickSetup is not null;

    /// <summary>Whether what is saved carries the root certificate. Starts off for a root devices already have.</summary>
    [ObservableProperty]
    public partial bool IncludeRoot { get; set; }

    public bool ShowIncludeRoot => ShowIncludeChain && IncludeChain && _chain.HasRoot;

    partial void OnIncludeChainChanged(bool value) => OnPropertyChanged(nameof(ShowIncludeRoot));

    private byte[]? _sourceBytes;
    private FileContents? _contents;
    private bool _fromLibrary;

    // A second file being joined to the first: its bytes are kept while its password is asked for.
    private byte[]? _secondBytes;
    private string? _secondName;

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
    [NotifyPropertyChangedFor(nameof(ShowIncludeChain)), NotifyPropertyChangedFor(nameof(ShowIncludeRoot)), NotifyPropertyChangedFor(nameof(ShowExportPassword)), NotifyPropertyChangedFor(nameof(ShowLegacy))]
    [NotifyPropertyChangedFor(nameof(HasSelectedTarget)), NotifyPropertyChangedFor(nameof(PasswordNote))]
    public partial TargetOption? SelectedTarget { get; set; }

    [ObservableProperty]
    public partial bool IncludeChain { get; set; } = true;

    [ObservableProperty]
    public partial string ExportPassword { get; set; } = "";

    [ObservableProperty]
    public partial bool LegacyEncryption { get; set; }

    /// <summary>The open file is half of a pair: a certificate without its key, or a key without its certificate.</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(SecondFileButton)), NotifyPropertyChangedFor(nameof(SecondFileText))]
    public partial bool CanAddSecondFile { get; set; }

    public string SecondFileButton => _contents?.Certificate is null ? "Add its certificate file…" : "Add its private key file…";

    public string SecondFileText => _contents?.Certificate is null
        ? "This is a private key on its own. If you also have its certificate in another file, add it here to save both together, for example as a PFX."
        : "This certificate has no private key with it. If the key is in a separate file, add it here to save both together, for example as a PFX.";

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

        Show(await Task.Run(() => FileInspector.Inspect(bytes, password)));
    }

    private void Show(FileContents contents)
    {
        _contents?.Dispose();
        _contents = contents;

        FormatName = contents.FormatName;
        NeedsPassword = contents.NeedsPassword || contents.WrongPassword;
        ErrorMessage = contents.WrongPassword
            ? "That password did not open the file. Check it and try again."
            : contents.Problem;

        Headline = contents.Certificate is { } main ? CertificateHeadline.From(main, _clock.GetUtcNow()) : null;
        _chain = ChainCheck.Analyse(contents, trustedRoots, _clock);
        Findings.Clear();
        // A key that does not match is already said beside the key itself.
        foreach (var finding in _chain.Findings)
            Findings.Add(finding);
        HasFindings = Findings.Count > 0;
        IncludeRoot = _chain.HasRoot && !_chain.RootIsTrusted;
        CanQuickExport = Exporter.CanUsePresets(contents);
        QuickSetup = null;
        QuickFiles.Clear();

        ContentLines.Clear();
        foreach (var line in Describe(contents))
            ContentLines.Add(line);

        Targets.Clear();
        foreach (var format in Exporter.Available(contents))
            Targets.Add(new TargetOption(format));
        HasTargets = Targets.Count > 0;
        SelectedTarget = Targets.FirstOrDefault();
        CanAddToLibrary = !_fromLibrary && contents.Certificate is not null;

        var locked = contents.NeedsPassword || contents.WrongPassword;
        CanAddSecondFile = false; // So the wording is refreshed even when the answer stays "yes".
        CanAddSecondFile = !_fromLibrary && !locked && contents.RequestPem is null
                           && ((contents.Certificate is not null && !contents.HasPrivateKey)
                               || (contents.Certificate is null && contents.PrivateKey is not null));
    }

    // ---- A certificate and its key in two files ---------------------------

    [RelayCommand]
    private async Task AddSecondFileAsync()
    {
        if (_contents is null || !CanAddSecondFile)
            return;

        var title = _contents.Certificate is null ? "Choose the certificate file" : "Choose the private key file";
        if (await interaction.PickFileAsync(title) is { } file)
            await JoinAsync(file.Name, file.Content, password: null);
    }

    /// <summary>Joins a second file to the one that is open, asking for its password first if it has one.</summary>
    public async Task JoinAsync(string name, byte[] content, string? password)
    {
        if (_contents is not { } open)
            return;

        StatusMessage = null;
        using var second = await Task.Run(() => FileInspector.Inspect(content, password));
        if (second.NeedsPassword || second.WrongPassword)
        {
            // Keep the first file open and ask for the second one's password in the usual box.
            _secondBytes = content;
            _secondName = name;
            NeedsPassword = true;
            ErrorMessage = second.WrongPassword
                ? "That password did not open the file. Check it and try again."
                : $"{name} is protected by a password. Enter it below to add it.";
            return;
        }

        _secondBytes = null;
        _secondName = null;
        NeedsPassword = false;
        OpenPassword = "";

        if (!second.HasAnything)
        {
            ErrorMessage = second.Problem ?? $"{name} is not a certificate or key file the toolkit recognises.";
            return;
        }

        try
        {
            var joined = FileInspector.Combine(open, second);
            SourceName = $"{SourceName} + {name}";
            Show(joined);
            ErrorMessage = null;
            StatusMessage = "The private key belongs to the certificate. Choose a format that holds both, such as PFX, or add the pair to My certificates.";
        }
        catch (CertificateInputException e)
        {
            ErrorMessage = e.Message;
        }
    }

    private static System.Collections.Generic.IEnumerable<string> Describe(FileContents contents)
    {
        if (contents.Certificate is { } certificate)
        {
            // The name, the names it covers and the expiry date are shown large above these lines.
            var issuer = CertificateInfo.IsSelfSigned(certificate) ? "self-signed" : "issued by " + CertificateInfo.DisplayName(certificate.IssuerName);
            var kind = CertificateInfo.IsAuthority(certificate) ? "Certificate Authority" : "Certificate";
            yield return $"{kind}, {issuer}";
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
        if (_secondBytes is { } second && _secondName is { } name)
        {
            await JoinAsync(name, second, OpenPassword);
            return;
        }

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
        _chain = ChainReport.Empty;
        Headline = null;
        Findings.Clear();
        HasFindings = false;
        CanQuickExport = false;
        QuickPassword = "";
        QuickSetup = null;
        QuickFiles.Clear();
        IncludeRoot = false;
        _secondBytes = null;
        _secondName = null;
        CanAddSecondFile = false;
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
                IncludeRoot = IncludeRoot,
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

    // ---- Quick exports: the set of files one kind of server wants ----------

    /// <param name="presetName">An <see cref="ExportPreset"/> name, from the button pressed.</param>
    [RelayCommand]
    private async Task QuickExportAsync(string presetName)
    {
        if (_contents is not { Certificate: { } certificate } contents || !Enum.TryParse<ExportPreset>(presetName, out var preset))
            return;

        ErrorMessage = null;
        StatusMessage = null;
        JustAddedToLibrary = false;
        QuickSetup = null;
        QuickFiles.Clear();
        var title = Exporter.PresetTitle(preset);
        try
        {
            var export = await Task.Run(() => Exporter.ExportFor(contents, preset, QuickPassword, trustedRoots));
            var baseName = Path.GetFileNameWithoutExtension(FileNames.For(CertificateInfo.DisplayName(certificate.SubjectName), "x"));

            if (await interaction.PickFolderAsync($"Choose a folder for the {title} files") is not { } folder)
                return;

            // Never write over something that is already there: it could be the key of a live server.
            var existing = export.Files.Select(f => baseName + f.Suffix).Where(n => File.Exists(Path.Combine(folder, n))).ToList();
            if (existing.Count > 0)
            {
                ErrorMessage = $"Nothing was saved: {string.Join(" and ", existing)} already {(existing.Count == 1 ? "exists" : "exist")} in that folder. Choose an empty folder, or move the old files first.";
                return;
            }

            foreach (var file in export.Files)
            {
                await SimpleSSLToolkit.Core.FilePrivacy.WriteAsync(Path.Combine(folder, baseName + file.Suffix), file.Content);
                QuickFiles.Add($"{baseName}{file.Suffix}: {file.Holds}");
            }

            QuickSetup = string.Format(System.Globalization.CultureInfo.InvariantCulture, export.Setup, Path.Combine(folder, baseName));
            StatusMessage = (export.Files.Count == 1 ? $"Saved 1 file for {title} in {folder}." : $"Saved {export.Files.Count} files for {title} in {folder}.")
                            + (export.KeyUnprotected
                                ? " The private key is saved without a password, which is what this server needs to start on its own. Keep the file where only the server can read it."
                                : "");
        }
        catch (CertificateInputException e)
        {
            ErrorMessage = e.Message;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException)
        {
            ErrorMessage = $"The files could not be saved: {e.Message}";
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
