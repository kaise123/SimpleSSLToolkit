using System;
using System.Collections.ObjectModel;
using System.Globalization;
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
using SimpleSSLToolkit.Core.Library;

namespace SimpleSSLToolkit.App.ViewModels;

public enum AuthorityStep
{
    Overview,
    Create,
    Issue,
    Sign,
    Done,
}

/// <summary>An authority held in the toolkit with its private key, so it can sign.</summary>
public sealed class AuthorityItem(StoredCertificate certificate)
{
    public StoredCertificate Certificate { get; } = certificate;

    public string Name => Certificate.Name;

    public string Facts =>
        (Certificate.IsSelfSigned ? "Root authority" : $"Intermediate authority, signed by {Certificate.Issuer}")
        + $" · valid until {Certificate.NotAfter.ToLocalTime():d MMMM yyyy} · {Certificate.KeyDescription} key";
}

/// <param name="Certificate">Null for "nothing": the new authority signs itself.</param>
public sealed record ParentOption(StoredCertificate? Certificate, string Label);

/// <summary>Creates Certificate Authorities and issues certificates from them.</summary>
public partial class AuthorityViewModel(
    ToolkitServices services, IInteraction interaction, Action<string> navigate, Func<StoredCertificate, Task>? export = null)
    : PageViewModel("screen.ca")
{
    private static readonly ParentOption NoParent = new(null, "Nothing: it signs itself (a root authority)");

    public ObservableCollection<AuthorityItem> Authorities { get; } = [];

    public ObservableCollection<ParentOption> ParentOptions { get; } = [NoParent];

    public ObservableCollection<string> DoneLines { get; } = [];

    /// <summary>Details of a new authority. Only its name, organisation, country, key and hash are used.</summary>
    public CertificateFormViewModel AuthorityForm { get; } = new(services.Defaults);

    /// <summary>Details of a certificate to issue.</summary>
    public CertificateFormViewModel Form { get; } = new(services.Defaults);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsOverview)), NotifyPropertyChangedFor(nameof(IsCreating)), NotifyPropertyChangedFor(nameof(IsIssuing))]
    [NotifyPropertyChangedFor(nameof(IsSigning)), NotifyPropertyChangedFor(nameof(IsDone))]
    public partial AuthorityStep Step { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasSelection)), NotifyPropertyChangedFor(nameof(WorkingWith))]
    public partial AuthorityItem? Selected { get; set; }

    [ObservableProperty]
    public partial bool HasAuthorities { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasError))]
    public partial string? ErrorMessage { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasStatus))]
    public partial string? StatusMessage { get; set; }

    [ObservableProperty]
    public partial string AuthorityValidDays { get; set; } = services.Defaults.AuthorityValidityDays.ToString(CultureInfo.InvariantCulture);

    [ObservableProperty]
    public partial ParentOption SelectedParent { get; set; } = NoParent;

    /// <summary>Empty means no limit.</summary>
    [ObservableProperty]
    public partial string PathLength { get; set; } = "";

    [ObservableProperty]
    public partial string ValidDays { get; set; } = services.Defaults.CertificateValidityDays.ToString(CultureInfo.InvariantCulture);

    [ObservableProperty]
    public partial string RequestText { get; set; } = "";

    [ObservableProperty]
    public partial PurposeOption? SignPurpose { get; set; }

    [ObservableProperty]
    public partial string? DoneTitle { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(ResultIsAuthority))]
    public partial StoredCertificate? Result { get; set; }

    public bool IsOverview => Step == AuthorityStep.Overview;
    public bool IsCreating => Step == AuthorityStep.Create;
    public bool IsIssuing => Step == AuthorityStep.Issue;
    public bool IsSigning => Step == AuthorityStep.Sign;
    public bool IsDone => Step == AuthorityStep.Done;
    public bool HasSelection => Selected is not null;
    public bool HasError => ErrorMessage is not null;
    public bool HasStatus => StatusMessage is not null;
    public bool ResultIsAuthority => Result?.IsAuthority == true;

    public string WorkingWith => Selected is { } item ? $"Signing with: {item.Name}" : "";

    private string _standardAuthorityDays = services.Defaults.AuthorityValidityDays.ToString(CultureInfo.InvariantCulture);
    private string _standardDays = services.Defaults.CertificateValidityDays.ToString(CultureInfo.InvariantCulture);

    public override void OnShown()
    {
        AuthorityForm.ApplyDefaults();
        Form.ApplyDefaults();
        AuthorityValidDays = ValidityInput.Follow(AuthorityValidDays, ref _standardAuthorityDays, services.Defaults.AuthorityValidityDays);
        ValidDays = ValidityInput.Follow(ValidDays, ref _standardDays, services.Defaults.CertificateValidityDays);
        if (IsDone)
            Step = AuthorityStep.Overview;
        ErrorMessage = null;
        StatusMessage = null;
        Reload();
    }

    private void Reload(string? select = null)
    {
        var keep = select ?? Selected?.Certificate.Id;
        Authorities.Clear();
        foreach (var certificate in services.Library.ListCertificates().Where(c => c.IsAuthority && c.HasPrivateKey))
            Authorities.Add(new AuthorityItem(certificate));

        HasAuthorities = Authorities.Count > 0;
        Selected = Authorities.FirstOrDefault(a => a.Certificate.Id == keep) ?? Authorities.FirstOrDefault();

        ParentOptions.Clear();
        ParentOptions.Add(NoParent);
        foreach (var authority in Authorities)
            ParentOptions.Add(new ParentOption(authority.Certificate, authority.Name));
        SelectedParent = NoParent;
    }

    private void Go(AuthorityStep step)
    {
        ErrorMessage = null;
        StatusMessage = null;
        Step = step;
    }

    // ---- Moving between steps ---------------------------------------------

    [RelayCommand]
    private void StartCreate()
    {
        AuthorityForm.Clear();
        AuthorityValidDays = services.Defaults.AuthorityValidityDays.ToString(CultureInfo.InvariantCulture);
        PathLength = "";
        SelectedParent = NoParent;
        Go(AuthorityStep.Create);
    }

    [RelayCommand]
    private void StartIssue()
    {
        if (Selected is null)
            return;
        Form.Clear();
        ValidDays = services.Defaults.CertificateValidityDays.ToString(CultureInfo.InvariantCulture);
        Go(AuthorityStep.Issue);
    }

    [RelayCommand]
    private void StartSign()
    {
        if (Selected is null)
            return;
        RequestText = "";
        SignPurpose = Form.PurposeOptions[0];
        ValidDays = services.Defaults.CertificateValidityDays.ToString(CultureInfo.InvariantCulture);
        Go(AuthorityStep.Sign);
    }

    [RelayCommand]
    private void Back() => Go(AuthorityStep.Overview);

    // ---- Creating an authority --------------------------------------------

    [RelayCommand]
    private async Task CreateAuthorityAsync()
    {
        ErrorMessage = null;
        try
        {
            var form = AuthorityForm.ToDetails();
            int? pathLength = string.IsNullOrWhiteSpace(PathLength)
                ? null
                : int.TryParse(PathLength.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var levels)
                    ? levels
                    : throw new CertificateInputException("PathLength", "Enter the number of levels as a whole number, or leave it empty for no limit.");
            var details = new AuthorityDetails(form.Subject)
            {
                Key = form.Key,
                Hash = form.Hash,
                ValidDays = ValidityInput.Parse(AuthorityValidDays),
                PathLength = pathLength,
            };

            var parent = SelectedParent?.Certificate;
            var stored = await Task.Run(() =>
            {
                using var parentCertificate = parent is null ? null : LibraryStore.LoadWithKey(parent);
                var parentChain = parent is null ? [] : LibraryStore.LoadChain(parent);
                try
                {
                    using var created = services.Engine.CreateAuthority(details, parentCertificate);
                    return services.Library.AddCertificate(created, parentCertificate is null ? [] : [parentCertificate, .. parentChain]);
                }
                finally
                {
                    foreach (var certificate in parentChain)
                        certificate.Dispose();
                }
            });

            Reload(stored.Id);
            Finish(stored, $"Authority {stored.Name} created",
            [
                $"It is valid until {stored.NotAfter.ToLocalTime():d MMMM yyyy} and is kept in My certificates with its private key.",
                parent is null
                    ? "For your machines to trust certificates from it, save the authority certificate and install it on each of them as a trusted root. This only has to be done once."
                    : $"It is signed by {parent.Name}, so machines that already trust that authority trust this one too.",
                "Guard its private key: anyone who has it can issue certificates your machines will trust. The saved authority certificate does not contain the key and is safe to hand out.",
            ]);
        }
        catch (CertificateInputException e)
        {
            ErrorMessage = e.Message;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException)
        {
            ErrorMessage = $"The authority could not be created: {e.Message}";
        }
    }

    // ---- Issuing ----------------------------------------------------------

    [RelayCommand]
    private Task AdvancedAsync() => interaction.ShowAdvancedOptionsAsync(Form);

    [RelayCommand]
    private Task IssueAsync() => SignWithSelectedAsync(
        () => (Form.ToDetails(), ValidityInput.Parse(ValidDays)),
        (engine, authority, input) => engine.Issue(authority, input.Item1, input.Item2),
        withKey: true);

    [RelayCommand]
    private Task SignAsync() => SignWithSelectedAsync(
        () =>
        {
            using var contents = FileInspector.Inspect(Encoding.UTF8.GetBytes(RequestText));
            var request = contents.RequestPem ?? throw new CertificateInputException("Request",
                "That is not a certificate request. A request starts with -----BEGIN CERTIFICATE REQUEST-----. Paste the whole text, or choose the .csr file.");
            return (request, (SignPurpose ?? Form.PurposeOptions[0]).Value, ValidityInput.Parse(ValidDays));
        },
        (engine, authority, input) => engine.IssueFromRequest(authority, input.Item1, input.Item2, input.Item3),
        withKey: false);

    private async Task SignWithSelectedAsync<T>(
        Func<T> readInput,
        Func<CertificateEngine, System.Security.Cryptography.X509Certificates.X509Certificate2, T, System.Security.Cryptography.X509Certificates.X509Certificate2> sign,
        bool withKey)
    {
        if (Selected is not { } selected)
            return;

        ErrorMessage = null;
        try
        {
            var input = readInput();
            var stored = await Task.Run(() =>
            {
                using var authority = LibraryStore.LoadWithKey(selected.Certificate);
                var chain = LibraryStore.LoadChain(selected.Certificate);
                try
                {
                    using var issued = sign(services.Engine, authority, input);
                    return services.Library.AddCertificate(issued, [authority, .. chain]);
                }
                finally
                {
                    foreach (var certificate in chain)
                        certificate.Dispose();
                }
            });

            Finish(stored, $"Certificate for {stored.Name} issued",
            [
                $"It is signed by {selected.Name}, valid until {stored.NotAfter.ToLocalTime():d MMMM yyyy}, and is now in My certificates together with the authority's certificate.",
                withKey
                    ? "Its private key was made here and is kept with it. Export it in the format the server wants: PFX for Windows and IIS, PEM for most Linux software."
                    : "The private key stays with whoever made the request, so there is none here. Export the certificate as PEM or P7B and send it back to them.",
                $"Machines accept it once the root authority's certificate is installed on them as trusted. Save it from the list of authorities.",
            ]);
        }
        catch (CertificateInputException e)
        {
            ErrorMessage = e.Message;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException)
        {
            ErrorMessage = $"The certificate could not be issued: {e.Message}";
        }
    }

    [RelayCommand]
    private async Task ChooseRequestFileAsync()
    {
        if (await interaction.PickFileAsync("Choose a certificate request (CSR) file") is not { } file)
            return;

        using var contents = FileInspector.Inspect(file.Content);
        if (contents.RequestPem is { } request)
        {
            RequestText = request;
            ErrorMessage = null;
        }
        else
        {
            ErrorMessage = $"{file.Name} is not a certificate request. Requests usually have a .csr or .req extension.";
        }
    }

    [RelayCommand]
    private async Task PasteRequestAsync()
    {
        if (await interaction.ReadClipboardTextAsync() is { Length: > 0 } text)
            RequestText = text;
    }

    // ---- Afterwards -------------------------------------------------------

    private void Finish(StoredCertificate stored, string title, string[] lines)
    {
        DoneLines.Clear();
        foreach (var line in lines)
            DoneLines.Add(line);
        DoneTitle = title;
        Result = stored;
        Go(AuthorityStep.Done);
    }

    [RelayCommand]
    private async Task ExportResultAsync()
    {
        if (Result is { } result && export is not null)
            await export(result);
    }

    /// <summary>Saves the selected authority's certificate without its key, for installing on other machines.</summary>
    [RelayCommand]
    private Task SaveAuthorityCertificateAsync() => SaveCertificateAsync(Selected?.Certificate);

    [RelayCommand]
    private Task SaveResultCertificateAsync() => SaveCertificateAsync(Result);

    private async Task SaveCertificateAsync(StoredCertificate? certificate)
    {
        if (certificate is null)
            return;
        try
        {
            var content = await File.ReadAllBytesAsync(certificate.CertificatePath);
            if (await interaction.SaveFileAsync("Save authority certificate", FileNames.For(certificate.Name, "crt"), content))
                StatusMessage = $"Saved the certificate of {certificate.Name}. It does not contain the private key, so it is safe to copy to other machines.";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            ErrorMessage = $"The certificate could not be saved: {e.Message}";
        }
    }

    [RelayCommand]
    private void ShowLibrary() => navigate("screen.library");
}
