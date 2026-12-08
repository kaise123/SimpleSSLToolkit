using System;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Library;

namespace SimpleSSLToolkit.App.ViewModels;

public static class ValidityInput
{
    /// <summary>Reads a number of days typed by the user.</summary>
    /// <exception cref="CertificateInputException">It is not a whole number.</exception>
    public static int Parse(string? text) =>
        int.TryParse(text?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var days)
            ? days
            : throw new CertificateInputException("ValidDays", "Enter how long it should be valid as a whole number of days, for example 365.");

    /// <summary>
    /// Keeps a "valid for" box in step with the standard set in Settings: a box
    /// still showing the old standard moves to the new one; anything the user typed stays.
    /// </summary>
    public static string Follow(string current, ref string standard, int newStandard)
    {
        var text = newStandard.ToString(CultureInfo.InvariantCulture);
        var result = current == standard ? text : current;
        standard = text;
        return result;
    }
}

/// <summary>Makes a certificate signed by itself and puts it in My certificates.</summary>
public partial class SelfSignedViewModel(
    ToolkitServices services, IInteraction interaction, Action<string> navigate, Func<StoredCertificate, Task>? export = null)
    : PageViewModel("screen.selfsigned")
{
    public CertificateFormViewModel Form { get; } = new(services.Defaults);

    private string _standardDays = services.Defaults.CertificateValidityDays.ToString(CultureInfo.InvariantCulture);

    public ObservableCollection<string> DoneLines { get; } = [];

    public override void OnShown()
    {
        Form.ApplyDefaults();
        ValidDays = ValidityInput.Follow(ValidDays, ref _standardDays, services.Defaults.CertificateValidityDays);
    }

    [ObservableProperty]
    public partial string ValidDays { get; set; } = services.Defaults.CertificateValidityDays.ToString(CultureInfo.InvariantCulture);

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasError))]
    public partial string? ErrorMessage { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsDone)), NotifyPropertyChangedFor(nameof(IsEditing)), NotifyPropertyChangedFor(nameof(DoneTitle))]
    public partial StoredCertificate? Created { get; set; }

    public bool HasError => ErrorMessage is not null;

    public bool IsDone => Created is not null;

    public bool IsEditing => !IsDone;

    public string DoneTitle => $"Certificate for {Created?.Name} created";

    [RelayCommand]
    private async Task CreateAsync()
    {
        ErrorMessage = null;
        try
        {
            var details = Form.ToDetails();
            var days = ValidityInput.Parse(ValidDays);
            using var certificate = await Task.Run(() => services.Engine.CreateSelfSigned(details, days));
            var stored = services.Library.AddCertificate(certificate);

            DoneLines.Clear();
            DoneLines.Add($"It is valid until {stored.NotAfter.ToLocalTime():d MMMM yyyy} and is now in My certificates with its private key.");
            DoneLines.Add("To use it on a server, export it in the format the server wants. PFX suits Windows and IIS; PEM suits Apache, nginx and most Linux software.");
            DoneLines.Add("Browsers and other software will warn about it until the certificate itself is installed as trusted on each machine that connects. That is normal for a self-signed certificate.");
            Created = stored;
        }
        catch (CertificateInputException e)
        {
            ErrorMessage = e.Message;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException)
        {
            ErrorMessage = $"The certificate could not be created: {e.Message}";
        }
    }

    [RelayCommand]
    private Task AdvancedAsync() => interaction.ShowAdvancedOptionsAsync(Form);

    [RelayCommand]
    private async Task ExportAsync()
    {
        if (Created is { } created && export is not null)
            await export(created);
    }

    [RelayCommand]
    private void ShowLibrary() => navigate("screen.library");

    [RelayCommand]
    private void Another()
    {
        Form.Clear();
        ValidDays = services.Defaults.CertificateValidityDays.ToString(CultureInfo.InvariantCulture);
        Created = null;
        ErrorMessage = null;
    }
}
