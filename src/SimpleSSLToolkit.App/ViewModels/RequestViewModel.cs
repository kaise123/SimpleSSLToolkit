using System;
using System.IO;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Library;

namespace SimpleSSLToolkit.App.ViewModels;

/// <summary>Creates a certificate request (CSR) and parks it under Pending requests.</summary>
public partial class RequestViewModel(ToolkitServices services, IInteraction interaction, Action<string> navigate)
    : PageViewModel("screen.request")
{
    public CertificateFormViewModel Form { get; } = new(services.Defaults);

    [ObservableProperty]
    public partial string? ErrorMessage { get; set; }

    [ObservableProperty]
    public partial string? Notice { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsDone)), NotifyPropertyChangedFor(nameof(IsEditing)), NotifyPropertyChangedFor(nameof(DoneTitle))]
    public partial PendingRequest? Created { get; set; }

    [ObservableProperty]
    public partial string? CsrPem { get; set; }

    public bool IsDone => Created is not null;

    public bool IsEditing => !IsDone;

    public string DoneTitle => $"Request for {Created?.Name} created";

    [RelayCommand]
    private async Task CreateAsync()
    {
        ErrorMessage = null;
        try
        {
            var details = Form.ToDetails();
            // Making a large key can take a few seconds; keep the window responsive.
            var result = await Task.Run(() => services.Engine.CreateRequest(details));
            Created = services.Library.AddPending(result);
            CsrPem = result.CsrPem;
            Notice = null;
        }
        catch (CertificateInputException e)
        {
            ErrorMessage = e.Message;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            ErrorMessage = $"The request could not be saved to the data folder: {e.Message}";
        }
    }

    [RelayCommand]
    private Task AdvancedAsync() => interaction.ShowAdvancedOptionsAsync(Form);

    [RelayCommand]
    private async Task CopyAsync()
    {
        if (CsrPem is null) return;
        await interaction.CopyTextAsync(CsrPem);
        Notice = "Copied. Paste it into your provider's order form.";
    }

    [RelayCommand]
    private async Task SaveAsync()
    {
        if (CsrPem is null || Created is null) return;
        if (await interaction.SaveTextFileAsync("Save certificate request", FileNames.For(Created.Name, "csr"), CsrPem))
            Notice = "Saved. Upload or send that file to your provider.";
    }

    [RelayCommand]
    private void ShowPending() => navigate("screen.pending");

    [RelayCommand]
    private void Another()
    {
        Form.Clear();
        Created = null;
        CsrPem = null;
        Notice = null;
        ErrorMessage = null;
    }
}

public static class FileNames
{
    /// <summary>A safe file name from a certificate name, e.g. "*.example.com" gives "wildcard.example.com.csr".</summary>
    public static string For(string name, string extension)
    {
        var cleaned = name.Replace("*", "wildcard");
        foreach (var c in Path.GetInvalidFileNameChars())
            cleaned = cleaned.Replace(c, '-');
        cleaned = cleaned.Trim(' ', '.', '-');
        return (cleaned.Length == 0 ? "certificate" : cleaned) + "." + extension;
    }
}
