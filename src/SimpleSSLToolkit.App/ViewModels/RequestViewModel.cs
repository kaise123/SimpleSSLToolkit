using System.Linq;
using System;
using System.IO;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Library;

namespace SimpleSSLToolkit.App.ViewModels;

/// <param name="Machine">Null: keep the key in the toolkit. Otherwise keep it in Windows, for the computer (true) or the user (false).</param>
public sealed record KeyLocationOption(bool? Machine, string Label);

/// <summary>Creates a certificate request (CSR) and parks it under Pending requests.</summary>
public partial class RequestViewModel(ToolkitServices services, IInteraction interaction, Action<string> navigate)
    : PageViewModel("screen.request")
{
    public CertificateFormViewModel Form { get; } = new(services.Defaults);

    public override void OnShown()
    {
        Form.ApplyDefaults();
        KeyLocation ??= KeyLocations[0];
    }

    public System.Collections.Generic.IReadOnlyList<KeyLocationOption> KeyLocations { get; } =
    [
        new(null, "In the toolkit"),
        new(false, "In Windows, for my user account"),
        new(true, "In Windows, for this computer (needs administrator)"),
    ];

    /// <summary>The choice is only offered where there is a Windows store to keep the key in.</summary>
    public bool CanChooseKeyLocation => services.SystemStore is not null;

    [ObservableProperty]
    public partial KeyLocationOption? KeyLocation { get; set; }

    [ObservableProperty]
    public partial string KeyNote { get; set; } = "";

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
            if (KeyLocation?.Machine is { } machine && services.SystemStore is { } store)
            {
                var (created, csr) = await Task.Run(() =>
                {
                    var spec = services.Engine.CheckKey(details.Key);
                    var reference = store.CreateKey(spec, machine);
                    try
                    {
                        using var key = store.OpenKey(reference);
                        var pem = services.Engine.CreateRequestPem(details, key);
                        return (services.Library.AddPending(pem, reference), pem);
                    }
                    catch
                    {
                        store.DeleteKey(reference);
                        throw;
                    }
                });
                KeyNote = "The private key was made at the same time and is held by Windows. When the certificate arrives and you add it under Pending requests, it is installed in the Windows Personal store "
                          + (machine ? "of this computer" : "of your user account") + ", ready to use.";
                CsrPem = csr;
                Created = created;
            }
            else
            {
                var result = await Task.Run(() => services.Engine.CreateRequest(details));
                KeyNote = "The private key was made at the same time and is kept here in the toolkit. You never need to send it to anyone.";
                CsrPem = result.CsrPem;
                Created = services.Library.AddPending(result);
            }

            Notice = null;
        }
        catch (CertificateInputException e)
        {
            ErrorMessage = e.Message;
        }
        catch (SimpleSSLToolkit.Core.Platform.StoreAccessException e)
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
        KeyLocation = KeyLocations[0];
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
        // The same on every system, so a file saved on Linux can be copied to Windows:
        // Linux itself would allow everything here but the slash.
        var cleaned = string.Concat(name.Replace("*", "wildcard").Select(c => c < ' ' || "\"<>|:?\\/".Contains(c) ? '-' : c));
        cleaned = cleaned.Trim(' ', '.', '-');
        return (cleaned.Length == 0 ? "certificate" : cleaned) + "." + extension;
    }
}
