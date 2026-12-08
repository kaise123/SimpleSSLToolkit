using System;
using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Library;

namespace SimpleSSLToolkit.App.ViewModels;

public partial class PendingItemViewModel(PendingRequest request, PendingViewModel owner, IInteraction interaction) : ViewModelBase
{
    public PendingRequest Request { get; } = request;

    public string Name => Request.Name;

    public string Covers => Request.Names.Count == 0 ? "No domain names listed" : "Covers: " + string.Join(", ", Request.Names);

    public string Facts => $"Created {Request.Created.ToLocalTime():d MMMM yyyy 'at' HH:mm} · {Request.KeyDescription} key"
                           + (Request.SystemKey is { } key ? $" held by Windows ({(key.Machine ? "this computer" : "your user account")})" : "");

    [ObservableProperty]
    public partial bool IsConfirmingDelete { get; set; }

    [RelayCommand]
    private async Task CopyAsync()
    {
        await interaction.CopyTextAsync(await File.ReadAllTextAsync(Request.CsrPath));
        owner.Report($"The request for {Name} was copied. Paste it into your provider's order form.");
    }

    [RelayCommand]
    private async Task SaveAsync()
    {
        var text = await File.ReadAllTextAsync(Request.CsrPath);
        if (await interaction.SaveTextFileAsync("Save certificate request", FileNames.For(Name, "csr"), text))
            owner.Report($"The request for {Name} was saved.");
    }

    [RelayCommand]
    private void ShowFiles() => interaction.OpenFolder(Request.Folder);

    [RelayCommand]
    private void AskDelete() => IsConfirmingDelete = true;

    [RelayCommand]
    private void CancelDelete() => IsConfirmingDelete = false;

    [RelayCommand]
    private void ConfirmDelete() => owner.Delete(this);
}

/// <summary>Lists requests waiting for a certificate and completes them when it arrives.</summary>
public partial class PendingViewModel(ToolkitServices services, IInteraction interaction, Action<string> navigate)
    : PageViewModel("screen.pending")
{
    public ObservableCollection<PendingItemViewModel> Items { get; } = [];

    [ObservableProperty]
    public partial bool IsEmpty { get; set; } = true;

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasStatus))]
    public partial string? StatusMessage { get; set; }

    [ObservableProperty]
    public partial bool StatusIsError { get; set; }

    /// <summary>True straight after a completion, to offer a jump to My certificates.</summary>
    [ObservableProperty]
    public partial bool JustCompleted { get; set; }

    public bool HasStatus => StatusMessage is not null;

    public override void OnShown()
    {
        StatusMessage = null;
        JustCompleted = false;
        Reload();
    }

    public void Reload()
    {
        Items.Clear();
        foreach (var request in services.Library.ListPending())
            Items.Add(new PendingItemViewModel(request, this, interaction));
        IsEmpty = Items.Count == 0;
    }

    public void Report(string message, bool isError = false)
    {
        StatusMessage = message;
        StatusIsError = isError;
        JustCompleted = false;
    }

    public void Delete(PendingItemViewModel item)
    {
        try
        {
            services.Library.DeletePending(item.Request.Id);
            Report($"The request for {item.Name} and its private key were deleted.");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or SimpleSSLToolkit.Core.Platform.StoreAccessException)
        {
            Report($"The request could not be deleted: {e.Message}", isError: true);
        }

        Reload();
    }

    /// <summary>Tries the file against every pending request and completes the one it belongs to.</summary>
    public async Task CompleteAsync(byte[] fileContent)
    {
        try
        {
            var result = await Task.Run(() => services.Library.Complete(fileContent));
            var chain = result.Certificate.ChainLength switch
            {
                0 => "",
                1 => " The intermediate certificate that came with it was kept too.",
                var n => $" The {n} intermediate certificates that came with it were kept too.",
            };
            Report(result.InstalledInSystem
                ? $"Done. The certificate for {result.RequestName} is installed in the Windows Personal store with its private key, ready for IIS and other Windows software. A copy without the key is in My certificates so you are warned before it expires.{chain}"
                : $"Done. The certificate for {result.RequestName} is complete and is now in My certificates with its private key.{chain}");
            JustCompleted = true;
        }
        catch (CertificateInputException e)
        {
            Report(e.Message, isError: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Report($"The certificate could not be saved to the data folder: {e.Message}", isError: true);
        }

        Reload();
    }

    [RelayCommand]
    private async Task ChooseFileAsync()
    {
        if (await interaction.PickFileAsync("Choose the certificate your provider sent") is { } file)
            await CompleteAsync(file.Content);
    }

    [RelayCommand]
    private async Task PasteAsync()
    {
        var text = await interaction.ReadClipboardTextAsync();
        if (string.IsNullOrWhiteSpace(text))
            Report("There is no text on the clipboard. Copy the certificate text first, including the BEGIN and END lines.", isError: true);
        else
            await CompleteAsync(Encoding.UTF8.GetBytes(text));
    }

    [RelayCommand]
    private void ShowLibrary() => navigate("screen.library");

    [RelayCommand]
    private void NewRequest() => navigate("screen.request");
}
