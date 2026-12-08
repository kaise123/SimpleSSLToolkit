using System;
using System.Collections.ObjectModel;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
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

    /// <summary>Intermediate certificates to keep with the certificate that is about to be given.</summary>
    public IntermediatesInput Intermediates { get; } = new(interaction);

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
    public Task CompleteAsync(byte[] fileContent) => CompleteAsync([fileContent]);

    /// <summary>
    /// The same for several files given together, as providers send them: one is the certificate
    /// and the rest (a "CA bundle") are taken as its intermediate certificates.
    /// </summary>
    public async Task CompleteAsync(IReadOnlyList<byte[]> files)
    {
        JustCompleted = false;
        IReadOnlyList<X509Certificate2> typed;
        try
        {
            typed = Intermediates.Read();
        }
        catch (CertificateInputException e)
        {
            Report(e.Message, isError: true);
            return;
        }

        string? problem = null;
        try
        {
            for (var i = 0; i < files.Count; i++)
            {
                var main = files[i];
                var companions = files.Where((_, index) => index != i).SelectMany(CertificatesIn).ToList();
                try
                {
                    var result = await Task.Run(() => services.Library.Complete(
                        main, [.. typed, .. companions], services.KnownIntermediates.All(), services.TrustedRoots));
                    Report((result.InstalledInSystem
                        ? $"Done. The certificate for {result.RequestName} is installed in the Windows Personal store with its private key, ready for IIS and other Windows software. A copy without the key is in My certificates so you are warned before it expires."
                        : $"Done. The certificate for {result.RequestName} is complete and is now in My certificates with its private key.") + ChainNote(result));
                    JustCompleted = true;
                    Intermediates.Clear();
                    break;
                }
                catch (CertificateInputException e)
                {
                    problem ??= e.Message;
                }
                finally
                {
                    foreach (var one in companions)
                        one.Dispose();
                }
            }

            if (!JustCompleted && problem is not null)
                Report(problem, isError: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Report($"The certificate could not be saved to the data folder: {e.Message}", isError: true);
        }
        finally
        {
            foreach (var one in typed)
                one.Dispose();
        }

        Reload();
    }

    private static IReadOnlyList<X509Certificate2> CertificatesIn(byte[] content)
    {
        try
        {
            return CertificateFile.ReadCertificates(content);
        }
        catch (CertificateInputException)
        {
            return [];
        }
    }

    /// <summary>What happened about the intermediate certificates, added to the "done" message.</summary>
    private static string ChainNote(CompletionResult result)
    {
        var count = result.Certificate.ChainLength;
        var note = count switch
        {
            0 => "",
            1 => " Its intermediate certificate was kept with it",
            _ => $" Its {count} intermediate certificates were kept with it",
        };
        if (count > 0)
            note += result.FoundAutomatically switch
            {
                0 => ".",
                var n when n == count => count == 1 ? ": it was found among the certificates already on this computer." : ": they were found among the certificates already on this computer.",
                var n => $"; {n} of them found among the certificates already on this computer.",
            };

        if (result.SuppliedUnused)
            note += " The intermediate certificates you added do not belong to this certificate, so they were left out.";

        if (result.MissingIssuer is { } missing)
            note += $" One thing is still missing: the intermediate certificate of \"{missing}\". Servers need to send it with yours. Open My certificates to add it, or to have the toolkit look for it.";

        return note;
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
