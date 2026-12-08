using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading.Tasks;
using Avalonia.Controls;
using Avalonia.Input.Platform;
using Avalonia.Platform.Storage;
using SimpleSSLToolkit.App.ViewModels;
using SimpleSSLToolkit.App.Views.Parts;

namespace SimpleSSLToolkit.App.Services;

public sealed record PickedFile(string Name, byte[] Content);

/// <summary>
/// The things a screen needs from the desktop: clipboard, file dialogs and
/// extra windows. Kept behind an interface so screen logic can be tested
/// without a window.
/// </summary>
public interface IInteraction
{
    Task CopyTextAsync(string text);

    Task<string?> ReadClipboardTextAsync();

    /// <returns>False when the user cancelled.</returns>
    Task<bool> SaveFileAsync(string title, string suggestedName, byte[] content);

    /// <returns>False when the user cancelled.</returns>
    Task<bool> SaveTextFileAsync(string title, string suggestedName, string text) =>
        SaveFileAsync(title, suggestedName, Encoding.ASCII.GetBytes(text));

    /// <returns>Null when the user cancelled.</returns>
    Task<PickedFile?> PickFileAsync(string title);

    /// <returns>The folder's path, or null when the user cancelled.</returns>
    Task<string?> PickFolderAsync(string title);

    Task ShowAdvancedOptionsAsync(CertificateFormViewModel form);

    void OpenFolder(string path);

    /// <summary>Opens a web page in the user's browser.</summary>
    void OpenLink(string url);
}

public sealed class WindowInteraction(Window window) : IInteraction
{
    // Certificate files are a few kilobytes; anything huge is the wrong file.
    public const int MaxFileBytes = 5 * 1024 * 1024;

    public async Task CopyTextAsync(string text)
    {
        if (window.Clipboard is { } clipboard)
            await clipboard.SetTextAsync(text);
    }

    public async Task<string?> ReadClipboardTextAsync() =>
        window.Clipboard is { } clipboard ? await clipboard.TryGetTextAsync() : null;

    public async Task<bool> SaveFileAsync(string title, string suggestedName, byte[] content)
    {
        var file = await window.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = title,
            SuggestedFileName = suggestedName,
            DefaultExtension = Path.GetExtension(suggestedName).TrimStart('.'),
            ShowOverwritePrompt = true,
        });
        if (file is null)
            return false;

        await using (var stream = await file.OpenWriteAsync())
            await stream.WriteAsync(content);

        // On Linux a new file is readable by everyone unless told otherwise.
        if (file.TryGetLocalPath() is { } path && SimpleSSLToolkit.Core.FilePrivacy.HoldsPrivateKey(suggestedName, content))
            SimpleSSLToolkit.Core.FilePrivacy.RestrictFile(path);
        return true;
    }

    public async Task<PickedFile?> PickFileAsync(string title)
    {
        var files = await window.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = title,
            AllowMultiple = false,
        });
        return files.Count == 0 ? null : await ReadAsync(files[0]);
    }

    public async Task<string?> PickFolderAsync(string title)
    {
        var folders = await window.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions { Title = title, AllowMultiple = false });
        return folders.Count == 0 ? null : folders[0].TryGetLocalPath();
    }

    /// <summary>Reads a picked or dropped file, refusing anything implausibly large.</summary>
    public static async Task<PickedFile> ReadAsync(IStorageFile file)
    {
        await using var stream = await file.OpenReadAsync();
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(chunk)) > 0)
        {
            if (buffer.Length + read > MaxFileBytes)
                return new PickedFile(file.Name, []); // Reported downstream as "not a certificate".
            buffer.Write(chunk, 0, read);
        }

        return new PickedFile(file.Name, buffer.ToArray());
    }

    public Task ShowAdvancedOptionsAsync(CertificateFormViewModel form) =>
        new AdvancedOptionsWindow { DataContext = form }.ShowDialog(window);

    public void OpenFolder(string path) =>
        Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });

    public void OpenLink(string url)
    {
        // Only ever a web address: this must not become a way to start a program.
        if (System.Uri.TryCreate(url, System.UriKind.Absolute, out var uri) && uri.Scheme == System.Uri.UriSchemeHttps)
            Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true });
    }
}
