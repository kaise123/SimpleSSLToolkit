using System.Text;

namespace SimpleSSLToolkit.Core;

/// <summary>
/// Keeps files that hold a private key readable by their owner alone on Linux
/// and macOS, where a new file is otherwise readable by every user of the
/// computer (and where ssh refuses a key that others can read). Windows
/// already limits a user's folders to that user, so nothing is done there.
/// </summary>
public static class FilePrivacy
{
    private const UnixFileMode OwnerFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    private const UnixFileMode OwnerFolder = OwnerFile | UnixFileMode.UserExecute;

    private static readonly byte[] KeyMarker = Encoding.ASCII.GetBytes("PRIVATE KEY");

    /// <summary>Whether a file about to be saved holds a private key, going by its type and its text.</summary>
    public static bool HoldsPrivateKey(string fileName, ReadOnlySpan<byte> content)
    {
        var extension = Path.GetExtension(fileName).TrimStart('.').ToLowerInvariant();
        return extension is "key" or "pfx" or "p12" or "ppk" || content.IndexOf(KeyMarker) >= 0;
    }

    /// <summary>Writes a new file, private from the moment it exists when it holds a key.</summary>
    public static async Task WriteAsync(string path, byte[] content)
    {
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows() && HoldsPrivateKey(path, content))
            options.UnixCreateMode = OwnerFile;

        await using var stream = new FileStream(path, options);
        await stream.WriteAsync(content).ConfigureAwait(false);
    }

    /// <summary>Limits a file that already exists to its owner. Best effort: some file systems have no permissions.</summary>
    public static void RestrictFile(string path) => Restrict(path, OwnerFile);

    /// <summary>Limits a folder, and so everything in it, to its owner.</summary>
    public static void RestrictFolder(string path) => Restrict(path, OwnerFolder);

    private static void Restrict(string path, UnixFileMode mode)
    {
        if (OperatingSystem.IsWindows())
            return;

        try
        {
            File.SetUnixFileMode(path, mode);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // A drive without permissions (FAT, some network shares): nothing more can be done.
        }
    }
}