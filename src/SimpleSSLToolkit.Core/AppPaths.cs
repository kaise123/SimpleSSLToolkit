namespace SimpleSSLToolkit.Core;

/// <summary>Works out where the toolkit keeps its files.</summary>
public static class AppPaths
{
    private static readonly Lazy<string> Data = new(() => ResolveDataDirectory(
        AppContext.BaseDirectory,
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)));

    /// <summary>The data folder for this run. Created on first use.</summary>
    public static string DataDirectory => Data.Value;

    /// <summary>
    /// Prefers a "Data" folder beside the program so the toolkit stays portable.
    /// Falls back to a per-user folder when that location is read-only.
    /// </summary>
    public static string ResolveDataDirectory(string programDirectory, string fallbackRoot)
    {
        var portable = Path.Combine(programDirectory, "Data");
        try
        {
            Directory.CreateDirectory(portable);
            var probe = Path.Combine(portable, ".write-test-" + Guid.NewGuid().ToString("N"));
            File.WriteAllBytes(probe, []);
            File.Delete(probe);
            FilePrivacy.RestrictFolder(portable); // Private keys are kept here.
            return portable;
        }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException)
        {
            var fallback = Path.Combine(fallbackRoot, "SimpleSSLToolkit");
            Directory.CreateDirectory(fallback);
            FilePrivacy.RestrictFolder(fallback);
            return fallback;
        }
    }
}
