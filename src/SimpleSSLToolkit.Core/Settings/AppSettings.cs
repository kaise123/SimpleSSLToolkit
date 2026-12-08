using System.Text.Json;

namespace SimpleSSLToolkit.Core.Settings;

public sealed class AppSettings
{
    /// <summary>"System", "Light" or "Dark".</summary>
    public string Theme { get; set; } = "System";
}

/// <summary>Reads and writes settings.json in the data folder.</summary>
public sealed class SettingsStore(string dataDirectory)
{
    private readonly string _path = Path.Combine(dataDirectory, "settings.json");

    /// <summary>Loads settings; a missing or unreadable file gives the defaults.</summary>
    public AppSettings Load()
    {
        try
        {
            if (!File.Exists(_path))
                return new AppSettings();
            using var stream = File.OpenRead(_path);
            return JsonSerializer.Deserialize(stream, CoreJsonContext.Default.AppSettings) ?? new AppSettings();
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
        {
            return new AppSettings();
        }
    }

    public void Save(AppSettings settings)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        File.WriteAllText(_path, JsonSerializer.Serialize(settings, CoreJsonContext.Default.AppSettings));
    }
}
