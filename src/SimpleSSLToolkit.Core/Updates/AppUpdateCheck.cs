using System.Text.Json;
using System.Text.RegularExpressions;

namespace SimpleSSLToolkit.Core.Updates;

public enum AppUpdateState
{
    UpToDate,
    NewerAvailable,

    /// <summary>The check could not be made; the user can still open the downloads page.</summary>
    Unknown,
}

public sealed record AppUpdateResult(AppUpdateState State, string Message, Version? Latest = null);

/// <summary>Asks GitHub which release of the toolkit is the newest. Nothing is downloaded or installed.</summary>
public static partial class AppUpdateCheck
{
    [GeneratedRegex(@"^https://github\.com/(?<owner>[A-Za-z0-9_.-]+)/(?<repo>[A-Za-z0-9_.-]+)/releases(/latest)?/?$")]
    private static partial Regex ReleasesPage();

    /// <summary>The address that answers with the latest release, for a GitHub releases page; null for any other page.</summary>
    public static string? ApiAddress(string releasesPage) =>
        ReleasesPage().Match(releasesPage) is { Success: true } match
            ? $"https://api.github.com/repos/{match.Groups["owner"].Value}/{match.Groups["repo"].Value}/releases/latest"
            : null;

    public static async Task<AppUpdateResult> CheckAsync(IWebFetcher web, string releasesPage, Version current, CancellationToken cancel = default)
    {
        const string look = "Open the downloads page to look for yourself.";
        if (ApiAddress(releasesPage) is not { } address)
            return new(AppUpdateState.Unknown, $"The toolkit cannot check that page automatically. {look}");

        byte[] answer;
        try
        {
            answer = await web.GetAsync(address, 2 * 1024 * 1024, cancel).ConfigureAwait(false);
        }
        catch (DownloadException e) when (e.NotFound)
        {
            return new(AppUpdateState.Unknown, $"No published release could be seen. The downloads page may need you to sign in. {look}");
        }
        catch (DownloadException e)
        {
            return new(AppUpdateState.Unknown, $"The check could not be made. {e.Message}");
        }

        try
        {
            using var document = JsonDocument.Parse(answer);
            var tag = document.RootElement.GetProperty("tag_name").GetString() ?? "";
            if (!Version.TryParse(tag.TrimStart('v', 'V'), out var latest))
                return new(AppUpdateState.Unknown, $"The newest release is called \"{tag}\", which the toolkit cannot compare with its own version. {look}");

            return Normalise(latest) > Normalise(current)
                ? new(AppUpdateState.NewerAvailable, $"Version {Show(latest)} is available; you have {Show(current)}. Open the downloads page to get it. Your data folder is kept when you replace the program file.", latest)
                : new(AppUpdateState.UpToDate, $"You have the newest version ({Show(current)}).", latest);
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return new(AppUpdateState.Unknown, $"The answer from GitHub could not be understood. {look}");
        }
    }

    private static Version Normalise(Version v) => new(v.Major, v.Minor, Math.Max(v.Build, 0));

    private static string Show(Version v) => Normalise(v).ToString(3);
}
