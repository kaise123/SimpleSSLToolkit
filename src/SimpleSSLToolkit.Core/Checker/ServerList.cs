using System.Text.Json;
using System.Text.Json.Serialization;
using SimpleSSLToolkit.Core.Certificates;

namespace SimpleSSLToolkit.Core.Checker;

/// <summary>A server the user checks, with what was found the last time.</summary>
public sealed class SavedServer
{
    public string Host { get; set; } = "";
    public int Port { get; set; } = 443;

    [JsonConverter(typeof(JsonStringEnumConverter<ServiceKind>))]
    public ServiceKind Service { get; set; }

    public string? ServerName { get; set; }

    /// <summary>When it was last looked at; null when never.</summary>
    public DateTimeOffset? Checked { get; set; }

    /// <summary>Why the last look failed altogether.</summary>
    public string? Problem { get; set; }

    public string? CertificateName { get; set; }
    public DateTimeOffset? NotAfter { get; set; }
    public bool? Trusted { get; set; }
    public bool? NameMatches { get; set; }
    public string? MissingIssuer { get; set; }

    /// <summary>The grade from the last full check, which may be older than the last look.</summary>
    public string? Grade { get; set; }
    public DateTimeOffset? GradedAt { get; set; }

    [JsonIgnore]
    public TlsTarget Target => new(Host, Port, Service, string.IsNullOrWhiteSpace(ServerName) ? null : ServerName);

    /// <summary>"www.example.com, port 8443", with the service and asked-for name when they are not the obvious ones.</summary>
    [JsonIgnore]
    public string Label
    {
        get
        {
            var label = Port == 443 ? Host : $"{Host}, port {Port}";
            if (Service is not (ServiceKind.Auto or ServiceKind.Direct))
                label += $" ({StartTls.Describe(Service).Split(',')[0].Split(" (")[0]})";
            if (!string.IsNullOrWhiteSpace(ServerName))
                label += $", as {ServerName}";
            return label;
        }
    }

    public bool Is(TlsTarget target) =>
        Port == target.Port && Service == target.Service
        && string.Equals(Host, target.Host, StringComparison.OrdinalIgnoreCase)
        && string.Equals(ServerName ?? "", target.ServerName ?? "", StringComparison.OrdinalIgnoreCase);

    public static SavedServer For(TlsTarget target) => new() { Host = target.Host, Port = target.Port, Service = target.Service, ServerName = target.ServerName };

    /// <summary>Takes over what a check found.</summary>
    public void Record(TlsReport report)
    {
        Checked = report.CheckedAt;
        Problem = report.Failure;
        if (report.Certificate is { } certificate)
        {
            CertificateName = CertificateInfo.DisplayName(certificate.Leaf.SubjectName);
            NotAfter = new DateTimeOffset(certificate.Leaf.NotAfter.ToUniversalTime());
            Trusted = certificate.Trusted || certificate.TrustProblem is null;
            NameMatches = certificate.NameMatches;
            MissingIssuer = certificate.SelfSigned ? null : certificate.MissingIssuer;
        }
        else if (report.Failure is not null)
        {
            // Nothing was read this time: what was known before no longer stands.
            (CertificateName, NotAfter, Trusted, NameMatches, MissingIssuer) = (null, null, null, null, null);
        }

        // A quick look at the certificate gives no grade, so the one from the last full check stands.
        if (report.Grade.Length > 0 && !report.CertificateOnly)
            (Grade, GradedAt) = (report.Grade, report.CheckedAt);
    }
}

/// <param name="Summary">The state in a few words.</param>
public sealed record WatchStatus(Severity Severity, string Summary, int? DaysLeft)
{
    /// <summary>How a watched server stands today, going by what the last look found.</summary>
    /// <param name="soonDays">Warn when the certificate has this many days left or fewer.</param>
    public static WatchStatus Of(SavedServer server, DateTimeOffset now, int soonDays = 30)
    {
        if (server.Checked is null)
            return new(Severity.Info, "Not checked yet.", null);
        if (server.Problem is { } problem)
            return new(Severity.Bad, problem, null);
        if (server.NotAfter is not { } until)
            return new(Severity.Bad, "The certificate could not be read.", null);

        var days = (int)Math.Floor((until - now).TotalDays);
        var date = until.ToLocalTime().ToString("d MMMM yyyy");
        if (now >= until)
            return new(Severity.Bad, $"The certificate expired on {date}.", days);
        if (server.NameMatches == false)
            return new(Severity.Bad, $"The certificate ({server.CertificateName}) does not cover this name.", days);
        if (server.Trusted == false)
            return new(Severity.Bad, server.MissingIssuer is { } absent
                ? $"The certificate is not trusted: the server does not send its intermediate certificate ({absent})."
                : "The certificate is not trusted.", days);

        var left = days <= 0 ? "expires today" : days == 1 ? "expires tomorrow" : $"expires in {days} days";
        if (days <= soonDays)
            return new(Severity.Warning, $"The certificate {left}, on {date}.", days);
        if (server.MissingIssuer is { } missing)
            return new(Severity.Warning, $"The server does not send its intermediate certificate ({missing}). The certificate itself {left}.", days);
        return new(Severity.Good, $"Valid until {date}, {days} days from now.", days);
    }
}

public sealed class ServerListFile
{
    public List<SavedServer> Watched { get; set; } = [];
    public List<SavedServer> Recent { get; set; } = [];
}

/// <summary>
/// The servers to keep an eye on and the ones checked lately, kept in
/// servers.json in the data folder. Only names, ports and what was last found.
/// </summary>
public sealed class ServerList(string dataDirectory)
{
    public const int MaxRecent = 10;

    private readonly string _path = Path.Combine(dataDirectory, "servers.json");
    private ServerListFile? _file;

    private ServerListFile Contents => _file ??= Load();

    public IReadOnlyList<SavedServer> Watched => Contents.Watched;
    public IReadOnlyList<SavedServer> Recent => Contents.Recent;

    private ServerListFile Load()
    {
        try
        {
            if (!File.Exists(_path))
                return new ServerListFile();
            using var stream = File.OpenRead(_path);
            var file = JsonSerializer.Deserialize(stream, CoreJsonContext.Default.ServerListFile) ?? new ServerListFile();
            file.Watched = [.. (file.Watched ?? []).Where(Usable)];
            file.Recent = [.. (file.Recent ?? []).Where(Usable)];
            return file;
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
        {
            return new ServerListFile();
        }
    }

    private static bool Usable(SavedServer? server) => server is { Host.Length: > 0, Port: >= 1 and <= 65535 };

    /// <summary>Reads the file again, for when another copy of the toolkit may have changed it.</summary>
    public void Reload() => _file = null;

    /// <exception cref="IOException">The file could not be written.</exception>
    public void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        File.WriteAllText(_path, JsonSerializer.Serialize(Contents, CoreJsonContext.Default.ServerListFile));
    }

    public SavedServer? FindWatched(TlsTarget target) => Contents.Watched.FirstOrDefault(s => s.Is(target));

    /// <summary>Puts a server at the head of the recently checked list.</summary>
    public void Remember(TlsTarget target)
    {
        Contents.Recent.RemoveAll(s => s.Is(target));
        Contents.Recent.Insert(0, SavedServer.For(target));
        if (Contents.Recent.Count > MaxRecent)
            Contents.Recent.RemoveRange(MaxRecent, Contents.Recent.Count - MaxRecent);
    }

    /// <summary>Adds a server to the watch list, or returns the entry already there.</summary>
    public SavedServer Watch(TlsTarget target)
    {
        if (FindWatched(target) is { } existing)
            return existing;

        var added = SavedServer.For(target);
        Contents.Watched.Add(added);
        return added;
    }

    public void Unwatch(SavedServer server) => Contents.Watched.Remove(server);
}
