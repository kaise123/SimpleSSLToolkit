using System.Globalization;
using System.Security.Cryptography.X509Certificates;

namespace SimpleSSLToolkit.Core.Checker;

/// <summary>What the command line needs from the rest of the toolkit. Replaced in tests.</summary>
public sealed class CommandLineServices
{
    public required Version Version { get; init; }
    public required ServerList Servers { get; init; }

    /// <summary>The self-signed certificates kept in My certificates. The caller of this function disposes them.</summary>
    public Func<X509Certificate2Collection> OwnRoots { get; init; } = () => [];

    public Func<TlsTarget, TlsScanOptions, CancellationToken, Task<TlsReport>> Scan { get; init; } =
        (target, options, cancel) => TlsScanner.ScanAsync(target, options, null, cancel);

    public TimeProvider Clock { get; init; } = TimeProvider.System;
}

/// <summary>
/// The server check without the window, for scripts and scheduled tasks:
/// <c>SimpleSSLToolkit check www.example.com</c>. The exit code says how it went.
/// </summary>
public static class CommandLine
{
    public const int Passed = 0;
    public const int Failed = 1;
    public const int CouldNotCheck = 2;
    public const int BadUsage = 64;

    private static readonly string[] Grades = ["A+", "A", "B", "C", "F"];

    public const string Usage = """
        Simple SSL Toolkit, from the command line

        Started with no arguments, the toolkit opens its window.

          SimpleSSLToolkit check <server> [options]
              Check one server and print the report.

              <server>              A name or IP address. A port may be attached: mail.example.com:587
              --port <number>       The port, when not attached to the server. 443 if left out.
              --service <kind>      auto (default), direct, smtp, imap, pop3, ftp, ldap, postgres, rdp or veeam.
              --name <name>         The name to ask for and check the certificate against,
                                    when connecting by IP address.
              --quick               Look at the certificate only: faster, but gives no grade.
              --all-ciphers         List every cipher suite the server accepts (slower).
              --revocation          Also ask the authority whether the certificate was revoked.
              --no-own              Do not count certificates kept in My certificates as trusted.
              --min-grade <grade>   Fail when the grade is worse than this: A+, A, B, C or F.
              --days <number>       Fail when the certificate has fewer days left than this.
              --json                Print the main points as JSON instead of the report.

          SimpleSSLToolkit watch [--days <number>] [--json]
              Look at the certificate of every server on the watch list, print one line
              for each and save what was found. --days sets how many days before expiry
              a certificate counts as due (30 if left out).

          SimpleSSLToolkit help        Show this text.
          SimpleSSLToolkit version     Show the version.

        Exit codes
          0   Everything asked for is in order.
          1   Something is wrong: the certificate is not trusted, has been revoked, is
              due to expire, or the grade is below --min-grade.
          2   The check could not be made: the server was not found or did not answer.
          64  The command was not understood.

        On Windows the toolkit is a window program, so a command prompt does not wait
        for it. Scripts and scheduled tasks do. At a prompt, use:  start /wait SimpleSSLToolkit check ...
        """;

    /// <summary>The arguments are a command for this class rather than something for the window.</summary>
    public static bool Handles(string[] args) =>
        args.Length > 0 && args[0].ToLowerInvariant() is "check" or "watch" or "help" or "--help" or "-h" or "/?" or "version" or "--version";

    public static async Task<int> RunAsync(string[] args, TextWriter output, TextWriter errors, CommandLineServices services, CancellationToken cancel = default)
    {
        try
        {
            switch (args[0].ToLowerInvariant())
            {
                case "check":
                    return await CheckAsync(args[1..], output, services, cancel).ConfigureAwait(false);
                case "watch":
                    return await WatchAsync(args[1..], output, services, cancel).ConfigureAwait(false);
                case "version" or "--version":
                    output.WriteLine($"Simple SSL Toolkit {services.Version.ToString(3)}");
                    return Passed;
                default:
                    output.WriteLine(Usage);
                    return Passed;
            }
        }
        catch (UsageException e)
        {
            errors.WriteLine(e.Message);
            errors.WriteLine("Run \"SimpleSSLToolkit help\" for the list of commands and options.");
            return BadUsage;
        }
    }

    private sealed class UsageException(string message) : Exception(message);

    /// <summary>Splits arguments into bare words and "--option value" pairs.</summary>
    private static (List<string> Words, Dictionary<string, string?> Options) Read(string[] args, string[] flags, string[] valued)
    {
        var words = new List<string>();
        var options = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (!arg.StartsWith("--", StringComparison.Ordinal))
            {
                words.Add(arg);
                continue;
            }

            var name = arg[2..];
            string? value = null;
            var equals = name.IndexOf('=');
            if (equals > 0)
                (name, value) = (name[..equals], name[(equals + 1)..]);

            if (flags.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                if (value is not null)
                    throw new UsageException($"--{name} takes no value.");
                options[name] = null;
            }
            else if (valued.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                if (value is null && ++i >= args.Length)
                    throw new UsageException($"--{name} needs a value after it.");
                options[name] = value ?? args[i];
            }
            else
                throw new UsageException($"Unknown option {arg}.");
        }

        return (words, options);
    }

    private static int Number(Dictionary<string, string?> options, string name, int lowest, int highest, int fallback)
    {
        if (!options.TryGetValue(name, out var text))
            return fallback;
        if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var number) || number < lowest || number > highest)
            throw new UsageException($"--{name} must be a whole number from {lowest} to {highest}.");
        return number;
    }

    private static async Task<int> CheckAsync(string[] args, TextWriter output, CommandLineServices services, CancellationToken cancel)
    {
        var (words, options) = Read(args,
            flags: ["quick", "all-ciphers", "revocation", "no-own", "json"],
            valued: ["port", "service", "name", "min-grade", "days"]);

        if (words.Count != 1)
            throw new UsageException(words.Count == 0 ? "Say which server to check, for example: SimpleSSLToolkit check www.example.com" : "Only one server can be checked at a time.");
        if (!TlsAddress.TryParse(words[0], out var host, out var attached))
            throw new UsageException($"\"{words[0]}\" does not look like a server name or IP address.");

        var port = Number(options, "port", 1, 65535, attached ?? 443);
        var service = ServiceKind.Auto;
        if (options.TryGetValue("service", out var kind) && !(Enum.TryParse(kind, ignoreCase: true, out service) && Enum.IsDefined(service)))
            throw new UsageException($"Unknown service \"{kind}\". Use auto, direct, smtp, imap, pop3, ftp, ldap, postgres, rdp or veeam.");

        string? serverName = null;
        if (options.TryGetValue("name", out var name))
        {
            if (!TlsAddress.TryParse(name, out var parsed, out _) || System.Net.IPAddress.TryParse(parsed, out _))
                throw new UsageException("--name has to be a name such as www.example.com.");
            serverName = parsed;
        }

        var minimum = -1;
        if (options.TryGetValue("min-grade", out var grade) && (minimum = Array.FindIndex(Grades, g => g.Equals(grade, StringComparison.OrdinalIgnoreCase))) < 0)
            throw new UsageException("--min-grade must be A+, A, B, C or F.");
        var days = Number(options, "days", 0, 36500, 0);
        var quick = options.ContainsKey("quick");
        if (quick && (minimum >= 0 || options.ContainsKey("all-ciphers")))
            throw new UsageException("--quick gives no grade and no cipher list, so it cannot be combined with --min-grade or --all-ciphers.");

        using var own = new Owned(options.ContainsKey("no-own") ? [] : services.OwnRoots());
        using var report = await services.Scan(
            new TlsTarget(host, port, service, serverName),
            new TlsScanOptions
            {
                CertificateOnly = quick,
                ListAllCiphers = options.ContainsKey("all-ciphers"),
                CheckRevocation = options.ContainsKey("revocation"),
                ExtraRoots = own.Roots,
                Clock = services.Clock,
            },
            cancel).ConfigureAwait(false);

        output.WriteLine(options.ContainsKey("json") ? TlsReportText.Json(report) : TlsReportText.Write(report).TrimEnd());
        if (report.Failure is not null)
            return CouldNotCheck;

        var reasons = new List<string>();
        if (report.Grade == "T")
            reasons.Add("the certificate is not trusted");
        else if (minimum >= 0 && Array.IndexOf(Grades, report.Grade) > minimum)
            reasons.Add($"the grade {report.Grade} is below {Grades[minimum]}");
        if (report.Certificate is { Expired: false, NotYetValid: false } certificate && certificate.DaysLeft < days)
            reasons.Add($"the certificate has {certificate.DaysLeft} {(certificate.DaysLeft == 1 ? "day" : "days")} left, fewer than {days}");

        if (reasons.Count == 0)
            return Passed;
        if (!options.ContainsKey("json"))
        {
            output.WriteLine();
            output.WriteLine("FAILED: " + string.Join("; ", reasons) + ".");
        }

        return Failed;
    }

    private static async Task<int> WatchAsync(string[] args, TextWriter output, CommandLineServices services, CancellationToken cancel)
    {
        var (words, options) = Read(args, flags: ["json"], valued: ["days"]);
        if (words.Count > 0)
            throw new UsageException($"\"{words[0]}\" is not expected here. The watch list is filled in the toolkit's window, under Watch list.");
        var soon = Number(options, "days", 0, 36500, 30);
        var json = options.ContainsKey("json");

        var servers = services.Servers.Watched;
        if (servers.Count == 0)
        {
            output.WriteLine(json ? "[]" : "The watch list is empty. Add servers in the toolkit's window, under Watch list.");
            return Passed;
        }

        using var own = new Owned(services.OwnRoots());
        var worst = Severity.Good;
        var lines = new List<(SavedServer Server, WatchStatus Status)>();
        foreach (var server in servers)
        {
            using var report = await services.Scan(server.Target,
                new TlsScanOptions { CertificateOnly = true, ExtraRoots = own.Roots, Clock = services.Clock }, cancel).ConfigureAwait(false);
            server.Record(report);
            var status = WatchStatus.Of(server, services.Clock.GetUtcNow(), soon);
            lines.Add((server, status));
            if (status.Severity > worst)
                worst = status.Severity;
            if (!json)
                output.WriteLine($"[{TlsReportText.Mark(status.Severity)}] {server.Label}: {status.Summary}");
        }

        try
        {
            services.Servers.Save();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // The answer on screen still stands; only the window will not show it.
        }

        if (json)
        {
            using var buffer = new MemoryStream();
            using (var writer = new System.Text.Json.Utf8JsonWriter(buffer, new System.Text.Json.JsonWriterOptions { Indented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
            {
                writer.WriteStartArray();
                foreach (var (server, status) in lines)
                {
                    writer.WriteStartObject();
                    writer.WriteString("host", server.Host);
                    writer.WriteNumber("port", server.Port);
                    writer.WriteString("status", TlsReportText.Mark(status.Severity));
                    writer.WriteString("summary", status.Summary);
                    if (status.DaysLeft is { } left)
                        writer.WriteNumber("daysLeft", left);
                    if (server.NotAfter is { } until)
                        writer.WriteString("notAfter", until.ToString("o", CultureInfo.InvariantCulture));
                    writer.WriteEndObject();
                }

                writer.WriteEndArray();
            }

            output.WriteLine(System.Text.Encoding.UTF8.GetString(buffer.ToArray()));
        }

        return worst >= Severity.Warning ? Failed : Passed;
    }

    /// <summary>Holds certificates for the length of one command.</summary>
    private sealed class Owned(X509Certificate2Collection roots) : IDisposable
    {
        public X509Certificate2Collection Roots { get; } = roots;

        public void Dispose()
        {
            foreach (var one in Roots)
                one.Dispose();
        }
    }
}
