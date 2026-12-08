using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SimpleSSLToolkit.App.ViewModels;
using SimpleSSLToolkit.Core;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Checker;
using SimpleSSLToolkit.Core.Defaults;

namespace SimpleSSLToolkit.Tests;

/// <summary>Reports made by hand, so that what is done with a result can be tested without a server.</summary>
internal static class Canned
{
    public static readonly CertificateEngine Engine = new(new CryptoDefaults());
    private static readonly CipherSuite Good = CipherSuites.All.Single(c => c.Name == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");

    public static X509Certificate2 SelfSigned(string name, int days = 90) =>
        Engine.CreateSelfSigned(new CertificateDetails(new SubjectInfo(name)) { Key = new KeySpec(KeyKind.Rsa, 2048) }, days);

    /// <summary>A certificate whose time ran out yesterday, which the toolkit itself refuses to make.</summary>
    public static X509Certificate2 Expired(string name)
    {
        using var key = System.Security.Cryptography.RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}", key, System.Security.Cryptography.HashAlgorithmName.SHA256,
            System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(name);
        request.CertificateExtensions.Add(names.Build());
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-30), DateTimeOffset.UtcNow.AddDays(-1));
    }

    /// <summary>A server with modern settings. With a certificate, that certificate is taken as trusted.</summary>
    public static TlsReport Report(TlsTarget target, X509Certificate2? certificate = null, bool certificateOnly = false)
    {
        var report = new TlsReport
        {
            Target = target, Address = "192.0.2.10", Service = ServiceKind.Direct, HasAead = true, SecureRenegotiation = true,
            CheckedAt = DateTimeOffset.UtcNow, CertificateOnly = certificateOnly,
        };
        if (!certificateOnly)
        {
            report.Protocols.Add(new ProtocolResult(TlsWire.Tls13, "TLS 1.3", true, null, null));
            report.Protocols.Add(new ProtocolResult(TlsWire.Tls12, "TLS 1.2", true, Good, null));
        }

        if (certificate is not null)
            report.Certificate = CertificateInspector.Assess(certificate, [], target.CheckedName, customRoots: [certificate]);
        TlsGrader.Grade(report);
        return report;
    }
}

public class WatchListTests
{
    private static readonly DateTimeOffset Now = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    private static SavedServer Server(int? daysLeft, Action<SavedServer>? change = null)
    {
        var server = new SavedServer { Host = "www.example.com", Checked = Now, CertificateName = "www.example.com", Trusted = true, NameMatches = true };
        if (daysLeft is { } days)
            server.NotAfter = Now.AddDays(days).AddHours(1);
        change?.Invoke(server);
        return server;
    }

    [Fact]
    public void A_server_stands_by_what_was_last_found()
    {
        Assert.Equal(Severity.Info, WatchStatus.Of(new SavedServer { Host = "a.example" }, Now).Severity);
        Assert.Equal(Severity.Good, WatchStatus.Of(Server(200), Now).Severity);
        Assert.Equal(200, WatchStatus.Of(Server(200), Now).DaysLeft);

        var soon = WatchStatus.Of(Server(12), Now);
        Assert.Equal(Severity.Warning, soon.Severity);
        Assert.Contains("expires in 12 days", soon.Summary);
        Assert.Equal(Severity.Good, WatchStatus.Of(Server(12), Now, soonDays: 7).Severity);

        Assert.Equal(Severity.Bad, WatchStatus.Of(Server(-3), Now).Severity);
        Assert.Contains("expired", WatchStatus.Of(Server(-3), Now).Summary);
        Assert.Contains("does not cover", WatchStatus.Of(Server(200, s => s.NameMatches = false), Now).Summary);
        Assert.Contains("not trusted", WatchStatus.Of(Server(200, s => s.Trusted = false), Now).Summary);

        var noIntermediate = WatchStatus.Of(Server(200, s => s.MissingIssuer = "Example Issuing CA"), Now);
        Assert.Equal(Severity.Warning, noIntermediate.Severity);
        Assert.Contains("Example Issuing CA", noIntermediate.Summary);

        var down = WatchStatus.Of(Server(200, s => s.Problem = "No answer."), Now);
        Assert.Equal((Severity.Bad, "No answer."), (down.Severity, down.Summary));
    }

    [Fact]
    public void Servers_are_labelled_by_what_sets_them_apart()
    {
        Assert.Equal("www.example.com", new SavedServer { Host = "www.example.com" }.Label);
        Assert.Equal("mail.example.com, port 2500 (SMTP), as mx.example.com",
            new SavedServer { Host = "mail.example.com", Port = 2500, Service = ServiceKind.Smtp, ServerName = "mx.example.com" }.Label);
    }

    [Fact]
    public void The_lists_are_kept_between_runs()
    {
        var folder = Directory.CreateTempSubdirectory("sslkit-servers-").FullName;
        try
        {
            var list = new ServerList(folder);
            Assert.Empty(list.Watched);

            var smtp = new TlsTarget("mail.example.com", 2500, ServiceKind.Smtp, "mx.example.com");
            var watched = list.Watch(smtp);
            Assert.Same(watched, list.Watch(new TlsTarget("MAIL.example.com", 2500, ServiceKind.Smtp, "mx.example.com")));
            using (var report = Canned.Report(smtp, Canned.SelfSigned("mx.example.com")))
                watched.Record(report);

            for (var i = 0; i < 14; i++)
                list.Remember(new TlsTarget($"server{i}.example", 443));
            list.Remember(new TlsTarget("server5.example", 443));
            list.Save();

            var again = new ServerList(folder);
            var kept = Assert.Single(again.Watched);
            Assert.Equal(smtp, kept.Target);
            Assert.Equal("mx.example.com", kept.CertificateName);
            Assert.Equal("A+", kept.Grade);
            Assert.True(kept.Trusted);
            Assert.Equal(ServerList.MaxRecent, again.Recent.Count);
            Assert.Equal("server5.example", again.Recent[0].Host);
            Assert.Single(again.Recent, s => s.Host == "server5.example");
            Assert.Contains("\"smtp\"", File.ReadAllText(Path.Combine(folder, "servers.json")), StringComparison.OrdinalIgnoreCase);

            again.Unwatch(kept);
            Assert.Null(again.FindWatched(smtp));

            // A damaged file is treated as empty, not as a reason to stop.
            File.WriteAllText(Path.Combine(folder, "servers.json"), "{ not json");
            Assert.Empty(new ServerList(folder).Watched);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void A_quick_look_keeps_the_grade_from_the_last_full_check()
    {
        var target = new TlsTarget("www.example.com", 443);
        var server = SavedServer.For(target);
        using (var full = Canned.Report(target, Canned.SelfSigned("www.example.com")))
            server.Record(full);
        using (var quick = Canned.Report(target, Canned.SelfSigned("www.example.com"), certificateOnly: true))
            server.Record(quick);
        Assert.Equal("A+", server.Grade);

        using var failed = new TlsReport { Target = target, Failure = "No answer.", CheckedAt = DateTimeOffset.UtcNow };
        server.Record(failed);
        Assert.Equal("No answer.", server.Problem);
        Assert.Null(server.NotAfter);
    }

    [Fact]
    public void A_copy_installed_by_the_package_manager_keeps_its_data_elsewhere()
    {
        var fallback = Directory.CreateTempSubdirectory("sslkit-paths-").FullName;
        try
        {
            var chosen = AppPaths.ResolveDataDirectory(@"C:\Users\someone\AppData\Local\Microsoft\WinGet\Links\", fallback);
            Assert.Equal(Path.Combine(fallback, "SimpleSSLToolkit"), chosen);
        }
        finally
        {
            Directory.Delete(fallback, recursive: true);
        }
    }
}

public class CheckerFindingsTests
{
    private static readonly TlsTarget Target = new("www.example.com", 443);

    [Fact]
    public void A_revoked_certificate_is_not_trusted()
    {
        using var report = Canned.Report(Target, Canned.SelfSigned("www.example.com"));
        Assert.Equal("A+", report.Grade);

        report.Revocation = RevocationCheck.Judge(X509ChainStatusFlags.Revoked);
        TlsGrader.Grade(report);
        Assert.Equal("T", report.Grade);
        Assert.Equal("The certificate has been revoked", report.Findings[0].Title);

        report.Revocation = RevocationCheck.Judge(X509ChainStatusFlags.NoError);
        TlsGrader.Grade(report);
        Assert.Equal("A+", report.Grade);
        Assert.Contains(report.Findings, f => f.Title == "The certificate has not been revoked");
        Assert.Contains(TlsReportText.Details(report), d => d.Label == "Revocation");

        Assert.Equal(RevocationState.Unknown, RevocationCheck.Judge(X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.OfflineRevocation).State);
        Assert.Equal(RevocationState.Unknown, RevocationCheck.Judge(X509ChainStatusFlags.PartialChain | X509ChainStatusFlags.RevocationStatusUnknown).State);
    }

    [Fact]
    public async Task Certificates_that_name_nowhere_to_ask_are_not_looked_up()
    {
        using var selfSigned = Canned.SelfSigned("www.example.com");
        Assert.False(RevocationCheck.SaysWhereToAsk(selfSigned));
        var answer = await RevocationCheck.CheckAsync(selfSigned, []);
        Assert.Equal(RevocationState.NoInformation, answer.State);

        using var root = Canned.Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo("Private Root")) { Key = new KeySpec(KeyKind.Rsa, 2048) });
        using var issued = Canned.Engine.Issue(root, new CertificateDetails(new SubjectInfo("internal.example")) { Key = new KeySpec(KeyKind.Rsa, 2048) }, 30);
        var noAddress = await RevocationCheck.CheckAsync(issued, []);
        Assert.Equal(RevocationState.NoInformation, noAddress.State);
        Assert.Contains("does not name anywhere to ask", noAddress.Message);
    }

    private static AddressResult Other(string address, bool reached = true, bool same = true, bool expired = false, bool matches = true) => new()
    {
        Address = address, Reached = reached, SameCertificate = same, Expired = expired, NameMatches = matches,
        CertificateName = "www.example.com", NotAfter = DateTimeOffset.UtcNow.AddDays(expired ? -2 : 60), Problem = reached ? null : "It did not answer.",
    };

    private static TlsReport WithAddresses(params AddressResult[] others)
    {
        var report = Canned.Report(Target, Canned.SelfSigned("www.example.com"));
        report.Addresses.Add(new AddressResult { Address = "192.0.2.10", Checked = true, Reached = true, SameCertificate = true, NameMatches = true });
        report.Addresses.AddRange(others);
        TlsGrader.Grade(report);
        return report;
    }

    [Fact]
    public void Every_address_a_name_leads_to_is_reported()
    {
        using var same = WithAddresses(Other("192.0.2.11"), Other("192.0.2.12"));
        Assert.Equal("A+", same.Grade);
        Assert.Contains(same.Findings, f => f.Title == "All 3 addresses serve this certificate");
        Assert.All(TlsReportText.AddressLines(same), line => Assert.Equal(Severity.Good, line.Severity));

        using var renewedElsewhere = WithAddresses(Other("192.0.2.11", same: false));
        Assert.Equal("A+", renewedElsewhere.Grade);
        Assert.Contains(renewedElsewhere.Findings, f => f.Title == "Not every address serves the same certificate" && f.Detail.Contains("192.0.2.11"));

        using var missed = WithAddresses(Other("192.0.2.11", same: false, expired: true), Other("2001:db8::1", reached: false));
        Assert.Equal("A", missed.Grade); // A warning, which costs the plus.
        Assert.Contains(missed.Findings, f => f.Title == "Another address serves a faulty certificate" && f.Severity == Severity.Warning);
        Assert.Contains(missed.Findings, f => f.Title == "One address could not be looked at");
        var lines = TlsReportText.AddressLines(missed);
        Assert.Equal([Severity.Good, Severity.Bad, Severity.Info], lines.Select(l => l.Severity));
        Assert.Contains("expired certificate", lines[1].Detail);
        Assert.Contains("Addresses www.example.com leads to", TlsReportText.Write(missed));

        using var single = Canned.Report(Target, Canned.SelfSigned("www.example.com"));
        Assert.Empty(TlsReportText.AddressLines(single));
    }

    [Fact]
    public void Looking_at_the_certificate_alone_gives_no_grade()
    {
        using var fine = Canned.Report(Target, Canned.SelfSigned("www.example.com"), certificateOnly: true);
        Assert.Equal("", fine.Grade);
        Assert.Contains(fine.Findings, f => f.Title == "The certificate is trusted");
        Assert.DoesNotContain("Grade:", TlsReportText.Write(fine));
        Assert.DoesNotContain("Protocol versions", TlsReportText.Write(fine));

        using var wrongName = Canned.Report(new TlsTarget("other.example", 443), Canned.SelfSigned("www.example.com"), certificateOnly: true);
        Assert.Equal("T", wrongName.Grade);
        Assert.Null(wrongName.GradeIgnoringTrust);
        Assert.DoesNotContain("the grade would be", TlsReportText.GradeMeaning(wrongName));
    }

    [Fact]
    public void The_main_points_can_be_given_as_JSON()
    {
        using var report = Canned.Report(Target, Canned.SelfSigned("www.example.com"));
        using var json = JsonDocument.Parse(TlsReportText.Json(report));
        var root = json.RootElement;
        Assert.Equal("www.example.com", root.GetProperty("host").GetString());
        Assert.Equal(443, root.GetProperty("port").GetInt32());
        Assert.Equal("A+", root.GetProperty("grade").GetString());
        Assert.True(root.GetProperty("certificate").GetProperty("trusted").GetBoolean());
        Assert.InRange(root.GetProperty("certificate").GetProperty("daysLeft").GetInt32(), 88, 90);
        Assert.Equal(["TLS 1.3", "TLS 1.2"], root.GetProperty("protocols").EnumerateArray().Select(p => p.GetString()));
        Assert.NotEqual(0, root.GetProperty("findings").GetArrayLength());

        using var failed = new TlsReport { Target = Target, Failure = "No answer." };
        using var failure = JsonDocument.Parse(TlsReportText.Json(failed));
        Assert.Equal("No answer.", failure.RootElement.GetProperty("failure").GetString());
        Assert.False(failure.RootElement.TryGetProperty("grade", out _));
    }
}

/// <summary>The newer parts of the check, against real servers on this computer.</summary>
public class CheckerLiveExtrasTests
{
    [Fact]
    public async Task An_authority_kept_in_My_certificates_counts_as_trusted()
    {
        using var server = new LocalTlsServer();
        var target = new TlsTarget("127.0.0.1", server.Port, ServiceKind.Direct, "localhost");

        using var without = await TlsScanner.ScanAsync(target, new TlsScanOptions { Timeout = TimeSpan.FromSeconds(8) });
        Assert.Equal("T", without.Grade);

        using var with = await TlsScanner.ScanAsync(target, new TlsScanOptions { ExtraRoots = server.Roots, Timeout = TimeSpan.FromSeconds(8) });
        Assert.NotEqual("T", with.Grade);
        Assert.True(with.Certificate!.Trusted);
        Assert.Equal("Checker Test Root", with.Certificate.TrustedThrough);
        Assert.Null(with.Certificate.MissingIssuer);
        Assert.Contains(with.Findings, f => f.Title == "The certificate is trusted through My certificates" && f.Detail.Contains("Checker Test Root"));
    }

    [Fact]
    public async Task The_certificate_alone_can_be_looked_at()
    {
        using var server = new LocalTlsServer(sendIntermediate: false);
        var asked = 0;

        using var report = await TlsScanner.ScanAsync(
            new TlsTarget("127.0.0.1", server.Port, ServiceKind.Direct, "localhost"),
            new TlsScanOptions
            {
                CertificateOnly = true, CustomRoots = server.Roots, Timeout = TimeSpan.FromSeconds(8), CheckRevocation = true,
                Revocation = (_, _, _) =>
                {
                    asked++;
                    return Task.FromResult(new RevocationResult(RevocationState.Good, "Asked."));
                },
            });

        Assert.Null(report.Failure);
        Assert.True(report.CertificateOnly);
        Assert.Empty(report.Protocols);
        Assert.Equal("localhost", CertificateInfo.DisplayName(report.Certificate!.Leaf.SubjectName));
        Assert.Equal(server.IntermediateName, report.Certificate.MissingIssuer);
        Assert.Equal(1, asked);
        Assert.Equal(RevocationState.Good, report.Revocation!.State);
        Assert.Contains(report.Findings, f => f.Title == "The server does not send its intermediate certificate" && !f.Detail.Contains("limits the grade"));

        var saved = SavedServer.For(report.Target);
        saved.Record(report);
        var status = WatchStatus.Of(saved, DateTimeOffset.UtcNow);
        Assert.Equal(Severity.Bad, status.Severity);
        Assert.Contains($"does not send its intermediate certificate ({server.IntermediateName})", status.Summary);
    }

    [Fact]
    public async Task Each_address_behind_a_name_is_looked_at()
    {
        // Two servers on one port, at two of this computer's own addresses, each with its own certificate; a third address has nothing.
        using var first = new LocalTlsServer();
        using var second = new LocalTlsServer(address: IPAddress.Parse("127.0.0.2"), port: first.Port);
        IPAddress[] addresses = [IPAddress.Loopback, IPAddress.Parse("127.0.0.2"), IPAddress.Parse("127.0.0.3")];

        using var report = await TlsScanner.ScanAsync(
            new TlsTarget("localhost", first.Port, ServiceKind.Direct),
            new TlsScanOptions { CustomRoots = first.Roots, Timeout = TimeSpan.FromSeconds(8), Resolver = (_, _) => Task.FromResult(addresses) });

        Assert.Null(report.Failure);
        Assert.Equal(3, report.Addresses.Count);
        Assert.True(report.Addresses[0].Checked);
        Assert.Equal(report.Address, report.Addresses[0].Address);
        Assert.NotEqual("127.0.0.3", report.Address);

        var other = Assert.Single(report.Addresses, a => a is { Checked: false, Reached: true });
        Assert.False(other.SameCertificate);
        Assert.True(other.NameMatches);
        Assert.Equal("localhost", other.CertificateName);

        var nothing = Assert.Single(report.Addresses, a => !a.Reached);
        Assert.Equal("127.0.0.3", nothing.Address);
        Assert.Contains("refused", nothing.Problem);

        Assert.Contains(report.Findings, f => f.Title == "Not every address serves the same certificate");
        Assert.Contains(report.Findings, f => f.Title == "One address could not be looked at");
    }

    [Fact]
    public async Task A_server_that_is_not_there_is_given_up_on_quickly()
    {
        // 192.0.2.x is reserved for examples: nothing ever answers there.
        var watch = System.Diagnostics.Stopwatch.StartNew();
        using var report = await TlsScanner.ScanAsync(
            new TlsTarget("192.0.2.1", 443), new TlsScanOptions { Timeout = TimeSpan.FromSeconds(10) });

        Assert.NotNull(report.Failure);
        Assert.InRange(watch.Elapsed.TotalSeconds, 0, 12);
    }
}

public class CommandLineTests
{
    private sealed class Run : IDisposable
    {
        private readonly string _folder = Directory.CreateTempSubdirectory("sslkit-cli-").FullName;
        public string Folder => _folder;
        public StringWriter Output { get; } = new();
        public StringWriter Errors { get; } = new();
        public List<(TlsTarget Target, TlsScanOptions Options)> Asked { get; } = [];
        public Func<TlsTarget, TlsScanOptions, TlsReport> Answer { get; set; } = (target, options) =>
            Canned.Report(target, Canned.SelfSigned(target.CheckedName), options.CertificateOnly);
        public ServerList Servers { get; }

        public Run() => Servers = new ServerList(_folder);

        public Task<int> Go(params string[] args) => CommandLine.RunAsync(args, Output, Errors, new CommandLineServices
        {
            Version = new Version(1, 2, 3, 0),
            Servers = Servers,
            Scan = (target, options, _) =>
            {
                Asked.Add((target, options));
                return Task.FromResult(Answer(target, options));
            },
        });

        public void Dispose() => Directory.Delete(_folder, recursive: true);
    }

    [Fact]
    public void Only_commands_are_taken_from_the_command_line()
    {
        Assert.True(CommandLine.Handles(["check", "www.example.com"]));
        Assert.True(CommandLine.Handles(["WATCH"]));
        Assert.True(CommandLine.Handles(["--help"]));
        Assert.False(CommandLine.Handles([]));
        Assert.False(CommandLine.Handles(["--selftest", "folder", "1.0"]));
        Assert.False(CommandLine.Handles(["certificate.pem"]));
    }

    [Fact]
    public async Task A_server_in_order_passes()
    {
        using var run = new Run();

        Assert.Equal(CommandLine.Passed, await run.Go("check", "mail.example.com:587", "--service", "smtp", "--name=mx.example.com", "--all-ciphers", "--revocation"));

        var (target, options) = Assert.Single(run.Asked);
        Assert.Equal(new TlsTarget("mail.example.com", 587, ServiceKind.Smtp, "mx.example.com"), target);
        Assert.True(options.ListAllCiphers);
        Assert.True(options.CheckRevocation);
        Assert.False(options.CertificateOnly);
        Assert.Contains("Grade: A+", run.Output.ToString());
        Assert.Equal("", run.Errors.ToString());
    }

    [Fact]
    public async Task What_counts_as_failing_can_be_set()
    {
        using var run = new Run();
        run.Answer = (target, _) =>
        {
            var report = Canned.Report(target, Canned.SelfSigned(target.CheckedName, days: 10));
            report.Protocols.Add(new ProtocolResult(TlsWire.Tls10, "TLS 1.0", true, null, null));
            TlsGrader.Grade(report);
            return report;
        };

        Assert.Equal(CommandLine.Passed, await run.Go("check", "www.example.com"));
        Assert.Equal(CommandLine.Passed, await run.Go("check", "www.example.com", "--min-grade", "b", "--days", "5"));
        Assert.Equal(CommandLine.Failed, await run.Go("check", "www.example.com", "--min-grade", "A"));
        Assert.Contains("FAILED: the grade B is below A.", run.Output.ToString());
        Assert.Equal(CommandLine.Failed, await run.Go("check", "www.example.com", "--days", "21"));
        Assert.Contains("fewer than 21", run.Output.ToString());
    }

    [Fact]
    public async Task An_untrusted_certificate_fails_and_an_unreachable_server_is_told_apart()
    {
        using var run = new Run();
        run.Answer = (target, options) => Canned.Report(target, Canned.SelfSigned("other.example"), options.CertificateOnly);
        Assert.Equal(CommandLine.Failed, await run.Go("check", "www.example.com", "--quick", "--json"));
        Assert.True(run.Asked[0].Options.CertificateOnly);
        using (var json = JsonDocument.Parse(run.Output.ToString()))
            Assert.Equal("T", json.RootElement.GetProperty("grade").GetString());

        run.Answer = (target, _) => new TlsReport { Target = target, Failure = "No answer from www.example.com." };
        Assert.Equal(CommandLine.CouldNotCheck, await run.Go("check", "www.example.com"));
        Assert.Contains("The check could not be completed.", run.Output.ToString());
    }

    [Theory]
    [InlineData("check")]
    [InlineData("check", "two words")]
    [InlineData("check", "a.example", "b.example")]
    [InlineData("check", "a.example", "--port", "0")]
    [InlineData("check", "a.example", "--port")]
    [InlineData("check", "a.example", "--service", "gopher")]
    [InlineData("check", "a.example", "--name", "192.0.2.1")]
    [InlineData("check", "a.example", "--min-grade", "Z")]
    [InlineData("check", "a.example", "--quick", "--min-grade", "A")]
    [InlineData("check", "a.example", "--frobnicate")]
    [InlineData("check", "a.example", "--json=yes")]
    [InlineData("watch", "a.example")]
    public async Task A_mistyped_command_is_explained_and_nothing_is_contacted(params string[] args)
    {
        using var run = new Run();

        Assert.Equal(CommandLine.BadUsage, await run.Go(args));

        Assert.Empty(run.Asked);
        Assert.Contains("SimpleSSLToolkit help", run.Errors.ToString());
        Assert.Equal("", run.Output.ToString());
    }

    [Fact]
    public async Task Help_and_version_are_printed()
    {
        using var run = new Run();
        Assert.Equal(CommandLine.Passed, await run.Go("help"));
        Assert.Contains("--min-grade", run.Output.ToString());
        Assert.Contains("Exit codes", run.Output.ToString());

        Assert.Equal(CommandLine.Passed, await run.Go("version"));
        Assert.Contains("Simple SSL Toolkit 1.2.3", run.Output.ToString());
    }

    [Fact]
    public async Task The_watch_list_is_checked_and_what_was_found_is_saved()
    {
        using var run = new Run();
        Assert.Equal(CommandLine.Passed, await run.Go("watch"));
        Assert.Contains("The watch list is empty", run.Output.ToString());

        run.Servers.Watch(new TlsTarget("good.example", 443));
        run.Servers.Watch(new TlsTarget("soon.example", 8443));
        run.Servers.Save();
        run.Answer = (target, options) => Canned.Report(target, Canned.SelfSigned(target.Host, target.Host.StartsWith("soon") ? 20 : 200), options.CertificateOnly);

        Assert.Equal(CommandLine.Failed, await run.Go("watch"));
        Assert.All(run.Asked, a => Assert.True(a.Options.CertificateOnly));
        Assert.Contains("[OK] good.example: Valid until", run.Output.ToString());
        Assert.Contains("[WARNING] soon.example, port 8443: The certificate expires in", run.Output.ToString());

        // Saved, so the window shows the same.
        Assert.All(new ServerList(run.Folder).Watched, s => Assert.NotNull(s.Checked));

        run.Output.GetStringBuilder().Clear();
        Assert.Equal(CommandLine.Passed, await run.Go("watch", "--days", "7", "--json"));
        using var json = JsonDocument.Parse(run.Output.ToString());
        Assert.Equal(2, json.RootElement.GetArrayLength());
        Assert.Equal("OK", json.RootElement[1].GetProperty("status").GetString());
    }
}

/// <summary>What the screens do with the newer parts of the check.</summary>
public class CheckerExtrasScreenTests
{
    private sealed class Screen : IDisposable
    {
        public TestEnvironment Environment { get; } = new();
        public List<(TlsTarget Target, TlsScanOptions Options)> Asked { get; } = [];
        public List<TlsTarget> OpenedInChecker { get; } = [];
        public Func<TlsTarget, TlsScanOptions, TlsReport> Answer { get; set; } = (target, options) =>
            Canned.Report(target, Canned.SelfSigned(target.CheckedName), options.CertificateOnly);
        public CheckerViewModel Checker { get; }
        public WatchViewModel Watch { get; }

        public Screen()
        {
            Task<TlsReport> Check(TlsTarget target, TlsScanOptions options, IProgress<string> progress, CancellationToken cancel)
            {
                Asked.Add((target, options));
                return Task.FromResult(Answer(target, options));
            }

            Checker = new CheckerViewModel(Environment.Services, Environment.Interaction, check: Check);
            Watch = new WatchViewModel(Environment.Services, Check, OpenedInChecker.Add);
            Checker.OnShown();
            Watch.OnShown();
        }

        public async Task CheckAsync(string address)
        {
            Checker.Address = address;
            await Checker.CheckCommand.ExecuteAsync(null);
        }

        public void Dispose() => Environment.Dispose();
    }

    [Fact]
    public async Task Servers_checked_before_are_offered_again()
    {
        using var screen = new Screen();
        Assert.False(screen.Checker.HasRecent);

        screen.Checker.SelectedService = screen.Checker.ServiceOptions.Single(o => o.Kind == ServiceKind.Smtp);
        screen.Checker.ServerName = "mx.example.com";
        await screen.CheckAsync("192.0.2.10:2500");
        screen.Checker.Prefill(new TlsTarget("www.example.com", 443));
        await screen.CheckAsync("www.example.com");

        Assert.True(screen.Checker.HasRecent);
        Assert.Equal(["www.example.com", "192.0.2.10, port 2500 (SMTP), as mx.example.com"], screen.Checker.Recent.Select(r => r.Label));

        // A name that was not found is not offered again.
        screen.Answer = (target, _) => new TlsReport { Target = target, Failure = "Not found." };
        await screen.CheckAsync("typo.example");
        Assert.Equal(2, screen.Checker.Recent.Count);

        screen.Checker.SelectedRecent = screen.Checker.Recent[1];
        Assert.Null(screen.Checker.SelectedRecent);
        Assert.Equal(("192.0.2.10", "2500", ServiceKind.Smtp, "mx.example.com"),
            (screen.Checker.Address, screen.Checker.Port, screen.Checker.SelectedService.Kind, screen.Checker.ServerName));
        Assert.Null(screen.Checker.ErrorMessage);

        // Kept for the next time the toolkit is opened.
        Assert.Equal(2, new ServerList(screen.Environment.DataDirectory).Recent.Count);
    }

    [Fact]
    public async Task The_last_check_can_be_run_again()
    {
        using var screen = new Screen();
        await screen.CheckAsync("www.example.com:8443");
        screen.Checker.Address = "something.else.example";

        await screen.Checker.CheckAgainCommand.ExecuteAsync(null);

        Assert.Equal(2, screen.Asked.Count);
        Assert.Equal(screen.Asked[0].Target, screen.Asked[1].Target);
        Assert.Equal("www.example.com", screen.Checker.Address);
        Assert.True(screen.Checker.HasResult);
    }

    [Fact]
    public async Task Certificates_kept_in_the_toolkit_are_offered_as_trusted_unless_unticked()
    {
        using var screen = new Screen();
        using (var own = Canned.SelfSigned("own.example"))
            screen.Environment.Services.Library.AddCertificate(own);

        await screen.CheckAsync("www.example.com");
        Assert.Equal(1, screen.Asked[0].Options.ExtraRoots?.Count);

        screen.Checker.TrustOwn = false;
        await screen.CheckAsync("www.example.com");
        Assert.Null(screen.Asked[1].Options.ExtraRoots);
    }

    [Fact]
    public async Task The_authority_can_be_asked_about_revocation()
    {
        using var screen = new Screen();
        await screen.CheckAsync("www.example.com");
        Assert.Equal("A+", screen.Checker.Grade);
        Assert.True(screen.Checker.CanAskRevocation);

        screen.Environment.Revocation = new RevocationResult(RevocationState.Revoked, "It has been revoked.");
        await screen.Checker.AskRevocationCommand.ExecuteAsync(null);

        Assert.Equal("T", screen.Checker.Grade);
        Assert.True(screen.Checker.GradeIsBad);
        Assert.Equal("The certificate has been revoked", screen.Checker.Findings[0].Title);
        Assert.False(screen.Checker.CanAskRevocation);
        Assert.False(screen.Checker.IsAskingRevocation);
        Assert.Contains(screen.Checker.Facts, f => f.Label == "Revocation" && f.Value == "It has been revoked.");
    }

    [Fact]
    public async Task A_checked_server_can_be_put_on_the_watch_list()
    {
        using var screen = new Screen();
        await screen.CheckAsync("www.example.com");
        Assert.True(screen.Checker.CanWatch);

        screen.Checker.WatchCommand.Execute(null);

        Assert.False(screen.Checker.CanWatch);
        Assert.Contains("watch list", screen.Checker.StatusMessage);
        screen.Watch.OnShown();
        var item = Assert.Single(screen.Watch.Items);
        Assert.Equal("www.example.com", item.Label);
        Assert.True(item.IsGood);
        Assert.Contains("Grade A+ when fully checked", item.Footnote);

        // Checked again later, it is already there.
        await screen.Checker.CheckAgainCommand.ExecuteAsync(null);
        Assert.False(screen.Checker.CanWatch);
    }

    [Fact]
    public async Task A_certificate_from_My_certificates_is_looked_for_on_a_server()
    {
        using var screen = new Screen();
        using var mine = Canned.SelfSigned("shop.example.com");
        var stored = screen.Environment.Services.Library.AddCertificate(mine);
        var raw = mine.RawData;

        screen.Checker.Expect(stored);
        Assert.True(screen.Checker.HasExpected);
        Assert.Contains("shop.example.com", screen.Checker.ExpectedText);
        Assert.Equal(("shop.example.com", "443"), (screen.Checker.Address, screen.Checker.Port));
        Assert.Empty(screen.Asked); // Nothing is contacted until the button is pressed.

        screen.Answer = (target, _) => Canned.Report(target, X509CertificateLoader.LoadCertificate(raw));
        await screen.Checker.CheckCommand.ExecuteAsync(null);
        Assert.Equal((Severity.Good, "This server is using your certificate"), (screen.Checker.Comparison!.Severity, screen.Checker.Comparison.Title));

        screen.Answer = (target, _) => Canned.Report(target, Canned.SelfSigned("shop.example.com", days: 20));
        await screen.Checker.CheckCommand.ExecuteAsync(null);
        Assert.Equal(Severity.Bad, screen.Checker.Comparison!.Severity);
        Assert.Contains("an older certificate", screen.Checker.Comparison.Detail);
        Assert.Contains(stored.SerialNumber, screen.Checker.Comparison.Detail);

        screen.Answer = (target, _) =>
        {
            var report = Canned.Report(target, X509CertificateLoader.LoadCertificate(raw));
            report.Addresses.Add(new AddressResult { Address = "192.0.2.10", Checked = true, Reached = true, SameCertificate = true, NameMatches = true });
            report.Addresses.Add(new AddressResult { Address = "192.0.2.11", Reached = true, SameCertificate = false, NameMatches = true });
            return report;
        };
        await screen.Checker.CheckCommand.ExecuteAsync(null);
        Assert.Equal(Severity.Warning, screen.Checker.Comparison!.Severity);
        Assert.True(screen.Checker.HasAddresses);
        Assert.Equal(2, screen.Checker.Addresses.Count);

        screen.Checker.StopComparingCommand.Execute(null);
        Assert.False(screen.Checker.HasExpected);
        Assert.False(screen.Checker.HasComparison);
    }

    [Fact]
    public async Task My_certificates_hands_a_certificate_to_the_server_check()
    {
        using var environment = new TestEnvironment();
        using (var wildcard = Canned.Engine.CreateSelfSigned(
                   new CertificateDetails(new SubjectInfo("*.example.com")) { Key = new KeySpec(KeyKind.Rsa, 2048), AlternativeNames = ["*.example.com", "example.com"] }, 90))
            environment.Services.Library.AddCertificate(wildcard);
        var library = environment.Open<LibraryViewModel>();
        Assert.True(library.CanCheckServer);

        library.CheckServerCommand.Execute(null);

        var checker = Assert.IsType<CheckerViewModel>(environment.Main.CurrentPage);
        Assert.True(checker.HasExpected);
        Assert.Equal("example.com", checker.Address); // "*.example.com" names no server.
        Assert.False(checker.HasResult);
        await Task.CompletedTask;
    }

    [Fact]
    public async Task The_watch_list_is_filled_checked_and_sorted()
    {
        using var screen = new Screen();
        var watch = screen.Watch;
        Assert.True(watch.IsEmpty);

        watch.AddCommand.Execute(null);
        Assert.Contains("Enter the name", watch.ErrorMessage);
        watch.Address = "not a server";
        watch.AddCommand.Execute(null);
        Assert.Contains("does not look like", watch.ErrorMessage);
        watch.Address = "www.example.com";
        watch.Port = "99999";
        watch.AddCommand.Execute(null);
        Assert.Contains("Enter the port", watch.ErrorMessage);
        Assert.True(watch.IsEmpty);

        foreach (var address in new[] { "fine.example", "https://soon.example:8443/admin", "down.example", "expired.example" })
        {
            watch.Address = address;
            watch.Port = "443";
            watch.AddCommand.Execute(null);
            Assert.Null(watch.ErrorMessage);
        }

        watch.Address = "FINE.example";
        watch.AddCommand.Execute(null);
        Assert.Contains("already on the list", watch.ErrorMessage);
        Assert.Equal(4, watch.Items.Count);
        Assert.All(watch.Items, i => Assert.True(i.IsInfo));
        Assert.Contains("4 have not been checked yet", watch.Overview);
        Assert.Empty(screen.Asked); // Adding contacts nothing.

        screen.Answer = (target, options) => target.Host switch
        {
            "down.example" => new TlsReport { Target = target, Failure = "No answer from down.example.", CheckedAt = DateTimeOffset.UtcNow },
            "soon.example" => Canned.Report(target, Canned.SelfSigned(target.Host, 12), options.CertificateOnly),
            "expired.example" => Canned.Report(target, Canned.Expired(target.Host), options.CertificateOnly),
            _ => Canned.Report(target, Canned.SelfSigned(target.Host, 300), options.CertificateOnly),
        };
        await watch.CheckAllCommand.ExecuteAsync(null);

        Assert.Equal(4, screen.Asked.Count);
        Assert.All(screen.Asked, a => Assert.True(a.Options.CertificateOnly));
        Assert.False(watch.IsBusy);
        Assert.Equal("4 servers were checked.", watch.StatusMessage);
        Assert.Equal("fine.example", watch.Items[^1].Label);
        Assert.Equal("soon.example, port 8443", watch.Items[^2].Label);
        Assert.True(watch.Items[^2].IsWarning);
        Assert.All(watch.Items.Take(2), i => Assert.True(i.IsBad));
        Assert.Contains("3 need attention", watch.Overview);

        // Kept on disk, and one server can be checked or removed on its own.
        Assert.Equal(4, new ServerList(screen.Environment.DataDirectory).Watched.Count(s => s.Checked is not null));
        await watch.CheckOneCommand.ExecuteAsync(watch.Items[^1]);
        Assert.Equal(5, screen.Asked.Count);

        watch.OpenCommand.Execute(watch.Items[^2]);
        Assert.Equal(new TlsTarget("soon.example", 8443), Assert.Single(screen.OpenedInChecker));

        watch.RemoveCommand.Execute(watch.Items[0]);
        Assert.Equal(3, watch.Items.Count);
        Assert.Equal(3, new ServerList(screen.Environment.DataDirectory).Watched.Count);
    }

    [Fact]
    public void The_sidebar_groups_the_screens_under_headings()
    {
        using var environment = new TestEnvironment();
        var items = environment.Main.SidebarItems;

        Assert.Equal(["Create", "Convert and store", "Check", "Toolkit"], items.OfType<SidebarHeader>().Select(h => h.Title));
        Assert.Equal(environment.Main.Pages, items.OfType<PageViewModel>());
        Assert.IsType<HomeViewModel>(items[0]);

        var home = environment.Page<HomeViewModel>();
        Assert.Equal(["Create", "Convert and store", "Check"], home.Groups.Select(g => g.Title));
        Assert.Equal(home.Tasks, home.Groups.SelectMany(g => g.Pages));
        Assert.Contains(home.Groups[2].Pages, p => p is WatchViewModel);

        // Opening a watched server lands on Check a server with the boxes filled in.
        environment.Services.Servers.Watch(new TlsTarget("mail.example.com", 587));
        environment.Services.Servers.Save();
        var watch = environment.Open<WatchViewModel>();
        watch.OpenCommand.Execute(Assert.Single(watch.Items));
        var checker = Assert.IsType<CheckerViewModel>(environment.Main.CurrentPage);
        Assert.Equal(("mail.example.com", "587"), (checker.Address, checker.Port));
    }
}
