using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Checker;
using SimpleSSLToolkit.Core.Library;

namespace SimpleSSLToolkit.App.ViewModels;

public sealed record ServiceOption(ServiceKind Kind, string Label);

/// <summary>A server checked before, offered for checking again.</summary>
public sealed record RecentOption(SavedServer Server)
{
    public string Label => Server.Label;
}

/// <summary>One line of a list that is coloured by how good or bad it is.</summary>
public sealed record CheckLine(Severity Severity, string Title, string Detail)
{
    public bool IsBad => Severity == Severity.Bad;
    public bool IsWarning => Severity == Severity.Warning;
    public bool IsInfo => Severity == Severity.Info;
    public bool IsGood => Severity == Severity.Good;
    public bool HasDetail => Detail.Length > 0;

    public string Mark => TlsReportText.Mark(Severity);
}

public sealed record CipherGroup(string Protocol, IReadOnlyList<CheckLine> Suites);

public sealed record ChainLine(string Number, string Name, string Detail);

public sealed record FactLine(string Label, string Value);

/// <summary>Runs a check. Replaced in tests.</summary>
public delegate Task<TlsReport> ServerCheck(TlsTarget target, TlsScanOptions options, IProgress<string> progress, CancellationToken cancel);

/// <summary>Connects to a server, looks at its certificate and TLS settings, and grades what it finds.</summary>
public partial class CheckerViewModel(
    ToolkitServices services, IInteraction interaction, Func<string, byte[], Task>? openInConvert = null, ServerCheck? check = null)
    : PageViewModel("screen.checker")
{
    private readonly ServerCheck _check = check ?? ((target, options, progress, cancel) => TlsScanner.ScanAsync(target, options, progress, cancel));
    private CancellationTokenSource? _running;
    private TlsReport? _report;
    private StoredCertificate? _expected;

    public IReadOnlyList<ServiceOption> ServiceOptions { get; } =
    [
        new(ServiceKind.Auto, "Work it out from the port"),
        new(ServiceKind.Direct, "TLS from the start (HTTPS, LDAPS, IMAPS, SMTPS and most others)"),
        new(ServiceKind.Smtp, StartTls.Describe(ServiceKind.Smtp)),
        new(ServiceKind.Imap, StartTls.Describe(ServiceKind.Imap)),
        new(ServiceKind.Pop3, StartTls.Describe(ServiceKind.Pop3)),
        new(ServiceKind.Ftp, StartTls.Describe(ServiceKind.Ftp)),
        new(ServiceKind.Ldap, StartTls.Describe(ServiceKind.Ldap)),
        new(ServiceKind.Postgres, StartTls.Describe(ServiceKind.Postgres)),
        new(ServiceKind.Rdp, StartTls.Describe(ServiceKind.Rdp)),
        new(ServiceKind.Veeam, StartTls.Describe(ServiceKind.Veeam)),
    ];

    public ObservableCollection<RecentOption> Recent { get; } = [];
    public ObservableCollection<CheckLine> Findings { get; } = [];
    public ObservableCollection<CheckLine> Protocols { get; } = [];
    public ObservableCollection<CheckLine> Addresses { get; } = [];
    public ObservableCollection<CipherGroup> CipherGroups { get; } = [];
    public ObservableCollection<ChainLine> Chain { get; } = [];
    public ObservableCollection<FactLine> Facts { get; } = [];

    [ObservableProperty]
    public partial string Address { get; set; } = "";

    [ObservableProperty]
    public partial string Port { get; set; } = "443";

    [ObservableProperty]
    public partial ServiceOption SelectedService { get; set; } = null!;

    [ObservableProperty]
    public partial string ServerName { get; set; } = "";

    [ObservableProperty]
    public partial bool ListAllCiphers { get; set; }

    /// <summary>Count certificates kept in My certificates as trusted, so servers using the user's own authority are not all graded T.</summary>
    [ObservableProperty]
    public partial bool TrustOwn { get; set; } = true;

    [ObservableProperty]
    public partial RecentOption? SelectedRecent { get; set; }

    [ObservableProperty]
    public partial bool HasRecent { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(CanCheck))]
    public partial bool IsBusy { get; set; }

    [ObservableProperty]
    public partial string Progress { get; set; } = "";

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasError))]
    public partial string? ErrorMessage { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasStatus))]
    public partial string? StatusMessage { get; set; }

    [ObservableProperty]
    public partial bool HasResult { get; set; }

    [ObservableProperty]
    public partial string Grade { get; set; } = "";

    [ObservableProperty]
    public partial string GradeMeaning { get; set; } = "";

    [ObservableProperty]
    public partial string ServerLine { get; set; } = "";

    [ObservableProperty]
    public partial bool GradeIsGood { get; set; }

    [ObservableProperty]
    public partial bool GradeIsMiddling { get; set; }

    [ObservableProperty]
    public partial bool GradeIsBad { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasCertificate))]
    public partial CertificateHeadline? Headline { get; set; }

    [ObservableProperty]
    public partial bool HasCiphers { get; set; }

    [ObservableProperty]
    public partial string CiphersTitle { get; set; } = "";

    [ObservableProperty]
    public partial bool HasAddresses { get; set; }

    [ObservableProperty]
    public partial string AddressesTitle { get; set; } = "";

    /// <summary>The server is not on the watch list yet, so it can be added.</summary>
    [ObservableProperty]
    public partial bool CanWatch { get; set; }

    /// <summary>The authority has not been asked about revocation for this result yet.</summary>
    [ObservableProperty]
    public partial bool CanAskRevocation { get; set; }

    [ObservableProperty]
    public partial bool IsAskingRevocation { get; set; }

    /// <summary>"Looking for …", while a certificate from My certificates is being looked for.</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasExpected))]
    public partial string? ExpectedText { get; set; }

    /// <summary>Whether the server presents the certificate being looked for.</summary>
    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasComparison))]
    public partial CheckLine? Comparison { get; set; }

    public bool CanCheck => !IsBusy;
    public bool HasError => ErrorMessage is not null;
    public bool HasStatus => StatusMessage is not null;
    public bool HasCertificate => Headline is not null;
    public bool CanOpenInConvert => openInConvert is not null;
    public bool HasExpected => ExpectedText is not null;
    public bool HasComparison => Comparison is not null;

    public override void OnShown()
    {
        SelectedService ??= ServiceOptions[0];
        if (!IsBusy)
            services.Servers.Reload();
        LoadRecent();
        CanWatch = HasResult && _report is { Failure: null } && services.Servers.FindWatched(_report.Target) is null;
    }

    private void LoadRecent()
    {
        Recent.Clear();
        foreach (var server in services.Servers.Recent)
            Recent.Add(new RecentOption(server));
        HasRecent = Recent.Count > 0;
    }

    /// <summary>Puts a server into the boxes, ready to check.</summary>
    public void Prefill(TlsTarget target)
    {
        Address = target.Host;
        Port = target.Port.ToString(CultureInfo.InvariantCulture);
        SelectedService = ServiceOptions.FirstOrDefault(o => o.Kind == target.Service) ?? ServiceOptions[0];
        ServerName = target.ServerName ?? "";
        ErrorMessage = null;
        StatusMessage = null;
    }

    partial void OnSelectedRecentChanged(RecentOption? value)
    {
        if (value is null)
            return;

        Prefill(value.Server.Target);
        // Back to "nothing chosen", so the same server can be picked again later.
        SelectedRecent = null;
    }

    // ---- Looking for one certificate from My certificates ---------------------------

    /// <summary>
    /// Sets the screen up to find out whether a server is serving this certificate.
    /// Nothing is checked until the user presses the button.
    /// </summary>
    public void Expect(StoredCertificate certificate)
    {
        Clear();
        _expected = certificate;
        ExpectedText = $"Looking for \"{certificate.Name}\" from My certificates, valid until {certificate.NotAfter.ToLocalTime():d MMMM yyyy}. " +
                       "Enter the server it should be on and press Check server.";

        // The certificate's first real name is the likeliest place to find it. "*.example.com" names no server.
        var name = new[] { certificate.Name }.Concat(certificate.Names)
            .FirstOrDefault(n => !n.Contains('*') && TlsAddress.TryParse(n, out _, out var port) && port is null);
        Prefill(new TlsTarget(name ?? "", 443));
    }

    [RelayCommand]
    private void StopComparing()
    {
        _expected = null;
        ExpectedText = null;
        Comparison = null;
    }

    private void Compare(TlsReport report)
    {
        Comparison = null;
        if (_expected is not { } expected || report.Certificate is not { } certificate)
            return;

        var served = Convert.ToHexString(SHA256.HashData(certificate.Leaf.RawData));
        var wanted = new string([.. expected.Sha256Fingerprint.Where(Uri.IsHexDigit)]);
        if (served.Equals(wanted, StringComparison.OrdinalIgnoreCase))
        {
            var elsewhere = report.Addresses.Count(a => a is { Checked: false, Reached: true, SameCertificate: false });
            Comparison = elsewhere == 0
                ? new CheckLine(Severity.Good, "This server is using your certificate",
                    $"It presents exactly the certificate \"{expected.Name}\" kept in My certificates, valid until {expected.NotAfter.ToLocalTime():d MMMM yyyy}.")
                : new CheckLine(Severity.Warning, "This address is using your certificate, but not every address is",
                    $"{report.Address} presents the certificate \"{expected.Name}\" kept in My certificates, but {elsewhere} of the other addresses the name leads to " +
                    $"{(elsewhere == 1 ? "presents" : "present")} a different one. See \"Addresses\" below for which.");
            return;
        }

        var leaf = certificate.Leaf;
        var stored = expected.NotAfter.ToLocalTime();
        var live = new DateTimeOffset(leaf.NotAfter.ToUniversalTime()).ToLocalTime();
        var which = live < stored ? "an older certificate" : live > stored ? "a newer certificate" : "a different certificate";
        Comparison = new CheckLine(Severity.Bad, "This server is not using your certificate",
            $"It presents {which}: \"{CertificateInfo.DisplayName(leaf.SubjectName)}\", issued by {CertificateInfo.DisplayName(leaf.IssuerName)}, " +
            $"valid until {live:d MMMM yyyy}, serial number {leaf.SerialNumber}. The one in My certificates is valid until {stored:d MMMM yyyy}, " +
            $"serial number {expected.SerialNumber}. Either it has not been installed here yet, the service has not been restarted since, " +
            "or this name leads to a different server than the one it was installed on.");
    }

    // ---- The check ------------------------------------------------------------------

    [RelayCommand]
    private async Task CheckAsync()
    {
        if (IsBusy)
            return;

        ErrorMessage = null;
        StatusMessage = null;
        SelectedService ??= ServiceOptions[0];

        if (!TlsAddress.TryParse(Address, out var host, out var typedPort))
        {
            ErrorMessage = string.IsNullOrWhiteSpace(Address)
                ? "Enter the name or IP address of the server to check, for example www.example.com."
                : "That does not look like a server name or IP address. Enter something like www.example.com, 192.0.2.10 or mail.example.com:587.";
            return;
        }

        // A pasted "name:port" or web address fills in the port box as well.
        if (typedPort is { } fromAddress)
            Port = fromAddress.ToString(CultureInfo.InvariantCulture);
        Address = host;

        if (!int.TryParse(Port.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port is < 1 or > 65535)
        {
            ErrorMessage = "Enter the port as a number from 1 to 65535. Websites use 443.";
            return;
        }

        string? serverName = null;
        if (!string.IsNullOrWhiteSpace(ServerName))
        {
            if (!TlsAddress.TryParse(ServerName, out var name, out _) || System.Net.IPAddress.TryParse(name, out _))
            {
                ErrorMessage = "\"Server name\" has to be a name such as www.example.com. Leave it empty to use the address above.";
                return;
            }

            serverName = name;
            ServerName = name;
        }

        await RunAsync(new TlsTarget(host, port, SelectedService.Kind, serverName));
    }

    /// <summary>Runs the last check once more, whatever the boxes say now.</summary>
    [RelayCommand]
    private async Task CheckAgainAsync()
    {
        if (IsBusy || _report is not { } last)
            return;

        var target = last.Target;
        Prefill(target);
        await RunAsync(target);
    }

    private async Task RunAsync(TlsTarget target)
    {
        X509Certificate2Collection? own = null;
        try
        {
            own = TrustOwn ? services.OwnRoots() : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // My certificates could not be read: the check goes ahead on this computer's own trust.
        }

        var options = new TlsScanOptions { ListAllCiphers = ListAllCiphers, TrustedRoots = services.TrustedRoots, ExtraRoots = own };

        Clear();
        IsBusy = true;
        Progress = "Starting…";
        _running = new CancellationTokenSource();

        // Progress messages can arrive late, on another thread; none may land after the result is shown.
        var gate = new object();
        var finished = false;
        var progress = new Progress<string>(message =>
        {
            lock (gate)
            {
                if (!finished)
                    Progress = message;
            }
        });

        try
        {
            var cancel = _running.Token;
            var report = await Task.Run(() => _check(target, options, progress, cancel), cancel);
            lock (gate)
                finished = true;
            _report = report;
            Show(report);
            Remember(report);
        }
        catch (OperationCanceledException)
        {
            lock (gate)
                finished = true;
            StatusMessage = "The check was stopped.";
        }
        catch (Exception e)
        {
            // Whatever a strange server manages to provoke, it must not take the program down.
            lock (gate)
                finished = true;
            ErrorMessage = $"The check could not be completed: {e.Message}";
        }
        finally
        {
            lock (gate)
                finished = true;
            Progress = "";
            IsBusy = false;
            _running.Dispose();
            _running = null;
            foreach (var one in own ?? [])
                one.Dispose();
        }
    }

    [RelayCommand]
    private void Stop() => _running?.Cancel();

    /// <summary>Notes the server as checked lately and, when it is being watched, what was found.</summary>
    private void Remember(TlsReport report)
    {
        try
        {
            // A name that led nowhere is most likely a slip of the keyboard, not a server to offer again.
            if (report.Failure is null)
                services.Servers.Remember(report.Target);
            services.Servers.FindWatched(report.Target)?.Record(report);
            services.Servers.Save();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // The list is a convenience; the result on screen does not depend on it.
        }

        LoadRecent();
    }

    private void Clear()
    {
        ClearLists();
        _report?.Dispose();
        _report = null;
    }

    private void ClearLists()
    {
        HasResult = false;
        Headline = null;
        Comparison = null;
        CanWatch = false;
        CanAskRevocation = false;
        HasAddresses = false;
        Findings.Clear();
        Protocols.Clear();
        Addresses.Clear();
        CipherGroups.Clear();
        Chain.Clear();
        Facts.Clear();
    }

    private void Show(TlsReport report)
    {
        ClearLists();
        if (report.Failure is { } failure)
        {
            ErrorMessage = failure;
            return;
        }

        Grade = report.Grade;
        GradeMeaning = TlsReportText.GradeMeaning(report);
        GradeIsGood = report.Grade is "A+" or "A";
        GradeIsMiddling = report.Grade is "B" or "C";
        GradeIsBad = !GradeIsGood && !GradeIsMiddling;
        ServerLine = $"{TlsReportText.ServerLine(report)}. {StartTls.Describe(report.Service)}.";

        foreach (var finding in report.Findings)
            Findings.Add(new CheckLine(finding.Severity, finding.Title, finding.Detail));

        foreach (var protocol in report.Protocols)
        {
            Protocols.Add(new CheckLine(
                TlsReportText.ProtocolSeverity(protocol),
                $"{protocol.Name}: {TlsReportText.ProtocolStatus(protocol).ToLowerInvariant()}",
                TlsReportText.ProtocolDetail(protocol)));
        }

        foreach (var (severity, address, detail) in TlsReportText.AddressLines(report))
            Addresses.Add(new CheckLine(severity, address, detail));
        HasAddresses = Addresses.Count > 0;
        AddressesTitle = $"Addresses {report.Target.Host} leads to";

        static CheckLine Suite(CipherSuite suite, string? protocol = null) => new(
            suite.Strength switch
            {
                CipherStrength.Insecure => Severity.Bad,
                CipherStrength.Weak => Severity.Warning,
                CipherStrength.Dated => Severity.Info,
                _ => Severity.Good,
            },
            suite.Name,
            new StringBuilder(char.ToUpperInvariant(suite.StrengthText[0]) + suite.StrengthText[1..])
                .Append(suite.ForwardSecrecy ? "" : ", no forward secrecy")
                .Append(protocol is null ? "" : $", accepted over {protocol}")
                .Append('.').ToString());

        if (report.AllCiphers.Count > 0)
        {
            CiphersTitle = "Cipher suites accepted, in the server's order of choice";
            foreach (var (protocol, suites) in report.AllCiphers)
                CipherGroups.Add(new CipherGroup(protocol, [.. suites.Select(s => Suite(s))]));
        }
        else
        {
            CiphersTitle = "Weak cipher suites accepted";
            var weak = report.InsecureAccepted.Concat(report.WeakAccepted).GroupBy(w => w.Protocol);
            foreach (var group in weak)
                CipherGroups.Add(new CipherGroup(group.Key, [.. group.Select(w => Suite(w.Suite))]));
        }

        HasCiphers = CipherGroups.Count > 0;

        if (report.Certificate is { } certificate)
        {
            Headline = CertificateHeadline.From(certificate.Leaf, DateTimeOffset.UtcNow);
            var number = 1;
            foreach (var (name, detail) in TlsReportText.ChainAsSent(certificate))
                Chain.Add(new ChainLine((number++).ToString(CultureInfo.InvariantCulture), name, detail));
        }

        foreach (var (label, value) in TlsReportText.Details(report))
            Facts.Add(new FactLine(label, value));

        Compare(report);
        CanWatch = services.Servers.FindWatched(report.Target) is null;
        CanAskRevocation = report.Certificate is not null && report.Revocation is null;
        HasResult = true;
    }

    // ---- What can be done with a result ---------------------------------------------

    /// <summary>Asks the certificate's authority whether it has been revoked, and folds the answer into the result.</summary>
    [RelayCommand]
    private async Task AskRevocationAsync()
    {
        if (_report is not { Certificate: { } certificate } report || IsAskingRevocation || IsBusy)
            return;

        IsAskingRevocation = true;
        StatusMessage = null;
        try
        {
            var answer = await services.CheckRevocation(certificate.Leaf, certificate.Sent, CancellationToken.None);
            if (!ReferenceEquals(report, _report))
                return; // Another check has replaced this result meanwhile.

            report.Revocation = answer;
            TlsGrader.Grade(report);
            Show(report);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            ErrorMessage = $"The authority could not be asked: {e.Message}";
        }
        finally
        {
            IsAskingRevocation = false;
        }
    }

    [RelayCommand]
    private void Watch()
    {
        if (_report is not { Failure: null } report)
            return;

        try
        {
            services.Servers.Watch(report.Target).Record(report);
            services.Servers.Save();
            CanWatch = false;
            StatusMessage = $"{report.Target.Host} is now on the watch list.";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            ErrorMessage = $"The watch list could not be saved: {e.Message}";
        }
    }

    [RelayCommand]
    private async Task CopyReportAsync()
    {
        if (_report is null)
            return;

        await interaction.CopyTextAsync(TlsReportText.Write(_report));
        StatusMessage = "The report was copied.";
    }

    [RelayCommand]
    private async Task SaveReportAsync()
    {
        if (_report is null)
            return;

        var name = FileNames.For($"{_report.Target.Host}-port-{_report.Target.Port.ToString(CultureInfo.InvariantCulture)}-check", "txt");
        if (await interaction.SaveTextFileAsync("Save the report", name, TlsReportText.Write(_report)))
            StatusMessage = "The report was saved.";
    }

    [RelayCommand]
    private async Task OpenInConvertAsync()
    {
        if (_report?.Certificate is { } certificate && openInConvert is not null)
            await openInConvert(FileNames.For(_report.Target.CheckedName, "pem"), Encoding.ASCII.GetBytes(TlsReportText.Pem(certificate)));
    }
}
