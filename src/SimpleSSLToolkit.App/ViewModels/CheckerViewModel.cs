using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.Core.Checker;

namespace SimpleSSLToolkit.App.ViewModels;

public sealed record ServiceOption(ServiceKind Kind, string Label);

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
    ];

    public ObservableCollection<CheckLine> Findings { get; } = [];
    public ObservableCollection<CheckLine> Protocols { get; } = [];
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

    public bool CanCheck => !IsBusy;
    public bool HasError => ErrorMessage is not null;
    public bool HasStatus => StatusMessage is not null;
    public bool HasCertificate => Headline is not null;
    public bool CanOpenInConvert => openInConvert is not null;

    public override void OnShown() => SelectedService ??= ServiceOptions[0];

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

        var target = new TlsTarget(host, port, SelectedService.Kind, serverName);
        var options = new TlsScanOptions { ListAllCiphers = ListAllCiphers, TrustedRoots = services.TrustedRoots };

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
            Show(report);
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
        }
    }

    [RelayCommand]
    private void Stop() => _running?.Cancel();

    private void Clear()
    {
        HasResult = false;
        Headline = null;
        Findings.Clear();
        Protocols.Clear();
        CipherGroups.Clear();
        Chain.Clear();
        Facts.Clear();
        _report?.Dispose();
        _report = null;
    }

    private void Show(TlsReport report)
    {
        _report = report;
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

        HasResult = true;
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
