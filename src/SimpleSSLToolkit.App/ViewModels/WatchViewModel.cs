using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.Core.Checker;

namespace SimpleSSLToolkit.App.ViewModels;

/// <summary>One watched server and how it stood when last looked at.</summary>
public sealed class WatchItemViewModel
{
    public WatchItemViewModel(SavedServer server, DateTimeOffset now)
    {
        Server = server;
        Status = WatchStatus.Of(server, now);
        Mark = TlsReportText.Mark(Status.Severity);

        var parts = new List<string>();
        if (server.CertificateName is { } name)
            parts.Add($"Certificate: {name}.");
        if (server.Checked is { } looked)
            parts.Add($"Last looked at {looked.ToLocalTime():d MMMM yyyy HH:mm}.");
        if (server.Grade is { Length: > 0 } grade && server.GradedAt is { } graded)
            parts.Add($"Grade {grade} when fully checked on {graded.ToLocalTime():d MMMM yyyy}.");
        Footnote = string.Join(" ", parts);
    }

    public SavedServer Server { get; }
    public WatchStatus Status { get; }
    public string Label => Server.Label;
    public string Summary => Status.Summary;
    public string Mark { get; }
    public string Footnote { get; }
    public bool HasFootnote => Footnote.Length > 0;
    public bool IsBad => Status.Severity == Severity.Bad;
    public bool IsWarning => Status.Severity == Severity.Warning;
    public bool IsInfo => Status.Severity == Severity.Info;
    public bool IsGood => Status.Severity == Severity.Good;
}

/// <summary>A list of servers whose certificates are looked at together, soonest to expire first.</summary>
public partial class WatchViewModel(
    ToolkitServices services, ServerCheck? check = null, Action<TlsTarget>? openInChecker = null, TimeProvider? clock = null)
    : PageViewModel("screen.watch")
{
    private readonly ServerCheck _check = check ?? ((target, options, progress, cancel) => TlsScanner.ScanAsync(target, options, progress, cancel));
    private readonly TimeProvider _clock = clock ?? TimeProvider.System;
    private CancellationTokenSource? _running;

    public ObservableCollection<WatchItemViewModel> Items { get; } = [];

    [ObservableProperty]
    public partial string Address { get; set; } = "";

    [ObservableProperty]
    public partial string Port { get; set; } = "443";

    [ObservableProperty]
    public partial bool IsEmpty { get; set; } = true;

    [ObservableProperty, NotifyPropertyChangedFor(nameof(IsIdle))]
    public partial bool IsBusy { get; set; }

    [ObservableProperty]
    public partial string Progress { get; set; } = "";

    [ObservableProperty]
    public partial string Overview { get; set; } = "";

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasError))]
    public partial string? ErrorMessage { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasStatus))]
    public partial string? StatusMessage { get; set; }

    public bool IsIdle => !IsBusy;
    public bool HasError => ErrorMessage is not null;
    public bool HasStatus => StatusMessage is not null;
    public bool CanOpenInChecker => openInChecker is not null;

    public override void OnShown()
    {
        ErrorMessage = null;
        StatusMessage = null;
        if (!IsBusy)
            services.Servers.Reload();
        Reload();
    }

    /// <summary>Whatever needs attention first, then the soonest to expire.</summary>
    private void Reload()
    {
        var now = _clock.GetUtcNow();
        Items.Clear();
        foreach (var item in services.Servers.Watched.Select(s => new WatchItemViewModel(s, now))
                     .OrderByDescending(i => i.Status.Severity is Severity.Bad or Severity.Warning ? i.Status.Severity : Severity.Good)
                     .ThenBy(i => i.Status.DaysLeft ?? int.MaxValue)
                     .ThenBy(i => i.Label, StringComparer.CurrentCultureIgnoreCase))
            Items.Add(item);

        IsEmpty = Items.Count == 0;
        var attention = Items.Count(i => i.IsBad || i.IsWarning);
        var unchecked_ = Items.Count(i => i.Server.Checked is null);
        Overview = Items.Count == 0 ? ""
            : $"{Items.Count} {(Items.Count == 1 ? "server" : "servers")}. "
              + (attention == 0 ? "Nothing needs attention" : attention == 1 ? "1 needs attention" : $"{attention} need attention")
              + (unchecked_ == 0 ? "." : unchecked_ == 1 ? "; 1 has not been checked yet." : $"; {unchecked_} have not been checked yet.");
    }

    private bool Save()
    {
        try
        {
            services.Servers.Save();
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            ErrorMessage = $"The watch list could not be saved: {e.Message}";
            return false;
        }
    }

    [RelayCommand]
    private void Add()
    {
        ErrorMessage = null;
        StatusMessage = null;
        if (!TlsAddress.TryParse(Address, out var host, out var typedPort))
        {
            ErrorMessage = string.IsNullOrWhiteSpace(Address)
                ? "Enter the name or IP address of the server to watch, for example www.example.com."
                : "That does not look like a server name or IP address. Enter something like www.example.com or mail.example.com:587.";
            return;
        }

        var portText = typedPort?.ToString(CultureInfo.InvariantCulture) ?? Port.Trim();
        if (!int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port is < 1 or > 65535)
        {
            ErrorMessage = "Enter the port as a number from 1 to 65535. Websites use 443.";
            return;
        }

        var target = new TlsTarget(host, port);
        if (services.Servers.FindWatched(target) is not null)
        {
            ErrorMessage = $"{host} on port {port} is already on the list.";
            return;
        }

        services.Servers.Watch(target);
        if (!Save())
            return;

        Address = "";
        Port = "443";
        Reload();
        StatusMessage = $"{host} was added. Press \"Check all now\" to look at its certificate.";
    }

    [RelayCommand]
    private void Remove(WatchItemViewModel? item)
    {
        if (item is null || IsBusy)
            return;

        ErrorMessage = null;
        services.Servers.Unwatch(item.Server);
        if (Save())
            StatusMessage = $"{item.Server.Host} was taken off the list.";
        Reload();
    }

    /// <summary>Opens the server in Check a server, for the full check with a grade.</summary>
    [RelayCommand]
    private void Open(WatchItemViewModel? item)
    {
        if (item is not null)
            openInChecker?.Invoke(item.Server.Target);
    }

    [RelayCommand]
    private Task CheckOneAsync(WatchItemViewModel? item) => item is null ? Task.CompletedTask : LookAsync([item.Server]);

    [RelayCommand]
    private Task CheckAllAsync() => LookAsync([.. services.Servers.Watched]);

    [RelayCommand]
    private void Stop() => _running?.Cancel();

    /// <summary>Reads each server's certificate, one server after another. Only the certificate: no grade.</summary>
    private async Task LookAsync(IReadOnlyList<SavedServer> servers)
    {
        if (IsBusy || servers.Count == 0)
            return;

        ErrorMessage = null;
        StatusMessage = null;
        IsBusy = true;
        _running = new CancellationTokenSource();
        X509Certificate2Collection? own = null;
        var done = 0;
        try
        {
            try
            {
                own = services.OwnRoots();
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // My certificates could not be read: go by this computer's own trust.
            }

            var cancel = _running.Token;
            var options = new TlsScanOptions { CertificateOnly = true, TrustedRoots = services.TrustedRoots, ExtraRoots = own };
            foreach (var server in servers)
            {
                Progress = servers.Count == 1 ? $"Checking {server.Host}…" : $"Checking {done + 1} of {servers.Count}: {server.Host}…";
                using var report = await Task.Run(() => _check(server.Target, options, new Progress<string>(), cancel), cancel);
                server.Record(report);
                done++;
                Reload();
            }

            StatusMessage = done == 1 ? "1 server was checked." : $"{done} servers were checked.";
        }
        catch (OperationCanceledException)
        {
            StatusMessage = $"Stopped after {done} of {servers.Count}.";
        }
        catch (Exception e)
        {
            ErrorMessage = $"The check could not be completed: {e.Message}";
        }
        finally
        {
            foreach (var one in own ?? [])
                one.Dispose();
            _running.Dispose();
            _running = null;
            Progress = "";
            IsBusy = false;
            Save();
            Reload();
        }
    }
}
