using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SimpleSSLToolkit.Core.Formats;

namespace SimpleSSLToolkit.Core.Checker;

public sealed class TlsScanOptions
{
    /// <summary>Work out every cipher suite the server accepts, not just the weak ones. Takes many more connections.</summary>
    public bool ListAllCiphers { get; init; }

    /// <summary>How long any one connection may take.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Trust only these roots instead of the system's.</summary>
    public X509Certificate2Collection? CustomRoots { get; init; }

    /// <summary>
    /// Certificates the user vouches for (the authorities and self-signed certificates kept in
    /// My certificates), accepted as trusted when this computer's own roots do not lead to trust.
    /// </summary>
    public X509Certificate2Collection? ExtraRoots { get; init; }

    /// <summary>Look at the certificate and nothing else: two connections at most, and no grade.</summary>
    public bool CertificateOnly { get; init; }

    /// <summary>Also ask the authority whether the certificate has been revoked. Goes online beyond the server itself.</summary>
    public bool CheckRevocation { get; init; }

    /// <summary>Stands in for the revocation check in tests.</summary>
    public Func<X509Certificate2, IReadOnlyList<X509Certificate2>, CancellationToken, Task<RevocationResult>>? Revocation { get; init; }

    /// <summary>Looks a name up. Replaced in tests, which need a name with several addresses.</summary>
    public Func<string, CancellationToken, Task<IPAddress[]>>? Resolver { get; init; }

    /// <summary>When a name leads to several addresses, how many of them to look at.</summary>
    public int MaxAddresses { get; init; } = 8;

    public ITrustedRoots? TrustedRoots { get; init; }
    public TimeProvider? Clock { get; init; }
}

/// <summary>
/// Checks one server: which protocol versions and ciphers it accepts, what
/// certificate and chain it sends, and how an ordinary connection turns out.
/// Every question is asked on a connection of its own, one after another.
/// </summary>
public sealed class TlsScanner
{
    private const ushort Ssl2 = 0x0002;
    private const int MaxListedPerProbe = 8;
    private const int ConnectAttempts = 4;

    /// <summary>Everything older than TLS 1.3, best first, so that what a server picks shows its own preference or its limits.</summary>
    private static readonly IReadOnlyList<CipherSuite> BestFirst =
    [
        .. CipherSuites.Older
            .OrderByDescending(c => c.Strength >= CipherStrength.Dated)
            .ThenByDescending(c => c.ForwardSecrecy)
            .ThenByDescending(c => c.Strength)
            .ThenByDescending(c => c.UsesEcdhe),
    ];

    private readonly TlsTarget _target;
    private readonly TlsScanOptions _options;
    private readonly IProgress<string>? _progress;
    private readonly string? _serverName;
    private ServiceKind _service;
    private IPAddress[] _addresses = [];
    private IPAddress? _address;
    private (ushort Version, ushort Cipher)? _agreed;

    private TlsScanner(TlsTarget target, TlsScanOptions options, IProgress<string>? progress)
    {
        _target = target;
        _options = options;
        _progress = progress;

        var name = target.CheckedName;
        if (IPAddress.TryParse(name, out _))
            _serverName = null;
        else
        {
            try
            {
                _serverName = new IdnMapping().GetAscii(name);
            }
            catch (ArgumentException)
            {
                _serverName = name;
            }
        }
    }

    public static async Task<TlsReport> ScanAsync(
        TlsTarget target, TlsScanOptions? options = null, IProgress<string>? progress = null, CancellationToken cancel = default)
    {
        options ??= new TlsScanOptions();
        var clock = options.Clock ?? TimeProvider.System;
        var report = new TlsReport { Target = target, CheckedAt = clock.GetUtcNow() };
        var watch = Stopwatch.StartNew();
        try
        {
            await new TlsScanner(target, options, progress).RunAsync(report, cancel).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            report.Dispose();
            throw;
        }

        report.Took = watch.Elapsed;
        TlsGrader.Grade(report);
        return report;
    }

    // ---- Connections -----------------------------------------------------------

    /// <summary>One question and its answer. <see cref="Reply"/> is null when the question could not be put.</summary>
    private sealed record Probe(ServerReply? Reply, string? Trouble)
    {
        public bool Accepted => Reply is { Accepted: true };
    }

    /// <summary>
    /// Opens a connection, trying again when nothing comes back: on a poor
    /// route a connection attempt can simply get lost, and one lost attempt
    /// must not change what the report says.
    /// </summary>
    private async Task<TcpClient> ConnectAsync(CancellationToken cancel)
    {
        if (_address is not { } address)
            return await FirstContactAsync(cancel).ConfigureAwait(false);

        SocketException? last = null;
        for (var attempt = 0; attempt < ConnectAttempts; attempt++)
        {
            // Short at first, so a lost attempt costs little; longer after, for servers that really are slow.
            var patience = TimeSpan.FromSeconds(Math.Min(_options.Timeout.TotalSeconds, 2 * (attempt + 1)));
            var (client, problem) = await TryConnectAsync(address, _target.Port, patience, cancel).ConfigureAwait(false);
            if (client is not null)
                return client;

            last = problem;
            if (IsFinal(problem))
                break;
        }

        throw last ?? new SocketException((int)SocketError.TimedOut);
    }

    /// <summary>Nothing is gained by trying again: the answer was a clear no.</summary>
    private static bool IsFinal(SocketException? problem) =>
        problem?.SocketErrorCode is SocketError.ConnectionRefused or SocketError.NetworkUnreachable or SocketError.HostUnreachable;

    /// <summary>One attempt at one address. Only stopping the whole check makes this throw.</summary>
    private static async Task<(TcpClient? Client, SocketException? Problem)> TryConnectAsync(
        IPAddress address, int port, TimeSpan patience, CancellationToken cancel)
    {
        var client = new TcpClient(address.AddressFamily) { NoDelay = true };
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        limit.CancelAfter(patience);
        try
        {
            await client.ConnectAsync(address, port, limit.Token).ConfigureAwait(false);
            return (client, null);
        }
        catch (SocketException e)
        {
            client.Dispose();
            return (null, e);
        }
        catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
        {
            client.Dispose();
            return (null, new SocketException((int)SocketError.TimedOut));
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    /// <summary>
    /// The very first connection. Every address the name leads to is tried at once and the first
    /// to answer is the one the rest of the check uses, so an address that is down costs no time.
    /// A server that is not there at all is given up on after two rounds, about seven seconds.
    /// </summary>
    private async Task<TcpClient> FirstContactAsync(CancellationToken cancel)
    {
        var addresses = _addresses.Take(Math.Max(1, _options.MaxAddresses)).ToList();
        SocketException? last = null;
        foreach (var seconds in (int[])[3, 4])
        {
            var patience = TimeSpan.FromSeconds(Math.Min(_options.Timeout.TotalSeconds, seconds));
            var attempts = addresses.ToDictionary(a => TryConnectAsync(a, _target.Port, patience, cancel));
            var allFinal = true;
            while (attempts.Count > 0)
            {
                var done = await Task.WhenAny(attempts.Keys).ConfigureAwait(false);
                var address = attempts[done];
                attempts.Remove(done);
                var (client, problem) = await done.ConfigureAwait(false);
                if (client is null)
                {
                    last = problem;
                    allFinal &= IsFinal(problem);
                    continue;
                }

                // The others are no longer wanted: close each as it finishes.
                foreach (var other in attempts.Keys)
                    _ = other.ContinueWith(static t => t.Result.Client?.Dispose(), TaskContinuationOptions.OnlyOnRanToCompletion);
                _address = address;
                return client;
            }

            if (allFinal)
                break;
        }

        throw last ?? new SocketException((int)SocketError.HostNotFound);
    }

    private async Task<Probe> AskAsync(byte[] hello, bool full, CancellationToken cancel, bool ssl2 = false)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        var sent = false;
        try
        {
            using var client = await ConnectAsync(cancel).ConfigureAwait(false);
            limit.CancelAfter(_options.Timeout);
            var stream = client.GetStream();
            await StartTls.PrepareAsync(stream, _service, limit.Token).ConfigureAwait(false);
            await stream.WriteAsync(hello, limit.Token).ConfigureAwait(false);
            sent = true;

            if (ssl2)
            {
                var yes = await TlsWire.ReadSsl2ReplyAsync(stream, limit.Token).ConfigureAwait(false);
                return new Probe(yes ? new ServerReply(true, Ssl2) : ServerReply.Refused("refused"), null);
            }

            return new Probe(await TlsWire.ReadReplyAsync(stream, full, limit.Token).ConfigureAwait(false), null);
        }
        catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
        {
            return new Probe(null, sent
                ? "The server did not answer in time."
                : "The service did not get as far as starting TLS in time.");
        }
        catch (ServiceException e)
        {
            return new Probe(null, e.Message);
        }
        catch (Exception e) when (e is IOException or SocketException)
        {
            if (sent)
                return new Probe(ServerReply.Refused("closed the connection"), null);

            var socket = e as SocketException ?? e.InnerException as SocketException;
            return new Probe(null, socket?.SocketErrorCode switch
            {
                SocketError.ConnectionRefused => $"{_target.Host} refused the connection on port {_target.Port}: nothing is listening there, or a firewall is rejecting it.",
                SocketError.TimedOut => $"No answer from {_target.Host} on port {_target.Port}. The address or port may be wrong, or a firewall is silently dropping the connection.",
                SocketError.NetworkUnreachable or SocketError.HostUnreachable => $"There is no route from this computer to {_target.Host}.",
                _ => $"Could not connect to {_target.Host} on port {_target.Port}: {e.Message}",
            });
        }
    }

    private Task<Probe> AskAsync(ushort version, IEnumerable<CipherSuite> suites, bool full, CancellationToken cancel) =>
        AskAsync(TlsWire.ClientHello(version, [.. suites.Select(s => s.Id)], _serverName), full, cancel);

    // ---- The check itself ------------------------------------------------------

    private async Task RunAsync(TlsReport report, CancellationToken cancel)
    {
        _service = _target.Service == ServiceKind.Auto ? StartTls.ForPort(_target.Port) : _target.Service;
        report.Service = _service;

        _progress?.Report($"Looking up {_target.Host}…");
        if (IPAddress.TryParse(_target.Host, out var literal))
            _addresses = [literal];
        else
        {
            try
            {
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancel);
                limit.CancelAfter(_options.Timeout);
                _addresses = await (_options.Resolver ?? Dns.GetHostAddressesAsync)(_target.Host, limit.Token).ConfigureAwait(false);
            }
            catch (Exception e) when (e is SocketException or ArgumentException || (e is OperationCanceledException && !cancel.IsCancellationRequested))
            {
                _addresses = [];
            }

            if (_addresses.Length == 0)
            {
                report.Failure = $"The name \"{_target.Host}\" could not be found. Check the spelling, and that this computer can reach the network it is on.";
                return;
            }
        }

        _addresses = [.. _addresses.Distinct()];

        // TLS 1.2 first: nearly everything speaks it, and this answer also carries the certificates.
        _progress?.Report("Asking for TLS 1.2…");
        var first = await AskAsync(TlsWire.Tls12, BestFirst, full: true, cancel).ConfigureAwait(false);
        report.Address = _address?.ToString() ?? _addresses[0].ToString();
        if (first.Reply is null)
        {
            report.Failure = first.Trouble;
            return;
        }

        ServerReply? details = null;
        report.Protocols.Add(Judge(TlsWire.Tls12, first, ref details));

        string NotTls() =>
            $"Something answers at {_target.Host} on port {_target.Port}, but not with TLS.{(first.Reply.Refusal is { } refusal ? $" It {refusal}." : "")} " +
            (_service == ServiceKind.Direct
                ? "If this service only starts TLS after being asked (mail, FTP, LDAP, PostgreSQL, Remote Desktop, a Veeam gateway), choose it under \"Service\"."
                : "Check that the service chosen under \"Service\" is what really runs on this port.");

        List<X509Certificate2>? seen;
        if (_options.CertificateOnly)
        {
            // The certificates usually came with that first answer. A server that only speaks TLS 1.3
            // keeps them encrypted, so there an ordinary connection has to fetch them.
            report.CertificateOnly = true;
            report.Protocols.Clear();
            seen = details?.Certificates is { Count: > 0 } ? null : await ConnectNormallyAsync(report, cancel).ConfigureAwait(false);
            if (details?.Certificates is not { Count: > 0 } && seen is not { Count: > 0 })
            {
                report.Failure = report.ClientProblem is { } why && first.Reply.Accepted
                    ? $"{_target.Host} answers with TLS on port {_target.Port}, but its certificate could not be read: {why}"
                    : NotTls();
                return;
            }
        }
        else
        {
            // One connection at a time from here on too: many at once look like an attack to some servers,
            // and mail servers in particular limit how many one address may open.
            _progress?.Report("Asking for TLS 1.3…");
            var newest = await AskAsync(TlsWire.Tls13, CipherSuites.Tls13, full: false, cancel).ConfigureAwait(false);
            ServerReply? ignored = null;
            report.Protocols.Insert(0, Judge(TlsWire.Tls13, newest, ref ignored));

            foreach (var version in (ushort[])[TlsWire.Tls11, TlsWire.Tls10, TlsWire.Ssl3])
            {
                _progress?.Report($"Asking for {TlsWire.VersionName(version)}…");
                var probe = await AskAsync(version, BestFirst, full: details is null, cancel).ConfigureAwait(false);
                report.Protocols.Add(Judge(version, probe, ref details));
            }

            _progress?.Report("Asking for SSL 2.0…");
            var oldest = await AskAsync(TlsWire.Ssl2ClientHello(), full: false, cancel, ssl2: true).ConfigureAwait(false);
            report.Protocols.Add(new ProtocolResult(Ssl2, "SSL 2.0", oldest.Reply?.Accepted, null, oldest.Trouble));

            if (!report.Protocols.Any(p => p.Supported == true))
            {
                report.Failure = NotTls();
                return;
            }

            _progress?.Report("Connecting the way an ordinary program would…");
            seen = await ConnectNormallyAsync(report, cancel).ConfigureAwait(false);

            // A real connection is the best evidence there is: it outranks a hand-written question the server would not answer.
            if (_agreed is { } agreed && report.Protocols.FindIndex(p => p.Id == agreed.Version) is >= 0 and var at && report.Protocols[at].Supported != true)
                report.Protocols[at] = report.Protocols[at] with { Supported = true, Preferred = CipherSuites.Get(agreed.Cipher), Note = null };

            var legacy = report.Protocols.Where(p => p.Supported == true && p.Id is >= TlsWire.Ssl3 and <= TlsWire.Tls12).Select(p => p.Id).ToList();
            if (details is not null)
            {
                report.DhBits = details.DhBits;
                report.Curve = details.Curve;
                report.Compression = details.Compression;
                report.SecureRenegotiation = details.SecureRenegotiation;
                report.StaplingOffered = details.StaplingAcknowledged;
            }

            if (_options.ListAllCiphers)
                await ListEverythingAsync(report, cancel).ConfigureAwait(false);
            else
                await FindWeakAsync(report, legacy, cancel).ConfigureAwait(false);

            if (legacy.Count > 0)
                await AskAboutKeyExchangeAsync(report, legacy[0], cancel).ConfigureAwait(false);
            else
                report.HasAead = true;
        }

        _progress?.Report("Checking the certificate…");
        var certificates = Load(details?.Certificates) ?? seen;
        if (certificates is not null && !ReferenceEquals(certificates, seen) && seen is not null)
        {
            foreach (var one in seen)
                one.Dispose();
        }

        if (certificates is { Count: > 0 })
        {
            report.Certificate = CertificateInspector.Assess(
                certificates[0], [.. certificates.Skip(1)], _target.CheckedName, _options.CustomRoots, _options.TrustedRoots, _options.Clock, _options.ExtraRoots);
        }

        if (_addresses.Length > 1 && report.Certificate is not null)
        {
            _progress?.Report($"Looking at the other addresses {_target.Host} leads to…");
            await LookAtOtherAddressesAsync(report, cancel).ConfigureAwait(false);
        }

        if (_options.CheckRevocation && report.Certificate is { } assessed)
        {
            _progress?.Report("Asking the authority whether the certificate has been revoked…");
            var ask = _options.Revocation ?? RevocationCheck.CheckAsync;
            report.Revocation = await ask(assessed.Leaf, assessed.Sent, cancel).ConfigureAwait(false);
        }
    }

    // ---- The other addresses -----------------------------------------------------

    /// <summary>
    /// A name can lead to several servers, and one of them is easily missed when a certificate
    /// is renewed. Each other address gets one ordinary connection, just to see its certificate.
    /// </summary>
    private async Task LookAtOtherAddressesAsync(TlsReport report, CancellationToken cancel)
    {
        var leaf = report.Certificate!.Leaf;
        report.Addresses.Add(new AddressResult
        {
            Address = _address!.ToString(),
            Checked = true,
            Reached = true,
            SameCertificate = true,
            CertificateName = Certificates.CertificateInfo.DisplayName(leaf.SubjectName),
            NotAfter = new DateTimeOffset(leaf.NotAfter.ToUniversalTime()),
            Expired = report.Certificate.Expired,
            NameMatches = report.Certificate.NameMatches,
        });

        var others = _addresses.Where(a => !a.Equals(_address)).Take(Math.Max(0, _options.MaxAddresses - 1)).ToList();
        // Different machines, so asking them all at once is no burden on any one of them.
        report.Addresses.AddRange(await Task.WhenAll(others.Select(a => LookAtAsync(a, leaf, cancel))).ConfigureAwait(false));
    }

    private async Task<AddressResult> LookAtAsync(IPAddress address, X509Certificate2 expected, CancellationToken cancel)
    {
        var patience = TimeSpan.FromSeconds(Math.Min(_options.Timeout.TotalSeconds, 5));
        var (client, problem) = await TryConnectAsync(address, _target.Port, patience, cancel).ConfigureAwait(false);
        if (client is null)
        {
            return new AddressResult
            {
                Address = address.ToString(),
                Problem = problem?.SocketErrorCode switch
                {
                    SocketError.ConnectionRefused => "It refused the connection.",
                    SocketError.NetworkUnreachable or SocketError.HostUnreachable or SocketError.AddressFamilyNotSupported =>
                        address.AddressFamily == AddressFamily.InterNetworkV6
                            ? "This computer cannot reach it: it has no IPv6 connection. That says nothing about the server."
                            : "This computer has no route to it.",
                    _ => "It did not answer.",
                },
            };
        }

        byte[]? raw = null;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        limit.CancelAfter(_options.Timeout);
        try
        {
            using var _ = client;
            var plain = client.GetStream();
            await StartTls.PrepareAsync(plain, _service, limit.Token).ConfigureAwait(false);
            await using var secure = new SslStream(plain, leaveInnerStreamOpen: false);
            await secure.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = _serverName ?? _target.Host,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                {
                    raw ??= certificate?.GetRawCertData();
                    return true;
                },
            }, limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
        {
        }
        catch (Exception e) when (e is AuthenticationException or IOException or SocketException or ServiceException or CryptographicException or System.ComponentModel.Win32Exception)
        {
        }

        if (raw is null)
            return new AddressResult { Address = address.ToString(), Problem = "It answered, but no TLS connection could be made to read its certificate." };

        using var found = X509CertificateLoader.LoadCertificate(raw);
        var now = (_options.Clock ?? TimeProvider.System).GetUtcNow();
        bool matches;
        try
        {
            matches = found.MatchesHostname(_target.CheckedName);
        }
        catch (Exception e) when (e is ArgumentException or CryptographicException)
        {
            matches = false;
        }

        return new AddressResult
        {
            Address = address.ToString(),
            Reached = true,
            SameCertificate = raw.AsSpan().SequenceEqual(expected.RawData),
            CertificateName = Certificates.CertificateInfo.DisplayName(found.SubjectName),
            NotAfter = new DateTimeOffset(found.NotAfter.ToUniversalTime()),
            Expired = now >= new DateTimeOffset(found.NotAfter.ToUniversalTime()),
            NameMatches = matches,
        };
    }

    /// <summary>A version counts as supported only when the server answers with exactly that version.</summary>
    private static ProtocolResult Judge(ushort version, Probe probe, ref ServerReply? details)
    {
        var name = TlsWire.VersionName(version);
        if (probe.Reply is not { } reply)
            return new ProtocolResult(version, name, null, null, probe.Trouble);
        if (!reply.Accepted)
            return new ProtocolResult(version, name, false, null, reply.Refusal);
        if (reply.Version != version)
            return new ProtocolResult(version, name, false, null, $"answered with {TlsWire.VersionName(reply.Version)} instead");

        if (version != TlsWire.Tls13 && details is null && reply.Certificates is not null)
            details = reply;
        return new ProtocolResult(version, name, true, CipherSuites.Get(reply.Cipher), null);
    }

    /// <summary>Offers only suites of one kind and notes each the server agrees to.</summary>
    private async Task<List<CipherSuite>> AcceptedAsync(ushort version, IEnumerable<CipherSuite> candidates, int limit, CancellationToken cancel)
    {
        var left = candidates.ToList();
        var accepted = new List<CipherSuite>();
        while (left.Count > 0 && accepted.Count < limit)
        {
            var probe = await AskAsync(version, left, full: false, cancel).ConfigureAwait(false);
            if (probe.Reply is not { Accepted: true } reply || reply.Version != version)
                break;

            var chosen = left.FirstOrDefault(c => c.Id == reply.Cipher);
            if (chosen is null)
                break;

            accepted.Add(chosen);
            left.Remove(chosen);
        }

        return accepted;
    }

    private async Task FindWeakAsync(TlsReport report, List<ushort> legacy, CancellationToken cancel)
    {
        foreach (var version in legacy)
        {
            var name = TlsWire.VersionName(version);
            _progress?.Report($"Offering only weak and insecure cipher suites over {name}…");
            var accepted = await AcceptedAsync(version, BestFirst.Where(c => c.Strength <= CipherStrength.Weak), MaxListedPerProbe, cancel).ConfigureAwait(false);
            report.InsecureAccepted.AddRange(accepted.Where(c => c.Strength == CipherStrength.Insecure).Select(c => (c, name)));
            report.WeakAccepted.AddRange(accepted.Where(c => c.Strength == CipherStrength.Weak).Select(c => (c, name)));
        }
    }

    private async Task ListEverythingAsync(TlsReport report, CancellationToken cancel)
    {
        foreach (var protocol in report.Protocols.Where(p => p.Supported == true && p.Id != Ssl2).ToList())
        {
            _progress?.Report($"Listing every cipher suite accepted over {protocol.Name}…");
            var candidates = protocol.Id == TlsWire.Tls13 ? CipherSuites.Tls13 : BestFirst;
            var accepted = await AcceptedAsync(protocol.Id, candidates, int.MaxValue, cancel).ConfigureAwait(false);
            report.AllCiphers[protocol.Name] = accepted;
            report.InsecureAccepted.AddRange(accepted.Where(c => c.Strength == CipherStrength.Insecure).Select(c => (c, protocol.Name)));
            report.WeakAccepted.AddRange(accepted.Where(c => c.Strength == CipherStrength.Weak).Select(c => (c, protocol.Name)));
        }
    }

    private async Task AskAboutKeyExchangeAsync(TlsReport report, ushort version, CancellationToken cancel)
    {
        var sound = BestFirst.Where(c => c.Strength >= CipherStrength.Dated).ToList();

        _progress?.Report("Checking forward secrecy and key exchange…");
        var plain = await AskAsync(version, sound.Where(c => !c.ForwardSecrecy), full: false, cancel).ConfigureAwait(false);
        if (plain.Reply is not null)
            report.AcceptsWithoutForwardSecrecy = plain.Accepted;

        if (report.Supports(TlsWire.Tls13))
            report.HasAead = true;
        else if (version != TlsWire.Tls12)
            report.HasAead = false;
        else if (report.AllCiphers.TryGetValue("TLS 1.2", out var listed))
            report.HasAead = listed.Any(c => c.Strength == CipherStrength.Strong);
        else
        {
            var modern = await AskAsync(version, sound.Where(c => c.Strength == CipherStrength.Strong), full: false, cancel).ConfigureAwait(false);
            if (modern.Reply is not null)
                report.HasAead = modern.Accepted;
        }

        if (report.DhBits is null)
        {
            var dhe = await AskAsync(version, BestFirst.Where(c => c.UsesDhe && c.Strength >= CipherStrength.Weak), full: true, cancel).ConfigureAwait(false);
            if (dhe.Reply is { Accepted: true, DhBits: { } bits })
                report.DhBits = bits;
        }
    }

    // ---- An ordinary connection --------------------------------------------------

    /// <summary>
    /// Connects with this computer's own TLS, as a browser or mail program
    /// would, to see what gets agreed and, for web servers, what they say about
    /// HTTPS. Returns the certificates seen, the server's own first.
    /// </summary>
    private async Task<List<X509Certificate2>?> ConnectNormallyAsync(TlsReport report, CancellationToken cancel)
    {
        List<X509Certificate2>? seen = null;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        try
        {
            using var client = await ConnectAsync(cancel).ConfigureAwait(false);
            limit.CancelAfter(_options.Timeout);
            var plain = client.GetStream();
            await StartTls.PrepareAsync(plain, _service, limit.Token).ConfigureAwait(false);

            await using var secure = new SslStream(plain, leaveInnerStreamOpen: false);
            await secure.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = _serverName ?? _target.Host,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                // The certificate is judged separately; here it only has to be collected.
                RemoteCertificateValidationCallback = (_, certificate, chain, _) =>
                {
                    if (certificate is not null && seen is null)
                    {
                        var raw = certificate.GetRawCertData();
                        seen = [X509CertificateLoader.LoadCertificate(raw)];
                        foreach (var extra in chain?.ChainPolicy.ExtraStore ?? [])
                        {
                            if (!extra.RawData.AsSpan().SequenceEqual(raw))
                                seen.Add(X509CertificateLoader.LoadCertificate(extra.RawData));
                        }
                    }

                    return true;
                },
            }, limit.Token).ConfigureAwait(false);

            ushort? version = secure.SslProtocol switch
            {
                SslProtocols.Tls13 => TlsWire.Tls13,
                SslProtocols.Tls12 => TlsWire.Tls12,
#pragma warning disable SYSLIB0039, CS0618 // Old versions are only recognised here, never asked for.
                SslProtocols.Tls11 => TlsWire.Tls11,
                SslProtocols.Tls => TlsWire.Tls10,
                SslProtocols.Ssl3 => TlsWire.Ssl3,
#pragma warning restore SYSLIB0039, CS0618
                _ => null,
            };
            report.ClientProtocol = version is { } known ? TlsWire.VersionName(known) : secure.SslProtocol.ToString();
            report.ClientCipher = secure.NegotiatedCipherSuite.ToString();
            if (version is { } agreed)
                _agreed = (agreed, (ushort)secure.NegotiatedCipherSuite);

            if (_service == ServiceKind.Direct)
                await AskAsWebBrowserAsync(report, secure, cancel).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
        {
            report.ClientProblem ??= report.ClientProtocol is null ? "it took too long." : null;
        }
        catch (Exception e) when (e is AuthenticationException or IOException or SocketException or ServiceException or CryptographicException or System.ComponentModel.Win32Exception)
        {
            if (report.ClientProtocol is null)
            {
                var message = (e.InnerException?.Message ?? e.Message).Trim();
                report.ClientProblem = message.EndsWith('.') ? message : message + ".";
            }
        }

        return seen;
    }

    /// <summary>Sends one harmless web request. Services that are not web servers ignore it or answer in their own language.</summary>
    private async Task AskAsWebBrowserAsync(TlsReport report, SslStream secure, CancellationToken cancel)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        limit.CancelAfter(TimeSpan.FromSeconds(Math.Min(4, _options.Timeout.TotalSeconds)));

        var host = _serverName ?? _target.Host;
        if (host.Contains(':'))
            host = $"[{host}]";
        if (_target.Port != 443)
            host += ":" + _target.Port.ToString(CultureInfo.InvariantCulture);

        var request = $"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SimpleSSLToolkit\r\nAccept: */*\r\nConnection: close\r\n\r\n";
        await secure.WriteAsync(Encoding.ASCII.GetBytes(request), limit.Token).ConfigureAwait(false);

        var buffer = new byte[16384];
        var length = 0;
        while (length < buffer.Length)
        {
            var read = await secure.ReadAsync(buffer.AsMemory(length), limit.Token).ConfigureAwait(false);
            if (read == 0)
                break;
            length += read;
            if (buffer.AsSpan(0, length).IndexOf("\r\n\r\n"u8) >= 0 || (length >= 5 && !buffer.AsSpan(0, 5).SequenceEqual("HTTP/"u8)))
                break;
        }

        var lines = Encoding.Latin1.GetString(buffer, 0, length).Split("\r\n");
        if (!lines[0].StartsWith("HTTP/", StringComparison.Ordinal))
            return;

        report.IsHttp = true;
        foreach (var line in lines.Skip(1).TakeWhile(l => l.Length > 0))
        {
            var colon = line.IndexOf(':');
            if (colon <= 0)
                continue;

            var value = line[(colon + 1)..].Trim();
            switch (line[..colon].Trim().ToLowerInvariant())
            {
                case "server":
                    report.ServerSoftware = value.Length > 80 ? value[..80] : value;
                    break;
                case "strict-transport-security" when report.Hsts is null:
                    report.Hsts = value.Length > 120 ? value[..120] : value;
                    report.HstsMaxAge = MaxAge(value);
                    break;
            }
        }
    }

    internal static long? MaxAge(string header)
    {
        foreach (var part in header.Split(';'))
        {
            var pair = part.Split('=', 2);
            if (pair.Length == 2 && pair[0].Trim().Equals("max-age", StringComparison.OrdinalIgnoreCase)
                && long.TryParse(pair[1].Trim().Trim('"'), NumberStyles.None, CultureInfo.InvariantCulture, out var seconds))
                return seconds;
        }

        return null;
    }

    private static List<X509Certificate2>? Load(IReadOnlyList<byte[]>? raw)
    {
        if (raw is not { Count: > 0 })
            return null;

        var loaded = new List<X509Certificate2>();
        try
        {
            foreach (var one in raw)
                loaded.Add(X509CertificateLoader.LoadCertificate(one));
            return loaded;
        }
        catch (CryptographicException)
        {
            foreach (var one in loaded)
                one.Dispose();
            return null;
        }
    }
}

/// <summary>Reads what someone typed as the thing to check.</summary>
public static class TlsAddress
{
    /// <summary>
    /// Accepts a bare name or IP address, "name:port", "[v6]:port" and whole
    /// addresses such as "https://name:8443/path". The port is null when none was given.
    /// </summary>
    public static bool TryParse(string? text, out string host, out int? port)
    {
        host = "";
        port = null;
        text = text?.Trim() ?? "";
        if (text.Length == 0)
            return false;

        var scheme = text.IndexOf("://", StringComparison.Ordinal);
        if (scheme > 0)
            text = text[(scheme + 3)..];
        var end = text.IndexOfAny(['/', '?', '#']);
        if (end >= 0)
            text = text[..end];
        var at = text.LastIndexOf('@');
        if (at >= 0)
            text = text[(at + 1)..];

        string? portText = null;
        if (text.StartsWith('['))
        {
            var close = text.IndexOf(']');
            if (close < 0)
                return false;
            host = text[1..close];
            var rest = text[(close + 1)..];
            if (rest.StartsWith(':'))
                portText = rest[1..];
            else if (rest.Length > 0)
                return false;
        }
        else if (text.Count(c => c == ':') == 1)
        {
            var colon = text.IndexOf(':');
            host = text[..colon];
            portText = text[(colon + 1)..];
        }
        else
            host = text; // A bare name, or a bare IPv6 address with its many colons.

        host = host.Trim().TrimEnd('.');
        if (portText is not null)
        {
            if (!int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out var number) || number is < 1 or > 65535)
                return false;
            port = number;
        }

        if (host.Length == 0 || host.Any(c => char.IsWhiteSpace(c) || char.IsControl(c)))
            return false;
        return IPAddress.TryParse(host, out _) || Uri.CheckHostName(host) == UriHostNameType.Dns;
    }
}
