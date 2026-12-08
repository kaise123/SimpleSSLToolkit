using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SimpleSSLToolkit.App.ViewModels;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Checker;
using SimpleSSLToolkit.Core.Defaults;

namespace SimpleSSLToolkit.Tests;

/// <summary>The pieces of the server checker that need no network: reading addresses, the wire format, and grading.</summary>
public class CheckerPartsTests
{
    [Theory]
    [InlineData("www.example.com", "www.example.com", null)]
    [InlineData("  www.example.com.  ", "www.example.com", null)]
    [InlineData("mail.example.com:587", "mail.example.com", 587)]
    [InlineData("https://www.example.com:8443/login?x=1", "www.example.com", 8443)]
    [InlineData("https://www.example.com/", "www.example.com", null)]
    [InlineData("192.0.2.10:8443", "192.0.2.10", 8443)]
    [InlineData("[2001:db8::1]:443", "2001:db8::1", 443)]
    [InlineData("2001:db8::1", "2001:db8::1", null)]
    [InlineData("ldaps://user@dc1.example.com:636", "dc1.example.com", 636)]
    public void Addresses_are_read_however_they_are_typed(string text, string host, int? port)
    {
        Assert.True(TlsAddress.TryParse(text, out var foundHost, out var foundPort));
        Assert.Equal(host, foundHost);
        Assert.Equal(port, foundPort);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("two words")]
    [InlineData("example.com:0")]
    [InlineData("example.com:70000")]
    [InlineData("example.com:https")]
    [InlineData("[2001:db8::1")]
    public void Nonsense_addresses_are_refused(string text) => Assert.False(TlsAddress.TryParse(text, out _, out _));

    [Theory]
    [InlineData("TLS_AES_128_GCM_SHA256", CipherStrength.Strong, true)]
    [InlineData("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", CipherStrength.Strong, true)]
    [InlineData("TLS_RSA_WITH_AES_128_GCM_SHA256", CipherStrength.Strong, false)]
    [InlineData("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", CipherStrength.Dated, true)]
    [InlineData("TLS_RSA_WITH_3DES_EDE_CBC_SHA", CipherStrength.Weak, false)]
    [InlineData("TLS_ECDHE_RSA_WITH_RC4_128_SHA", CipherStrength.Weak, true)]
    [InlineData("TLS_RSA_WITH_NULL_SHA", CipherStrength.Insecure, false)]
    [InlineData("TLS_DH_anon_WITH_AES_128_CBC_SHA", CipherStrength.Insecure, false)]
    public void Cipher_suites_are_classed_by_name(string name, CipherStrength strength, bool forwardSecrecy)
    {
        var suite = Assert.Single(CipherSuites.All, c => c.Name == name);
        Assert.Equal(strength, suite.Strength);
        Assert.Equal(forwardSecrecy, suite.ForwardSecrecy);
    }

    [Fact]
    public void Every_known_suite_has_its_own_number()
    {
        Assert.Equal(CipherSuites.All.Count, CipherSuites.All.Select(c => c.Id).Distinct().Count());
        Assert.NotEmpty(CipherSuites.Tls13);
        Assert.All(CipherSuites.Older, c => Assert.Contains("_WITH_", c.Name));
        Assert.StartsWith("Unknown suite", CipherSuites.Get(0xFFFE).Name);
    }

    [Fact]
    public void The_hello_asks_for_one_version_and_names_the_server()
    {
        var hello = TlsWire.ClientHello(TlsWire.Tls12, [0xC02F, 0x009C], "www.example.com");

        Assert.Equal(0x16, hello[0]);
        Assert.Equal(hello.Length - 5, (hello[3] << 8) | hello[4]);
        Assert.Equal(1, hello[5]);
        Assert.Equal(0x0303, (hello[9] << 8) | hello[10]);
        Assert.True(hello.AsSpan().IndexOf("www.example.com"u8) > 0);
        Assert.True(hello.AsSpan().IndexOf((ReadOnlySpan<byte>)[0xC0, 0x2F, 0x00, 0x9C, 0x00, 0xFF]) > 0);

        // An IP address is never sent as a name, and SSL 3.0 has no room for one.
        Assert.True(TlsWire.ClientHello(TlsWire.Tls12, [0xC02F], "192.0.2.10").AsSpan().IndexOf("192.0.2.10"u8) < 0);
        var old = TlsWire.ClientHello(TlsWire.Ssl3, [0x002F], "www.example.com");
        Assert.True(old.AsSpan().IndexOf("www.example.com"u8) < 0);
        Assert.Equal(0x0300, (old[1] << 8) | old[2]);

        // TLS 1.3 hides behind the 1.2 number and says what it really is in an extension.
        var newest = TlsWire.ClientHello(TlsWire.Tls13, [0x1301], "www.example.com");
        Assert.Equal(0x0303, (newest[9] << 8) | newest[10]);
        Assert.True(newest.AsSpan().IndexOf((ReadOnlySpan<byte>)[0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]) > 0);

        // The key offered has to be a real one: Windows servers hang up on made-up bytes.
        Assert.True(newest.AsSpan().IndexOf(Convert.FromHexString("8520F0098930A754748B7DDCB43EF75A0DBF3A0D26381AF4EBA4A98EAA9B4E6A")) > 0);
    }

    /// <summary>Plays a server's side of a plain-text conversation and ignores what is said to it.</summary>
    private sealed class Script(string lines) : MemoryStream(Encoding.ASCII.GetBytes(lines))
    {
        public override void Write(ReadOnlySpan<byte> buffer) { }
        public override void Write(byte[] buffer, int offset, int count) { }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    [Theory]
    // An FTP greeting of several lines, whose middle lines carry no number.
    [InlineData(ServiceKind.Ftp, "220-Welcome\r\n    See the website for terms of use.\r\n220 Ready\r\n234 AUTH TLS OK\r\n")]
    [InlineData(ServiceKind.Ftp, "220 Ready\r\n234 Go ahead\r\n")]
    [InlineData(ServiceKind.Smtp, "220 mail.example.com ESMTP\r\n250-mail.example.com\r\n250-SIZE 1000\r\n250 STARTTLS\r\n220 Go ahead\r\n")]
    [InlineData(ServiceKind.Imap, "* OK ready\r\n* CAPABILITY IMAP4rev1\r\na1 OK begin TLS\r\n")]
    [InlineData(ServiceKind.Pop3, "+OK ready\r\n+OK begin TLS\r\n")]
    // A Veeam gateway says yes with 32 zero bytes.
    [InlineData(ServiceKind.Veeam, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0")]
    public async Task Services_are_talked_into_starting_TLS(ServiceKind kind, string server)
    {
        using var stream = new Script(server);

        await StartTls.PrepareAsync(stream, kind, CancellationToken.None);

        Assert.Equal(stream.Length, stream.Position);
    }

    [Theory]
    [InlineData(ServiceKind.Ftp, "220 Ready\r\n500 AUTH not understood\r\n", "AUTH TLS")]
    [InlineData(ServiceKind.Smtp, "220 mail.example.com ESMTP\r\n250-mail.example.com\r\n250 SIZE 1000\r\n", "does not offer STARTTLS")]
    [InlineData(ServiceKind.Smtp, "SSH-2.0-OpenSSH_9.6\r\n", "SMTP greeting")]
    [InlineData(ServiceKind.Imap, "", "closed the connection")]
    [InlineData(ServiceKind.Veeam, "", "30 seconds")]
    [InlineData(ServiceKind.Veeam, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n", "did not answer like a Veeam")]
    [InlineData(ServiceKind.Veeam, "\u0001\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\u0013\0\0\0Server is too busy.", "refused the connection: \"Server is too busy.\"")]
    [InlineData(ServiceKind.Veeam, "\u0001\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\u0034\0\0\0Connection target is not recognized. No rule exists.", "does not know the Cloud Connect service")]
    public async Task A_service_that_will_not_start_TLS_says_why(ServiceKind kind, string server, string expected)
    {
        using var stream = new Script(server);

        var problem = await Assert.ThrowsAsync<ServiceException>(() => StartTls.PrepareAsync(stream, kind, CancellationToken.None));

        Assert.Contains(expected, problem.Message);
    }

    // ---- Replies, built by hand -------------------------------------------------------

    private static byte[] Record(byte type, params byte[][] parts)
    {
        var body = parts.SelectMany(p => p).ToArray();
        return [type, 3, 3, (byte)(body.Length >> 8), (byte)body.Length, .. body];
    }

    private static byte[] Message(byte type, params byte[][] parts)
    {
        var body = parts.SelectMany(p => p).ToArray();
        return [type, (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length, .. body];
    }

    private static byte[] ServerHello(ushort version, ushort cipher, byte compression = 0, params byte[][] extensions)
    {
        var all = extensions.SelectMany(e => e).ToArray();
        return Message(2,
            [(byte)(version >> 8), (byte)version], new byte[32], [0],
            [(byte)(cipher >> 8), (byte)cipher, compression],
            all.Length == 0 ? [] : [(byte)(all.Length >> 8), (byte)all.Length, .. all]);
    }

    private static Task<ServerReply> Read(byte[] bytes, bool full = true) =>
        TlsWire.ReadReplyAsync(new MemoryStream(bytes), full, CancellationToken.None);

    [Fact]
    public async Task A_full_answer_gives_the_version_cipher_certificates_and_key_exchange()
    {
        byte[] first = [1, 2, 3, 4, 5], second = [9, 8, 7];
        var certificates = Message(11, [0, 0, 14], [0, 0, 5], first, [0, 0, 3], second);
        var prime = new byte[256];
        prime[0] = 0x80;
        var keyExchange = Message(12, [1, 0], prime, [0, 1, 2], [0, 1, 5]);
        var hello = ServerHello(TlsWire.Tls12, 0x009E, 0, [0xFF, 0x01, 0, 1, 0], [0, 5, 0, 0]);

        // Split over two records, as real servers do.
        var reply = await Read([.. Record(0x16, hello, certificates), .. Record(0x16, keyExchange, Message(14))]);

        Assert.True(reply.Accepted);
        Assert.Equal(TlsWire.Tls12, reply.Version);
        Assert.Equal("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", CipherSuites.Get(reply.Cipher).Name);
        Assert.Equal(2, reply.Certificates!.Count);
        Assert.Equal(first, reply.Certificates[0]);
        Assert.Equal(second, reply.Certificates[1]);
        Assert.Equal(2048, reply.DhBits);
        Assert.True(reply.SecureRenegotiation);
        Assert.True(reply.StaplingAcknowledged);
        Assert.False(reply.Compression);
    }

    [Fact]
    public async Task The_curve_and_compression_are_noticed()
    {
        var hello = ServerHello(TlsWire.Tls10, 0xC013, compression: 1);
        var keyExchange = Message(12, [3, 0, 23], [4, 1, 2, 3, 4]);

        var reply = await Read(Record(0x16, hello, Message(11, [0, 0, 0]), keyExchange, Message(14)));

        Assert.Equal(TlsWire.Tls10, reply.Version);
        Assert.Equal("P-256", reply.Curve);
        Assert.True(reply.Compression);
        Assert.False(reply.SecureRenegotiation);
    }

    [Fact]
    public async Task TLS_1_3_gives_its_real_version_in_an_extension()
    {
        var reply = await Read(Record(0x16, ServerHello(TlsWire.Tls12, 0x1301, 0, [0, 43, 0, 2, 3, 4])), full: false);

        Assert.True(reply.Accepted);
        Assert.Equal(TlsWire.Tls13, reply.Version);
    }

    [Fact]
    public async Task Refusals_are_put_into_words()
    {
        Assert.Contains("does not support that protocol version", (await Read(Record(0x15, [2, 70]))).Refusal);
        Assert.Contains("handshake failure", (await Read(Record(0x15, [2, 40]))).Refusal);
        Assert.Contains("did not answer with TLS", (await Read("220 mail.example.com ESMTP ready\r\n"u8.ToArray())).Refusal);
        Assert.Contains("without answering", (await Read([])).Refusal);
        Assert.False((await Read([0x16, 3, 3, 0, 50, 2, 0])).Accepted);

        // A hello that claims more than it holds is refused, not crashed on.
        var broken = await Read(Record(0x16, Message(2, [3, 3], new byte[10])));
        Assert.False(broken.Accepted);
    }

    [Fact]
    public async Task SSL_2_answers_are_recognised()
    {
        Assert.True(await TlsWire.ReadSsl2ReplyAsync(new MemoryStream([0x80, 0x20, 0x04, 0, 1]), CancellationToken.None));
        Assert.False(await TlsWire.ReadSsl2ReplyAsync(new MemoryStream([0x15, 3, 1, 0, 2, 2, 40]), CancellationToken.None));
        Assert.False(await TlsWire.ReadSsl2ReplyAsync(new MemoryStream([]), CancellationToken.None));
        Assert.Equal(0x80, TlsWire.Ssl2ClientHello()[0] & 0x80);
    }

    [Theory]
    [InlineData(25, ServiceKind.Smtp)]
    [InlineData(587, ServiceKind.Smtp)]
    [InlineData(143, ServiceKind.Imap)]
    [InlineData(110, ServiceKind.Pop3)]
    [InlineData(21, ServiceKind.Ftp)]
    [InlineData(389, ServiceKind.Ldap)]
    [InlineData(5432, ServiceKind.Postgres)]
    [InlineData(3389, ServiceKind.Rdp)]
    [InlineData(6180, ServiceKind.Veeam)]
    [InlineData(443, ServiceKind.Direct)]
    [InlineData(993, ServiceKind.Direct)]
    [InlineData(8443, ServiceKind.Direct)]
    public void The_service_is_worked_out_from_the_port(int port, ServiceKind kind) => Assert.Equal(kind, StartTls.ForPort(port));

    [Theory]
    [InlineData("max-age=31536000; includeSubDomains; preload", 31536000L)]
    [InlineData("includeSubDomains; Max-Age=\"600\"", 600L)]
    [InlineData("includeSubDomains", null)]
    [InlineData("max-age=soon", null)]
    public void The_HTTPS_only_instruction_is_read(string header, long? seconds) => Assert.Equal(seconds, TlsScanner.MaxAge(header));

    // ---- Grading ------------------------------------------------------------------------

    private static readonly CipherSuite Good = CipherSuites.All.Single(c => c.Name == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
    private static readonly CipherSuite Cbc = CipherSuites.All.Single(c => c.Name == "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA");
    private static readonly CipherSuite PlainRsa = CipherSuites.All.Single(c => c.Name == "TLS_RSA_WITH_AES_128_CBC_SHA");
    private static readonly CipherSuite TripleDes = CipherSuites.All.Single(c => c.Name == "TLS_RSA_WITH_3DES_EDE_CBC_SHA");
    private static readonly CipherSuite Rc4 = CipherSuites.All.Single(c => c.Name == "TLS_RSA_WITH_RC4_128_SHA");
    private static readonly CipherSuite Null = CipherSuites.All.Single(c => c.Name == "TLS_RSA_WITH_NULL_SHA");

    /// <summary>A report with no certificate: only the protocol settings are judged.</summary>
    private static TlsReport Report(params (ushort Version, CipherSuite? Preferred)[] enabled)
    {
        var report = new TlsReport { Target = new TlsTarget("server.example", 443), HasAead = true, SecureRenegotiation = true };
        foreach (var version in (ushort[])[TlsWire.Tls13, TlsWire.Tls12, TlsWire.Tls11, TlsWire.Tls10, TlsWire.Ssl3, 0x0002])
        {
            var match = enabled.Where(e => e.Version == version).ToList();
            report.Protocols.Add(new ProtocolResult(version, TlsWire.VersionName(version), match.Count > 0, match.FirstOrDefault().Preferred, null));
        }

        return report;
    }

    private static string GradeOf(TlsReport report)
    {
        TlsGrader.Grade(report);
        return report.Grade;
    }

    [Fact]
    public void Modern_settings_grade_A()
    {
        // The unreadable certificate is a warning, which is what keeps this from A+.
        Assert.Equal("A", GradeOf(Report((TlsWire.Tls13, null), (TlsWire.Tls12, Good))));
        Assert.Equal("A", GradeOf(Report((TlsWire.Tls12, Good))));
    }

    [Fact]
    public void Old_versions_and_weak_ciphers_limit_the_grade_to_B()
    {
        Assert.Equal("B", GradeOf(Report((TlsWire.Tls12, Good), (TlsWire.Tls10, Cbc))));
        Assert.Equal("B", GradeOf(Report((TlsWire.Tls12, PlainRsa))));

        var weak = Report((TlsWire.Tls12, Good));
        weak.WeakAccepted.Add((TripleDes, "TLS 1.2"));
        Assert.Equal("B", GradeOf(weak));
        Assert.Contains(weak.Findings, f => f.Title == "Weak cipher suites are accepted" && f.Detail.Contains(TripleDes.Name));

        var noAead = Report((TlsWire.Tls12, Cbc));
        noAead.HasAead = false;
        Assert.Equal("B", GradeOf(noAead));

        var smallGroup = Report((TlsWire.Tls12, Good));
        smallGroup.DhBits = 1024;
        Assert.Equal("B", GradeOf(smallGroup));
    }

    [Fact]
    public void Outdated_settings_limit_the_grade_to_C()
    {
        Assert.Equal("C", GradeOf(Report((TlsWire.Tls12, Good), (TlsWire.Ssl3, Cbc))));
        Assert.Equal("C", GradeOf(Report((TlsWire.Tls11, Cbc), (TlsWire.Tls10, Cbc))));

        var rc4 = Report((TlsWire.Tls12, Good));
        rc4.WeakAccepted.Add((Rc4, "TLS 1.2"));
        Assert.Equal("C", GradeOf(rc4));

        var compressed = Report((TlsWire.Tls12, Good));
        compressed.Compression = true;
        Assert.Equal("C", GradeOf(compressed));
    }

    [Fact]
    public void Serious_weaknesses_fail()
    {
        Assert.Equal("F", GradeOf(Report((TlsWire.Tls12, Good), (0x0002, null))));

        var insecure = Report((TlsWire.Tls12, Good));
        insecure.InsecureAccepted.Add((Null, "TLS 1.2"));
        Assert.Equal("F", GradeOf(insecure));

        var tinyGroup = Report((TlsWire.Tls12, Good));
        tinyGroup.DhBits = 512;
        Assert.Equal("F", GradeOf(tinyGroup));
    }

    [Fact]
    public void The_worst_findings_come_first_and_nothing_is_graded_without_an_answer()
    {
        var report = Report((TlsWire.Tls12, Good), (TlsWire.Ssl3, Cbc), (0x0002, null));
        TlsGrader.Grade(report);
        Assert.Equal(report.Findings.OrderByDescending(f => f.Severity).Select(f => f.Title), report.Findings.Select(f => f.Title));
        Assert.Equal(Severity.Bad, report.Findings[0].Severity);

        Assert.Equal("", GradeOf(Report()));
        var failed = Report((TlsWire.Tls12, Good));
        failed.Failure = "No answer.";
        Assert.Equal("", GradeOf(failed));
        Assert.Empty(failed.Findings);
    }

    [Fact]
    public void A_failed_check_still_writes_a_report()
    {
        var failed = Report();
        failed.Failure = "Nothing answered.";
        var text = TlsReportText.Write(failed);
        Assert.Contains("server.example, port 443", text);
        Assert.Contains("Nothing answered.", text);
    }
}

/// <summary>
/// A real TLS server on this computer, with a certificate chain made by the
/// toolkit's own engine, so the whole check can run without the internet.
/// </summary>
public sealed class LocalTlsServer : IDisposable
{
    private static readonly CertificateEngine Engine = new(new CryptoDefaults());

    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stop = new();
    private readonly SslStreamCertificateContext _context;
    private readonly string? _preamble;
    private readonly List<X509Certificate2> _owned = [];

    public X509Certificate2 Root { get; }
    public X509Certificate2 Intermediate { get; }

    /// <summary>Different for every server, so that tests running side by side cannot be handed each other's certificates.</summary>
    public string IntermediateName { get; } = "Checker Test Issuing " + Guid.NewGuid().ToString("N")[..10];
    public X509Certificate2Collection Roots => [Root];
    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    /// <param name="name">The name the certificate is issued for.</param>
    /// <param name="sendIntermediate">False to make the most common installation mistake.</param>
    /// <param name="preamble">"smtp" to speak SMTP first and only start TLS when asked.</param>
    /// <param name="address">Where to listen: 127.0.0.1 unless told otherwise. Any 127.x.x.x address is this computer.</param>
    public LocalTlsServer(string name = "localhost", bool sendIntermediate = true, string? preamble = null, bool selfSigned = false, IPAddress? address = null, int port = 0)
    {
        _listener = new TcpListener(address ?? IPAddress.Loopback, port);
        var key = new KeySpec(KeyKind.Rsa, 2048);
        Root = Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo("Checker Test Root")) { Key = key });
        Intermediate = Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo(IntermediateName)) { Key = key, ValidDays = 1000 }, Root);
        var details = new CertificateDetails(new SubjectInfo(name)) { Key = key };
        using var issued = selfSigned ? Engine.CreateSelfSigned(details, 90) : Engine.Issue(Intermediate, details, 90);

        // Through a PFX so that Windows holds the key in a form its TLS can use.
        var usable = X509CertificateLoader.LoadPkcs12(issued.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
        _owned.AddRange([Root, Intermediate, usable]);
        X509Certificate2Collection extra = sendIntermediate && !selfSigned ? [X509CertificateLoader.LoadCertificate(Intermediate.RawData)] : [];
        _context = SslStreamCertificateContext.Create(usable, extra, offline: true);
        _preamble = preamble;

        _listener.Start();
        _ = AcceptAsync();
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (true)
                _ = ServeAsync(await _listener.AcceptTcpClientAsync(_stop.Token));
        }
        catch (Exception e) when (e is OperationCanceledException or SocketException or ObjectDisposedException)
        {
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        try
        {
            using var _ = client;
            var plain = client.GetStream();
            if (_preamble == "smtp")
            {
                var reader = new StreamReader(plain, Encoding.ASCII, false, 1, leaveOpen: true);
                await plain.WriteAsync("220 mail.test ESMTP ready\r\n"u8.ToArray(), _stop.Token);
                await reader.ReadLineAsync(_stop.Token);
                await plain.WriteAsync("250-mail.test greets you\r\n250-SIZE 1000000\r\n250 STARTTLS\r\n"u8.ToArray(), _stop.Token);
                if ((await reader.ReadLineAsync(_stop.Token))?.StartsWith("STARTTLS", StringComparison.OrdinalIgnoreCase) != true)
                    return;
                await plain.WriteAsync("220 Go ahead\r\n"u8.ToArray(), _stop.Token);
            }

            await using var secure = new SslStream(plain);
            await secure.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificateContext = _context }, _stop.Token);
            if (_preamble is not null)
                return;

            var buffer = new byte[4096];
            if (await secure.ReadAsync(buffer, _stop.Token) > 0)
            {
                await secure.WriteAsync(
                    "HTTP/1.1 200 OK\r\nServer: CheckerTest/1.0\r\nStrict-Transport-Security: max-age=31536000\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray(),
                    _stop.Token);
            }
        }
        catch (Exception)
        {
            // The checker hangs up half-way through most conversations; that is its job.
        }
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Stop();

        // To be able to send an intermediate, Windows keeps a copy in the "Intermediate Certification
        // Authorities" store: the computer's when the tests run as administrator, otherwise the user's.
        // Take it out again. It is only ever a public certificate with a throwaway name.
        if (OperatingSystem.IsWindows())
        {
            foreach (var location in (StoreLocation[])[StoreLocation.LocalMachine, StoreLocation.CurrentUser])
            {
                try
                {
                    using var store = new X509Store(StoreName.CertificateAuthority, location);
                    store.Open(OpenFlags.ReadWrite | OpenFlags.OpenExistingOnly);
                    foreach (var copy in store.Certificates.Find(X509FindType.FindByThumbprint, Intermediate.Thumbprint, validOnly: false))
                    {
                        store.Remove(copy);
                        copy.Dispose();
                    }
                }
                catch (System.Security.Cryptography.CryptographicException)
                {
                    // Not allowed to change this store, so the copy cannot be in it.
                }
            }
        }

        foreach (var one in _owned)
            one.Dispose();
    }
}

public class CheckerScanTests
{
    private static Task<TlsReport> Scan(LocalTlsServer server, string? serverName = "localhost", bool trust = true, bool all = false, ServiceKind service = ServiceKind.Direct) =>
        TlsScanner.ScanAsync(
            new TlsTarget("127.0.0.1", server.Port, service, serverName),
            new TlsScanOptions { CustomRoots = trust ? server.Roots : [], ListAllCiphers = all, Timeout = TimeSpan.FromSeconds(8) });

    [Fact]
    public async Task A_correctly_installed_certificate_is_read_and_graded()
    {
        using var server = new LocalTlsServer();
        var messages = new List<string>();

        using var report = await TlsScanner.ScanAsync(
            new TlsTarget("127.0.0.1", server.Port, ServiceKind.Auto, "localhost"),
            new TlsScanOptions { CustomRoots = server.Roots, Timeout = TimeSpan.FromSeconds(8) },
            new InlineProgress(messages.Add));

        Assert.Null(report.Failure);
        Assert.Equal(ServiceKind.Direct, report.Service);
        Assert.Equal("127.0.0.1", report.Address);
        Assert.True(report.Supports(TlsWire.Tls12) || report.Supports(TlsWire.Tls13));
        Assert.False(report.Supports(0x0002));
        Assert.False(report.Supports(TlsWire.Ssl3));

        var certificate = report.Certificate!;
        Assert.Equal("localhost", CertificateInfo.DisplayName(certificate.Leaf.SubjectName));
        Assert.True(certificate.NameMatches);
        Assert.True(certificate.Trusted, certificate.TrustProblem);
        Assert.Null(certificate.MissingIssuer);
        Assert.Equal(server.IntermediateName, CertificateInfo.DisplayName(Assert.Single(certificate.Sent).SubjectName));
        Assert.False(certificate.OutOfOrder);
        Assert.False(certificate.RootSent);
        Assert.Equal("RSA 2048", certificate.KeyDescription);

        Assert.NotNull(report.ClientProtocol);
        Assert.Null(report.ClientProblem);
        Assert.True(report.IsHttp);
        Assert.Equal("CheckerTest/1.0", report.ServerSoftware);
        Assert.Equal(31536000, report.HstsMaxAge);

        // What this computer's own TLS leaves switched on varies, so any passing grade will do.
        Assert.Contains(report.Grade, new[] { "A+", "A", "B" });
        Assert.Empty(report.InsecureAccepted);
        Assert.Contains(report.Findings, f => f.Title == "The chain is complete");
        Assert.Contains(messages, m => m.Contains("TLS 1.2"));

        var text = TlsReportText.Write(report);
        Assert.Contains($"Grade: {report.Grade}", text);
        Assert.Contains("1. localhost", text);
        Assert.Contains($"2. {server.IntermediateName}", text);
        Assert.Equal(2, TlsReportText.Pem(certificate).Split("BEGIN CERTIFICATE").Length - 1);
    }

    private sealed class InlineProgress(Action<string> report) : IProgress<string>
    {
        public void Report(string value)
        {
            lock (this)
                report(value);
        }
    }

    [Fact]
    public async Task A_certificate_for_another_name_is_graded_T()
    {
        using var server = new LocalTlsServer();

        using var report = await Scan(server, serverName: "www.other.example");

        Assert.Equal("T", report.Grade);
        Assert.NotNull(report.GradeIgnoringTrust);
        Assert.False(report.Certificate!.NameMatches);
        Assert.Equal(Severity.Bad, report.Findings[0].Severity);
        Assert.Contains(report.Findings, f => f.Title == "The certificate is for a different name" && f.Detail.Contains("www.other.example"));
        Assert.Contains("Apart from that the grade would be", TlsReportText.GradeMeaning(report));
    }

    [Fact]
    public async Task Checking_by_address_alone_compares_the_certificate_with_the_address()
    {
        using var server = new LocalTlsServer();

        using var report = await Scan(server, serverName: null);

        Assert.Equal("T", report.Grade);
        Assert.Contains(report.Findings, f => f.Title == "The certificate is for a different name" && f.Detail.Contains("127.0.0.1"));
    }

    [Fact]
    public async Task An_authority_this_computer_does_not_know_is_not_trusted()
    {
        using var server = new LocalTlsServer();

        using var report = await Scan(server, trust: false);

        Assert.Equal("T", report.Grade);
        Assert.True(report.Certificate!.NameMatches);
        Assert.False(report.Certificate.Trusted);
        Assert.Contains(report.Findings, f => f.Title == "The certificate is not trusted");
    }

    [Fact]
    public async Task A_self_signed_certificate_is_explained()
    {
        using var server = new LocalTlsServer(selfSigned: true);

        using var report = await Scan(server, trust: false);

        Assert.Equal("T", report.Grade);
        Assert.True(report.Certificate!.SelfSigned);
        Assert.Empty(report.Certificate.Sent);
        Assert.Contains(report.Findings, f => f.Title == "The certificate is not trusted" && f.Detail.Contains("self-signed"));
        Assert.DoesNotContain(report.Findings, f => f.Title.Contains("intermediate"));
    }

    [Fact]
    public async Task A_missing_intermediate_is_named()
    {
        using var server = new LocalTlsServer(sendIntermediate: false);

        using var report = await Scan(server);

        Assert.Empty(report.Certificate!.Sent);
        Assert.Equal(server.IntermediateName, report.Certificate.MissingIssuer);
        Assert.Contains(report.Findings, f => f.Title == "The server does not send its intermediate certificate" && f.Detail.Contains(server.IntermediateName));
        Assert.Contains(report.GradeIgnoringTrust ?? report.Grade, new[] { "B", "C", "F" });
    }

    [Fact]
    public async Task A_mail_server_is_asked_to_start_TLS_first()
    {
        using var server = new LocalTlsServer(preamble: "smtp");

        using var report = await Scan(server, service: ServiceKind.Smtp);

        Assert.Null(report.Failure);
        Assert.Equal(ServiceKind.Smtp, report.Service);
        Assert.True(report.Certificate!.NameMatches);
        Assert.True(report.Certificate.Trusted, report.Certificate.TrustProblem);
        Assert.False(report.IsHttp);
        Assert.Contains("SMTP", TlsReportText.Details(report).Single(d => d.Label == "Service").Value);
    }

    [Fact]
    public async Task The_wrong_kind_of_service_is_explained()
    {
        using var mail = new LocalTlsServer(preamble: "smtp");
        using var asWeb = await Scan(mail, service: ServiceKind.Direct);
        Assert.Equal("", asWeb.Grade);
        Assert.Contains("but not with TLS", asWeb.Failure);
        Assert.Contains("choose it under \"Service\"", asWeb.Failure);

        using var web = new LocalTlsServer();
        using var asMail = await Scan(web, service: ServiceKind.Imap);
        Assert.Equal("", asMail.Grade);
        Assert.NotNull(asMail.Failure);
    }

    [Fact]
    public async Task Every_accepted_cipher_can_be_listed()
    {
        using var server = new LocalTlsServer();

        using var report = await Scan(server, all: true);

        Assert.NotEmpty(report.AllCiphers);
        Assert.All(report.AllCiphers, group =>
        {
            Assert.NotEmpty(group.Value);
            Assert.Equal(group.Value.Count, group.Value.Distinct().Count());
        });
        Assert.Contains("Cipher suites accepted", TlsReportText.Write(report));
    }

    [Fact]
    public async Task Nothing_listening_and_unknown_names_are_reported_plainly()
    {
        int closedPort;
        using (var server = new LocalTlsServer())
            closedPort = server.Port;

        using var refused = await TlsScanner.ScanAsync(new TlsTarget("127.0.0.1", closedPort), new TlsScanOptions { Timeout = TimeSpan.FromSeconds(3) });
        Assert.Equal("", refused.Grade);
        Assert.Contains($"port {closedPort}", refused.Failure);

        using var unknown = await TlsScanner.ScanAsync(new TlsTarget("no-such-host.invalid", 443), new TlsScanOptions { Timeout = TimeSpan.FromSeconds(5) });
        Assert.Contains("could not be found", unknown.Failure);
    }

    [Fact]
    public async Task A_check_can_be_stopped()
    {
        using var server = new LocalTlsServer();
        using var stop = new CancellationTokenSource();
        stop.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            TlsScanner.ScanAsync(new TlsTarget("127.0.0.1", server.Port), cancel: stop.Token));
    }
}

/// <summary>The screen, with the check itself replaced so that no connection is made.</summary>
public class CheckerScreenTests
{
    private static TlsReport Canned(TlsTarget target)
    {
        var good = CipherSuites.All.Single(c => c.Name == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
        var report = new TlsReport { Target = target, Address = "192.0.2.10", Service = ServiceKind.Direct, HasAead = true, SecureRenegotiation = true };
        report.Protocols.Add(new ProtocolResult(TlsWire.Tls12, "TLS 1.2", true, good, null));
        report.Protocols.Add(new ProtocolResult(TlsWire.Tls10, "TLS 1.0", true, good, null));
        report.Protocols.Add(new ProtocolResult(TlsWire.Ssl3, "SSL 3.0", false, null, "refused"));
        report.WeakAccepted.Add((CipherSuites.All.Single(c => c.Name == "TLS_RSA_WITH_3DES_EDE_CBC_SHA"), "TLS 1.0"));
        TlsGrader.Grade(report);
        return report;
    }

    private sealed class Screen : IDisposable
    {
        public TestEnvironment Environment { get; } = new();
        public List<TlsTarget> Asked { get; } = [];
        public List<TlsScanOptions> Options { get; } = [];
        public List<(string Name, byte[] Content)> Opened { get; } = [];
        public Func<TlsTarget, CancellationToken, Task<TlsReport>> Answer { get; set; } = (target, _) => Task.FromResult(Canned(target));
        public CheckerViewModel Page { get; }

        public Screen()
        {
            Page = new CheckerViewModel(Environment.Services, Environment.Interaction,
                (name, content) =>
                {
                    Opened.Add((name, content));
                    return Task.CompletedTask;
                },
                (target, options, progress, cancel) =>
                {
                    Asked.Add(target);
                    Options.Add(options);
                    progress.Report("Asking…");
                    return Answer(target, cancel);
                });
            Page.OnShown();
        }

        public void Dispose() => Environment.Dispose();
    }

    [Fact]
    public async Task A_pasted_web_address_fills_in_the_name_and_the_port()
    {
        using var screen = new Screen();
        screen.Page.Address = "https://www.example.com:8443/login";

        await screen.Page.CheckCommand.ExecuteAsync(null);

        Assert.Equal("www.example.com", screen.Page.Address);
        Assert.Equal("8443", screen.Page.Port);
        var asked = Assert.Single(screen.Asked);
        Assert.Equal(new TlsTarget("www.example.com", 8443, ServiceKind.Auto, null), asked);
        Assert.False(Assert.Single(screen.Options).ListAllCiphers);
    }

    [Fact]
    public async Task The_options_are_passed_on()
    {
        using var screen = new Screen();
        screen.Page.Address = "192.0.2.10";
        screen.Page.Port = "2500";
        screen.Page.SelectedService = screen.Page.ServiceOptions.Single(o => o.Kind == ServiceKind.Smtp);
        screen.Page.ServerName = " mail.example.com ";
        screen.Page.ListAllCiphers = true;

        await screen.Page.CheckCommand.ExecuteAsync(null);

        Assert.Equal(new TlsTarget("192.0.2.10", 2500, ServiceKind.Smtp, "mail.example.com"), Assert.Single(screen.Asked));
        Assert.True(Assert.Single(screen.Options).ListAllCiphers);
    }

    [Theory]
    [InlineData("", "443", "", "Enter the name or IP address")]
    [InlineData("not a server", "443", "", "does not look like a server name")]
    [InlineData("www.example.com", "0", "", "Enter the port as a number")]
    [InlineData("www.example.com", "https", "", "Enter the port as a number")]
    [InlineData("192.0.2.10", "443", "192.0.2.11", "has to be a name")]
    public async Task Mistakes_in_the_boxes_are_explained_without_connecting(string address, string port, string serverName, string expected)
    {
        using var screen = new Screen();
        screen.Page.Address = address;
        screen.Page.Port = port;
        screen.Page.ServerName = serverName;

        await screen.Page.CheckCommand.ExecuteAsync(null);

        Assert.Contains(expected, screen.Page.ErrorMessage);
        Assert.Empty(screen.Asked);
        Assert.False(screen.Page.HasResult);
    }

    [Fact]
    public async Task The_result_is_shown_and_can_be_copied_and_saved()
    {
        using var screen = new Screen();
        screen.Page.Address = "www.example.com";

        await screen.Page.CheckCommand.ExecuteAsync(null);

        var page = screen.Page;
        Assert.True(page.HasResult);
        Assert.False(page.IsBusy);
        Assert.Equal("", page.Progress);
        Assert.Equal("B", page.Grade);
        Assert.True(page.GradeIsMiddling);
        Assert.False(page.GradeIsGood || page.GradeIsBad);
        Assert.Contains("www.example.com (192.0.2.10), port 443", page.ServerLine);
        Assert.Equal("WARNING", page.Findings[0].Mark);
        Assert.Equal(["TLS 1.2: enabled", "TLS 1.0: enabled", "SSL 3.0: off"], page.Protocols.Select(p => p.Title));
        Assert.Equal([Severity.Good, Severity.Warning, Severity.Good], page.Protocols.Select(p => p.Severity));
        Assert.True(page.HasCiphers);
        Assert.Equal("Weak cipher suites accepted", page.CiphersTitle);
        Assert.Equal("TLS_RSA_WITH_3DES_EDE_CBC_SHA", Assert.Single(Assert.Single(page.CipherGroups).Suites).Title);
        Assert.False(page.HasCertificate);
        Assert.Contains(page.Facts, f => f.Label == "Server");

        await page.CopyReportCommand.ExecuteAsync(null);
        Assert.Contains("Grade: B", screen.Environment.Interaction.Clipboard);

        await page.SaveReportCommand.ExecuteAsync(null);
        var saved = Assert.Single(screen.Environment.Interaction.Saved);
        Assert.Equal("www.example.com-port-443-check.txt", saved.Name);
        Assert.Contains("Protocol versions", saved.Text);

        // With no certificate read there is nothing to open in Convert.
        await page.OpenInConvertCommand.ExecuteAsync(null);
        Assert.Empty(screen.Opened);
    }

    [Fact]
    public async Task A_check_that_fails_shows_why_and_clears_the_last_result()
    {
        using var screen = new Screen();
        screen.Page.Address = "www.example.com";
        await screen.Page.CheckCommand.ExecuteAsync(null);
        Assert.True(screen.Page.HasResult);

        screen.Answer = (target, _) => Task.FromResult(new TlsReport { Target = target, Failure = "Nothing answered there." });
        await screen.Page.CheckCommand.ExecuteAsync(null);

        Assert.False(screen.Page.HasResult);
        Assert.Equal("Nothing answered there.", screen.Page.ErrorMessage);
        Assert.Empty(screen.Page.Findings);
    }

    [Fact]
    public async Task Stopping_ends_the_check()
    {
        using var screen = new Screen();
        var started = new TaskCompletionSource();
        screen.Answer = async (target, cancel) =>
        {
            started.SetResult();
            await Task.Delay(Timeout.Infinite, cancel);
            return Canned(target);
        };
        screen.Page.Address = "www.example.com";

        var running = screen.Page.CheckCommand.ExecuteAsync(null);
        await started.Task;
        Assert.True(screen.Page.IsBusy);
        Assert.False(screen.Page.CanCheck);
        screen.Page.StopCommand.Execute(null);
        await running;

        Assert.False(screen.Page.IsBusy);
        Assert.False(screen.Page.HasResult);
        Assert.Equal("The check was stopped.", screen.Page.StatusMessage);
    }

    [Fact]
    public async Task The_certificates_a_server_sent_open_in_Convert()
    {
        using var server = new LocalTlsServer();
        using var environment = new TestEnvironment();
        var page = environment.Open<CheckerViewModel>();
        page.Address = $"127.0.0.1:{server.Port}";
        page.ServerName = "localhost";

        await page.CheckCommand.ExecuteAsync(null);

        // The test authority is unknown to this computer, so the grade is T, with the real grade beside it.
        Assert.True(page.HasResult, page.ErrorMessage);
        Assert.Equal("T", page.Grade);
        Assert.True(page.GradeIsBad);
        Assert.Equal("localhost", page.Headline!.Name);
        Assert.Equal(2, page.Chain.Count);

        await page.OpenInConvertCommand.ExecuteAsync(null);
        Assert.IsType<ConvertViewModel>(environment.Main.CurrentPage);
    }
}
