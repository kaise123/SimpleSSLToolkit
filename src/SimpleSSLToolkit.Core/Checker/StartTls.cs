using System.Text;

namespace SimpleSSLToolkit.Core.Checker;

/// <summary>How a service gets to TLS: straight away, or after being asked to in its own language.</summary>
public enum ServiceKind
{
    /// <summary>Chosen from the port number.</summary>
    Auto,

    /// <summary>TLS from the first byte: HTTPS, LDAPS, IMAPS, POP3S, SMTPS, FTPS (implicit) and most others.</summary>
    Direct,
    Smtp,
    Imap,
    Pop3,
    Ftp,
    Ldap,
    Postgres,
    Rdp,

    /// <summary>A Veeam Cloud Connect gateway, which wants to be told where the connection is headed before TLS starts.</summary>
    Veeam,
}

/// <summary>The service could not be brought to the point where TLS starts; the message says why.</summary>
public sealed class ServiceException(string message) : Exception(message);

/// <summary>
/// Speaks just enough of each plain-text protocol to ask the server to switch
/// to TLS ("STARTTLS"), so services that are not HTTPS can be checked too.
/// </summary>
public static class StartTls
{
    public static ServiceKind ForPort(int port) => port switch
    {
        25 or 587 or 2525 => ServiceKind.Smtp,
        143 => ServiceKind.Imap,
        110 => ServiceKind.Pop3,
        21 => ServiceKind.Ftp,
        389 or 3268 => ServiceKind.Ldap,
        5432 => ServiceKind.Postgres,
        3389 => ServiceKind.Rdp,
        6180 => ServiceKind.Veeam,
        _ => ServiceKind.Direct,
    };

    public static string Describe(ServiceKind kind) => kind switch
    {
        ServiceKind.Direct => "TLS from the start",
        ServiceKind.Smtp => "SMTP (mail), then STARTTLS",
        ServiceKind.Imap => "IMAP (mail), then STARTTLS",
        ServiceKind.Pop3 => "POP3 (mail), then STLS",
        ServiceKind.Ftp => "FTP, then AUTH TLS",
        ServiceKind.Ldap => "LDAP (directory), then StartTLS",
        ServiceKind.Postgres => "PostgreSQL, then its SSL request",
        ServiceKind.Rdp => "Remote Desktop (RDP)",
        ServiceKind.Veeam => "Veeam Cloud Connect gateway",
        _ => "chosen from the port",
    };

    /// <summary>Leaves the stream at the point where the TLS hello is expected.</summary>
    /// <exception cref="ServiceException">The server does not speak that protocol or will not start TLS.</exception>
    public static async Task PrepareAsync(Stream stream, ServiceKind kind, CancellationToken cancel)
    {
        switch (kind)
        {
            case ServiceKind.Smtp:
                await ExpectAsync(stream, "220", "SMTP greeting", cancel).ConfigureAwait(false);
                await SendAsync(stream, "EHLO checker.invalid\r\n", cancel).ConfigureAwait(false);
                var offered = await ExpectAsync(stream, "250", "answer to EHLO", cancel).ConfigureAwait(false);
                if (!offered.Contains("STARTTLS", StringComparison.OrdinalIgnoreCase))
                    throw new ServiceException("This mail server does not offer STARTTLS on this port, so mail to and from it here is not encrypted.");
                await SendAsync(stream, "STARTTLS\r\n", cancel).ConfigureAwait(false);
                await ExpectAsync(stream, "220", "answer to STARTTLS", cancel).ConfigureAwait(false);
                break;

            case ServiceKind.Imap:
                await ExpectAsync(stream, "* OK", "IMAP greeting", cancel).ConfigureAwait(false);
                await SendAsync(stream, "a1 STARTTLS\r\n", cancel).ConfigureAwait(false);
                await ExpectAsync(stream, "a1 OK", "answer to STARTTLS", cancel).ConfigureAwait(false);
                break;

            case ServiceKind.Pop3:
                await ExpectAsync(stream, "+OK", "POP3 greeting", cancel).ConfigureAwait(false);
                await SendAsync(stream, "STLS\r\n", cancel).ConfigureAwait(false);
                await ExpectAsync(stream, "+OK", "answer to STLS", cancel).ConfigureAwait(false);
                break;

            case ServiceKind.Ftp:
                await ExpectAsync(stream, "220", "FTP greeting", cancel).ConfigureAwait(false);
                await SendAsync(stream, "AUTH TLS\r\n", cancel).ConfigureAwait(false);
                await ExpectAsync(stream, "234", "answer to AUTH TLS", cancel).ConfigureAwait(false);
                break;

            case ServiceKind.Ldap:
            {
                // An extended request for the StartTLS operation, 1.3.6.1.4.1.1466.20037.
                var oid = Encoding.ASCII.GetBytes("1.3.6.1.4.1.1466.20037");
                byte[] request = [0x30, (byte)(oid.Length + 7), 0x02, 0x01, 0x01, 0x77, (byte)(oid.Length + 2), 0x80, (byte)oid.Length, .. oid];
                await stream.WriteAsync(request, cancel).ConfigureAwait(false);
                var answer = new byte[256];
                var read = await stream.ReadAsync(answer, cancel).ConfigureAwait(false);
                var at = answer.AsSpan(0, read).IndexOf((ReadOnlySpan<byte>)[0x0A, 0x01]);
                if (read < 8 || answer[0] != 0x30 || at < 0 || at + 2 >= read)
                    throw new ServiceException("The server did not answer like an LDAP directory.");
                if (answer[at + 2] != 0)
                    throw new ServiceException("This directory server refused to start TLS on this port.");
                break;
            }

            case ServiceKind.Postgres:
            {
                await stream.WriteAsync((byte[])[0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x2F], cancel).ConfigureAwait(false);
                var answer = new byte[1];
                if (await stream.ReadAsync(answer, cancel).ConfigureAwait(false) != 1 || answer[0] is not ((byte)'S' or (byte)'N'))
                    throw new ServiceException("The server did not answer like PostgreSQL.");
                if (answer[0] == (byte)'N')
                    throw new ServiceException("This PostgreSQL server has SSL turned off.");
                break;
            }

            case ServiceKind.Rdp:
            {
                // A connection request that asks for TLS (and Network Level Authentication, which also runs over TLS).
                byte[] request = [0x03, 0x00, 0x00, 0x13, 0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00];
                await stream.WriteAsync(request, cancel).ConfigureAwait(false);
                var answer = new byte[19];
                var read = 0;
                while (read < answer.Length)
                {
                    var more = await stream.ReadAsync(answer.AsMemory(read), cancel).ConfigureAwait(false);
                    if (more == 0)
                        break;
                    read += more;
                }

                if (read < 11 || answer[0] != 0x03)
                    throw new ServiceException("The server did not answer like Remote Desktop.");
                if (read < 19 || answer[11] != 0x02)
                    throw new ServiceException("This Remote Desktop server did not agree to TLS; it may only offer its older built-in encryption.");
                break;
            }

            case ServiceKind.Veeam:
                await PrepareVeeamAsync(stream, cancel).ConfigureAwait(false);
                break;
        }
    }

    /// <summary>
    /// The connection a Veeam gateway forwards to the Cloud Connect service itself: the one
    /// every tenant makes first. Other IDs are handed out per job and expire.
    /// </summary>
    internal const string VeeamCloudConnectTarget = "c6943f73-e720-48f5-a393-0a665f2a6901";

    /// <summary>
    /// A Veeam gateway drops anything that opens with TLS. It first wants a "gate connection
    /// request": a length, a number it ignores, and the ID of where the connection should be
    /// forwarded, as text. It answers with 32 bytes, the first four a status (0 for yes), and
    /// after a refusal the reason as text. TLS, with the gateway's certificate, starts after a yes.
    /// Veeam does not publish this; it was worked out against a version 13 gateway.
    /// </summary>
    private static async Task PrepareVeeamAsync(Stream stream, CancellationToken cancel)
    {
        const string blocked = "A Veeam gateway turns an address away for 30 seconds after connections it did not understand, such as a check made as \"TLS from the start\": wait half a minute and check again.";

        var id = Encoding.ASCII.GetBytes(VeeamCloudConnectTarget);
        byte[] request = [.. BitConverter.GetBytes(8 + id.Length), 0, 0, 0, 0, .. BitConverter.GetBytes(id.Length), .. id];
        if (!BitConverter.IsLittleEndian)
        {
            request.AsSpan(0, 4).Reverse();
            request.AsSpan(8, 4).Reverse();
        }

        var answer = new byte[32];
        int read;
        try
        {
            await stream.WriteAsync(request, cancel).ConfigureAwait(false);
            read = await stream.ReadAtLeastAsync(answer, answer.Length, throwOnEndOfStream: false, cancel).ConfigureAwait(false);
        }
        catch (IOException)
        {
            throw new ServiceException("The server dropped the connection instead of answering like a Veeam gateway. " + blocked);
        }

        if (read == 0)
            throw new ServiceException("The server closed the connection instead of answering like a Veeam gateway. " + blocked);
        if (read < answer.Length || answer.AsSpan(1).IndexOfAnyExcept((byte)0) >= 0 || answer[0] > 1)
            throw new ServiceException("The server did not answer like a Veeam Cloud Connect gateway. Check that the service chosen under \"Service\" is what really runs on this port.");
        if (answer[0] == 0)
            return;

        // Refused: the reason follows, as a length and that many bytes of text.
        var reason = "";
        try
        {
            var size = new byte[4];
            if (await stream.ReadAtLeastAsync(size, 4, throwOnEndOfStream: false, cancel).ConfigureAwait(false) == 4)
            {
                var text = new byte[Math.Clamp(size[0] | size[1] << 8 | size[2] << 16 | size[3] << 24, 0, 512)];
                var got = await stream.ReadAtLeastAsync(text, text.Length, throwOnEndOfStream: false, cancel).ConfigureAwait(false);
                reason = Shorten(Encoding.UTF8.GetString(text, 0, got).Trim());
            }
        }
        catch (IOException)
        {
        }

        throw new ServiceException(reason.Contains("No rule exists", StringComparison.OrdinalIgnoreCase)
            ? $"This Veeam gateway refused the connection: \"{reason}\" It does not know the Cloud Connect service under the ID the toolkit asks for, so its certificate cannot be read from here."
            : $"This Veeam gateway refused the connection{(reason.Length > 0 ? $": \"{reason}\"" : ".")}");
    }

    private static Task SendAsync(Stream stream, string text, CancellationToken cancel) =>
        stream.WriteAsync(Encoding.ASCII.GetBytes(text), cancel).AsTask();

    /// <summary>Reads one reply (all its lines) and checks how it starts. Returns the whole reply.</summary>
    private static async Task<string> ExpectAsync(Stream stream, string start, string what, CancellationToken cancel)
    {
        var reply = new StringBuilder();
        string? continued = null;
        while (true)
        {
            var line = await ReadLineAsync(stream, cancel).ConfigureAwait(false)
                       ?? throw new ServiceException($"The server closed the connection instead of sending its {what}.");
            reply.AppendLine(line);
            if (reply.Length > 16384)
                throw new ServiceException($"The server's {what} was far longer than expected.");

            // "220-more follows" opens a reply of several lines, which runs until a line starting "220 ".
            // The lines in between need not carry the number at all (FTP greetings often do not).
            if (continued is null && line.Length >= 4 && line.AsSpan(0, 3).IndexOfAnyExceptInRange('0', '9') < 0 && line[3] == '-')
                continued = line[..3] + " ";
            if (continued is not null && !line.StartsWith(continued, StringComparison.Ordinal) && line != continued.TrimEnd())
                continue;

            // Untagged IMAP lines ("* ...") precede the tagged answer.
            if (start.StartsWith("a1", StringComparison.Ordinal) && line.StartsWith('*'))
                continue;

            if (!line.StartsWith(start, StringComparison.OrdinalIgnoreCase))
                throw new ServiceException($"Unexpected {what}: \"{Shorten(line)}\". The service on this port may not be the kind that was chosen.");
            return reply.ToString();
        }
    }

    private static string Shorten(string line)
    {
        var clean = new string(line.Select(c => char.IsControl(c) || c > 126 ? '?' : c).ToArray());
        return clean.Length > 80 ? clean[..80] + "…" : clean;
    }

    private static async Task<string?> ReadLineAsync(Stream stream, CancellationToken cancel)
    {
        var line = new List<byte>();
        var one = new byte[1];
        while (line.Count < 4096)
        {
            if (await stream.ReadAsync(one, cancel).ConfigureAwait(false) == 0)
                return line.Count == 0 ? null : Encoding.Latin1.GetString([.. line]);
            if (one[0] == (byte)'\n')
                break;
            if (one[0] != (byte)'\r')
                line.Add(one[0]);
        }

        return Encoding.Latin1.GetString([.. line]);
    }
}