using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace SimpleSSLToolkit.Core.Checker;

/// <summary>What a server said in answer to one "hello".</summary>
/// <param name="Accepted">The server agreed to talk, choosing <paramref name="Version"/> and <paramref name="Cipher"/>.</param>
/// <param name="Certificates">The certificates exactly as sent, in the order sent (TLS 1.2 and older only).</param>
/// <param name="DhBits">Size of the Diffie-Hellman group, when the chosen suite uses one.</param>
/// <param name="Curve">The elliptic curve used for the key exchange, when the chosen suite uses one.</param>
/// <param name="Refusal">Why not, when not accepted.</param>
public sealed record ServerReply(
    bool Accepted, ushort Version = 0, ushort Cipher = 0, IReadOnlyList<byte[]>? Certificates = null,
    int? DhBits = null, string? Curve = null, bool Compression = false, bool SecureRenegotiation = false,
    bool StaplingAcknowledged = false, string? Refusal = null)
{
    public static ServerReply Refused(string why) => new(false, Refusal: why);
}

/// <summary>
/// Writes a TLS "client hello" by hand and reads the server's plain-text answer.
/// Doing this ourselves, rather than through the operating system, is what lets
/// the checker ask about old protocol versions and weak ciphers that this
/// computer would itself refuse to use. No encryption is ever set up: the
/// connection is dropped once the server has answered.
/// </summary>
public static class TlsWire
{
    public const ushort Ssl3 = 0x0300, Tls10 = 0x0301, Tls11 = 0x0302, Tls12 = 0x0303, Tls13 = 0x0304;

    private const int MaxReplyBytes = 512 * 1024;

    /// <summary>
    /// A genuine x25519 public key (the example in RFC 7748) to offer for the TLS 1.3 key exchange.
    /// It has to be a real one: Windows servers drop the connection when given made-up bytes.
    /// Nothing is ever encrypted with it, since the conversation ends at the server's answer.
    /// </summary>
    private static readonly byte[] X25519Share = Convert.FromHexString("8520F0098930A754748B7DDCB43EF75A0DBF3A0D26381AF4EBA4A98EAA9B4E6A");

    public static string VersionName(ushort version) => version switch
    {
        0x0002 => "SSL 2.0",
        Ssl3 => "SSL 3.0",
        Tls10 => "TLS 1.0",
        Tls11 => "TLS 1.1",
        Tls12 => "TLS 1.2",
        Tls13 => "TLS 1.3",
        _ => $"version 0x{version:X4}",
    };

    private sealed class Writer
    {
        private readonly MemoryStream _stream = new();

        public Writer U8(int value) { _stream.WriteByte((byte)value); return this; }
        public Writer U16(int value) { _stream.WriteByte((byte)(value >> 8)); _stream.WriteByte((byte)value); return this; }
        public Writer Bytes(ReadOnlySpan<byte> value) { _stream.Write(value); return this; }

        /// <summary>Writes whatever <paramref name="body"/> writes, preceded by its length in <paramref name="lengthBytes"/> bytes.</summary>
        public Writer Block(int lengthBytes, Action<Writer> body)
        {
            var inner = new Writer();
            body(inner);
            var bytes = inner.ToArray();
            for (var i = lengthBytes - 1; i >= 0; i--)
                _stream.WriteByte((byte)(bytes.Length >> (8 * i)));
            _stream.Write(bytes);
            return this;
        }

        public byte[] ToArray() => _stream.ToArray();
    }

    /// <summary>A complete client hello record asking for exactly <paramref name="version"/> and offering <paramref name="ciphers"/>.</summary>
    public static byte[] ClientHello(ushort version, IReadOnlyList<ushort> ciphers, string? serverName)
    {
        var tls13 = version == Tls13;
        var sendName = !string.IsNullOrEmpty(serverName) && !IPAddress.TryParse(serverName, out _);

        var hello = new Writer()
            .U16(tls13 ? Tls12 : version)
            .Bytes(RandomNumberGenerator.GetBytes(32))
            .Block(1, w => { if (tls13) w.Bytes(RandomNumberGenerator.GetBytes(32)); })
            .Block(2, w =>
            {
                foreach (var cipher in ciphers)
                    w.U16(cipher);
                if (!tls13)
                    w.U16(0x00FF); // Signals support for secure renegotiation, so the server says whether it has it.
            })
            // Offering compression as well shows whether the server would turn it on.
            .Block(1, w => { if (!tls13) w.U8(1); w.U8(0); });

        if (version != Ssl3)
        {
            hello.Block(2, extensions =>
            {
                if (sendName)
                    extensions.U16(0).Block(2, w => w.Block(2, list => list.U8(0).Block(2, name => name.Bytes(Encoding.ASCII.GetBytes(serverName!)))));

                // Groups: x25519, P-256, P-384, P-521, x448, ffdhe2048, ffdhe3072
                extensions.U16(10).Block(2, w => w.Block(2, g => g.U16(29).U16(23).U16(24).U16(25).U16(30).U16(256).U16(257)));
                extensions.U16(11).Block(2, w => w.Block(1, f => f.U8(0)));
                extensions.U16(13).Block(2, w => w.Block(2, s =>
                {
                    foreach (var scheme in (ReadOnlySpan<int>)[0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0402, 0x0203, 0x0201, 0x0202])
                        s.U16(scheme);
                }));
                extensions.U16(5).Block(2, w => w.U8(1).U16(0).U16(0)); // Ask for a stapled revocation answer.

                if (tls13)
                {
                    extensions.U16(43).Block(2, w => w.Block(1, v => v.U16(Tls13)));
                    extensions.U16(45).Block(2, w => w.Block(1, m => m.U8(1)));
                    extensions.U16(51).Block(2, w => w.Block(2, share => share.U16(29).Block(2, key => key.Bytes(X25519Share))));
                }
            });
        }

        var body = hello.ToArray();
        return new Writer()
            .U8(0x16).U16(version == Ssl3 ? Ssl3 : Tls10)
            .Block(2, record => record.U8(1).U8(body.Length >> 16).U16(body.Length & 0xFFFF).Bytes(body))
            .ToArray();
    }

    /// <summary>The hello of SSL 2.0, which has a record format of its own.</summary>
    public static byte[] Ssl2ClientHello()
    {
        byte[] specs = [0x01, 0x00, 0x80, 0x02, 0x00, 0x80, 0x03, 0x00, 0x80, 0x04, 0x00, 0x80, 0x05, 0x00, 0x80, 0x06, 0x00, 0x40, 0x07, 0x00, 0xC0];
        var body = new Writer().U8(1).U16(0x0002).U16(specs.Length).U16(0).U16(16).Bytes(specs).Bytes(RandomNumberGenerator.GetBytes(16)).ToArray();
        return new Writer().U8(0x80 | (body.Length >> 8)).U8(body.Length & 0xFF).Bytes(body).ToArray();
    }

    /// <summary>True when the answer to <see cref="Ssl2ClientHello"/> is an SSL 2.0 server hello.</summary>
    public static async Task<bool> ReadSsl2ReplyAsync(Stream stream, CancellationToken cancel)
    {
        var head = new byte[3];
        return await TryReadExactAsync(stream, head, cancel).ConfigureAwait(false) && (head[0] & 0x80) != 0 && head[2] == 0x04;
    }

    private static async Task<bool> TryReadExactAsync(Stream stream, Memory<byte> buffer, CancellationToken cancel)
    {
        var done = 0;
        while (done < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer[done..], cancel).ConfigureAwait(false);
            if (read == 0)
                return false;
            done += read;
        }

        return true;
    }

    /// <param name="full">Keep reading past the server hello for its certificates and key exchange (TLS 1.2 and older).</param>
    public static async Task<ServerReply> ReadReplyAsync(Stream stream, bool full, CancellationToken cancel)
    {
        var handshake = new MemoryStream();
        var parsed = 0;
        var total = 0;
        ServerReply? reply = null;
        var header = new byte[5];

        while (true)
        {
            if (!await TryReadExactAsync(stream, header, cancel).ConfigureAwait(false))
                return reply ?? ServerReply.Refused("closed the connection without answering");

            var length = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3));
            if (header[1] != 3 || length > 18432 || header[0] is not (0x14 or 0x15 or 0x16 or 0x17))
                return reply ?? ServerReply.Refused("did not answer with TLS");

            var body = new byte[length];
            if (!await TryReadExactAsync(stream, body, cancel).ConfigureAwait(false))
                return reply ?? ServerReply.Refused("closed the connection part-way through its answer");

            total += length;
            if (header[0] == 0x15)
                return reply ?? ServerReply.Refused(body.Length >= 2 ? AlertName(body[1]) : "refused");
            if (header[0] != 0x16 || total > MaxReplyBytes)
                return reply ?? ServerReply.Refused("did not answer with a TLS handshake");

            handshake.Write(body);
            var all = handshake.GetBuffer().AsSpan(0, (int)handshake.Length);
            while (all.Length - parsed >= 4)
            {
                var type = all[parsed];
                var size = (all[parsed + 1] << 16) | (all[parsed + 2] << 8) | all[parsed + 3];
                if (all.Length - parsed - 4 < size)
                    break;

                var message = all.Slice(parsed + 4, size);
                parsed += 4 + size;
                try
                {
                    switch (type)
                    {
                        case 2:
                            reply = ParseServerHello(message);
                            if (!full || reply.Version == Tls13)
                                return reply;
                            break;
                        case 11 when reply is not null:
                            reply = reply with { Certificates = ParseCertificates(message) };
                            break;
                        case 12 when reply is not null:
                            reply = ParseKeyExchange(reply, message);
                            break;
                        case 14:
                            return reply ?? ServerReply.Refused("sent a handshake out of order");
                    }
                }
                catch (Exception e) when (e is IndexOutOfRangeException or ArgumentOutOfRangeException)
                {
                    return reply ?? ServerReply.Refused("sent a handshake message that could not be read");
                }
            }
        }
    }

    private static ServerReply ParseServerHello(ReadOnlySpan<byte> message)
    {
        var version = BinaryPrimitives.ReadUInt16BigEndian(message);
        var at = 2 + 32;
        at += 1 + message[at];
        var cipher = BinaryPrimitives.ReadUInt16BigEndian(message[at..]);
        var compression = message[at + 2] != 0;
        at += 3;

        var renegotiation = false;
        var stapling = false;
        if (message.Length - at >= 2)
        {
            var end = at + 2 + BinaryPrimitives.ReadUInt16BigEndian(message[at..]);
            at += 2;
            while (at + 4 <= end)
            {
                var type = BinaryPrimitives.ReadUInt16BigEndian(message[at..]);
                var size = BinaryPrimitives.ReadUInt16BigEndian(message[(at + 2)..]);
                var data = message.Slice(at + 4, size);
                at += 4 + size;
                switch (type)
                {
                    case 43 when data.Length >= 2: // TLS 1.3 says its real version here.
                        version = BinaryPrimitives.ReadUInt16BigEndian(data);
                        break;
                    case 0xFF01:
                        renegotiation = true;
                        break;
                    case 5:
                        stapling = true;
                        break;
                }
            }
        }

        return new ServerReply(true, version, cipher, Compression: compression, SecureRenegotiation: renegotiation, StaplingAcknowledged: stapling);
    }

    private static List<byte[]> ParseCertificates(ReadOnlySpan<byte> message)
    {
        var found = new List<byte[]>();
        var end = 3 + ((message[0] << 16) | (message[1] << 8) | message[2]);
        var at = 3;
        while (at + 3 <= end)
        {
            var size = (message[at] << 16) | (message[at + 1] << 8) | message[at + 2];
            found.Add(message.Slice(at + 3, size).ToArray());
            at += 3 + size;
        }

        return found;
    }

    private static ServerReply ParseKeyExchange(ServerReply reply, ReadOnlySpan<byte> message)
    {
        var suite = CipherSuites.Get(reply.Cipher);
        if (suite.UsesDhe)
        {
            var prime = message.Slice(2, BinaryPrimitives.ReadUInt16BigEndian(message)).TrimStart((byte)0);
            var bits = prime.Length == 0 ? 0 : (prime.Length - 1) * 8 + (32 - int.LeadingZeroCount(prime[0]));
            return reply with { DhBits = bits };
        }

        if (suite.UsesEcdhe && message[0] == 3)
            return reply with { Curve = CurveName(BinaryPrimitives.ReadUInt16BigEndian(message[1..])) };

        return reply;
    }

    public static string CurveName(int id) => id switch
    {
        23 => "P-256",
        24 => "P-384",
        25 => "P-521",
        29 => "X25519",
        30 => "X448",
        19 => "P-192",
        21 => "P-224",
        22 => "secp256k1",
        26 => "brainpoolP256r1",
        27 => "brainpoolP384r1",
        28 => "brainpoolP512r1",
        _ => $"curve {id}",
    };

    private static string AlertName(byte code) => code switch
    {
        0 => "closed the connection",
        10 => "refused (unexpected message)",
        40 => "refused: nothing offered was acceptable (handshake failure)",
        47 => "refused (illegal parameter)",
        70 => "refused: it does not support that protocol version",
        71 => "refused: what was offered is too weak for it (insufficient security)",
        80 => "refused (internal error)",
        86 => "refused (inappropriate fallback)",
        112 => "refused: it does not serve that name (unrecognised name)",
        _ => $"refused (alert {code})",
    };
}