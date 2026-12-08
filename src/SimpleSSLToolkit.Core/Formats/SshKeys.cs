using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace SimpleSSLToolkit.Core.Formats;

/// <summary>
/// An Ed25519 private key. Windows has no type for these, so the toolkit
/// carries the raw values. Used for SSH keys; never for certificates.
/// </summary>
public sealed record Ed25519Key(byte[] Seed, byte[] PublicKey);

/// <summary>What reading an SSH or PuTTY key file produced.</summary>
internal sealed record SshKeyResult
{
    public AsymmetricAlgorithm? Key { get; init; }
    public Ed25519Key? EdKey { get; init; }
    public string Comment { get; init; } = "";
    public bool NeedsPassword { get; init; }
    public bool WrongPassword { get; init; }
    public string? Problem { get; init; }
}

/// <summary>Reads and writes OpenSSH and PuTTY (PPK) private keys and OpenSSH public keys.</summary>
internal static class SshKeys
{
    public const string OpenSshLabel = "OPENSSH PRIVATE KEY";
    public const string OpenSshName = "OpenSSH private key";
    private const string Rsa = "ssh-rsa";
    private const string Ed25519 = "ssh-ed25519";
    private const string EcdsaPrefix = "ecdsa-sha2-";
    private const string UnsupportedType = "This key is of a type the toolkit does not support. It handles RSA, ECDSA and Ed25519 keys.";
    private const string Damaged = "This key file is damaged or incomplete.";

    private static readonly byte[] OpenSshMagic = Encoding.ASCII.GetBytes("openssh-key-v1\0");

    // ---- Shared key encoding ----------------------------------------------

    private static string TypeName(AsymmetricAlgorithm? key, Ed25519Key? edKey) => (key, edKey) switch
    {
        (RSA, _) => Rsa,
        (ECDsa ec, _) => EcdsaPrefix + CurveName(ec.KeySize),
        (null, not null) => Ed25519,
        _ => throw new CryptographicException(UnsupportedType),
    };

    private static string CurveName(int keySize) => keySize switch
    {
        256 => "nistp256",
        384 => "nistp384",
        521 => "nistp521",
        _ => throw new CryptographicException("SSH only supports the ECDSA curves P-256, P-384 and P-521."),
    };

    private static ECCurve Curve(string name) => name switch
    {
        "nistp256" => ECCurve.NamedCurves.nistP256,
        "nistp384" => ECCurve.NamedCurves.nistP384,
        "nistp521" => ECCurve.NamedCurves.nistP521,
        _ => throw new FormatException(UnsupportedType),
    };

    private static byte[] Point(ECParameters ec) => [0x04, .. ec.Q.X!, .. ec.Q.Y!];

    /// <summary>The public half in SSH's encoding. Identical in OpenSSH and PuTTY files.</summary>
    public static byte[] PublicBlob(AsymmetricAlgorithm? key, Ed25519Key? edKey)
    {
        var writer = new SshWriter();
        writer.Text(TypeName(key, edKey));
        switch (key)
        {
            case RSA rsa:
                var parameters = rsa.ExportParameters(false);
                writer.MpInt(parameters.Exponent!);
                writer.MpInt(parameters.Modulus!);
                break;
            case ECDsa ec:
                writer.Text(CurveName(ec.KeySize));
                writer.Bytes(Point(ec.ExportParameters(false)));
                break;
            default:
                writer.Bytes(edKey!.PublicKey);
                break;
        }

        return writer.ToArray();
    }

    /// <summary>One line for an authorized_keys file.</summary>
    public static string PublicLine(AsymmetricAlgorithm? key, Ed25519Key? edKey, string comment)
    {
        var line = $"{TypeName(key, edKey)} {Convert.ToBase64String(PublicBlob(key, edKey))}";
        return comment.Length == 0 ? line : $"{line} {comment}";
    }

    public static bool LooksLikePublicLine(string text)
    {
        var trimmed = text.TrimStart();
        return (trimmed.StartsWith(Rsa + " AAAA", StringComparison.Ordinal)
                || trimmed.StartsWith(Ed25519 + " AAAA", StringComparison.Ordinal)
                || trimmed.StartsWith(EcdsaPrefix, StringComparison.Ordinal) && trimmed.Contains(" AAAA", StringComparison.Ordinal))
               && !trimmed.TrimEnd().Contains('\n');
    }

    private static RSA RsaFrom(byte[] modulus, byte[] exponent, byte[] d, byte[] p, byte[] q)
    {
        var half = (modulus.Length + 1) / 2;
        BigInteger bigD = Big(d), bigP = Big(p), bigQ = Big(q);
        if (bigP <= 1 || bigQ <= 1)
            throw new FormatException(Damaged);

        var rsa = RSA.Create();
        try
        {
            rsa.ImportParameters(new RSAParameters
            {
                Modulus = modulus,
                Exponent = exponent,
                D = Fixed(d, modulus.Length),
                P = Fixed(p, half),
                Q = Fixed(q, half),
                DP = Fixed(Unsigned(bigD % (bigP - 1)), half),
                DQ = Fixed(Unsigned(bigD % (bigQ - 1)), half),
                InverseQ = Fixed(Unsigned(BigInteger.ModPow(bigQ, bigP - 2, bigP)), half),
            });
            return rsa;
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
    }

    private static ECDsa EcdsaFrom(string curveName, byte[] point, byte[] d)
    {
        if (point.Length < 3 || point[0] != 0x04 || point.Length % 2 != 1)
            throw new FormatException(Damaged);

        var size = (point.Length - 1) / 2;
        return ECDsa.Create(new ECParameters
        {
            Curve = Curve(curveName),
            Q = new ECPoint { X = point[1..(size + 1)], Y = point[(size + 1)..] },
            D = Fixed(d, size),
        });
    }

    private static Ed25519Key EdFrom(byte[] seed, byte[] publicKey)
    {
        if (seed.Length != 32 || !BouncyCastleBridge.Ed25519PublicKey(seed).AsSpan().SequenceEqual(publicKey))
            throw new FormatException(Damaged);
        return new Ed25519Key(seed, publicKey);
    }

    private static BigInteger Big(byte[] unsignedBigEndian) => new(unsignedBigEndian, isUnsigned: true, isBigEndian: true);

    private static byte[] Unsigned(BigInteger value) => value.ToByteArray(isUnsigned: true, isBigEndian: true);

    /// <summary>Left-pads (or strips leading zeros) to an exact length.</summary>
    private static byte[] Fixed(byte[] value, int length)
    {
        var digits = value.AsSpan().TrimStart((byte)0);
        if (digits.Length > length)
            throw new FormatException(Damaged);

        var result = new byte[length];
        digits.CopyTo(result.AsSpan(length - digits.Length));
        return result;
    }

    private static SshKeyResult Guard(Func<SshKeyResult> read)
    {
        try
        {
            return read();
        }
        catch (FormatException e)
        {
            return new SshKeyResult { Problem = e.Message == UnsupportedType ? UnsupportedType : Damaged };
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException or EndOfStreamException or OverflowException)
        {
            return new SshKeyResult { Problem = Damaged };
        }
    }

    // ---- OpenSSH private keys ---------------------------------------------

    public static SshKeyResult ReadOpenSsh(byte[] blob, string? password) => Guard(() =>
    {
        if (!blob.AsSpan().StartsWith(OpenSshMagic))
            throw new FormatException(Damaged);

        var reader = new SshReader(blob.AsSpan(OpenSshMagic.Length).ToArray());
        var cipher = reader.Text();
        var kdf = reader.Text();
        var kdfOptions = reader.Bytes();
        if (reader.UInt32() != 1)
            return new SshKeyResult { Problem = "This file holds more than one key. The toolkit reads OpenSSH files with a single key." };
        reader.Bytes(); // public key, repeated inside the private section
        var section = reader.Bytes();

        var encrypted = cipher != "none";
        if (encrypted)
        {
            var (keySize, counterMode) = cipher switch
            {
                "aes128-ctr" => (16, true),
                "aes192-ctr" => (24, true),
                "aes256-ctr" => (32, true),
                "aes128-cbc" => (16, false),
                "aes192-cbc" => (24, false),
                "aes256-cbc" => (32, false),
                _ => (0, false),
            };
            if (keySize == 0 || kdf != "bcrypt")
                return new SshKeyResult { Problem = $"This key is protected with a method the toolkit cannot open ({cipher}). Keys protected with AES can be opened." };
            if (password is null)
                return new SshKeyResult { NeedsPassword = true };

            var options = new SshReader(kdfOptions);
            var salt = options.Bytes();
            var rounds = options.UInt32();
            if (rounds is 0 or > 2000 || section.Length % 16 != 0)
                throw new FormatException(Damaged);

            var material = BcryptPbkdf.Derive(Encoding.UTF8.GetBytes(password), salt, keySize + 16, (int)rounds);
            section = counterMode
                ? AesCounter(material[..keySize], material[keySize..], section)
                : AesCbc(material[..keySize], material[keySize..], section, encrypt: false);
        }

        var inner = new SshReader(section);
        if (inner.UInt32() != inner.UInt32())
            return encrypted ? new SshKeyResult { WrongPassword = true } : throw new FormatException(Damaged);

        var type = inner.Text();
        AsymmetricAlgorithm? key = null;
        Ed25519Key? edKey = null;
        if (type == Rsa)
        {
            var modulus = inner.MpInt();
            var exponent = inner.MpInt();
            var d = inner.MpInt();
            inner.MpInt(); // q^-1 mod p, recomputed
            key = RsaFrom(modulus, exponent, d, inner.MpInt(), inner.MpInt());
        }
        else if (type.StartsWith(EcdsaPrefix, StringComparison.Ordinal))
        {
            key = EcdsaFrom(inner.Text(), inner.Bytes(), inner.MpInt());
        }
        else if (type == Ed25519)
        {
            var publicKey = inner.Bytes();
            var secret = inner.Bytes();
            if (secret.Length != 64)
                throw new FormatException(Damaged);
            edKey = EdFrom(secret[..32], publicKey);
        }
        else
        {
            return new SshKeyResult { Problem = UnsupportedType };
        }

        return new SshKeyResult { Key = key, EdKey = edKey, Comment = Encoding.UTF8.GetString(inner.Bytes()) };
    });

    public static string WriteOpenSsh(AsymmetricAlgorithm? key, Ed25519Key? edKey, string comment, string? password)
    {
        var type = TypeName(key, edKey);
        var check = RandomNumberGenerator.GetBytes(4);
        var inner = new SshWriter();
        inner.Raw(check);
        inner.Raw(check);
        inner.Text(type);
        switch (key)
        {
            case RSA rsa:
                var parameters = rsa.ExportParameters(true);
                inner.MpInt(parameters.Modulus!);
                inner.MpInt(parameters.Exponent!);
                inner.MpInt(parameters.D!);
                inner.MpInt(parameters.InverseQ!);
                inner.MpInt(parameters.P!);
                inner.MpInt(parameters.Q!);
                break;
            case ECDsa ec:
                var ecParameters = ec.ExportParameters(true);
                inner.Text(CurveName(ec.KeySize));
                inner.Bytes(Point(ecParameters));
                inner.MpInt(ecParameters.D!);
                break;
            default:
                inner.Bytes(edKey!.PublicKey);
                inner.Bytes([.. edKey.Seed, .. edKey.PublicKey]);
                break;
        }

        inner.Bytes(Encoding.UTF8.GetBytes(comment));
        var blockSize = password is null ? 8 : 16;
        for (byte pad = 1; inner.Length % blockSize != 0; pad++)
            inner.Raw([pad]);
        var section = inner.ToArray();

        var outer = new SshWriter();
        outer.Raw(OpenSshMagic);
        if (password is null)
        {
            outer.Text("none");
            outer.Text("none");
            outer.Bytes([]);
        }
        else
        {
            const int rounds = 24;
            var salt = RandomNumberGenerator.GetBytes(16);
            var material = BcryptPbkdf.Derive(Encoding.UTF8.GetBytes(password), salt, 48, rounds);
            section = AesCounter(material[..32], material[32..], section);

            var options = new SshWriter();
            options.Bytes(salt);
            options.UInt32(rounds);
            outer.Text("aes256-ctr");
            outer.Text("bcrypt");
            outer.Bytes(options.ToArray());
        }

        outer.UInt32(1);
        outer.Bytes(PublicBlob(key, edKey));
        outer.Bytes(section);

        var text = new StringBuilder("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        foreach (var line in Convert.ToBase64String(outer.ToArray()).Chunk(70))
            text.Append(line).Append('\n');
        return text.Append("-----END OPENSSH PRIVATE KEY-----\n").ToString();
    }

    // ---- PuTTY PPK --------------------------------------------------------

    public static bool LooksLikePpk(string text) => text.TrimStart().StartsWith("PuTTY-User-Key-File-", StringComparison.Ordinal);

    public static SshKeyResult ReadPpk(string text, string? password) => Guard(() =>
    {
        var lines = new Queue<string>(text.Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.Length > 0));

        var (header, type) = Header(lines);
        var version = header switch
        {
            "PuTTY-User-Key-File-2" => 2,
            "PuTTY-User-Key-File-3" => 3,
            "PuTTY-User-Key-File-1" => 1,
            _ => throw new FormatException(Damaged),
        };
        if (version == 1)
            return new SshKeyResult { Problem = "This PuTTY key file uses the very old version 1 layout. Open it in PuTTYgen and save it again, then open the new file here." };

        var encryption = Expect(lines, "Encryption");
        var comment = Expect(lines, "Comment");
        var publicBlob = Base64Lines(lines, "Public-Lines");

        var argon = (Kind: "", Memory: 0, Passes: 0, Parallelism: 0, Salt: Array.Empty<byte>());
        if (version == 3 && encryption != "none")
        {
            argon = (Expect(lines, "Key-Derivation"), int.Parse(Expect(lines, "Argon2-Memory")), int.Parse(Expect(lines, "Argon2-Passes")),
                int.Parse(Expect(lines, "Argon2-Parallelism")), Convert.FromHexString(Expect(lines, "Argon2-Salt")));
            // Limits that no real key file comes near, so a crafted file cannot exhaust the machine.
            if (argon.Memory is < 8 or > 1_048_576 || argon.Passes is < 1 or > 1000 || argon.Parallelism is < 1 or > 64)
                throw new FormatException(Damaged);
        }

        var privateBlob = Base64Lines(lines, "Private-Lines");
        var mac = Convert.FromHexString(Expect(lines, "Private-MAC"));

        if (encryption is not ("none" or "aes256-cbc"))
            return new SshKeyResult { Problem = $"This key is protected with a method the toolkit cannot open ({encryption})." };

        var encrypted = encryption != "none";
        if (encrypted && password is null)
            return new SshKeyResult { NeedsPassword = true };

        var keys = PpkKeys(version, encrypted ? Encoding.UTF8.GetBytes(password!) : null, argon);
        if (encrypted)
        {
            if (privateBlob.Length % 16 != 0)
                throw new FormatException(Damaged);
            privateBlob = AesCbc(keys.Cipher, keys.Iv, privateBlob, encrypt: false);
        }

        var expected = PpkMac(version, keys.Mac, type, encryption, comment, publicBlob, privateBlob);
        if (!CryptographicOperations.FixedTimeEquals(expected, mac))
            return encrypted ? new SshKeyResult { WrongPassword = true } : throw new FormatException(Damaged);

        var publicReader = new SshReader(publicBlob);
        var privateReader = new SshReader(privateBlob);
        if (publicReader.Text() != type)
            throw new FormatException(Damaged);

        AsymmetricAlgorithm? key = null;
        Ed25519Key? edKey = null;
        if (type == Rsa)
        {
            var exponent = publicReader.MpInt();
            var modulus = publicReader.MpInt();
            key = RsaFrom(modulus, exponent, privateReader.MpInt(), privateReader.MpInt(), privateReader.MpInt());
        }
        else if (type.StartsWith(EcdsaPrefix, StringComparison.Ordinal))
        {
            key = EcdsaFrom(publicReader.Text(), publicReader.Bytes(), privateReader.MpInt());
        }
        else if (type == Ed25519)
        {
            // Stored least-significant byte first; old PuTTY versions dropped trailing zero bytes.
            var seed = privateReader.Bytes();
            if (seed.Length > 32)
                throw new FormatException(Damaged);
            Array.Resize(ref seed, 32);
            edKey = EdFrom(seed, publicReader.Bytes());
        }
        else
        {
            return new SshKeyResult { Problem = UnsupportedType };
        }

        return new SshKeyResult { Key = key, EdKey = edKey, Comment = comment };
    });

    /// <param name="oldVersion">Write version 2, which PuTTY before 0.75 and older tools built on it need.</param>
    public static string WritePpk(AsymmetricAlgorithm? key, Ed25519Key? edKey, string comment, string? password, bool oldVersion)
    {
        var version = oldVersion ? 2 : 3;
        var type = TypeName(key, edKey);
        comment = comment.ReplaceLineEndings(" ");
        var publicBlob = PublicBlob(key, edKey);

        var writer = new SshWriter();
        switch (key)
        {
            case RSA rsa:
                var parameters = rsa.ExportParameters(true);
                writer.MpInt(parameters.D!);
                writer.MpInt(parameters.P!);
                writer.MpInt(parameters.Q!);
                writer.MpInt(parameters.InverseQ!);
                break;
            case ECDsa ec:
                writer.MpInt(ec.ExportParameters(true).D!);
                break;
            default:
                writer.Bytes(edKey!.Seed);
                break;
        }

        var privateBlob = writer.ToArray();
        var encrypted = password is not null;
        var encryption = encrypted ? "aes256-cbc" : "none";
        var argon = (Kind: "Argon2id", Memory: 8192, Passes: 13, Parallelism: 1, Salt: RandomNumberGenerator.GetBytes(16));

        if (encrypted && privateBlob.Length % 16 != 0)
        {
            // PuTTY fills the last block with the start of the SHA-1 of the key data.
            var padding = SHA1.HashData(privateBlob)[..(16 - privateBlob.Length % 16)];
            privateBlob = [.. privateBlob, .. padding];
        }

        var keys = PpkKeys(version, encrypted ? Encoding.UTF8.GetBytes(password!) : null, argon);
        var mac = PpkMac(version, keys.Mac, type, encryption, comment, publicBlob, privateBlob);
        var stored = encrypted ? AesCbc(keys.Cipher, keys.Iv, privateBlob, encrypt: true) : privateBlob;

        var text = new StringBuilder();
        void Line(string name, string value) => text.Append(name).Append(": ").Append(value).Append("\r\n");
        void Block(string name, byte[] data)
        {
            var chunks = Convert.ToBase64String(data).Chunk(64).Select(c => new string(c)).ToList();
            Line(name, chunks.Count.ToString());
            foreach (var chunk in chunks)
                text.Append(chunk).Append("\r\n");
        }

        Line($"PuTTY-User-Key-File-{version}", type);
        Line("Encryption", encryption);
        Line("Comment", comment);
        Block("Public-Lines", publicBlob);
        if (version == 3 && encrypted)
        {
            Line("Key-Derivation", argon.Kind);
            Line("Argon2-Memory", argon.Memory.ToString());
            Line("Argon2-Passes", argon.Passes.ToString());
            Line("Argon2-Parallelism", argon.Parallelism.ToString());
            Line("Argon2-Salt", Convert.ToHexStringLower(argon.Salt));
        }

        Block("Private-Lines", stored);
        Line("Private-MAC", Convert.ToHexStringLower(mac));
        return text.ToString();
    }

    private static (byte[] Cipher, byte[] Iv, byte[] Mac) PpkKeys(
        int version, byte[]? password, (string Kind, int Memory, int Passes, int Parallelism, byte[] Salt) argon)
    {
        if (version == 2)
        {
            var macKey = SHA1.HashData([.. "putty-private-key-file-mac-key"u8, .. password ?? []]);
            if (password is null)
                return ([], [], macKey);

            byte[] cipher = [.. SHA1.HashData([0, 0, 0, 0, .. password]), .. SHA1.HashData([0, 0, 0, 1, .. password])];
            return (cipher[..32], new byte[16], macKey);
        }

        if (password is null)
            return ([], [], []);

        var material = BouncyCastleBridge.Argon2(argon.Kind, password, argon.Salt, argon.Memory, argon.Passes, argon.Parallelism, 80);
        return (material[..32], material[32..48], material[48..]);
    }

    private static byte[] PpkMac(int version, byte[] macKey, string type, string encryption, string comment, byte[] publicBlob, byte[] privateBlob)
    {
        var data = new SshWriter();
        data.Text(type);
        data.Text(encryption);
        data.Bytes(Encoding.UTF8.GetBytes(comment));
        data.Bytes(publicBlob);
        data.Bytes(privateBlob);
        return version == 2 ? HMACSHA1.HashData(macKey, data.ToArray()) : HMACSHA256.HashData(macKey, data.ToArray());
    }

    private static (string Name, string Value) Header(Queue<string> lines)
    {
        if (!lines.TryDequeue(out var line))
            throw new FormatException(Damaged);

        // "Comment:" with nothing after it is valid, so the space is optional.
        var split = line.IndexOf(':');
        if (split < 0)
            throw new FormatException(Damaged);
        return (line[..split].Trim(), line[(split + 1)..].TrimStart(' '));
    }

    private static string Expect(Queue<string> lines, string name)
    {
        var (found, value) = Header(lines);
        return found == name ? value : throw new FormatException(Damaged);
    }

    private static byte[] Base64Lines(Queue<string> lines, string name)
    {
        var count = int.Parse(Expect(lines, name));
        if (count < 0 || count > lines.Count)
            throw new FormatException(Damaged);

        var text = new StringBuilder();
        for (var i = 0; i < count; i++)
            text.Append(lines.Dequeue().Trim());
        return Convert.FromBase64String(text.ToString());
    }

    // ---- Ciphers ----------------------------------------------------------

    private static byte[] AesCbc(byte[] key, byte[] iv, byte[] data, bool encrypt)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        return encrypt ? aes.EncryptCbc(data, iv, PaddingMode.None) : aes.DecryptCbc(data, iv, PaddingMode.None);
    }

    /// <summary>AES in counter mode, which Windows does not offer directly. Encrypting and decrypting are the same operation.</summary>
    private static byte[] AesCounter(byte[] key, byte[] iv, byte[] data)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        var counter = (byte[])iv.Clone();
        var result = new byte[data.Length];
        Span<byte> stream = stackalloc byte[16];

        for (var offset = 0; offset < data.Length; offset += 16)
        {
            aes.EncryptEcb(counter, stream, PaddingMode.None);
            for (var i = 0; i < 16 && offset + i < data.Length; i++)
                result[offset + i] = (byte)(data[offset + i] ^ stream[i]);

            for (var i = 15; i >= 0 && ++counter[i] == 0; i--)
            {
            }
        }

        return result;
    }
}

/// <summary>Writes SSH's length-prefixed binary encoding.</summary>
internal sealed class SshWriter
{
    private readonly MemoryStream _stream = new();

    public int Length => (int)_stream.Length;

    public void Raw(ReadOnlySpan<byte> data) => _stream.Write(data);

    public void UInt32(uint value)
    {
        Span<byte> buffer = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(buffer, value);
        _stream.Write(buffer);
    }

    public void Bytes(ReadOnlySpan<byte> data)
    {
        UInt32((uint)data.Length);
        _stream.Write(data);
    }

    public void Text(string text) => Bytes(Encoding.ASCII.GetBytes(text));

    /// <summary>A non-negative whole number: no surplus leading zeros, and a zero byte in front when the top bit is set.</summary>
    public void MpInt(ReadOnlySpan<byte> unsignedBigEndian)
    {
        var value = unsignedBigEndian.TrimStart((byte)0);
        if (value.Length > 0 && (value[0] & 0x80) != 0)
        {
            UInt32((uint)value.Length + 1);
            _stream.WriteByte(0);
            _stream.Write(value);
        }
        else
        {
            Bytes(value);
        }
    }

    public byte[] ToArray() => _stream.ToArray();
}

/// <summary>Reads SSH's length-prefixed binary encoding. Throws FormatException when the data runs out.</summary>
internal sealed class SshReader(byte[] data)
{
    private int _position;

    public uint UInt32()
    {
        if (data.Length - _position < 4)
            throw new FormatException("Truncated.");
        var value = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(_position));
        _position += 4;
        return value;
    }

    public byte[] Bytes()
    {
        var length = UInt32();
        if (length > data.Length - _position)
            throw new FormatException("Truncated.");
        var value = data.AsSpan(_position, (int)length).ToArray();
        _position += (int)length;
        return value;
    }

    public string Text() => Encoding.ASCII.GetString(Bytes());

    /// <summary>A whole number, returned without leading zero bytes.</summary>
    public byte[] MpInt() => Bytes().AsSpan().TrimStart((byte)0).ToArray();
}
