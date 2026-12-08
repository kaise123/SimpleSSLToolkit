using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace SimpleSSLToolkit.Core.Formats;

/// <summary>
/// The password stretching OpenSSH uses for protected private keys
/// (bcrypt_pbkdf, from OpenBSD). No library the toolkit carries provides it.
/// It only turns a password into an AES key; it does not replace any cipher.
/// </summary>
internal static class BcryptPbkdf
{
    private const int HashSize = 32;
    private const int Words = 18 + 4 * 256;

    private static readonly Lazy<uint[]> InitialState = new(ComputeInitialState);

    public static byte[] Derive(byte[] password, byte[] salt, int length, int rounds)
    {
        if (rounds < 1 || length < 1 || length > HashSize * HashSize || salt.Length == 0)
            throw new ArgumentException("Invalid key derivation settings.");

        var key = new byte[length];
        var stride = (length + HashSize - 1) / HashSize;
        var amount = (length + stride - 1) / stride;
        var remaining = length;

        var hashedPassword = SHA512.HashData(password);
        var countSalt = new byte[salt.Length + 4];
        salt.CopyTo(countSalt, 0);

        for (uint count = 1; remaining > 0; count++)
        {
            BinaryPrimitives.WriteUInt32BigEndian(countSalt.AsSpan(salt.Length), count);
            var block = Hash(hashedPassword, SHA512.HashData(countSalt));
            var output = (byte[])block.Clone();

            for (var round = 1; round < rounds; round++)
            {
                block = Hash(hashedPassword, SHA512.HashData(block));
                for (var i = 0; i < output.Length; i++)
                    output[i] ^= block[i];
            }

            amount = Math.Min(amount, remaining);
            int taken;
            for (taken = 0; taken < amount; taken++)
            {
                var destination = taken * stride + (int)(count - 1);
                if (destination >= length)
                    break;
                key[destination] = output[taken];
            }

            remaining -= taken;
        }

        return key;
    }

    /// <summary>bcrypt_hash: Blowfish with the expensive key setup, encrypting a fixed text.</summary>
    private static byte[] Hash(byte[] hashedPassword, byte[] hashedSalt)
    {
        var state = (uint[])InitialState.Value.Clone();
        Expand(state, hashedSalt, hashedPassword);
        for (var i = 0; i < 64; i++)
        {
            Expand(state, null, hashedSalt);
            Expand(state, null, hashedPassword);
        }

        var text = Encoding.ASCII.GetBytes("OxychromaticBlowfishSwatDynamite");
        var data = new uint[8];
        var position = 0;
        for (var i = 0; i < data.Length; i++)
            data[i] = NextWord(text, ref position);

        for (var i = 0; i < 64; i++)
        {
            for (var block = 0; block < data.Length; block += 2)
                Encipher(state, ref data[block], ref data[block + 1]);
        }

        var result = new byte[HashSize];
        for (var i = 0; i < data.Length; i++)
            BinaryPrimitives.WriteUInt32LittleEndian(result.AsSpan(i * 4), data[i]);
        return result;
    }

    /// <summary>Blowfish key expansion, optionally mixing in salt data (expandstate / expand0state).</summary>
    private static void Expand(uint[] state, byte[]? data, byte[] key)
    {
        var position = 0;
        for (var i = 0; i < 18; i++)
            state[i] ^= NextWord(key, ref position);

        position = 0;
        uint left = 0, right = 0;
        for (var i = 0; i < Words; i += 2)
        {
            if (data is not null)
            {
                left ^= NextWord(data, ref position);
                right ^= NextWord(data, ref position);
            }

            Encipher(state, ref left, ref right);
            state[i] = left;
            state[i + 1] = right;
        }
    }

    private static uint NextWord(byte[] data, ref int position)
    {
        uint word = 0;
        for (var i = 0; i < 4; i++)
        {
            if (position >= data.Length)
                position = 0;
            word = (word << 8) | data[position++];
        }

        return word;
    }

    private static void Encipher(uint[] s, ref uint left, ref uint right)
    {
        var l = left ^ s[0];
        var r = right;
        for (var i = 1; i <= 16; i += 2)
        {
            r ^= F(s, l) ^ s[i];
            l ^= F(s, r) ^ s[i + 1];
        }

        left = r ^ s[17];
        right = l;
    }

    private static uint F(uint[] s, uint x) =>
        ((s[18 + (x >> 24)] + s[18 + 256 + ((x >> 16) & 0xFF)]) ^ s[18 + 512 + ((x >> 8) & 0xFF)]) + s[18 + 768 + (x & 0xFF)];

    /// <summary>
    /// Blowfish starts from the fractional digits of pi. They are computed
    /// here (Machin's formula) rather than listed as a thousand constants.
    /// </summary>
    internal static uint[] ComputeInitialState()
    {
        const int bits = Words * 32;
        const int guard = 64;
        var one = BigInteger.One << (bits + guard);
        var pi = 16 * ArcTanOfInverse(5, one) - 4 * ArcTanOfInverse(239, one);
        var fraction = (pi - 3 * one) >> guard;

        var bytes = fraction.ToByteArray(isUnsigned: true, isBigEndian: true);
        var padded = new byte[Words * 4];
        bytes.CopyTo(padded, padded.Length - bytes.Length);

        var state = new uint[Words];
        for (var i = 0; i < Words; i++)
            state[i] = BinaryPrimitives.ReadUInt32BigEndian(padded.AsSpan(i * 4));
        return state;
    }

    private static BigInteger ArcTanOfInverse(int x, BigInteger one)
    {
        var term = one / x;
        var sum = term;
        var square = x * x;
        for (var k = 1; !term.IsZero; k++)
        {
            term /= square;
            var part = term / (2 * k + 1);
            sum += k % 2 == 1 ? -part : part;
        }

        return sum;
    }
}
