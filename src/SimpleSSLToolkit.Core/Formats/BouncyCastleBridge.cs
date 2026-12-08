using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;

namespace SimpleSSLToolkit.Core.Formats;

/// <summary>
/// The only place the toolkit calls BouncyCastle, so the replaceable library
/// has one small, testable surface. See <see cref="CryptoLibrary"/>.
/// </summary>
internal static class BouncyCastleBridge
{
    public static byte[] Ed25519PublicKey(byte[] seed) =>
        new Ed25519PrivateKeyParameters(seed, 0).GeneratePublicKey().GetEncoded();

    public static byte[] Argon2(string kind, byte[] password, byte[] salt, int memoryKb, int passes, int parallelism, int length)
    {
        var type = kind switch
        {
            "Argon2id" => Argon2Parameters.Argon2id,
            "Argon2i" => Argon2Parameters.Argon2i,
            "Argon2d" => Argon2Parameters.Argon2d,
            _ => throw new FormatException("Unknown key derivation."),
        };

        var generator = new Argon2BytesGenerator();
        generator.Init(new Argon2Parameters.Builder(type)
            .WithVersion(Argon2Parameters.Version13)
            .WithSalt(salt)
            .WithMemoryAsKB(memoryKb)
            .WithIterations(passes)
            .WithParallelism(parallelism)
            .Build());

        var output = new byte[length];
        generator.GenerateBytes(password, output);
        return output;
    }

    /// <summary>
    /// Opens a private key protected the way OpenSSL did before PKCS#8
    /// ("Proc-Type: 4,ENCRYPTED"). Returns the key as plain PKCS#8, or null
    /// when the password is wrong.
    /// </summary>
    /// <exception cref="NotSupportedException">The key opened but is not an RSA or EC key.</exception>
    public static byte[]? OpenLegacyPem(string pemBlock, string password)
    {
        object? read;
        try
        {
            using var reader = new PemReader(new StringReader(pemBlock), new FixedPassword(password));
            read = reader.ReadObject();
        }
        catch (Exception e) when (e is IOException or InvalidCipherTextException or PasswordException or ArgumentException
                                      or InvalidCastException or InvalidOperationException or FormatException)
        {
            // A wrong password yields garbage, which fails in whichever way the garbage happens to dictate.
            return null;
        }

        var key = read switch
        {
            AsymmetricCipherKeyPair pair => pair.Private,
            AsymmetricKeyParameter { IsPrivate: true } single => single,
            _ => null,
        };

        return key switch
        {
            null => null,
            RsaKeyParameters or ECPrivateKeyParameters => PrivateKeyInfoFactory.CreatePrivateKeyInfo(key).GetDerEncoded(),
            _ => throw new NotSupportedException(),
        };
    }

    private sealed class FixedPassword(string password) : IPasswordFinder
    {
        public char[] GetPassword() => password.ToCharArray();
    }
}
