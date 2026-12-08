using System.Security.Cryptography;
using System.Text;
using SimpleSSLToolkit.Core.Formats;

namespace SimpleSSLToolkit.Core;

/// <summary>
/// Quick checks that the key format library in use gives right answers. Run
/// against a downloaded replacement before it is accepted, so a library that
/// loads but misbehaves is never put into service.
/// </summary>
public static class SelfTests
{
    // A throwaway key made by OpenSSL 3 ("openssl ec -aes128"), password "selftest".
    private const string LegacyPem = """
        -----BEGIN EC PRIVATE KEY-----
        Proc-Type: 4,ENCRYPTED
        DEK-Info: AES-128-CBC,70EBFD28B8B1E874009DDE12A23078DD

        axFjpZ0/rrEjX0gd0PsznMJFGlM825rwkJ0X/MKIEMeg6tleVDEgrzr+x3fm2+C4
        c49A6BrTNg47P00LDu/7SXeIpmM/ZIam6WZzoTPEpsq4Zur/IWDcAIuypeWmQALm
        TXEn6A/DkWRXUzZ6uzJilmJsBb2MpCj1Mv7qtsUKDVY=
        -----END EC PRIVATE KEY-----
        """;

    /// <summary>Runs every check. Returns what failed, in plain language; empty when all passed.</summary>
    public static IReadOnlyList<string> Run()
    {
        var failures = new List<string>();

        void Check(string what, Func<bool> test)
        {
            try
            {
                if (!test())
                    failures.Add($"{what}: wrong result.");
            }
            catch (Exception e)
            {
                failures.Add($"{what}: {e.GetType().Name}: {e.Message}");
            }
        }

        // Published test vector 1 of RFC 8032.
        var seed = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        var publicKey = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        Check("Ed25519 public key", () => BouncyCastleBridge.Ed25519PublicKey(seed).AsSpan().SequenceEqual(publicKey));

        // The example from the Argon2 reference implementation: "password", "somesalt", 64 MiB, 2 passes, 4 lanes.
        Check("Argon2 key derivation", () =>
            Convert.ToHexString(BouncyCastleBridge.Argon2(
                "Argon2i", "password"u8.ToArray(), "somesalt"u8.ToArray(), memoryKb: 65536, passes: 2, parallelism: 4, length: 24))
            == "45D7AC72E76F242B20B77B9BF9BF9D5915894E669A24E6C6");

        var edKey = new Ed25519Key(seed, publicKey);

        Check("OpenSSH key with a password", () =>
        {
            var pem = SshKeys.WriteOpenSsh(null, edKey, "self-test", "correct horse");
            var blob = Convert.FromBase64String(string.Concat(pem.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('-'))));
            var read = SshKeys.ReadOpenSsh(blob, "correct horse");
            return read.EdKey is { } back && back.Seed.AsSpan().SequenceEqual(seed) && read.Comment == "self-test"
                   && SshKeys.ReadOpenSsh(blob, "wrong").WrongPassword;
        });

        Check("PuTTY key (version 3) with a password", () =>
        {
            var text = SshKeys.WritePpk(null, edKey, "self-test", "correct horse", oldVersion: false);
            var read = SshKeys.ReadPpk(text, "correct horse");
            return read.EdKey is { } back && back.Seed.AsSpan().SequenceEqual(seed)
                   && SshKeys.ReadPpk(text, "wrong").WrongPassword;
        });

        Check("PuTTY key (version 2)", () =>
        {
            using var rsa = RSA.Create(2048);
            var text = SshKeys.WritePpk(rsa, null, "self-test", null, oldVersion: true);
            return SshKeys.ReadPpk(text, null).Key is RSA back
                   && back.ExportRSAPublicKey().AsSpan().SequenceEqual(rsa.ExportRSAPublicKey());
        });

        Check("Old OpenSSL password-protected key", () =>
        {
            var pem = string.Join('\n', LegacyPem.Split('\n').Select(l => l.Trim()));
            var opened = BouncyCastleBridge.OpenLegacyPem(pem, "selftest");
            if (opened is null || BouncyCastleBridge.OpenLegacyPem(pem, "not the password") is not null)
                return false;

            using var key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(opened, out _);
            return key.KeySize == 256 && key.VerifyData(Encoding.ASCII.GetBytes("x"), key.SignData(Encoding.ASCII.GetBytes("x"), HashAlgorithmName.SHA256), HashAlgorithmName.SHA256);
        });

        return failures;
    }

    /// <summary>
    /// The body of "SimpleSSLToolkit.exe --selftest &lt;folder&gt; &lt;version&gt;": loads the
    /// library from that folder, checks it is the one in use, and runs the checks.
    /// </summary>
    /// <returns>Lines to print; the first is "PASS" when everything succeeded.</returns>
    public static IReadOnlyList<string> RunAgainst(string folder, string expectedVersion)
    {
        CryptoLibrary.ExternalDirectory = folder;
        var info = CryptoLibrary.Current;
        if (!info.External)
            return ["FAIL", info.Rejected ?? "The library in that folder was not used."];
        if (info.Version.ToString() != expectedVersion)
            return ["FAIL", $"Expected version {expectedVersion} but loaded {info.Version}."];

        var failures = Run();
        return failures.Count == 0 ? ["PASS", $"BouncyCastle {info.Version}"] : ["FAIL", .. failures];
    }
}
