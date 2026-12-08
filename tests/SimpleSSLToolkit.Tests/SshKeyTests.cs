using System.Security.Cryptography;
using System.Text;
using SimpleSSLToolkit.Core;
using SimpleSSLToolkit.Core.Formats;

namespace SimpleSSLToolkit.Tests;

/// <summary>
/// SSH, PuTTY and old OpenSSL key formats. The files in Fixtures were made by
/// ssh-keygen (OpenSSH 9.9) and OpenSSL 3.2, so reading them checks the toolkit
/// against the real tools rather than against itself. Password: s3cret!
/// </summary>
public sealed class SshKeyTests
{
    private const string Password = "s3cret!";

    private static byte[] Fixture(string name) => File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Fixtures", name));

    private static string FixtureText(string name) => Encoding.UTF8.GetString(Fixture(name)).Trim();

    private static string PublicLine(FileContents contents) =>
        Encoding.UTF8.GetString(Exporter.Export(contents, new ExportOptions(ExportFormat.SshPublicKey)).Content).Trim();

    private static FileContents Convert(FileContents source, ExportFormat format, string? password = null, bool legacy = false)
    {
        var file = Exporter.Export(source, new ExportOptions(format) { Password = password, LegacyEncryption = legacy });
        return FileInspector.Inspect(file.Content, password);
    }

    public static TheoryData<string, string?> OpenSshFiles => new()
    {
        { "ed25519-plain", null },
        { "ed25519-locked", Password },
        { "rsa-locked", Password },
        { "ecdsa384-plain", null },
        { "ecdsa521-locked", Password },
    };

    // ---- Reading files made by the real tools -----------------------------

    [Theory]
    [MemberData(nameof(OpenSshFiles))]
    public void OpenSsh_keys_made_by_ssh_keygen_are_read(string name, string? password)
    {
        using var result = FileInspector.Inspect(Fixture(name + ".openssh"), password);

        Assert.Null(result.Problem);
        Assert.Equal(FileKind.PrivateKey, result.Kind);
        Assert.Equal("OpenSSH private key", result.FormatName);
        Assert.True(result.HasPrivateKey);
        // The public key and label worked out from the private file match what ssh-keygen wrote beside it.
        Assert.Equal(FixtureText(name + ".pub"), PublicLine(result));
    }

    [Theory]
    [InlineData("ed25519-locked")]
    [InlineData("rsa-locked")]
    public void Protected_OpenSsh_keys_ask_for_the_password(string name)
    {
        using var unopened = FileInspector.Inspect(Fixture(name + ".openssh"));
        using var wrong = FileInspector.Inspect(Fixture(name + ".openssh"), "not-it");

        Assert.True(unopened.NeedsPassword);
        Assert.False(unopened.HasPrivateKey);
        Assert.True(wrong.WrongPassword);
        Assert.False(wrong.HasPrivateKey);
    }

    [Theory]
    [InlineData("rsa-legacy-aes256.pem", 2048)]
    [InlineData("ec-legacy-des3.pem", 256)]
    public void Old_style_protected_keys_made_by_OpenSSL_are_opened(string name, int keySize)
    {
        using var unopened = FileInspector.Inspect(Fixture(name));
        using var wrong = FileInspector.Inspect(Fixture(name), "not-it");
        using var opened = FileInspector.Inspect(Fixture(name), Password);

        Assert.True(unopened.NeedsPassword);
        Assert.True(wrong.WrongPassword);
        Assert.Null(wrong.PrivateKey);
        Assert.Null(opened.Problem);
        Assert.Equal(keySize, opened.PrivateKey!.KeySize);
        Assert.Contains("old-style password protection", opened.FormatName);
    }

    [Fact]
    public void Ed25519_key_made_by_OpenSSL_is_read_and_written_back_identically()
    {
        using var result = FileInspector.Inspect(Fixture("ed25519-pkcs8.pem"));

        Assert.NotNull(result.EdKey);
        Assert.Null(result.PrivateKey);
        // OpenSSL's public key file ends with the 32 public bytes.
        var publicDer = PemEncoding.Find(FixtureText("ed25519-pkcs8.pub.pem")) is var fields
            ? System.Convert.FromBase64String(FixtureText("ed25519-pkcs8.pub.pem")[fields.Base64Data])
            : [];
        Assert.Equal(publicDer[^32..], result.EdKey.PublicKey);

        var written = Encoding.ASCII.GetString(Exporter.Export(result, new ExportOptions(ExportFormat.KeyPkcs8)).Content);
        Assert.Equal(FixtureText("ed25519-pkcs8.pem").ReplaceLineEndings("\n"), written.Trim().ReplaceLineEndings("\n"));

        using var locked = Convert(result, ExportFormat.KeyPkcs8, Password);
        Assert.Equal(result.EdKey.Seed, locked.EdKey!.Seed);
    }

    // ---- Writing, there and back ------------------------------------------

    public static TheoryData<string, ExportFormat, string?, bool> RoundTrips
    {
        get
        {
            var data = new TheoryData<string, ExportFormat, string?, bool>();
            foreach (var name in new[] { "ed25519-plain", "rsa-locked", "ecdsa384-plain", "ecdsa521-locked" })
            {
                data.Add(name, ExportFormat.OpenSshKey, null, false);
                data.Add(name, ExportFormat.OpenSshKey, "pässword", false);
                data.Add(name, ExportFormat.PuttyKey, null, false);
                data.Add(name, ExportFormat.PuttyKey, "pässword", false);
                data.Add(name, ExportFormat.PuttyKey, null, true);
                data.Add(name, ExportFormat.PuttyKey, "pässword", true);
            }

            return data;
        }
    }

    [Theory]
    [MemberData(nameof(RoundTrips))]
    public void Keys_survive_conversion_with_their_label(string name, ExportFormat format, string? password, bool legacy)
    {
        using var source = FileInspector.Inspect(Fixture(name + ".openssh"), Password);

        using var result = Convert(source, format, password, legacy);

        Assert.Null(result.Problem);
        Assert.Equal(PublicLine(source), PublicLine(result));
        Assert.Equal(source.KeyComment, result.KeyComment);
        if (source.PrivateKey is { } key)
            Assert.Equal(key.ExportPkcs8PrivateKey(), result.PrivateKey!.ExportPkcs8PrivateKey());
        else
            Assert.Equal(source.EdKey!.Seed, result.EdKey!.Seed);
    }

    [Theory]
    [InlineData(ExportFormat.OpenSshKey, false)]
    [InlineData(ExportFormat.PuttyKey, false)]
    [InlineData(ExportFormat.PuttyKey, true)]
    public void Protected_output_needs_its_password(ExportFormat format, bool legacy)
    {
        using var source = FileInspector.Inspect(Fixture("ed25519-plain.openssh"));
        var file = Exporter.Export(source, new ExportOptions(format) { Password = Password, LegacyEncryption = legacy });

        using var unopened = FileInspector.Inspect(file.Content);
        using var wrong = FileInspector.Inspect(file.Content, "not-it");

        Assert.True(unopened.NeedsPassword);
        Assert.True(wrong.WrongPassword);
        Assert.DoesNotContain(System.Convert.ToBase64String(source.EdKey!.Seed)[..20], Encoding.UTF8.GetString(file.Content));
    }

    [Fact]
    public void PuTTY_file_has_the_expected_layout()
    {
        using var source = FileInspector.Inspect(Fixture("ed25519-plain.openssh"));

        var modern = Encoding.UTF8.GetString(Exporter.Export(source, new ExportOptions(ExportFormat.PuttyKey) { Password = Password }).Content);
        var old = Encoding.UTF8.GetString(Exporter.Export(source, new ExportOptions(ExportFormat.PuttyKey) { LegacyEncryption = true }).Content);

        Assert.StartsWith("PuTTY-User-Key-File-3: ssh-ed25519\r\nEncryption: aes256-cbc\r\nComment: user@test\r\nPublic-Lines: 2\r\n", modern);
        Assert.Contains("Key-Derivation: Argon2id\r\n", modern);
        Assert.StartsWith("PuTTY-User-Key-File-2: ssh-ed25519\r\nEncryption: none\r\nComment: user@test\r\n", old);
    }

    [Fact]
    public void Certificate_keys_can_become_ssh_keys_but_Ed25519_cannot_become_a_certificate_file()
    {
        using var rsa = RSA.Create(2048);
        using var fromPem = FileInspector.Inspect(Encoding.ASCII.GetBytes(rsa.ExportPkcs8PrivateKeyPem()));
        using var ed = FileInspector.Inspect(Fixture("ed25519-plain.openssh"));

        Assert.Contains(ExportFormat.OpenSshKey, Exporter.Available(fromPem));
        Assert.Contains(ExportFormat.PuttyKey, Exporter.Available(fromPem));
        Assert.Equal(
            [ExportFormat.PuttyKey, ExportFormat.OpenSshKey, ExportFormat.KeyPkcs8, ExportFormat.SshPublicKey],
            Exporter.Available(ed));

        using var back = Convert(fromPem, ExportFormat.PuttyKey);
        Assert.Equal(rsa.ExportRSAPrivateKey(), ((RSA)back.PrivateKey!).ExportRSAPrivateKey());
    }

    // ---- Things that are not usable ---------------------------------------

    [Fact]
    public void A_public_key_line_is_explained_rather_than_rejected()
    {
        using var result = FileInspector.Inspect(Fixture("ed25519-plain.pub"));

        Assert.Equal(FileKind.PublicKey, result.Kind);
        Assert.Contains("public half of an SSH key", result.Problem);
        Assert.Empty(Exporter.Available(result));
    }

    [Fact]
    public void Damaged_key_files_are_reported_not_thrown()
    {
        using var source = FileInspector.Inspect(Fixture("ed25519-plain.openssh"));
        var ppk = Encoding.UTF8.GetString(Exporter.Export(source, new ExportOptions(ExportFormat.PuttyKey)).Content);
        var openSsh = PemEncoding.Find(FixtureText("ed25519-plain.openssh")) is var found
            ? System.Convert.FromBase64String(FixtureText("ed25519-plain.openssh")[found.Base64Data])
            : [];

        using var changedComment = FileInspector.Inspect(Encoding.UTF8.GetBytes(ppk.Replace("user@test", "someone@else")));
        using var cutShort = FileInspector.Inspect(Encoding.UTF8.GetBytes(ppk[..(ppk.Length / 2)]));
        using var truncated = FileInspector.Inspect(Encoding.UTF8.GetBytes(
            PemEncoding.WriteString("OPENSSH PRIVATE KEY", openSsh[..(openSsh.Length / 2)])));

        foreach (var result in new[] { changedComment, cutShort, truncated })
        {
            Assert.False(result.HasPrivateKey);
            Assert.Contains("damaged or incomplete", result.Problem);
        }
    }

    // ---- The pieces underneath --------------------------------------------

    [Fact]
    public void Blowfish_starting_values_are_the_digits_of_pi()
    {
        var state = BcryptPbkdf.ComputeInitialState();

        Assert.Equal(0x243F6A88u, state[0]);
        Assert.Equal(0x8979FB1Bu, state[17]);
        Assert.Equal(0xD1310BA6u, state[18]);
        Assert.Equal(0x3AC372E6u, state[^1]);
    }

    [Fact]
    public void Built_in_library_is_used_when_no_replacement_is_present()
    {
        var info = CryptoLibrary.Current;

        Assert.False(info.External);
        Assert.Equal(CryptoLibrary.BuiltInVersion, info.Version);
        Assert.Null(info.Rejected);
    }

    [Fact]
    public void Replacement_library_must_be_genuine_and_not_older()
    {
        var folder = Directory.CreateTempSubdirectory("sslkit-lib-").FullName;
        try
        {
            var genuine = Path.Combine(folder, CryptoLibrary.FileName);
            var builtIn = CryptoLibrary.BuiltInVersion;

            Assert.Null(CryptoLibrary.CheckExternal(genuine, builtIn, out var none));
            Assert.Null(none);

            using (var resource = typeof(CryptoLibrary).Assembly.GetManifestResourceStream(CryptoLibrary.FileName)!)
            using (var file = File.Create(genuine))
                resource.CopyTo(file);

            Assert.Null(CryptoLibrary.CheckExternal(genuine, builtIn, out var same));
            Assert.Equal(builtIn, same);
            Assert.Null(CryptoLibrary.CheckExternal(genuine, new Version(builtIn.Major, 0, 0), out var newer));
            Assert.Equal(builtIn, newer);

            Assert.Contains("older than the built-in", CryptoLibrary.CheckExternal(genuine, new Version(builtIn.Major, 99, 0), out var older));
            Assert.Null(older);
            Assert.Contains("only works with version", CryptoLibrary.CheckExternal(genuine, new Version(builtIn.Major - 1, 0, 0), out _));

            var impostor = Path.Combine(folder, "impostor", CryptoLibrary.FileName);
            Directory.CreateDirectory(Path.GetDirectoryName(impostor)!);
            File.Copy(typeof(SshKeyTests).Assembly.Location, impostor);
            Assert.Contains("not an official", CryptoLibrary.CheckExternal(impostor, builtIn, out _));

            File.WriteAllText(impostor, "not a library");
            Assert.Contains("not a usable library", CryptoLibrary.CheckExternal(impostor, builtIn, out _));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }
}
