using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Defaults;

namespace SimpleSSLToolkit.Tests;

public sealed class DefaultsTests : IDisposable
{
    private readonly string _temp = Directory.CreateTempSubdirectory("sslkit-defaults-").FullName;

    public void Dispose() => Directory.Delete(_temp, recursive: true);

    private DefaultsStore Store => new(_temp);

    [Fact]
    public void Missing_file_is_created_with_built_in_values()
    {
        var result = Store.Load();

        Assert.Empty(result.Warnings);
        Assert.Equal(new KeySpec(KeyKind.Rsa, 2048), result.Defaults.DefaultKey);
        Assert.Equal("SHA256", result.Defaults.DefaultHash.Name);

        var text = File.ReadAllText(Store.FilePath);
        Assert.Contains("\"rsaKeySize\": 2048", text);
        Assert.Contains("\"certificateValidityDays\": 365", text);
        Assert.DoesNotContain("defaultKey", text); // Computed values stay out of the file.
    }

    [Fact]
    public void Edited_values_are_used()
    {
        File.WriteAllText(Store.FilePath, """
            {
              // Comments and trailing commas are fine in a hand-edited file.
              "keyType": "ECDSA",
              "ecdsaCurve": "P-384",
              "hash": "SHA384",
              "certificateValidityDays": 200,
            }
            """);

        var result = Store.Load();

        Assert.Empty(result.Warnings);
        Assert.Equal(new KeySpec(KeyKind.Ecdsa, 384), result.Defaults.DefaultKey);
        Assert.Equal("SHA384", result.Defaults.DefaultHash.Name);
        Assert.Equal(200, result.Defaults.CertificateValidityDays);
        Assert.Equal(3650, result.Defaults.AuthorityValidityDays); // Left out, so built-in.
    }

    [Fact]
    public void Invalid_values_fall_back_and_are_reported()
    {
        File.WriteAllText(Store.FilePath, """
            {
              "keyType": "DSA",
              "rsaKeySize": 1024,
              "ecdsaCurve": "P-999",
              "hash": "MD5",
              "certificateValidityDays": 0,
              "authorityValidityDays": -5,
              "minimumRsaKeySize": 512,
              "appUpdateUrl": "http://insecure.example.com",
              "cryptoLibraryUrl": "not a url"
            }
            """);

        var result = Store.Load();
        var d = result.Defaults;

        Assert.Equal(9, result.Warnings.Count);
        Assert.Contains(result.Warnings, w => w.Contains("\"hash\" was \"MD5\""));
        Assert.Equal(("RSA", 2048, "P-256", "SHA256", 365, 3650, 2048),
            (d.KeyType, d.RsaKeySize, d.EcdsaCurve, d.Hash, d.CertificateValidityDays, d.AuthorityValidityDays, d.MinimumRsaKeySize));
        Assert.StartsWith("https://", d.AppUpdateUrl);
        Assert.StartsWith("https://", d.CryptoLibraryUrl);
    }

    [Fact]
    public void Default_key_size_is_raised_to_meet_the_minimum()
    {
        File.WriteAllText(Store.FilePath, """{ "minimumRsaKeySize": 4096 }""");

        var result = Store.Load();

        Assert.Single(result.Warnings);
        Assert.Equal(4096, result.Defaults.RsaKeySize);
    }

    [Theory]
    [InlineData("{ this is not json")]
    [InlineData("null")]
    [InlineData("")]
    public void Damaged_file_gives_built_in_values_and_is_left_alone(string content)
    {
        File.WriteAllText(Store.FilePath, content);

        var result = Store.Load();

        Assert.Single(result.Warnings);
        Assert.Equal(2048, result.Defaults.RsaKeySize);
        Assert.Equal(content, File.ReadAllText(Store.FilePath));
    }
}
