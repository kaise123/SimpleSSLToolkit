using SimpleSSLToolkit.Core;

namespace SimpleSSLToolkit.Tests;

public sealed class FilePrivacyTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("sslkit-privacy-").FullName;

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    [Theory]
    [InlineData("server.key", "anything", true)]
    [InlineData("server.pfx", "anything", true)]
    [InlineData("id.ppk", "anything", true)]
    [InlineData("bundle.pem", "-----BEGIN CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----", true)]
    [InlineData("id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----", true)]
    [InlineData("bundle.pem", "-----BEGIN CERTIFICATE-----", false)]
    [InlineData("server.crt", "-----BEGIN CERTIFICATE-----", false)]
    [InlineData("id.pub", "ssh-ed25519 AAAA", false)]
    [InlineData("request.csr", "-----BEGIN CERTIFICATE REQUEST-----", false)]
    public void Files_with_a_private_key_are_recognised(string name, string text, bool expected) =>
        Assert.Equal(expected, FilePrivacy.HoldsPrivateKey(name, System.Text.Encoding.ASCII.GetBytes(text)));

    [Fact]
    public async Task A_key_file_is_written_for_its_owner_alone_and_a_certificate_is_left_readable()
    {
        var key = Path.Combine(_folder, "server.key");
        var certificate = Path.Combine(_folder, "server.crt");
        await FilePrivacy.WriteAsync(key, "-----BEGIN PRIVATE KEY-----"u8.ToArray());
        await FilePrivacy.WriteAsync(certificate, "-----BEGIN CERTIFICATE-----"u8.ToArray());

        Assert.Equal("-----BEGIN PRIVATE KEY-----", File.ReadAllText(key));
        if (OperatingSystem.IsWindows())
            return;

        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(key));
        Assert.True(File.GetUnixFileMode(certificate).HasFlag(UnixFileMode.UserRead));
    }

    [Fact]
    public void The_data_folder_is_closed_to_other_users()
    {
        var data = AppPaths.ResolveDataDirectory(_folder, _folder);

        Assert.Equal(Path.Combine(_folder, "Data"), data);
        if (!OperatingSystem.IsWindows())
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(data));
    }
}