using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Defaults;
using SimpleSSLToolkit.Core.Platform;
using SimpleSSLToolkit.Windows;

namespace SimpleSSLToolkit.Tests;

/// <summary>
/// Exercises the real Windows store of the signed-in user. Every certificate
/// has a unique throwaway name and is removed again, with its key, whatever
/// happens. The trusted root store is never touched: Windows shows a
/// confirmation window for it.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsStoreIntegrationTests : IDisposable
{
    private static readonly CertificateEngine Engine = new(new CryptoDefaults());

    private readonly WindowsCertificateStore _store = new();
    private readonly string _tag = "sslkit-test-" + Guid.NewGuid().ToString("N")[..12];
    private readonly List<(string StoreId, string Thumbprint)> _installed = [];
    private readonly List<SystemKeyReference> _keys = [];

    public void Dispose()
    {
        foreach (var (storeId, thumbprint) in _installed)
        {
            using var store = new X509Store(storeId, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);
            foreach (var certificate in store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false))
            {
                try
                {
                    if (certificate.HasPrivateKey)
                    {
                        using var key = (AsymmetricAlgorithm?)certificate.GetRSAPrivateKey() ?? certificate.GetECDsaPrivateKey();
                        (key as RSACng)?.Key.Delete();
                        (key as ECDsaCng)?.Key.Delete();
                    }
                }
                catch (CryptographicException)
                {
                    // The key is already gone.
                }

                store.Remove(certificate);
                certificate.Dispose();
            }
        }

        foreach (var key in _keys)
            _store.DeleteKey(key);
    }

    private static bool OnWindows => OperatingSystem.IsWindows();

    private X509Certificate2 SelfSigned(KeyKind kind, int size) =>
        Engine.CreateSelfSigned(new CertificateDetails(new SubjectInfo($"{_tag}.example.com")) { Key = new KeySpec(kind, size) }, 2);

    private static AsymmetricAlgorithm KeyOf(X509Certificate2 certificate) =>
        (AsymmetricAlgorithm?)certificate.GetRSAPrivateKey() ?? certificate.GetECDsaPrivateKey()!;

    [Theory]
    [InlineData(KeyKind.Rsa, 2048)]
    [InlineData(KeyKind.Ecdsa, 256)]
    [InlineData(KeyKind.Ecdsa, 384)]
    public void A_certificate_and_key_survive_a_round_trip_through_the_Personal_store(KeyKind kind, int size)
    {
        if (!OnWindows)
            return;

        using var certificate = SelfSigned(kind, size);
        using var key = KeyOf(certificate);
        _installed.Add((StoreKind.Personal, certificate.Thumbprint));

        _store.Install(certificate, key, [], StoreLocationKind.CurrentUser, StoreKind.Personal, exportable: true);

        var entry = Assert.Single(_store.List(StoreLocationKind.CurrentUser, StoreKind.Personal), e => e.Thumbprint == certificate.Thumbprint);
        Assert.True(entry.HasPrivateKey);
        Assert.Equal($"{_tag}.example.com", entry.Name);
        Assert.True(entry.IsSelfSigned);

        using (var export = _store.Export(StoreLocationKind.CurrentUser, StoreKind.Personal, certificate.Thumbprint))
        {
            Assert.False(export.KeyLocked);
            Assert.NotNull(export.PrivateKey);
            Assert.True(CertificateEngine.KeyMatches(certificate, export.PrivateKey));
            Assert.Equal(key.ExportPkcs8PrivateKey().Length > 0, export.PrivateKey.ExportPkcs8PrivateKey().Length > 0);
            Assert.Empty(export.Chain);
        }

        // Removing through the toolkit leaves the key to the test's own clean-up.
        using (var again = new X509Store(StoreKind.Personal, StoreLocation.CurrentUser))
        {
            again.Open(OpenFlags.ReadOnly);
            Assert.Single(again.Certificates.Find(X509FindType.FindByThumbprint, certificate.Thumbprint, false));
        }
    }

    [Fact]
    public void A_key_installed_as_not_exportable_is_reported_as_locked()
    {
        if (!OnWindows)
            return;

        using var certificate = SelfSigned(KeyKind.Rsa, 2048);
        using var key = KeyOf(certificate);
        _installed.Add((StoreKind.Personal, certificate.Thumbprint));

        _store.Install(certificate, key, [], StoreLocationKind.CurrentUser, StoreKind.Personal, exportable: false);

        using var export = _store.Export(StoreLocationKind.CurrentUser, StoreKind.Personal, certificate.Thumbprint);
        Assert.True(export.KeyLocked);
        Assert.Null(export.PrivateKey);
        Assert.Equal(certificate.RawData, export.Certificate.RawData);
    }

    [Theory]
    [InlineData(KeyKind.Rsa, 2048)]
    [InlineData(KeyKind.Ecdsa, 256)]
    public void A_request_made_with_a_Windows_key_completes_into_a_usable_certificate(KeyKind kind, int size)
    {
        if (!OnWindows)
            return;

        var reference = _store.CreateKey(new KeySpec(kind, size), machine: false);
        _keys.Add(reference);

        string csr;
        using (var key = _store.OpenKey(reference))
            csr = Engine.CreateRequestPem(new CertificateDetails(new SubjectInfo($"{_tag}.example.com")), key);

        using var root = Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo($"{_tag} Root")) { Key = new KeySpec(KeyKind.Ecdsa, 256) });
        using var intermediate = Engine.CreateAuthority(new AuthorityDetails(new SubjectInfo($"{_tag} Issuing")) { Key = new KeySpec(KeyKind.Ecdsa, 256), ValidDays = 1825 }, root);
        using var issued = Engine.IssueFromRequest(intermediate, csr, validDays: 2);
        _installed.Add((StoreKind.Personal, issued.Thumbprint));
        _installed.Add((StoreKind.Intermediate, intermediate.Thumbprint));

        _store.InstallForKey(issued, reference, [intermediate, root]);

        // Windows finds the key again from the store alone, as IIS would.
        using (var personal = new X509Store(StoreKind.Personal, StoreLocation.CurrentUser))
        {
            personal.Open(OpenFlags.ReadOnly);
            using var found = Assert.Single(personal.Certificates.Find(X509FindType.FindByThumbprint, issued.Thumbprint, false));
            Assert.True(found.HasPrivateKey);
            using var foundKey = KeyOf(found);
            Assert.True(CertificateEngine.KeyMatches(issued, foundKey));
            var data = "signed by the stored key"u8.ToArray();
            var signature = foundKey switch
            {
                RSA rsa => rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                ECDsa ecdsa => ecdsa.SignData(data, HashAlgorithmName.SHA256),
                _ => throw new InvalidOperationException(),
            };
            Assert.True(kind == KeyKind.Rsa
                ? issued.GetRSAPublicKey()!.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
                : issued.GetECDsaPublicKey()!.VerifyData(data, signature, HashAlgorithmName.SHA256));
        }

        // The intermediate went to the intermediate store; the root was left for the user to decide.
        Assert.Contains(_store.List(StoreLocationKind.CurrentUser, StoreKind.Intermediate), e => e.Thumbprint == intermediate.Thumbprint);
        Assert.DoesNotContain(_store.List(StoreLocationKind.CurrentUser, StoreKind.TrustedRoot), e => e.Thumbprint == root.Thumbprint);

        using var export = _store.Export(StoreLocationKind.CurrentUser, StoreKind.Personal, issued.Thumbprint);
        Assert.NotNull(export.PrivateKey);
        Assert.Contains(export.Chain, c => c.Thumbprint == intermediate.Thumbprint);
    }

    [Fact]
    public void Removing_takes_the_certificate_out_and_a_second_removal_is_explained()
    {
        if (!OnWindows)
            return;

        using var certificate = SelfSigned(KeyKind.Ecdsa, 256);
        _installed.Add(("TrustedPeople", certificate.Thumbprint));
        _store.Install(certificate, null, [], StoreLocationKind.CurrentUser, "TrustedPeople", exportable: true);
        Assert.False(Assert.Single(_store.List(StoreLocationKind.CurrentUser, "TrustedPeople"), e => e.Thumbprint == certificate.Thumbprint).HasPrivateKey);

        _store.Remove(StoreLocationKind.CurrentUser, "TrustedPeople", certificate.Thumbprint);

        Assert.DoesNotContain(_store.List(StoreLocationKind.CurrentUser, "TrustedPeople"), e => e.Thumbprint == certificate.Thumbprint);
        var error = Assert.Throws<StoreAccessException>(() => _store.Remove(StoreLocationKind.CurrentUser, "TrustedPeople", certificate.Thumbprint));
        Assert.Contains("no longer in the store", error.Message);
    }

    [Fact]
    public void Deleting_a_key_removes_it_and_only_toolkit_keys_can_be_deleted()
    {
        if (!OnWindows)
            return;

        var reference = _store.CreateKey(new KeySpec(KeyKind.Ecdsa, 256), machine: false);
        _keys.Add(reference);
        _store.OpenKey(reference).Dispose();

        _store.DeleteKey(reference);
        Assert.Throws<StoreAccessException>(() => _store.OpenKey(reference));
        _store.DeleteKey(reference); // Already gone: not an error.

        // A name the toolkit did not make is refused without touching anything.
        _store.DeleteKey(new SystemKeyReference("SomeoneElsesKey", false));
    }

    [Fact]
    public void Unknown_store_names_are_refused()
    {
        if (!OnWindows)
            return;

        Assert.Throws<StoreAccessException>(() => _store.List(StoreLocationKind.CurrentUser, "AuthRoot"));
    }
}
