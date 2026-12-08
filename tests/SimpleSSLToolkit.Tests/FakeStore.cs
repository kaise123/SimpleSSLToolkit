using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Platform;

namespace SimpleSSLToolkit.Tests;

/// <summary>A certificate store held in memory, behaving like the Windows one as far as the screens can tell.</summary>
public sealed class FakeStore : ICertificateStore
{
    public sealed record Held(X509Certificate2 Certificate, byte[]? Pkcs8, bool Exportable, string? KeyName);

    private readonly Dictionary<(StoreLocationKind, string), List<Held>> _stores = [];

    public Dictionary<string, AsymmetricAlgorithm> Keys { get; } = [];

    public bool IsElevated { get; set; }

    public List<Held> Contents(StoreLocationKind location, string storeId) =>
        _stores.TryGetValue((location, storeId), out var list) ? list : _stores[(location, storeId)] = [];

    private void CheckWritable(StoreLocationKind location)
    {
        if (location == StoreLocationKind.LocalMachine && !IsElevated)
            throw new StoreAccessException("Windows refused: changing this computer's certificates needs administrator rights.");
    }

    public IReadOnlyList<StoreEntry> List(StoreLocationKind location, string storeId) =>
        Contents(location, storeId)
            .Select(h => StoreEntry.From(h.Certificate) with { HasPrivateKey = h.Pkcs8 is not null || h.KeyName is not null })
            .OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

    public void Install(
        X509Certificate2 certificate, AsymmetricAlgorithm? privateKey, IEnumerable<X509Certificate2> intermediates,
        StoreLocationKind location, string storeId, bool exportable)
    {
        CheckWritable(location);
        if (privateKey is not null && !CertificateEngine.KeyMatches(certificate, privateKey))
            throw new CertificateInputException("PrivateKey", "This private key does not belong to this certificate.");

        Put(location, storeId, new Held(X509CertificateLoader.LoadCertificate(certificate.RawData), privateKey?.ExportPkcs8PrivateKey(), exportable, null));
        AddIntermediates(certificate, intermediates, location);
    }

    public StoreExport Export(StoreLocationKind location, string storeId, string thumbprint)
    {
        var held = Find(location, storeId, thumbprint);
        AsymmetricAlgorithm? key = null;
        var pkcs8 = held.Pkcs8 ?? (held.KeyName is { } name ? Keys[name].ExportPkcs8PrivateKey() : null);
        if (pkcs8 is not null && held.Exportable)
        {
            key = held.Certificate.GetRSAPublicKey() is not null ? RSA.Create() : ECDsa.Create();
            key.ImportPkcs8PrivateKey(pkcs8, out _);
        }

        return new StoreExport(X509CertificateLoader.LoadCertificate(held.Certificate.RawData), key, [], pkcs8 is not null && !held.Exportable);
    }

    public void Remove(StoreLocationKind location, string storeId, string thumbprint)
    {
        CheckWritable(location);
        Contents(location, storeId).Remove(Find(location, storeId, thumbprint));
    }

    public SystemKeyReference CreateKey(KeySpec spec, bool machine)
    {
        CheckWritable(machine ? StoreLocationKind.LocalMachine : StoreLocationKind.CurrentUser);
        var name = "Fake-" + Guid.NewGuid().ToString("N");
        Keys[name] = spec.Kind == KeyKind.Rsa
            ? RSA.Create(spec.Size)
            : ECDsa.Create(spec.Size switch { 384 => ECCurve.NamedCurves.nistP384, 521 => ECCurve.NamedCurves.nistP521, _ => ECCurve.NamedCurves.nistP256 });
        return new SystemKeyReference(name, machine);
    }

    public AsymmetricAlgorithm OpenKey(SystemKeyReference key)
    {
        if (!Keys.TryGetValue(key.Name, out var held))
            throw new StoreAccessException("Windows reported a problem: the key does not exist.");

        AsymmetricAlgorithm copy = held is RSA ? RSA.Create() : ECDsa.Create();
        copy.ImportPkcs8PrivateKey(held.ExportPkcs8PrivateKey(), out _);
        return copy;
    }

    public void DeleteKey(SystemKeyReference key) => Keys.Remove(key.Name);

    public void InstallForKey(X509Certificate2 certificate, SystemKeyReference key, IEnumerable<X509Certificate2> intermediates)
    {
        var location = key.Machine ? StoreLocationKind.LocalMachine : StoreLocationKind.CurrentUser;
        CheckWritable(location);
        Put(location, StoreKind.Personal, new Held(X509CertificateLoader.LoadCertificate(certificate.RawData), null, true, key.Name));
        AddIntermediates(certificate, intermediates, location);
    }

    private void Put(StoreLocationKind location, string storeId, Held held)
    {
        var list = Contents(location, storeId);
        list.RemoveAll(h => h.Certificate.Thumbprint == held.Certificate.Thumbprint);
        list.Add(held);
    }

    private void AddIntermediates(X509Certificate2 certificate, IEnumerable<X509Certificate2> intermediates, StoreLocationKind location)
    {
        foreach (var link in intermediates.Where(c => CertificateInfo.IsAuthority(c) && !CertificateInfo.IsSelfSigned(c) && c.Thumbprint != certificate.Thumbprint))
            Put(location, StoreKind.Intermediate, new Held(X509CertificateLoader.LoadCertificate(link.RawData), null, false, null));
    }

    private Held Find(StoreLocationKind location, string storeId, string thumbprint) =>
        Contents(location, storeId).FirstOrDefault(h => string.Equals(h.Certificate.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase))
        ?? throw new StoreAccessException("That certificate is no longer in the store. It may have been removed by another program.");
}
