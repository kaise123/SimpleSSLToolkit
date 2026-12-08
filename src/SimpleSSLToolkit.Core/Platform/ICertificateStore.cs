using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SimpleSSLToolkit.Core.Certificates;

namespace SimpleSSLToolkit.Core.Platform;

public enum StoreLocationKind
{
    /// <summary>Certificates for the signed-in user only.</summary>
    CurrentUser,

    /// <summary>Certificates for the whole computer. Changing them needs administrator rights.</summary>
    LocalMachine,
}

/// <param name="Id">The system's name for the store, e.g. "My".</param>
/// <param name="Label">The name Windows shows for it, e.g. "Personal".</param>
/// <param name="Purpose">One sentence on what belongs in it.</param>
public sealed record StoreKind(string Id, string Label, string Purpose)
{
    public const string Personal = "My";
    public const string TrustedRoot = "Root";
    public const string Intermediate = "CA";

    public static IReadOnlyList<StoreKind> All { get; } =
    [
        new(Personal, "Personal", "Your own certificates with their private keys. IIS, Remote Desktop and most Windows software look here."),
        new(TrustedRoot, "Trusted Root Certification Authorities", "Root authorities this machine trusts completely. Install your own authority's certificate here."),
        new(Intermediate, "Intermediate Certification Authorities", "Authorities that sit between a root and your certificate."),
        new("TrustedPeople", "Trusted People", "Individual certificates trusted directly, such as a self-signed certificate of another machine."),
        new("TrustedPublisher", "Trusted Publishers", "Code-signing certificates whose software is trusted to run."),
    ];
}

/// <summary>One certificate in a system store.</summary>
public sealed record StoreEntry(
    string Thumbprint,
    string Name,
    string Subject,
    string Issuer,
    IReadOnlyList<string> Names,
    string KeyDescription,
    DateTimeOffset NotBefore,
    DateTimeOffset NotAfter,
    bool HasPrivateKey,
    bool IsAuthority,
    bool IsSelfSigned)
{
    public static StoreEntry From(X509Certificate2 certificate) => new(
        certificate.Thumbprint,
        CertificateInfo.DisplayName(certificate.SubjectName),
        certificate.SubjectName.Name,
        CertificateInfo.DisplayName(certificate.IssuerName),
        CertificateInfo.Names(certificate.Extensions),
        CertificateInfo.DescribeKey(certificate.PublicKey),
        new DateTimeOffset(certificate.NotBefore.ToUniversalTime()),
        new DateTimeOffset(certificate.NotAfter.ToUniversalTime()),
        certificate.HasPrivateKey,
        CertificateInfo.IsAuthority(certificate),
        CertificateInfo.IsSelfSigned(certificate));
}

/// <summary>A private key that lives in the system's key storage rather than in a file.</summary>
/// <param name="Name">The key's name in the system.</param>
/// <param name="Machine">True when it belongs to the computer rather than the user.</param>
public sealed record SystemKeyReference(string Name, bool Machine);

/// <summary>A certificate taken out of a system store.</summary>
/// <param name="PrivateKey">Null when the store has no key for it, or the key may not leave the store.</param>
/// <param name="Chain">The authorities above it that the system knows about, nearest first.</param>
/// <param name="KeyLocked">The certificate has a key, but it was installed as not exportable.</param>
public sealed record StoreExport(
    X509Certificate2 Certificate, AsymmetricAlgorithm? PrivateKey, IReadOnlyList<X509Certificate2> Chain, bool KeyLocked) : IDisposable
{
    public void Dispose()
    {
        Certificate.Dispose();
        PrivateKey?.Dispose();
        foreach (var certificate in Chain)
            certificate.Dispose();
    }
}

/// <summary>A problem reaching the system store, worded so it can be shown as it is.</summary>
public sealed class StoreAccessException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>
/// The operating system's certificate store. Everything specific to Windows
/// sits behind this; where it is null, the store features are hidden.
/// </summary>
public interface ICertificateStore
{
    /// <summary>True when running with administrator rights, which the computer's stores need.</summary>
    bool IsElevated { get; }

    /// <summary>Sorted by name. Certificates that cannot be read are skipped.</summary>
    IReadOnlyList<StoreEntry> List(StoreLocationKind location, string storeId);

    /// <summary>
    /// Puts a certificate in a store, with its private key when one is given.
    /// Intermediates are added to the intermediate store of the same location.
    /// </summary>
    void Install(
        X509Certificate2 certificate, AsymmetricAlgorithm? privateKey, IEnumerable<X509Certificate2> intermediates,
        StoreLocationKind location, string storeId, bool exportable);

    StoreExport Export(StoreLocationKind location, string storeId, string thumbprint);

    /// <summary>Removes the certificate from the store. Its private key, if any, is left in the system.</summary>
    void Remove(StoreLocationKind location, string storeId, string thumbprint);

    /// <summary>Makes a new private key that is kept by the system.</summary>
    SystemKeyReference CreateKey(KeySpec spec, bool machine);

    AsymmetricAlgorithm OpenKey(SystemKeyReference key);

    void DeleteKey(SystemKeyReference key);

    /// <summary>Installs a certificate in the Personal store, attached to a key the system already holds.</summary>
    void InstallForKey(X509Certificate2 certificate, SystemKeyReference key, IEnumerable<X509Certificate2> intermediates);
}
