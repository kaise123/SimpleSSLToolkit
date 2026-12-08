using System.Security.Cryptography;

namespace SimpleSSLToolkit.Core.Certificates;

public enum KeyKind
{
    Rsa,
    Ecdsa,
}

/// <param name="Kind">The key algorithm.</param>
/// <param name="Size">RSA: bits (2048, 3072, 4096, 8192). ECDSA: curve size (256, 384, 521).</param>
public sealed record KeySpec(KeyKind Kind, int Size);

/// <summary>What the certificate will be used for. Decides its usage flags.</summary>
public enum CertificatePurpose
{
    /// <summary>A website or other server (TLS server authentication).</summary>
    Server,

    /// <summary>Identifying a user or device to a server (TLS client authentication).</summary>
    Client,

    /// <summary>Both of the above, for services that talk to each other.</summary>
    ServerAndClient,

    /// <summary>Signing software.</summary>
    CodeSigning,
}

/// <summary>Who or what the certificate is for. Only the common name is required.</summary>
public sealed record SubjectInfo(string CommonName)
{
    public string? Organization { get; init; }
    public string? OrganizationalUnit { get; init; }
    public string? Locality { get; init; }
    public string? State { get; init; }

    /// <summary>Two-letter country code, e.g. GB.</summary>
    public string? Country { get; init; }

    public string? Email { get; init; }
}

/// <summary>Everything needed for a request or a certificate. Null means "use the default".</summary>
public sealed record CertificateDetails(SubjectInfo Subject)
{
    /// <summary>Extra domain names or IP addresses. The common name is added automatically for servers.</summary>
    public IReadOnlyList<string> AlternativeNames { get; init; } = [];

    public CertificatePurpose Purpose { get; init; } = CertificatePurpose.Server;
    public KeySpec? Key { get; init; }
    public HashAlgorithmName? Hash { get; init; }
}

public sealed record AuthorityDetails(SubjectInfo Subject)
{
    public KeySpec? Key { get; init; }
    public HashAlgorithmName? Hash { get; init; }
    public int? ValidDays { get; init; }

    /// <summary>
    /// How many levels of further authorities may sit below this one.
    /// Null means no limit; 0 means it may only sign end certificates.
    /// </summary>
    public int? PathLength { get; init; }
}

/// <param name="CsrPem">The request to send to the certificate provider.</param>
/// <param name="PrivateKeyPem">The matching private key (PKCS#8), to keep until the certificate comes back.</param>
public sealed record CertificateRequestResult(string CsrPem, string PrivateKeyPem);

/// <summary>
/// A problem with what the user entered, worded so it can be shown as it is.
/// </summary>
public sealed class CertificateInputException(string field, string message) : Exception(message)
{
    /// <summary>Which input is wrong, e.g. "CommonName", so the UI can point at it.</summary>
    public string Field { get; } = field;
}
