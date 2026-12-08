using System.Security.Cryptography.X509Certificates;

namespace SimpleSSLToolkit.Core.Checker;

/// <param name="Host">A name or an IP address.</param>
/// <param name="ServerName">The name to ask for and to check the certificate against, when it differs from <paramref name="Host"/>.</param>
public sealed record TlsTarget(string Host, int Port, ServiceKind Service = ServiceKind.Auto, string? ServerName = null)
{
    /// <summary>The name the certificate has to be valid for.</summary>
    public string CheckedName => string.IsNullOrWhiteSpace(ServerName) ? Host : ServerName.Trim();
}

public enum Severity
{
    Good,
    Info,
    Warning,
    Bad,
}

/// <param name="Title">The finding in a few words.</param>
/// <param name="Detail">What it means and what to do, in plain language.</param>
public sealed record CheckFinding(Severity Severity, string Title, string Detail);

/// <param name="Supported">Null when it could not be tested.</param>
/// <param name="Preferred">The cipher suite the server picks when offered everything.</param>
public sealed record ProtocolResult(ushort Id, string Name, bool? Supported, CipherSuite? Preferred, string? Note);

/// <summary>Everything learnt about the certificate the server presented and the chain it sent with it.</summary>
public sealed class CertificateAssessment : IDisposable
{
    public required X509Certificate2 Leaf { get; init; }

    /// <summary>The other certificates, in the order the server sent them.</summary>
    public required IReadOnlyList<X509Certificate2> Sent { get; init; }

    public bool NameMatches { get; init; }
    public bool Expired { get; init; }
    public bool NotYetValid { get; init; }
    public int DaysLeft { get; init; }
    public bool SelfSigned { get; init; }

    /// <summary>This computer accepts the chain as leading to a root it trusts.</summary>
    public bool Trusted { get; init; }

    /// <summary>
    /// Set when the trust does not come from this computer but from a certificate the caller
    /// vouched for (one kept in My certificates): the name of that certificate.
    /// </summary>
    public string? TrustedThrough { get; init; }

    /// <summary>Why not, in plain language, when not trusted for a reason other than the dates or the name.</summary>
    public string? TrustProblem { get; init; }

    /// <summary>The issuer whose certificate the server should have sent but did not.</summary>
    public string? MissingIssuer { get; init; }

    public bool RootSent { get; init; }
    public bool OutOfOrder { get; init; }
    public int Unrelated { get; init; }
    public string KeyDescription { get; init; } = "";
    public int RsaBits { get; init; }
    public string SignatureAlgorithm { get; init; } = "";

    /// <summary>Signed with SHA-1 or MD5, somewhere below the root.</summary>
    public string? WeakSignature { get; init; }

    public void Dispose()
    {
        Leaf.Dispose();
        foreach (var one in Sent)
            one.Dispose();
    }
}

/// <summary>One of the addresses a name leads to, and the certificate found there.</summary>
public sealed class AddressResult
{
    public required string Address { get; init; }

    /// <summary>This is the address the full check was run against.</summary>
    public bool Checked { get; init; }

    /// <summary>A TLS connection was made and a certificate read.</summary>
    public bool Reached { get; init; }

    /// <summary>Why not, when not reached.</summary>
    public string? Problem { get; init; }

    /// <summary>It presents exactly the certificate the checked address does.</summary>
    public bool SameCertificate { get; init; }

    public string? CertificateName { get; init; }
    public DateTimeOffset? NotAfter { get; init; }
    public bool Expired { get; init; }
    public bool NameMatches { get; init; }

    /// <summary>The certificate found there is one that software would refuse.</summary>
    public bool Faulty => Reached && (Expired || !NameMatches);
}

public enum RevocationState
{
    /// <summary>The authority was asked and has no revocation on record.</summary>
    Good,
    Revoked,

    /// <summary>The authority could not be reached or gave no answer.</summary>
    Unknown,

    /// <summary>The certificate names nowhere to ask.</summary>
    NoInformation,
}

/// <param name="Message">The outcome in plain language, ready to show.</param>
public sealed record RevocationResult(RevocationState State, string Message);

/// <summary>The result of checking one server.</summary>
public sealed class TlsReport : IDisposable
{
    public required TlsTarget Target { get; init; }
    public string Address { get; set; } = "";
    public ServiceKind Service { get; set; }
    public DateTimeOffset CheckedAt { get; set; }
    public TimeSpan Took { get; set; }

    /// <summary>Set when nothing could be learnt: the reason, ready to show.</summary>
    public string? Failure { get; set; }

    /// <summary>Only the certificate was looked at: there are no protocol results and no grade.</summary>
    public bool CertificateOnly { get; set; }

    /// <summary>Every address the name leads to, the checked one first. One entry or none when there is only one.</summary>
    public List<AddressResult> Addresses { get; } = [];

    /// <summary>Set once the authority has been asked whether the certificate was revoked.</summary>
    public RevocationResult? Revocation { get; set; }

    public List<ProtocolResult> Protocols { get; } = [];

    public bool Supports(ushort version) => Protocols.Any(p => p.Id == version && p.Supported == true);

    /// <summary>Insecure and weak suites the server agreed to, with the protocol version it agreed under.</summary>
    public List<(CipherSuite Suite, string Protocol)> InsecureAccepted { get; } = [];
    public List<(CipherSuite Suite, string Protocol)> WeakAccepted { get; } = [];

    /// <summary>Every suite accepted, by protocol, when the full list was asked for.</summary>
    public Dictionary<string, List<CipherSuite>> AllCiphers { get; } = [];

    /// <summary>The server takes a connection that has no forward secrecy when nothing else is offered.</summary>
    public bool? AcceptsWithoutForwardSecrecy { get; set; }

    /// <summary>Modern authenticated encryption is available (always so with TLS 1.3).</summary>
    public bool? HasAead { get; set; }

    public int? DhBits { get; set; }
    public string? Curve { get; set; }
    public bool Compression { get; set; }
    public bool? SecureRenegotiation { get; set; }
    public bool? StaplingOffered { get; set; }

    /// <summary>How an ordinary program on this computer connects.</summary>
    public string? ClientProtocol { get; set; }
    public string? ClientCipher { get; set; }
    public string? ClientProblem { get; set; }

    public bool IsHttp { get; set; }
    public string? ServerSoftware { get; set; }
    public string? Hsts { get; set; }
    public long? HstsMaxAge { get; set; }

    public CertificateAssessment? Certificate { get; set; }

    /// <summary>A+, A, B, C or F; T when the certificate is not trusted; empty when nothing could be graded.</summary>
    public string Grade { get; set; } = "";

    /// <summary>With grade T: the grade the configuration would get if the certificate were trusted.</summary>
    public string? GradeIgnoringTrust { get; set; }

    public List<CheckFinding> Findings { get; } = [];

    public void Dispose() => Certificate?.Dispose();
}