using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SimpleSSLToolkit.Core.Certificates;

namespace SimpleSSLToolkit.Core.Checker;

/// <summary>
/// Asks a certificate's authority whether it has been revoked, at the address
/// the certificate itself names (OCSP, or the authority's revocation list).
/// This goes online, so it only ever runs when asked for.
/// </summary>
public static class RevocationCheck
{
    /// <summary>The certificate carries an address to ask at.</summary>
    public static bool SaysWhereToAsk(X509Certificate2 certificate)
    {
        foreach (var extension in certificate.Extensions)
        {
            if (extension.Oid?.Value == "2.5.29.31") // Revocation list addresses.
                return true;
            if (extension is X509AuthorityInformationAccessExtension access && access.EnumerateOcspUris().Any())
                return true;
        }

        return false;
    }

    /// <param name="sent">The other certificates the server sent: the issuer is needed to verify the answer.</param>
    public static Task<RevocationResult> CheckAsync(X509Certificate2 certificate, IReadOnlyList<X509Certificate2> sent, CancellationToken cancel = default) =>
        Task.Run(() => Check(certificate, sent), cancel);

    private static RevocationResult Check(X509Certificate2 certificate, IReadOnlyList<X509Certificate2> sent)
    {
        if (CertificateInfo.IsSelfSigned(certificate))
            return new(RevocationState.NoInformation, "A self-signed certificate cannot be revoked: there is no authority above it to do so.");
        if (!SaysWhereToAsk(certificate))
            return new(RevocationState.NoInformation,
                "The certificate does not name anywhere to ask, so it cannot be checked. That is usual for certificates from a private or internal authority.");

        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.EndCertificateOnly;
        chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(15);
        // Only the revocation answer matters here; trust and dates are judged elsewhere.
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority | X509VerificationFlags.IgnoreNotTimeValid;
        foreach (var one in sent)
            chain.ChainPolicy.ExtraStore.Add(one);

        try
        {
            chain.Build(certificate);
            var flags = chain.ChainStatus.Aggregate(X509ChainStatusFlags.NoError, (all, s) => all | s.Status);
            return Judge(flags);
        }
        catch (CryptographicException e)
        {
            return new(RevocationState.Unknown, $"The check could not be carried out: {e.Message}");
        }
        finally
        {
            foreach (var element in chain.ChainElements)
                element.Certificate.Dispose();
        }
    }

    internal static RevocationResult Judge(X509ChainStatusFlags flags)
    {
        if (flags.HasFlag(X509ChainStatusFlags.Revoked))
            return new(RevocationState.Revoked,
                "The authority has revoked this certificate. Software that checks will refuse it. Find out why it was revoked, then have a new certificate issued and installed.");
        if (flags.HasFlag(X509ChainStatusFlags.PartialChain))
            return new(RevocationState.Unknown,
                "The answer could not be verified because the certificate of the issuing authority is missing. Once the server sends its intermediate certificate, try again.");
        if ((flags & (X509ChainStatusFlags.RevocationStatusUnknown | X509ChainStatusFlags.OfflineRevocation)) != 0)
            return new(RevocationState.Unknown,
                "The authority's revocation service could not be reached or gave no answer, so nothing is known either way. Check that this computer can reach the internet and try again later.");
        return new(RevocationState.Good, "The authority was asked just now and has not revoked this certificate.");
    }
}
