using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Library;
using SimpleSSLToolkit.Core.Updates;

namespace SimpleSSLToolkit.Core.Formats;

/// <summary>Certificates the computer already holds that may be some certificate's missing issuer.</summary>
public interface IKnownCertificates
{
    IReadOnlyList<X509Certificate2> All();
}

/// <summary>
/// The operating system's store of intermediate certificates, read once.
/// Windows fills it as it meets them; on Linux it is usually empty.
/// </summary>
public sealed class SystemIntermediates : IKnownCertificates
{
    public static SystemIntermediates Instance { get; } = new();

    private readonly Lazy<IReadOnlyList<X509Certificate2>> _all = new(Load);

    private static IReadOnlyList<X509Certificate2> Load()
    {
        var found = new List<X509Certificate2>();
        foreach (var location in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
        {
            try
            {
                using var store = new X509Store(StoreName.CertificateAuthority, location);
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                found.AddRange(store.Certificates);
            }
            catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException or System.Security.SecurityException)
            {
                // No readable store: nothing is found automatically from it.
            }
        }

        return found;
    }

    public IReadOnlyList<X509Certificate2> All() => _all.Value;
}

/// <param name="Added">The certificates found, nearest the certificate first. Copies: the caller owns them.</param>
/// <param name="Complete">Nothing is missing any more.</param>
/// <param name="Message">What happened, in plain language, ready to show.</param>
public sealed record ChainSearch(IReadOnlyList<X509Certificate2> Added, bool Complete, string Message);

/// <summary>
/// Finds the intermediate certificates a certificate needs: among ones the
/// user supplies, ones already on the computer, or by downloading the issuer
/// from the address the certificate itself names. A candidate is only ever
/// accepted when it really signed the certificate below it.
/// </summary>
public static class ChainBuilder
{
    private const int MaxLinks = 8;
    private const int MaxDownloadBytes = 512 * 1024;

    /// <summary>The name of the issuer still missing above the certificate and what came with it, or null when nothing is.</summary>
    public static string? MissingIssuer(X509Certificate2 certificate, IEnumerable<X509Certificate2> others, ITrustedRoots? trusted = null)
    {
        trusted ??= SystemTrustedRoots.Instance;
        var last = End(certificate, others);
        return CertificateInfo.IsSelfSigned(last) || trusted.ContainsName(last.IssuerName)
            ? null
            : CertificateInfo.DisplayName(last.IssuerName);
    }

    private static X509Certificate2 End(X509Certificate2 certificate, IEnumerable<X509Certificate2> others)
    {
        var chain = LibraryStore.OrderChain(certificate, others.ToList());
        return chain.Count > 0 ? chain[^1] : certificate;
    }

    /// <summary>
    /// Picks from <paramref name="candidates"/> the certificates that continue the chain, in order.
    /// Returns the candidates themselves, not copies. A root this computer already trusts is not added.
    /// </summary>
    public static List<X509Certificate2> Extend(
        X509Certificate2 certificate, IEnumerable<X509Certificate2> have, IEnumerable<X509Certificate2> candidates, ITrustedRoots? trusted = null)
    {
        trusted ??= SystemTrustedRoots.Instance;
        var pool = candidates.ToList();
        var added = new List<X509Certificate2>();
        var current = End(certificate, have);

        while (added.Count < MaxLinks && !CertificateInfo.IsSelfSigned(current) && !trusted.ContainsName(current.IssuerName))
        {
            var below = current;
            var next = pool
                .Where(c => c.SubjectName.RawData.AsSpan().SequenceEqual(below.IssuerName.RawData)
                            && !c.RawData.AsSpan().SequenceEqual(below.RawData)
                            && added.TrueForAll(a => !a.RawData.AsSpan().SequenceEqual(c.RawData)))
                .Select(c => (Certificate: c, Signed: IsSignedBy(below, c)))
                .Where(c => c.Signed != false)
                .OrderByDescending(c => c.Signed == true)
                .ThenByDescending(c => c.Certificate.NotAfter)
                .Select(c => c.Certificate)
                .FirstOrDefault();
            if (next is null || (CertificateInfo.IsSelfSigned(next) && trusted.Contains(next)))
                break;

            added.Add(next);
            current = next;
        }

        return added;
    }

    /// <summary>
    /// Looks for the missing intermediates among certificates already on the computer and,
    /// if they are not there, downloads them from the address each certificate gives for its issuer.
    /// </summary>
    public static async Task<ChainSearch> FindAsync(
        X509Certificate2 certificate, IReadOnlyList<X509Certificate2> have, IEnumerable<X509Certificate2> known,
        IWebFetcher? web, ITrustedRoots? trusted = null, CancellationToken cancel = default)
    {
        trusted ??= SystemTrustedRoots.Instance;
        if (MissingIssuer(certificate, have, trusted) is null)
            return new([], true, "Nothing is missing: the chain is already complete.");

        var added = Extend(certificate, have, known, trusted).Select(Copy).ToList();
        var local = added.Count;
        string? problem = null;
        string? host = null;

        while (web is not null && added.Count < MaxLinks && MissingIssuer(certificate, [.. have, .. added], trusted) is not null)
        {
            var end = End(certificate, [.. have, .. added]);
            var addresses = IssuerAddresses(end);
            if (addresses.Count == 0)
            {
                problem = $"\"{CertificateInfo.DisplayName(end.SubjectName)}\" does not say where its issuer's certificate can be downloaded.";
                break;
            }

            var before = added.Count;
            foreach (var address in addresses)
            {
                try
                {
                    var bytes = await web.GetAsync(address.AbsoluteUri, MaxDownloadBytes, allowHttp: true, cancel).ConfigureAwait(false);
                    var downloaded = CertificateFile.ReadCertificates(bytes);
                    var useful = Extend(certificate, [.. have, .. added], downloaded, trusted);
                    added.AddRange(useful.Select(Copy));
                    foreach (var one in downloaded)
                        one.Dispose();
                    if (useful.Count > 0)
                    {
                        host = address.Host;
                        break;
                    }

                    problem = $"The file at {address.Host} is not the certificate that issued \"{CertificateInfo.DisplayName(end.SubjectName)}\".";
                }
                catch (DownloadException e)
                {
                    problem = e.Message;
                }
                catch (CertificateInputException)
                {
                    problem = $"{address.Host} did not send a certificate.";
                }
            }

            if (added.Count == before)
                break;
        }

        var missing = MissingIssuer(certificate, [.. have, .. added], trusted);
        var names = string.Join(", ", added.Select(c => $"\"{CertificateInfo.DisplayName(c.SubjectName)}\""));
        var where = (local, added.Count - local) switch
        {
            (> 0, 0) => "among the certificates already on this computer",
            (0, > 0) => $"by downloading from {host}, the address the certificate gives for its issuer",
            _ => $"on this computer and by downloading from {host}",
        };

        if (added.Count == 0)
            return new(added, false,
                $"The certificate of \"{missing}\" could not be found automatically. " +
                (problem is null ? "" : problem + " ") +
                "Download the intermediate (also called the CA bundle or chain) from your certificate provider's website and add it here.");

        return missing is null
            ? new(added, true, $"Found {names} {where}. Each was checked to have really signed the certificate below it.")
            : new(added, false, $"Found {names} {where}, but the certificate of \"{missing}\" is still missing. {problem}".TrimEnd());
    }

    private static X509Certificate2 Copy(X509Certificate2 certificate) => X509CertificateLoader.LoadCertificate(certificate.RawData);

    /// <summary>Where a certificate says its issuer's certificate can be downloaded ("CA Issuers").</summary>
    public static IReadOnlyList<Uri> IssuerAddresses(X509Certificate2 certificate)
    {
        var found = new List<Uri>();
        foreach (var extension in certificate.Extensions.Where(e => e.Oid?.Value == "1.3.6.1.5.5.7.1.1"))
        {
            try
            {
                var access = extension as X509AuthorityInformationAccessExtension
                             ?? new X509AuthorityInformationAccessExtension(extension.RawData, extension.Critical);
                foreach (var text in access.EnumerateCAIssuersUris())
                {
                    if (Uri.TryCreate(text, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps))
                        found.Add(uri);
                }
            }
            catch (CryptographicException)
            {
                // An unreadable extension gives no address.
            }
        }

        return found;
    }

    /// <summary>
    /// Whether <paramref name="issuer"/>'s key made the signature on <paramref name="certificate"/>.
    /// Null when the signature is of a kind this check does not cover; the names then decide.
    /// </summary>
    public static bool? IsSignedBy(X509Certificate2 certificate, X509Certificate2 issuer)
    {
        try
        {
            var outer = new AsnReader(certificate.RawData, AsnEncodingRules.DER).ReadSequence();
            var signed = outer.ReadEncodedValue().ToArray();
            var algorithm = outer.ReadSequence().ReadObjectIdentifier();
            var signature = outer.ReadBitString(out _);

            HashAlgorithmName? hash = algorithm switch
            {
                "1.2.840.113549.1.1.5" or "1.2.840.10045.4.1" => HashAlgorithmName.SHA1,
                "1.2.840.113549.1.1.11" or "1.2.840.10045.4.3.2" => HashAlgorithmName.SHA256,
                "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" => HashAlgorithmName.SHA384,
                "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" => HashAlgorithmName.SHA512,
                _ => null,
            };
            if (hash is not { } name)
                return null;

            if (algorithm.StartsWith("1.2.840.113549.", StringComparison.Ordinal))
            {
                using var rsa = issuer.GetRSAPublicKey();
                return rsa?.VerifyData(signed, signature, name, RSASignaturePadding.Pkcs1) ?? false;
            }

            using var ecdsa = issuer.GetECDsaPublicKey();
            return ecdsa?.VerifyData(signed, signature, name, DSASignatureFormat.Rfc3279DerSequence) ?? false;
        }
        catch (Exception e) when (e is AsnContentException or CryptographicException)
        {
            return false;
        }
    }
}