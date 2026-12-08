using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Library;

namespace SimpleSSLToolkit.Core.Formats;

/// <summary>Answers "is this a root the system already trusts?". Behind an interface so checks can be tested.</summary>
public interface ITrustedRoots
{
    bool Contains(X509Certificate2 certificate);

    /// <summary>True when a trusted root has exactly this name.</summary>
    bool ContainsName(X500DistinguishedName name);
}

/// <summary>The operating system's trusted root store, read once.</summary>
public sealed class SystemTrustedRoots : ITrustedRoots
{
    public static SystemTrustedRoots Instance { get; } = new();

    private readonly Lazy<(HashSet<string> Thumbprints, HashSet<string> Names)> _roots = new(Load);

    private static (HashSet<string>, HashSet<string>) Load()
    {
        var thumbprints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var location in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
        {
            try
            {
                using var store = new X509Store(StoreName.Root, location);
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                foreach (var certificate in store.Certificates)
                {
                    thumbprints.Add(certificate.Thumbprint);
                    names.Add(Convert.ToHexString(certificate.SubjectName.RawData));
                    certificate.Dispose();
                }
            }
            catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException or System.Security.SecurityException)
            {
                // Without a readable root store nothing is treated as already trusted.
            }
        }

        return (thumbprints, names);
    }

    public bool Contains(X509Certificate2 certificate) => _roots.Value.Thumbprints.Contains(certificate.Thumbprint);

    public bool ContainsName(X500DistinguishedName name) => _roots.Value.Names.Contains(Convert.ToHexString(name.RawData));
}

public enum ChainIssue
{
    MissingIntermediate,
    ChainStopsShort,
    TrustedRootIncluded,
    PrivateRootIncluded,
    UnrelatedCertificates,
    Expired,
    NotYetValid,
    IntermediateExpired,
    KeyDoesNotMatch,
}

/// <param name="Serious">True when the exported file is likely not to work as it is.</param>
public sealed record ChainFinding(ChainIssue Issue, string Message, bool Serious);

/// <summary>What stands between a certificate and its root, and anything about it worth telling the user.</summary>
/// <param name="Intermediates">The authorities between the certificate and the root, nearest first.</param>
/// <param name="Root">The root certificate, when the file includes it.</param>
/// <param name="RootIsTrusted">The included root is one this system already trusts.</param>
public sealed record ChainReport(
    IReadOnlyList<X509Certificate2> Intermediates, X509Certificate2? Root, bool RootIsTrusted, IReadOnlyList<ChainFinding> Findings)
{
    public static ChainReport Empty { get; } = new([], null, false, []);

    public bool HasRoot => Root is not null;
}

/// <summary>
/// Looks at a certificate and the others that came with it and says, in plain
/// language, whether anything a server needs is missing or anything is there
/// that should not be.
/// </summary>
public static class ChainCheck
{
    public static ChainReport Analyse(FileContents contents, ITrustedRoots? trusted = null, TimeProvider? clock = null)
    {
        if (contents.Certificate is not { } certificate)
            return ChainReport.Empty;

        trusted ??= SystemTrustedRoots.Instance;
        var now = (clock ?? TimeProvider.System).GetUtcNow();
        var findings = new List<ChainFinding>();
        var name = CertificateInfo.DisplayName(certificate.SubjectName);

        if (contents.PrivateKey is { } key && !CertificateEngine.KeyMatches(certificate, key))
            findings.Add(new(ChainIssue.KeyDoesNotMatch,
                "The private key in this file does not belong to the certificate. A server given this pair will refuse to start or will not use the certificate.", true));

        if (now >= new DateTimeOffset(certificate.NotAfter.ToUniversalTime()))
            findings.Add(new(ChainIssue.Expired,
                $"This certificate expired on {certificate.NotAfter:d MMMM yyyy}. It can still be exported, but browsers and other software will reject it.", true));
        else if (now < new DateTimeOffset(certificate.NotBefore.ToUniversalTime()))
            findings.Add(new(ChainIssue.NotYetValid,
                $"This certificate is not valid until {certificate.NotBefore:d MMMM yyyy}. Software will reject it before then.", true));

        var chain = LibraryStore.OrderChain(certificate, contents.Others.ToList());
        var root = chain.Count > 0 && CertificateInfo.IsSelfSigned(chain[^1]) ? chain[^1] : null;
        var intermediates = root is null ? chain : chain[..^1];
        var rootIsTrusted = root is not null && trusted.Contains(root);

        foreach (var link in intermediates.Where(c => now >= new DateTimeOffset(c.NotAfter.ToUniversalTime())))
            findings.Add(new(ChainIssue.IntermediateExpired,
                $"The intermediate certificate \"{CertificateInfo.DisplayName(link.SubjectName)}\" expired on {link.NotAfter:d MMMM yyyy}. Ask your certificate provider for its current intermediate certificate.", true));

        // Is anything missing between the last certificate we have and a root?
        var last = chain.Count > 0 ? chain[^1] : certificate;
        if (!CertificateInfo.IsSelfSigned(last) && !trusted.ContainsName(last.IssuerName))
        {
            var issuer = CertificateInfo.DisplayName(last.IssuerName);
            if (chain.Count == 0)
                findings.Add(new(ChainIssue.MissingIntermediate,
                    $"The intermediate certificate is missing. \"{name}\" was issued by \"{issuer}\", which is not in this file. " +
                    "Without it many browsers, phones and programs will not trust the certificate, even though it may look fine on your own machine. " +
                    "Download the intermediate (sometimes called the CA bundle or chain) from your certificate provider and open it together with the certificate.", true));
            else
                findings.Add(new(ChainIssue.ChainStopsShort,
                    $"The chain may be incomplete. It ends at \"{CertificateInfo.DisplayName(last.SubjectName)}\", issued by \"{issuer}\", which is neither in this file nor a root this computer trusts. " +
                    "If that is your own authority's root this is fine; otherwise another intermediate certificate is missing.", false));
        }

        if (root is not null)
        {
            var rootName = CertificateInfo.DisplayName(root.SubjectName);
            findings.Add(rootIsTrusted
                ? new(ChainIssue.TrustedRootIncluded,
                    $"The root certificate \"{rootName}\" is included, and it should not be. Devices already have it, as this computer does, so sending it only makes every connection larger and some checking tools report it as a fault. " +
                    "It is left out of what you save unless you choose to include it.", false)
                : new(ChainIssue.PrivateRootIncluded,
                    $"The root certificate \"{rootName}\" is included. This computer does not trust it, so it is probably your own authority's. " +
                    "A server never needs to send its root: each device must instead have the root installed as trusted. Include it only if the product you are setting up asks for the full chain.", false));
        }

        var unrelated = contents.Others.Count(c => !chain.Contains(c));
        if (unrelated > 0)
            findings.Add(new(ChainIssue.UnrelatedCertificates,
                (unrelated == 1 ? "1 certificate in this file is" : $"{unrelated} certificates in this file are") +
                $" not part of the chain for \"{name}\" and will be left out of what you save.", false));

        return new ChainReport(intermediates, root, rootIsTrusted, findings);
    }
}
