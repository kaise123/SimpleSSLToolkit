using System.Security.Cryptography.X509Certificates;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Formats;
using SimpleSSLToolkit.Core.Library;

namespace SimpleSSLToolkit.Core.Checker;

/// <summary>Treats a fixed set of certificates as the trusted roots (used when checking against chosen roots).</summary>
public sealed class RootSet(X509Certificate2Collection roots) : ITrustedRoots
{
    public bool Contains(X509Certificate2 certificate) => roots.Any(r => r.RawData.AsSpan().SequenceEqual(certificate.RawData));

    public bool ContainsName(X500DistinguishedName name) => roots.Any(r => r.SubjectName.RawData.AsSpan().SequenceEqual(name.RawData));
}

/// <summary>Judges a certificate as a server presented it: the name, the dates, the trust and the chain that came with it.</summary>
public static class CertificateInspector
{
    /// <param name="sent">The other certificates the server sent, in its order. Ownership passes to the result.</param>
    /// <param name="customRoots">Trust only these roots instead of the system's (for private authorities, and for tests).</param>
    /// <param name="extraRoots">
    /// Certificates the user vouches for, tried when the system's own roots do not lead to trust:
    /// the authorities and self-signed certificates kept in My certificates.
    /// </param>
    public static CertificateAssessment Assess(
        X509Certificate2 leaf, IReadOnlyList<X509Certificate2> sent, string checkedName,
        X509Certificate2Collection? customRoots = null, ITrustedRoots? trustedRoots = null, TimeProvider? clock = null,
        X509Certificate2Collection? extraRoots = null)
    {
        var now = (clock ?? TimeProvider.System).GetUtcNow();
        trustedRoots ??= customRoots is not null ? new RootSet(customRoots) : SystemTrustedRoots.Instance;

        var expired = now >= new DateTimeOffset(leaf.NotAfter.ToUniversalTime());
        var notYet = now < new DateTimeOffset(leaf.NotBefore.ToUniversalTime());
        var selfSigned = CertificateInfo.IsSelfSigned(leaf);

        bool nameMatches;
        try
        {
            nameMatches = leaf.MatchesHostname(checkedName);
        }
        catch (Exception e) when (e is ArgumentException or System.Security.Cryptography.CryptographicException)
        {
            nameMatches = false;
        }

        var (trusted, problem, notSent) = Trust(leaf, sent, customRoots, now, selfSigned, inDate: !expired && !notYet);

        // Not trusted by this computer: perhaps it comes from an authority the user runs themselves.
        string? through = null;
        if (!trusted && problem is not null && customRoots is null && extraRoots is { Count: > 0 })
        {
            var (ownTrusted, _, ownNotSent) = Trust(leaf, sent, extraRoots, now, selfSigned, inDate: true);
            if (ownTrusted)
            {
                (trusted, problem, notSent) = (true, null, ownNotSent);
                through = extraRoots.FirstOrDefault(r => ChainEndsAt(leaf, sent, r)) is { } root ? CertificateInfo.DisplayName(root.SubjectName) : "a certificate kept in My certificates";
                trustedRoots = new RootSet(extraRoots);
            }
        }

        var ordered = LibraryStore.OrderChain(leaf, [.. sent]);
        var inChain = sent.Where(ordered.Contains).ToList();
        using var rsa = leaf.GetRSAPublicKey();
        using var ecdsa = leaf.GetECDsaPublicKey();

        return new CertificateAssessment
        {
            Leaf = leaf,
            Sent = sent,
            NameMatches = nameMatches,
            Expired = expired,
            NotYetValid = notYet,
            DaysLeft = (int)Math.Floor((new DateTimeOffset(leaf.NotAfter.ToUniversalTime()) - now).TotalDays),
            SelfSigned = selfSigned,
            Trusted = trusted,
            TrustProblem = problem,
            TrustedThrough = through,
            // A chain this computer could follow says exactly which certificate the server left out. Otherwise,
            // go by the names: the first issuer that was neither sent nor is a known root.
            MissingIssuer = selfSigned ? null : trusted ? notSent : ChainBuilder.MissingIssuer(leaf, sent, trustedRoots),
            RootSent = ordered.Any(CertificateInfo.IsSelfSigned),
            OutOfOrder = !inChain.SequenceEqual(ordered),
            Unrelated = sent.Count - inChain.Count,
            RsaBits = rsa?.KeySize ?? 0,
            KeyDescription = rsa is not null ? $"RSA {rsa.KeySize}" : ecdsa is not null ? $"ECDSA P-{ecdsa.KeySize}" : leaf.PublicKey.Oid.FriendlyName ?? "unknown type",
            SignatureAlgorithm = leaf.SignatureAlgorithm.FriendlyName ?? leaf.SignatureAlgorithm.Value ?? "",
            WeakSignature = new[] { leaf }.Concat(ordered).Where(c => !CertificateInfo.IsSelfSigned(c)).Select(WeakHash).FirstOrDefault(h => h is not null),
        };
    }

    /// <summary>Whether following issuer names up from the certificate arrives at this root (or is this root).</summary>
    private static bool ChainEndsAt(X509Certificate2 leaf, IReadOnlyList<X509Certificate2> sent, X509Certificate2 root)
    {
        var current = leaf;
        for (var steps = 0; steps <= sent.Count + 1; steps++)
        {
            if (current.RawData.AsSpan().SequenceEqual(root.RawData) || current.IssuerName.RawData.AsSpan().SequenceEqual(root.SubjectName.RawData))
                return true;
            var next = sent.FirstOrDefault(s => s.SubjectName.RawData.AsSpan().SequenceEqual(current.IssuerName.RawData) && !ReferenceEquals(s, current));
            if (next is null)
                return false;
            current = next;
        }

        return false;
    }

    private static string? WeakHash(X509Certificate2 certificate) => certificate.SignatureAlgorithm.Value switch
    {
        "1.2.840.113549.1.1.5" or "1.2.840.10045.4.1" or "1.2.840.10040.4.3" or "1.3.14.3.2.29" => "SHA-1",
        "1.2.840.113549.1.1.4" => "MD5",
        "1.2.840.113549.1.1.2" => "MD2",
        _ => null,
    };

    private static (bool Trusted, string? Problem, string? NotSent) Trust(
        X509Certificate2 leaf, IReadOnlyList<X509Certificate2> sent, X509Certificate2Collection? customRoots, DateTimeOffset now, bool selfSigned, bool inDate)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        // Judge the server by what it sent, not by what this computer could fetch to make up for it.
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationTime = now.UtcDateTime;
        foreach (var one in sent)
            chain.ChainPolicy.ExtraStore.Add(one);
        if (customRoots is not null)
        {
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.AddRange(customRoots);
        }

        try
        {
            if (chain.Build(leaf))
            {
                // Everything between the server's own certificate and the root should have come from the server.
                var between = chain.ChainElements.Skip(1).Select(e => e.Certificate).Where(c => !CertificateInfo.IsSelfSigned(c));
                var absent = between.FirstOrDefault(c => !sent.Any(s => s.RawData.AsSpan().SequenceEqual(c.RawData)));
                return (true, null, absent is null ? null : CertificateInfo.DisplayName(absent.SubjectName));
            }

            var flags = chain.ChainStatus.Aggregate(X509ChainStatusFlags.NoError, (all, s) => all | s.Status);
            var top = chain.ChainElements.Count > 0 ? CertificateInfo.DisplayName(chain.ChainElements[^1].Certificate.SubjectName) : "";
            string? problem =
                selfSigned ? "It is self-signed: it was not issued by any authority, so nothing vouches for it."
                : flags.HasFlag(X509ChainStatusFlags.PartialChain) ? "Its chain cannot be followed to a root authority: the server did not send the intermediate certificate, and this computer does not have it either."
                : flags.HasFlag(X509ChainStatusFlags.UntrustedRoot) ? $"It leads to the root \"{top}\", which this computer does not trust. That is expected for a private or internal authority whose root has not been installed here."
                : flags.HasFlag(X509ChainStatusFlags.Revoked) ? "It has been revoked by its authority."
                : flags.HasFlag(X509ChainStatusFlags.NotSignatureValid) ? "A signature in its chain is not valid."
                // Dates alone: the server's own certificate being out of date is reported separately.
                : (flags & ~(X509ChainStatusFlags.NotTimeValid | X509ChainStatusFlags.NotTimeNested)) == X509ChainStatusFlags.NoError
                    ? (inDate ? "A certificate further up its chain has expired or is not valid yet. Install the authority's current intermediate certificate on the server." : null)
                : string.Join(" ", chain.ChainStatus.Select(s => s.StatusInformation.Trim()).Where(s => s.Length > 0).Distinct());
            return (false, problem, null);
        }
        finally
        {
            foreach (var element in chain.ChainElements)
                element.Certificate.Dispose();
        }
    }
}