using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SimpleSSLToolkit.Core.Defaults;

namespace SimpleSSLToolkit.Core.Certificates;

/// <summary>
/// Creates keys, certificate requests and certificates. Everything here uses
/// the operating system's cryptography through .NET; there is no UI and no
/// file access, so it can be tested on its own.
/// </summary>
public sealed class CertificateEngine(CryptoDefaults defaults, TimeProvider? clock = null)
{
    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";
    private const string CodeSigningOid = "1.3.6.1.5.5.7.3.3";
    private const string CommonNameOid = "2.5.4.3";

    // Certificates start a few minutes in the past so a machine whose clock is
    // slightly behind does not see them as "not yet valid".
    private static readonly TimeSpan ClockSkewAllowance = TimeSpan.FromMinutes(5);

    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    // ---- Requests ---------------------------------------------------------

    /// <summary>Creates a new private key and a signing request (CSR) for it.</summary>
    public CertificateRequestResult CreateRequest(CertificateDetails details)
    {
        using var key = GenerateKey(details.Key);
        return new CertificateRequestResult(CreateRequestPem(details, key), key.ExportPkcs8PrivateKeyPem());
    }

    /// <summary>Creates a signing request (CSR) for a key that already exists, such as one held by Windows.</summary>
    public string CreateRequestPem(CertificateDetails details, AsymmetricAlgorithm key)
    {
        var names = NamesFor(details.Subject.CommonName, details.AlternativeNames, details.Purpose);
        var request = NewRequest(BuildName(details.Subject), key, HashFor(details.Hash));

        request.CertificateExtensions.Add(KeyUsageFor(details.Purpose, key));
        request.CertificateExtensions.Add(EnhancedUsageFor(details.Purpose));
        if (names.Count > 0)
            request.CertificateExtensions.Add(BuildAlternativeNames(names));

        return request.CreateSigningRequestPem();
    }

    // ---- Certificates -----------------------------------------------------

    /// <summary>Creates a certificate signed by its own key. The result includes the private key.</summary>
    public X509Certificate2 CreateSelfSigned(CertificateDetails details, int? validDays = null)
    {
        using var key = GenerateKey(details.Key);
        var subject = BuildName(details.Subject);
        var request = NewRequest(subject, key, HashFor(details.Hash));
        AddEndCertificateExtensions(request, key,
            NamesFor(details.Subject.CommonName, details.AlternativeNames, details.Purpose), details.Purpose);

        var (notBefore, notAfter) = Validity(validDays ?? defaults.CertificateValidityDays);
        using var certificate = Sign(request, subject, key, notBefore, notAfter);
        return AttachKey(certificate, key);
    }

    /// <summary>
    /// Creates a Certificate Authority. Without a parent it signs itself (a root).
    /// With a parent it is an intermediate, signed by the parent.
    /// The result includes the private key.
    /// </summary>
    public X509Certificate2 CreateAuthority(AuthorityDetails details, X509Certificate2? parent = null)
    {
        if (details.PathLength is < 0)
            throw new CertificateInputException("PathLength", "The number of levels below the authority cannot be negative.");

        using var parentKey = parent is null ? null : AuthorityKey(parent);
        if (parent?.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault()
            is { HasPathLengthConstraint: true, PathLengthConstraint: 0 })
            throw new CertificateInputException("Authority",
                "The chosen authority is limited to signing ordinary certificates, so it cannot sign another authority.");

        using var key = GenerateKey(details.Key);
        var subject = BuildName(details.Subject);
        var request = NewRequest(subject, key, HashFor(details.Hash));

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(
            certificateAuthority: true,
            hasPathLengthConstraint: details.PathLength.HasValue,
            pathLengthConstraint: details.PathLength ?? 0,
            critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, critical: true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));

        if (parent is null)
        {
            var (notBefore, notAfter) = Validity(details.ValidDays ?? defaults.AuthorityValidityDays);
            using var root = Sign(request, subject, key, notBefore, notAfter);
            return AttachKey(root, key);
        }

        request.CertificateExtensions.Add(AuthorityKeyIdentifierFor(parent));
        var (start, end) = ValidityWithin(parent, details.ValidDays ?? defaults.AuthorityValidityDays);
        using var intermediate = Sign(request, parent.SubjectName, parentKey!, start, end);
        return AttachKey(intermediate, key);
    }

    /// <summary>
    /// Creates a new key and a certificate for it, signed by the authority.
    /// The result includes the new private key.
    /// </summary>
    public X509Certificate2 Issue(X509Certificate2 authority, CertificateDetails details, int? validDays = null)
    {
        using var authorityKey = AuthorityKey(authority);
        using var key = GenerateKey(details.Key);
        var request = NewRequest(BuildName(details.Subject), key, HashFor(details.Hash));
        AddEndCertificateExtensions(request, key,
            NamesFor(details.Subject.CommonName, details.AlternativeNames, details.Purpose), details.Purpose);
        request.CertificateExtensions.Add(AuthorityKeyIdentifierFor(authority));

        var (notBefore, notAfter) = ValidityWithin(authority, validDays);
        using var certificate = Sign(request, authority.SubjectName, authorityKey, notBefore, notAfter);
        return AttachKey(certificate, key);
    }

    /// <summary>
    /// Signs somebody else's request with the authority. The subject and names
    /// come from the request; every other extension in it is ignored, so a
    /// request cannot grant itself extra powers (such as being an authority).
    /// The result has no private key: the requester holds it.
    /// </summary>
    public X509Certificate2 IssueFromRequest(
        X509Certificate2 authority,
        string csrPem,
        CertificatePurpose purpose = CertificatePurpose.Server,
        int? validDays = null,
        HashAlgorithmName? hash = null)
    {
        using var authorityKey = AuthorityKey(authority);

        CertificateRequest request;
        try
        {
            // Loading also checks the request's own signature, which proves the
            // requester really holds the private key.
            request = CertificateRequest.LoadSigningRequestPem(
                csrPem,
                HashFor(hash),
                CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions,
                RSASignaturePadding.Pkcs1);
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw new CertificateInputException("Request",
                "This is not a valid certificate request, or it has been altered since it was created.");
        }

        using var requesterKey = PublicKeyOf(request.PublicKey);
        EnsureKeyStrength(requesterKey, "Request");

        var requested = request.CertificateExtensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
        var requestedNames = requested is null
            ? []
            : requested.EnumerateDnsNames().Concat(requested.EnumerateIPAddresses().Select(ip => ip.ToString())).ToList();
        var names = NamesFor(CommonNameOf(request.SubjectName) ?? "", requestedNames, purpose, requireCommonName: false);

        request.CertificateExtensions.Clear();
        AddEndCertificateExtensions(request, requesterKey, names, purpose);
        request.CertificateExtensions.Add(AuthorityKeyIdentifierFor(authority));

        var (notBefore, notAfter) = ValidityWithin(authority, validDays);
        return Sign(request, authority.SubjectName, authorityKey, notBefore, notAfter);
    }

    // ---- Keys -------------------------------------------------------------

    /// <summary>True when the private key belongs to the certificate.</summary>
    public static bool KeyMatches(X509Certificate2 certificate, AsymmetricAlgorithm privateKey) =>
        certificate.PublicKey.ExportSubjectPublicKeyInfo().AsSpan()
            .SequenceEqual(privateKey.ExportSubjectPublicKeyInfo());

    /// <summary>Reads an unencrypted PEM private key (RSA or ECDSA).</summary>
    public static AsymmetricAlgorithm LoadPrivateKey(string pem)
    {
        foreach (var create in new Func<AsymmetricAlgorithm>[] { RSA.Create, ECDsa.Create })
        {
            var key = create();
            try
            {
                key.ImportFromPem(pem);
                return key;
            }
            catch (Exception e) when (e is CryptographicException or ArgumentException)
            {
                key.Dispose();
            }
        }

        throw new CertificateInputException("PrivateKey", "This is not a private key the toolkit can read (RSA or ECDSA, unencrypted PEM).");
    }

    /// <summary>The certificate's private key as PKCS#8 PEM.</summary>
    public static string ExportPrivateKeyPem(X509Certificate2 certificate)
    {
        using var key = (AsymmetricAlgorithm?)certificate.GetRSAPrivateKey() ?? certificate.GetECDsaPrivateKey()
                        ?? throw new CertificateInputException("Certificate", "This certificate has no private key with it.");
        return key.ExportPkcs8PrivateKeyPem();
    }

    /// <summary>The key that would be made for this request: the default when none is asked for. Refuses unsafe or unknown choices.</summary>
    public KeySpec CheckKey(KeySpec? requested = null)
    {
        var spec = requested ?? defaults.DefaultKey;
        if (spec.Kind == KeyKind.Rsa)
        {
            if (!CryptoDefaults.RsaKeySizes.Contains(spec.Size))
                throw new CertificateInputException("Key",
                    $"RSA keys must be {string.Join(", ", CryptoDefaults.RsaKeySizes)} bits. {spec.Size} is not supported.");
            if (spec.Size < defaults.MinimumRsaKeySize)
                throw new CertificateInputException("Key",
                    $"RSA keys smaller than {defaults.MinimumRsaKeySize} bits are no longer considered safe.");
        }
        else if (spec.Kind != KeyKind.Ecdsa || spec.Size is not (256 or 384 or 521))
        {
            throw new CertificateInputException("Key",
                $"ECDSA keys must use the P-256, P-384 or P-521 curve. {spec.Size} is not supported.");
        }

        return spec;
    }

    public AsymmetricAlgorithm GenerateKey(KeySpec? requested = null)
    {
        var spec = requested ?? defaults.DefaultKey;
        switch (spec.Kind)
        {
            case KeyKind.Rsa:
                if (!CryptoDefaults.RsaKeySizes.Contains(spec.Size))
                    throw new CertificateInputException("Key",
                        $"RSA keys must be {string.Join(", ", CryptoDefaults.RsaKeySizes)} bits. {spec.Size} is not supported.");
                if (spec.Size < defaults.MinimumRsaKeySize)
                    throw new CertificateInputException("Key",
                        $"RSA keys smaller than {defaults.MinimumRsaKeySize} bits are no longer considered safe.");
                return RSA.Create(spec.Size);

            case KeyKind.Ecdsa:
                return ECDsa.Create(spec.Size switch
                {
                    256 => ECCurve.NamedCurves.nistP256,
                    384 => ECCurve.NamedCurves.nistP384,
                    521 => ECCurve.NamedCurves.nistP521,
                    _ => throw new CertificateInputException("Key",
                        $"ECDSA keys must use the P-256, P-384 or P-521 curve. {spec.Size} is not supported."),
                });

            default:
                throw new CertificateInputException("Key", "Unknown key type.");
        }
    }

    // ---- Building blocks --------------------------------------------------

    private void EnsureKeyStrength(AsymmetricAlgorithm key, string field)
    {
        if (key is RSA rsa && rsa.KeySize < defaults.MinimumRsaKeySize)
            throw new CertificateInputException(field,
                $"This uses a {rsa.KeySize}-bit RSA key. Keys smaller than {defaults.MinimumRsaKeySize} bits are no longer considered safe.");
    }

    private HashAlgorithmName HashFor(HashAlgorithmName? requested)
    {
        var hash = requested ?? defaults.DefaultHash;
        return CryptoDefaults.Hashes.Contains(hash.Name)
            ? hash
            : throw new CertificateInputException("Hash", $"\"{hash.Name}\" is not supported. Use SHA256, SHA384 or SHA512.");
    }

    private static IReadOnlyList<HostName> NamesFor(
        string commonName, IEnumerable<string> alternativeNames, CertificatePurpose purpose, bool requireCommonName = true)
    {
        if (requireCommonName && string.IsNullOrWhiteSpace(commonName))
            throw new CertificateInputException("CommonName", "A name is required.");

        var isServer = purpose is CertificatePurpose.Server or CertificatePurpose.ServerAndClient;
        var names = NameRules.Collect(commonName, alternativeNames, commonNameMustBeHost: isServer && requireCommonName);

        if (isServer && names.Count == 0)
            throw new CertificateInputException("AlternativeNames",
                "A server certificate needs at least one domain name or IP address.");
        return names;
    }

    private static X500DistinguishedName BuildName(SubjectInfo subject)
    {
        if (string.IsNullOrWhiteSpace(subject.CommonName))
            throw new CertificateInputException("CommonName", "A name is required.");

        // The builder writes the last item added first. Certificates conventionally
        // start with the country and end with the name, so add them in reverse.
        var builder = new X500DistinguishedNameBuilder();

        if (Clean(subject.Email) is { } email)
        {
            if (!email.Contains('@') || email.Any(char.IsWhiteSpace) || !email.All(char.IsAscii))
                throw new CertificateInputException("Email", $"\"{email}\" is not a valid email address.");
            builder.AddEmailAddress(email);
        }

        builder.AddCommonName(subject.CommonName.Trim());
        if (Clean(subject.OrganizationalUnit) is { } unit) builder.AddOrganizationalUnitName(unit);
        if (Clean(subject.Organization) is { } organization) builder.AddOrganizationName(organization);
        if (Clean(subject.Locality) is { } locality) builder.AddLocalityName(locality);
        if (Clean(subject.State) is { } state) builder.AddStateOrProvinceName(state);

        if (Clean(subject.Country) is { } country)
        {
            if (country.Length != 2 || !country.All(char.IsAsciiLetter))
                throw new CertificateInputException("Country",
                    $"\"{country}\" is not a country code. Use the two-letter code, for example GB, US or DE.");
            builder.AddCountryOrRegion(country.ToUpperInvariant());
        }

        return builder.Build();
    }

    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    internal static string? CommonNameOf(X500DistinguishedName name) =>
        name.EnumerateRelativeDistinguishedNames()
            .Where(rdn => !rdn.HasMultipleElements && rdn.GetSingleElementType().Value == CommonNameOid)
            .Select(rdn => rdn.GetSingleElementValue())
            .LastOrDefault();

    private static CertificateRequest NewRequest(X500DistinguishedName name, AsymmetricAlgorithm key, HashAlgorithmName hash) =>
        key switch
        {
            RSA rsa => new CertificateRequest(name, rsa, hash, RSASignaturePadding.Pkcs1),
            ECDsa ecdsa => new CertificateRequest(name, ecdsa, hash),
            _ => throw new NotSupportedException("Unsupported key type."),
        };

    private static AsymmetricAlgorithm PublicKeyOf(PublicKey publicKey) =>
        (AsymmetricAlgorithm?)publicKey.GetRSAPublicKey() ?? publicKey.GetECDsaPublicKey()
        ?? throw new CertificateInputException("Request", "The request uses a key type the toolkit does not support (only RSA and ECDSA).");

    private static void AddEndCertificateExtensions(
        CertificateRequest request, AsymmetricAlgorithm subjectKey, IReadOnlyList<HostName> names, CertificatePurpose purpose)
    {
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, critical: true));
        request.CertificateExtensions.Add(KeyUsageFor(purpose, subjectKey));
        request.CertificateExtensions.Add(EnhancedUsageFor(purpose));
        if (names.Count > 0)
            request.CertificateExtensions.Add(BuildAlternativeNames(names));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
    }

    private static X509KeyUsageExtension KeyUsageFor(CertificatePurpose purpose, AsymmetricAlgorithm key)
    {
        var flags = X509KeyUsageFlags.DigitalSignature;
        // RSA keys can also be used to encrypt the session key in older TLS versions.
        if (key is RSA && purpose != CertificatePurpose.CodeSigning)
            flags |= X509KeyUsageFlags.KeyEncipherment;
        return new X509KeyUsageExtension(flags, critical: true);
    }

    private static X509EnhancedKeyUsageExtension EnhancedUsageFor(CertificatePurpose purpose)
    {
        var usages = new OidCollection();
        if (purpose is CertificatePurpose.Server or CertificatePurpose.ServerAndClient)
            usages.Add(new Oid(ServerAuthOid));
        if (purpose is CertificatePurpose.Client or CertificatePurpose.ServerAndClient)
            usages.Add(new Oid(ClientAuthOid));
        if (purpose is CertificatePurpose.CodeSigning)
            usages.Add(new Oid(CodeSigningOid));
        return new X509EnhancedKeyUsageExtension(usages, critical: false);
    }

    private static X509Extension BuildAlternativeNames(IReadOnlyList<HostName> names)
    {
        var builder = new SubjectAlternativeNameBuilder();
        foreach (var name in names)
        {
            if (name.Kind == NameKind.IpAddress)
                builder.AddIpAddress(IPAddress.Parse(name.Value));
            else
                builder.AddDnsName(name.Value);
        }

        return builder.Build();
    }

    private static X509Extension AuthorityKeyIdentifierFor(X509Certificate2 authority)
    {
        var identifier = authority.Extensions.OfType<X509SubjectKeyIdentifierExtension>().FirstOrDefault()
                         ?? new X509SubjectKeyIdentifierExtension(authority.PublicKey, critical: false);
        return X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(identifier);
    }

    private static AsymmetricAlgorithm AuthorityKey(X509Certificate2 authority)
    {
        var constraints = authority.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
        if (constraints is not { CertificateAuthority: true })
            throw new CertificateInputException("Authority",
                "This certificate is not a Certificate Authority, so it cannot sign other certificates.");

        return (AsymmetricAlgorithm?)authority.GetRSAPrivateKey() ?? authority.GetECDsaPrivateKey()
               ?? throw new CertificateInputException("Authority",
                   "The authority's private key is not available, so it cannot sign certificates.");
    }

    private (DateTimeOffset NotBefore, DateTimeOffset NotAfter) Validity(int days)
    {
        if (days is < 1 or > 36500)
            throw new CertificateInputException("ValidDays", "The validity must be between 1 and 36500 days.");

        var now = _clock.GetUtcNow();
        var start = new DateTimeOffset(now.Ticks - now.Ticks % TimeSpan.TicksPerSecond, TimeSpan.Zero) - ClockSkewAllowance;
        return (start, start.AddDays(days));
    }

    private (DateTimeOffset NotBefore, DateTimeOffset NotAfter) ValidityWithin(X509Certificate2 authority, int? validDays)
    {
        var (notBefore, notAfter) = Validity(validDays ?? defaults.CertificateValidityDays);
        var authorityStart = new DateTimeOffset(authority.NotBefore.ToUniversalTime());
        var authorityEnd = new DateTimeOffset(authority.NotAfter.ToUniversalTime());
        var now = _clock.GetUtcNow();

        if (authorityEnd <= now)
            throw new CertificateInputException("Authority",
                $"This authority expired on {authorityEnd:d MMMM yyyy}, so it can no longer sign certificates.");

        if (notBefore < authorityStart)
            notBefore = authorityStart;

        if (notAfter > authorityEnd)
        {
            var most = Math.Max(1, (int)(authorityEnd - notBefore).TotalDays);
            throw new CertificateInputException("ValidDays",
                $"The authority expires on {authorityEnd:d MMMM yyyy}, before this certificate would. Choose {most} days or fewer.");
        }

        return (notBefore, notAfter);
    }

    private static X509Certificate2 Sign(
        CertificateRequest request, X500DistinguishedName issuer, AsymmetricAlgorithm issuerKey,
        DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        // Signing through a generator (not the issuer certificate overload) lets an
        // RSA authority sign an ECDSA certificate and the other way round.
        var generator = issuerKey switch
        {
            RSA rsa => X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
            ECDsa ecdsa => X509SignatureGenerator.CreateForECDsa(ecdsa),
            _ => throw new NotSupportedException("Unsupported authority key type."),
        };
        return request.Create(issuer, generator, notBefore, notAfter, NewSerialNumber());
    }

    private static byte[] NewSerialNumber()
    {
        // 127 random bits: positive, and far too many to guess or collide.
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        if (serial[0] == 0)
            serial[0] = 0x01;
        return serial;
    }

    private static X509Certificate2 AttachKey(X509Certificate2 certificate, AsymmetricAlgorithm key) =>
        key switch
        {
            RSA rsa => certificate.CopyWithPrivateKey(rsa),
            ECDsa ecdsa => certificate.CopyWithPrivateKey(ecdsa),
            _ => throw new NotSupportedException("Unsupported key type."),
        };
}
