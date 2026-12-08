using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Platform;

namespace SimpleSSLToolkit.Core.Library;

/// <summary>A request waiting for its certificate. The private key sits beside it.</summary>
public sealed record PendingRequest(
    string Id,
    string Folder,
    string Name,
    string Subject,
    IReadOnlyList<string> Names,
    string KeyDescription,
    DateTimeOffset Created)
{
    public string CsrPath => Path.Combine(Folder, LibraryStore.RequestFile);
    public string KeyPath => Path.Combine(Folder, LibraryStore.KeyFile);

    /// <summary>Set when the private key is held by Windows instead of in the folder.</summary>
    public SystemKeyReference? SystemKey { get; init; }
}

public sealed record StoredCertificate(
    string Id,
    string Folder,
    string Name,
    string Subject,
    string Issuer,
    IReadOnlyList<string> Names,
    string KeyDescription,
    DateTimeOffset NotBefore,
    DateTimeOffset NotAfter,
    string SerialNumber,
    string Sha1Thumbprint,
    string Sha256Fingerprint,
    bool HasPrivateKey,
    bool IsAuthority,
    bool IsSelfSigned,
    int ChainLength,
    DateTimeOffset Added)
{
    public string CertificatePath => Path.Combine(Folder, LibraryStore.CertificateFileName);
    public string KeyPath => Path.Combine(Folder, LibraryStore.KeyFile);
    public string ChainPath => Path.Combine(Folder, LibraryStore.ChainFile);
}

/// <param name="Certificate">The finished certificate, now in the library.</param>
/// <param name="RequestName">The pending request it completed.</param>
/// <param name="InstalledInSystem">The key was held by Windows, so the certificate was installed there with it.</param>
public sealed record CompletionResult(StoredCertificate Certificate, string RequestName, bool InstalledInSystem = false)
{
    /// <summary>How many intermediates were found among certificates already on the computer.</summary>
    public int FoundAutomatically { get; init; }

    /// <summary>The user supplied intermediates, but none of them belongs to this certificate.</summary>
    public bool SuppliedUnused { get; init; }

    /// <summary>The issuer whose certificate is still missing, or null when the chain is complete.</summary>
    public string? MissingIssuer { get; init; }
}

/// <summary>
/// The toolkit's own collection, kept as ordinary files in the data folder:
/// <code>
/// pending\&lt;id&gt;\request.csr, private.key
/// certificates\&lt;id&gt;\certificate.crt, private.key (if held), chain.pem (if any)
/// </code>
/// Everything shown about an item is read from those files, so there is no
/// separate index to fall out of step. Folder names start with the date and
/// time they were made, then the name, so they are easy to find by hand.
/// Files are unencrypted by design: the toolkit is for trusted machines.
/// </summary>
public sealed class LibraryStore(string dataDirectory, TimeProvider? clock = null, ICertificateStore? systemStore = null)
{
    public const string RequestFile = "request.csr";
    public const string KeyFile = "private.key";
    public const string CertificateFileName = "certificate.crt";
    public const string ChainFile = "chain.pem";
    public const string SystemKeyFile = "windows-key.json";

    private const string IdTimeFormat = "yyyyMMdd-HHmmss";

    private readonly TimeProvider _clock = clock ?? TimeProvider.System;

    public string PendingDirectory { get; } = Path.Combine(dataDirectory, "pending");
    public string CertificatesDirectory { get; } = Path.Combine(dataDirectory, "certificates");

    // ---- Pending requests -------------------------------------------------

    public PendingRequest AddPending(CertificateRequestResult request)
    {
        var name = CertificateInfo.DisplayName(LoadRequest(request.CsrPem).SubjectName);
        var folder = NewFolder(PendingDirectory, name);
        File.WriteAllText(Path.Combine(folder, RequestFile), request.CsrPem);
        File.WriteAllText(Path.Combine(folder, KeyFile), request.PrivateKeyPem);
        return ReadPending(folder)!;
    }

    /// <summary>Records a request whose private key is held by Windows rather than in a file.</summary>
    public PendingRequest AddPending(string csrPem, SystemKeyReference systemKey)
    {
        var name = CertificateInfo.DisplayName(LoadRequest(csrPem).SubjectName);
        var folder = NewFolder(PendingDirectory, name);
        File.WriteAllText(Path.Combine(folder, RequestFile), csrPem);
        File.WriteAllText(Path.Combine(folder, SystemKeyFile), JsonSerializer.Serialize(systemKey, CoreJsonContext.Default.SystemKeyReference));
        return ReadPending(folder)!;
    }

    /// <summary>Newest first. Folders that cannot be read are skipped.</summary>
    public IReadOnlyList<PendingRequest> ListPending() =>
        Folders(PendingDirectory).Select(ReadPending).OfType<PendingRequest>()
            .OrderByDescending(p => p.Created).ThenByDescending(p => p.Id, StringComparer.Ordinal).ToList();

    /// <summary>Deletes the request and its private key. This cannot be undone.</summary>
    public void DeletePending(string id)
    {
        var held = ListPending().FirstOrDefault(p => p.Id == id)?.SystemKey;
        DeleteFolder(PendingDirectory, id);
        if (held is not null)
            systemStore?.DeleteKey(held);
    }

    /// <summary>
    /// Takes the file a provider sent back, finds the pending request whose
    /// private key it belongs to, and moves the pair into the library together
    /// with any intermediate certificates that came in the same file.
    /// </summary>
    /// <exception cref="CertificateInputException">The file is not a certificate, or matches no pending request.</exception>
    /// <param name="supplied">Intermediate certificates the user gave separately, for example the provider's "CA bundle" file.</param>
    /// <param name="known">Certificates already on the computer, searched for any intermediate still missing.</param>
    public CompletionResult Complete(
        byte[] fileContent, IReadOnlyList<X509Certificate2>? supplied = null,
        IEnumerable<X509Certificate2>? known = null, Formats.ITrustedRoots? trusted = null)
    {
        var certificates = CertificateFile.ReadCertificates(fileContent);
        var mine = KnownCertificates();

        // Everything that can go with the matched certificate: what came in its file, what the user
        // added, and whatever on this computer is found to continue the chain.
        (List<X509Certificate2> Others, CompletionResult Notes) Gather(X509Certificate2 match, string name)
        {
            var fromFile = certificates.Where(c => !ReferenceEquals(c, match)).ToList();
            List<X509Certificate2> others = [.. fromFile, .. supplied ?? []];
            var found = Formats.ChainBuilder.Extend(match, others, [.. mine, .. known ?? []], trusted);
            others.AddRange(found);
            var chain = OrderChain(match, others);
            return (others, new CompletionResult(null!, name)
            {
                FoundAutomatically = found.Count,
                SuppliedUnused = supplied is { Count: > 0 } && !supplied.Any(chain.Contains),
                MissingIssuer = Formats.ChainBuilder.MissingIssuer(match, others, trusted),
            });
        }

        try
        {
            foreach (var pending in ListPending())
            {
                if (pending.SystemKey is { } systemKey)
                {
                    if (CompleteInSystem(pending, systemKey, certificates, Gather) is { } installed)
                        return installed;
                    continue;
                }

                var keyPem = File.ReadAllText(pending.KeyPath);
                using var key = CertificateEngine.LoadPrivateKey(keyPem);
                var match = certificates.FirstOrDefault(c => CertificateEngine.KeyMatches(c, key));
                if (match is null)
                    continue;

                // Write the finished item first; only then remove the request, so a
                // failure part-way never loses the private key.
                var (others, notes) = Gather(match, pending.Name);
                var stored = WriteCertificate(match, keyPem, others);
                Directory.Delete(pending.Folder, recursive: true);
                return notes with { Certificate = stored };
            }
        }
        finally
        {
            foreach (var certificate in certificates.Concat(mine))
                certificate.Dispose();
        }

        throw new CertificateInputException("File",
            "This certificate does not belong to any pending request here. " +
            "If your provider sent several files, use the one named after your domain, not the \"CA bundle\" or \"intermediate\" file. " +
            "If the request was made on another machine or with another tool, its private key is not in this toolkit.");
    }

    private CompletionResult? CompleteInSystem(
        PendingRequest pending, SystemKeyReference systemKey, IReadOnlyList<X509Certificate2> certificates,
        Func<X509Certificate2, string, (List<X509Certificate2> Others, CompletionResult Notes)> gather)
    {
        if (systemStore is null)
            return null;

        X509Certificate2? match;
        try
        {
            using var key = systemStore.OpenKey(systemKey);
            match = certificates.FirstOrDefault(c => CertificateEngine.KeyMatches(c, key));
        }
        catch (StoreAccessException)
        {
            // The key is gone or out of reach; this request cannot be the one.
            return null;
        }

        if (match is null)
            return null;

        var (others, notes) = gather(match, pending.Name);
        try
        {
            systemStore.InstallForKey(match, systemKey, OrderChain(match, others));
        }
        catch (StoreAccessException e)
        {
            throw new CertificateInputException("File", e.Message);
        }

        // Keep a copy (without the key) so expiry warnings still cover it.
        var stored = WriteCertificate(match, null, others);
        Directory.Delete(pending.Folder, recursive: true);
        return notes with { Certificate = stored, InstalledInSystem = true };
    }

    // ---- Certificates -----------------------------------------------------

    /// <summary>
    /// Adds a certificate to the library. Its private key is stored too when it
    /// has one. <paramref name="others"/> are sorted into its chain.
    /// </summary>
    public StoredCertificate AddCertificate(X509Certificate2 certificate, IEnumerable<X509Certificate2>? others = null) =>
        WriteCertificate(
            certificate,
            certificate.HasPrivateKey ? CertificateEngine.ExportPrivateKeyPem(certificate) : null,
            others ?? []);

    /// <summary>Adds a certificate with a separately held private key (PKCS#8 PEM), or none.</summary>
    public StoredCertificate AddCertificate(X509Certificate2 certificate, AsymmetricAlgorithm? privateKey, IEnumerable<X509Certificate2> others)
    {
        if (privateKey is not null && !CertificateEngine.KeyMatches(certificate, privateKey))
            throw new CertificateInputException("PrivateKey", "This private key does not belong to this certificate.");
        return WriteCertificate(certificate, privateKey?.ExportPkcs8PrivateKeyPem(), others);
    }

    /// <summary>The stored files joined into one PEM text: certificate, chain, then key if held.</summary>
    public static byte[] ReadAsPem(StoredCertificate certificate)
    {
        var text = File.ReadAllText(certificate.CertificatePath);
        if (File.Exists(certificate.ChainPath))
            text += "\n" + File.ReadAllText(certificate.ChainPath);
        if (File.Exists(certificate.KeyPath))
            text += "\n" + File.ReadAllText(certificate.KeyPath);
        return System.Text.Encoding.UTF8.GetBytes(text);
    }

    /// <summary>Loads a stored certificate together with its private key, ready to sign with or install.</summary>
    /// <exception cref="CertificateInputException">The private key is not held here.</exception>
    public static X509Certificate2 LoadWithKey(StoredCertificate certificate)
    {
        if (!File.Exists(certificate.KeyPath))
            throw new CertificateInputException("Certificate", $"The private key for {certificate.Name} is not held in the toolkit.");

        using var key = CertificateEngine.LoadPrivateKey(File.ReadAllText(certificate.KeyPath));
        using var publicOnly = CertificateFile.ReadCertificates(File.ReadAllBytes(certificate.CertificatePath))[0];
        return key switch
        {
            RSA rsa => publicOnly.CopyWithPrivateKey(rsa),
            ECDsa ecdsa => publicOnly.CopyWithPrivateKey(ecdsa),
            _ => throw new CertificateInputException("Certificate", "Unsupported key type."),
        };
    }

    /// <summary>The intermediate and root certificates stored with a certificate, nearest first.</summary>
    public static IReadOnlyList<X509Certificate2> LoadChain(StoredCertificate certificate) =>
        File.Exists(certificate.ChainPath) ? CertificateFile.ReadCertificates(File.ReadAllBytes(certificate.ChainPath)) : [];

    /// <summary>
    /// Adds intermediate certificates to one already in the library. Ones that are not part of
    /// its chain are left out. Returns the item as it now is.
    /// </summary>
    public StoredCertificate AddIntermediates(StoredCertificate stored, IEnumerable<X509Certificate2> more)
    {
        using var certificate = CertificateFile.ReadCertificates(File.ReadAllBytes(stored.CertificatePath))[0];
        var existing = LoadChain(stored);
        try
        {
            var chain = OrderChain(certificate, [.. existing, .. more]);
            if (chain.Count > 0)
                File.WriteAllText(stored.ChainPath, CertificateFile.ToPem(chain));
        }
        finally
        {
            foreach (var one in existing)
                one.Dispose();
        }

        return ReadCertificate(stored.Folder) ?? stored;
    }

    /// <summary>
    /// Every certificate the library holds, with the chains stored beside them: the first place to
    /// look for a missing issuer, above all for certificates issued by the user's own authority.
    /// The caller disposes them.
    /// </summary>
    public List<X509Certificate2> KnownCertificates()
    {
        var all = new List<X509Certificate2>();
        foreach (var stored in ListCertificates())
        {
            try
            {
                all.AddRange(CertificateFile.ReadCertificates(File.ReadAllBytes(stored.CertificatePath)));
                all.AddRange(LoadChain(stored));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CertificateInputException)
            {
                // An unreadable item simply offers nothing.
            }
        }

        return all;
    }

    /// <summary>Newest first. Folders that cannot be read are skipped.</summary>
    public IReadOnlyList<StoredCertificate> ListCertificates() =>
        Folders(CertificatesDirectory).Select(ReadCertificate).OfType<StoredCertificate>()
            .OrderByDescending(c => c.Added).ThenByDescending(c => c.Id, StringComparer.Ordinal).ToList();

    /// <summary>Deletes the certificate and, if held, its private key. This cannot be undone.</summary>
    public void DeleteCertificate(string id) => DeleteFolder(CertificatesDirectory, id);

    // ---- Files ------------------------------------------------------------

    private StoredCertificate WriteCertificate(X509Certificate2 certificate, string? keyPem, IEnumerable<X509Certificate2> others)
    {
        var folder = NewFolder(CertificatesDirectory, CertificateInfo.DisplayName(certificate.SubjectName));
        File.WriteAllText(Path.Combine(folder, CertificateFileName), certificate.ExportCertificatePem() + "\n");
        if (keyPem is not null)
            File.WriteAllText(Path.Combine(folder, KeyFile), keyPem);

        var chain = OrderChain(certificate, others.ToList());
        if (chain.Count > 0)
            File.WriteAllText(Path.Combine(folder, ChainFile), CertificateFile.ToPem(chain));

        return ReadCertificate(folder)!;
    }

    /// <summary>
    /// Orders the other certificates as a chain: the one that signed the
    /// certificate first, then the one that signed that, and so on. Anything
    /// that is not part of the chain is left out.
    /// </summary>
    internal static List<X509Certificate2> OrderChain(X509Certificate2 certificate, List<X509Certificate2> others)
    {
        var chain = new List<X509Certificate2>();
        var current = certificate;
        while (!CertificateInfo.IsSelfSigned(current))
        {
            var issuer = others.FirstOrDefault(c =>
                !chain.Contains(c) && c.SubjectName.RawData.AsSpan().SequenceEqual(current.IssuerName.RawData));
            if (issuer is null)
                break;
            chain.Add(issuer);
            current = issuer;
        }

        return chain;
    }

    private PendingRequest? ReadPending(string folder)
    {
        try
        {
            var request = LoadRequest(File.ReadAllText(Path.Combine(folder, RequestFile)));
            SystemKeyReference? systemKey = null;
            if (!File.Exists(Path.Combine(folder, KeyFile)))
            {
                var reference = Path.Combine(folder, SystemKeyFile);
                systemKey = File.Exists(reference)
                    ? JsonSerializer.Deserialize(File.ReadAllText(reference), CoreJsonContext.Default.SystemKeyReference)
                    : null;
                if (systemKey is null || string.IsNullOrWhiteSpace(systemKey.Name))
                    return null;
            }

            return new PendingRequest(
                Id: Path.GetFileName(folder),
                Folder: folder,
                Name: CertificateInfo.DisplayName(request.SubjectName),
                Subject: request.SubjectName.Name,
                Names: CertificateInfo.Names(request.CertificateExtensions),
                KeyDescription: CertificateInfo.DescribeKey(request.PublicKey),
                Created: CreatedTime(folder)) { SystemKey = systemKey };
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException or ArgumentException or JsonException)
        {
            return null;
        }
    }

    private StoredCertificate? ReadCertificate(string folder)
    {
        try
        {
            var certificates = CertificateFile.ReadCertificates(File.ReadAllBytes(Path.Combine(folder, CertificateFileName)));
            var chainPath = Path.Combine(folder, ChainFile);
            var chain = File.Exists(chainPath) ? CertificateFile.ReadCertificates(File.ReadAllBytes(chainPath)) : [];
            try
            {
                var certificate = certificates[0];
                return new StoredCertificate(
                    Id: Path.GetFileName(folder),
                    Folder: folder,
                    Name: CertificateInfo.DisplayName(certificate.SubjectName),
                    Subject: certificate.SubjectName.Name,
                    Issuer: CertificateInfo.DisplayName(certificate.IssuerName),
                    Names: CertificateInfo.Names(certificate.Extensions),
                    KeyDescription: CertificateInfo.DescribeKey(certificate.PublicKey),
                    NotBefore: new DateTimeOffset(certificate.NotBefore.ToUniversalTime()),
                    NotAfter: new DateTimeOffset(certificate.NotAfter.ToUniversalTime()),
                    SerialNumber: certificate.SerialNumber,
                    Sha1Thumbprint: certificate.Thumbprint,
                    Sha256Fingerprint: certificate.GetCertHashString(HashAlgorithmName.SHA256),
                    HasPrivateKey: File.Exists(Path.Combine(folder, KeyFile)),
                    IsAuthority: CertificateInfo.IsAuthority(certificate),
                    IsSelfSigned: CertificateInfo.IsSelfSigned(certificate),
                    ChainLength: chain.Count,
                    Added: CreatedTime(folder));
            }
            finally
            {
                foreach (var c in certificates.Concat(chain))
                    c.Dispose();
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException or CertificateInputException)
        {
            return null;
        }
    }

    private static CertificateRequest LoadRequest(string csrPem) =>
        CertificateRequest.LoadSigningRequestPem(
            csrPem, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);

    private static IEnumerable<string> Folders(string root) =>
        Directory.Exists(root) ? Directory.EnumerateDirectories(root) : [];

    private string NewFolder(string root, string name)
    {
        var stamp = _clock.GetUtcNow().UtcDateTime.ToString(IdTimeFormat, CultureInfo.InvariantCulture);
        var id = $"{stamp}-{Slug(name)}-{Convert.ToHexString(RandomNumberGenerator.GetBytes(2)).ToLowerInvariant()}";
        var folder = Path.Combine(root, id);
        Directory.CreateDirectory(folder);
        return folder;
    }

    /// <summary>A folder-name-safe version of the certificate's name.</summary>
    private static string Slug(string name)
    {
        var cleaned = new string(name.ToLowerInvariant().Replace("*", "wildcard")
            .Select(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' ? c : '-').ToArray()).Trim('-', '.');
        if (cleaned.Length > 40)
            cleaned = cleaned[..40].Trim('-', '.');
        return cleaned.Length > 0 ? cleaned : "item";
    }

    private static DateTimeOffset CreatedTime(string folder)
    {
        var id = Path.GetFileName(folder);
        return id.Length >= IdTimeFormat.Length && DateTime.TryParseExact(
            id[..IdTimeFormat.Length], IdTimeFormat, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var stamp)
            ? new DateTimeOffset(stamp, TimeSpan.Zero)
            : new DateTimeOffset(Directory.GetCreationTimeUtc(folder), TimeSpan.Zero);
    }

    private static void DeleteFolder(string root, string id)
    {
        // The id is a folder name; never let it point anywhere else.
        // Both kinds of slash are refused on every system, though Linux treats only one as a separator.
        if (string.IsNullOrWhiteSpace(id) || id.AsSpan().IndexOfAny('/', '\\', ':') >= 0 || id != Path.GetFileName(id) || id is "." or "..")
            throw new ArgumentException("Not a valid item id.", nameof(id));

        var folder = Path.Combine(root, id);
        if (Directory.Exists(folder))
            Directory.Delete(folder, recursive: true);
    }
}
