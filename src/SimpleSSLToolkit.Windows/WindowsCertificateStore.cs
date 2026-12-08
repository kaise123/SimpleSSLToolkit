using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Formats;
using SimpleSSLToolkit.Core.Platform;

namespace SimpleSSLToolkit.Windows;

/// <summary>The Windows certificate stores and Windows key storage.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsCertificateStore : ICertificateStore
{
    private const string KeyPrefix = "SimpleSSLToolkit-";
    private const int AccessDenied = unchecked((int)0x80070005);
    private const int Cancelled = unchecked((int)0x800704C7);

    public bool IsElevated
    {
        get
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    public IReadOnlyList<StoreEntry> List(StoreLocationKind location, string storeId) => Guard(location, () =>
    {
        using var store = Open(location, storeId, OpenFlags.ReadOnly);
        var entries = new List<StoreEntry>();
        foreach (var certificate in store.Certificates)
        {
            try
            {
                entries.Add(StoreEntry.From(certificate));
            }
            catch (CryptographicException)
            {
                // One unreadable certificate should not hide the rest.
            }
            finally
            {
                certificate.Dispose();
            }
        }

        return entries.OrderBy(e => e.Name, StringComparer.CurrentCultureIgnoreCase).ThenBy(e => e.NotAfter).ToList();
    });

    public void Install(
        X509Certificate2 certificate, AsymmetricAlgorithm? privateKey, IEnumerable<X509Certificate2> intermediates,
        StoreLocationKind location, string storeId, bool exportable) => Guard(location, () =>
    {
        using var toAdd = privateKey is null
            ? X509CertificateLoader.LoadCertificate(certificate.RawData)
            : WithPersistedKey(certificate, privateKey, location, exportable);

        using (var store = Open(location, storeId, OpenFlags.ReadWrite))
            store.Add(toAdd);

        AddIntermediates(certificate, intermediates, location);
        return true;
    });

    public StoreExport Export(StoreLocationKind location, string storeId, string thumbprint) => Guard(location, () =>
    {
        using var store = Open(location, storeId, OpenFlags.ReadOnly);
        using var found = Find(store, thumbprint);

        AsymmetricAlgorithm? key = null;
        var locked = false;
        if (found.HasPrivateKey)
        {
            try
            {
                using var original = (AsymmetricAlgorithm?)found.GetRSAPrivateKey() ?? found.GetECDsaPrivateKey();
                if (original is not null)
                    key = KeyTools.ToPortable(original);
            }
            catch (CryptographicException)
            {
                locked = true;
            }
        }

        var chain = new List<X509Certificate2>();
        using (var builder = new X509Chain())
        {
            builder.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            builder.ChainPolicy.DisableCertificateDownloads = true;
            builder.Build(found);
            foreach (var element in builder.ChainElements.Skip(1))
                chain.Add(X509CertificateLoader.LoadCertificate(element.Certificate.RawData));
        }

        return new StoreExport(X509CertificateLoader.LoadCertificate(found.RawData), key, chain, locked);
    });

    public void Remove(StoreLocationKind location, string storeId, string thumbprint) => Guard(location, () =>
    {
        using var store = Open(location, storeId, OpenFlags.ReadWrite);
        using var found = Find(store, thumbprint);
        store.Remove(found);
        return true;
    });

    public SystemKeyReference CreateKey(KeySpec spec, bool machine) => Guard(Location(machine), () =>
    {
        var parameters = new CngKeyCreationParameters
        {
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
            // Exportable, so the certificate can later be moved to another server.
            ExportPolicy = CngExportPolicies.AllowExport | CngExportPolicies.AllowPlaintextExport,
            KeyCreationOptions = machine ? CngKeyCreationOptions.MachineKey : CngKeyCreationOptions.None,
        };

        CngAlgorithm algorithm;
        if (spec.Kind == KeyKind.Rsa)
        {
            algorithm = CngAlgorithm.Rsa;
            parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(spec.Size), CngPropertyOptions.None));
        }
        else
        {
            algorithm = spec.Size switch
            {
                256 => CngAlgorithm.ECDsaP256,
                384 => CngAlgorithm.ECDsaP384,
                521 => CngAlgorithm.ECDsaP521,
                _ => throw new CertificateInputException("Key", "ECDSA keys must use the P-256, P-384 or P-521 curve."),
            };
        }

        var name = KeyPrefix + Guid.NewGuid().ToString("N");
        using var key = CngKey.Create(algorithm, name, parameters);
        return new SystemKeyReference(name, machine);
    });

    public AsymmetricAlgorithm OpenKey(SystemKeyReference key) => Guard(Location(key.Machine), () =>
    {
        var cng = OpenCng(key);
        return cng.AlgorithmGroup == CngAlgorithmGroup.Rsa ? (AsymmetricAlgorithm)new RSACng(cng) : new ECDsaCng(cng);
    });

    public void DeleteKey(SystemKeyReference key) => Guard(Location(key.Machine), () =>
    {
        // Only ever delete keys this toolkit made.
        if (!key.Name.StartsWith(KeyPrefix, StringComparison.Ordinal))
            return false;

        try
        {
            OpenCng(key).Delete();
        }
        catch (CryptographicException e) when (e.HResult != AccessDenied)
        {
            // Already gone.
        }

        return true;
    });

    public void InstallForKey(X509Certificate2 certificate, SystemKeyReference key, IEnumerable<X509Certificate2> intermediates)
    {
        var location = Location(key.Machine);
        Guard(location, () =>
        {
            using var privateKey = OpenKey(key);
            using var publicOnly = X509CertificateLoader.LoadCertificate(certificate.RawData);
            using var withKey = privateKey switch
            {
                RSA rsa => publicOnly.CopyWithPrivateKey(rsa),
                ECDsa ecdsa => publicOnly.CopyWithPrivateKey(ecdsa),
                _ => throw new CertificateInputException("Key", "Unsupported key type."),
            };

            using (var store = Open(location, StoreKind.Personal, OpenFlags.ReadWrite))
                store.Add(withKey);

            AddIntermediates(certificate, intermediates, location);
            return true;
        });
    }

    // ---- Helpers ----------------------------------------------------------

    private static StoreLocationKind Location(bool machine) => machine ? StoreLocationKind.LocalMachine : StoreLocationKind.CurrentUser;

    private static CngKey OpenCng(SystemKeyReference key) => CngKey.Open(
        key.Name, CngProvider.MicrosoftSoftwareKeyStorageProvider,
        key.Machine ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None);

    private static X509Store Open(StoreLocationKind location, string storeId, OpenFlags flags)
    {
        if (!StoreKind.All.Any(s => s.Id == storeId))
            throw new StoreAccessException("That is not a store the toolkit works with.");

        var store = new X509Store(storeId, location == StoreLocationKind.LocalMachine ? StoreLocation.LocalMachine : StoreLocation.CurrentUser);
        try
        {
            store.Open(flags | OpenFlags.OpenExistingOnly);
            return store;
        }
        catch
        {
            store.Dispose();
            throw;
        }
    }

    private static X509Certificate2 Find(X509Store store, string thumbprint)
    {
        X509Certificate2? match = null;
        foreach (var certificate in store.Certificates)
        {
            if (match is null && string.Equals(certificate.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase))
                match = certificate;
            else
                certificate.Dispose();
        }

        return match ?? throw new StoreAccessException("That certificate is no longer in the store. It may have been removed by another program.");
    }

    /// <summary>Windows only keeps a key with a certificate when the pair arrives as a PFX with the "persist" option.</summary>
    private static X509Certificate2 WithPersistedKey(X509Certificate2 certificate, AsymmetricAlgorithm key, StoreLocationKind location, bool exportable)
    {
        if (!CertificateEngine.KeyMatches(certificate, key))
            throw new CertificateInputException("PrivateKey", "This private key does not belong to this certificate.");

        using var publicOnly = X509CertificateLoader.LoadCertificate(certificate.RawData);
        using var paired = key switch
        {
            RSA rsa => publicOnly.CopyWithPrivateKey(rsa),
            ECDsa ecdsa => publicOnly.CopyWithPrivateKey(ecdsa),
            _ => throw new CertificateInputException("PrivateKey", "Unsupported key type."),
        };

        var transit = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        var pfx = paired.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, transit);
        var flags = X509KeyStorageFlags.PersistKeySet
                    | (location == StoreLocationKind.LocalMachine ? X509KeyStorageFlags.MachineKeySet : X509KeyStorageFlags.UserKeySet)
                    | (exportable ? X509KeyStorageFlags.Exportable : X509KeyStorageFlags.DefaultKeySet);
        return X509CertificateLoader.LoadPkcs12(pfx, transit, flags);
    }

    private static void AddIntermediates(X509Certificate2 certificate, IEnumerable<X509Certificate2> intermediates, StoreLocationKind location)
    {
        // Only authorities that are signed by something else: roots are a trust decision the user makes separately.
        var toAdd = intermediates
            .Where(c => CertificateInfo.IsAuthority(c) && !CertificateInfo.IsSelfSigned(c)
                        && !c.RawData.AsSpan().SequenceEqual(certificate.RawData))
            .ToList();
        if (toAdd.Count == 0)
            return;

        using var store = Open(location, StoreKind.Intermediate, OpenFlags.ReadWrite);
        foreach (var intermediate in toAdd)
        {
            using var copy = X509CertificateLoader.LoadCertificate(intermediate.RawData);
            store.Add(copy);
        }
    }

    private T Guard<T>(StoreLocationKind location, Func<T> action)
    {
        try
        {
            return action();
        }
        catch (CryptographicException e) when (e.HResult == AccessDenied || e.Message.Contains("denied", StringComparison.OrdinalIgnoreCase))
        {
            throw new StoreAccessException(
                location == StoreLocationKind.LocalMachine && !IsElevated
                    ? "Windows refused: changing this computer's certificates needs administrator rights. Close the toolkit, right-click it and choose \"Run as administrator\", then try again."
                    : "Windows refused access to that store or key.", e);
        }
        catch (CryptographicException e) when (e.HResult == Cancelled || e.Message.Contains("cancel", StringComparison.OrdinalIgnoreCase))
        {
            throw new StoreAccessException("Nothing was changed: the Windows confirmation was declined.", e);
        }
        catch (CryptographicException e)
        {
            throw new StoreAccessException($"Windows reported a problem: {e.Message}", e);
        }
    }

}
