using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace SimpleSSLToolkit.Core.Certificates;

/// <summary>Reads certificates out of whatever file a provider sends back.</summary>
public static class CertificateFile
{
    private static readonly string[] CertificateLabels = ["CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"];
    private static readonly string[] BundleLabels = ["PKCS7", "CMS"];

    /// <summary>
    /// Returns every certificate in the file. Understands PEM text (one or many
    /// certificates), binary DER, and P7B bundles in either form.
    /// </summary>
    /// <exception cref="CertificateInputException">The file holds no certificate.</exception>
    public static IReadOnlyList<X509Certificate2> ReadCertificates(byte[] content)
    {
        var found = new List<X509Certificate2>();
        try
        {
            var text = DecodeText(content);
            if (text is not null && text.Contains("-----BEGIN", StringComparison.Ordinal))
                ReadPem(text, found);
            else if (!TryReadBinary(content, found) && text is not null && TryDecodeBase64(text, out var decoded))
                TryReadBinary(decoded, found); // Base64 text saved without its BEGIN/END lines.
        }
        catch
        {
            foreach (var certificate in found)
                certificate.Dispose();
            throw;
        }

        return found.Count > 0
            ? found
            : throw new CertificateInputException("File",
                "This does not contain a certificate. Certificate files usually end in .crt, .cer, .pem or .p7b.");
    }

    public static string ToPem(IEnumerable<X509Certificate2> certificates) =>
        string.Join("\n", certificates.Select(c => c.ExportCertificatePem())) + "\n";

    private static void ReadPem(string text, List<X509Certificate2> found)
    {
        var remaining = text.AsSpan();
        while (PemEncoding.TryFind(remaining, out var fields))
        {
            var label = remaining[fields.Label].ToString();
            if (CertificateLabels.Contains(label) || BundleLabels.Contains(label))
            {
                if (TryDecodeBase64(remaining[fields.Base64Data].ToString(), out var der))
                {
                    if (BundleLabels.Contains(label))
                        TryReadBundle(der, found);
                    else
                        TryReadSingle(der, found);
                }
            }

            remaining = remaining[fields.Location.End..];
        }
    }

    private static bool TryReadBinary(byte[] der, List<X509Certificate2> found) =>
        TryReadSingle(der, found) || TryReadBundle(der, found);

    private static bool TryReadSingle(byte[] der, List<X509Certificate2> found)
    {
        try
        {
            found.Add(X509CertificateLoader.LoadCertificate(der));
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool TryReadBundle(byte[] der, List<X509Certificate2> found)
    {
        try
        {
            var bundle = new SignedCms();
            bundle.Decode(der);
            found.AddRange(bundle.Certificates);
            return bundle.Certificates.Count > 0;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool TryDecodeBase64(string text, out byte[] bytes)
    {
        var compact = new string(text.Where(c => !char.IsWhiteSpace(c)).ToArray());
        var buffer = new byte[compact.Length];
        if (compact.Length >= 16 && Convert.TryFromBase64String(compact, buffer, out var written))
        {
            bytes = buffer[..written];
            return true;
        }

        bytes = [];
        return false;
    }

    /// <summary>Text files from Windows tools are often UTF-16; handle that as well as UTF-8.</summary>
    private static string? DecodeText(byte[] content)
    {
        if (content.Length >= 2 && ((content[0] == 0xFF && content[1] == 0xFE) || (content[0] == 0xFE && content[1] == 0xFF)))
        {
            using var reader = new StreamReader(new MemoryStream(content), Encoding.Unicode, detectEncodingFromByteOrderMarks: true);
            return reader.ReadToEnd();
        }

        // Binary DER always contains bytes that are not printable text.
        if (content.Any(b => b == 0))
            return null;
        return Encoding.UTF8.GetString(content).TrimStart('﻿');
    }
}

/// <summary>Plain-language facts about a certificate, for lists and detail views.</summary>
public static class CertificateInfo
{
    public static string DisplayName(X500DistinguishedName name) =>
        CertificateEngine.CommonNameOf(name) is { Length: > 0 } commonName ? commonName : name.Name;

    public static string DescribeKey(PublicKey key)
    {
        using var rsa = key.GetRSAPublicKey();
        if (rsa is not null)
            return $"RSA {rsa.KeySize}";

        using var ecdsa = key.GetECDsaPublicKey();
        if (ecdsa is not null)
            return $"ECDSA P-{ecdsa.KeySize}";

        return key.Oid.FriendlyName ?? key.Oid.Value ?? "Unknown";
    }

    /// <summary>The domain names and IP addresses the certificate or request covers.</summary>
    public static IReadOnlyList<string> Names(IEnumerable<X509Extension> extensions)
    {
        var names = extensions.OfType<X509SubjectAlternativeNameExtension>().FirstOrDefault();
        return names is null
            ? []
            : names.EnumerateDnsNames().Concat(names.EnumerateIPAddresses().Select(ip => ip.ToString())).ToList();
    }

    public static bool IsAuthority(X509Certificate2 certificate) =>
        certificate.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault() is { CertificateAuthority: true };

    public static bool IsSelfSigned(X509Certificate2 certificate) =>
        certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData);
}
