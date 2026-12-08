using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace SimpleSSLToolkit.Core.Certificates;

public enum NameKind
{
    Dns,
    IpAddress,
}

/// <param name="Value">For DNS: lower-case ASCII (punycode for international names). For IP: canonical text.</param>
public sealed record HostName(NameKind Kind, string Value);

/// <summary>Checks and tidies the domain names and IP addresses a certificate covers.</summary>
public static class NameRules
{
    private static readonly IdnMapping Idn = new();

    /// <summary>Returns the name in its standard form, or null when it is neither a host name nor an IP address.</summary>
    public static HostName? Parse(string? text)
    {
        var value = text?.Trim();
        if (string.IsNullOrEmpty(value))
            return null;

        // IPAddress.TryParse accepts things like "1" (as 0.0.0.1), so only hand it
        // text that already looks like a full address.
        var parts = value.Split('.');
        var looksLikeIpv4 = parts.Length == 4 && value.All(c => char.IsAsciiDigit(c) || c == '.');
        if (looksLikeIpv4 || value.Contains(':'))
        {
            // A leading zero ("010") is read as octal by some software and decimal
            // by others, so the same text could mean two addresses. Refuse it.
            if (looksLikeIpv4 && parts.Any(p => p.Length is 0 or > 3 || (p.Length > 1 && p[0] == '0')))
                return null;

            return IPAddress.TryParse(value, out var ip) && ip.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6
                ? new HostName(NameKind.IpAddress, ip.ToString())
                : null;
        }

        var wildcard = value.StartsWith("*.", StringComparison.Ordinal);
        var host = wildcard ? value[2..] : value;
        if (host.EndsWith('.'))
            host = host[..^1];

        string ascii;
        try
        {
            ascii = Idn.GetAscii(host).ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            return null;
        }

        if (ascii.Length is 0 or > 253)
            return null;

        foreach (var label in ascii.Split('.'))
        {
            if (label.Length is 0 or > 63 || label[0] == '-' || label[^1] == '-')
                return null;
            if (!label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'))
                return null;
        }

        return new HostName(NameKind.Dns, wildcard ? "*." + ascii : ascii);
    }

    /// <summary>
    /// Builds the list of names for a certificate: the common name first (when it
    /// is a host name), then the extras, without duplicates.
    /// </summary>
    public static IReadOnlyList<HostName> Collect(string commonName, IEnumerable<string> alternativeNames, bool commonNameMustBeHost)
    {
        var names = new List<HostName>();

        var primary = Parse(commonName);
        if (primary is not null)
            names.Add(primary);
        else if (commonNameMustBeHost)
            throw new CertificateInputException("CommonName",
                $"\"{commonName.Trim()}\" is not a valid domain name or IP address. Use a name like www.example.com, *.example.com or 192.168.1.10.");

        foreach (var raw in alternativeNames)
        {
            if (string.IsNullOrWhiteSpace(raw))
                continue;
            var name = Parse(raw) ?? throw new CertificateInputException("AlternativeNames",
                $"\"{raw.Trim()}\" is not a valid domain name or IP address. Use a name like www.example.com, *.example.com or 192.168.1.10.");
            if (!names.Contains(name))
                names.Add(name);
        }

        return names;
    }
}
