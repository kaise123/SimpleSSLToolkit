using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SimpleSSLToolkit.Core.Certificates;

namespace SimpleSSLToolkit.Core.Checker;

/// <summary>Puts a server check into words: the pieces the screen shows, and the whole thing as plain text to copy or save.</summary>
public static class TlsReportText
{
    /// <summary>What the grade means, in a sentence.</summary>
    public static string GradeMeaning(TlsReport report) => report.Grade switch
    {
        "A+" => "Excellent. The certificate is correctly installed and the server uses only current, strong settings.",
        "A" => "Very good. The certificate is correctly installed and nothing weak was found.",
        "B" => "It works, but there are weaknesses worth fixing. They are listed first below.",
        "C" => "Poor. The server relies on outdated settings that current software is dropping.",
        "F" => "Fail. There is a serious weakness that puts connections at risk.",
        "T" => $"Not trusted. There is a problem with the certificate, so software connecting to this server will warn or refuse. Apart from that the grade would be {report.GradeIgnoringTrust}.",
        _ => "No grade could be given.",
    };

    /// <summary>The word shown beside a line, so that its meaning does not rest on colour alone.</summary>
    public static string Mark(Severity severity) => severity switch
    {
        Severity.Bad => "PROBLEM",
        Severity.Warning => "WARNING",
        Severity.Info => "NOTE",
        _ => "OK",
    };

    public static string ServerLine(TlsReport report)
    {
        var target = report.Target;
        var where = report.Address.Length > 0 && report.Address != target.Host ? $"{target.Host} ({report.Address})" : target.Host;
        var asked = string.IsNullOrWhiteSpace(target.ServerName) ? "" : $", asked for as {target.CheckedName}";
        return $"{where}, port {target.Port}{asked}";
    }

    public static string ProtocolStatus(ProtocolResult protocol) => protocol.Supported switch
    {
        true => "Enabled",
        false => "Off",
        null => "Could not be tested",
    };

    /// <summary>Whether having this version switched on is good, acceptable or bad.</summary>
    public static Severity ProtocolSeverity(ProtocolResult protocol) => protocol.Supported switch
    {
        null => Severity.Info,
        true => protocol.Id switch
        {
            TlsWire.Tls13 or TlsWire.Tls12 => Severity.Good,
            TlsWire.Tls11 or TlsWire.Tls10 => Severity.Warning,
            _ => Severity.Bad,
        },
        false => protocol.Id is TlsWire.Tls13 or TlsWire.Tls12 ? Severity.Info : Severity.Good,
    };

    public static string ProtocolDetail(ProtocolResult protocol) => protocol.Supported switch
    {
        true when protocol.Preferred is { } suite => $"Offered everything, the server chooses {suite.Name} ({suite.StrengthText}).",
        true => "",
        false => protocol.Id switch
        {
            TlsWire.Tls13 => "Not offered. TLS 1.2 alone is still acceptable.",
            TlsWire.Tls12 => "Not offered.",
            _ => "Correctly switched off.",
        },
        null => protocol.Note ?? "",
    };

    /// <summary>One line per certificate, in the order the server sent them, the server's own first.</summary>
    public static IReadOnlyList<(string Name, string Detail)> ChainAsSent(CertificateAssessment certificate)
    {
        var lines = new List<(string, string)>();
        foreach (var one in new[] { certificate.Leaf }.Concat(certificate.Sent))
        {
            var kind = ReferenceEquals(one, certificate.Leaf) ? "The server's own certificate"
                : CertificateInfo.IsSelfSigned(one) ? "Root certificate"
                : "Intermediate certificate";
            lines.Add((CertificateInfo.DisplayName(one.SubjectName),
                $"{kind}. Issued by {CertificateInfo.DisplayName(one.IssuerName)}. Valid until {one.NotAfter:d MMMM yyyy}."));
        }

        return lines;
    }

    /// <summary>The smaller facts: label and value.</summary>
    public static IReadOnlyList<(string Label, string Value)> Details(TlsReport report)
    {
        var facts = new List<(string, string)>
        {
            ("Server", ServerLine(report)),
            ("Service", StartTls.Describe(report.Service)),
        };

        if (report.Certificate is { } certificate)
        {
            var leaf = certificate.Leaf;
            facts.Add(("Issued by", CertificateInfo.DisplayName(leaf.IssuerName)));
            facts.Add(("Valid", $"{leaf.NotBefore:d MMMM yyyy} to {leaf.NotAfter:d MMMM yyyy}"));
            facts.Add(("Key", certificate.KeyDescription));
            facts.Add(("Signature", certificate.SignatureAlgorithm));
            facts.Add(("Serial number", leaf.SerialNumber));
            facts.Add(("Fingerprint (SHA-256)", Convert.ToHexString(SHA256.HashData(leaf.RawData))));
        }

        if (report.Curve is not null || report.DhBits is not null)
        {
            facts.Add(("Key exchange", string.Join(", ", new[]
            {
                report.Curve is null ? null : $"elliptic curve {report.Curve}",
                report.DhBits is null ? null : $"Diffie-Hellman {report.DhBits} bits",
            }.Where(p => p is not null))));
        }

        if (report.ClientProtocol is not null)
            facts.Add(("This computer connects with", $"{report.ClientProtocol}, {report.ClientCipher}"));
        if (report.SecureRenegotiation is { } renegotiation && report.Protocols.Any(p => p.Supported == true && p.Id <= TlsWire.Tls12))
            facts.Add(("Secure renegotiation", renegotiation ? "Supported" : "Not supported"));
        if (report.StaplingOffered is { } stapling)
            facts.Add(("Stapled revocation answer (OCSP)", stapling ? "Yes" : "No"));
        if (report.IsHttp)
        {
            facts.Add(("Web server", report.ServerSoftware ?? "Does not say what it is"));
            facts.Add(("Strict-Transport-Security", report.Hsts ?? "Not sent"));
        }

        facts.Add(("Checked", $"{report.CheckedAt.ToLocalTime():d MMMM yyyy HH:mm}, in {Math.Max(1, (int)Math.Round(report.Took.TotalSeconds))} seconds"));
        return facts;
    }

    /// <summary>The whole report as plain text.</summary>
    public static string Write(TlsReport report)
    {
        var text = new StringBuilder();
        void Line(string line = "") => text.Append(line).Append("\r\n");
        void Heading(string title)
        {
            Line();
            Line(title);
            Line(new string('-', title.Length));
        }

        Line("Simple SSL Toolkit: server check");
        Line(ServerLine(report));

        if (report.Failure is { } failure)
        {
            Line();
            Line("The check could not be completed.");
            Line(failure);
            return text.ToString();
        }

        Line();
        Line($"Grade: {report.Grade}");
        Line(GradeMeaning(report));

        Heading("Findings");
        foreach (var finding in report.Findings)
        {
            Line($"[{Mark(finding.Severity)}] {finding.Title}");
            Line($"    {finding.Detail}");
        }

        Heading("Protocol versions");
        foreach (var protocol in report.Protocols)
            Line($"{protocol.Name,-8} {ProtocolStatus(protocol),-20} {ProtocolDetail(protocol)}".TrimEnd());

        if (report.AllCiphers.Count > 0)
        {
            Heading("Cipher suites accepted, in the server's order of choice");
            foreach (var (protocol, suites) in report.AllCiphers)
            {
                Line(protocol);
                foreach (var suite in suites)
                    Line($"    {suite.Name} ({suite.StrengthText}{(suite.ForwardSecrecy ? "" : ", no forward secrecy")})");
            }
        }
        else if (report.InsecureAccepted.Count + report.WeakAccepted.Count > 0)
        {
            Heading("Weak cipher suites accepted");
            foreach (var (suite, protocol) in report.InsecureAccepted.Concat(report.WeakAccepted))
                Line($"    {suite.Name} ({suite.StrengthText}) over {protocol}");
        }

        if (report.Certificate is { } certificate)
        {
            Heading("Certificate");
            Line($"Name: {CertificateInfo.DisplayName(certificate.Leaf.SubjectName)}");
            var names = CertificateInfo.Names(certificate.Leaf.Extensions).ToList();
            Line($"Covers: {(names.Count == 0 ? "no names listed" : string.Join(", ", names))}");

            Heading("Certificates sent by the server, in order");
            var number = 1;
            foreach (var (name, detail) in ChainAsSent(certificate))
            {
                Line($"{number.ToString(CultureInfo.InvariantCulture)}. {name}");
                Line($"    {detail}");
                number++;
            }
        }

        Heading("Details");
        foreach (var (label, value) in Details(report))
            Line($"{label}: {value}");

        return text.ToString();
    }

    /// <summary>The certificates the server sent as one PEM file, ready to open elsewhere in the toolkit.</summary>
    public static string Pem(CertificateAssessment certificate) =>
        string.Join("\n", new[] { certificate.Leaf }.Concat(certificate.Sent).Select(c => c.ExportCertificatePem())) + "\n";
}
