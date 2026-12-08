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
        "T" when report.GradeIgnoringTrust is null => "Not trusted. There is a problem with the certificate, so software connecting to this server will warn or refuse.",
        "T" => $"Not trusted. There is a problem with the certificate, so software connecting to this server will warn or refuse. Apart from that the grade would be {report.GradeIgnoringTrust}.",
        "" when report.CertificateOnly => "Only the certificate was looked at, so there is no grade. What was found is listed below.",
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

    /// <summary>One line per address the name leads to, the checked one first. Empty when there is only one.</summary>
    public static IReadOnlyList<(Severity Severity, string Title, string Detail)> AddressLines(TlsReport report)
    {
        var lines = new List<(Severity, string, string)>();
        if (report.Addresses.Count < 2)
            return lines;

        foreach (var one in report.Addresses)
        {
            var until = one.NotAfter is { } date ? $", valid until {date.ToLocalTime():d MMMM yyyy}" : "";
            lines.Add(one switch
            {
                { Checked: true } => (Severity.Good, one.Address, "The address this check was run against."),
                { Reached: false } => (Severity.Info, one.Address, one.Problem ?? "It could not be looked at."),
                { Expired: true } => (Severity.Bad, one.Address, $"Presents an expired certificate: {one.CertificateName}{until}."),
                { NameMatches: false } => (Severity.Bad, one.Address, $"Presents a certificate that does not cover this name: {one.CertificateName}{until}."),
                { SameCertificate: false } => (Severity.Info, one.Address, $"Presents a different certificate: {one.CertificateName}{until}."),
                _ => (Severity.Good, one.Address, "Presents the same certificate."),
            });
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

        if (report.Revocation is { } revocation)
            facts.Add(("Revocation", revocation.Message));
        if (report.ClientProtocol is not null)
            facts.Add(("This computer connects with", $"{report.ClientProtocol}, {report.ClientCipher}"));
        if (report.SecureRenegotiation is { } renegotiation && !report.CertificateOnly && report.Protocols.Any(p => p.Supported == true && p.Id <= TlsWire.Tls12))
            facts.Add(("Secure renegotiation", renegotiation ? "Supported" : "Not supported"));
        if (report.StaplingOffered is { } stapling && !report.CertificateOnly)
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
        if (report.Grade.Length > 0)
            Line($"Grade: {report.Grade}");
        Line(GradeMeaning(report));

        Heading("Findings");
        foreach (var finding in report.Findings)
        {
            Line($"[{Mark(finding.Severity)}] {finding.Title}");
            Line($"    {finding.Detail}");
        }

        if (report.Protocols.Count > 0)
        {
            Heading("Protocol versions");
            foreach (var protocol in report.Protocols)
                Line($"{protocol.Name,-8} {ProtocolStatus(protocol),-20} {ProtocolDetail(protocol)}".TrimEnd());
        }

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

        if (AddressLines(report) is { Count: > 0 } addresses)
        {
            Heading($"Addresses {report.Target.Host} leads to");
            foreach (var (severity, address, detail) in addresses)
                Line($"[{Mark(severity)}] {address}: {detail}");
        }

        Heading("Details");
        foreach (var (label, value) in Details(report))
            Line($"{label}: {value}");

        return text.ToString();
    }

    /// <summary>The main points as JSON, for scripts: one object, stable field names.</summary>
    public static string Json(TlsReport report)
    {
        using var buffer = new MemoryStream();
        using (var json = new System.Text.Json.Utf8JsonWriter(buffer, new System.Text.Json.JsonWriterOptions { Indented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            json.WriteStartObject();
            json.WriteString("host", report.Target.Host);
            json.WriteNumber("port", report.Target.Port);
            json.WriteString("checkedName", report.Target.CheckedName);
            json.WriteString("address", report.Address);
            json.WriteString("service", report.Service.ToString());
            json.WriteString("checkedAt", report.CheckedAt.ToString("o", CultureInfo.InvariantCulture));
            if (report.Failure is { } failure)
                json.WriteString("failure", failure);
            else
            {
                json.WriteString("grade", report.Grade);
                if (report.GradeIgnoringTrust is { } other)
                    json.WriteString("gradeIgnoringTrust", other);
                if (report.Certificate is { } certificate)
                {
                    json.WriteStartObject("certificate");
                    json.WriteString("name", CertificateInfo.DisplayName(certificate.Leaf.SubjectName));
                    json.WriteString("issuer", CertificateInfo.DisplayName(certificate.Leaf.IssuerName));
                    json.WriteString("notAfter", new DateTimeOffset(certificate.Leaf.NotAfter.ToUniversalTime()).ToString("o", CultureInfo.InvariantCulture));
                    json.WriteNumber("daysLeft", certificate.DaysLeft);
                    json.WriteBoolean("nameMatches", certificate.NameMatches);
                    json.WriteBoolean("trusted", certificate.Trusted);
                    json.WriteBoolean("chainComplete", certificate.MissingIssuer is null);
                    json.WriteString("sha256", Convert.ToHexString(SHA256.HashData(certificate.Leaf.RawData)));
                    json.WriteEndObject();
                }

                if (report.Revocation is { } revocation)
                    json.WriteString("revocation", revocation.State.ToString());

                json.WriteStartArray("protocols");
                foreach (var protocol in report.Protocols.Where(p => p.Supported == true))
                    json.WriteStringValue(protocol.Name);
                json.WriteEndArray();

                json.WriteStartArray("findings");
                foreach (var finding in report.Findings)
                {
                    json.WriteStartObject();
                    json.WriteString("severity", Mark(finding.Severity));
                    json.WriteString("title", finding.Title);
                    json.WriteString("detail", finding.Detail);
                    json.WriteEndObject();
                }

                json.WriteEndArray();
            }

            json.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.ToArray());
    }

    /// <summary>The certificates the server sent as one PEM file, ready to open elsewhere in the toolkit.</summary>
    public static string Pem(CertificateAssessment certificate) =>
        string.Join("\n", new[] { certificate.Leaf }.Concat(certificate.Sent).Select(c => c.ExportCertificatePem())) + "\n";
}
