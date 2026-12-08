using SimpleSSLToolkit.Core.Certificates;

namespace SimpleSSLToolkit.Core.Checker;

/// <summary>
/// Turns what was learnt about a server into findings and one overall grade.
/// The scheme follows the well-known public server tests: start at A, and let
/// each weakness put a ceiling on the grade. A certificate that is not trusted
/// gives T whatever the rest looks like.
/// </summary>
public static class TlsGrader
{
    private static readonly string[] Order = ["A+", "A", "B", "C", "F"];

    public static void Grade(TlsReport report)
    {
        report.Findings.Clear();
        report.Grade = "";
        report.GradeIgnoringTrust = null;
        if (report.Failure is not null || (!report.CertificateOnly && !report.Protocols.Any(p => p.Supported == true)))
            return;

        var findings = report.Findings;
        var ceiling = 1; // A

        void Add(Severity severity, string title, string detail) => findings.Add(new CheckFinding(severity, title, detail));

        void Cap(string grade, string title, string detail)
        {
            ceiling = Math.Max(ceiling, Array.IndexOf(Order, grade));
            Add(grade == "F" ? Severity.Bad : Severity.Warning, title, report.CertificateOnly ? detail : $"{detail} This limits the grade to {grade}.");
        }

        // ---- The certificate ---------------------------------------------------
        var trustProblems = 0;
        if (report.Certificate is { } certificate)
        {
            var name = CertificateInfo.DisplayName(certificate.Leaf.SubjectName);
            var asked = report.Target.CheckedName;

            if (certificate.NameMatches)
                Add(Severity.Good, "The certificate is for this name", $"\"{asked}\" is one of the names the certificate covers.");
            else
            {
                trustProblems++;
                Add(Severity.Bad, "The certificate is for a different name",
                    $"The certificate \"{name}\" does not cover \"{asked}\", so browsers and other software will warn or refuse. " +
                    "Either the wrong certificate is installed on this service, or the service is being reached by a name it was not issued for. " +
                    "When checking by IP address, fill in \"Server name\" with the name people really use.");
            }

            if (certificate.Expired)
            {
                trustProblems++;
                Add(Severity.Bad, "The certificate has expired", $"It ran out on {certificate.Leaf.NotAfter:d MMMM yyyy}. Everything that connects will reject it until a renewed certificate is installed.");
            }
            else if (certificate.NotYetValid)
            {
                trustProblems++;
                Add(Severity.Bad, "The certificate is not valid yet", $"It only becomes valid on {certificate.Leaf.NotBefore:d MMMM yyyy}. Check the clock on the server and on this computer.");
            }
            else if (certificate.DaysLeft <= 30)
                Add(Severity.Warning, $"The certificate expires in {certificate.DaysLeft} {(certificate.DaysLeft == 1 ? "day" : "days")}", $"It runs out on {certificate.Leaf.NotAfter:d MMMM yyyy}. Renew it now so there is time to install the new one.");
            else
                Add(Severity.Good, "The certificate is in date", $"Valid until {certificate.Leaf.NotAfter:d MMMM yyyy}, {certificate.DaysLeft} days from now.");

            if (certificate.TrustedThrough is { } own)
                Add(Severity.Good, "The certificate is trusted through My certificates",
                    $"This computer does not know its authority, but its chain leads to \"{own}\", which is kept in My certificates. " +
                    "Only devices on which that certificate has been installed as trusted will accept this server; to everything else it is unknown.");
            else if (certificate.Trusted)
                Add(Severity.Good, "The certificate is trusted", "Its chain leads to a root authority this computer trusts.");
            else if (certificate.TrustProblem is { } problem)
            {
                trustProblems++;
                Add(Severity.Bad, "The certificate is not trusted", problem);
            }

            if (certificate.MissingIssuer is { } missing && !certificate.SelfSigned)
                Cap("B", "The server does not send its intermediate certificate",
                    $"The certificate of \"{missing}\" is not sent with the server's own. Browsers that have met that authority before cope, " +
                    "but many phones, programs and other servers will refuse the connection. Install the intermediate (CA bundle) on the server: " +
                    "open the certificate in Convert, use \"Find automatically\", and export it again for your server.");
            else if (!certificate.SelfSigned && (certificate.Trusted || certificate.TrustProblem is null))
                Add(Severity.Good, "The chain is complete", certificate.Sent.Count == 0
                    ? "The certificate was issued directly by a trusted root, so nothing more needs to be sent."
                    : "The server sends every intermediate certificate needed to reach a trusted root.");

            if (certificate.OutOfOrder)
                Add(Severity.Warning, "The chain is sent in the wrong order", "The certificates should follow each other from the server's own up towards the root. Most software sorts them out, but some strict clients fail. Export the certificate again from Convert, which writes them in the right order.");
            if (certificate.Unrelated > 0)
                Add(Severity.Info, "Extra certificates are sent", $"{certificate.Unrelated} of the certificates sent {(certificate.Unrelated == 1 ? "is" : "are")} not part of this certificate's chain. They do no harm but make every connection larger.");
            if (certificate.RootSent && !certificate.SelfSigned)
                Add(Severity.Info, "The root certificate is sent too", "Devices already have the root, so sending it only makes every connection larger. It can be left out of the server's chain file.");

            if (certificate.RsaBits is > 0 and < 1024)
                Cap("F", "The certificate's key is far too small", $"{certificate.KeyDescription} can be broken. Request a new certificate with a 2048-bit or larger key.");
            else if (certificate.RsaBits is > 0 and < 2048)
                Cap("B", "The certificate's key is small", $"{certificate.KeyDescription} is below today's minimum of 2048 bits. Request a new certificate with a larger key.");

            if (certificate.WeakSignature is "MD5" or "MD2")
                Cap("F", $"The certificate is signed with {certificate.WeakSignature}", "That signature method is broken and certificates using it can be forged. Have the certificate reissued.");
            else if (certificate.WeakSignature is not null)
                Cap("C", "The certificate chain uses SHA-1 signatures", "SHA-1 is no longer accepted by browsers. Have the certificate reissued with SHA-256.");
        }
        else
        {
            Add(Severity.Warning, "The certificate could not be read", "The server answered, but its certificate could not be retrieved, so only the protocol settings were judged.");
        }

        // ---- Revocation, when it was asked about ---------------------------------
        switch (report.Revocation)
        {
            case { State: RevocationState.Revoked } revoked:
                trustProblems++;
                Add(Severity.Bad, "The certificate has been revoked", revoked.Message);
                break;
            case { State: RevocationState.Good } fine:
                Add(Severity.Good, "The certificate has not been revoked", fine.Message);
                break;
            case { State: RevocationState.Unknown } unknown:
                Add(Severity.Info, "Whether the certificate has been revoked is not known", unknown.Message);
                break;
            case { } none:
                Add(Severity.Info, "Revocation cannot be checked for this certificate", none.Message);
                break;
        }

        // ---- The other addresses the name leads to ------------------------------
        if (report.Addresses.Count > 1)
        {
            var others = report.Addresses.Where(a => !a.Checked).ToList();
            var graded = report.Addresses.First(a => a.Checked).Address;
            var faulty = others.Where(a => a.Faulty).ToList();
            var different = others.Where(a => a.Reached && !a.SameCertificate && !a.Faulty).ToList();
            var silent = others.Where(a => !a.Reached).ToList();
            string List(IEnumerable<AddressResult> some) => string.Join(", ", some.Select(a => a.Address));

            if (faulty.Count > 0)
                Add(Severity.Warning, faulty.Count == 1 ? "Another address serves a faulty certificate" : "Other addresses serve a faulty certificate",
                    $"\"{report.Target.Host}\" leads to {report.Addresses.Count} addresses, and {List(faulty)} " +
                    $"{(faulty.Count == 1 ? "presents a certificate that has" : "present certificates that have")} expired or " +
                    $"{(faulty.Count == 1 ? "does" : "do")} not cover this name. Visitors who are sent there get a warning. " +
                    "The details are under \"Addresses\"; install the current certificate on every server behind the name.");
            if (different.Count > 0)
                Add(Severity.Info, "Not every address serves the same certificate",
                    $"{List(different)} {(different.Count == 1 ? "presents" : "present")} a different, valid certificate from the one checked here. " +
                    "That is normal while a renewal is being rolled out, or where several providers serve the name. Otherwise a server has been missed.");
            if (silent.Count > 0)
                Add(Severity.Info, silent.Count == 1 ? "One address could not be looked at" : $"{silent.Count} addresses could not be looked at",
                    $"{List(silent)}: see \"Addresses\" for why. Only {graded} was graded.");
            if (faulty.Count + different.Count + silent.Count == 0)
                Add(Severity.Good, $"All {report.Addresses.Count} addresses serve this certificate",
                    $"\"{report.Target.Host}\" leads to {report.Addresses.Count} addresses and each presents the same certificate."
                    + (report.CertificateOnly ? "" : $" The protocol and cipher checks were run against {graded} only."));
        }

        void Finish(string grade)
        {
            if (trustProblems > 0)
                (report.Grade, report.GradeIgnoringTrust) = ("T", grade.Length == 0 ? null : grade);
            else
                report.Grade = grade;

            // Worst first, so the things to act on lead.
            var sorted = findings.OrderByDescending(f => f.Severity).ToList();
            findings.Clear();
            findings.AddRange(sorted);
        }

        if (report.CertificateOnly)
        {
            // Only the certificate was looked at, so there is nothing to grade: T still marks one that is not trusted.
            Finish("");
            return;
        }

        // ---- Protocol versions ---------------------------------------------------
        bool Has(ushort version) => report.Supports(version);
        var modern = Has(TlsWire.Tls12) || Has(TlsWire.Tls13);

        if (Has(0x0002))
            Cap("F", "SSL 2.0 is enabled", "SSL 2.0 has been broken for decades and puts every connection to this server at risk, including modern ones. Turn it off.");
        if (Has(TlsWire.Ssl3))
            Cap("C", "SSL 3.0 is enabled", "SSL 3.0 is broken (the POODLE attack) and no current software needs it. Turn it off.");
        if (!modern)
            Cap("C", "Nothing newer than TLS 1.1 is offered", "Current browsers and operating systems refuse TLS 1.0 and 1.1. Enable TLS 1.2 and, if the software allows, TLS 1.3.");
        else if (Has(TlsWire.Tls10) || Has(TlsWire.Tls11))
            Cap("B", "Old protocol versions are still enabled",
                $"{string.Join(" and ", new[] { (TlsWire.Tls10, "TLS 1.0"), (TlsWire.Tls11, "TLS 1.1") }.Where(v => Has(v.Item1)).Select(v => v.Item2))} " +
                "were withdrawn in 2021. Nothing current needs them; turn them off unless very old devices must connect.");

        if (Has(TlsWire.Tls13))
            Add(Severity.Good, "TLS 1.3 is supported", "The newest version of the protocol: faster to connect and with only strong settings.");
        else if (Has(TlsWire.Tls12))
            Add(Severity.Info, "TLS 1.3 is not offered", "TLS 1.2 is still fine, but TLS 1.3 is faster and simpler to keep secure. Enable it if the server software supports it.");

        // ---- Ciphers ----------------------------------------------------------------
        if (report.InsecureAccepted.Count > 0)
            Cap("F", "Insecure cipher suites are accepted",
                $"The server agrees to {Names(report.InsecureAccepted)}. These give no real protection: no encryption, no proof of who the server is, or encryption deliberately weakened. Remove them from the server's cipher list.");

        var rc4 = report.WeakAccepted.Where(c => c.Suite.Name.Contains("RC4", StringComparison.Ordinal)).ToList();
        var otherWeak = report.WeakAccepted.Except(rc4).ToList();
        if (rc4.Count > 0)
            Cap("C", "RC4 is accepted", $"The server agrees to {Names(rc4)}. RC4 is broken and banned from TLS. Remove it from the cipher list.");
        if (otherWeak.Count > 0)
            Cap("B", "Weak cipher suites are accepted", $"The server agrees to {Names(otherWeak)}. 3DES, DES and IDEA are too weak for long connections (the SWEET32 attack). Remove them from the cipher list.");
        if (report.InsecureAccepted.Count == 0 && report.WeakAccepted.Count == 0)
            Add(Severity.Good, "No weak cipher suites are accepted", "The server refused every insecure and weak cipher suite it was offered.");

        var preferred = report.Protocols.Where(p => p.Supported == true && p.Id is TlsWire.Tls12 or TlsWire.Tls11 or TlsWire.Tls10 or TlsWire.Ssl3)
            .OrderByDescending(p => p.Id).Select(p => p.Preferred).FirstOrDefault(c => c is not null);
        if (preferred is { ForwardSecrecy: false })
            Cap("B", "Forward secrecy is not used", $"Offered everything, the server chose {preferred.Name}, which has no forward secrecy: anyone who records traffic now and obtains the server's key later can read it all. Put ECDHE cipher suites first.");
        else
        {
            if (preferred is not null || Has(TlsWire.Tls13))
                Add(Severity.Good, "Forward secrecy is used", "Each connection gets its own throwaway key, so recorded traffic cannot be read later even if the server's key leaks.");
            if (report.AcceptsWithoutForwardSecrecy == true)
                Add(Severity.Info, "Connections without forward secrecy are still possible", "The server prefers forward secrecy but falls back to plain RSA key exchange for clients that ask for it. Remove those suites if no old clients need them.");
        }

        if (report.HasAead == false)
            Cap("B", "No modern (AEAD) cipher suites", "Only older CBC-mode encryption is offered. Enable AES-GCM or ChaCha20 suites, which need TLS 1.2 or newer.");

        if (report.DhBits is { } dh)
        {
            if (dh < 1024)
                Cap("F", $"The Diffie-Hellman group is far too small ({dh} bits)", "Key exchange this small can be broken (the Logjam attack). Use a 2048-bit group, or turn DHE suites off and rely on ECDHE.");
            else if (dh < 2048)
                Cap("B", $"The Diffie-Hellman group is small ({dh} bits)", "Use a 2048-bit group, or turn DHE suites off and rely on ECDHE.");
        }

        if (report.Compression)
            Cap("C", "TLS compression is turned on", "Compression lets an attacker work out secrets such as login cookies (the CRIME attack). Turn it off in the server's TLS settings.");
        if (report.SecureRenegotiation == false)
            Add(Severity.Warning, "Secure renegotiation is not supported", "The server did not confirm the fix for the renegotiation attack. It is most likely running very old TLS software that needs updating.");

        // ---- Extras -------------------------------------------------------------------
        if (report.StaplingOffered == true)
            Add(Severity.Good, "Revocation answers are stapled", "The server attaches a fresh statement from its authority that the certificate has not been revoked (OCSP stapling), which saves each visitor a lookup.");

        var longHsts = report.HstsMaxAge >= 15552000;
        if (report.IsHttp)
        {
            if (longHsts)
                Add(Severity.Good, "Browsers are told to always use HTTPS", $"The site sends Strict-Transport-Security ({report.Hsts}).");
            else if (report.Hsts is not null)
                Add(Severity.Info, "The HTTPS-only instruction is short-lived", $"The site sends Strict-Transport-Security ({report.Hsts}), but for less than six months. A max-age of 31536000 (one year) is usual, and is needed for A+.");
            else
                Add(Severity.Info, "Browsers are not told to always use HTTPS", "The site does not send a Strict-Transport-Security header, so a first visit can still be intercepted over plain HTTP. Adding it is needed for A+. Only add it once every part of the site works over HTTPS.");
        }

        if (report.ClientProblem is { } clientProblem)
            Add(Severity.Info, "This computer could not connect normally", $"The server answered the checker's questions, but a normal connection from this computer failed: {clientProblem} Usually that means this computer refuses the old settings the server offers.");

        // ---- The grade ------------------------------------------------------------------
        var grade = Order[ceiling];
        if (grade == "A" && Has(TlsWire.Tls13) && !findings.Any(f => f.Severity is Severity.Warning or Severity.Bad) && (!report.IsHttp || longHsts))
            grade = "A+";

        Finish(grade);
    }

    private static string Names(IEnumerable<(CipherSuite Suite, string Protocol)> suites)
    {
        var names = suites.Select(s => s.Suite.Name).Distinct().ToList();
        return names.Count <= 3 ? string.Join(", ", names) : string.Join(", ", names.Take(3)) + $" and {names.Count - 3} more";
    }
}