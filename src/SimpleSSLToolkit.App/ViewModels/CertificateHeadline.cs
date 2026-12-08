using System;
using System.Collections.Generic;
using System.Linq;

namespace SimpleSSLToolkit.App.ViewModels;

/// <summary>
/// The three facts people look for first on any certificate: the name it was
/// issued to, every name it covers, and when it runs out. Shown the same way
/// on every screen that displays a certificate.
/// </summary>
public sealed class CertificateHeadline
{
    public CertificateHeadline(string name, IReadOnlyList<string> names, DateTimeOffset notBefore, DateTimeOffset notAfter, DateTimeOffset now)
    {
        Name = name;
        Names = names;
        ExpiryDate = notAfter.ToLocalTime().ToString("d MMMM yyyy");

        var days = (int)Math.Floor((notAfter - now).TotalDays);
        if (now < notBefore)
        {
            State = ExpiryState.NotYetValid;
            ExpiryNote = $"Not valid yet: it starts on {notBefore.ToLocalTime():d MMMM yyyy}";
        }
        else if (now >= notAfter)
        {
            State = ExpiryState.Expired;
            var ago = (int)Math.Floor((now - notAfter).TotalDays);
            ExpiryNote = ago <= 0 ? "Expired today" : ago == 1 ? "Expired yesterday" : $"Expired {ago} days ago";
        }
        else
        {
            State = days <= LibraryItemViewModel.SoonDays ? ExpiryState.ExpiresSoon : ExpiryState.Valid;
            ExpiryNote = days <= 0 ? "Expires today" : days == 1 ? "Expires tomorrow" : days < 730 ? $"{days} days left" : $"{days / 365} years left";
        }
    }

    /// <summary>The Common Name (CN).</summary>
    public string Name { get; }

    /// <summary>The Subject Alternative Names (SANs).</summary>
    public IReadOnlyList<string> Names { get; }

    public bool HasNames => Names.Count > 0;

    public bool HasNoNames => !HasNames;

    /// <summary>Other names beyond the common name, which is what people usually need to check.</summary>
    public string NamesCount => Names.Count == 1 ? "1 name" : $"{Names.Count} names";

    public string ExpiryDate { get; }

    public string ExpiryNote { get; }

    public ExpiryState State { get; }

    public bool IsFine => State == ExpiryState.Valid;

    public bool IsWarning => State is ExpiryState.ExpiresSoon or ExpiryState.NotYetValid;

    public bool IsExpired => State == ExpiryState.Expired;

    public static CertificateHeadline From(System.Security.Cryptography.X509Certificates.X509Certificate2 certificate, DateTimeOffset now) => new(
        SimpleSSLToolkit.Core.Certificates.CertificateInfo.DisplayName(certificate.SubjectName),
        SimpleSSLToolkit.Core.Certificates.CertificateInfo.Names(certificate.Extensions).ToList(),
        new DateTimeOffset(certificate.NotBefore.ToUniversalTime()),
        new DateTimeOffset(certificate.NotAfter.ToUniversalTime()),
        now);
}
