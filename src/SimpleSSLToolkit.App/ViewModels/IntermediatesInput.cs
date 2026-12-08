using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Tasks;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.Core.Certificates;

namespace SimpleSSLToolkit.App.ViewModels;

/// <summary>
/// The box for intermediate certificates: paste their text, or choose their
/// file and its certificates are put in the box as text. Used wherever a
/// certificate can be given its intermediates.
/// </summary>
public partial class IntermediatesInput(IInteraction interaction) : ViewModelBase
{
    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasText))]
    public partial string Text { get; set; } = "";

    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasNote))]
    public partial string? Note { get; set; }

    [ObservableProperty]
    public partial bool NoteIsError { get; set; }

    public bool HasText => !string.IsNullOrWhiteSpace(Text);

    public bool HasNote => Note is not null;

    [RelayCommand]
    private async Task ChooseFileAsync()
    {
        if (await interaction.PickFileAsync("Choose the intermediate certificate file (CA bundle)") is { } file)
            AddFile(file.Name, file.Content);
    }

    /// <summary>Puts a file's certificates in the box as text, whatever format the file is in.</summary>
    public void AddFile(string name, byte[] content)
    {
        try
        {
            var certificates = CertificateFile.ReadCertificates(content);
            Text = (HasText ? Text.TrimEnd() + "\n" : "") + CertificateFile.ToPem(certificates);
            NoteIsError = false;
            Note = (certificates.Count == 1 ? "1 certificate" : $"{certificates.Count} certificates") + $" from {name}: "
                   + string.Join(", ", certificates.Select(c => CertificateInfo.DisplayName(c.SubjectName)));
            foreach (var certificate in certificates)
                certificate.Dispose();
        }
        catch (CertificateInputException)
        {
            NoteIsError = true;
            Note = $"{name} does not contain any certificates.";
        }
    }

    /// <summary>The certificates in the box; none when it is empty. The caller disposes them.</summary>
    /// <exception cref="CertificateInputException">There is text in the box but it is not certificates.</exception>
    public IReadOnlyList<X509Certificate2> Read()
    {
        if (!HasText)
            return [];

        try
        {
            return CertificateFile.ReadCertificates(Encoding.UTF8.GetBytes(Text));
        }
        catch (CertificateInputException)
        {
            throw new CertificateInputException("Intermediates",
                "The text in the intermediate certificates box is not a certificate. Paste each certificate whole, from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----, or empty the box.");
        }
    }

    [RelayCommand]
    public void Clear()
    {
        Text = "";
        Note = null;
        NoteIsError = false;
    }
}