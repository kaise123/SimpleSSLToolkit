using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SimpleSSLToolkit.Core.Certificates;
using SimpleSSLToolkit.Core.Defaults;

namespace SimpleSSLToolkit.App.ViewModels;

public sealed record KeyOption(KeySpec Spec, string Label);

public sealed record HashOption(HashAlgorithmName Value, string Label);

public sealed record PurposeOption(CertificatePurpose Value, string Label);

/// <summary>
/// The details of a certificate, shared by every screen that makes one. The
/// four everyday fields are on the screen; the rest live in the Advanced
/// options window and can be ignored.
/// </summary>
public partial class CertificateFormViewModel : ViewModelBase
{
    private readonly CryptoDefaults _defaults;
    private KeyOption _standardKey;
    private HashOption _standardHash;

    public CertificateFormViewModel(CryptoDefaults defaults)
    {
        _defaults = defaults;
        foreach (var option in BuildKeyOptions())
            KeyOptions.Add(option);
        HashOptions = [.. CryptoDefaults.Hashes.Select(h => new HashOption(new HashAlgorithmName(h), h.Replace("SHA", "SHA-")))];

        _standardKey = KeyOptions.FirstOrDefault(k => k.Spec == defaults.DefaultKey) ?? KeyOptions[0];
        _standardHash = HashOptions.FirstOrDefault(h => h.Value == defaults.DefaultHash) ?? HashOptions[0];
        SelectedKey = _standardKey;
        SelectedHash = _standardHash;
        SelectedPurpose = PurposeOptions[0];
    }

    private IEnumerable<KeyOption> BuildKeyOptions() =>
    [
        .. CryptoDefaults.RsaKeySizes.Where(size => size >= _defaults.MinimumRsaKeySize)
            .Select(size => new KeyOption(new KeySpec(KeyKind.Rsa, size), $"RSA {size}-bit")),
        new KeyOption(new KeySpec(KeyKind.Ecdsa, 256), "ECDSA P-256"),
        new KeyOption(new KeySpec(KeyKind.Ecdsa, 384), "ECDSA P-384"),
        new KeyOption(new KeySpec(KeyKind.Ecdsa, 521), "ECDSA P-521"),
    ];

    /// <summary>
    /// Picks up standard choices changed in Settings. A key or hash the user
    /// chose on purpose is kept, unless it is no longer allowed.
    /// </summary>
    public void ApplyDefaults()
    {
        var options = BuildKeyOptions().ToList();
        var newKey = options.FirstOrDefault(k => k.Spec == _defaults.DefaultKey) ?? options[0];
        var newHash = HashOptions.FirstOrDefault(h => h.Value == _defaults.DefaultHash) ?? HashOptions[0];
        if (options.SequenceEqual(KeyOptions) && newKey == _standardKey && newHash == _standardHash)
            return;

        var key = SelectedKey is { } chosenKey && chosenKey != _standardKey && options.Contains(chosenKey) ? chosenKey : newKey;
        var hash = SelectedHash is { } chosenHash && chosenHash != _standardHash ? chosenHash : newHash;

        _standardKey = newKey;
        _standardHash = newHash;
        if (!options.SequenceEqual(KeyOptions))
        {
            KeyOptions.Clear();
            foreach (var option in options)
                KeyOptions.Add(option);
        }

        SelectedKey = key;
        SelectedHash = hash;
        OnPropertyChanged(nameof(AdvancedSummary));
    }

    public System.Collections.ObjectModel.ObservableCollection<KeyOption> KeyOptions { get; } = [];

    public IReadOnlyList<HashOption> HashOptions { get; }

    public IReadOnlyList<PurposeOption> PurposeOptions { get; } =
    [
        new(CertificatePurpose.Server, "Website or server"),
        new(CertificatePurpose.Client, "Client (identifies a user or device)"),
        new(CertificatePurpose.ServerAndClient, "Server and client"),
        new(CertificatePurpose.CodeSigning, "Code signing"),
    ];

    // ---- Everyday fields --------------------------------------------------

    [ObservableProperty]
    public partial string CommonName { get; set; } = "";

    /// <summary>Free text: one name per line, or separated by commas or spaces.</summary>
    [ObservableProperty]
    public partial string AlternativeNames { get; set; } = "";

    [ObservableProperty]
    public partial string Organization { get; set; } = "";

    [ObservableProperty]
    public partial string Country { get; set; } = "";

    // ---- Advanced options -------------------------------------------------

    [ObservableProperty, NotifyPropertyChangedFor(nameof(AdvancedSummary))]
    public partial PurposeOption SelectedPurpose { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(AdvancedSummary))]
    public partial KeyOption SelectedKey { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(AdvancedSummary))]
    public partial HashOption SelectedHash { get; set; }

    [ObservableProperty, NotifyPropertyChangedFor(nameof(AdvancedSummary))]
    public partial string Department { get; set; } = "";

    [ObservableProperty, NotifyPropertyChangedFor(nameof(AdvancedSummary))]
    public partial string Locality { get; set; } = "";

    [ObservableProperty, NotifyPropertyChangedFor(nameof(AdvancedSummary))]
    public partial string State { get; set; } = "";

    [ObservableProperty, NotifyPropertyChangedFor(nameof(AdvancedSummary))]
    public partial string Email { get; set; } = "";

    /// <summary>One line under the form saying what, if anything, was changed in Advanced options.</summary>
    public string AdvancedSummary
    {
        get
        {
            var changes = new List<string>();
            if (SelectedPurpose is { } purpose && purpose != PurposeOptions[0]) changes.Add(purpose.Label.ToLowerInvariant());
            if (SelectedKey is { } key && key != _standardKey) changes.Add(key.Label + " key");
            if (SelectedHash is { } hash && hash != _standardHash) changes.Add(hash.Label);
            var extraFields = new[] { Department, Locality, State, Email }.Count(s => !string.IsNullOrWhiteSpace(s));
            if (extraFields > 0) changes.Add(extraFields == 1 ? "1 extra detail" : $"{extraFields} extra details");

            return changes.Count == 0
                ? $"Using the standard options ({_standardKey.Label} key, {_standardHash.Label}). Most people never need to change them."
                : "Advanced options changed: " + string.Join(", ", changes) + ".";
        }
    }

    [RelayCommand]
    private void ResetAdvanced()
    {
        SelectedPurpose = PurposeOptions[0];
        SelectedKey = _standardKey;
        SelectedHash = _standardHash;
        Department = Locality = State = Email = "";
    }

    public void Clear()
    {
        CommonName = AlternativeNames = Organization = Country = "";
        ResetAdvanced();
    }

    public CertificateDetails ToDetails() =>
        new(new SubjectInfo(CommonName)
        {
            Organization = Organization,
            OrganizationalUnit = Department,
            Locality = Locality,
            State = State,
            Country = Country,
            Email = Email,
        })
        {
            AlternativeNames = AlternativeNames.Split(['\r', '\n', ',', ';', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
            Purpose = (SelectedPurpose ?? PurposeOptions[0]).Value,
            Key = (SelectedKey ?? _standardKey).Spec,
            Hash = (SelectedHash ?? _standardHash).Value,
        };
}
