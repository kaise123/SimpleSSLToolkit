namespace SimpleSSLToolkit.Core.Checker;

public enum CipherStrength
{
    /// <summary>No real protection: no encryption, no server identity, or deliberately weakened.</summary>
    Insecure,

    /// <summary>Broken or too small to rely on: RC4, DES, 3DES, IDEA, MD5.</summary>
    Weak,

    /// <summary>Still sound but an older design (CBC mode).</summary>
    Dated,

    /// <summary>Modern authenticated encryption.</summary>
    Strong,
}

/// <summary>One cipher suite: the standard name and what can be said about it from that name.</summary>
public sealed record CipherSuite(ushort Id, string Name)
{
    /// <summary>TLS 1.3 suites name only the encryption; they always give forward secrecy.</summary>
    public bool IsTls13 => !Name.Contains("_WITH_", StringComparison.Ordinal);

    public bool ForwardSecrecy => IsTls13 || Name.StartsWith("TLS_ECDHE_", StringComparison.Ordinal) || Name.StartsWith("TLS_DHE_", StringComparison.Ordinal);

    public bool UsesDhe => Name.StartsWith("TLS_DHE_", StringComparison.Ordinal) || Name.StartsWith("TLS_DH_anon_", StringComparison.Ordinal);

    public bool UsesEcdhe => Name.StartsWith("TLS_ECDHE_", StringComparison.Ordinal) || Name.StartsWith("TLS_ECDH_anon_", StringComparison.Ordinal);

    public CipherStrength Strength =>
        Name.Contains("_anon_", StringComparison.Ordinal) || Name.Contains("_NULL_", StringComparison.Ordinal) || Name.Contains("EXPORT", StringComparison.Ordinal)
            ? CipherStrength.Insecure
            : Name.Contains("RC4", StringComparison.Ordinal) || Name.Contains("DES", StringComparison.Ordinal) || Name.Contains("IDEA", StringComparison.Ordinal)
              || Name.Contains("RC2", StringComparison.Ordinal) || Name.EndsWith("_MD5", StringComparison.Ordinal)
                ? CipherStrength.Weak
                : Name.Contains("GCM", StringComparison.Ordinal) || Name.Contains("CCM", StringComparison.Ordinal) || Name.Contains("CHACHA20", StringComparison.Ordinal)
                    ? CipherStrength.Strong
                    : CipherStrength.Dated;

    public string StrengthText => Strength switch
    {
        CipherStrength.Insecure => "insecure",
        CipherStrength.Weak => "weak",
        CipherStrength.Dated => "older design",
        _ => "strong",
    };
}

/// <summary>The cipher suites the checker knows how to ask a server about.</summary>
public static class CipherSuites
{
    public static IReadOnlyList<CipherSuite> All { get; } =
    [
        // TLS 1.3
        new(0x1301, "TLS_AES_128_GCM_SHA256"), new(0x1302, "TLS_AES_256_GCM_SHA384"), new(0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
        new(0x1304, "TLS_AES_128_CCM_SHA256"), new(0x1305, "TLS_AES_128_CCM_8_SHA256"),

        // ECDHE
        new(0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"), new(0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
        new(0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"), new(0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
        new(0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"), new(0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
        new(0xC0AC, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM"), new(0xC0AD, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM"),
        new(0xC0AE, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8"), new(0xC0AF, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8"),
        new(0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"), new(0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"),
        new(0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"), new(0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
        new(0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"), new(0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
        new(0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"), new(0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
        new(0xC076, "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256"), new(0xC077, "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384"),
        new(0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"), new(0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
        new(0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"), new(0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
        new(0xC006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA"), new(0xC010, "TLS_ECDHE_RSA_WITH_NULL_SHA"),

        // DHE
        new(0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"), new(0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
        new(0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
        new(0xC09E, "TLS_DHE_RSA_WITH_AES_128_CCM"), new(0xC09F, "TLS_DHE_RSA_WITH_AES_256_CCM"),
        new(0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"), new(0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"),
        new(0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"), new(0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
        new(0x0045, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA"), new(0x0088, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA"),
        new(0x009A, "TLS_DHE_RSA_WITH_SEED_CBC_SHA"),
        new(0x00A2, "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256"), new(0x00A3, "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384"),
        new(0x0040, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256"), new(0x006A, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256"),
        new(0x0032, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA"), new(0x0038, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA"),
        new(0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"), new(0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA"),
        new(0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA"), new(0x0012, "TLS_DHE_DSS_WITH_DES_CBC_SHA"),
        new(0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"), new(0x0011, "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA"),

        // RSA key exchange (no forward secrecy)
        new(0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"), new(0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
        new(0xC09C, "TLS_RSA_WITH_AES_128_CCM"), new(0xC09D, "TLS_RSA_WITH_AES_256_CCM"),
        new(0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256"), new(0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
        new(0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"), new(0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
        new(0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA"), new(0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA"),
        new(0x00BA, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256"), new(0x00C0, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256"),
        new(0x0096, "TLS_RSA_WITH_SEED_CBC_SHA"), new(0x0007, "TLS_RSA_WITH_IDEA_CBC_SHA"),
        new(0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"), new(0x0009, "TLS_RSA_WITH_DES_CBC_SHA"),
        new(0x0005, "TLS_RSA_WITH_RC4_128_SHA"), new(0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
        new(0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"), new(0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"),
        new(0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"),
        new(0x0001, "TLS_RSA_WITH_NULL_MD5"), new(0x0002, "TLS_RSA_WITH_NULL_SHA"), new(0x003B, "TLS_RSA_WITH_NULL_SHA256"),

        // Fixed ECDH (no forward secrecy)
        new(0xC004, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA"), new(0xC005, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA"),
        new(0xC00E, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA"), new(0xC00F, "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA"),
        new(0xC003, "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA"), new(0xC00D, "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA"),
        new(0xC002, "TLS_ECDH_ECDSA_WITH_RC4_128_SHA"), new(0xC00C, "TLS_ECDH_RSA_WITH_RC4_128_SHA"),

        // Anonymous: the server proves nothing about who it is
        new(0x00A6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256"), new(0x00A7, "TLS_DH_anon_WITH_AES_256_GCM_SHA384"),
        new(0x006C, "TLS_DH_anon_WITH_AES_128_CBC_SHA256"), new(0x006D, "TLS_DH_anon_WITH_AES_256_CBC_SHA256"),
        new(0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA"), new(0x003A, "TLS_DH_anon_WITH_AES_256_CBC_SHA"),
        new(0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA"), new(0x001A, "TLS_DH_anon_WITH_DES_CBC_SHA"),
        new(0x0018, "TLS_DH_anon_WITH_RC4_128_MD5"), new(0x0017, "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5"),
        new(0x0019, "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA"),
        new(0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"), new(0xC019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA"),
        new(0xC017, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA"), new(0xC016, "TLS_ECDH_anon_WITH_RC4_128_SHA"),
        new(0xC015, "TLS_ECDH_anon_WITH_NULL_SHA"),
    ];

    private static readonly Dictionary<ushort, CipherSuite> ById = All.ToDictionary(c => c.Id);

    public static IReadOnlyList<CipherSuite> Tls13 { get; } = [.. All.Where(c => c.IsTls13)];

    /// <summary>Everything that can be offered to TLS 1.2 and older.</summary>
    public static IReadOnlyList<CipherSuite> Older { get; } = [.. All.Where(c => !c.IsTls13)];

    public static CipherSuite Get(ushort id) => ById.TryGetValue(id, out var suite) ? suite : new CipherSuite(id, $"Unknown suite 0x{id:X4}");
}