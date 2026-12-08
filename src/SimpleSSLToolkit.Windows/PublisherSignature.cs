using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace SimpleSSLToolkit.Windows;

/// <summary>
/// Checks the publisher's digital signature on a program file, the same check
/// Windows makes before it runs a download.
/// </summary>
[SupportedOSPlatform("windows")]
public static class PublisherSignature
{
    /// <summary>The name on the certificate the official BouncyCastle builds are signed with.</summary>
    public const string BouncyCastlePublisher = "Legion of the Bouncy Castle Inc.";

    /// <summary>Why the file may not be used as the BouncyCastle library, or null when its signature is good.</summary>
    public static string? BouncyCastleRefusal(string path) => Refusal(path, BouncyCastlePublisher);

    /// <summary>
    /// Null when the file carries a valid signature, unaltered since signing,
    /// from a publisher of exactly this name that Windows trusts.
    /// </summary>
    public static string? Refusal(string path, string expectedPublisher)
    {
        int result;
        try
        {
            result = Verify(path);
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException or IOException)
        {
            return "Windows could not check its signature.";
        }

        if (result != 0)
        {
            return result switch
            {
                unchecked((int)0x800B0100) => "It has no publisher's signature.",
                unchecked((int)0x80096010) => "It has been altered since its publisher signed it.",
                unchecked((int)0x800B0101) => "The certificate it was signed with had expired.",
                unchecked((int)0x800B010C) => "The certificate it was signed with has been revoked.",
                unchecked((int)0x800B0109) or unchecked((int)0x800B010A) => "It is signed, but not by a publisher Windows trusts.",
                _ => $"Its signature is not valid (Windows code 0x{result:X8}).",
            };
        }

        try
        {
#pragma warning disable SYSLIB0057 // There is no newer way to read the signer of a signed program file.
            using var signer = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            var name = signer.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
            return string.Equals(name, expectedPublisher, StringComparison.Ordinal)
                ? null
                : $"It is signed by \"{name}\", not by {expectedPublisher}.";
        }
        catch (CryptographicException)
        {
            return "Its signer could not be read.";
        }
    }

    // ---- WinVerifyTrust -----------------------------------------------------

    private static readonly Guid GenericVerify = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private const uint UiNone = 2;
    private const uint RevokeNone = 0;
    private const uint ChoiceFile = 1;
    private const uint StateVerify = 1;
    private const uint StateClose = 2;
    private const uint CacheOnlyUrlRetrieval = 0x1000; // Never go online: the check must work, and not hang, without internet.

    private static int Verify(string path)
    {
        var file = new FileInfoNative
        {
            Size = (uint)Marshal.SizeOf<FileInfoNative>(),
            FilePath = path,
        };
        var filePointer = Marshal.AllocHGlobal(Marshal.SizeOf<FileInfoNative>());
        try
        {
            Marshal.StructureToPtr(file, filePointer, false);
            var data = new TrustData
            {
                Size = (uint)Marshal.SizeOf<TrustData>(),
                UiChoice = UiNone,
                RevocationChecks = RevokeNone,
                UnionChoice = ChoiceFile,
                File = filePointer,
                StateAction = StateVerify,
                ProviderFlags = CacheOnlyUrlRetrieval,
            };

            var action = GenericVerify;
            var result = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            data.StateAction = StateClose;
            WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            return result;
        }
        finally
        {
            Marshal.DestroyStructure<FileInfoNative>(filePointer);
            Marshal.FreeHGlobal(filePointer);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FileInfoNative
    {
        public uint Size;
        [MarshalAs(UnmanagedType.LPWStr)] public string FilePath;
        public IntPtr FileHandle;
        public IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr File;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProviderFlags;
        public uint UiContext;
        public IntPtr SignatureSettings;
    }
}
