using Avalonia;
using System;

namespace SimpleSSLToolkit.App;

sealed class Program
{
    // Initialization code. Don't use any Avalonia, third-party APIs or any
    // SynchronizationContext-reliant code before AppMain is called: things aren't initialized
    // yet and stuff might break.
    [STAThread]
    public static int Main(string[] args)
    {
        // A replacement key format library must carry its publisher's signature.
        if (OperatingSystem.IsWindows())
            SimpleSSLToolkit.Core.CryptoLibrary.SignatureRefusal = SimpleSSLToolkit.Windows.PublisherSignature.BouncyCastleRefusal;

        // "--selftest <folder> <version>": try out a downloaded library in a process of its own,
        // so a bad one cannot affect the running toolkit. No window is shown.
        if (args is ["--selftest", var folder, var version])
        {
            var lines = SimpleSSLToolkit.Core.SelfTests.RunAgainst(folder, version);
            foreach (var line in lines)
                Console.Out.WriteLine(line);
            Console.Out.Flush();
            return lines[0] == "PASS" ? 0 : 1;
        }

        return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    // Avalonia configuration, don't remove; also used by visual designer.
    public static AppBuilder BuildAvaloniaApp()
        => AppBuilder.Configure<App>()
            .UsePlatformDetect()
#if DEBUG
            .WithDeveloperTools()
#endif
            .WithInterFont()
            .LogToTrace();
}
