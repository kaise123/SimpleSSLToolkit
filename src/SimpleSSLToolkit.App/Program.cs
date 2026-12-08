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

        // "check", "watch", "help": the server check without the window, for scripts and scheduled tasks.
        if (SimpleSSLToolkit.Core.Checker.CommandLine.Handles(args))
        {
            UseParentConsole();
            var data = SimpleSSLToolkit.Core.AppPaths.DataDirectory;
            var services = new SimpleSSLToolkit.Core.Checker.CommandLineServices
            {
                Version = typeof(Program).Assembly.GetName().Version ?? new Version(0, 0, 0),
                Servers = new SimpleSSLToolkit.Core.Checker.ServerList(data),
                OwnRoots = () => Services.ToolkitServices.OwnRoots(new SimpleSSLToolkit.Core.Library.LibraryStore(data)),
            };
            var code = SimpleSSLToolkit.Core.Checker.CommandLine.RunAsync(args, Console.Out, Console.Error, services).GetAwaiter().GetResult();
            Console.Out.Flush();
            Console.Error.Flush();
            return code;
        }

        return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern bool AttachConsole(int processId);

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern IntPtr GetStdHandle(int which);

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern int GetFileType(IntPtr handle);

    /// <summary>
    /// On Windows a window program starts with nowhere to print. When its output has not been sent
    /// to a file or another program, borrow the console it was started from.
    /// </summary>
    private static void UseParentConsole()
    {
        if (!OperatingSystem.IsWindows())
            return;

        static bool Missing(int which) => GetStdHandle(which) is var handle && (handle == IntPtr.Zero || handle == new IntPtr(-1) || GetFileType(handle) == 0);
        var (noOutput, noErrors) = (Missing(-11), Missing(-12));
        if ((!noOutput && !noErrors) || !AttachConsole(-1))
            return;

        var encoding = new System.Text.UTF8Encoding(false);
        if (noOutput)
            Console.SetOut(new System.IO.StreamWriter(Console.OpenStandardOutput(), encoding) { AutoFlush = true });
        if (noErrors)
            Console.SetError(new System.IO.StreamWriter(Console.OpenStandardError(), encoding) { AutoFlush = true });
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
