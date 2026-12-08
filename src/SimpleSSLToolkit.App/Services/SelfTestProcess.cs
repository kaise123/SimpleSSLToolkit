using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace SimpleSSLToolkit.App.Services;

/// <summary>
/// Tries out a downloaded key format library by starting a second copy of the
/// toolkit with "--selftest". The running toolkit has already loaded its own
/// copy and cannot load another, and a faulty library should not be able to
/// disturb it.
/// </summary>
public static class SelfTestProcess
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(90);

    /// <returns>What failed, or null when every test passed.</returns>
    public static async Task<string?> RunAsync(string folder, Version version)
    {
        if (Environment.ProcessPath is not { } program)
            return "The toolkit could not find its own program file to run the tests.";

        try
        {
            using var process = new Process
            {
                StartInfo = new ProcessStartInfo(program)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    ArgumentList = { "--selftest", folder, version.ToString() },
                },
            };
            process.Start();

            using var timeout = new CancellationTokenSource(Limit);
            string output;
            try
            {
                output = await process.StandardOutput.ReadToEndAsync(timeout.Token);
                await process.WaitForExitAsync(timeout.Token);
            }
            catch (OperationCanceledException)
            {
                process.Kill(entireProcessTree: true);
                return "The tests did not finish in time.";
            }

            var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (process.ExitCode == 0 && lines.FirstOrDefault() == "PASS")
                return null;

            var reasons = string.Join(" ", lines.Skip(1));
            return reasons.Length > 0 ? reasons : $"The test run stopped unexpectedly (code {process.ExitCode}).";
        }
        catch (Exception e) when (e is Win32Exception or IOException or InvalidOperationException)
        {
            return $"The tests could not be started: {e.Message}";
        }
    }
}
