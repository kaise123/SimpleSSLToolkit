using System.Text.Json;
using System.Text.Json.Serialization;
using SimpleSSLToolkit.Core.Defaults;
using SimpleSSLToolkit.Core.Help;
using SimpleSSLToolkit.Core.Settings;

namespace SimpleSSLToolkit.Core;

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    ReadCommentHandling = JsonCommentHandling.Skip,
    AllowTrailingCommas = true,
    WriteIndented = true)]
[JsonSerializable(typeof(Dictionary<string, HelpEntry>))]
[JsonSerializable(typeof(AppSettings))]
[JsonSerializable(typeof(SimpleSSLToolkit.Core.Checker.ServerListFile))]
[JsonSerializable(typeof(CryptoDefaults))]
[JsonSerializable(typeof(SimpleSSLToolkit.Core.Platform.SystemKeyReference))]
internal sealed partial class CoreJsonContext : JsonSerializerContext;
