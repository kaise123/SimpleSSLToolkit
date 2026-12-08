using System.Text.Json;

namespace SimpleSSLToolkit.Core.Help;

/// <summary>
/// One piece of in-app documentation: a screen, a setting or a term.
/// </summary>
/// <param name="Title">Short name shown as the heading.</param>
/// <param name="Text">What it is and what it does.</param>
/// <param name="Summary">One line for menus and tiles (screens only).</param>
/// <param name="When">When you would change it (settings and options).</param>
/// <param name="Recommended">The value to pick if unsure (settings and options).</param>
/// <param name="Result">What you end up with (screens only).</param>
public sealed record HelpEntry(
    string Title,
    string Text,
    string? Summary = null,
    string? When = null,
    string? Recommended = null,
    string? Result = null);

/// <summary>
/// All in-app help text, keyed by ID. The text lives in help.json so it can be
/// reviewed in one place; the UI looks entries up by ID.
/// </summary>
public sealed class HelpCatalog
{
    private const string ResourceName = "SimpleSSLToolkit.Core.Help.help.json";

    private static readonly Lazy<HelpCatalog> DefaultCatalog = new(LoadEmbedded);

    public static HelpCatalog Default => DefaultCatalog.Value;

    public IReadOnlyDictionary<string, HelpEntry> Entries { get; }

    public HelpCatalog(IReadOnlyDictionary<string, HelpEntry> entries) => Entries = entries;

    public HelpEntry? Find(string? id) =>
        id is not null && Entries.TryGetValue(id, out var entry) ? entry : null;

    /// <summary>Returns the entry, or a visible stand-in so a gap is obvious on screen.</summary>
    public HelpEntry Get(string id) =>
        Find(id) ?? new HelpEntry(id, "No help has been written for this item yet.");

    public static HelpCatalog Parse(Stream json)
    {
        var entries = JsonSerializer.Deserialize(json, CoreJsonContext.Default.DictionaryStringHelpEntry)
                      ?? throw new InvalidDataException("The help file is empty.");
        return new HelpCatalog(entries);
    }

    private static HelpCatalog LoadEmbedded()
    {
        using var stream = typeof(HelpCatalog).Assembly.GetManifestResourceStream(ResourceName)
                           ?? throw new InvalidOperationException($"Embedded resource {ResourceName} is missing.");
        return Parse(stream);
    }
}
