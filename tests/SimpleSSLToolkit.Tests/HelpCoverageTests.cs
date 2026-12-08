using System.Xml.Linq;
using SimpleSSLToolkit.App.ViewModels;
using SimpleSSLToolkit.Core.Help;

namespace SimpleSSLToolkit.Tests;

/// <summary>
/// Enforces the rule that nothing in the app is undocumented: every screen has a
/// header, every input sits in a Field with an "i" button, and every help ID
/// used anywhere has text behind it.
/// </summary>
public class HelpCoverageTests
{
    private static readonly string[] InputControls =
    [
        "TextBox", "ComboBox", "CheckBox", "RadioButton", "ToggleSwitch", "ToggleButton", "NumericUpDown",
        "Slider", "DatePicker", "TimePicker", "CalendarDatePicker", "AutoCompleteBox",
    ];

    private static readonly HelpCatalog Catalog = HelpCatalog.Default;

    private static string ViewsDirectory
    {
        get
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SimpleSSLToolkit.slnx")))
                dir = dir.Parent;
            Assert.NotNull(dir);
            return Path.Combine(dir.FullName, "src", "SimpleSSLToolkit.App", "Views");
        }
    }

    public static TheoryData<string> ViewFiles()
    {
        var data = new TheoryData<string>();
        foreach (var file in Directory.GetFiles(ViewsDirectory, "*.axaml", SearchOption.AllDirectories))
            data.Add(Path.GetRelativePath(ViewsDirectory, file));
        return data;
    }

    private static XDocument Load(string view) => XDocument.Load(Path.Combine(ViewsDirectory, view));

    private static bool IsLiteral(string value) => !value.StartsWith('{');

    [Fact]
    public void Views_are_found() => Assert.NotEmpty(ViewFiles());

    [Theory]
    [MemberData(nameof(ViewFiles))]
    public void Every_screen_has_a_header(string view)
    {
        // Only whole screens need a header: not the window frame, nor the reusable parts in sub-folders.
        if (view == "MainWindow.axaml" || Path.GetDirectoryName(view) is { Length: > 0 })
            return;

        var headers = Load(view).Descendants().Where(e => e.Name.LocalName == "ScreenHeader").ToList();
        Assert.True(headers.Count == 1, $"{view} needs exactly one ScreenHeader.");
        Assert.False(string.IsNullOrEmpty(headers[0].Attribute("HelpId")?.Value), $"{view}: ScreenHeader has no HelpId.");
    }

    [Theory]
    [MemberData(nameof(ViewFiles))]
    public void Every_input_sits_in_a_field_with_help(string view)
    {
        foreach (var input in Load(view).Descendants().Where(e => InputControls.Contains(e.Name.LocalName)))
        {
            var field = input.Ancestors().FirstOrDefault(a => a.Name.LocalName == "Field");
            Assert.True(field is not null, $"{view}: <{input.Name.LocalName}> is not inside a Field, so it has no \"i\" button.");
            Assert.False(string.IsNullOrEmpty(field.Attribute("HelpId")?.Value), $"{view}: a Field has no HelpId.");
        }
    }

    [Theory]
    [MemberData(nameof(ViewFiles))]
    public void Every_help_id_used_has_text(string view)
    {
        var ids = Load(view).Descendants()
            .Select(e => e.Attribute("HelpId")?.Value)
            .Where(v => v is not null && IsLiteral(v));

        foreach (var id in ids)
            Assert.True(Catalog.Find(id) is not null, $"{view}: help ID \"{id}\" has no entry in help.json.");
    }

    [Fact]
    public void Every_page_in_the_sidebar_is_documented()
    {
        using var environment = new TestEnvironment();
        foreach (var page in environment.Main.Pages)
        {
            var entry = Catalog.Find(page.HelpId);
            Assert.True(entry is not null, $"Page \"{page.HelpId}\" has no entry in help.json.");
            Assert.False(string.IsNullOrWhiteSpace(entry.Summary), $"Page \"{page.HelpId}\" has no summary.");
        }
    }

    [Fact]
    public void Every_entry_is_complete()
    {
        Assert.NotEmpty(Catalog.Entries);
        foreach (var (id, entry) in Catalog.Entries)
        {
            Assert.False(string.IsNullOrWhiteSpace(entry.Title), $"\"{id}\" has no title.");
            Assert.False(string.IsNullOrWhiteSpace(entry.Text), $"\"{id}\" has no text.");

            if (id.StartsWith("screen."))
            {
                Assert.False(string.IsNullOrWhiteSpace(entry.Summary), $"Screen \"{id}\" has no summary.");
                if (id != "screen.home")
                    Assert.False(string.IsNullOrWhiteSpace(entry.Result), $"Screen \"{id}\" does not say what you end up with.");
            }
            else
            {
                // Settings and options must say when to change them and what to pick.
                Assert.False(string.IsNullOrWhiteSpace(entry.When), $"\"{id}\" does not say when to change it.");
                Assert.False(string.IsNullOrWhiteSpace(entry.Recommended), $"\"{id}\" has no recommended value.");
            }
        }
    }
}
