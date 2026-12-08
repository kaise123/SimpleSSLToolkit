using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using SimpleSSLToolkit.Core;
using SimpleSSLToolkit.Core.Help;
using SimpleSSLToolkit.Core.Settings;

namespace SimpleSSLToolkit.App.ViewModels;

/// <summary>The task picker shown on start.</summary>
public partial class HomeViewModel(IReadOnlyList<PageViewModel> tasks, Action<PageViewModel> navigate)
    : PageViewModel("screen.home")
{
    public IReadOnlyList<PageViewModel> Tasks { get; } = tasks;

    [RelayCommand]
    private void Open(PageViewModel page) => navigate(page);
}

/// <summary>Stands in for a screen that a later milestone builds.</summary>
public class PlaceholderViewModel(string helpId, int milestone) : PageViewModel(helpId)
{
    public string Notice { get; } = $"This screen is not built yet. It arrives in milestone {milestone} of the plan.";
}

public sealed record ThemeOption(string Value, string Label);

public partial class SettingsViewModel : PageViewModel
{
    private readonly SettingsStore? _store;
    private readonly AppSettings _settings;
    private readonly Action<string>? _applyTheme;

    public SettingsViewModel(SettingsStore? store = null, AppSettings? settings = null, Action<string>? applyTheme = null)
        : base("screen.settings")
    {
        _store = store;
        _settings = settings ?? new AppSettings();
        _applyTheme = applyTheme;
        SelectedTheme = Themes.FirstOrDefault(t => t.Value == _settings.Theme) ?? Themes[0];
    }

    public IReadOnlyList<ThemeOption> Themes { get; } =
    [
        new("System", "Follow Windows"),
        new("Light", "Light"),
        new("Dark", "Dark"),
    ];

    [ObservableProperty]
    public partial ThemeOption SelectedTheme { get; set; }

    public string DataFolder => AppPaths.DataDirectory;

    partial void OnSelectedThemeChanged(ThemeOption value)
    {
        if (value is null || value.Value == _settings.Theme)
            return;
        _settings.Theme = value.Value;
        _applyTheme?.Invoke(value.Value);
        _store?.Save(_settings);
    }

    [RelayCommand]
    private void OpenDataFolder() =>
        Process.Start(new ProcessStartInfo(DataFolder) { UseShellExecute = true });
}

public sealed record HelpTopic(string Id, HelpEntry Entry);

public partial class HelpViewModel : PageViewModel
{
    private readonly List<HelpTopic> _all;

    public HelpViewModel() : base("screen.help")
    {
        _all = HelpCatalog.Default.Entries
            .Select(p => new HelpTopic(p.Key, p.Value))
            .OrderBy(t => t.Entry.Title, StringComparer.CurrentCultureIgnoreCase)
            .ToList();
        Results = new ObservableCollection<HelpTopic>(_all);
    }

    public ObservableCollection<HelpTopic> Results { get; }

    [ObservableProperty]
    public partial string Search { get; set; } = "";

    [ObservableProperty]
    public partial bool HasNoResults { get; set; }

    partial void OnSearchChanged(string value)
    {
        var term = value.Trim();
        Results.Clear();
        foreach (var topic in _all.Where(t => Matches(t.Entry, term)))
            Results.Add(topic);
        HasNoResults = Results.Count == 0;
    }

    private static bool Matches(HelpEntry e, string term) =>
        term.Length == 0 ||
        new[] { e.Title, e.Text, e.Summary, e.When, e.Recommended, e.Result }
            .Any(s => s?.Contains(term, StringComparison.CurrentCultureIgnoreCase) == true);
}
