using System;
using System.Collections.Generic;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using SimpleSSLToolkit.App.Services;

namespace SimpleSSLToolkit.App.ViewModels;

public partial class MainViewModel : ViewModelBase
{
    public MainViewModel(ToolkitServices services, IInteraction interaction, Action<string>? applyTheme = null)
    {
        // Screens that do a job, in the order a newcomer is most likely to need them.
        var convert = new ConvertViewModel(services, interaction, Navigate);
        PageViewModel[] tasks =
        [
            new RequestViewModel(services, interaction, Navigate),
            new PendingViewModel(services, interaction, Navigate),
            new LibraryViewModel(services, interaction, Navigate, async certificate =>
            {
                await convert.LoadFromLibraryAsync(certificate);
                Navigate("screen.convert");
            }),
            convert,
            new PlaceholderViewModel("screen.selfsigned", 5),
            new PlaceholderViewModel("screen.ca", 5),
            new PlaceholderViewModel("screen.winstore", 6),
        ];

        var home = new HomeViewModel(tasks, page => CurrentPage = page);
        Pages = [home, .. tasks, new SettingsViewModel(services, interaction, applyTheme), new HelpViewModel()];
        CurrentPage = home;

        if (services.DefaultsWarnings.Count > 0)
            StartupWarning = "Some values in defaults.json were ignored. " + string.Join(" ", services.DefaultsWarnings);
    }

    public IReadOnlyList<PageViewModel> Pages { get; }

    [ObservableProperty]
    public partial PageViewModel CurrentPage { get; set; }

    /// <summary>Shown across the top of the window when something needs the user's attention at start-up.</summary>
    public string? StartupWarning { get; }

    public bool HasStartupWarning => StartupWarning is not null;

    /// <summary>Opens the screen with the given help ID, e.g. "screen.pending".</summary>
    public void Navigate(string helpId)
    {
        if (Pages.FirstOrDefault(p => p.HelpId == helpId) is { } page)
            CurrentPage = page;
    }

    partial void OnCurrentPageChanged(PageViewModel value) => value?.OnShown();
}
