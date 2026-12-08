using System;
using System.Collections.Generic;
using CommunityToolkit.Mvvm.ComponentModel;
using SimpleSSLToolkit.Core.Settings;

namespace SimpleSSLToolkit.App.ViewModels;

public partial class MainViewModel : ViewModelBase
{
    public MainViewModel(SettingsStore? store = null, AppSettings? settings = null, Action<string>? applyTheme = null)
    {
        // Screens that do a job, in the order a newcomer is most likely to need them.
        PageViewModel[] tasks =
        [
            new PlaceholderViewModel("screen.request", 3),
            new PlaceholderViewModel("screen.pending", 3),
            new PlaceholderViewModel("screen.library", 3),
            new PlaceholderViewModel("screen.convert", 4),
            new PlaceholderViewModel("screen.selfsigned", 5),
            new PlaceholderViewModel("screen.ca", 5),
            new PlaceholderViewModel("screen.winstore", 6),
        ];

        var home = new HomeViewModel(tasks, page => CurrentPage = page);
        Pages = [home, .. tasks, new SettingsViewModel(store, settings, applyTheme), new HelpViewModel()];
        CurrentPage = home;
    }

    public IReadOnlyList<PageViewModel> Pages { get; }

    [ObservableProperty]
    public partial PageViewModel CurrentPage { get; set; }
}
