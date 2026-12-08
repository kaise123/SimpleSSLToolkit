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
        async System.Threading.Tasks.Task Export(SimpleSSLToolkit.Core.Library.StoredCertificate certificate)
        {
            await convert.LoadFromLibraryAsync(certificate);
            Navigate("screen.convert");
        }

        var winStore = new WinStoreViewModel(services);
        void Install(SimpleSSLToolkit.Core.Library.StoredCertificate certificate)
        {
            Navigate("screen.winstore");
            winStore.Prepare(certificate);
        }

        PageViewModel[] tasks =
        [
            new RequestViewModel(services, interaction, Navigate),
            new PendingViewModel(services, interaction, Navigate),
            new LibraryViewModel(services, interaction, Navigate, Export, services.SystemStore is null ? null : Install),
            convert,
            new SelfSignedViewModel(services, interaction, Navigate, Export),
            new AuthorityViewModel(services, interaction, Navigate, Export),
            new CheckerViewModel(services, interaction, async (name, content) =>
            {
                await convert.LoadAsync(name, content);
                Navigate("screen.convert");
            }),
            // Only where there is a Windows store to work with: on Linux the screen is left out.
            .. services.SystemStore is null ? (PageViewModel[])[] : [winStore],
        ];

        var home = new HomeViewModel(tasks, page => CurrentPage = page);
        Pages = [home, .. tasks, new SettingsViewModel(services, interaction, applyTheme), new HelpViewModel()];
        CurrentPage = home;

        VersionText = $"Version {services.AppVersion.ToString(3)}";

        if (services.DefaultsWarnings.Count > 0)
            StartupWarning = "Some values in defaults.json were ignored. " + string.Join(" ", services.DefaultsWarnings);
    }

    public IReadOnlyList<PageViewModel> Pages { get; }

    /// <summary>Shown small at the foot of the sidebar.</summary>
    public string VersionText { get; }

    /// <summary>Who made the toolkit. The one place to change the credit line.</summary>
    public string CreditText => "Made by kaise123";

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
