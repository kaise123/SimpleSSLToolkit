using System;
using System.Collections.Generic;
using System.Linq;
using CommunityToolkit.Mvvm.ComponentModel;
using SimpleSSLToolkit.App.Services;

namespace SimpleSSLToolkit.App.ViewModels;

/// <summary>Screens that belong together, under one heading in the sidebar and on the start screen.</summary>
public sealed record TaskGroup(string Title, IReadOnlyList<PageViewModel> Pages);

/// <summary>A heading in the sidebar. It cannot be selected.</summary>
public sealed record SidebarHeader(string Title);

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

        var checker = new CheckerViewModel(services, interaction, async (name, content) =>
        {
            await convert.LoadAsync(name, content);
            Navigate("screen.convert");
        });
        void IsItInUse(SimpleSSLToolkit.Core.Library.StoredCertificate certificate)
        {
            Navigate("screen.checker");
            checker.Expect(certificate);
        }

        var watch = new WatchViewModel(services, openInChecker: target =>
        {
            Navigate("screen.checker");
            checker.Prefill(target);
        });

        // Screens that do a job, grouped by what the job is, in the order a newcomer is most likely to need them.
        TaskGroup[] groups =
        [
            new("Create",
            [
                new RequestViewModel(services, interaction, Navigate),
                new PendingViewModel(services, interaction, Navigate),
                new SelfSignedViewModel(services, interaction, Navigate, Export),
                new AuthorityViewModel(services, interaction, Navigate, Export),
            ]),
            new("Convert and store",
            [
                new LibraryViewModel(services, interaction, Navigate, Export, services.SystemStore is null ? null : Install, checkServer: IsItInUse),
                convert,
                // Only where there is a Windows store to work with: on Linux the screen is left out.
                .. services.SystemStore is null ? (PageViewModel[])[] : [winStore],
            ]),
            new("Check", [checker, watch]),
        ];

        PageViewModel[] tasks = [.. groups.SelectMany(g => g.Pages)];
        PageViewModel[] toolkit = [new SettingsViewModel(services, interaction, applyTheme), new HelpViewModel()];
        var home = new HomeViewModel(tasks, page => CurrentPage = page, groups);
        Pages = [home, .. tasks, .. toolkit];
        SidebarItems =
        [
            home,
            .. groups.SelectMany(g => (object[])[new SidebarHeader(g.Title), .. g.Pages]),
            new SidebarHeader("Toolkit"),
            .. toolkit,
        ];
        CurrentPage = home;

        VersionText = $"Version {services.AppVersion.ToString(3)}";

        if (services.DefaultsWarnings.Count > 0)
            StartupWarning = "Some values in defaults.json were ignored. " + string.Join(" ", services.DefaultsWarnings);
    }

    public IReadOnlyList<PageViewModel> Pages { get; }

    /// <summary>What the sidebar lists: the pages, with a heading above each group.</summary>
    public IReadOnlyList<object> SidebarItems { get; }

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
