using SimpleSSLToolkit.App.ViewModels;
using SimpleSSLToolkit.Core;
using SimpleSSLToolkit.Core.Settings;

namespace SimpleSSLToolkit.Tests;

public sealed class FoundationTests : IDisposable
{
    private readonly string _temp = Directory.CreateTempSubdirectory("sslkit-tests-").FullName;

    public void Dispose() => Directory.Delete(_temp, recursive: true);

    [Fact]
    public void Data_folder_sits_beside_the_program_when_writable()
    {
        var result = AppPaths.ResolveDataDirectory(_temp, Path.Combine(_temp, "fallback"));

        Assert.Equal(Path.Combine(_temp, "Data"), result);
        Assert.True(Directory.Exists(result));
        Assert.Empty(Directory.GetFiles(result));
    }

    [Fact]
    public void Data_folder_falls_back_when_program_location_is_unusable()
    {
        // A file where the program folder should be makes "Data" impossible to create.
        var blocked = Path.Combine(_temp, "blocked");
        File.WriteAllText(blocked, "");
        var fallbackRoot = Path.Combine(_temp, "fallback");

        var result = AppPaths.ResolveDataDirectory(blocked, fallbackRoot);

        Assert.Equal(Path.Combine(fallbackRoot, "SimpleSSLToolkit"), result);
        Assert.True(Directory.Exists(result));
    }

    [Fact]
    public void Settings_round_trip()
    {
        var store = new SettingsStore(_temp);
        store.Save(new AppSettings { Theme = "Dark" });

        Assert.Equal("Dark", store.Load().Theme);
    }

    [Fact]
    public void Missing_or_damaged_settings_give_defaults()
    {
        var store = new SettingsStore(_temp);
        Assert.Equal("System", store.Load().Theme);

        File.WriteAllText(Path.Combine(_temp, "settings.json"), "{ not json");
        Assert.Equal("System", store.Load().Theme);
    }

    [Fact]
    public void Changing_theme_applies_and_saves_it()
    {
        using var environment = new TestEnvironment();
        string? applied = null;
        var vm = new SettingsViewModel(environment.Services, environment.Interaction, t => applied = t);

        vm.SelectedTheme = vm.Themes.Single(t => t.Value == "Dark");

        Assert.Equal("Dark", applied);
        Assert.Equal("Dark", new SettingsStore(environment.DataDirectory).Load().Theme);
        Assert.Equal(environment.DataDirectory, vm.DataFolder);
    }

    [Fact]
    public void Help_search_filters_and_reports_no_matches()
    {
        var vm = new HelpViewModel();
        var total = vm.Results.Count;

        vm.Search = "csr";
        Assert.InRange(vm.Results.Count, 1, total - 1);
        Assert.False(vm.HasNoResults);

        vm.Search = "zzzz-no-such-word";
        Assert.Empty(vm.Results);
        Assert.True(vm.HasNoResults);

        vm.Search = "";
        Assert.Equal(total, vm.Results.Count);
    }

    [Fact]
    public void Home_tile_navigates_to_its_screen()
    {
        using var environment = new TestEnvironment();
        var main = environment.Main;
        var home = Assert.IsType<HomeViewModel>(main.CurrentPage);

        home.OpenCommand.Execute(home.Tasks[3]);

        Assert.Same(home.Tasks[3], main.CurrentPage);
    }
}
