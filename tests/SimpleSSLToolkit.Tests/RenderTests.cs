using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Threading;
using Avalonia.VisualTree;
using SimpleSSLToolkit.App.ViewModels;
using SimpleSSLToolkit.App.Views;
using SimpleSSLToolkit.App.Views.Parts;


namespace SimpleSSLToolkit.Tests;

public static class HeadlessApp
{
    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<SimpleSSLToolkit.App.App>().UseHeadless(new AvaloniaHeadlessPlatformOptions());
}

/// <summary>
/// Builds the real window without a screen and lays every page out, so a
/// mistake in a layout file is caught by the tests rather than by a user.
/// </summary>
public class RenderTests
{
    private static readonly HeadlessUnitTestSession Session = HeadlessUnitTestSession.StartNew(typeof(HeadlessApp));

    private static Task OnUiThread(Action action) => Session.Dispatch(action, CancellationToken.None);

    /// <summary>
    /// Runs an asynchronous test on the UI thread and stays there until it has
    /// finished. Handing the session a function that returns a task would only
    /// wait for the first "await": everything after it would run unchecked.
    /// </summary>
    private static Task OnUiThread(Func<Task> action) => Session.Dispatch(() =>
    {
        var task = action();
        while (!task.IsCompleted)
        {
            Dispatcher.UIThread.RunJobs();
            Thread.Sleep(5);
        }

        task.GetAwaiter().GetResult();
    }, CancellationToken.None);

    private static UserControl Shown(Window window, PageViewModel page)
    {
        Dispatcher.UIThread.RunJobs();
        var view = window.GetVisualDescendants().OfType<UserControl>().FirstOrDefault(v => ReferenceEquals(v.DataContext, page));
        Assert.True(view is not null, $"No view was shown for {page.HelpId}.");
        Assert.True(view.Bounds.Width > 0 && view.Bounds.Height > 0, $"The view for {page.HelpId} has no size.");
        Assert.DoesNotContain(window.GetVisualDescendants().OfType<TextBlock>(), t => t.Text?.StartsWith("Not Found:") == true);
        return view;
    }

    private static IEnumerable<string> VisibleText(Visual root) =>
        root.GetVisualDescendants().OfType<TextBlock>().Where(t => t.IsEffectivelyVisible && !string.IsNullOrEmpty(t.Text)).Select(t => t.Text!);

    [Fact]
    public Task Every_page_lays_out_in_the_real_window() => OnUiThread(() =>
    {
        using var environment = new TestEnvironment();
        var window = new MainWindow { DataContext = environment.Main, Width = 1100, Height = 800 };
        window.Show();

        foreach (var page in environment.Main.Pages)
        {
            environment.Main.CurrentPage = page;
            var view = Shown(window, page);
            Assert.Contains(page.Title, VisibleText(view));
        }

        window.Close();
    });

    [Fact]
    public Task Authority_screen_shows_each_step() => OnUiThread(async () =>
    {
        using var environment = new TestEnvironment();
        var window = new MainWindow { DataContext = environment.Main, Width = 1100, Height = 800 };
        window.Show();
        var page = environment.Open<AuthorityViewModel>();

        Assert.Contains(VisibleText(Shown(window, page)), t => t.StartsWith("You do not have an authority yet"));

        page.StartCreateCommand.Execute(null);
        Assert.Contains("New authority", VisibleText(Shown(window, page)));

        page.AuthorityForm.CommonName = "Render Test CA";
        await page.CreateAuthorityCommand.ExecuteAsync(null);
        Assert.Contains("Authority Render Test CA created", VisibleText(Shown(window, page)));

        page.BackCommand.Execute(null);
        Assert.Contains("Your authorities", VisibleText(Shown(window, page)));

        page.StartIssueCommand.Execute(null);
        Assert.Contains("Signing with: Render Test CA", VisibleText(Shown(window, page)));

        page.StartSignCommand.Execute(null);
        Assert.Contains("Sign a request (CSR)", VisibleText(Shown(window, page)));

        window.Close();
    });

    [Fact]
    public Task Advanced_options_window_opens() => OnUiThread(() =>
    {
        using var environment = new TestEnvironment();
        var window = new AdvancedOptionsWindow { DataContext = environment.Page<RequestViewModel>().Form };
        window.Show();
        Dispatcher.UIThread.RunJobs();

        Assert.Equal(3, window.GetVisualDescendants().OfType<ComboBox>().Count());
        window.Close();
    });
}
