using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Styling;
using SimpleSSLToolkit.App.ViewModels;
using SimpleSSLToolkit.App.Views;
using SimpleSSLToolkit.Core;
using SimpleSSLToolkit.App.Services;

namespace SimpleSSLToolkit.App;

public partial class App : Application
{
    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var services = new ToolkitServices(AppPaths.DataDirectory, System.OperatingSystem.IsWindows() ? new SimpleSSLToolkit.Windows.WindowsCertificateStore() : null)
            {
                SignatureRefusal = CryptoLibrary.SignatureRefusal,
            };
            ApplyTheme(services.Settings.Theme);

            var window = new MainWindow();
            window.DataContext = new MainViewModel(services, new WindowInteraction(window), ApplyTheme);
            desktop.MainWindow = window;
        }

        base.OnFrameworkInitializationCompleted();
    }

    private void ApplyTheme(string theme) =>
        RequestedThemeVariant = theme switch
        {
            "Light" => ThemeVariant.Light,
            "Dark" => ThemeVariant.Dark,
            _ => ThemeVariant.Default,
        };
}
