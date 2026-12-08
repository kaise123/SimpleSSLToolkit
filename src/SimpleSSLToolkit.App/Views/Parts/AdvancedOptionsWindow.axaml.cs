using Avalonia.Controls;
using Avalonia.Interactivity;

namespace SimpleSSLToolkit.App.Views.Parts;

public partial class AdvancedOptionsWindow : Window
{
    public AdvancedOptionsWindow()
    {
        InitializeComponent();
    }

    private void OnDone(object? sender, RoutedEventArgs e) => Close();
}
