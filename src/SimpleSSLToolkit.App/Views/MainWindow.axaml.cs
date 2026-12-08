using Avalonia.Controls;
using SimpleSSLToolkit.App.ViewModels;

namespace SimpleSSLToolkit.App.Views;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();

        // A group heading sits in the list but is not a screen: it cannot be clicked or stepped onto.
        Sidebar.ContainerPrepared += (_, e) =>
        {
            var heading = Sidebar.Items[e.Index] is SidebarHeader;
            e.Container.IsEnabled = !heading;
            if (e.Container is ListBoxItem item)
                item.MinHeight = heading ? 0 : 36;
        };
    }
}
