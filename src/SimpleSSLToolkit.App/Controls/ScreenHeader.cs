using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using SimpleSSLToolkit.Core.Help;

namespace SimpleSSLToolkit.App.Controls;

/// <summary>
/// The heading at the top of every screen: its name, what it is for, and what
/// you end up with. The text comes from the help file via HelpId.
/// </summary>
public class ScreenHeader : StackPanel
{
    public static readonly StyledProperty<string?> HelpIdProperty =
        AvaloniaProperty.Register<ScreenHeader, string?>(nameof(HelpId));

    public ScreenHeader()
    {
        Spacing = 8;
        Margin = new Thickness(0, 0, 0, 24);
        MaxWidth = 760;
        HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Left;
    }

    public string? HelpId
    {
        get => GetValue(HelpIdProperty);
        set => SetValue(HelpIdProperty, value);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property != HelpIdProperty)
            return;

        Children.Clear();
        if (HelpId is not { Length: > 0 } id)
            return;

        var entry = HelpCatalog.Default.Get(id);
        Children.Add(new TextBlock { Text = entry.Title, FontSize = 28, FontWeight = FontWeight.SemiBold });
        Children.Add(new TextBlock { Text = entry.Text, TextWrapping = TextWrapping.Wrap, Opacity = 0.85 });
        if (!string.IsNullOrWhiteSpace(entry.Result))
        {
            var result = new TextBlock { TextWrapping = TextWrapping.Wrap, Opacity = 0.85 };
            result.Inlines!.Add(new Avalonia.Controls.Documents.Run("What you end up with: ") { FontWeight = FontWeight.SemiBold });
            result.Inlines.Add(new Avalonia.Controls.Documents.Run(entry.Result));
            Children.Add(result);
        }
    }
}
