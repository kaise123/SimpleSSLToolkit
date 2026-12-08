using System;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using SimpleSSLToolkit.Core.Help;

namespace SimpleSSLToolkit.App.Controls;

/// <summary>
/// The small "i" button. Hovering shows the help entry as a popup; clicking
/// (or pressing Enter/Space when focused) pins it open as a flyout.
/// </summary>
public class HelpTip : Button
{
    public static readonly StyledProperty<string?> HelpIdProperty =
        AvaloniaProperty.Register<HelpTip, string?>(nameof(HelpId));

    public HelpTip()
    {
        Content = "i";
        Width = 20;
        Height = 20;
        MinWidth = 0;
        MinHeight = 0;
        Padding = new Thickness(0);
        CornerRadius = new CornerRadius(10);
        FontSize = 12;
        FontWeight = FontWeight.SemiBold;
        HorizontalContentAlignment = HorizontalAlignment.Center;
        VerticalContentAlignment = VerticalAlignment.Center;
        VerticalAlignment = VerticalAlignment.Center;
        ToolTip.SetShowDelay(this, 150);
    }

    protected override Type StyleKeyOverride => typeof(Button);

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

        var id = change.GetNewValue<string?>();
        if (string.IsNullOrEmpty(id))
        {
            ToolTip.SetTip(this, null);
            Flyout = null;
            return;
        }

        var entry = HelpCatalog.Default.Get(id);
        AutomationProperties.SetName(this, "Help: " + entry.Title);
        AutomationProperties.SetHelpText(this, entry.Text);
        // A control can only have one parent, so the popup and the flyout each get their own copy.
        ToolTip.SetTip(this, BuildContent(entry));
        // Open below and to the right so the pinned popup never covers the sidebar.
        Flyout = new Flyout { Content = BuildContent(entry), Placement = PlacementMode.BottomEdgeAlignedLeft };
    }

    /// <summary>Lays out a help entry. Shared with the Help screen.</summary>
    public static Control BuildContent(HelpEntry entry, bool includeTitle = true)
    {
        var panel = new StackPanel { Spacing = 8, MaxWidth = 380 };
        if (includeTitle)
            panel.Children.Add(new TextBlock { Text = entry.Title, FontWeight = FontWeight.SemiBold, TextWrapping = TextWrapping.Wrap });
        panel.Children.Add(new TextBlock { Text = entry.Text, TextWrapping = TextWrapping.Wrap });
        AddLabelled(panel, "When to change it", entry.When);
        AddLabelled(panel, "Recommended", entry.Recommended);
        AddLabelled(panel, "What you end up with", entry.Result);
        return panel;
    }

    private static void AddLabelled(StackPanel panel, string label, string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return;
        var block = new StackPanel { Spacing = 2 };
        block.Children.Add(new TextBlock { Text = label, FontSize = 12, FontWeight = FontWeight.SemiBold, Opacity = 0.7 });
        block.Children.Add(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap });
        panel.Children.Add(block);
    }
}
