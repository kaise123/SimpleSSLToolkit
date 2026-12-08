using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;
using SimpleSSLToolkit.Core.Help;

namespace SimpleSSLToolkit.App.Controls;

/// <summary>
/// Wraps an input with its label and "i" button. Every input in the app sits
/// inside one of these; a test fails the build if one does not.
/// Leave Label empty to use the help entry's title.
/// </summary>
public class Field : StackPanel
{
    public static readonly StyledProperty<string?> LabelProperty =
        AvaloniaProperty.Register<Field, string?>(nameof(Label));

    public static readonly StyledProperty<string?> HelpIdProperty =
        AvaloniaProperty.Register<Field, string?>(nameof(HelpId));

    private readonly TextBlock _label = new() { FontWeight = FontWeight.SemiBold, VerticalAlignment = VerticalAlignment.Center };
    private readonly HelpTip _tip = new();

    public Field()
    {
        Spacing = 6;
        var header = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        header.Children.Add(_label);
        header.Children.Add(_tip);
        Children.Add(header);
    }

    public string? Label
    {
        get => GetValue(LabelProperty);
        set => SetValue(LabelProperty, value);
    }

    public string? HelpId
    {
        get => GetValue(HelpIdProperty);
        set => SetValue(HelpIdProperty, value);
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property != LabelProperty && change.Property != HelpIdProperty)
            return;

        _tip.HelpId = HelpId;
        _label.Text = !string.IsNullOrEmpty(Label)
            ? Label
            : HelpId is { Length: > 0 } id ? HelpCatalog.Default.Get(id).Title : null;
    }
}
