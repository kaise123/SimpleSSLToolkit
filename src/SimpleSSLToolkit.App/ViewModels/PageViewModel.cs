using SimpleSSLToolkit.Core.Help;

namespace SimpleSSLToolkit.App.ViewModels;

/// <summary>A screen reachable from the sidebar. Its name and description come from the help file.</summary>
public abstract class PageViewModel(string helpId) : ViewModelBase
{
    public string HelpId { get; } = helpId;

    public HelpEntry Help { get; } = HelpCatalog.Default.Get(helpId);

    public string Title => Help.Title;

    public string? Summary => Help.Summary;

    /// <summary>Called each time the screen is opened, so it can refresh what it shows.</summary>
    public virtual void OnShown()
    {
    }
}
