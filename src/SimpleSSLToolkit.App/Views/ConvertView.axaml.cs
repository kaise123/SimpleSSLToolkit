using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Platform.Storage;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.App.ViewModels;

namespace SimpleSSLToolkit.App.Views;

public partial class ConvertView : UserControl
{
    public ConvertView()
    {
        InitializeComponent();

        // A file can be dropped anywhere on the screen.
        DragDrop.SetAllowDrop(this, true);
        DragDrop.AddDragOverHandler(this, OnDragOver);
        DragDrop.AddDropHandler(this, OnDrop);
    }

    private static void OnDragOver(object? sender, DragEventArgs e) =>
        e.DragEffects = e.DataTransfer.Contains(DataFormat.File) ? DragDropEffects.Copy : DragDropEffects.None;

    private async void OnDrop(object? sender, DragEventArgs e)
    {
        if (DataContext is not ConvertViewModel viewModel)
            return;

        var first = e.DataTransfer.TryGetFiles()?.OfTypeFile();
        if (first is not null)
        {
            var file = await WindowInteraction.ReadAsync(first);
            await viewModel.LoadAsync(file.Name, file.Content);
        }
    }
}

internal static class StorageItemExtensions
{
    /// <summary>The first real file among dropped items (folders are ignored).</summary>
    public static IStorageFile? OfTypeFile(this System.Collections.Generic.IEnumerable<IStorageItem> items)
    {
        foreach (var item in items)
        {
            if (item is IStorageFile file)
                return file;
        }

        return null;
    }
}
