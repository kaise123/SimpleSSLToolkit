using Avalonia.Controls;
using Avalonia.Input;
using SimpleSSLToolkit.App.Services;
using SimpleSSLToolkit.App.ViewModels;

namespace SimpleSSLToolkit.App.Views;

public partial class PendingView : UserControl
{
    public PendingView()
    {
        InitializeComponent();

        // A certificate file can be dropped anywhere on the screen.
        DragDrop.SetAllowDrop(this, true);
        DragDrop.AddDragOverHandler(this, OnDragOver);
        DragDrop.AddDropHandler(this, OnDrop);
    }

    private static void OnDragOver(object? sender, DragEventArgs e) =>
        e.DragEffects = e.DataTransfer.Contains(DataFormat.File) ? DragDropEffects.Copy : DragDropEffects.None;

    private async void OnDrop(object? sender, DragEventArgs e)
    {
        if (DataContext is not PendingViewModel viewModel)
            return;

        var files = e.DataTransfer.TryGetFiles();
        if (files is null)
            return;

        // Try each dropped file; providers often send the certificate and a CA bundle together.
        foreach (var item in files)
        {
            if (item is Avalonia.Platform.Storage.IStorageFile file)
                await viewModel.CompleteAsync((await WindowInteraction.ReadAsync(file)).Content);
            if (viewModel.JustCompleted)
                break;
        }
    }
}
