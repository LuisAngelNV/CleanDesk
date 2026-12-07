namespace CleanDesk.Core.Abstractions;

/// <summary>
/// Platform abstraction for moving files or directories to the OS Recycle Bin / Trash.
/// </summary>
public interface ITrashService
{
    Task<bool> MoveToTrashAsync(string path, CancellationToken cancellationToken = default);
}
