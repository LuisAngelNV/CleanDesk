using System.Runtime.Versioning;
using CleanDesk.Core.Abstractions;
using Microsoft.VisualBasic.FileIO;

namespace CleanDesk.Platform;

[SupportedOSPlatform("windows")]
public sealed class WindowsTrashService : ITrashService
{
    public Task<bool> MoveToTrashAsync(string path, CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (File.Exists(path))
            {
                FileSystem.DeleteFile(
                    path,
                    UIOption.OnlyErrorDialogs,
                    RecycleOption.SendToRecycleBin,
                    UICancelOption.ThrowException);
                return !File.Exists(path);
            }

            if (Directory.Exists(path))
            {
                FileSystem.DeleteDirectory(
                    path,
                    UIOption.OnlyErrorDialogs,
                    RecycleOption.SendToRecycleBin,
                    UICancelOption.ThrowException);
                return !Directory.Exists(path);
            }

            return false;
        }, cancellationToken);
    }
}
