using System.Runtime.InteropServices;
using CleanDesk.Core.Abstractions;

namespace CleanDesk.Platform;

public static class TrashServiceFactory
{
    public static ITrashService CreateForCurrentOs()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            return new WindowsTrashService();

        if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
            return new MacOsTrashService();

        return new FallbackTrashService();
    }

    private sealed class FallbackTrashService : ITrashService
    {
        public Task<bool> MoveToTrashAsync(string path, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var trashDir = Path.Combine(home, ".local", "share", "Trash", "files");
            Directory.CreateDirectory(trashDir);

            var dest = Path.Combine(trashDir, $"{Path.GetFileName(path)}_{DateTime.UtcNow:yyyyMMddHHmmssfff}");
            if (File.Exists(path))
            {
                File.Move(path, dest);
                return Task.FromResult(true);
            }

            if (Directory.Exists(path))
            {
                Directory.Move(path, dest);
                return Task.FromResult(true);
            }

            return Task.FromResult(false);
        }
    }
}
