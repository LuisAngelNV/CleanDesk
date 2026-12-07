using System.Diagnostics;
using System.Runtime.Versioning;
using CleanDesk.Core.Abstractions;

namespace CleanDesk.Platform;

[SupportedOSPlatform("macos")]
public sealed class MacOsTrashService : ITrashService
{
    public async Task<bool> MoveToTrashAsync(string path, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var fullPath = Path.GetFullPath(path);

        if (!File.Exists(fullPath) && !Directory.Exists(fullPath))
            return false;

        // Primary: ask Finder via osascript so "Put Back" metadata is preserved
        try
        {
            var escaped = fullPath.Replace("\\", "\\\\").Replace("\"", "\\\"");
            var psi = new ProcessStartInfo
            {
                FileName = "/usr/bin/osascript",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("-e");
            psi.ArgumentList.Add($"tell application \"Finder\" to delete POSIX file \"{escaped}\"");

            using var process = Process.Start(psi);
            if (process != null)
            {
                await process.WaitForExitAsync(cancellationToken);
                if (process.ExitCode == 0 && !File.Exists(fullPath) && !Directory.Exists(fullPath))
                    return true;
            }
        }
        catch
        {
            // Fall through to ~/.Trash move
        }

        // Fallback: move directly to ~/.Trash with collision-safe name
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var trashDir = Path.Combine(home, ".Trash");
        Directory.CreateDirectory(trashDir);

        var fileName = Path.GetFileName(fullPath);
        var dest = GetUniquePath(trashDir, fileName);

        if (File.Exists(fullPath))
        {
            File.Move(fullPath, dest);
            return !File.Exists(fullPath);
        }

        if (Directory.Exists(fullPath))
        {
            Directory.Move(fullPath, dest);
            return !Directory.Exists(fullPath);
        }

        return false;
    }

    private static string GetUniquePath(string dir, string name)
    {
        var candidate = Path.Combine(dir, name);
        if (!File.Exists(candidate) && !Directory.Exists(candidate))
            return candidate;

        var baseName = Path.GetFileNameWithoutExtension(name);
        var ext = Path.GetExtension(name);
        var stamp = DateTime.UtcNow.ToString("yyyyMMddHHmmssfff");
        return Path.Combine(dir, $"{baseName}_{stamp}{ext}");
    }
}
