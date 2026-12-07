using System.Runtime.InteropServices;
using CleanDesk.Core.Abstractions;
using CleanDesk.Core.Models;

namespace CleanDesk.Platform;

public static class InstalledAppsServiceFactory
{
    public static IInstalledAppsService CreateForCurrentOs(ITrashService trashService)
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            return new WindowsInstalledAppsService();

        if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
            return new MacOsInstalledAppsService(trashService);

        return new UnsupportedAppsService();
    }

    private sealed class UnsupportedAppsService : IInstalledAppsService
    {
        public Task<IReadOnlyList<InstalledAppInfo>> GetInstalledAppsAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<InstalledAppInfo>>(Array.Empty<InstalledAppInfo>());

        public Task<UninstallExecutionResult> UninstallAsync(InstalledAppInfo app, CancellationToken cancellationToken = default)
            => Task.FromResult(new UninstallExecutionResult(false, "Desinstalación no implementada en este sistema operativo."));
    }
}
