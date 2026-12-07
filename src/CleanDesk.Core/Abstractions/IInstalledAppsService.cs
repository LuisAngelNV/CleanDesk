using CleanDesk.Core.Models;

namespace CleanDesk.Core.Abstractions;

public interface IInstalledAppsService
{
    Task<IReadOnlyList<InstalledAppInfo>> GetInstalledAppsAsync(CancellationToken cancellationToken = default);
    Task<UninstallExecutionResult> UninstallAsync(InstalledAppInfo app, CancellationToken cancellationToken = default);
}
