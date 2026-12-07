using System.Diagnostics;
using System.Runtime.Versioning;
using CleanDesk.Core.Abstractions;
using CleanDesk.Core.Models;
using CleanDesk.Core.Services;
using Microsoft.Win32;

namespace CleanDesk.Platform;

[SupportedOSPlatform("windows")]
public sealed class WindowsInstalledAppsService : IInstalledAppsService
{
    private const string UninstallSubKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall";

    public Task<IReadOnlyList<InstalledAppInfo>> GetInstalledAppsAsync(CancellationToken cancellationToken = default)
    {
        return Task.Run<IReadOnlyList<InstalledAppInfo>>(() =>
        {
            var results = new List<InstalledAppInfo>();
            var dedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            ReadRegistryHive(RegistryHive.CurrentUser, RegistryView.Default, "Usuario actual (HKCU)", results, dedup, cancellationToken);
            ReadRegistryHive(RegistryHive.LocalMachine, RegistryView.Registry64, "Equipo 64-bit (HKLM)", results, dedup, cancellationToken);
            ReadRegistryHive(RegistryHive.LocalMachine, RegistryView.Registry32, "Equipo 32-bit (HKLM)", results, dedup, cancellationToken);

            return results
                .OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }, cancellationToken);
    }

    public async Task<UninstallExecutionResult> UninstallAsync(InstalledAppInfo app, CancellationToken cancellationToken = default)
    {
        var rawCommand = !string.IsNullOrWhiteSpace(app.UninstallCommand)
            ? app.UninstallCommand
            : app.QuietUninstallCommand;

        if (string.IsNullOrWhiteSpace(rawCommand))
            return new UninstallExecutionResult(false, "Esta aplicación no expone un comando de desinstalación válido.");

        var (exe, args) = AppSafetyFilter.SplitCommandLine(rawCommand);
        if (string.IsNullOrWhiteSpace(exe))
            return new UninstallExecutionResult(false, "No se pudo interpretar el comando de desinstalación.");

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = exe,
                Arguments = args,
                UseShellExecute = true // Allows native Windows UAC prompt if the app was installed machine-wide
            };

            using var process = Process.Start(psi);
            if (process == null)
                return new UninstallExecutionResult(false, "No se pudo iniciar el desinstalador.");

            await process.WaitForExitAsync(cancellationToken);

            // Exit code 0 = success; 3010 = MSI success with reboot required
            if (process.ExitCode == 0)
                return new UninstallExecutionResult(true, $"Desinstalador de '{app.Name}' finalizado correctamente.", process.ExitCode);

            if (process.ExitCode == 3010)
                return new UninstallExecutionResult(true, $"Desinstalador de '{app.Name}' completado (código 3010: requiere reinicio para terminar de liberar archivos en uso).", process.ExitCode);

            return new UninstallExecutionResult(false, $"El desinstalador finalizó con código {process.ExitCode} (puede haber sido cancelado por el usuario).", process.ExitCode);
        }
        catch (Exception ex)
        {
            return new UninstallExecutionResult(false, $"No se pudo ejecutar el desinstalador: {ex.Message}");
        }
    }

    private static void ReadRegistryHive(
        RegistryHive hive,
        RegistryView view,
        string scopeLabel,
        List<InstalledAppInfo> results,
        HashSet<string> dedup,
        CancellationToken cancellationToken)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var uninstallKey = baseKey.OpenSubKey(UninstallSubKey, writable: false);
            if (uninstallKey == null) return;

            foreach (var subKeyName in uninstallKey.GetSubKeyNames())
            {
                cancellationToken.ThrowIfCancellationRequested();

                try
                {
                    using var subKey = uninstallKey.OpenSubKey(subKeyName, writable: false);
                    if (subKey == null) continue;

                    var displayName = subKey.GetValue("DisplayName") as string;
                    var publisher = subKey.GetValue("Publisher") as string;
                    var version = subKey.GetValue("DisplayVersion") as string ?? string.Empty;
                    var installLocation = subKey.GetValue("InstallLocation") as string;
                    var uninstallString = subKey.GetValue("UninstallString") as string;
                    var quietUninstall = subKey.GetValue("QuietUninstallString") as string;
                    var parentKey = subKey.GetValue("ParentKeyName") as string;
                    var releaseType = subKey.GetValue("ReleaseType") as string;
                    var sysComp = subKey.GetValue("SystemComponent") is int sc ? sc : 0;

                    var effectiveUninstall = !string.IsNullOrWhiteSpace(uninstallString) ? uninstallString : quietUninstall;

                    if (AppSafetyFilter.IsSystemOrCriticalWindowsEntry(
                        displayName,
                        publisher,
                        installLocation,
                        effectiveUninstall,
                        sysComp,
                        parentKey,
                        releaseType))
                    {
                        continue;
                    }

                    long estimatedBytes = 0;
                    if (subKey.GetValue("EstimatedSize") is int sizeKb && sizeKb > 0)
                        estimatedBytes = (long)sizeKb * 1024L;

                    var dedupKey = $"{displayName!.Trim()}|{version.Trim()}";
                    if (!dedup.Add(dedupKey))
                        continue;

                    results.Add(new InstalledAppInfo(
                        Id: $"{hive}:{view}:{subKeyName}",
                        Name: displayName.Trim(),
                        Publisher: string.IsNullOrWhiteSpace(publisher) ? "Desconocido" : publisher.Trim(),
                        Version: string.IsNullOrWhiteSpace(version) ? "-" : version.Trim(),
                        EstimatedSizeBytes: estimatedBytes,
                        InstallLocation: string.IsNullOrWhiteSpace(installLocation) ? null : installLocation.Trim(),
                        UninstallCommand: uninstallString,
                        QuietUninstallCommand: quietUninstall,
                        BundleIdentifier: null,
                        SourceScope: scopeLabel));
                }
                catch
                {
                    // Skip unreadable registry subkey
                }
            }
        }
        catch
        {
            // Skip inaccessible hive
        }
    }
}
