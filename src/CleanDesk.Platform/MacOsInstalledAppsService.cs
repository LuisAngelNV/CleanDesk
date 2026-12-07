using System.Diagnostics;
using System.Runtime.Versioning;
using System.Xml.Linq;
using CleanDesk.Core.Abstractions;
using CleanDesk.Core.Models;
using CleanDesk.Core.Services;

namespace CleanDesk.Platform;

[SupportedOSPlatform("macos")]
public sealed class MacOsInstalledAppsService : IInstalledAppsService
{
    private readonly ITrashService _trashService;

    public MacOsInstalledAppsService(ITrashService trashService)
    {
        _trashService = trashService;
    }

    public Task<IReadOnlyList<InstalledAppInfo>> GetInstalledAppsAsync(CancellationToken cancellationToken = default)
    {
        return Task.Run<IReadOnlyList<InstalledAppInfo>>(() =>
        {
            var results = new List<InstalledAppInfo>();
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

            var searchDirs = new[]
            {
                ("/Applications", "Sistema (/Applications)"),
                (Path.Combine(home, "Applications"), "Usuario (~/Applications)")
            };

            foreach (var (dir, scope) in searchDirs)
            {
                if (!Directory.Exists(dir))
                    continue;

                IEnumerable<string> bundles;
                try
                {
                    bundles = Directory.EnumerateDirectories(dir, "*.app", SearchOption.TopDirectoryOnly);
                }
                catch
                {
                    continue;
                }

                foreach (var bundlePath in bundles)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    var (name, bundleId, version) = ReadInfoPlist(bundlePath);
                    name ??= Path.GetFileNameWithoutExtension(bundlePath);

                    if (AppSafetyFilter.IsSystemOrCriticalMacOsApp(bundleId, name, bundlePath))
                        continue;

                    long size = CalculateDirectorySizeSafe(bundlePath, cancellationToken);

                    results.Add(new InstalledAppInfo(
                        Id: bundlePath,
                        Name: name,
                        Publisher: bundleId ?? "macOS App",
                        Version: version ?? "-",
                        EstimatedSizeBytes: size,
                        InstallLocation: bundlePath,
                        UninstallCommand: $"Trash: {bundlePath}",
                        QuietUninstallCommand: null,
                        BundleIdentifier: bundleId,
                        SourceScope: scope));
                }
            }

            return results
                .OrderBy(a => a.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }, cancellationToken);
    }

    public async Task<UninstallExecutionResult> UninstallAsync(InstalledAppInfo app, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(app.InstallLocation) || !Directory.Exists(app.InstallLocation))
            return new UninstallExecutionResult(false, "No se encontró el paquete .app para desinstalar.");

        if (AppSafetyFilter.IsSystemOrCriticalMacOsApp(app.BundleIdentifier, app.Name, app.InstallLocation))
            return new UninstallExecutionResult(false, "Aplicación protegida del sistema; operación bloqueada.");

        var moved = await _trashService.MoveToTrashAsync(app.InstallLocation, cancellationToken);
        return moved
            ? new UninstallExecutionResult(true, $"'{app.Name}' se envió a la Papelera de macOS. Ahora puedes buscar remanentes en ~/Library.")
            : new UninstallExecutionResult(false, $"No se pudo mover '{app.Name}' a la Papelera (puede requerir permisos de macOS).");
    }

    private static (string? Name, string? BundleId, string? Version) ReadInfoPlist(string bundlePath)
    {
        var plistPath = Path.Combine(bundlePath, "Contents", "Info.plist");
        if (!File.Exists(plistPath))
            return (null, null, null);

        try
        {
            string xmlContent;
            var firstBytes = new byte[6];
            using (var fs = File.OpenRead(plistPath))
            {
                var read = fs.Read(firstBytes, 0, firstBytes.Length);
                var header = System.Text.Encoding.ASCII.GetString(firstBytes, 0, read);
                if (header.StartsWith("bplist", StringComparison.Ordinal))
                {
                    xmlContent = ConvertBinaryPlistToXml(plistPath) ?? string.Empty;
                }
                else
                {
                    fs.Position = 0;
                    using var sr = new StreamReader(fs);
                    xmlContent = sr.ReadToEnd();
                }
            }

            if (string.IsNullOrWhiteSpace(xmlContent))
                return (null, null, null);

            var doc = XDocument.Parse(xmlContent);
            var dict = doc.Root?.Element("dict");
            if (dict == null)
                return (null, null, null);

            var values = new Dictionary<string, string>(StringComparer.Ordinal);
            var elements = dict.Elements().ToList();
            for (int i = 0; i < elements.Count - 1; i++)
            {
                if (elements[i].Name == "key" && elements[i + 1].Name == "string")
                {
                    values[elements[i].Value] = elements[i + 1].Value;
                }
            }

            values.TryGetValue("CFBundleDisplayName", out var displayName);
            values.TryGetValue("CFBundleName", out var bundleName);
            values.TryGetValue("CFBundleIdentifier", out var bundleId);
            values.TryGetValue("CFBundleShortVersionString", out var version);

            return (displayName ?? bundleName, bundleId, version);
        }
        catch
        {
            return (null, null, null);
        }
    }

    private static string? ConvertBinaryPlistToXml(string plistPath)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "/usr/bin/plutil",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("-convert");
            psi.ArgumentList.Add("xml1");
            psi.ArgumentList.Add("-o");
            psi.ArgumentList.Add("-");
            psi.ArgumentList.Add(plistPath);

            using var proc = Process.Start(psi);
            if (proc == null) return null;
            var output = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit(3000);
            return proc.ExitCode == 0 ? output : null;
        }
        catch
        {
            return null;
        }
    }

    private static long CalculateDirectorySizeSafe(string dir, CancellationToken cancellationToken)
    {
        long total = 0;
        try
        {
            var opts = new EnumerationOptions
            {
                IgnoreInaccessible = true,
                RecurseSubdirectories = true,
                AttributesToSkip = FileAttributes.ReparsePoint
            };
            foreach (var f in Directory.EnumerateFiles(dir, "*", opts))
            {
                cancellationToken.ThrowIfCancellationRequested();
                try { total += new FileInfo(f).Length; } catch { }
            }
        }
        catch
        {
            // Ignore
        }
        return total;
    }
}
