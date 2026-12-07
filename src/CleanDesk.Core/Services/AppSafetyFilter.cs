using System.Text.RegularExpressions;

namespace CleanDesk.Core.Services;

/// <summary>
/// Filters out OS components, updates, drivers, and critical runtimes
/// so users only see third-party / user-installed applications.
/// </summary>
public static partial class AppSafetyFilter
{
    private static readonly string[] CriticalNamePrefixesOrMarkers =
    [
        "Microsoft Visual C++",
        "Microsoft .NET",
        "Microsoft Windows Desktop Runtime",
        "Microsoft ASP.NET",
        "Windows App Runtime",
        "Microsoft Edge WebView2",
        "Microsoft Update Health Tools",
        "Update for Windows",
        "Security Update for",
        "Hotfix for",
        "Intel(R) Management Engine",
        "Intel(R) Chipset",
        "Realtek High Definition Audio",
        "Realtek Audio Driver",
        "NVIDIA Graphics Driver",
        "NVIDIA PhysX",
        "AMD Chipset Software",
        "CleanDesk"
    ];

    [GeneratedRegex(@"\bKB\d{5,}\b", RegexOptions.IgnoreCase)]
    private static partial Regex KbUpdateRegex();

    public static bool IsSystemOrCriticalWindowsEntry(
        string? displayName,
        string? publisher,
        string? installLocation,
        string? uninstallCommand,
        int systemComponentFlag = 0,
        string? parentKeyName = null,
        string? releaseType = null)
    {
        if (string.IsNullOrWhiteSpace(displayName))
            return true;

        if (systemComponentFlag == 1)
            return true;

        if (!string.IsNullOrWhiteSpace(parentKeyName))
            return true;

        if (!string.IsNullOrWhiteSpace(releaseType))
        {
            var rt = releaseType.Trim();
            if (rt.Contains("Update", StringComparison.OrdinalIgnoreCase) ||
                rt.Contains("Hotfix", StringComparison.OrdinalIgnoreCase) ||
                rt.Contains("ServicePack", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        if (string.IsNullOrWhiteSpace(uninstallCommand))
            return true;

        if (KbUpdateRegex().IsMatch(displayName))
            return true;

        foreach (var marker in CriticalNamePrefixesOrMarkers)
        {
            if (displayName.Contains(marker, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        if (!string.IsNullOrWhiteSpace(installLocation))
        {
            var normalized = installLocation.Trim();
            if (normalized.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase) ||
                normalized.Contains(@"\System32", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsSystemOrCriticalMacOsApp(string? bundleId, string? appName, string appBundlePath)
    {
        if (string.IsNullOrWhiteSpace(appName))
            return true;

        var normalizedPath = appBundlePath.Replace('\\', '/');
        if (normalizedPath.StartsWith("/System/", StringComparison.OrdinalIgnoreCase) ||
            normalizedPath.StartsWith("/Applications/Utilities/", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(bundleId) &&
            bundleId.StartsWith("com.apple.", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (appName.Equals("CleanDesk", StringComparison.OrdinalIgnoreCase))
            return true;

        return false;
    }

    public static (string Executable, string Arguments) SplitCommandLine(string commandLine)
    {
        var trimmed = commandLine.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return (string.Empty, string.Empty);

        if (trimmed.StartsWith('"'))
        {
            var endQuote = trimmed.IndexOf('"', 1);
            if (endQuote > 1)
            {
                var exe = trimmed[1..endQuote];
                var args = trimmed[(endQuote + 1)..].Trim();
                return (exe, args);
            }
        }

        // Unquoted path (possibly with spaces before .exe/.msi/.bat/.cmd)
        string[] extensions = [".exe", ".msi", ".bat", ".cmd"];
        foreach (var ext in extensions)
        {
            var idx = trimmed.IndexOf(ext, StringComparison.OrdinalIgnoreCase);
            if (idx > 0)
            {
                var endPos = idx + ext.Length;
                if (endPos == trimmed.Length || char.IsWhiteSpace(trimmed[endPos]))
                {
                    var exe = trimmed[..endPos].Trim();
                    var args = trimmed[endPos..].Trim();
                    return (exe, args);
                }
            }
        }

        var firstSpace = trimmed.IndexOf(' ');
        if (firstSpace > 0)
            return (trimmed[..firstSpace], trimmed[(firstSpace + 1)..].Trim());

        return (trimmed, string.Empty);
    }
}
