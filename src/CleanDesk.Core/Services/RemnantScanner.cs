using CleanDesk.Core.Models;
using CleanDesk.Core.Security;

namespace CleanDesk.Core.Services;

/// <summary>
/// Searches user-level application data, caches, logs, and preference paths
/// for leftover remnants matching a specific uninstalled or selected app.
/// Never touches generic vendor root folders or SafetyGuard-protected locations.
/// </summary>
public sealed class RemnantScanner
{
    private static readonly HashSet<string> GenericBlockedTerms = new(StringComparer.OrdinalIgnoreCase)
    {
        "microsoft", "windows", "apple", "google", "adobe", "intel", "nvidia", "amd",
        "oracle", "mozilla", "common", "shared", "system", "programs", "packages",
        "application", "applications", "software", "desktop", "documents", "downloads",
        "cleandesk", "temp", "cache", "caches", "logs", "data", "user", "users", "local", "roaming"
    };

    private readonly SafetyGuard _safetyGuard;
    private readonly SupportedOs _os;
    private readonly string _userProfile;

    public RemnantScanner(
        SafetyGuard safetyGuard,
        SupportedOs? osOverride = null,
        string? userProfileOverride = null)
    {
        _safetyGuard = safetyGuard;
        _os = osOverride ?? SafetyGuard.DetectCurrentOs();
        _userProfile = string.IsNullOrWhiteSpace(userProfileOverride)
            ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
            : userProfileOverride;
    }

    public Task<IReadOnlyList<RemnantCandidate>> ScanForAppAsync(
        InstalledAppInfo app,
        CancellationToken cancellationToken = default)
    {
        return ScanByTermsAsync(
            app.Name,
            app.Publisher,
            app.BundleIdentifier,
            app.InstallLocation,
            cancellationToken);
    }

    public Task<IReadOnlyList<RemnantCandidate>> ScanByQueryAsync(
        string appNameQuery,
        CancellationToken cancellationToken = default)
    {
        return ScanByTermsAsync(appNameQuery, null, null, null, cancellationToken);
    }

    private Task<IReadOnlyList<RemnantCandidate>> ScanByTermsAsync(
        string appName,
        string? publisher,
        string? bundleId,
        string? installLocation,
        CancellationToken cancellationToken)
    {
        return Task.Run<IReadOnlyList<RemnantCandidate>>(() =>
        {
            var matchTokens = BuildSafeMatchTokens(appName, bundleId);
            if (matchTokens.Count == 0)
                return Array.Empty<RemnantCandidate>();

            var searchLocations = BuildSearchRoots();
            var candidates = new List<RemnantCandidate>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var (rootPath, kind) in searchLocations)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (string.IsNullOrWhiteSpace(rootPath) || !Directory.Exists(rootPath))
                    continue;

                // Scan top-level entries in each AppData/Library root
                IEnumerable<string> entries;
                try
                {
                    entries = Directory.EnumerateFileSystemEntries(rootPath);
                }
                catch
                {
                    continue;
                }

                foreach (var entry in entries)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var entryName = Path.GetFileName(entry);
                    if (string.IsNullOrWhiteSpace(entryName))
                        continue;

                    if (GenericBlockedTerms.Contains(entryName))
                    {
                        // If it's a generic vendor folder (e.g. AppData\Local\Google or Apple),
                        // only inspect ONE level deeper for an exact product subfolder!
                        if (Directory.Exists(entry) && MatchesPublisherName(entryName, publisher))
                        {
                            InspectVendorSubfolder(entry, kind, matchTokens, seen, candidates, cancellationToken);
                        }
                        continue;
                    }

                    if (TryMatchEntry(entryName, matchTokens, out var reason))
                    {
                        TryAddCandidate(entry, entryName, kind, reason, seen, candidates, cancellationToken);
                    }
                }
            }

            // Check if the app's InstallLocation still exists on disk.
            // If it's inside Program Files / Common Files, report it with RequiresManualReview = true
            // so the user knows whether the uninstaller left its installation folder behind.
            if (!string.IsNullOrWhiteSpace(installLocation) && Directory.Exists(installLocation))
            {
                var trimmedInstall = installLocation.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                var installName = Path.GetFileName(trimmedInstall);
                if (!string.IsNullOrWhiteSpace(installName) &&
                    !GenericBlockedTerms.Contains(installName) &&
                    !installName.Equals("Common Files", StringComparison.OrdinalIgnoreCase))
                {
                    var validation = _safetyGuard.ValidatePath(trimmedInstall);
                    if (validation.IsAllowed)
                    {
                        if (TryMatchEntry(installName, matchTokens, out var reason))
                            TryAddCandidate(trimmedInstall, installName, RemnantKind.InstallFolderLeftover, reason, seen, candidates, cancellationToken);
                    }
                    else if (seen.Add(trimmedInstall))
                    {
                        long size = 0;
                        try { size = CalculateDirectorySize(trimmedInstall, cancellationToken); } catch { }
                        candidates.Add(new RemnantCandidate(
                            FullPath: trimmedInstall,
                            Name: installName,
                            Kind: RemnantKind.InstallFolderLeftover,
                            SizeBytes: size,
                            IsDirectory: true,
                            MatchReason: "Carpeta de instalación aún presente en disco (requiere Admin/reinicio para eliminar)",
                            RequiresManualReview: true));
                    }
                }
            }

            return candidates
                .OrderByDescending(c => c.SizeBytes)
                .ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }, cancellationToken);
    }

    private void InspectVendorSubfolder(
        string vendorDir,
        RemnantKind kind,
        IReadOnlyList<(string Token, string Reason)> tokens,
        HashSet<string> seen,
        List<RemnantCandidate> candidates,
        CancellationToken cancellationToken)
    {
        try
        {
            foreach (var subEntry in Directory.EnumerateFileSystemEntries(vendorDir))
            {
                cancellationToken.ThrowIfCancellationRequested();
                var subName = Path.GetFileName(subEntry);
                if (GenericBlockedTerms.Contains(subName))
                    continue;

                if (TryMatchEntry(subName, tokens, out var reason))
                {
                    TryAddCandidate(subEntry, subName, kind, $"{reason} (subcarpeta de fabricante)", seen, candidates, cancellationToken);
                }
            }
        }
        catch
        {
            // Ignore inaccessible vendor directories
        }
    }

    private void TryAddCandidate(
        string fullPath,
        string name,
        RemnantKind kind,
        string reason,
        HashSet<string> seen,
        List<RemnantCandidate> candidates,
        CancellationToken cancellationToken)
    {
        var validation = _safetyGuard.ValidatePath(fullPath);
        if (!validation.IsAllowed || !seen.Add(validation.NormalizedPath))
            return;

        var isDir = Directory.Exists(validation.NormalizedPath);
        var isFile = !isDir && File.Exists(validation.NormalizedPath);
        if (!isDir && !isFile)
            return;

        long size = 0;
        try
        {
            size = isFile
                ? new FileInfo(validation.NormalizedPath).Length
                : CalculateDirectorySize(validation.NormalizedPath, cancellationToken);
        }
        catch
        {
            // Keep size 0 if inaccessible
        }

        candidates.Add(new RemnantCandidate(
            FullPath: validation.NormalizedPath,
            Name: name,
            Kind: kind,
            SizeBytes: size,
            IsDirectory: isDir,
            MatchReason: reason));
    }

    private IReadOnlyList<(string RootPath, RemnantKind Kind)> BuildSearchRoots()
    {
        var roots = new List<(string, RemnantKind)>();

        if (_os == SupportedOs.Windows)
        {
            var localAppData = !string.IsNullOrWhiteSpace(_userProfile)
                ? Path.Combine(_userProfile, "AppData", "Local")
                : Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var roamingAppData = !string.IsNullOrWhiteSpace(_userProfile)
                ? Path.Combine(_userProfile, "AppData", "Roaming")
                : Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

            roots.Add((localAppData, RemnantKind.AppDataFolder));
            roots.Add((roamingAppData, RemnantKind.AppDataFolder));
            roots.Add((Path.Combine(localAppData, "Temp"), RemnantKind.CacheFolder));
        }
        else if (_os == SupportedOs.MacOs)
        {
            var lib = Path.Combine(_userProfile, "Library");
            roots.Add((Path.Combine(lib, "Application Support"), RemnantKind.AppDataFolder));
            roots.Add((Path.Combine(lib, "Caches"), RemnantKind.CacheFolder));
            roots.Add((Path.Combine(lib, "Preferences"), RemnantKind.PreferencesFile));
            roots.Add((Path.Combine(lib, "Logs"), RemnantKind.LogsFolder));
            roots.Add((Path.Combine(lib, "Saved Application State"), RemnantKind.ContainerOrSavedState));
            roots.Add((Path.Combine(lib, "Containers"), RemnantKind.ContainerOrSavedState));
        }
        else
        {
            roots.Add((Path.Combine(_userProfile, ".config"), RemnantKind.AppDataFolder));
            roots.Add((Path.Combine(_userProfile, ".cache"), RemnantKind.CacheFolder));
        }

        return roots;
    }

    public static List<(string Token, string Reason)> BuildSafeMatchTokens(string appName, string? bundleId)
    {
        var tokens = new List<(string, string)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddToken(string raw, string reason)
        {
            var cleaned = raw.Trim();
            if (cleaned.Length < 4) return;
            if (GenericBlockedTerms.Contains(cleaned)) return;
            if (seen.Add(cleaned))
                tokens.Add((cleaned, reason));
        }

        if (!string.IsNullOrWhiteSpace(bundleId))
        {
            AddToken(bundleId, "Coincidencia exacta por Bundle ID");
            var lastSegment = bundleId.Split('.').LastOrDefault();
            if (!string.IsNullOrWhiteSpace(lastSegment))
                AddToken(lastSegment, "Coincidencia por identificador de paquete");
        }

        if (!string.IsNullOrWhiteSpace(appName))
        {
            // Strip common version suffixes like "AppName 2.4.1" or "(x64)"
            var baseName = StripVersionAndArch(appName);
            AddToken(baseName, "Coincidencia por nombre de aplicación");

            var compact = baseName.Replace(" ", string.Empty);
            if (!string.Equals(compact, baseName, StringComparison.OrdinalIgnoreCase))
                AddToken(compact, "Coincidencia compacta por nombre");
        }

        return tokens;
    }

    private static string StripVersionAndArch(string name)
    {
        var cleaned = name.Trim();
        string[] markers = [" (x64)", " (x86)", " (64-bit)", " (32-bit)", " (64 bits)", " (32 bits)", " x64", " x86"];
        foreach (var marker in markers)
        {
            var idx = cleaned.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (idx > 0)
                cleaned = cleaned[..idx].Trim();
        }

        // Trim trailing version numbers like " 1.2.3" or " v2.0"
        var parts = cleaned.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
        while (parts.Count > 1 && IsVersionToken(parts[^1]))
        {
            parts.RemoveAt(parts.Count - 1);
        }

        return string.Join(' ', parts);
    }

    private static bool MatchesPublisherName(string folderName, string? publisher)
    {
        if (string.IsNullOrWhiteSpace(publisher))
            return false;

        var cleanPub = publisher.Trim();
        if (folderName.Equals(cleanPub, StringComparison.OrdinalIgnoreCase))
            return true;

        string[] suffixes = [" Inc.", " Inc", " LLC", " Ltd.", " Ltd", " Corp.", " Corp", " Corporation", " GmbH", " Co.", " S.A."];
        foreach (var suffix in suffixes)
        {
            if (cleanPub.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
            {
                cleanPub = cleanPub[..^suffix.Length].Trim().TrimEnd(',');
                break;
            }
        }

        if (folderName.Equals(cleanPub, StringComparison.OrdinalIgnoreCase))
            return true;

        if (cleanPub.Equals("Apple", StringComparison.OrdinalIgnoreCase) &&
            folderName.Equals("Apple Computer", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return false;
    }

    private static bool IsVersionToken(string token)
    {
        var t = token.TrimStart('v', 'V');
        return t.Length > 0 && char.IsDigit(t[0]) && t.All(c => char.IsDigit(c) || c == '.' || c == '-' || c == '_');
    }

    private static bool TryMatchEntry(
        string entryName,
        IReadOnlyList<(string Token, string Reason)> tokens,
        out string reason)
    {
        var nameNoExt = entryName.EndsWith(".plist", StringComparison.OrdinalIgnoreCase)
            ? entryName[..^6]
            : entryName.EndsWith(".savedState", StringComparison.OrdinalIgnoreCase)
                ? entryName[..^11]
                : entryName;

        foreach (var (token, tokenReason) in tokens)
        {
            if (string.Equals(nameNoExt, token, StringComparison.OrdinalIgnoreCase))
            {
                reason = tokenReason;
                return true;
            }

            // Allow dot-prefixed or dash-suffixed exact prefix (e.g. "com.spotify.client.helper" or "Slack-Cache")
            if (nameNoExt.StartsWith(token + ".", StringComparison.OrdinalIgnoreCase) ||
                nameNoExt.StartsWith(token + "-", StringComparison.OrdinalIgnoreCase) ||
                nameNoExt.StartsWith(token + "_", StringComparison.OrdinalIgnoreCase))
            {
                reason = tokenReason;
                return true;
            }
        }

        reason = string.Empty;
        return false;
    }

    private static long CalculateDirectorySize(string directoryPath, CancellationToken cancellationToken)
    {
        long total = 0;
        var opts = new EnumerationOptions
        {
            IgnoreInaccessible = true,
            RecurseSubdirectories = true,
            AttributesToSkip = FileAttributes.ReparsePoint
        };

        foreach (var file in Directory.EnumerateFiles(directoryPath, "*", opts))
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                total += new FileInfo(file).Length;
            }
            catch
            {
                // Skip locked files
            }
        }
        return total;
    }
}
