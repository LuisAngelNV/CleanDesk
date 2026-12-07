using System.Runtime.InteropServices;
using CleanDesk.Core.Models;

namespace CleanDesk.Core.Security;

/// <summary>
/// Enforces strict path boundaries, system/personal folder protection,
/// user exclusions, sensitive extension guards, and symlink safety checks.
/// </summary>
public sealed class SafetyGuard
{
    private readonly SupportedOs _os;
    private readonly StringComparison _pathComparison;
    private readonly List<string> _protectedSystemRoots;
    private readonly List<string> _protectedPersonalRoots;
    private readonly List<string> _userExcludedFolders;
    private readonly HashSet<string> _protectedExtensions;
    private readonly string _userProfileRoot;

    public IReadOnlyList<string> ProtectedSystemRoots => _protectedSystemRoots;
    public IReadOnlyList<string> ProtectedPersonalRoots => _protectedPersonalRoots;
    public IReadOnlyList<string> UserExcludedFolders => _userExcludedFolders;
    public IReadOnlyCollection<string> ProtectedExtensions => _protectedExtensions;

    public SafetyGuard(
        CleanDeskConfig? config = null,
        SupportedOs? osOverride = null,
        string? userProfileOverride = null)
    {
        _os = osOverride ?? DetectCurrentOs();
        _pathComparison = _os == SupportedOs.Linux
            ? StringComparison.Ordinal
            : StringComparison.OrdinalIgnoreCase;

        _userProfileRoot = NormalizeSafe(
            userProfileOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), _os);

        _protectedSystemRoots = BuildProtectedSystemRoots(_os, _userProfileRoot)
            .Select(p => NormalizeSafe(p, _os))
            .Distinct(_os == SupportedOs.Linux ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase)
            .ToList();
        _protectedPersonalRoots = BuildProtectedPersonalRoots(_os, _userProfileRoot)
            .Select(p => NormalizeSafe(p, _os))
            .Distinct(_os == SupportedOs.Linux ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase)
            .ToList();

        _userExcludedFolders = (config?.UserExcludedFolders ?? [])
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => NormalizeSafe(p, _os))
            .Where(p => !string.IsNullOrEmpty(p))
            .Distinct(_os == SupportedOs.Linux ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase)
            .ToList();

        var comparer = StringComparer.OrdinalIgnoreCase;
        _protectedExtensions = new HashSet<string>(comparer);
        foreach (var ext in config?.UserExcludedExtensions ?? [".kdbx", ".pem", ".key", ".pfx", ".p12"])
        {
            if (string.IsNullOrWhiteSpace(ext)) continue;
            _protectedExtensions.Add(ext.StartsWith('.') ? ext.Trim() : "." + ext.Trim());
        }
    }

    public static SupportedOs DetectCurrentOs()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return SupportedOs.Windows;
        if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX)) return SupportedOs.MacOs;
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) return SupportedOs.Linux;
        return SupportedOs.Unknown;
    }

    /// <summary>
    /// Validates whether a candidate file or folder may be touched by a cleaning/organizing operation.
    /// </summary>
    public SafetyValidationResult ValidatePath(
        string candidatePath,
        bool allowInsideDownloads = false,
        string? downloadsRoot = null)
    {
        if (string.IsNullOrWhiteSpace(candidatePath))
            return new SafetyValidationResult(false, string.Empty, "Ruta vacía o inválida.");

        string normalized;
        try
        {
            normalized = NormalizeSafe(candidatePath, _os);
        }
        catch (Exception ex)
        {
            return new SafetyValidationResult(false, candidatePath, $"No se pudo normalizar la ruta: {ex.Message}");
        }

        if (string.IsNullOrEmpty(normalized))
            return new SafetyValidationResult(false, candidatePath, "Ruta inválida.");

        // 1. Block filesystem roots (C:\, /, etc.)
        var root = Path.GetPathRoot(normalized);
        if (!string.IsNullOrEmpty(root) &&
            string.Equals(TrimTrailingSeparator(normalized), TrimTrailingSeparator(root), _pathComparison))
        {
            return new SafetyValidationResult(false, normalized, "No se permite operar sobre la raíz del disco.");
        }

        // 2. Block user home root itself (e.g. C:\Users\name or /Users/name)
        if (!string.IsNullOrEmpty(_userProfileRoot) &&
            string.Equals(normalized, _userProfileRoot, _pathComparison))
        {
            return new SafetyValidationResult(false, normalized, "No se permite operar sobre la carpeta raíz del usuario.");
        }

        // 3. Block Downloads root folder itself (only files inside Downloads may be operated on)
        if (!string.IsNullOrWhiteSpace(downloadsRoot))
        {
            var normDownloads = NormalizeSafe(downloadsRoot, _os);
            if (string.Equals(normalized, normDownloads, _pathComparison))
            {
                return new SafetyValidationResult(false, normalized, "No se permite eliminar la carpeta Descargas completa.");
            }
        }

        // 4. Block protected extensions (unless it's a directory)
        var ext = Path.GetExtension(normalized);
        if (!string.IsNullOrEmpty(ext) && _protectedExtensions.Contains(ext))
        {
            return new SafetyValidationResult(false, normalized, $"Extensión protegida por seguridad ({ext}).");
        }

        // 5. Block strict system & credential roots
        foreach (var protectedRoot in _protectedSystemRoots)
        {
            if (IsSameOrChildOf(normalized, protectedRoot))
            {
                return new SafetyValidationResult(false, normalized, $"Ruta protegida del sistema o credenciales: {protectedRoot}");
            }
        }

        // 6. Block personal folders (Documents, Desktop, Pictures, etc.)
        foreach (var personalRoot in _protectedPersonalRoots)
        {
            if (IsSameOrChildOf(normalized, personalRoot))
            {
                if (allowInsideDownloads && !string.IsNullOrWhiteSpace(downloadsRoot))
                {
                    var normDownloads = NormalizeSafe(downloadsRoot, _os);
                    if (IsChildOf(normalized, normDownloads) && !IsSameOrChildOf(normDownloads, personalRoot))
                    {
                        continue;
                    }
                }
                return new SafetyValidationResult(false, normalized, $"Carpeta personal protegida: {personalRoot}");
            }
        }

        // 7. Block user-defined exclusions
        foreach (var excluded in _userExcludedFolders)
        {
            if (IsSameOrChildOf(normalized, excluded))
            {
                return new SafetyValidationResult(false, normalized, $"Excluido por el usuario: {excluded}");
            }
        }

        // 8. Symlink / Junction protection for existing entries
        var symlinkCheck = CheckSymlinkSafety(normalized);
        if (!symlinkCheck.IsAllowed)
            return symlinkCheck;

        return new SafetyValidationResult(true, normalized);
    }

    private SafetyValidationResult CheckSymlinkSafety(string normalizedPath)
    {
        try
        {
            if (File.Exists(normalizedPath))
            {
                var info = new FileInfo(normalizedPath);
                if (info.Attributes.HasFlag(FileAttributes.ReparsePoint) || info.LinkTarget != null)
                {
                    return new SafetyValidationResult(false, normalizedPath, "Enlace simbólico bloqueado por seguridad.");
                }
            }
            else if (Directory.Exists(normalizedPath))
            {
                var info = new DirectoryInfo(normalizedPath);
                if (info.Attributes.HasFlag(FileAttributes.ReparsePoint) || info.LinkTarget != null)
                {
                    return new SafetyValidationResult(false, normalizedPath, "Carpeta junction/symlink bloqueada por seguridad.");
                }
            }

            // Also check parent directories up to user profile or drive root so we don't traverse through a symlinked parent
            var current = Directory.GetParent(normalizedPath);
            while (current != null)
            {
                if (current.Exists &&
                    (current.Attributes.HasFlag(FileAttributes.ReparsePoint) || current.LinkTarget != null))
                {
                    // Allow standard macOS /var -> /private/var or /tmp -> /private/tmp system links only if target is explicitly allowed,
                    // otherwise block unexpected symlinks inside user folders.
                    if (!string.IsNullOrEmpty(_userProfileRoot) && IsChildOf(current.FullName, _userProfileRoot))
                    {
                        return new SafetyValidationResult(
                            false,
                            normalizedPath,
                            $"Carpeta padre es un enlace simbólico ({current.FullName}).");
                    }
                }
                current = current.Parent;
            }
        }
        catch (Exception ex)
        {
            return new SafetyValidationResult(false, normalizedPath, $"Error verificando atributos de seguridad: {ex.Message}");
        }

        return new SafetyValidationResult(true, normalizedPath);
    }

    public bool IsSameOrChildOf(string candidate, string root)
    {
        var normCandidate = TrimTrailingSeparator(candidate);
        var normRoot = TrimTrailingSeparator(root);

        if (string.Equals(normCandidate, normRoot, _pathComparison))
            return true;

        return IsChildOf(normCandidate, normRoot);
    }

    public bool IsChildOf(string candidate, string root)
    {
        var normCandidate = TrimTrailingSeparator(candidate);
        var normRoot = TrimTrailingSeparator(root);

        if (normCandidate.Length <= normRoot.Length)
            return false;

        var sep = _os == SupportedOs.Windows ? '\\' : '/';
        var prefix = normRoot.EndsWith(sep)
            ? normRoot
            : normRoot + sep;

        return normCandidate.StartsWith(prefix, _pathComparison);
    }

    private static string NormalizeSafe(string path, SupportedOs os)
    {
        var expanded = Environment.ExpandEnvironmentVariables(path.Trim());
        if (os == DetectCurrentOs())
        {
            var full = Path.GetFullPath(expanded);
            return TrimTrailingSeparator(full);
        }

        // Cross-OS normalization (e.g., evaluating macOS/Linux rules while running on Windows)
        if (os is SupportedOs.MacOs or SupportedOs.Linux)
        {
            var posix = expanded.Replace('\\', '/');
            while (posix.Contains("//", StringComparison.Ordinal))
                posix = posix.Replace("//", "/", StringComparison.Ordinal);
            return posix.Length > 1 ? posix.TrimEnd('/') : posix;
        }

        var win = expanded.Replace('/', '\\');
        return win.Length > 3 ? win.TrimEnd('\\') : win;
    }

    private static string TrimTrailingSeparator(string path)
    {
        if (string.IsNullOrEmpty(path)) return path;
        var root = Path.GetPathRoot(path);
        if (string.Equals(path, root, StringComparison.Ordinal))
            return path;
        return path.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
    }

    private static List<string> BuildProtectedSystemRoots(SupportedOs os, string userProfile)
    {
        var list = new List<string>();

        void AddIfNotEmpty(string? path)
        {
            if (!string.IsNullOrWhiteSpace(path))
                list.Add(TrimTrailingSeparator(path));
        }

        if (os == SupportedOs.Windows)
        {
            var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (string.IsNullOrWhiteSpace(winDir)) winDir = @"C:\Windows";
            AddIfNotEmpty(winDir);
            AddIfNotEmpty(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
            AddIfNotEmpty(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
            AddIfNotEmpty(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)); // ProgramData
            AddIfNotEmpty(@"C:\Recovery");
            AddIfNotEmpty(@"C:\System Volume Information");
            AddIfNotEmpty(@"C:\$Recycle.Bin");

            if (!string.IsNullOrWhiteSpace(userProfile))
            {
                // Sensitive credentials & browser profiles
                AddIfNotEmpty(Path.Combine(userProfile, ".ssh"));
                AddIfNotEmpty(Path.Combine(userProfile, ".gnupg"));
                AddIfNotEmpty(Path.Combine(userProfile, ".aws"));
                AddIfNotEmpty(Path.Combine(userProfile, ".kube"));
                AddIfNotEmpty(Path.Combine(userProfile, ".azure"));
                AddIfNotEmpty(Path.Combine(userProfile, "AppData", "Roaming", "Microsoft", "Protect"));
                AddIfNotEmpty(Path.Combine(userProfile, "AppData", "Roaming", "Microsoft", "Credentials"));
                AddIfNotEmpty(Path.Combine(userProfile, "AppData", "Local", "Google", "Chrome", "User Data"));
                AddIfNotEmpty(Path.Combine(userProfile, "AppData", "Local", "Microsoft", "Edge", "User Data"));
                AddIfNotEmpty(Path.Combine(userProfile, "AppData", "Roaming", "Mozilla", "Firefox", "Profiles"));
            }
        }
        else if (os == SupportedOs.MacOs)
        {
            AddIfNotEmpty("/System");
            AddIfNotEmpty("/usr");
            AddIfNotEmpty("/bin");
            AddIfNotEmpty("/sbin");
            AddIfNotEmpty("/Applications");
            AddIfNotEmpty("/Library");
            AddIfNotEmpty("/Volumes");

            if (!string.IsNullOrWhiteSpace(userProfile))
            {
                AddIfNotEmpty(Path.Combine(userProfile, ".ssh"));
                AddIfNotEmpty(Path.Combine(userProfile, ".gnupg"));
                AddIfNotEmpty(Path.Combine(userProfile, ".aws"));
                AddIfNotEmpty(Path.Combine(userProfile, ".kube"));
                AddIfNotEmpty(Path.Combine(userProfile, ".azure"));
                AddIfNotEmpty(Path.Combine(userProfile, "Library", "Keychains"));
                AddIfNotEmpty(Path.Combine(userProfile, "Library", "Application Support", "Google", "Chrome"));
                AddIfNotEmpty(Path.Combine(userProfile, "Library", "Safari"));
                AddIfNotEmpty(Path.Combine(userProfile, "Library", "Application Support", "Firefox", "Profiles"));
            }
        }
        else
        {
            AddIfNotEmpty("/usr");
            AddIfNotEmpty("/bin");
            AddIfNotEmpty("/sbin");
            AddIfNotEmpty("/etc");
            AddIfNotEmpty("/boot");
            if (!string.IsNullOrWhiteSpace(userProfile))
            {
                AddIfNotEmpty(Path.Combine(userProfile, ".ssh"));
                AddIfNotEmpty(Path.Combine(userProfile, ".gnupg"));
            }
        }

        return list.Distinct(os == SupportedOs.Linux ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static List<string> BuildProtectedPersonalRoots(SupportedOs os, string userProfile)
    {
        var list = new List<string>();
        if (string.IsNullOrWhiteSpace(userProfile))
            return list;

        string[] personalFolders = ["Documents", "Desktop", "Pictures", "Music", "Movies", "Videos", "OneDrive", "iCloud Drive"];
        foreach (var folder in personalFolders)
        {
            list.Add(Path.Combine(userProfile, folder));
        }

        return list;
    }
}
