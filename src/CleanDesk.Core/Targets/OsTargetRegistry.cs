using CleanDesk.Core.Models;
using CleanDesk.Core.Security;

namespace CleanDesk.Core.Targets;

/// <summary>
/// Provides curated, user-level safe cleaning targets for Windows and macOS.
/// </summary>
public static class OsTargetRegistry
{
    public static IReadOnlyList<CleanTargetDefinition> GetTargetsForOs(
        SupportedOs? osOverride = null,
        string? userProfileOverride = null)
    {
        var os = osOverride ?? SafetyGuard.DetectCurrentOs();
        var userProfile = string.IsNullOrWhiteSpace(userProfileOverride)
            ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
            : userProfileOverride;

        var targets = new List<CleanTargetDefinition>();

        if (os == SupportedOs.Windows)
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrWhiteSpace(localAppData) && !string.IsNullOrWhiteSpace(userProfile))
                localAppData = Path.Combine(userProfile, "AppData", "Local");

            var userTemp = Path.GetTempPath();
            var localTemp = Path.Combine(localAppData, "Temp");
            var tempPaths = new[] { userTemp, localTemp }
                .Where(p => !string.IsNullOrWhiteSpace(p))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            targets.Add(new CleanTargetDefinition(
                Id: "win-user-temp",
                Name: "Archivos Temporales del Usuario (%TEMP%)",
                Description: "Archivos temporales creados por aplicaciones e instaladores en tu perfil.",
                Group: TargetGroup.SystemTemp,
                RiskLevel: RiskLevel.Safe,
                RecommendedAction: CleanActionMode.MoveToTrash,
                CandidatePaths: tempPaths));

            targets.Add(new CleanTargetDefinition(
                Id: "win-thumbcache",
                Name: "Caché de Miniaturas de Windows",
                Description: "Archivos thumbcache_*.db generados por el Explorador; se regeneran automáticamente.",
                Group: TargetGroup.ThumbnailsAndMisc,
                RiskLevel: RiskLevel.Safe,
                RecommendedAction: CleanActionMode.MoveToTrash,
                CandidatePaths: [Path.Combine(localAppData, "Microsoft", "Windows", "Explorer")],
                FilePatterns: ["thumbcache_*.db", "iconcache_*.db"],
                Recursive: false));

            targets.Add(new CleanTargetDefinition(
                Id: "win-crash-dumps",
                Name: "Volcados de Error (CrashDumps)",
                Description: "Reportes y volcados de cierres inesperados antiguos.",
                Group: TargetGroup.UserCachesAndLogs,
                RiskLevel: RiskLevel.Safe,
                RecommendedAction: CleanActionMode.MoveToTrash,
                CandidatePaths:
                [
                    Path.Combine(localAppData, "CrashDumps"),
                    Path.Combine(localAppData, "Microsoft", "Windows", "WER", "ReportArchive")
                ]));

            // Optional Dev Caches on Windows
            targets.Add(new CleanTargetDefinition(
                Id: "dev-nuget-cache",
                Name: "Caché Global de Paquetes NuGet (.NET)",
                Description: "Paquetes .nupkg descargados; se vuelven a descargar si un proyecto los requiere.",
                Group: TargetGroup.DevCaches,
                RiskLevel: RiskLevel.Medium,
                RecommendedAction: CleanActionMode.MoveToTrash,
                CandidatePaths: [Path.Combine(userProfile, ".nuget", "packages")],
                IsDevCache: true));

            targets.Add(new CleanTargetDefinition(
                Id: "dev-npm-cache-win",
                Name: "Caché de npm (Node.js)",
                Description: "Archivos en caché de npm-cache.",
                Group: TargetGroup.DevCaches,
                RiskLevel: RiskLevel.Medium,
                RecommendedAction: CleanActionMode.MoveToTrash,
                CandidatePaths: [Path.Combine(localAppData, "npm-cache")],
                IsDevCache: true));

            targets.Add(new CleanTargetDefinition(
                Id: "dev-pip-cache-win",
                Name: "Caché de pip (Python)",
                Description: "Paquetes wheel/tarball descargados por pip.",
                Group: TargetGroup.DevCaches,
                RiskLevel: RiskLevel.Medium,
                RecommendedAction: CleanActionMode.MoveToTrash,
                CandidatePaths: [Path.Combine(localAppData, "pip", "Cache")],
                IsDevCache: true));
        }
        else if (os == SupportedOs.MacOs)
        {
            targets.Add(new CleanTargetDefinition(
                Id: "mac-user-caches",
                Name: "Cachés de Usuario (~/Library/Caches)",
                Description: "Cachés de aplicaciones en el perfil del usuario (excluye navegadores protegidos).",
                Group: TargetGroup.UserCachesAndLogs,
                RiskLevel: RiskLevel.Safe,
                RecommendedAction: CleanActionMode.MoveToTrash,
                CandidatePaths: [Path.Combine(userProfile, "Library", "Caches")]));

            targets.Add(new CleanTargetDefinition(
                Id: "mac-user-logs",
                Name: "Registros de Usuario (~/Library/Logs)",
                Description: "Archivos de bitácora y diagnósticos de aplicaciones.",
                Group: TargetGroup.UserCachesAndLogs,
                RiskLevel: RiskLevel.Safe,
                RecommendedAction: CleanActionMode.MoveToTrash,
                CandidatePaths: [Path.Combine(userProfile, "Library", "Logs")]));

            targets.Add(new CleanTargetDefinition(
                Id: "mac-ds-store",
                Name: "Archivos .DS_Store en Descargas",
                Description: "Metadatos de vista del Finder dentro de Descargas.",
                Group: TargetGroup.ThumbnailsAndMisc,
                RiskLevel: RiskLevel.Safe,
                RecommendedAction: CleanActionMode.MoveToTrash,
                CandidatePaths: [Path.Combine(userProfile, "Downloads")],
                FilePatterns: [".DS_Store"],
                Recursive: true));

            // Optional Dev Caches on macOS
            targets.Add(new CleanTargetDefinition(
                Id: "mac-xcode-derived",
                Name: "Xcode DerivedData (Compilaciones)",
                Description: "Artefactos intermedios de compilación de Xcode (regenerables).",
                Group: TargetGroup.DevCaches,
                RiskLevel: RiskLevel.Medium,
                RecommendedAction: CleanActionMode.MoveToTrash,
                CandidatePaths: [Path.Combine(userProfile, "Library", "Developer", "Xcode", "DerivedData")],
                IsDevCache: true));

            targets.Add(new CleanTargetDefinition(
                Id: "mac-homebrew-cache",
                Name: "Caché de Homebrew",
                Description: "Descargas previas de fórmulas y casks en ~/Library/Caches/Homebrew.",
                Group: TargetGroup.DevCaches,
                RiskLevel: RiskLevel.Medium,
                RecommendedAction: CleanActionMode.MoveToTrash,
                CandidatePaths: [Path.Combine(userProfile, "Library", "Caches", "Homebrew")],
                IsDevCache: true));

            targets.Add(new CleanTargetDefinition(
                Id: "dev-nuget-cache-mac",
                Name: "Caché Global de Paquetes NuGet (.NET)",
                Description: "Paquetes .nupkg descargados en ~/.nuget/packages.",
                Group: TargetGroup.DevCaches,
                RiskLevel: RiskLevel.Medium,
                RecommendedAction: CleanActionMode.MoveToTrash,
                CandidatePaths: [Path.Combine(userProfile, ".nuget", "packages")],
                IsDevCache: true));

            targets.Add(new CleanTargetDefinition(
                Id: "dev-npm-cache-mac",
                Name: "Caché de npm (Node.js)",
                Description: "Caché local en ~/.npm.",
                Group: TargetGroup.DevCaches,
                RiskLevel: RiskLevel.Medium,
                RecommendedAction: CleanActionMode.MoveToTrash,
                CandidatePaths: [Path.Combine(userProfile, ".npm")],
                IsDevCache: true));
        }
        else
        {
            // Linux / fallback
            targets.Add(new CleanTargetDefinition(
                Id: "linux-user-cache",
                Name: "Caché de Usuario (~/.cache)",
                Description: "Cachés de usuario estándar en ~/.cache.",
                Group: TargetGroup.UserCachesAndLogs,
                RiskLevel: RiskLevel.Safe,
                RecommendedAction: CleanActionMode.MoveToTrash,
                CandidatePaths: [Path.Combine(userProfile, ".cache")]));
        }

        return targets;
    }
}
