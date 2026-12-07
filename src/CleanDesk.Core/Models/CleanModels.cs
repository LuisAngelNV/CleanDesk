namespace CleanDesk.Core.Models;

public enum SupportedOs
{
    Windows,
    MacOs,
    Linux,
    Unknown
}

public enum FileCategory
{
    Installers,
    Archives,
    Documents,
    Images,
    AudioVideo,
    CodeAndData,
    Others
}

public enum RiskLevel
{
    Safe,
    Medium
}

public enum TargetGroup
{
    SystemTemp,
    UserCachesAndLogs,
    ThumbnailsAndMisc,
    DevCaches
}

public enum CleanActionMode
{
    DryRun,
    MoveToTrash,
    PermanentDelete
}

public sealed record SafetyValidationResult(
    bool IsAllowed,
    string NormalizedPath,
    string? BlockReason = null);

public sealed record ScannedFileItem(
    string FullPath,
    string Name,
    string Extension,
    long SizeBytes,
    DateTime LastModifiedUtc,
    DateTime LastAccessedUtc,
    FileCategory Category);

public sealed record CategoryGroupSummary(
    FileCategory Category,
    string DisplayName,
    long TotalBytes,
    int FileCount,
    IReadOnlyList<ScannedFileItem> Files);

public sealed record CleanTargetDefinition(
    string Id,
    string Name,
    string Description,
    TargetGroup Group,
    RiskLevel RiskLevel,
    CleanActionMode RecommendedAction,
    IReadOnlyList<string> CandidatePaths,
    IReadOnlyList<string>? FilePatterns = null,
    bool Recursive = true,
    bool IsDevCache = false);

public sealed record TargetItemEntry(
    string FullPath,
    long SizeBytes,
    DateTime LastModifiedUtc);

public sealed record ScannedTargetResult(
    CleanTargetDefinition Definition,
    IReadOnlyList<string> ResolvedRoots,
    IReadOnlyList<TargetItemEntry> Items,
    long TotalBytes,
    string? WarningMessage = null);

public sealed record CleanExecutionReport(
    CleanActionMode Mode,
    int TotalAttempted,
    int SucceededCount,
    int SkippedCount,
    int FailedCount,
    long FreedBytes,
    IReadOnlyList<string> Errors,
    DateTime TimestampUtc);

public sealed record OrganizeFilesReport(
    int MovedCount,
    int SkippedCount,
    int FailedCount,
    IReadOnlyList<string> Errors);

public sealed record AuditLogEntry(
    DateTime TimestampUtc,
    string Operation,
    string Mode,
    int ItemCount,
    long FreedBytes,
    string Summary,
    IReadOnlyList<string>? AffectedPaths = null,
    IReadOnlyList<string>? RemainingPaths = null,
    string? TargetAppName = null);

public sealed class CleanDeskConfig
{
    public List<string> UserExcludedFolders { get; set; } = [];
    public List<string> UserExcludedExtensions { get; set; } = [".kdbx", ".pem", ".key", ".pfx", ".p12"];
    public bool PreferTrashOverDelete { get; set; } = true;
    public bool IncludeDevCachesInQuickScan { get; set; } = false;
    public string? CustomDownloadsPath { get; set; }
}

public sealed record InstalledAppInfo(
    string Id,
    string Name,
    string Publisher,
    string Version,
    long EstimatedSizeBytes,
    string? InstallLocation,
    string? UninstallCommand,
    string? QuietUninstallCommand,
    string? BundleIdentifier,
    string SourceScope);

public enum RemnantKind
{
    AppDataFolder,
    CacheFolder,
    PreferencesFile,
    LogsFolder,
    ContainerOrSavedState,
    InstallFolderLeftover
}

public sealed record RemnantCandidate(
    string FullPath,
    string Name,
    RemnantKind Kind,
    long SizeBytes,
    bool IsDirectory,
    string MatchReason,
    bool RequiresManualReview = false);

public sealed record UninstallExecutionResult(
    bool Succeeded,
    string Message,
    int? ExitCode = null);

