using CleanDesk.Core.Abstractions;
using CleanDesk.Core.Classification;
using CleanDesk.Core.Models;
using CleanDesk.Core.Security;

namespace CleanDesk.Core.Services;

/// <summary>
/// Executes validated cleaning (DryRun, MoveToTrash, PermanentDelete) and
/// safe folder-by-format organization of Downloads.
/// </summary>
public sealed class CleanerService
{
    private readonly SafetyGuard _safetyGuard;
    private readonly ITrashService _trashService;
    private readonly AuditLogger? _auditLogger;

    public CleanerService(
        SafetyGuard safetyGuard,
        ITrashService trashService,
        AuditLogger? auditLogger = null)
    {
        _safetyGuard = safetyGuard;
        _trashService = trashService;
        _auditLogger = auditLogger;
    }

    public async Task<CleanExecutionReport> ExecuteCleanAsync(
        IEnumerable<string> filePaths,
        CleanActionMode mode,
        bool allowInsideDownloads = false,
        string? downloadsRoot = null,
        string operationName = "Limpieza",
        CancellationToken cancellationToken = default)
    {
        var paths = filePaths.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var processedPaths = new List<string>();
        var errors = new List<string>();
        int succeeded = 0;
        int skipped = 0;
        int failed = 0;
        long freedBytes = 0;

        foreach (var path in paths)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var validation = _safetyGuard.ValidatePath(path, allowInsideDownloads, downloadsRoot);
            if (!validation.IsAllowed)
            {
                skipped++;
                errors.Add($"Bloqueado ({Path.GetFileName(path)}): {validation.BlockReason}");
                continue;
            }

            var isFile = File.Exists(validation.NormalizedPath);
            var isDir = !isFile && Directory.Exists(validation.NormalizedPath);

            if (!isFile && !isDir)
            {
                skipped++;
                continue;
            }

            if (isDir && HasBlockedDescendant(validation.NormalizedPath))
            {
                skipped++;
                errors.Add($"Bloqueado ({Path.GetFileName(path)}): contiene subrutas protegidas o excluidas.");
                continue;
            }

            long size = 0;
            try
            {
                size = isFile
                    ? new FileInfo(validation.NormalizedPath).Length
                    : CalculateDirectorySize(validation.NormalizedPath, cancellationToken);
            }
            catch
            {
                // Ignore size read failures
            }

            if (mode == CleanActionMode.DryRun)
            {
                succeeded++;
                freedBytes += size;
                continue;
            }

            try
            {
                if (mode == CleanActionMode.MoveToTrash)
                {
                    var moved = await _trashService.MoveToTrashAsync(validation.NormalizedPath, cancellationToken);
                    if (moved)
                    {
                        succeeded++;
                        freedBytes += size;
                        processedPaths.Add(validation.NormalizedPath);
                    }
                    else
                    {
                        failed++;
                        errors.Add($"No se pudo enviar a Papelera: {validation.NormalizedPath}");
                    }
                }
                else if (mode == CleanActionMode.PermanentDelete)
                {
                    if (isFile)
                        File.Delete(validation.NormalizedPath);
                    else
                        Directory.Delete(validation.NormalizedPath, recursive: true);

                    succeeded++;
                    freedBytes += size;
                    processedPaths.Add(validation.NormalizedPath);
                }
            }
            catch (Exception ex)
            {
                failed++;
                errors.Add($"Error en '{Path.GetFileName(validation.NormalizedPath)}': {ex.Message}");
            }
        }

        var report = new CleanExecutionReport(
            Mode: mode,
            TotalAttempted: paths.Count,
            SucceededCount: succeeded,
            SkippedCount: skipped,
            FailedCount: failed,
            FreedBytes: freedBytes,
            Errors: errors,
            TimestampUtc: DateTime.UtcNow);

        if (mode != CleanActionMode.DryRun && _auditLogger != null && succeeded > 0)
        {
            await _auditLogger.AppendAsync(new AuditLogEntry(
                TimestampUtc: report.TimestampUtc,
                Operation: operationName,
                Mode: mode == CleanActionMode.MoveToTrash ? "Papelera" : "Eliminación directa",
                ItemCount: succeeded,
                FreedBytes: freedBytes,
                Summary: $"{operationName}: {succeeded} elementos procesados ({ByteFormatter.Format(freedBytes)}).",
                AffectedPaths: CapAuditPaths(processedPaths)), cancellationToken);
        }

        return report;
    }

    /// <summary>
    /// Moves selected Downloads files into categorized subfolders inside the Downloads root,
    /// appending a numeric suffix if a name collision occurs (never overwriting existing files).
    /// </summary>
    public async Task<OrganizeFilesReport> OrganizeDownloadsByFormatAsync(
        IEnumerable<ScannedFileItem> files,
        string downloadsRoot,
        CancellationToken cancellationToken = default)
    {
        var movedPaths = new List<string>();
        var errors = new List<string>();
        int moved = 0;
        int skipped = 0;
        int failed = 0;

        foreach (var item in files)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var validation = _safetyGuard.ValidatePath(
                item.FullPath,
                allowInsideDownloads: true,
                downloadsRoot: downloadsRoot);

            if (!validation.IsAllowed || !File.Exists(validation.NormalizedPath))
            {
                skipped++;
                if (!validation.IsAllowed)
                    errors.Add($"Bloqueado ({item.Name}): {validation.BlockReason}");
                continue;
            }

            var targetFolderName = FormatRegistry.GetOrganizeFolderName(item.Category);
            var targetDir = Path.Combine(downloadsRoot, targetFolderName);

            try
            {
                Directory.CreateDirectory(targetDir);

                var destPath = GetUniqueDestinationPath(targetDir, item.Name);
                // If file is already inside the exact destination folder, skip
                if (string.Equals(Path.GetDirectoryName(validation.NormalizedPath), Path.GetFullPath(targetDir), StringComparison.OrdinalIgnoreCase))
                {
                    skipped++;
                    continue;
                }

                File.Move(validation.NormalizedPath, destPath);
                moved++;
                movedPaths.Add($"{validation.NormalizedPath} -> {destPath}");
            }
            catch (Exception ex)
            {
                failed++;
                errors.Add($"No se pudo mover '{item.Name}': {ex.Message}");
            }
        }

        if (_auditLogger != null && moved > 0)
        {
            await _auditLogger.AppendAsync(new AuditLogEntry(
                TimestampUtc: DateTime.UtcNow,
                Operation: "Organizar Descargas",
                Mode: "Mover a subcarpetas",
                ItemCount: moved,
                FreedBytes: 0,
                Summary: $"Se organizaron {moved} archivos por formato dentro de Descargas.",
                AffectedPaths: CapAuditPaths(movedPaths)), cancellationToken);
        }

        return new OrganizeFilesReport(moved, skipped, failed, errors);
    }

    private static string GetUniqueDestinationPath(string directory, string fileName)
    {
        var candidate = Path.Combine(directory, fileName);
        if (!File.Exists(candidate))
            return candidate;

        var nameWithoutExt = Path.GetFileNameWithoutExtension(fileName);
        var ext = Path.GetExtension(fileName);
        int counter = 1;

        while (true)
        {
            var next = Path.Combine(directory, $"{nameWithoutExt} ({counter}){ext}");
            if (!File.Exists(next))
                return next;
            counter++;
        }
    }

    private bool HasBlockedDescendant(string directoryPath)
    {
        try
        {
            var opts = new EnumerationOptions
            {
                IgnoreInaccessible = true,
                RecurseSubdirectories = true
            };

            foreach (var entry in Directory.EnumerateFileSystemEntries(directoryPath, "*", opts))
            {
                if (!_safetyGuard.ValidatePath(entry).IsAllowed)
                    return true;
            }
        }
        catch
        {
            return true;
        }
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
                // Skip unreadable entries
            }
        }
        return total;
    }

    private static IReadOnlyList<string> CapAuditPaths(List<string> paths, int maxCount = 300)
    {
        if (paths.Count <= maxCount)
            return paths;

        var capped = paths.Take(maxCount).ToList();
        capped.Add($"... y {paths.Count - maxCount} elementos adicionales.");
        return capped;
    }
}
