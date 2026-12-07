using CleanDesk.Core.Models;
using CleanDesk.Core.Security;

namespace CleanDesk.Core.Services;

/// <summary>
/// Scans curated OS temporary and cache targets while strictly obeying SafetyGuard.
/// </summary>
public sealed class TempScanner
{
    private readonly SafetyGuard _safetyGuard;

    public TempScanner(SafetyGuard safetyGuard)
    {
        _safetyGuard = safetyGuard;
    }

    public Task<IReadOnlyList<ScannedTargetResult>> ScanTargetsAsync(
        IEnumerable<CleanTargetDefinition> definitions,
        CancellationToken cancellationToken = default)
    {
        return Task.Run<IReadOnlyList<ScannedTargetResult>>(() =>
        {
            var results = new List<ScannedTargetResult>();

            foreach (var def in definitions)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var resolvedRoots = new List<string>();
                var entries = new List<TargetItemEntry>();
                var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (var candidateRoot in def.CandidatePaths)
                {
                    if (string.IsNullOrWhiteSpace(candidateRoot) || !Directory.Exists(candidateRoot))
                        continue;

                    var rootCheck = _safetyGuard.ValidatePath(candidateRoot);
                    if (!rootCheck.IsAllowed)
                        continue;

                    resolvedRoots.Add(rootCheck.NormalizedPath);

                    var patterns = (def.FilePatterns != null && def.FilePatterns.Count > 0)
                        ? def.FilePatterns
                        : ["*"];

                    var enumOptions = new EnumerationOptions
                    {
                        IgnoreInaccessible = true,
                        RecurseSubdirectories = def.Recursive,
                        AttributesToSkip = FileAttributes.System | FileAttributes.ReparsePoint
                    };

                    foreach (var pattern in patterns)
                    {
                        IEnumerable<string> files;
                        try
                        {
                            files = Directory.EnumerateFiles(rootCheck.NormalizedPath, pattern, enumOptions);
                        }
                        catch
                        {
                            continue;
                        }

                        foreach (var file in files)
                        {
                            cancellationToken.ThrowIfCancellationRequested();

                            if (!seenPaths.Add(file))
                                continue;

                            var fileCheck = _safetyGuard.ValidatePath(file);
                            if (!fileCheck.IsAllowed)
                                continue;

                            try
                            {
                                var fi = new FileInfo(file);
                                if (!fi.Exists) continue;

                                entries.Add(new TargetItemEntry(
                                    FullPath: fi.FullName,
                                    SizeBytes: fi.Length,
                                    LastModifiedUtc: fi.LastWriteTimeUtc));
                            }
                            catch
                            {
                                // Skip locked or vanishing temp files gracefully
                            }
                        }
                    }
                }

                results.Add(new ScannedTargetResult(
                    Definition: def,
                    ResolvedRoots: resolvedRoots,
                    Items: entries,
                    TotalBytes: entries.Sum(e => e.SizeBytes),
                    WarningMessage: resolvedRoots.Count == 0 ? "Ruta no presente en este equipo." : null));
            }

            return results;
        }, cancellationToken);
    }
}
