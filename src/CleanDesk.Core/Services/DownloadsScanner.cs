using CleanDesk.Core.Classification;
using CleanDesk.Core.Models;
using CleanDesk.Core.Security;

namespace CleanDesk.Core.Services;

/// <summary>
/// Scans the Downloads folder safely and groups files by format category.
/// </summary>
public sealed class DownloadsScanner
{
    private readonly SafetyGuard _safetyGuard;

    public DownloadsScanner(SafetyGuard safetyGuard)
    {
        _safetyGuard = safetyGuard;
    }

    public static string GetDefaultDownloadsPath()
    {
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(userProfile, "Downloads");
    }

    public Task<IReadOnlyList<CategoryGroupSummary>> ScanAsync(
        string downloadsFolder,
        bool includeSubdirectories = false,
        int minAgeDays = 0,
        long minSizeBytes = 0,
        CancellationToken cancellationToken = default)
    {
        return Task.Run<IReadOnlyList<CategoryGroupSummary>>(() =>
        {
            if (string.IsNullOrWhiteSpace(downloadsFolder) || !Directory.Exists(downloadsFolder))
                return Array.Empty<CategoryGroupSummary>();

            var searchOption = includeSubdirectories
                ? SearchOption.AllDirectories
                : SearchOption.TopDirectoryOnly;

            var cutoffUtc = minAgeDays > 0
                ? DateTime.UtcNow.AddDays(-minAgeDays)
                : DateTime.MaxValue;

            var itemsByCategory = new Dictionary<FileCategory, List<ScannedFileItem>>();
            foreach (FileCategory cat in Enum.GetValues<FileCategory>())
            {
                itemsByCategory[cat] = [];
            }

            var enumOptions = new EnumerationOptions
            {
                IgnoreInaccessible = true,
                RecurseSubdirectories = searchOption == SearchOption.AllDirectories,
                AttributesToSkip = FileAttributes.System | FileAttributes.ReparsePoint
            };

            foreach (var filePath in Directory.EnumerateFiles(downloadsFolder, "*", enumOptions))
            {
                cancellationToken.ThrowIfCancellationRequested();

                var validation = _safetyGuard.ValidatePath(
                    filePath,
                    allowInsideDownloads: true,
                    downloadsRoot: downloadsFolder);

                if (!validation.IsAllowed)
                    continue;

                FileInfo info;
                try
                {
                    info = new FileInfo(filePath);
                    if (!info.Exists) continue;
                }
                catch
                {
                    continue;
                }

                if (info.Length < minSizeBytes)
                    continue;

                var modifiedUtc = info.LastWriteTimeUtc;
                if (minAgeDays > 0 && modifiedUtc > cutoffUtc)
                    continue;

                var category = FormatRegistry.Classify(info.Name);
                itemsByCategory[category].Add(new ScannedFileItem(
                    FullPath: info.FullName,
                    Name: info.Name,
                    Extension: info.Extension.ToLowerInvariant(),
                    SizeBytes: info.Length,
                    LastModifiedUtc: modifiedUtc,
                    LastAccessedUtc: info.LastAccessTimeUtc,
                    Category: category));
            }

            var summaries = itemsByCategory
                .Where(kvp => kvp.Value.Count > 0)
                .Select(kvp =>
                {
                    var sorted = kvp.Value
                        .OrderByDescending(f => f.SizeBytes)
                        .ThenBy(f => f.Name, StringComparer.OrdinalIgnoreCase)
                        .ToList();

                    return new CategoryGroupSummary(
                        Category: kvp.Key,
                        DisplayName: FormatRegistry.GetDisplayName(kvp.Key),
                        TotalBytes: sorted.Sum(f => f.SizeBytes),
                        FileCount: sorted.Count,
                        Files: sorted);
                })
                .OrderByDescending(g => g.TotalBytes)
                .ToList();

            return summaries;
        }, cancellationToken);
    }
}
