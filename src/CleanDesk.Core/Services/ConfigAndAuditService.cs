using System.Text.Json;
using CleanDesk.Core.Models;

namespace CleanDesk.Core.Services;

public static class ByteFormatter
{
    private static readonly string[] Units = ["B", "KB", "MB", "GB", "TB"];

    public static string Format(long bytes)
    {
        if (bytes <= 0) return "0 B";
        double value = bytes;
        int idx = 0;
        while (value >= 1024 && idx < Units.Length - 1)
        {
            value /= 1024;
            idx++;
        }
        return idx == 0 ? $"{value:0} {Units[idx]}" : $"{value:0.##} {Units[idx]}";
    }
}

public sealed class ConfigService
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string _configPath;

    public ConfigService(string? baseDirectoryOverride = null)
    {
        var appData = baseDirectoryOverride
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CleanDesk");
        Directory.CreateDirectory(appData);
        _configPath = Path.Combine(appData, "config.json");
    }

    public CleanDeskConfig Load()
    {
        try
        {
            if (!File.Exists(_configPath))
                return new CleanDeskConfig();

            var json = File.ReadAllText(_configPath);
            return JsonSerializer.Deserialize<CleanDeskConfig>(json, JsonOptions) ?? new CleanDeskConfig();
        }
        catch
        {
            return new CleanDeskConfig();
        }
    }

    public void Save(CleanDeskConfig config)
    {
        var dir = Path.GetDirectoryName(_configPath);
        if (!string.IsNullOrEmpty(dir))
            Directory.CreateDirectory(dir);

        var json = JsonSerializer.Serialize(config, JsonOptions);
        File.WriteAllText(_configPath, json);
    }
}

public sealed class AuditLogger
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string _auditPath;

    public AuditLogger(string? baseDirectoryOverride = null)
    {
        var appData = baseDirectoryOverride
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CleanDesk");
        Directory.CreateDirectory(appData);
        _auditPath = Path.Combine(appData, "audit_log.json");
    }

    public IReadOnlyList<AuditLogEntry> LoadEntries()
    {
        try
        {
            if (!File.Exists(_auditPath))
                return Array.Empty<AuditLogEntry>();

            var json = File.ReadAllText(_auditPath);
            var entries = JsonSerializer.Deserialize<List<AuditLogEntry>>(json, JsonOptions) ?? [];
            return entries.OrderByDescending(e => e.TimestampUtc).ToList();
        }
        catch
        {
            return Array.Empty<AuditLogEntry>();
        }
    }

    public async Task AppendAsync(AuditLogEntry entry, CancellationToken cancellationToken = default)
    {
        var current = LoadEntries().ToList();
        current.Insert(0, entry);
        if (current.Count > 200)
            current = current.Take(200).ToList();

        var json = JsonSerializer.Serialize(current, JsonOptions);
        await File.WriteAllTextAsync(_auditPath, json, cancellationToken);
    }

    public void Clear()
    {
        if (File.Exists(_auditPath))
            File.Delete(_auditPath);
    }
}
