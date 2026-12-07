using CleanDesk.Core.Abstractions;
using CleanDesk.Core.Models;
using CleanDesk.Core.Security;
using CleanDesk.Core.Services;

namespace CleanDesk.Core.Tests;

public sealed class InstalledAppsAndRemnantsTests
{
    private sealed class FakeDirTrashService : ITrashService
    {
        public List<string> TrashedPaths { get; } = [];

        public Task<bool> MoveToTrashAsync(string path, CancellationToken cancellationToken = default)
        {
            TrashedPaths.Add(path);
            if (File.Exists(path))
                File.Delete(path);
            else if (Directory.Exists(path))
                Directory.Delete(path, recursive: true);
            return Task.FromResult(true);
        }
    }

    [Fact]
    public void AppSafetyFilter_Filters_System_And_Critical_Windows_Entries()
    {
        Assert.True(AppSafetyFilter.IsSystemOrCriticalWindowsEntry("Some App", "Pub", null, "\"C:\\app\\uninst.exe\"", systemComponentFlag: 1));
        Assert.True(AppSafetyFilter.IsSystemOrCriticalWindowsEntry("Hotfix", "Microsoft", null, "\"C:\\uninst.exe\"", parentKeyName: "SomeParent"));
        Assert.True(AppSafetyFilter.IsSystemOrCriticalWindowsEntry("Security Update KB5034441", "Microsoft", null, "\"C:\\uninst.exe\""));
        Assert.True(AppSafetyFilter.IsSystemOrCriticalWindowsEntry("Microsoft Visual C++ 2022 X64 Minimum Runtime", "Microsoft", null, "MsiExec.exe /X{123}"));
        Assert.True(AppSafetyFilter.IsSystemOrCriticalWindowsEntry("Microsoft Edge WebView2 Runtime", "Microsoft", null, "\"C:\\setup.exe\""));
        Assert.True(AppSafetyFilter.IsSystemOrCriticalWindowsEntry("System Tool", "Corp", @"C:\Windows\System32", "\"C:\\uninst.exe\""));
        Assert.True(AppSafetyFilter.IsSystemOrCriticalWindowsEntry("App Without Uninstaller", "Corp", @"C:\Program Files\App", null));

        Assert.False(AppSafetyFilter.IsSystemOrCriticalWindowsEntry("VLC media player", "VideoLAN", @"C:\Program Files\VideoLAN\VLC", "\"C:\\Program Files\\VideoLAN\\VLC\\uninstall.exe\""));
        Assert.False(AppSafetyFilter.IsSystemOrCriticalWindowsEntry("7-Zip 24.08 (x64)", "Igor Pavlov", @"C:\Program Files\7-Zip", "\"C:\\Program Files\\7-Zip\\Uninstall.exe\""));
    }

    [Fact]
    public void AppSafetyFilter_Filters_System_MacOs_Apps_And_Splits_Commands()
    {
        Assert.True(AppSafetyFilter.IsSystemOrCriticalMacOsApp("com.apple.Safari", "Safari", "/Applications/Safari.app"));
        Assert.True(AppSafetyFilter.IsSystemOrCriticalMacOsApp("com.example.tool", "Tool", "/System/Applications/Tool.app"));
        Assert.True(AppSafetyFilter.IsSystemOrCriticalMacOsApp("com.example.util", "Util", "/Applications/Utilities/Util.app"));
        Assert.False(AppSafetyFilter.IsSystemOrCriticalMacOsApp("com.spotify.client", "Spotify", "/Applications/Spotify.app"));

        var (exe1, args1) = AppSafetyFilter.SplitCommandLine("\"C:\\Program Files\\App\\unins000.exe\" /SILENT /NORESTART");
        Assert.Equal(@"C:\Program Files\App\unins000.exe", exe1);
        Assert.Equal("/SILENT /NORESTART", args1);

        var (exe2, args2) = AppSafetyFilter.SplitCommandLine(@"C:\Program Files (x86)\MyApp\uninstall.exe /S");
        Assert.Equal(@"C:\Program Files (x86)\MyApp\uninstall.exe", exe2);
        Assert.Equal("/S", args2);

        var (exe3, args3) = AppSafetyFilter.SplitCommandLine("MsiExec.exe /X{11111111-2222-3333-4444-555555555555}");
        Assert.Equal("MsiExec.exe", exe3);
        Assert.Equal("/X{11111111-2222-3333-4444-555555555555}", args3);
    }

    [Fact]
    public async Task RemnantScanner_Finds_Windows_And_MacOs_Remnants_Without_Generic_Folders()
    {
        var sandboxProfile = Path.Combine(Path.GetTempPath(), $"cleandesk_rem_{Guid.NewGuid():N}");
        var localApp = Path.Combine(sandboxProfile, "AppData", "Local");
        var roamingApp = Path.Combine(sandboxProfile, "AppData", "Roaming");

        Directory.CreateDirectory(Path.Combine(localApp, "Spotify"));
        Directory.CreateDirectory(Path.Combine(roamingApp, "Spotify"));
        Directory.CreateDirectory(Path.Combine(localApp, "Microsoft"));
        Directory.CreateDirectory(Path.Combine(localApp, "CleanDesk"));

        await File.WriteAllBytesAsync(Path.Combine(localApp, "Spotify", "cache.dat"), new byte[512]);
        await File.WriteAllBytesAsync(Path.Combine(roamingApp, "Spotify", "prefs.json"), new byte[128]);
        await File.WriteAllBytesAsync(Path.Combine(localApp, "Microsoft", "keep.dat"), new byte[64]);

        try
        {
            var guard = new SafetyGuard(new CleanDeskConfig(), osOverride: SupportedOs.Windows, userProfileOverride: sandboxProfile);
            var scanner = new RemnantScanner(guard, osOverride: SupportedOs.Windows, userProfileOverride: sandboxProfile);

            var remnants = await scanner.ScanByQueryAsync("Spotify");
            Assert.Equal(2, remnants.Count);
            Assert.All(remnants, r => Assert.Equal("Spotify", r.Name));

            // Short queries (<4 chars) or generic names must return empty
            Assert.Empty(await scanner.ScanByQueryAsync("App"));
            Assert.Empty(await scanner.ScanByQueryAsync("Microsoft"));
            Assert.Empty(await scanner.ScanByQueryAsync("CleanDesk"));
        }
        finally
        {
            Directory.Delete(sandboxProfile, recursive: true);
        }
    }

    [Fact]
    public async Task CleanerService_Cleans_Remnant_Folder_Safely_And_Blocks_Excluded_Subfolder()
    {
        var sandbox = Path.Combine(Path.GetTempPath(), $"cleandesk_remclean_{Guid.NewGuid():N}");
        var remnantDir = Path.Combine(sandbox, "OldApp");
        var protectedSub = Path.Combine(remnantDir, "KeepMe");
        var cleanDir = Path.Combine(sandbox, "SafeOldApp");
        Directory.CreateDirectory(protectedSub);
        Directory.CreateDirectory(cleanDir);

        try
        {
            await File.WriteAllBytesAsync(Path.Combine(protectedSub, "important.txt"), new byte[100]);
            await File.WriteAllBytesAsync(Path.Combine(cleanDir, "leftover.bin"), new byte[2048]);

            var config = new CleanDeskConfig { UserExcludedFolders = [protectedSub] };
            var guard = new SafetyGuard(config);
            var trash = new FakeDirTrashService();
            var cleaner = new CleanerService(guard, trash);

            var report = await cleaner.ExecuteCleanAsync(
                [remnantDir, cleanDir],
                CleanActionMode.MoveToTrash,
                operationName: "Remnant Test");

            Assert.Equal(1, report.SucceededCount);
            Assert.Equal(1, report.SkippedCount);
            Assert.Equal(2048, report.FreedBytes);
            Assert.True(Directory.Exists(remnantDir));
            Assert.False(Directory.Exists(cleanDir));
            Assert.Single(trash.TrashedPaths);
        }
        finally
        {
            if (Directory.Exists(sandbox))
                Directory.Delete(sandbox, recursive: true);
        }
    }

    [Fact]
    public async Task RemnantScanner_Matches_Normalized_Publisher_Subfolder_And_Records_Audit_Paths()
    {
        var sandboxProfile = Path.Combine(Path.GetTempPath(), $"cleandesk_pub_{Guid.NewGuid():N}");
        var appleLocalSub = Path.Combine(sandboxProfile, "AppData", "Local", "Apple", "Apple Application Support");
        var auditDir = Path.Combine(sandboxProfile, "_audit");
        Directory.CreateDirectory(appleLocalSub);

        try
        {
            var dataFile = Path.Combine(appleLocalSub, "cache.db");
            await File.WriteAllBytesAsync(dataFile, new byte[256]);

            var app = new InstalledAppInfo(
                Id: "test-apple",
                Name: "Apple Application Support (32 bits)",
                Publisher: "Apple Inc.",
                Version: "4.3.2",
                EstimatedSizeBytes: 1024,
                InstallLocation: null,
                UninstallCommand: "MsiExec.exe /X{123}",
                QuietUninstallCommand: null,
                BundleIdentifier: null,
                SourceScope: "Test");

            var guard = new SafetyGuard(new CleanDeskConfig(), osOverride: SupportedOs.Windows, userProfileOverride: sandboxProfile);
            var scanner = new RemnantScanner(guard, osOverride: SupportedOs.Windows, userProfileOverride: sandboxProfile);

            var remnants = await scanner.ScanForAppAsync(app);
            var found = Assert.Single(remnants);
            Assert.Equal("Apple Application Support", found.Name);
            Assert.False(found.RequiresManualReview);

            var trash = new FakeDirTrashService();
            var audit = new AuditLogger(auditDir);
            var cleaner = new CleanerService(guard, trash, audit);

            var report = await cleaner.ExecuteCleanAsync([found.FullPath], CleanActionMode.MoveToTrash, operationName: "Remnant Audit");
            Assert.Equal(1, report.SucceededCount);

            var entries = audit.LoadEntries();
            var entry = Assert.Single(entries);
            Assert.NotNull(entry.AffectedPaths);
            Assert.Contains(found.FullPath, entry.AffectedPaths);
        }
        finally
        {
            if (Directory.Exists(sandboxProfile))
                Directory.Delete(sandboxProfile, recursive: true);
        }
    }
}
