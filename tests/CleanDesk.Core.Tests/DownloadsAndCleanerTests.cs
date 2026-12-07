using CleanDesk.Core.Abstractions;
using CleanDesk.Core.Models;
using CleanDesk.Core.Security;
using CleanDesk.Core.Services;
using CleanDesk.Core.Targets;

namespace CleanDesk.Core.Tests;

public sealed class DownloadsAndCleanerTests
{
    private sealed class FakeTrashService : ITrashService
    {
        public List<string> TrashedPaths { get; } = [];

        public Task<bool> MoveToTrashAsync(string path, CancellationToken cancellationToken = default)
        {
            TrashedPaths.Add(path);
            if (File.Exists(path))
                File.Delete(path);
            return Task.FromResult(true);
        }
    }

    [Fact]
    public async Task DownloadsScanner_Groups_By_Format_And_Skips_Protected_Extensions()
    {
        var sandbox = Path.Combine(Path.GetTempPath(), $"cleandesk_dl_{Guid.NewGuid():N}");
        Directory.CreateDirectory(sandbox);

        try
        {
            await File.WriteAllBytesAsync(Path.Combine(sandbox, "setup.exe"), new byte[1024]);
            await File.WriteAllBytesAsync(Path.Combine(sandbox, "app.dmg"), new byte[2048]);
            await File.WriteAllBytesAsync(Path.Combine(sandbox, "backup.zip"), new byte[512]);
            await File.WriteAllBytesAsync(Path.Combine(sandbox, "report.pdf"), new byte[256]);
            await File.WriteAllBytesAsync(Path.Combine(sandbox, "photo.png"), new byte[128]);
            await File.WriteAllBytesAsync(Path.Combine(sandbox, "secret.pem"), new byte[64]); // protected by default

            var guard = new SafetyGuard(new CleanDeskConfig());
            var scanner = new DownloadsScanner(guard);

            var groups = await scanner.ScanAsync(sandbox);

            Assert.DoesNotContain(groups.SelectMany(g => g.Files), f => f.Name == "secret.pem");

            var installers = Assert.Single(groups, g => g.Category == FileCategory.Installers);
            Assert.Equal(2, installers.FileCount);
            Assert.Equal(3072, installers.TotalBytes);

            var archives = Assert.Single(groups, g => g.Category == FileCategory.Archives);
            Assert.Equal(1, archives.FileCount);

            var docs = Assert.Single(groups, g => g.Category == FileCategory.Documents);
            Assert.Equal(1, docs.FileCount);

            var images = Assert.Single(groups, g => g.Category == FileCategory.Images);
            Assert.Equal(1, images.FileCount);
        }
        finally
        {
            Directory.Delete(sandbox, recursive: true);
        }
    }

    [Fact]
    public async Task CleanerService_DryRun_Does_Not_Modify_Files_And_Trash_Moves_Safely()
    {
        var sandbox = Path.Combine(Path.GetTempPath(), $"cleandesk_clean_{Guid.NewGuid():N}");
        var configDir = Path.Combine(sandbox, "_cfg");
        Directory.CreateDirectory(sandbox);

        try
        {
            var file1 = Path.Combine(sandbox, "old_installer.msi");
            var file2 = Path.Combine(sandbox, "cert.key"); // protected
            await File.WriteAllBytesAsync(file1, new byte[4096]);
            await File.WriteAllBytesAsync(file2, new byte[100]);

            var guard = new SafetyGuard(new CleanDeskConfig());
            var trash = new FakeTrashService();
            var audit = new AuditLogger(configDir);
            var cleaner = new CleanerService(guard, trash, audit);

            var dryReport = await cleaner.ExecuteCleanAsync(
                [file1, file2],
                CleanActionMode.DryRun,
                allowInsideDownloads: true,
                downloadsRoot: sandbox);

            Assert.Equal(1, dryReport.SucceededCount);
            Assert.Equal(1, dryReport.SkippedCount);
            Assert.Equal(4096, dryReport.FreedBytes);
            Assert.True(File.Exists(file1));
            Assert.Empty(trash.TrashedPaths);

            var trashReport = await cleaner.ExecuteCleanAsync(
                [file1, file2],
                CleanActionMode.MoveToTrash,
                allowInsideDownloads: true,
                downloadsRoot: sandbox,
                operationName: "Test Clean");

            Assert.Equal(1, trashReport.SucceededCount);
            Assert.Equal(1, trashReport.SkippedCount);
            Assert.False(File.Exists(file1));
            Assert.True(File.Exists(file2));
            Assert.Single(trash.TrashedPaths);

            var entries = audit.LoadEntries();
            Assert.Single(entries);
            Assert.Equal("Test Clean", entries[0].Operation);
        }
        finally
        {
            Directory.Delete(sandbox, recursive: true);
        }
    }

    [Fact]
    public async Task OrganizeDownloadsByFormat_Moves_Without_Overwriting_Collisions()
    {
        var sandbox = Path.Combine(Path.GetTempPath(), $"cleandesk_org_{Guid.NewGuid():N}");
        var docsDir = Path.Combine(sandbox, "Documentos");
        Directory.CreateDirectory(docsDir);

        try
        {
            await File.WriteAllTextAsync(Path.Combine(docsDir, "manual.pdf"), "existing");
            var incoming = Path.Combine(sandbox, "manual.pdf");
            await File.WriteAllTextAsync(incoming, "new-copy");

            var guard = new SafetyGuard(new CleanDeskConfig());
            var scanner = new DownloadsScanner(guard);
            var cleaner = new CleanerService(guard, new FakeTrashService());

            var groups = await scanner.ScanAsync(sandbox);
            var allFiles = groups.SelectMany(g => g.Files).ToList();

            var report = await cleaner.OrganizeDownloadsByFormatAsync(allFiles, sandbox);

            Assert.Equal(1, report.MovedCount);
            Assert.True(File.Exists(Path.Combine(docsDir, "manual.pdf")));
            Assert.True(File.Exists(Path.Combine(docsDir, "manual (1).pdf")));
            Assert.Equal("existing", await File.ReadAllTextAsync(Path.Combine(docsDir, "manual.pdf")));
            Assert.Equal("new-copy", await File.ReadAllTextAsync(Path.Combine(docsDir, "manual (1).pdf")));
        }
        finally
        {
            Directory.Delete(sandbox, recursive: true);
        }
    }

    [Fact]
    public async Task TempScanner_And_OsTargetRegistry_Return_Expected_OS_Definitions()
    {
        var winTargets = OsTargetRegistry.GetTargetsForOs(SupportedOs.Windows, @"C:\Users\Demo");
        var macTargets = OsTargetRegistry.GetTargetsForOs(SupportedOs.MacOs, "/Users/demo");

        Assert.Contains(winTargets, t => t.Id == "win-user-temp");
        Assert.Contains(macTargets, t => t.Id == "mac-user-caches");

        var sandboxTemp = Path.Combine(Path.GetTempPath(), $"cleandesk_tmp_{Guid.NewGuid():N}");
        Directory.CreateDirectory(sandboxTemp);

        try
        {
            await File.WriteAllBytesAsync(Path.Combine(sandboxTemp, "a.tmp"), new byte[300]);
            var customDef = new CleanTargetDefinition(
                Id: "sandbox-temp",
                Name: "Sandbox Temp",
                Description: "Test",
                Group: TargetGroup.SystemTemp,
                RiskLevel: RiskLevel.Safe,
                RecommendedAction: CleanActionMode.MoveToTrash,
                CandidatePaths: [sandboxTemp]);

            var scanner = new TempScanner(new SafetyGuard(new CleanDeskConfig()));
            var results = await scanner.ScanTargetsAsync([customDef]);

            var res = Assert.Single(results);
            Assert.Equal(300, res.TotalBytes);
            Assert.Single(res.Items);
        }
        finally
        {
            Directory.Delete(sandboxTemp, recursive: true);
        }
    }
}
