using CleanDesk.Core.Models;
using CleanDesk.Core.Security;

namespace CleanDesk.Core.Tests;

public sealed class SafetyGuardTests
{
    [Fact]
    public void Blocks_Windows_System_And_Credential_Paths()
    {
        var guard = new SafetyGuard(
            new CleanDeskConfig(),
            osOverride: SupportedOs.Windows,
            userProfileOverride: @"C:\Users\TestUser");

        Assert.False(guard.ValidatePath(@"C:\Windows\System32\kernel32.dll").IsAllowed);
        Assert.False(guard.ValidatePath(@"C:\Program Files\MyApp\app.exe").IsAllowed);
        Assert.False(guard.ValidatePath(@"C:\Users\TestUser\.ssh\id_ed25519").IsAllowed);
        Assert.False(guard.ValidatePath(@"C:\Users\TestUser\Documents\factura.pdf").IsAllowed);
        Assert.False(guard.ValidatePath(@"C:\Users\TestUser\AppData\Local\Google\Chrome\User Data\Default\Cookies").IsAllowed);
    }

    [Fact]
    public void Blocks_MacOs_System_And_Credential_Paths()
    {
        var guard = new SafetyGuard(
            new CleanDeskConfig(),
            osOverride: SupportedOs.MacOs,
            userProfileOverride: "/Users/testuser");

        Assert.False(guard.ValidatePath("/System/Library/CoreServices/Finder.app").IsAllowed);
        Assert.False(guard.ValidatePath("/Applications/Utilities/Terminal.app").IsAllowed);
        Assert.False(guard.ValidatePath("/Users/testuser/Library/Keychains/login.keychain-db").IsAllowed);
        Assert.False(guard.ValidatePath("/Users/testuser/.ssh/id_rsa").IsAllowed);
        Assert.False(guard.ValidatePath("/Users/testuser/Documents/thesis.docx").IsAllowed);
    }

    [Fact]
    public void Blocks_Drive_Root_User_Root_And_Downloads_Root_Itself()
    {
        var sandboxRoot = Path.Combine(Path.GetTempPath(), $"cleandesk_guard_{Guid.NewGuid():N}");
        var downloads = Path.Combine(sandboxRoot, "Downloads");
        Directory.CreateDirectory(downloads);

        try
        {
            var guard = new SafetyGuard(new CleanDeskConfig(), userProfileOverride: sandboxRoot);

            Assert.False(guard.ValidatePath(Path.GetPathRoot(sandboxRoot)!).IsAllowed);
            Assert.False(guard.ValidatePath(sandboxRoot).IsAllowed);
            Assert.False(guard.ValidatePath(downloads, allowInsideDownloads: true, downloadsRoot: downloads).IsAllowed);

            var insideFile = Path.Combine(downloads, "installer.exe");
            Assert.True(guard.ValidatePath(insideFile, allowInsideDownloads: true, downloadsRoot: downloads).IsAllowed);
        }
        finally
        {
            Directory.Delete(sandboxRoot, recursive: true);
        }
    }

    [Fact]
    public void Blocks_User_Excluded_Folders_And_Protected_Extensions()
    {
        var sandbox = Path.Combine(Path.GetTempPath(), $"cleandesk_excl_{Guid.NewGuid():N}");
        var excludedDir = Path.Combine(sandbox, "KeepForever");
        Directory.CreateDirectory(excludedDir);

        try
        {
            var config = new CleanDeskConfig
            {
                UserExcludedFolders = [excludedDir],
                UserExcludedExtensions = [".pem", ".kdbx", ".sqlite"]
            };

            var guard = new SafetyGuard(config);

            Assert.False(guard.ValidatePath(Path.Combine(excludedDir, "notes.txt")).IsAllowed);
            Assert.False(guard.ValidatePath(Path.Combine(sandbox, "server.pem")).IsAllowed);
            Assert.False(guard.ValidatePath(Path.Combine(sandbox, "vault.kdbx")).IsAllowed);
            Assert.False(guard.ValidatePath(Path.Combine(sandbox, "local.sqlite")).IsAllowed);
            Assert.True(guard.ValidatePath(Path.Combine(sandbox, "temp_archive.zip")).IsAllowed);
        }
        finally
        {
            Directory.Delete(sandbox, recursive: true);
        }
    }
}
