using System.Collections.ObjectModel;
using System.Diagnostics;
using CleanDesk.Core.Abstractions;
using CleanDesk.Core.Models;
using CleanDesk.Core.Security;
using CleanDesk.Core.Services;
using CleanDesk.Core.Targets;
using CleanDesk.Platform;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CleanDesk.UI.ViewModels;

public enum NavSection
{
    Dashboard,
    Downloads,
    Temps,
    Apps,
    Exclusions
}

public sealed partial class MainWindowViewModel : ObservableObject
{
    private readonly ConfigService _configService;
    private readonly AuditLogger _auditLogger;
    private readonly ITrashService _trashService;
    private readonly IInstalledAppsService _installedAppsService;
    private readonly Func<Task<string?>> _pickFolderAsync;
    private CleanDeskConfig _config;
    private SafetyGuard _safetyGuard = null!;
    private DownloadsScanner _downloadsScanner = null!;
    private TempScanner _tempScanner = null!;
    private RemnantScanner _remnantScanner = null!;
    private CleanerService _cleanerService = null!;
    private CancellationTokenSource? _activeCts;

    [ObservableProperty] private NavSection _currentSection = NavSection.Dashboard;
    [ObservableProperty] private bool _isBusy;
    [ObservableProperty] private string _statusMessage = "Listo. Modo seguro activo (envío a Papelera por defecto).";
    [ObservableProperty] private string _lastActionReport = string.Empty;

    // Navigation active flags for clean compiled binding
    public bool IsDashboardActive => CurrentSection == NavSection.Dashboard;
    public bool IsDownloadsActive => CurrentSection == NavSection.Downloads;
    public bool IsTempsActive => CurrentSection == NavSection.Temps;
    public bool IsAppsActive => CurrentSection == NavSection.Apps;
    public bool IsExclusionsActive => CurrentSection == NavSection.Exclusions;

    // System & Dashboard Info
    public string DetectedOsName { get; }
    public string UserProfilePath { get; }
    [ObservableProperty] private string _diskSummary = string.Empty;
    [ObservableProperty] private string _downloadsQuickTotal = "Sin escanear";
    [ObservableProperty] private string _tempsQuickTotal = "Sin escanear";

    // Downloads Section
    [ObservableProperty] private string _downloadsPath;
    [ObservableProperty] private bool _includeSubdirectories;
    [ObservableProperty] private int _selectedAgeFilterIndex; // 0: Todos, 1: >7d, 2: >30d, 3: >90d
    [ObservableProperty] private string _searchFilter = string.Empty;
    [ObservableProperty] private CategoryGroupViewModel? _selectedCategory;
    [ObservableProperty] private string _downloadsSelectionSummary = "0 archivos seleccionados (0 B)";
    public ObservableCollection<CategoryGroupViewModel> DownloadCategories { get; } = [];
    public ObservableCollection<SelectableFileItem> VisibleCategoryFiles { get; } = [];
    public IReadOnlyList<string> AgeFilterOptions { get; } =
        ["Cualquier fecha", "Más de 7 días", "Más de 30 días", "Más de 90 días"];

    // Temps Section
    [ObservableProperty] private bool _includeDevCaches;
    [ObservableProperty] private bool _usePermanentDeleteForTemps;
    [ObservableProperty] private string _tempsSelectionSummary = "0 objetivos seleccionados (0 B)";
    public ObservableCollection<SelectableTempTargetViewModel> TempTargets { get; } = [];

    // Apps & Remnants Section
    private readonly List<InstalledAppViewModel> _allInstalledApps = [];
    [ObservableProperty] private string _appSearchFilter = string.Empty;
    [ObservableProperty] private string _remnantSearchQuery = string.Empty;
    [ObservableProperty] private InstalledAppViewModel? _selectedInstalledApp;
    [ObservableProperty] private string _appsQuickSummary = "Sin consultar";
    [ObservableProperty] private string _remnantsSelectionSummary = "0 remanentes seleccionados (0 B)";
    public ObservableCollection<InstalledAppViewModel> FilteredInstalledApps { get; } = [];
    public ObservableCollection<SelectableRemnantViewModel> FoundRemnants { get; } = [];

    // Exclusions & Audit Section
    [ObservableProperty] private string _newExclusionFolder = string.Empty;
    [ObservableProperty] private string _newProtectedExtension = string.Empty;
    [ObservableProperty] private bool _preferTrashOverDelete = true;
    public ObservableCollection<string> ProtectedSystemPaths { get; } = [];
    public ObservableCollection<string> UserExcludedFolders { get; } = [];
    public ObservableCollection<string> ProtectedExtensions { get; } = [];
    public ObservableCollection<AuditLogEntry> AuditEntries { get; } = [];
    [ObservableProperty] private AuditLogEntry? _selectedAuditEntry;
    public IReadOnlyList<string> SelectedAuditAffectedPaths => SelectedAuditEntry?.AffectedPaths ?? Array.Empty<string>();
    public IReadOnlyList<string> SelectedAuditRemainingPaths => SelectedAuditEntry?.RemainingPaths ?? Array.Empty<string>();
    public bool HasSelectedAuditRemainingPaths => SelectedAuditRemainingPaths.Count > 0;
    public bool CanReverifySelectedAuditApp => !string.IsNullOrWhiteSpace(SelectedAuditEntry?.TargetAppName);

    public MainWindowViewModel(Func<Task<string?>> pickFolderAsync)
    {
        _pickFolderAsync = pickFolderAsync;
        _configService = new ConfigService();
        _auditLogger = new AuditLogger();
        _trashService = TrashServiceFactory.CreateForCurrentOs();
        _installedAppsService = InstalledAppsServiceFactory.CreateForCurrentOs(_trashService);
        _config = _configService.Load();

        var os = SafetyGuard.DetectCurrentOs();
        DetectedOsName = os switch
        {
            SupportedOs.Windows => "Windows",
            SupportedOs.MacOs => "macOS",
            SupportedOs.Linux => "Linux",
            _ => "Desconocido"
        };

        UserProfilePath = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _downloadsPath = !string.IsNullOrWhiteSpace(_config.CustomDownloadsPath)
            ? _config.CustomDownloadsPath
            : DownloadsScanner.GetDefaultDownloadsPath();
        _preferTrashOverDelete = _config.PreferTrashOverDelete;
        _includeDevCaches = _config.IncludeDevCachesInQuickScan;

        RebuildCoreServices();
        LoadSystemDriveInfo();
        LoadExclusionsAndAudit();
    }

    partial void OnCurrentSectionChanged(NavSection value)
    {
        OnPropertyChanged(nameof(IsDashboardActive));
        OnPropertyChanged(nameof(IsDownloadsActive));
        OnPropertyChanged(nameof(IsTempsActive));
        OnPropertyChanged(nameof(IsAppsActive));
        OnPropertyChanged(nameof(IsExclusionsActive));
    }

    partial void OnAppSearchFilterChanged(string value)
    {
        RefreshFilteredApps();
    }

    partial void OnSelectedAuditEntryChanged(AuditLogEntry? value)
    {
        OnPropertyChanged(nameof(SelectedAuditAffectedPaths));
        OnPropertyChanged(nameof(SelectedAuditRemainingPaths));
        OnPropertyChanged(nameof(HasSelectedAuditRemainingPaths));
        OnPropertyChanged(nameof(CanReverifySelectedAuditApp));
    }

    partial void OnSelectedCategoryChanged(CategoryGroupViewModel? value)
    {
        RefreshVisibleFiles();
    }

    partial void OnSearchFilterChanged(string value)
    {
        RefreshVisibleFiles();
    }

    partial void OnPreferTrashOverDeleteChanged(bool value)
    {
        _config.PreferTrashOverDelete = value;
        _configService.Save(_config);
    }

    partial void OnIncludeDevCachesChanged(bool value)
    {
        _config.IncludeDevCachesInQuickScan = value;
        _configService.Save(_config);
    }

    private void RebuildCoreServices()
    {
        _safetyGuard = new SafetyGuard(_config);
        _downloadsScanner = new DownloadsScanner(_safetyGuard);
        _tempScanner = new TempScanner(_safetyGuard);
        _remnantScanner = new RemnantScanner(_safetyGuard);
        _cleanerService = new CleanerService(_safetyGuard, _trashService, _auditLogger);
    }

    private void LoadSystemDriveInfo()
    {
        try
        {
            var root = Path.GetPathRoot(UserProfilePath);
            if (!string.IsNullOrEmpty(root))
            {
                var drive = new DriveInfo(root);
                if (drive.IsReady)
                {
                    var used = drive.TotalSize - drive.AvailableFreeSpace;
                    DiskSummary = $"{drive.Name} — Libre: {ByteFormatter.Format(drive.AvailableFreeSpace)} de {ByteFormatter.Format(drive.TotalSize)} (Usado: {ByteFormatter.Format(used)})";
                    return;
                }
            }
        }
        catch
        {
            // Fallback
        }
        DiskSummary = "Información de disco no disponible";
    }

    private void LoadExclusionsAndAudit()
    {
        ProtectedSystemPaths.Clear();
        foreach (var p in _safetyGuard.ProtectedSystemRoots.Concat(_safetyGuard.ProtectedPersonalRoots))
            ProtectedSystemPaths.Add(p);

        UserExcludedFolders.Clear();
        foreach (var p in _config.UserExcludedFolders)
            UserExcludedFolders.Add(p);

        ProtectedExtensions.Clear();
        foreach (var ext in _config.UserExcludedExtensions)
            ProtectedExtensions.Add(ext);

        RefreshAuditEntries();
    }

    private void RefreshAuditEntries()
    {
        AuditEntries.Clear();
        foreach (var entry in _auditLogger.LoadEntries())
            AuditEntries.Add(entry);
        SelectedAuditEntry = AuditEntries.FirstOrDefault();
    }

    [RelayCommand]
    private void Navigate(NavSection section)
    {
        CurrentSection = section;
    }

    [RelayCommand]
    private void CancelActiveOperation()
    {
        _activeCts?.Cancel();
        StatusMessage = "Cancelando operación en curso...";
    }

    [RelayCommand]
    private async Task RunQuickScanAsync()
    {
        await ScanDownloadsAsync();
        await ScanTempsAsync();
        StatusMessage = "Escaneo rápido completado. Revisa Descargas o Temporales antes de limpiar.";
    }

    [RelayCommand]
    private async Task BrowseDownloadsFolderAsync()
    {
        var picked = await _pickFolderAsync();
        if (!string.IsNullOrWhiteSpace(picked))
        {
            DownloadsPath = picked;
            _config.CustomDownloadsPath = picked;
            _configService.Save(_config);
            await ScanDownloadsAsync();
        }
    }

    [RelayCommand]
    private async Task ScanDownloadsAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        _activeCts = new CancellationTokenSource();
        StatusMessage = $"Escaneando descargas en {DownloadsPath}...";

        try
        {
            int minAge = SelectedAgeFilterIndex switch
            {
                1 => 7,
                2 => 30,
                3 => 90,
                _ => 0
            };

            var groups = await _downloadsScanner.ScanAsync(
                DownloadsPath,
                IncludeSubdirectories,
                minAgeDays: minAge,
                cancellationToken: _activeCts.Token);

            DownloadCategories.Clear();
            foreach (var g in groups)
                DownloadCategories.Add(new CategoryGroupViewModel(g, UpdateDownloadsSelectionSummary));

            SelectedCategory = DownloadCategories.FirstOrDefault();

            var totalBytes = groups.Sum(g => g.TotalBytes);
            var totalCount = groups.Sum(g => g.FileCount);
            DownloadsQuickTotal = $"{totalCount} archivos ({ByteFormatter.Format(totalBytes)})";
            UpdateDownloadsSelectionSummary();
            StatusMessage = $"Descargas escaneadas: {totalCount} archivos en {groups.Count} categorías.";
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "Escaneo de Descargas cancelado.";
        }
        catch (Exception ex)
        {
            StatusMessage = $"Error al escanear Descargas: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
            _activeCts?.Dispose();
            _activeCts = null;
        }
    }

    private void RefreshVisibleFiles()
    {
        VisibleCategoryFiles.Clear();
        if (SelectedCategory == null) return;

        var filter = SearchFilter?.Trim() ?? string.Empty;
        foreach (var file in SelectedCategory.Files)
        {
            if (string.IsNullOrEmpty(filter) ||
                file.Name.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                file.Extension.Contains(filter, StringComparison.OrdinalIgnoreCase))
            {
                VisibleCategoryFiles.Add(file);
            }
        }
    }

    [RelayCommand]
    private void SelectAllInCurrentCategory()
    {
        foreach (var f in VisibleCategoryFiles)
            f.IsSelected = true;
    }

    [RelayCommand]
    private void ClearSelectionInCurrentCategory()
    {
        foreach (var f in VisibleCategoryFiles)
            f.IsSelected = false;
    }

    [RelayCommand]
    private void ClearAllDownloadsSelection()
    {
        foreach (var cat in DownloadCategories)
            foreach (var f in cat.Files)
                f.IsSelected = false;
    }

    private List<SelectableFileItem> GetSelectedDownloadItems() =>
        DownloadCategories.SelectMany(c => c.Files).Where(f => f.IsSelected).ToList();

    private void UpdateDownloadsSelectionSummary()
    {
        var selected = GetSelectedDownloadItems();
        var bytes = selected.Sum(f => f.SizeBytes);
        DownloadsSelectionSummary = $"{selected.Count} archivos seleccionados ({ByteFormatter.Format(bytes)})";
    }

    [RelayCommand]
    private async Task DryRunDownloadsAsync()
    {
        await ExecuteDownloadsCleanInternalAsync(CleanActionMode.DryRun);
    }

    [RelayCommand]
    private async Task TrashSelectedDownloadsAsync()
    {
        var mode = PreferTrashOverDelete ? CleanActionMode.MoveToTrash : CleanActionMode.PermanentDelete;
        await ExecuteDownloadsCleanInternalAsync(mode);
    }

    private async Task ExecuteDownloadsCleanInternalAsync(CleanActionMode mode)
    {
        var selected = GetSelectedDownloadItems();
        if (selected.Count == 0)
        {
            StatusMessage = "Selecciona al menos un archivo de Descargas.";
            return;
        }

        if (IsBusy) return;
        IsBusy = true;
        _activeCts = new CancellationTokenSource();

        try
        {
            var report = await _cleanerService.ExecuteCleanAsync(
                selected.Select(s => s.FullPath),
                mode,
                allowInsideDownloads: true,
                downloadsRoot: DownloadsPath,
                operationName: "Limpieza de Descargas",
                cancellationToken: _activeCts.Token);

            LastActionReport = mode == CleanActionMode.DryRun
                ? $"[Simulación] Se procesarían {report.SucceededCount} archivos y se liberarían {ByteFormatter.Format(report.FreedBytes)}."
                : $"Limpieza completada ({(mode == CleanActionMode.MoveToTrash ? "Papelera" : "Eliminación")}): {report.SucceededCount} archivos ({ByteFormatter.Format(report.FreedBytes)}). Omitidos/Bloqueados: {report.SkippedCount}, Fallos: {report.FailedCount}.";

            StatusMessage = LastActionReport;

            if (mode != CleanActionMode.DryRun)
            {
                RefreshAuditEntries();
                LoadSystemDriveInfo();
                IsBusy = false;
                await ScanDownloadsAsync();
            }
        }
        finally
        {
            IsBusy = false;
            _activeCts?.Dispose();
            _activeCts = null;
        }
    }

    [RelayCommand]
    private async Task OrganizeSelectedDownloadsAsync()
    {
        var selected = GetSelectedDownloadItems();
        if (selected.Count == 0)
        {
            StatusMessage = "Selecciona los archivos que deseas organizar en subcarpetas por formato.";
            return;
        }

        if (IsBusy) return;
        IsBusy = true;
        _activeCts = new CancellationTokenSource();

        try
        {
            var result = await _cleanerService.OrganizeDownloadsByFormatAsync(
                selected.Select(s => s.Model),
                DownloadsPath,
                _activeCts.Token);

            LastActionReport = $"Organización completada: {result.MovedCount} archivos movidos a subcarpetas por formato. Omitidos: {result.SkippedCount}, Errores: {result.FailedCount}.";
            StatusMessage = LastActionReport;
            RefreshAuditEntries();
            IsBusy = false;
            await ScanDownloadsAsync();
        }
        finally
        {
            IsBusy = false;
            _activeCts?.Dispose();
            _activeCts = null;
        }
    }

    [RelayCommand]
    private async Task ScanTempsAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        _activeCts = new CancellationTokenSource();
        StatusMessage = $"Analizando rutas temporales seguras para {DetectedOsName}...";

        try
        {
            var definitions = OsTargetRegistry.GetTargetsForOs()
                .Where(d => IncludeDevCaches || !d.IsDevCache)
                .ToList();

            var results = await _tempScanner.ScanTargetsAsync(definitions, _activeCts.Token);

            TempTargets.Clear();
            foreach (var res in results)
                TempTargets.Add(new SelectableTempTargetViewModel(res, UpdateTempsSelectionSummary));

            var totalBytes = results.Sum(r => r.TotalBytes);
            var totalItems = results.Sum(r => r.Items.Count);
            TempsQuickTotal = $"{totalItems} elementos ({ByteFormatter.Format(totalBytes)})";
            UpdateTempsSelectionSummary();
            StatusMessage = $"Temporales analizados: {ByteFormatter.Format(totalBytes)} detectados en {results.Count} módulos.";
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "Análisis de temporales cancelado.";
        }
        finally
        {
            IsBusy = false;
            _activeCts?.Dispose();
            _activeCts = null;
        }
    }

    private void UpdateTempsSelectionSummary()
    {
        var selected = TempTargets.Where(t => t.IsSelected).ToList();
        var bytes = selected.Sum(t => t.TotalBytes);
        TempsSelectionSummary = $"{selected.Count} módulos seleccionados ({ByteFormatter.Format(bytes)})";
    }

    [RelayCommand]
    private async Task DryRunTempsAsync()
    {
        await ExecuteTempsCleanInternalAsync(CleanActionMode.DryRun);
    }

    [RelayCommand]
    private async Task CleanSelectedTempsAsync()
    {
        var mode = UsePermanentDeleteForTemps || !PreferTrashOverDelete
            ? CleanActionMode.PermanentDelete
            : CleanActionMode.MoveToTrash;
        await ExecuteTempsCleanInternalAsync(mode);
    }

    private async Task ExecuteTempsCleanInternalAsync(CleanActionMode mode)
    {
        var selectedTargets = TempTargets.Where(t => t.IsSelected).ToList();
        var paths = selectedTargets.SelectMany(t => t.Result.Items.Select(i => i.FullPath)).ToList();

        if (paths.Count == 0)
        {
            StatusMessage = "No hay elementos temporales seleccionados para limpiar.";
            return;
        }

        if (IsBusy) return;
        IsBusy = true;
        _activeCts = new CancellationTokenSource();

        try
        {
            var report = await _cleanerService.ExecuteCleanAsync(
                paths,
                mode,
                allowInsideDownloads: false,
                downloadsRoot: null,
                operationName: "Limpieza de Temporales",
                cancellationToken: _activeCts.Token);

            LastActionReport = mode == CleanActionMode.DryRun
                ? $"[Simulación Temporales] Se limpiarían {report.SucceededCount} archivos ({ByteFormatter.Format(report.FreedBytes)}). Omitidos por estar en uso/protegidos: {report.SkippedCount}."
                : $"Temporales procesados ({(mode == CleanActionMode.MoveToTrash ? "Papelera" : "Borrado directo")}): {report.SucceededCount} archivos ({ByteFormatter.Format(report.FreedBytes)}). En uso/omitidos: {report.SkippedCount + report.FailedCount}.";

            StatusMessage = LastActionReport;

            if (mode != CleanActionMode.DryRun)
            {
                RefreshAuditEntries();
                LoadSystemDriveInfo();
                IsBusy = false;
                await ScanTempsAsync();
            }
        }
        finally
        {
            IsBusy = false;
            _activeCts?.Dispose();
            _activeCts = null;
        }
    }

    [RelayCommand]
    private async Task BrowseAndAddExclusionFolderAsync()
    {
        var picked = await _pickFolderAsync();
        if (!string.IsNullOrWhiteSpace(picked))
        {
            NewExclusionFolder = picked;
            AddExclusionFolder();
        }
    }

    [RelayCommand]
    private void AddExclusionFolder()
    {
        var path = NewExclusionFolder?.Trim();
        if (string.IsNullOrWhiteSpace(path)) return;

        if (!_config.UserExcludedFolders.Contains(path, StringComparer.OrdinalIgnoreCase))
        {
            _config.UserExcludedFolders.Add(path);
            _configService.Save(_config);
            RebuildCoreServices();
            LoadExclusionsAndAudit();
            StatusMessage = $"Carpeta excluida agregada: {path}";
        }
        NewExclusionFolder = string.Empty;
    }

    [RelayCommand]
    private void RemoveExclusionFolder(string? folder)
    {
        if (string.IsNullOrWhiteSpace(folder)) return;
        if (_config.UserExcludedFolders.Remove(folder))
        {
            _configService.Save(_config);
            RebuildCoreServices();
            LoadExclusionsAndAudit();
            StatusMessage = $"Exclusión eliminada: {folder}";
        }
    }

    [RelayCommand]
    private void AddProtectedExtension()
    {
        var ext = NewProtectedExtension?.Trim();
        if (string.IsNullOrWhiteSpace(ext)) return;
        if (!ext.StartsWith('.')) ext = "." + ext;
        ext = ext.ToLowerInvariant();

        if (!_config.UserExcludedExtensions.Contains(ext, StringComparer.OrdinalIgnoreCase))
        {
            _config.UserExcludedExtensions.Add(ext);
            _configService.Save(_config);
            RebuildCoreServices();
            LoadExclusionsAndAudit();
            StatusMessage = $"Extensión protegida agregada: {ext}";
        }
        NewProtectedExtension = string.Empty;
    }

    [RelayCommand]
    private void RemoveProtectedExtension(string? ext)
    {
        if (string.IsNullOrWhiteSpace(ext)) return;
        if (_config.UserExcludedExtensions.Remove(ext))
        {
            _configService.Save(_config);
            RebuildCoreServices();
            LoadExclusionsAndAudit();
            StatusMessage = $"Extensión removida de exclusiones: {ext}";
        }
    }

    [RelayCommand]
    private void ClearAuditLog()
    {
        _auditLogger.Clear();
        RefreshAuditEntries();
        StatusMessage = "Bitácora de operaciones limpiada.";
    }

    [RelayCommand]
    private async Task LoadInstalledAppsAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        _activeCts = new CancellationTokenSource();
        StatusMessage = "Consultando aplicaciones instaladas por el usuario (excluyendo componentes del sistema)...";

        try
        {
            var apps = await _installedAppsService.GetInstalledAppsAsync(_activeCts.Token);
            _allInstalledApps.Clear();
            foreach (var app in apps)
                _allInstalledApps.Add(new InstalledAppViewModel(app));

            RefreshFilteredApps();
            SelectedInstalledApp = FilteredInstalledApps.FirstOrDefault();
            AppsQuickSummary = $"{_allInstalledApps.Count} aplicaciones de usuario";
            StatusMessage = $"Se encontraron {_allInstalledApps.Count} aplicaciones instaladas (sistema y runtimes excluidos).";
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "Consulta de aplicaciones cancelada.";
        }
        catch (Exception ex)
        {
            StatusMessage = $"Error consultando aplicaciones: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
            _activeCts?.Dispose();
            _activeCts = null;
        }
    }

    private void RefreshFilteredApps()
    {
        FilteredInstalledApps.Clear();
        var filter = AppSearchFilter?.Trim() ?? string.Empty;

        foreach (var app in _allInstalledApps)
        {
            if (string.IsNullOrEmpty(filter) ||
                app.Name.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                app.Publisher.Contains(filter, StringComparison.OrdinalIgnoreCase))
            {
                FilteredInstalledApps.Add(app);
            }
        }
    }

    [RelayCommand]
    private async Task UninstallSelectedAppAsync()
    {
        var selected = SelectedInstalledApp;
        if (selected == null)
        {
            StatusMessage = "Selecciona primero una aplicación de la lista.";
            return;
        }

        if (IsBusy) return;
        IsBusy = true;
        _activeCts = new CancellationTokenSource();
        StatusMessage = $"Ejecutando desinstalador de '{selected.Name}'...";

        try
        {
            var appModel = selected.Model;
            var result = await _installedAppsService.UninstallAsync(appModel, _activeCts.Token);
            LastActionReport = result.Message;
            StatusMessage = result.Message;

            if (result.Succeeded)
            {
                // Automatically scan for leftover remnants / residual install folders right after uninstall
                var remnants = await _remnantScanner.ScanForAppAsync(appModel, _activeCts.Token);

                var affected = new List<string> { $"Programa desinstalado: {appModel.Name} (v{appModel.Version})" };
                if (!string.IsNullOrWhiteSpace(appModel.InstallLocation))
                    affected.Add($"Ruta original: {appModel.InstallLocation}");

                var remaining = remnants
                    .Select(r => $"{r.FullPath} ({ByteFormatter.Format(r.SizeBytes)}) [{(r.RequiresManualReview ? "Revisión manual/Admin" : "Limpiable en CleanDesk")}]")
                    .ToList();

                var summary = remnants.Count > 0
                    ? $"Desinstalado '{appModel.Name}'. Se detectaron {remnants.Count} posibles residuos/carpetas aún en disco."
                    : $"Desinstalado '{appModel.Name}'. No se detectaron carpetas residuales en AppData/Library ni en su ubicación original.";

                await _auditLogger.AppendAsync(new AuditLogEntry(
                    TimestampUtc: DateTime.UtcNow,
                    Operation: "Desinstalar Aplicación",
                    Mode: DetectedOsName,
                    ItemCount: 1,
                    FreedBytes: appModel.EstimatedSizeBytes,
                    Summary: summary,
                    AffectedPaths: affected,
                    RemainingPaths: remaining,
                    TargetAppName: appModel.Name), _activeCts.Token);

                RefreshAuditEntries();
                LoadSystemDriveInfo();

                PopulateRemnants(remnants, appModel.Name);
                var remnantNote = remnants.Count > 0
                    ? $"Se detectaron {remnants.Count} posibles remanentes ({ByteFormatter.Format(remnants.Sum(r => r.SizeBytes))}). Revísalos abajo o en la Bitácora."
                    : "No se detectaron carpetas residuales tras desinstalar.";

                LastActionReport = $"{result.Message} {remnantNote}";

                // Refresh installed apps without hiding the remnant summary
                var refreshedApps = await _installedAppsService.GetInstalledAppsAsync(_activeCts.Token);
                _allInstalledApps.Clear();
                foreach (var app in refreshedApps)
                    _allInstalledApps.Add(new InstalledAppViewModel(app));
                RefreshFilteredApps();
                SelectedInstalledApp = FilteredInstalledApps.FirstOrDefault();
                AppsQuickSummary = $"{_allInstalledApps.Count} aplicaciones de usuario";
                StatusMessage = LastActionReport;
            }
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "Desinstalación cancelada.";
        }
        finally
        {
            IsBusy = false;
            _activeCts?.Dispose();
            _activeCts = null;
        }
    }

    [RelayCommand]
    private async Task ScanRemnantsForSelectedAppAsync()
    {
        var selected = SelectedInstalledApp;
        if (selected == null)
        {
            StatusMessage = "Selecciona una aplicación o escribe un nombre en el buscador de remanentes.";
            return;
        }

        if (IsBusy) return;
        IsBusy = true;
        _activeCts = new CancellationTokenSource();
        StatusMessage = $"Buscando remanentes de '{selected.Name}' en carpetas de usuario...";

        try
        {
            var remnants = await _remnantScanner.ScanForAppAsync(selected.Model, _activeCts.Token);
            PopulateRemnants(remnants, selected.Name);
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "Búsqueda de remanentes cancelada.";
        }
        finally
        {
            IsBusy = false;
            _activeCts?.Dispose();
            _activeCts = null;
        }
    }

    [RelayCommand]
    private async Task ScanRemnantsByQueryAsync()
    {
        var query = RemnantSearchQuery?.Trim();
        if (string.IsNullOrWhiteSpace(query) || query.Length < 4)
        {
            StatusMessage = "Escribe al menos 4 caracteres del nombre del programa para buscar remanentes de forma segura.";
            return;
        }

        if (IsBusy) return;
        IsBusy = true;
        _activeCts = new CancellationTokenSource();
        StatusMessage = $"Buscando remanentes huérfanos para '{query}'...";

        try
        {
            var remnants = await _remnantScanner.ScanByQueryAsync(query, _activeCts.Token);
            PopulateRemnants(remnants, query);
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "Búsqueda de remanentes cancelada.";
        }
        finally
        {
            IsBusy = false;
            _activeCts?.Dispose();
            _activeCts = null;
        }
    }

    private void PopulateRemnants(IReadOnlyList<RemnantCandidate> remnants, string targetName)
    {
        FoundRemnants.Clear();
        foreach (var r in remnants)
            FoundRemnants.Add(new SelectableRemnantViewModel(r, UpdateRemnantsSelectionSummary));

        UpdateRemnantsSelectionSummary();
        var totalBytes = remnants.Sum(r => r.SizeBytes);
        StatusMessage = remnants.Count > 0
            ? $"Se encontraron {remnants.Count} posibles remanentes de '{targetName}' ({ByteFormatter.Format(totalBytes)}). Revísalos antes de limpiar."
            : $"No se encontraron remanentes de '{targetName}' en carpetas de usuario.";
    }

    [RelayCommand]
    private void SelectAllRemnants()
    {
        foreach (var r in FoundRemnants)
        {
            if (r.CanAutoClean)
                r.IsSelected = true;
        }
    }

    [RelayCommand]
    private void OpenPathInExplorer(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;

        // Strip trailing size/status annotations if invoked from a formatted Bitácora string
        var cleanPath = path;
        var idx = cleanPath.IndexOf(" (", StringComparison.Ordinal);
        if (idx > 0 && !Directory.Exists(cleanPath) && !File.Exists(cleanPath))
            cleanPath = cleanPath[..idx];

        var target = Directory.Exists(cleanPath)
            ? cleanPath
            : File.Exists(cleanPath)
                ? Path.GetDirectoryName(cleanPath)
                : null;

        if (string.IsNullOrWhiteSpace(target) || !Directory.Exists(target))
        {
            StatusMessage = "La carpeta ya no existe en disco.";
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = target,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            StatusMessage = $"No se pudo abrir la ubicación: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task ReverifyAuditEntryRemnantsAsync()
    {
        var appName = SelectedAuditEntry?.TargetAppName;
        if (string.IsNullOrWhiteSpace(appName)) return;

        RemnantSearchQuery = appName;
        CurrentSection = NavSection.Apps;
        await ScanRemnantsByQueryAsync();
    }

    [RelayCommand]
    private void ClearRemnantsSelection()
    {
        foreach (var r in FoundRemnants)
            r.IsSelected = false;
    }

    private void UpdateRemnantsSelectionSummary()
    {
        var selected = FoundRemnants.Where(r => r.IsSelected).ToList();
        var bytes = selected.Sum(r => r.SizeBytes);
        RemnantsSelectionSummary = $"{selected.Count} remanentes seleccionados ({ByteFormatter.Format(bytes)})";
    }

    [RelayCommand]
    private async Task DryRunRemnantsAsync()
    {
        await ExecuteRemnantsCleanAsync(CleanActionMode.DryRun);
    }

    [RelayCommand]
    private async Task CleanSelectedRemnantsAsync()
    {
        var mode = PreferTrashOverDelete ? CleanActionMode.MoveToTrash : CleanActionMode.PermanentDelete;
        await ExecuteRemnantsCleanAsync(mode);
    }

    private async Task ExecuteRemnantsCleanAsync(CleanActionMode mode)
    {
        var selected = FoundRemnants.Where(r => r.IsSelected).ToList();
        if (selected.Count == 0)
        {
            StatusMessage = "Marca al menos un remanente para simular o enviar a Papelera.";
            return;
        }

        if (IsBusy) return;
        IsBusy = true;
        _activeCts = new CancellationTokenSource();

        try
        {
            var report = await _cleanerService.ExecuteCleanAsync(
                selected.Select(s => s.FullPath),
                mode,
                allowInsideDownloads: false,
                downloadsRoot: null,
                operationName: "Limpieza de Remanentes",
                cancellationToken: _activeCts.Token);

            LastActionReport = mode == CleanActionMode.DryRun
                ? $"[Simulación Remanentes] Se procesarían {report.SucceededCount} elementos y se liberarían {ByteFormatter.Format(report.FreedBytes)}."
                : $"Remanentes limpiados ({(mode == CleanActionMode.MoveToTrash ? "Papelera" : "Eliminación")}): {report.SucceededCount} elementos ({ByteFormatter.Format(report.FreedBytes)}). Omitidos/Bloqueados: {report.SkippedCount}, Fallos: {report.FailedCount}.";

            StatusMessage = LastActionReport;

            if (mode != CleanActionMode.DryRun)
            {
                foreach (var item in selected.Where(s => !File.Exists(s.FullPath) && !Directory.Exists(s.FullPath)))
                    FoundRemnants.Remove(item);

                UpdateRemnantsSelectionSummary();
                RefreshAuditEntries();
                LoadSystemDriveInfo();
            }
        }
        finally
        {
            IsBusy = false;
            _activeCts?.Dispose();
            _activeCts = null;
        }
    }
}
