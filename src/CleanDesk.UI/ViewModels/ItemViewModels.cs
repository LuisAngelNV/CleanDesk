using System.Collections.ObjectModel;
using CleanDesk.Core.Models;
using CleanDesk.Core.Services;
using CommunityToolkit.Mvvm.ComponentModel;

namespace CleanDesk.UI.ViewModels;

public sealed partial class SelectableFileItem : ObservableObject
{
    public ScannedFileItem Model { get; }

    [ObservableProperty]
    private bool _isSelected;

    public string Name => Model.Name;
    public string FullPath => Model.FullPath;
    public string Extension => string.IsNullOrEmpty(Model.Extension) ? "(sin ext)" : Model.Extension;
    public long SizeBytes => Model.SizeBytes;
    public string SizeFormatted => ByteFormatter.Format(Model.SizeBytes);
    public string ModifiedLocal => Model.LastModifiedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm");

    public SelectableFileItem(ScannedFileItem model, Action onSelectionChanged)
    {
        Model = model;
        PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(IsSelected))
                onSelectionChanged();
        };
    }
}

public sealed partial class CategoryGroupViewModel : ObservableObject
{
    public FileCategory Category { get; }
    public string DisplayName { get; }
    public int FileCount => Files.Count;
    public long TotalBytes { get; }
    public string TotalSizeFormatted => ByteFormatter.Format(TotalBytes);
    public ObservableCollection<SelectableFileItem> Files { get; }

    public CategoryGroupViewModel(
        CategoryGroupSummary summary,
        Action onSelectionChanged)
    {
        Category = summary.Category;
        DisplayName = summary.DisplayName;
        TotalBytes = summary.TotalBytes;
        Files = new ObservableCollection<SelectableFileItem>(
            summary.Files.Select(f => new SelectableFileItem(f, onSelectionChanged)));
    }
}

public sealed partial class SelectableTempTargetViewModel : ObservableObject
{
    public ScannedTargetResult Result { get; }

    [ObservableProperty]
    private bool _isSelected;

    public string Name => Result.Definition.Name;
    public string Description => Result.Definition.Description;
    public string RiskLabel => Result.Definition.RiskLevel == RiskLevel.Safe ? "Seguro" : "Medio (Dev)";
    public bool IsDevCache => Result.Definition.IsDevCache;
    public int ItemCount => Result.Items.Count;
    public long TotalBytes => Result.TotalBytes;
    public string SizeFormatted => ByteFormatter.Format(Result.TotalBytes);
    public string PathsSummary => Result.ResolvedRoots.Count > 0
        ? string.Join(" | ", Result.ResolvedRoots)
        : Result.WarningMessage ?? "No encontrado";

    public SelectableTempTargetViewModel(ScannedTargetResult result, Action onSelectionChanged)
    {
        Result = result;
        _isSelected = result.TotalBytes > 0 && result.Definition.RiskLevel == RiskLevel.Safe;
        PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(IsSelected))
                onSelectionChanged();
        };
    }
}

public sealed class InstalledAppViewModel
{
    public InstalledAppInfo Model { get; }

    public string Name => Model.Name;
    public string Publisher => Model.Publisher;
    public string Version => Model.Version;
    public string SizeFormatted => Model.EstimatedSizeBytes > 0
        ? ByteFormatter.Format(Model.EstimatedSizeBytes)
        : "N/D";
    public string SourceScope => Model.SourceScope;
    public string InstallLocationDisplay => Model.InstallLocation ?? "No especificada";

    public InstalledAppViewModel(InstalledAppInfo model)
    {
        Model = model;
    }
}

public sealed partial class SelectableRemnantViewModel : ObservableObject
{
    public RemnantCandidate Model { get; }

    [ObservableProperty]
    private bool _isSelected;

    public string Name => Model.Name;
    public string FullPath => Model.FullPath;
    public long SizeBytes => Model.SizeBytes;
    public string SizeFormatted => ByteFormatter.Format(Model.SizeBytes);
    public string MatchReason => Model.MatchReason;
    public bool RequiresManualReview => Model.RequiresManualReview;
    public bool CanAutoClean => !Model.RequiresManualReview;
    public string KindLabel => Model.Kind switch
    {
        RemnantKind.AppDataFolder => "Datos de App",
        RemnantKind.CacheFolder => "Caché",
        RemnantKind.PreferencesFile => "Preferencias",
        RemnantKind.LogsFolder => "Logs",
        RemnantKind.ContainerOrSavedState => "Contenedor / Estado",
        RemnantKind.InstallFolderLeftover => Model.RequiresManualReview ? "Instalación (Manual)" : "Carpeta Instalación",
        _ => "Remanente"
    };

    public SelectableRemnantViewModel(RemnantCandidate model, Action onSelectionChanged)
    {
        Model = model;
        // Safety-first: remnants start unchecked until the user reviews them
        _isSelected = false;
        PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(IsSelected))
                onSelectionChanged();
        };
    }
}

