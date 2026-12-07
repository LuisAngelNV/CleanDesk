using CleanDesk.Core.Models;

namespace CleanDesk.Core.Classification;

/// <summary>
/// Maps file extensions to logical triage categories and target organization folder names.
/// </summary>
public static class FormatRegistry
{
    private static readonly Dictionary<string, FileCategory> ExtensionMap = new(StringComparer.OrdinalIgnoreCase)
    {
        // Installers
        [".exe"] = FileCategory.Installers,
        [".msi"] = FileCategory.Installers,
        [".msix"] = FileCategory.Installers,
        [".dmg"] = FileCategory.Installers,
        [".pkg"] = FileCategory.Installers,
        [".appimage"] = FileCategory.Installers,
        [".deb"] = FileCategory.Installers,
        [".rpm"] = FileCategory.Installers,
        [".iso"] = FileCategory.Installers,

        // Archives
        [".zip"] = FileCategory.Archives,
        [".rar"] = FileCategory.Archives,
        [".7z"] = FileCategory.Archives,
        [".tar"] = FileCategory.Archives,
        [".gz"] = FileCategory.Archives,
        [".tgz"] = FileCategory.Archives,
        [".bz2"] = FileCategory.Archives,
        [".xz"] = FileCategory.Archives,

        // Documents
        [".pdf"] = FileCategory.Documents,
        [".doc"] = FileCategory.Documents,
        [".docx"] = FileCategory.Documents,
        [".xls"] = FileCategory.Documents,
        [".xlsx"] = FileCategory.Documents,
        [".ppt"] = FileCategory.Documents,
        [".pptx"] = FileCategory.Documents,
        [".txt"] = FileCategory.Documents,
        [".rtf"] = FileCategory.Documents,
        [".md"] = FileCategory.Documents,
        [".odt"] = FileCategory.Documents,
        [".ods"] = FileCategory.Documents,
        [".epub"] = FileCategory.Documents,

        // Images
        [".png"] = FileCategory.Images,
        [".jpg"] = FileCategory.Images,
        [".jpeg"] = FileCategory.Images,
        [".webp"] = FileCategory.Images,
        [".gif"] = FileCategory.Images,
        [".svg"] = FileCategory.Images,
        [".heic"] = FileCategory.Images,
        [".bmp"] = FileCategory.Images,
        [".ico"] = FileCategory.Images,
        [".tiff"] = FileCategory.Images,

        // Audio / Video
        [".mp4"] = FileCategory.AudioVideo,
        [".mov"] = FileCategory.AudioVideo,
        [".mkv"] = FileCategory.AudioVideo,
        [".avi"] = FileCategory.AudioVideo,
        [".webm"] = FileCategory.AudioVideo,
        [".mp3"] = FileCategory.AudioVideo,
        [".wav"] = FileCategory.AudioVideo,
        [".flac"] = FileCategory.AudioVideo,
        [".aac"] = FileCategory.AudioVideo,
        [".m4a"] = FileCategory.AudioVideo,

        // Code & Data
        [".json"] = FileCategory.CodeAndData,
        [".xml"] = FileCategory.CodeAndData,
        [".yaml"] = FileCategory.CodeAndData,
        [".yml"] = FileCategory.CodeAndData,
        [".csv"] = FileCategory.CodeAndData,
        [".sql"] = FileCategory.CodeAndData,
        [".cs"] = FileCategory.CodeAndData,
        [".py"] = FileCategory.CodeAndData,
        [".js"] = FileCategory.CodeAndData,
        [".ts"] = FileCategory.CodeAndData,
        [".html"] = FileCategory.CodeAndData,
        [".css"] = FileCategory.CodeAndData,
        [".log"] = FileCategory.CodeAndData,
    };

    public static FileCategory Classify(string fileNameOrPath)
    {
        var ext = Path.GetExtension(fileNameOrPath);
        if (string.IsNullOrEmpty(ext))
            return FileCategory.Others;

        return ExtensionMap.TryGetValue(ext, out var category)
            ? category
            : FileCategory.Others;
    }

    public static string GetDisplayName(FileCategory category) => category switch
    {
        FileCategory.Installers => "Instaladores e Imágenes (.exe, .dmg, .msi, .iso)",
        FileCategory.Archives => "Comprimidos (.zip, .rar, .7z, .tar)",
        FileCategory.Documents => "Documentos (.pdf, .docx, .xlsx, .txt)",
        FileCategory.Images => "Imágenes (.png, .jpg, .webp, .heic)",
        FileCategory.AudioVideo => "Audio y Video (.mp4, .mov, .mp3)",
        FileCategory.CodeAndData => "Código y Datos (.json, .csv, .sql, .log)",
        FileCategory.Others => "Otros Formatos",
        _ => "Otros"
    };

    public static string GetOrganizeFolderName(FileCategory category) => category switch
    {
        FileCategory.Installers => "Instaladores",
        FileCategory.Archives => "Comprimidos",
        FileCategory.Documents => "Documentos",
        FileCategory.Images => "Imagenes",
        FileCategory.AudioVideo => "Multimedia",
        FileCategory.CodeAndData => "Codigo_y_Datos",
        FileCategory.Others => "Otros",
        _ => "Otros"
    };
}
