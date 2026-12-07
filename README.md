# CleanDesk

Aplicación de escritorio multiplataforma (**Windows** y **macOS**) construida en **.NET 9 + Avalonia UI** para:

- **Organizar y limpiar Descargas por formato:** agrupa archivos por extensión (`Instaladores`, `Comprimidos`, `Documentos`, `Imágenes`, `Audio/Video`, `Código/Datos`, `Otros`), permite simular (`Dry-Run`), enviar a la Papelera o mover a subcarpetas ordenadas sin sobrescribir archivos.
- **Limpiar temporales y cachés seguros:** detecta rutas seguras por sistema operativo (`%TEMP%`, miniaturas y volcados en Windows; `~/Library/Caches`, `~/Library/Logs`, `.DS_Store` en macOS) más cachés opcionales de desarrollo (`NuGet`, `npm`, `pip`, `Xcode DerivedData`, `Homebrew`).
- **Seguridad estricta (`SafetyGuard`):** bloquea carpetas críticas del sistema, credenciales (`.ssh`, `.gnupg`, `.aws`, Keychains, perfiles de navegador), carpetas personales (`Documents`, `Desktop`, `Pictures`), enlaces simbólicos y extensiones sensibles (`.pem`, `.key`, `.pfx`, `.kdbx`), además de permitir exclusiones personalizadas y bitácora de operaciones.

## Estructura

- `src/CleanDesk.Core`: lógica de negocio, escáneres, clasificación por formato y `SafetyGuard`.
- `src/CleanDesk.Platform`: adaptadores nativos de Papelera (`WindowsTrashService`, `MacOsTrashService`).
- `src/CleanDesk.UI`: interfaz gráfica multi-menú en Avalonia UI (MVVM).
- `tests/CleanDesk.Core.Tests`: pruebas unitarias con xUnit.

## Uso

### Ejecutar pruebas
```powershell
dotnet test CleanDesk.sln
```

### Ejecutar la aplicación
```powershell
dotnet run --project src/CleanDesk.UI/CleanDesk.UI.csproj
```

### Compilar / Publicar para Windows y macOS
```powershell
# Windows x64
dotnet publish src/CleanDesk.UI/CleanDesk.UI.csproj -c Release -r win-x64 --self-contained false

# macOS Apple Silicon (M1/M2/M3/M4)
dotnet publish src/CleanDesk.UI/CleanDesk.UI.csproj -c Release -r osx-arm64 --self-contained false
```
