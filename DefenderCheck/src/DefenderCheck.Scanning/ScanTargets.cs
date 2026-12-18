using System.IO.Enumeration;
using DefenderCheck.Analysis.FileTypes;
using DefenderCheck.Core.IO;
using DefenderCheck.Core.Models;
using DefenderCheck.SystemInspection;

namespace DefenderCheck.Scanning;

/// <summary>Uma área a percorrer.</summary>
public sealed record ScanTarget(string Path, int MaxDepth = int.MaxValue, bool ExecutableLikeOnly = false, string? Label = null)
{
    public bool IsFile => File.Exists(Path) && !Directory.Exists(Path);
}

public readonly record struct FileItem(string Path, long Size, FileAttributes Attributes);

public static class ScanTargets
{
    private static readonly HashSet<string> ExecutableLike = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".com", ".pif", ".cpl", ".ocx", ".msi", ".msp", ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe",
        ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".jar", ".zip", ".rar", ".7z", ".cab", ".iso", ".img", ".vhd", ".docm", ".xlsm",
        ".pptm", ".doc", ".xls", ".ppt", ".rtf", ".pdf", ".chm", ".scf", ".url", ".reg", ".inf", ".sct", ".appx", ".msix", ".gz", ".tar"
    };

    public static bool IsExecutableLikeName(string path) => ExecutableLike.Contains(Path.GetExtension(path));

    /// <summary>Locais prioritários da verificação rápida (os mais usados por malware).</summary>
    public static List<ScanTarget> Quick()
    {
        var t = new List<ScanTarget>
        {
            new(PathUtil.UserTemp, 4, false, "Temporários do usuário"),
            new(PathUtil.WindowsTemp, 4, false, "Temporários do Windows"),
            new(Path.Combine(PathUtil.UserProfile, "Downloads"), 3, false, "Downloads"),
            new(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), 2, false, "Área de trabalho"),
            new(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), 2, true, "Documentos"),
            new(PathUtil.AppDataRoaming, 3, true, "AppData\\Roaming"),
            new(PathUtil.AppDataLocal, 3, true, "AppData\\Local"),
            new(PathUtil.ProgramData, 3, true, "ProgramData"),
            new(Path.Combine(PathUtil.UsersRoot, "Public"), 4, false, "Usuários\\Público"),
            new(Environment.GetFolderPath(Environment.SpecialFolder.Startup), 2, false, "Inicialização do usuário"),
            new(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), 2, false, "Inicialização comum"),
            new(PathUtil.ProgramFiles, 2, true, "Arquivos de Programas"),
            new(PathUtil.ProgramFilesX86, 2, true, "Arquivos de Programas (x86)"),
            new(Path.Combine(PathUtil.System32, "drivers"), 1, true, "Drivers do sistema"),
            new(Path.Combine(PathUtil.System32, "Tasks"), 4, false, "Tarefas agendadas (arquivos)"),
            new(Path.Combine(Path.GetPathRoot(PathUtil.WindowsDir)!, "$Recycle.Bin"), 3, true, "Lixeira"),
        };
        return t.Where(x => !string.IsNullOrEmpty(x.Path) && Directory.Exists(x.Path))
                .GroupBy(x => x.Path, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).ToList();
    }

    /// <summary>Todos os volumes acessíveis. Retorna também os volumes que não puderam ser incluídos.</summary>
    public static (List<ScanTarget> targets, List<VolumeInfo> volumes, List<string> limitations) Full(ScanOptions options)
    {
        var vols = VolumeEnumerator.Enumerate();
        var targets = new List<ScanTarget>();
        var lim = new List<string>();
        foreach (var v in vols)
        {
            bool fixedDisk = v.DriveType == "Fixo";
            bool removable = v.DriveType == "Removível";
            if (!fixedDisk && !(removable && options.IncludeRemovableDrives))
            {
                if (removable) lim.Add($"Unidade removível {v.RootPath} não incluída (use a opção de incluir unidades externas).");
                continue;
            }
            if (!v.IsReady)
            {
                lim.Add($"Volume {v.RootPath} ({v.Label}) inacessível: {v.Error ?? "não pronto"} (ex.: BitLocker bloqueado ou sem sistema de arquivos reconhecido).");
                continue;
            }
            if (v.MountPoints.Count == 0)
            {
                if (!options.IncludeUnmountedVolumes) { lim.Add($"Partição sem letra {v.DeviceId} ({v.FileSystem}) não incluída."); continue; }
                targets.Add(new ScanTarget(v.DeviceId, Label: $"Partição sem letra ({v.FileSystem}, {v.Label})"));
            }
            else targets.Add(new ScanTarget(v.MountPoints[0], Label: $"{v.MountPoints[0]} ({v.FileSystem}, {v.Label})"));
        }
        return (targets, vols, lim);
    }

    public static List<ScanTarget> Custom(IEnumerable<string> paths) =>
        paths.Select(p => p.Trim().Trim('"'))
             .Where(p => p.Length > 0)
             .Select(p => p.Length == 2 && p[1] == ':' ? p + "\\" : p)
             .Select(p => p.StartsWith(@"\\?\", StringComparison.Ordinal) ? p : PathUtil.Normalize(p))
             .Distinct(StringComparer.OrdinalIgnoreCase)
             .Select(p => new ScanTarget(p))
             .ToList();
}

/// <summary>
/// Percorre pastas sem seguir junções/links (evita laços e duplicidade), sem ignorar arquivos ocultos ou de sistema,
/// e registra cada pasta que não pôde ser lida.
/// </summary>
public sealed class FileWalker
{
    private readonly ScanOptions _options;
    private readonly Action<string, string> _onDirectoryError;

    public FileWalker(ScanOptions options, Action<string, string> onDirectoryError)
    {
        _options = options;
        _onDirectoryError = onDirectoryError;
    }

    private static readonly EnumerationOptions DirOptions = new()
    {
        RecurseSubdirectories = false,
        IgnoreInaccessible = false,
        AttributesToSkip = 0,           // inclui ocultos e de sistema
        ReturnSpecialDirectories = false,
        MatchType = MatchType.Simple
    };

    public IEnumerable<FileItem> Walk(ScanTarget target, CancellationToken ct, Action? onDirectory = null)
    {
        if (target.IsFile)
        {
            FileInfo fi;
            try { fi = new FileInfo(target.Path); } catch (Exception ex) { _onDirectoryError(target.Path, ex.Message); yield break; }
            yield return new FileItem(fi.FullName, fi.Length, fi.Attributes);
            yield break;
        }
        if (!Directory.Exists(target.Path)) { _onDirectoryError(target.Path, "Caminho não encontrado"); yield break; }

        var stack = new Stack<(string dir, int depth)>();
        stack.Push((target.Path, 0));
        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var (dir, depth) = stack.Pop();
            onDirectory?.Invoke();
            var entries = new List<(string path, bool isDir, FileAttributes attrs, long len)>();
            try
            {
                var en = new FileSystemEnumerable<(string, bool, FileAttributes, long)>(dir,
                    (ref FileSystemEntry e) => (e.ToFullPath(), e.IsDirectory, e.Attributes, e.Length), DirOptions);
                foreach (var e in en) entries.Add(e);
            }
            catch (UnauthorizedAccessException) { _onDirectoryError(dir, "Acesso negado"); }
            catch (DirectoryNotFoundException) { _onDirectoryError(dir, "Pasta removida durante a verificação"); }
            catch (IOException ex) { _onDirectoryError(dir, ex.Message); }

            foreach (var (path, isDir, attrs, len) in entries)
            {
                bool reparse = (attrs & FileAttributes.ReparsePoint) != 0;
                if (isDir)
                {
                    if (reparse && !_options.FollowReparsePoints) continue; // junções/montagens: destino é verificado por conta própria
                    if (DefenderCheck.Analysis.SelfFiles.IsAppDir(path)) continue; // pasta do proprio TecnoCheck
                    if (depth + 1 <= target.MaxDepth) stack.Push((path, depth + 1));
                    continue;
                }
                if (target.ExecutableLikeOnly && !ScanTargets.IsExecutableLikeName(path)) continue;
                yield return new FileItem(path, len, attrs);
            }
        }
    }
}
