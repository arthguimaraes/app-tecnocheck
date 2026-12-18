namespace DefenderCheck.Core.IO;

public static class PathUtil
{
    /// <summary>Converte para o formato \\?\ para suportar caminhos longos.</summary>
    public static string ToExtendedPath(string path)
    {
        if (string.IsNullOrEmpty(path) || path.StartsWith(@"\\?\", StringComparison.Ordinal) || path.StartsWith(@"\\.\", StringComparison.Ordinal))
            return path;
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
            return @"\\?\UNC\" + path[2..];
        if (path.Length >= 2 && path[1] == ':')
            return @"\\?\" + path;
        return path;
    }

    public static string Normalize(string path)
    {
        try { return Path.GetFullPath(Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'))); }
        catch { return path; }
    }

    public static bool IsUnder(string path, string folder)
    {
        if (string.IsNullOrEmpty(folder)) return false;
        folder = folder.TrimEnd('\\') + "\\";
        return path.StartsWith(folder, StringComparison.OrdinalIgnoreCase);
    }

    public static string WindowsDir { get; } = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    public static string System32 { get; } = Path.Combine(WindowsDir, "System32");
    public static string SysWow64 { get; } = Path.Combine(WindowsDir, "SysWOW64");
    public static string ProgramFiles { get; } = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
    public static string ProgramFilesX86 { get; } = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
    public static string ProgramData { get; } = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
    public static string UserProfile { get; } = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    public static string AppDataRoaming { get; } = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
    public static string AppDataLocal { get; } = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    public static string UserTemp { get; } = Path.GetTempPath().TrimEnd('\\');
    public static string WindowsTemp { get; } = Path.Combine(WindowsDir, "Temp");
    public static string UsersRoot { get; } = Path.GetDirectoryName(UserProfile) ?? @"C:\Users";

    /// <summary>
    /// Locais onde executáveis costumam ser deixados por malware (gravação sem privilégio).
    /// Ter um executável aqui não é malicioso por si só — é apenas um fator de peso.
    /// </summary>
    public static bool IsUserWritableUnusualLocation(string path)
    {
        if (IsUnder(path, UserTemp) || IsUnder(path, WindowsTemp)) return true;
        if (path.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase)) return true;
        if (path.Contains(@"\$Recycle.Bin\", StringComparison.OrdinalIgnoreCase)) return true;
        if (path.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase)) return true;
        if (IsUnder(path, Path.Combine(WindowsDir, "Tasks"))) return true;
        if (path.Contains(@"\System Volume Information\", StringComparison.OrdinalIgnoreCase)) return true;
        // Executável diretamente na raiz de AppData\Roaming, AppData\Local ou ProgramData (sem pasta de fornecedor)
        string? dir = Path.GetDirectoryName(path);
        if (dir != null && (dir.Equals(AppDataRoaming, StringComparison.OrdinalIgnoreCase)
                            || dir.Equals(AppDataLocal, StringComparison.OrdinalIgnoreCase)
                            || dir.Equals(ProgramData, StringComparison.OrdinalIgnoreCase)
                            || dir.EndsWith(@"\AppData\Roaming", StringComparison.OrdinalIgnoreCase)
                            || dir.EndsWith(@"\AppData\Local", StringComparison.OrdinalIgnoreCase)))
            return true;
        return false;
    }

    public static bool IsSystemDirectory(string path) =>
        IsUnder(path, System32) || IsUnder(path, SysWow64) || IsUnder(path, WindowsDir);

    /// <summary>Extrai o caminho do executável de uma linha de comando (Run keys, serviços, tarefas).</summary>
    public static string? ExtractExecutable(string? commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return null;
        string cmd = Environment.ExpandEnvironmentVariables(commandLine.Trim());
        if (cmd.StartsWith(@"\??\", StringComparison.Ordinal)) cmd = cmd[4..];
        if (cmd.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) cmd = WindowsDir + cmd[11..];
        else if (cmd.StartsWith("System32\\", StringComparison.OrdinalIgnoreCase)) cmd = Path.Combine(WindowsDir, cmd);
        else if (cmd.StartsWith("SysWOW64\\", StringComparison.OrdinalIgnoreCase)) cmd = Path.Combine(WindowsDir, cmd);

        if (cmd.StartsWith('"'))
        {
            int end = cmd.IndexOf('"', 1);
            return end > 1 ? ResolveOnPath(cmd[1..end]) : ResolveOnPath(cmd.Trim('"'));
        }

        // Sem aspas: tenta prefixos crescentes até encontrar arquivo existente (ex.: C:\Program Files\X\a.exe -arg)
        var parts = cmd.Split(' ');
        string candidate = "";
        for (int i = 0; i < parts.Length; i++)
        {
            candidate = i == 0 ? parts[0] : candidate + " " + parts[i];
            if (File.Exists(candidate)) return candidate;
            if (!candidate.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(candidate + ".exe")) return candidate + ".exe";
        }
        // Primeiro token com extensão executável
        int idx = cmd.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (idx > 0) return ResolveOnPath(cmd[..(idx + 4)]);
        return ResolveOnPath(parts[0]);
    }

    public static string ResolveOnPath(string file)
    {
        if (string.IsNullOrEmpty(file)) return file;
        if (Path.IsPathRooted(file)) return file;
        foreach (var dir in new[] { System32, WindowsDir, SysWow64 })
        {
            var p = Path.Combine(dir, file);
            if (File.Exists(p)) return p;
            if (!Path.HasExtension(file) && File.Exists(p + ".exe")) return p + ".exe";
        }
        var envPath = Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (var dir in envPath.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                var p = Path.Combine(dir.Trim(), file);
                if (File.Exists(p)) return p;
                if (!Path.HasExtension(file) && File.Exists(p + ".exe")) return p + ".exe";
            }
            catch { }
        }
        return file;
    }
}
