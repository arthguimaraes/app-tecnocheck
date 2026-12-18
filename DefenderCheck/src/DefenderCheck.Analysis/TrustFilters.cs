using System.Collections.Concurrent;
using System.Security.Cryptography;
using DefenderCheck.Core.Models;
using DefenderCheck.Core.Storage;

namespace DefenderCheck.Analysis;

/// <summary>
/// Evita que o DefenderCheck acuse a si mesmo: o motor, o banco/regras (seed e dados), a quarentena e a
/// árvore do código-fonte contêm de propósito as strings que as regras procuram.
/// </summary>
public static class SelfFiles
{
    /// <summary>Pastas do próprio TecnoCheck (app em uso, cópias ao lado dele e a instalada): não são verificadas.</summary>
    public static readonly string[] AppDirs = BuildAppDirs();
    private static readonly string? AppScriptHash = HashAppScript();
    private static readonly string[] OwnDirs = BuildOwnDirs();
    private static readonly System.Text.RegularExpressions.Regex ExportedReport =
        new(@"^defendercheck-\d{8}-\d{6}-[0-9a-f]{6}\.(csv|txt|json|html)$", System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);
    private static readonly ConcurrentDictionary<string, bool> DirCache = new(StringComparer.OrdinalIgnoreCase);
    private static readonly Lazy<string?> OwnExeHash = new(() =>
    {
        try { var p = Environment.ProcessPath; return p == null ? null : Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(p))); }
        catch { return null; }
    });

    private static string[] BuildOwnDirs()
    {
        var list = new List<string>();
        void Add(string? d) { if (!string.IsNullOrWhiteSpace(d)) { try { list.Add(Path.TrimEndingDirectorySeparator(Path.GetFullPath(d)) + Path.DirectorySeparatorChar); } catch { } } }
        Add(AppContext.BaseDirectory);
        Add(Path.GetDirectoryName(Environment.ProcessPath));
        Add(DataPaths.Default.Root);
        foreach (var d in AppDirs) Add(d);
        return list.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private const string AppScript = "TecnoCheck.ps1";

    private static string? AppRoot()
    {
        // o motor fica em <app>\dcheck (ou <app>\DefenderCheck\dist\dcheck): sobe ate achar o TecnoCheck.ps1
        var d = Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);
        for (int i = 0; i < 4 && (d = Path.GetDirectoryName(d)) != null; i++)
            if (File.Exists(Path.Combine(d, AppScript))) return d;
        return null;
    }

    private static string[] BuildAppDirs()
    {
        var list = new List<string>();
        // So pastas com "tecnocheck" no nome: se o app rodar direto da raiz do pendrive ou da Area de Trabalho,
        // o resto do que estiver la continua sendo verificado.
        static bool IsApp(string d) => Path.GetFileName(d).Contains("tecnocheck", StringComparison.OrdinalIgnoreCase) && File.Exists(Path.Combine(d, AppScript));
        try
        {
            var root = AppRoot();
            if (root != null)
            {
                if (IsApp(root)) list.Add(root);
                var parent = Path.GetDirectoryName(root);
                if (parent != null && IsApp(root))
                    foreach (var d in Directory.EnumerateDirectories(parent, "*tecnocheck*", new EnumerationOptions { IgnoreInaccessible = true }))
                        if (IsApp(d)) list.Add(d);
            }
            var pf = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "TecnoCheck");
            if (IsApp(pf)) list.Add(pf);
        }
        catch { }
        return list.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static string? HashAppScript()
    {
        try { var r = AppRoot(); return r == null ? null : Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(Path.Combine(r, AppScript)))); }
        catch { return null; }
    }

    public static bool IsAppDir(string dir)
    {
        foreach (var d in AppDirs)
            if (dir.Equals(d, StringComparison.OrdinalIgnoreCase) || dir.StartsWith(d + "\\", StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    /// <summary>Arquivo pertence ao próprio DefenderCheck (pasta do motor, dados, ou árvore do projeto).</summary>
    public static bool IsOwnPath(string path)
    {
        string full;
        try { full = Path.GetFullPath(path); } catch { return false; }
        foreach (var d in OwnDirs) if (full.StartsWith(d, StringComparison.OrdinalIgnoreCase)) return true;
        var name = Path.GetFileName(full);
        if (name.Equals("dcheck.exe", StringComparison.OrdinalIgnoreCase) || name.StartsWith("DefenderCheck.", StringComparison.OrdinalIgnoreCase))
            return true;
        // relatorio exportado (lista as ameacas pelo nome, entao contem as mesmas strings): defendercheck-AAAAMMDD-HHMMSS-xxxxxx.ext
        if (ExportedReport.IsMatch(name)) return true;
        // árvore do projeto: ancestral chamado "DefenderCheck" com a solução / src\DefenderCheck.Core dentro
        // ou qualquer outra copia do motor: pasta (ou pasta-mae de "seed") que contem dcheck.exe
        for (var dir = Path.GetDirectoryName(full); !string.IsNullOrEmpty(dir); dir = Path.GetDirectoryName(dir))
        {
            if (DirCache.GetOrAdd("exe|" + dir, k => { try { return File.Exists(Path.Combine(k[4..], "dcheck.exe")) && Directory.Exists(Path.Combine(k[4..], "seed")); } catch { return false; } }))
                return true;
            // pasta de dados de outra instalacao/teste (ex.: %TEMP%\dcheck-home): db\dbinfo.json + reports/quarentena/historico
            if (DirCache.GetOrAdd("data|" + dir, k =>
                {
                    try
                    {
                        var d = k[5..];
                        return File.Exists(Path.Combine(d, "db", "dbinfo.json"))
                               && (Directory.Exists(Path.Combine(d, "reports")) || Directory.Exists(Path.Combine(d, "quarantine")) || File.Exists(Path.Combine(d, "update_history.json")));
                    }
                    catch { return false; }
                })) return true;
            if (!Path.GetFileName(dir).Equals("DefenderCheck", StringComparison.OrdinalIgnoreCase)) continue;
            if (DirCache.GetOrAdd(dir, d =>
                {
                    try { return Directory.Exists(Path.Combine(d, "src", "DefenderCheck.Core")) || Directory.EnumerateFiles(d, "DefenderCheck*.sln").Any(); }
                    catch { return false; }
                })) return true;
        }
        return false;
    }

    /// <summary>Cópia do executável do motor em outro lugar (ex.: Downloads).</summary>
    public static bool IsOwnHash(string? sha256Hex) =>
        sha256Hex != null && (sha256Hex.Equals(OwnExeHash.Value, StringComparison.OrdinalIgnoreCase) || sha256Hex.Equals(AppScriptHash, StringComparison.OrdinalIgnoreCase));
}

/// <summary>
/// Componentes da Microsoft que geram falso positivo: o próprio antivírus (Defender), o PowerShell e o AMSI
/// contêm as mesmas strings de "desativar o AMSI" e de comandos codificados que as regras procuram.
/// </summary>
public static class MicrosoftTrust
{
    // nomes originais (VersionInfo) de componentes que legitimamente implementam/referenciam AMSI e PowerShell
    private static readonly HashSet<string> KnownComponents = new(StringComparer.OrdinalIgnoreCase)
    {
        "System.Management.Automation.dll", "Microsoft.PowerShell.ConsoleHost.dll", "Microsoft.PowerShell.Commands.Utility.dll",
        "Microsoft.PowerShell.Commands.Management.dll", "Microsoft.PowerShell.Security.dll", "Microsoft.PowerShell.CoreCLR.Eventing.dll",
        "pwsh.dll", "pwsh.exe", "PowerShell.EXE", "powershell_ise.exe", "PowerShell_ISE.exe",
        "MpClient.dll", "MpOav.dll", "MpSvc.dll", "MpRtp.dll", "MpCommu.dll", "mpengine.dll", "MsMpEng.exe", "MpCmdRun.exe",
        "MpDefenderCoreService.exe", "NisSrv.exe", "MpAsDesc.dll", "ProtectionManagement.dll", "MsMpLics.dll", "amsi.dll", "MpUxAgent.dll"
    };

    // pastas de instalação da Microsoft (só para quem não tem assinatura válida embutida, ex.: arquivos de catálogo)
    private static readonly string[] TrustedRoots = BuildRoots();

    private static string[] BuildRoots()
    {
        string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        string pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        return new[]
        {
            Path.Combine(win, "System32"), Path.Combine(win, "SysWOW64"), Path.Combine(win, "WinSxS"), Path.Combine(win, "Microsoft.NET"),
            Path.Combine(win, "assembly"), Path.Combine(win, "servicing"), Path.Combine(pf, "PowerShell"), Path.Combine(pf, "Windows Defender"),
            Path.Combine(pf86, "Windows Defender"), Path.Combine(pd, "Microsoft", "Windows Defender"), Path.Combine(pf, "WindowsApps"),
            Path.Combine(pf, "WindowsPowerShell"), Path.Combine(pf, "dotnet")
        }.Where(s => !string.IsNullOrEmpty(s)).Select(s => s.TrimEnd('\\') + "\\").ToArray();
    }

    public static bool InTrustedRoot(string? path) =>
        path != null && TrustedRoots.Any(r => path.StartsWith(r, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Verdadeiro quando o arquivo é da Microsoft com confiança suficiente para descartar regras/heurísticas:
    /// assinatura válida da Microsoft, ou componente conhecido (Defender/PowerShell/AMSI) declarado pela
    /// Microsoft e instalado numa pasta do sistema. Adulteração (hash da assinatura não bate) nunca é perdoada.
    /// </summary>
    public static bool IsTrusted(string? diskPath, SignatureInfo? sig, System.Diagnostics.FileVersionInfo? vi)
    {
        if (sig is { Status: SignatureStatus.HashMismatch or SignatureStatus.Revoked or SignatureStatus.ExplicitlyDistrusted }) return false;
        if (sig is { IsMicrosoft: true }) return true;
        if (vi == null || diskPath == null) return false;
        bool msCompany = vi.CompanyName?.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) == true;
        bool known = KnownComponents.Contains(vi.OriginalFilename ?? "") || KnownComponents.Contains(Path.GetFileName(diskPath));
        return msCompany && known && InTrustedRoot(diskPath);
    }
}

/// <summary>
/// Arquivos marcados como confiáveis pelo técnico ("permitidos.txt": sha256 TAB caminho TAB data TAB nota).
/// O hash precisa bater: se o arquivo mudar, volta a ser analisado.
/// </summary>
public static class AllowList
{
    private static HashSet<string> _set = new(StringComparer.OrdinalIgnoreCase);
    public static string? FilePath { get; private set; }
    public static void Load(string file)
    {
        FilePath = file;
        var s = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try { if (File.Exists(file)) foreach (var l in File.ReadAllLines(file)) { var h = l.Split('\t')[0].Trim(); if (h.Length == 64) s.Add(h); } } catch { }
        _set = s;
    }
    public static bool Contains(string? sha) => sha is { Length: 64 } && _set.Contains(sha);
    public static List<string[]> Entries(string file)
    {
        try { return File.Exists(file) ? File.ReadAllLines(file).Select(l => l.Split('\t')).Where(p => p[0].Trim().Length == 64).ToList() : new(); }
        catch { return new(); }
    }
}