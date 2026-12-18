using DefenderCheck.Analysis.FileTypes;
using DefenderCheck.Core.IO;
using DefenderCheck.Core.Models;

namespace DefenderCheck.Analysis.Heuristics;

/// <summary>Arquivos disfarçados: extensão enganosa, dupla extensão, RTLO, imitação de processos do Windows e local incomum.</summary>
public static class NameHeuristics
{
    /// <summary>Binários críticos do Windows frequentemente imitados por malware.</summary>
    public static readonly string[] SystemBinaries =
    {
        "svchost.exe", "lsass.exe", "csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe", "services.exe", "explorer.exe",
        "spoolsv.exe", "taskhostw.exe", "taskhost.exe", "dwm.exe", "conhost.exe", "rundll32.exe", "dllhost.exe", "lsm.exe",
        "sihost.exe", "ctfmon.exe", "runtimebroker.exe", "searchindexer.exe", "msmpeng.exe", "regsvr32.exe", "cmd.exe",
        "powershell.exe", "wmiprvse.exe", "audiodg.exe", "fontdrvhost.exe", "userinit.exe", "taskmgr.exe", "mshta.exe",
        "wuauclt.exe", "searchhost.exe", "startmenuexperiencehost.exe", "securityhealthservice.exe", "smartscreen.exe"
    };

    private static readonly HashSet<string> SystemBinarySet = new(SystemBinaries, StringComparer.OrdinalIgnoreCase);

    public static bool IsSystemBinaryName(string fileName) => SystemBinarySet.Contains(fileName);

    /// <summary>
    /// Extensões executáveis que o usuário não abre com clique duplo (bibliotecas, drivers). Para elas a
    /// "dupla extensão" é convenção de nomes (ex.: Newtonsoft.Json.dll), não disfarce.
    /// </summary>
    private static readonly HashSet<string> NonLaunchableExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".dll", ".sys", ".ocx", ".drv", ".efi", ".mui", ".ax", ".tlb" };

    public static void Analyze(AnalysisContext ctx, List<Indicator> o)
    {
        string name = ctx.FileName;
        bool executableContent = ctx.Type.IsExecutable || ctx.Type.IsScript || ctx.Type.Kind == FileKind.Lnk;

        // Caractere de controle bidirecional (RTLO): "fatura‮fdp.exe" aparece como "faturaexe.pdf"
        if (name.IndexOfAny(new[] { '‮', '‭', '‏', '‫' }) >= 0)
            o.Add(new("Name.RTLO", "Nome com caractere de inversão de texto (RTLO) para esconder a extensão real", 60,
                ThreatCategory.Trojan, DetectionMethod.Naming, "Nome exibido difere da extensão verdadeira", IgnoresTrust: true));

        // Dupla extensão: documento.pdf.exe / foto.jpg      .scr
        var withoutExt = Path.GetFileNameWithoutExtension(name).TrimEnd();
        var innerExt = Path.GetExtension(withoutExt);
        if (executableContent && innerExt.Length > 1 && FileTypeDetector.DocumentLikeExtensions.Contains(innerExt)
            && FileTypeDetector.ExecutableExtensions.Contains(ctx.Extension) && !NonLaunchableExtensions.Contains(ctx.Extension))
        {
            bool padded = Path.GetFileNameWithoutExtension(name).Length - withoutExt.Length >= 3;
            o.Add(new("Name.DoubleExtension", $"Dupla extensão enganosa ({innerExt}{ctx.Extension})" + (padded ? " com espaços para ocultar a extensão real" : ""),
                padded ? 60 : 45, ThreatCategory.Trojan, DetectionMethod.Naming, name, IgnoresTrust: true));
        }

        // Conteúdo executável com extensão de documento/mídia
        if (ctx.Type.Kind == FileKind.PE && FileTypeDetector.DocumentLikeExtensions.Contains(ctx.Extension))
            o.Add(new("Name.DisguisedExecutable", $"Executável disfarçado: conteúdo PE com extensão {ctx.Extension}", 55,
                ThreatCategory.Trojan, DetectionMethod.Naming, $"Tipo real: {ctx.Type.Description}", IgnoresTrust: true));

        if (ctx.DiskPath == null) return; // demais verificações dependem do local no disco
        string path = ctx.DiskPath;

        // Imitação de processo do Windows fora da pasta do sistema
        if (ctx.Type.Kind == FileKind.PE && IsSystemBinaryName(name) && !IsLegitSystemLocation(path))
        {
            var sig = ctx.Signature;
            if (sig is not { IsMicrosoft: true })
                o.Add(new("Name.SystemImpersonation", $"Arquivo com nome de componente do Windows ({name}) fora da pasta do sistema", 55,
                    ThreatCategory.Trojan, DetectionMethod.Naming,
                    $"Local: {Path.GetDirectoryName(path)}; assinatura: {sig?.Status.ToPt() ?? "não verificada"}", IgnoresTrust: true));
        }
        else if (ctx.Type.Kind == FileKind.PE && name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !IsSystemBinaryName(name))
        {
            // Nomes quase idênticos (svch0st.exe, lsasss.exe, scvhost.exe)
            foreach (var sys in SystemBinaries)
            {
                if (Math.Abs(sys.Length - name.Length) > 1 || sys.Length < 9) continue;
                if (OsaDistance(sys, name.ToLowerInvariant()) == 1)
                {
                    o.Add(new("Name.Typosquat", $"Nome imita componente do Windows: '{name}' ≈ '{sys}'", 40,
                        ThreatCategory.Trojan, DetectionMethod.Naming, path));
                    break;
                }
            }
        }

        if (executableContent && PathUtil.IsUserWritableUnusualLocation(path))
            o.Add(new("Location.Unusual", "Executável/script em local frequentemente usado por malware", 10, ThreatCategory.Suspicious,
                DetectionMethod.Location, Path.GetDirectoryName(path)));

        if (executableContent && ctx.Attributes is { } a && a.HasFlag(FileAttributes.Hidden) && a.HasFlag(FileAttributes.System)
            && !PathUtil.IsSystemDirectory(path))
            o.Add(new("Attr.HiddenSystem", "Executável marcado como oculto + sistema fora da pasta do Windows", 25, ThreatCategory.Suspicious,
                DetectionMethod.Location, a.ToString()));
    }

    public static bool IsLegitSystemLocation(string path) =>
        PathUtil.IsUnder(path, PathUtil.WindowsDir)
        || path.Contains(@"\Windows.old\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\$WINDOWS.~BT\", StringComparison.OrdinalIgnoreCase)
        || path.Contains(@"\WinSxS\", StringComparison.OrdinalIgnoreCase);

    /// <summary>Distância de edição com transposição (Optimal String Alignment).</summary>
    public static int OsaDistance(string a, string b)
    {
        var d = new int[a.Length + 1, b.Length + 1];
        for (int i = 0; i <= a.Length; i++) d[i, 0] = i;
        for (int j = 0; j <= b.Length; j++) d[0, j] = j;
        for (int i = 1; i <= a.Length; i++)
            for (int j = 1; j <= b.Length; j++)
            {
                int cost = a[i - 1] == b[j - 1] ? 0 : 1;
                d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + cost);
                if (i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1])
                    d[i, j] = Math.Min(d[i, j], d[i - 2, j - 2] + 1);
            }
        return d[a.Length, b.Length];
    }
}
