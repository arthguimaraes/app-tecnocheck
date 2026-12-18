using System.Buffers.Binary;
using System.Text;
using DefenderCheck.Core.Models;

namespace DefenderCheck.Analysis.Heuristics;

public sealed class LnkInfo
{
    public string? LocalBasePath { get; set; }
    public string? RelativePath { get; set; }
    public string? WorkingDir { get; set; }
    public string? Arguments { get; set; }
    public string? IconLocation { get; set; }
    public string? Description { get; set; }
    public string Target => LocalBasePath ?? RelativePath ?? "";
}

/// <summary>Parser de atalhos (.lnk, formato MS-SHLLINK) e heurísticas de atalhos maliciosos.</summary>
public static class LnkAnalyzer
{
    private static readonly string[] Lolbins =
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe",
        "certutil.exe", "bitsadmin.exe", "forfiles.exe", "conhost.exe", "msiexec.exe", "curl.exe", "schtasks.exe", "wmic.exe", "hh.exe"
    };

    public static LnkInfo? Parse(ReadOnlySpan<byte> d)
    {
        try
        {
            if (d.Length < 76 || BinaryPrimitives.ReadUInt32LittleEndian(d) != 0x4C) return null;
            uint flags = BinaryPrimitives.ReadUInt32LittleEndian(d[20..]);
            bool unicode = (flags & 0x80) != 0;
            int pos = 76;
            if ((flags & 0x1) != 0) // HasLinkTargetIDList
            {
                int idSize = BinaryPrimitives.ReadUInt16LittleEndian(d[pos..]);
                pos += 2 + idSize;
            }
            var info = new LnkInfo();
            if ((flags & 0x2) != 0 && pos + 28 <= d.Length) // HasLinkInfo
            {
                int liSize = (int)BinaryPrimitives.ReadUInt32LittleEndian(d[pos..]);
                int liHeader = (int)BinaryPrimitives.ReadUInt32LittleEndian(d[(pos + 4)..]);
                int lbpOff = (int)BinaryPrimitives.ReadUInt32LittleEndian(d[(pos + 16)..]);
                if (liHeader >= 0x24 && pos + 28 + 4 <= d.Length)
                {
                    int lbpUni = (int)BinaryPrimitives.ReadUInt32LittleEndian(d[(pos + 28)..]);
                    if (lbpUni > 0 && pos + lbpUni < d.Length) info.LocalBasePath = ReadZ(d[(pos + lbpUni)..], true);
                }
                if (info.LocalBasePath == null && lbpOff > 0 && pos + lbpOff < d.Length)
                    info.LocalBasePath = ReadZ(d[(pos + lbpOff)..], false);
                pos += Math.Max(liSize, 4);
            }
            string? ReadData(ReadOnlySpan<byte> s, ref int p)
            {
                if (p + 2 > s.Length) return null;
                int count = BinaryPrimitives.ReadUInt16LittleEndian(s[p..]);
                p += 2;
                int bytes = unicode ? count * 2 : count;
                if (p + bytes > s.Length) bytes = s.Length - p;
                var str = unicode ? Encoding.Unicode.GetString(s.Slice(p, bytes)) : Encoding.Latin1.GetString(s.Slice(p, bytes));
                p += bytes;
                return str;
            }
            if ((flags & 0x4) != 0) info.Description = ReadData(d, ref pos);
            if ((flags & 0x8) != 0) info.RelativePath = ReadData(d, ref pos);
            if ((flags & 0x10) != 0) info.WorkingDir = ReadData(d, ref pos);
            if ((flags & 0x20) != 0) info.Arguments = ReadData(d, ref pos);
            if ((flags & 0x40) != 0) info.IconLocation = ReadData(d, ref pos);
            return info;
        }
        catch { return null; }
    }

    private static string ReadZ(ReadOnlySpan<byte> d, bool unicode)
    {
        if (unicode)
        {
            int i = 0;
            while (i + 1 < d.Length && (d[i] != 0 || d[i + 1] != 0)) i += 2;
            return Encoding.Unicode.GetString(d[..i]);
        }
        int z = d.IndexOf((byte)0);
        return Encoding.Latin1.GetString(z >= 0 ? d[..z] : d);
    }

    public static void Analyze(AnalysisContext ctx, List<Indicator> o, out LnkInfo? info)
    {
        info = Parse(ctx.Content.Span);
        if (info == null) return;
        var target = info.Target;
        var targetName = Path.GetFileName(target.Trim('"'));
        if (string.IsNullOrEmpty(targetName) && info.RelativePath != null) targetName = Path.GetFileName(info.RelativePath);
        bool lolbin = Lolbins.Contains(targetName, StringComparer.OrdinalIgnoreCase);
        int argLen = info.Arguments?.Length ?? 0;
        if (lolbin && argLen > 0)
        {
            o.Add(new("Lnk.LolbinTarget", $"Atalho executa {targetName} com argumentos" + (argLen > 100 ? " longos" : ""),
                argLen > 100 ? 30 : 15, ThreatCategory.MaliciousScript, DetectionMethod.Structural,
                $"{target} {Truncate(info.Arguments, 300)}"));
            if (info.IconLocation != null && (info.IconLocation.Contains(".pdf", StringComparison.OrdinalIgnoreCase)
                                              || info.IconLocation.Contains("imageres", StringComparison.OrdinalIgnoreCase)
                                              || info.IconLocation.Contains("shell32", StringComparison.OrdinalIgnoreCase)))
                o.Add(new("Lnk.IconSpoof", "Atalho para interpretador de comandos usando ícone de documento/pasta", 20, ThreatCategory.Trojan,
                    DetectionMethod.Naming, info.IconLocation, IgnoresTrust: true));
        }
        if (argLen > 1024)
            o.Add(new("Lnk.HugeArguments", "Atalho com argumentos extremamente longos (comando embutido)", 20, ThreatCategory.MaliciousScript,
                DetectionMethod.Structural, $"{argLen} caracteres"));
        if (info.Arguments != null && info.Arguments.Length - info.Arguments.TrimStart().Length > 50)
            o.Add(new("Lnk.PaddedArguments", "Argumentos precedidos por muitos espaços (ocultos nas Propriedades)", 25, ThreatCategory.MaliciousScript, DetectionMethod.Structural));
    }

    private static string? Truncate(string? s, int n) => s == null ? null : s.Length <= n ? s : s[..n] + "…";
}
