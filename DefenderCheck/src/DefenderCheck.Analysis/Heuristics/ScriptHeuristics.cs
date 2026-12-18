using System.Text.RegularExpressions;
using DefenderCheck.Analysis.FileTypes;
using DefenderCheck.Core.Models;

namespace DefenderCheck.Analysis.Heuristics;

/// <summary>Métricas de ofuscação em scripts (os padrões de comportamento ficam nas regras do banco).</summary>
public static partial class ScriptHeuristics
{
    [GeneratedRegex(@"[A-Za-z0-9+/]{2000,}={0,2}")]
    private static partial Regex LongBase64();

    [GeneratedRegex(@"\[char\]\s*(0x[0-9a-f]+|\d+)", RegexOptions.IgnoreCase)]
    private static partial Regex PsCharCode();

    [GeneratedRegex(@"\bchrw?\s*\(\s*\d+", RegexOptions.IgnoreCase)]
    private static partial Regex VbChr();

    [GeneratedRegex(@"[""']\s*\+\s*[""']")]
    private static partial Regex Concat();

    // Crase seguida de letra que NÃO é sequência de escape do PowerShell (`0 `a `b `e `f `n `r `t `u `v).
    [GeneratedRegex(@"\w`[c-dg-mo-qswx-zA-Z]")]
    private static partial Regex PsBacktick();

    [GeneratedRegex(@"\w\^\w")]
    private static partial Regex BatchCaret();

    [GeneratedRegex(@"%[a-z]+:~-?\d+,-?\d+%", RegexOptions.IgnoreCase)]
    private static partial Regex BatchSubstring();

    /// <summary>Código de caractere ASCII imprimível (32–126)? Glyphs de ícones (ex.: [char]0xE923) não são ofuscação.</summary>
    private static bool IsAsciiCode(string m)
    {
        int i = m.Length - 1;
        while (i >= 0 && Uri.IsHexDigit(m[i])) i--;
        var num = m[(i + 1)..];
        bool hex = i >= 1 && (m[i] == 'x' || m[i] == 'X') && m[i - 1] == '0';
        if (hex) { if (!int.TryParse(num, System.Globalization.NumberStyles.HexNumber, null, out var h)) return false; return h is >= 32 and <= 126; }
        return int.TryParse(num, out var d) && d is >= 32 and <= 126;
    }

    /// <summary>0 = desconhecido, 1 = executável PE, 2 = recurso (imagem/ícone/fonte/compactado de mídia).</summary>
    private static int ClassifyBase64(ReadOnlySpan<char> b64)
    {
        Span<byte> head = stackalloc byte[12];
        var prefix = b64[..Math.Min(16, b64.Length & ~3)];
        if (!Convert.TryFromBase64Chars(prefix, head, out int n) || n < 4) return 0;
        head = head[..n];
        if (head[0] == 'M' && head[1] == 'Z') return 1;
        if (head.StartsWith(new byte[] { 0x89, 0x50, 0x4E, 0x47 }) || head.StartsWith(new byte[] { 0xFF, 0xD8, 0xFF }) ||
            head.StartsWith("GIF8"u8) || head.StartsWith("BM"u8) || head.StartsWith(new byte[] { 0, 0, 1, 0 }) || head.StartsWith(new byte[] { 0, 0, 2, 0 }) ||
            head.StartsWith("wOFF"u8) || head.StartsWith("wOF2"u8) || head.StartsWith("RIFF"u8) || head.StartsWith("<svg"u8) || head.StartsWith("<?xm"u8) ||
            head.StartsWith(new byte[] { 0, 1, 0, 0 }) || head.StartsWith("OTTO"u8))
            return 2;
        return 0;
    }

    public static void Analyze(AnalysisContext ctx, List<Indicator> o)
    {
        if (!ctx.Type.IsScript) return;
        var text = FileTypeDetector.DecodeText(ctx.Content.Span);
        if (text.Length == 0) return;
        var ext = ctx.Extension.ToLowerInvariant();

        if (ext is ".vbe" or ".jse")
            o.Add(new("Script.Encoded", "Script codificado (VBE/JSE) — formato usado quase só para esconder código", 25, ThreatCategory.MaliciousScript, DetectionMethod.Heuristic));
        if (ext == ".hta")
            o.Add(new("Script.Hta", "Aplicativo HTML (HTA): executa com privilégios completos fora do navegador", 12, ThreatCategory.MaliciousScript, DetectionMethod.Heuristic));

        int maxLine = 0;
        foreach (var line in text.AsSpan().EnumerateLines()) maxLine = Math.Max(maxLine, line.Length);
        if (maxLine > 5000)
            o.Add(new("Script.LongLine", "Linha extremamente longa (código compactado/ofuscado)", 10, ThreatCategory.MaliciousScript, DetectionMethod.Heuristic, $"{maxLine} caracteres"));

        // Limites proporcionais ao tamanho: scripts grandes (ex.: interfaces WPF) têm mais ocorrências legítimas.
        int scale = Math.Max(1, text.Length / 50_000);

        bool execBlob = false, otherBlob = false; int resources = 0;
        foreach (Match m in LongBase64().Matches(text))
        {
            switch (ClassifyBase64(m.ValueSpan))
            {
                case 1: execBlob = true; break;
                case 2: resources++; break;
                default: otherBlob = true; break;
            }
        }
        if (execBlob)
            o.Add(new("Script.Base64Executable", "Executável (PE) codificado em Base64 embutido no script", 40, ThreatCategory.Dropper, DetectionMethod.Heuristic));
        else if (otherBlob)
            o.Add(new("Script.Base64Blob", "Bloco Base64 extenso embutido (conteúdo não identificado)", 15, ThreatCategory.MaliciousScript, DetectionMethod.Heuristic));

        int charCodes = 0;
        foreach (Match m in PsCharCode().Matches(text)) if (IsAsciiCode(m.Value)) charCodes++;
        foreach (Match m in VbChr().Matches(text)) if (IsAsciiCode(m.Value)) charCodes++;
        if (charCodes > 20 * scale)
            o.Add(new("Script.CharCodes", "Montagem de texto por códigos de caractere (ofuscação)", 18, ThreatCategory.MaliciousScript, DetectionMethod.Heuristic, $"{charCodes} ocorrências"));

        int concat = Concat().Count(text);
        if (concat > 60 * scale)
            o.Add(new("Script.Concat", "Fragmentação excessiva de strings por concatenação (ofuscação)", 15, ThreatCategory.MaliciousScript, DetectionMethod.Heuristic, $"{concat} ocorrências"));

        if (ext is ".ps1" or ".psm1")
        {
            int bt = PsBacktick().Count(text);
            if (bt > 15 * scale)
                o.Add(new("Script.PsBacktick", "Ofuscação por crases dentro de palavras do PowerShell", 18, ThreatCategory.MaliciousScript, DetectionMethod.Heuristic, $"{bt} ocorrências"));
        }
        if (ext is ".bat" or ".cmd")
        {
            int caret = BatchCaret().Count(text);
            int sub = BatchSubstring().Count(text);
            if (caret > 25 || sub > 25)
                o.Add(new("Script.BatchObfuscation", "Ofuscação de Batch (circunflexos/substrings de variáveis)", 20, ThreatCategory.MaliciousScript, DetectionMethod.Heuristic,
                    $"^: {caret}, substrings: {sub}"));
        }

        if (text.Length > 2000)
        {
            int symbols = 0, letters = 0;
            foreach (var c in text)
            {
                if (char.IsLetterOrDigit(c)) letters++;
                else if (!char.IsWhiteSpace(c)) symbols++;
            }
            double ratio = symbols / (double)Math.Max(1, symbols + letters);
            if (ratio > 0.40)
                o.Add(new("Script.SymbolRatio", "Proporção anormal de símbolos (código ofuscado)", 10, ThreatCategory.MaliciousScript, DetectionMethod.Heuristic, $"{ratio:P0}"));
        }
    }
}

/// <summary>Documentos: macros, objetos OLE, JavaScript em PDF e exploits conhecidos.</summary>
public static class DocumentHeuristics
{
    public static void Analyze(AnalysisContext ctx, List<Indicator> o)
    {
        var d = ctx.Content.Span;
        switch (ctx.Type.Kind)
        {
            case FileKind.Ole:
                if (d.IndexOf("_VBA_PROJECT"u8) >= 0 || d.IndexOf(System.Text.Encoding.Unicode.GetBytes("_VBA_PROJECT")) >= 0)
                    o.Add(new("Doc.Macros", "Documento contém macros VBA", 15, ThreatCategory.MaliciousScript, DetectionMethod.Structural));
                if (IndexOfNoCase(d, "Equation.3") >= 0)
                    o.Add(new("Doc.EquationEditor", "Objeto do Editor de Equações (alvo do exploit CVE-2017-11882)", 30, ThreatCategory.Exploit, DetectionMethod.Structural));
                break;
            case FileKind.Ooxml:
                AnalyzeOoxml(ctx, o);
                break;
            case FileKind.Rtf:
                bool objdata = IndexOfNoCase(d, "\\objdata") >= 0;
                if (objdata && IndexOfNoCase(d, "\\objupdate") >= 0)
                    o.Add(new("Rtf.AutoUpdateObject", "RTF com objeto OLE de atualização automática (técnica de exploit)", 30, ThreatCategory.Exploit, DetectionMethod.Structural));
                if (objdata && (IndexOfNoCase(d, "equation") >= 0 || IndexOfNoCase(d, "0002ce02") >= 0))
                    o.Add(new("Rtf.Equation", "RTF com objeto do Editor de Equações embutido (CVE-2017-11882/CVE-2018-0802)", 40, ThreatCategory.Exploit, DetectionMethod.Structural));
                else if (objdata)
                    o.Add(new("Rtf.EmbeddedObject", "RTF com objeto OLE embutido", 10, ThreatCategory.Suspicious, DetectionMethod.Structural));
                break;
            case FileKind.Pdf:
                int js = CountNoCase(d, "/JavaScript") + CountNoCase(d, "/JS ") + CountNoCase(d, "/JS(") + CountNoCase(d, "/JS<");
                bool open = CountNoCase(d, "/OpenAction") > 0 || CountNoCase(d, "/AA") > 0;
                if (js > 0)
                    o.Add(new("Pdf.JavaScript", "PDF contém JavaScript" + (open ? " executado automaticamente ao abrir" : ""), open ? 35 : 20,
                        ThreatCategory.Exploit, DetectionMethod.Structural, $"{js} referência(s)"));
                if (CountNoCase(d, "/Launch") > 0)
                    o.Add(new("Pdf.Launch", "PDF com ação /Launch (executa programas externos)", 35, ThreatCategory.Dropper, DetectionMethod.Structural));
                if (CountNoCase(d, "/EmbeddedFile") > 0)
                    o.Add(new("Pdf.EmbeddedFile", "PDF com arquivo embutido", 10, ThreatCategory.Suspicious, DetectionMethod.Structural));
                if (System.Text.RegularExpressions.Regex.IsMatch(System.Text.Encoding.Latin1.GetString(d[..Math.Min(d.Length, 4 << 20)]), @"/[A-Za-z]*#[0-9A-Fa-f]{2}[A-Za-z#0-9]*"))
                    o.Add(new("Pdf.ObfuscatedNames", "Nomes de objetos PDF ofuscados com escapes hexadecimais", 15, ThreatCategory.Suspicious, DetectionMethod.Structural));
                break;
        }
    }

    private static void AnalyzeOoxml(AnalysisContext ctx, List<Indicator> o)
    {
        try
        {
            using var ms = new MemoryStream(ctx.Content.ToArray(), writable: false);
            using var zip = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Read);
            foreach (var e in zip.Entries)
            {
                var n = e.FullName;
                if (n.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase))
                    o.Add(new("Doc.Macros", "Documento Office contém macros VBA (vbaProject.bin)", 15, ThreatCategory.MaliciousScript, DetectionMethod.Structural));
                else if (n.EndsWith(".rels", StringComparison.OrdinalIgnoreCase) && e.Length < 1 << 20)
                {
                    using var r = new StreamReader(e.Open());
                    var xml = r.ReadToEnd();
                    if (xml.Contains("TargetMode=\"External\"", StringComparison.OrdinalIgnoreCase)
                        && (xml.Contains("attachedTemplate", StringComparison.OrdinalIgnoreCase) || xml.Contains("/oleObject", StringComparison.OrdinalIgnoreCase)))
                        o.Add(new("Doc.RemoteTemplate", "Documento carrega modelo/objeto remoto (injeção de template)", 35, ThreatCategory.Downloader, DetectionMethod.Structural, n));
                }
                else if (n.Contains("/embeddings/", StringComparison.OrdinalIgnoreCase) && n.EndsWith(".bin", StringComparison.OrdinalIgnoreCase))
                    o.Add(new("Doc.OleEmbedding", "Documento com objeto OLE embutido", 8, ThreatCategory.Suspicious, DetectionMethod.Structural, n));
            }
        }
        catch { /* documento corrompido: sem indicadores estruturais */ }
    }

    private static int IndexOfNoCase(ReadOnlySpan<byte> d, string s)
    {
        var lower = System.Text.Encoding.ASCII.GetBytes(s.ToLowerInvariant());
        var upperFirst = System.Text.Encoding.ASCII.GetBytes(s);
        int i = d.IndexOf(upperFirst);
        return i >= 0 ? i : d.IndexOf(lower);
    }

    private static int CountNoCase(ReadOnlySpan<byte> d, string s)
    {
        var p = System.Text.Encoding.ASCII.GetBytes(s);
        int count = 0, pos = 0;
        while (pos < d.Length)
        {
            int i = d[pos..].IndexOf(p);
            if (i < 0) break;
            count++;
            pos += i + p.Length;
        }
        return count;
    }
}
