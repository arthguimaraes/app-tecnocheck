using System.Text;

namespace DefenderCheck.Analysis.FileTypes;

public enum FileKind
{
    Unknown, Empty, PE, Elf, MachO, Zip, Ooxml, Jar, Apk, Rar, SevenZip, Cab, Gzip, Bzip2, Xz, Tar, Iso, Ole, Pdf, Lnk, Rtf,
    Script, Html, Image, Media, Text, Chm, Registry
}

public sealed record FileTypeInfo(FileKind Kind, string Description, string? ScriptLanguage = null)
{
    public bool IsExecutable => Kind is FileKind.PE or FileKind.Elf or FileKind.MachO;
    public bool IsArchive => Kind is FileKind.Zip or FileKind.Jar or FileKind.Apk or FileKind.Rar or FileKind.SevenZip or FileKind.Cab
        or FileKind.Gzip or FileKind.Bzip2 or FileKind.Xz or FileKind.Tar or FileKind.Iso;
    public bool IsDocument => Kind is FileKind.Ooxml or FileKind.Ole or FileKind.Pdf or FileKind.Rtf;
    public bool IsScript => Kind is FileKind.Script or FileKind.Html or FileKind.Registry;

    /// <summary>Grupo usado pelo filtro "fileTypes" das regras.</summary>
    public string RuleGroup => Kind switch
    {
        FileKind.PE or FileKind.Elf or FileKind.MachO => "pe",
        FileKind.Script or FileKind.Html or FileKind.Registry => "script",
        FileKind.Ooxml or FileKind.Ole or FileKind.Rtf => "document",
        FileKind.Pdf => "pdf",
        FileKind.Lnk => "lnk",
        FileKind.Text => "text",
        _ when IsArchive => "archive",
        _ => "other"
    };
}

/// <summary>Identifica o tipo REAL do arquivo pelo conteúdo (assinaturas mágicas), independentemente da extensão.</summary>
public static class FileTypeDetector
{
    private static readonly Dictionary<string, string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        [".ps1"] = "PowerShell", [".psm1"] = "PowerShell", [".psd1"] = "PowerShell",
        [".bat"] = "Batch", [".cmd"] = "Batch",
        [".vbs"] = "VBScript", [".vbe"] = "VBScript (codificado)",
        [".js"] = "JScript/JavaScript", [".jse"] = "JScript (codificado)", [".mjs"] = "JavaScript",
        [".wsf"] = "Windows Script File", [".wsh"] = "Windows Script Host", [".hta"] = "HTML Application",
        [".py"] = "Python", [".pyw"] = "Python", [".sh"] = "Shell", [".scf"] = "Shell Command File",
        [".inf"] = "INF", [".sct"] = "Scriptlet", [".au3"] = "AutoIt", [".ahk"] = "AutoHotkey",
        [".url"] = "Atalho de Internet", [".iqy"] = "Consulta Web do Excel", [".slk"] = "SYLK"
    };

    /// <summary>Extensões em que o usuário espera um documento/mídia — um executável com elas é disfarce.</summary>
    public static readonly HashSet<string> DocumentLikeExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".rtf", ".odt", ".csv",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".ico", ".svg",
        ".mp3", ".mp4", ".avi", ".mkv", ".mov", ".wav", ".wma", ".wmv", ".flac",
        ".zip", ".rar", ".7z", ".htm", ".html", ".xml", ".json"
    };

    /// <summary>Extensões legítimas para conteúdo PE.</summary>
    public static readonly HashSet<string> PeExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv", ".efi", ".com", ".mui", ".ax", ".acm", ".tlb",
        ".winmd", ".node", ".pyd", ".xll", ".wll", ".ime", ".tsp", ".rll", ".bpl", ".api", ".flt", ".8bf",
        ".vst", ".aex", ".spi", ".fon", ".msstyles", ".dat", ".bin", ".tmp", ".old", ".bak", ".mun", ".cpx",
        ".ppl", ".lex", ".asi", ".arx", ".crx", ".ds", ".exe_", ".dl_", ".plugin", ".module", ".mod", ".manifest"
    };

    public static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".com", ".pif", ".msi", ".msp", ".bat", ".cmd", ".ps1",
        ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".lnk", ".jar", ".scf", ".reg", ".msc", ".gadget",
        ".application", ".appref-ms", ".inf", ".sct", ".chm", ".iso", ".img", ".vhd", ".vhdx", ".url", ".xll"
    };

    public static bool IsScriptExtension(string ext) => ScriptExtensions.ContainsKey(ext);

    public static FileTypeInfo Detect(ReadOnlySpan<byte> h, string extension)
    {
        if (h.Length == 0) return new(FileKind.Empty, "Arquivo vazio");

        if (h.Length >= 64 && h[0] == (byte)'M' && h[1] == (byte)'Z')
        {
            int peOff = BitConverter.ToInt32(h.Slice(0x3C, 4));
            if (peOff > 0 && peOff + 4 <= h.Length && h[peOff] == 'P' && h[peOff + 1] == 'E' && h[peOff + 2] == 0 && h[peOff + 3] == 0)
                return new(FileKind.PE, "Executável Windows (PE)");
            if (peOff > 0 && peOff + 2 <= h.Length && h[peOff] == 'N' && h[peOff + 1] == 'E')
                return new(FileKind.PE, "Executável Windows 16 bits (NE)");
            return new(FileKind.PE, "Executável MZ (DOS)");
        }
        if (StartsWith(h, 0x7F, (byte)'E', (byte)'L', (byte)'F')) return new(FileKind.Elf, "Executável ELF (Linux)");
        if (StartsWith(h, 0xCF, 0xFA, 0xED, 0xFE) || StartsWith(h, 0xCE, 0xFA, 0xED, 0xFE) || StartsWith(h, 0xCA, 0xFE, 0xBA, 0xBE) && !extension.Equals(".class", StringComparison.OrdinalIgnoreCase))
            return new(FileKind.MachO, "Executável Mach-O (macOS)");
        if (StartsWith(h, (byte)'P', (byte)'K', 3, 4) || StartsWith(h, (byte)'P', (byte)'K', 5, 6))
        {
            var e = extension.ToLowerInvariant();
            if (e is ".docx" or ".docm" or ".xlsx" or ".xlsm" or ".pptx" or ".pptm" or ".dotm" or ".xltm" or ".potm" or ".ppsm" or ".xlam")
                return new(FileKind.Ooxml, "Documento Office (OOXML)");
            if (e is ".jar") return new(FileKind.Jar, "Arquivo Java (JAR)");
            if (e is ".apk") return new(FileKind.Apk, "Pacote Android (APK)");
            if (ContainsAscii(h, "[Content_Types].xml")) return new(FileKind.Ooxml, "Documento Office (OOXML)");
            if (ContainsAscii(h, "META-INF/MANIFEST.MF")) return new(FileKind.Jar, "Arquivo Java (JAR)");
            return new(FileKind.Zip, "Arquivo compactado ZIP");
        }
        if (StartsWith(h, (byte)'R', (byte)'a', (byte)'r', (byte)'!', 0x1A, 0x07)) return new(FileKind.Rar, "Arquivo compactado RAR");
        if (StartsWith(h, (byte)'7', (byte)'z', 0xBC, 0xAF, 0x27, 0x1C)) return new(FileKind.SevenZip, "Arquivo compactado 7-Zip");
        if (StartsWith(h, (byte)'M', (byte)'S', (byte)'C', (byte)'F')) return new(FileKind.Cab, "Arquivo compactado CAB");
        if (StartsWith(h, 0x1F, 0x8B)) return new(FileKind.Gzip, "Arquivo compactado GZIP");
        if (StartsWith(h, (byte)'B', (byte)'Z', (byte)'h')) return new(FileKind.Bzip2, "Arquivo compactado BZIP2");
        if (StartsWith(h, 0xFD, (byte)'7', (byte)'z', (byte)'X', (byte)'Z', 0)) return new(FileKind.Xz, "Arquivo compactado XZ");
        if (h.Length > 262 && h.Slice(257, 5).SequenceEqual("ustar"u8)) return new(FileKind.Tar, "Arquivo TAR");
        if (h.Length > 0x8006 && h.Slice(0x8001, 5).SequenceEqual("CD001"u8)) return new(FileKind.Iso, "Imagem de disco ISO");
        if (StartsWith(h, 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1))
        {
            var e = extension.ToLowerInvariant();
            if (e is ".msi" or ".msp" or ".mst") return new(FileKind.Ole, "Pacote Windows Installer (MSI)");
            return new(FileKind.Ole, "Documento OLE (Office 97-2003/MSI)");
        }
        if (StartsWith(h, (byte)'%', (byte)'P', (byte)'D', (byte)'F')) return new(FileKind.Pdf, "Documento PDF");
        if (h.Length >= 20 && StartsWith(h, 0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0x00)) return new(FileKind.Lnk, "Atalho do Windows (LNK)");
        if (StartsWith(h, (byte)'{', (byte)'\\', (byte)'r', (byte)'t', (byte)'f')) return new(FileKind.Rtf, "Documento RTF");
        if (StartsWith(h, (byte)'I', (byte)'T', (byte)'S', (byte)'F')) return new(FileKind.Chm, "Ajuda HTML compilada (CHM)");
        if (StartsWith(h, 0xFF, 0xD8, 0xFF)) return new(FileKind.Image, "Imagem JPEG");
        if (StartsWith(h, 0x89, (byte)'P', (byte)'N', (byte)'G')) return new(FileKind.Image, "Imagem PNG");
        if (StartsWith(h, (byte)'G', (byte)'I', (byte)'F', (byte)'8')) return new(FileKind.Image, "Imagem GIF");
        if (StartsWith(h, (byte)'B', (byte)'M') && h.Length > 14 && extension.Equals(".bmp", StringComparison.OrdinalIgnoreCase)) return new(FileKind.Image, "Imagem BMP");
        if (h.Length > 12 && StartsWith(h, (byte)'R', (byte)'I', (byte)'F', (byte)'F')) return new(FileKind.Media, "Mídia RIFF (WAV/AVI/WEBP)");
        if (h.Length > 12 && h.Slice(4, 4).SequenceEqual("ftyp"u8)) return new(FileKind.Media, "Mídia MP4/MOV");
        if (StartsWith(h, (byte)'I', (byte)'D', (byte)'3')) return new(FileKind.Media, "Áudio MP3");
        if (StartsWith(h, (byte)'O', (byte)'g', (byte)'g', (byte)'S')) return new(FileKind.Media, "Mídia OGG");
        if (StartsWith(h, 0x1A, 0x45, 0xDF, 0xA3)) return new(FileKind.Media, "Mídia Matroska/WebM");
        if (StartsWith(h, (byte)'f', (byte)'L', (byte)'a', (byte)'C')) return new(FileKind.Media, "Áudio FLAC");

        // Conteúdo textual
        if (LooksLikeText(h))
        {
            if (ScriptExtensions.TryGetValue(extension, out var lang)) return new(FileKind.Script, "Script " + lang, lang);
            if (extension.Equals(".reg", StringComparison.OrdinalIgnoreCase) || StartsWithText(h, "Windows Registry Editor"))
                return new(FileKind.Registry, "Arquivo de Registro (.reg)", "Registro");
            var head = Encoding.UTF8.GetString(h[..Math.Min(h.Length, 512)]).TrimStart('﻿', ' ', '\r', '\n', '\t');
            if (head.StartsWith("#!", StringComparison.Ordinal)) return new(FileKind.Script, "Script (shebang)", "Shell");
            if (head.StartsWith("<html", StringComparison.OrdinalIgnoreCase) || head.StartsWith("<!doctype html", StringComparison.OrdinalIgnoreCase))
                return new(FileKind.Html, "Documento HTML", "HTML");
            if (head.StartsWith("<?xml", StringComparison.OrdinalIgnoreCase) && head.Contains("<job", StringComparison.OrdinalIgnoreCase))
                return new(FileKind.Script, "Windows Script File", "Windows Script File");
            if (head.StartsWith("@echo off", StringComparison.OrdinalIgnoreCase)) return new(FileKind.Script, "Script Batch", "Batch");
            return new(FileKind.Text, "Texto");
        }
        return new(FileKind.Unknown, "Binário de formato não identificado");
    }

    private static bool StartsWith(ReadOnlySpan<byte> h, params byte[] sig) => h.Length >= sig.Length && h[..sig.Length].SequenceEqual(sig);
    private static bool StartsWithText(ReadOnlySpan<byte> h, string s) => h.Length >= s.Length && h[..s.Length].SequenceEqual(Encoding.ASCII.GetBytes(s));
    private static bool ContainsAscii(ReadOnlySpan<byte> h, string s) => h.IndexOf(Encoding.ASCII.GetBytes(s)) >= 0;

    /// <summary>Heurística de texto: amostra sem bytes nulos (ou UTF-16 com BOM) e poucos bytes de controle.</summary>
    public static bool LooksLikeText(ReadOnlySpan<byte> h)
    {
        var sample = h[..Math.Min(h.Length, 8192)];
        if (sample.Length >= 2 && sample[0] == 0xFF && sample[1] == 0xFE) return true; // UTF-16LE BOM
        int control = 0;
        foreach (var b in sample)
        {
            if (b == 0) return false;
            if (b < 0x09 || (b > 0x0D && b < 0x20 && b != 0x1B)) control++;
        }
        return control <= sample.Length / 100;
    }

    /// <summary>Converte conteúdo textual (UTF-8/ANSI/UTF-16) em string para análise de scripts.</summary>
    public static string DecodeText(ReadOnlySpan<byte> data, int maxChars = 4 * 1024 * 1024)
    {
        var d = data[..Math.Min(data.Length, maxChars * 2)];
        if (d.Length >= 2 && d[0] == 0xFF && d[1] == 0xFE) return Encoding.Unicode.GetString(d[2..]);
        if (d.Length >= 3 && d[0] == 0xEF && d[1] == 0xBB && d[2] == 0xBF) return Encoding.UTF8.GetString(d[3..]);
        return Encoding.UTF8.GetString(d);
    }
}
