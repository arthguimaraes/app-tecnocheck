using System.Buffers.Binary;
using System.Text;
using DefenderCheck.Core.Util;

namespace DefenderCheck.Analysis.Pe;

public sealed class PeSection
{
    public string Name { get; init; } = "";
    public uint VirtualAddress { get; init; }
    public uint VirtualSize { get; init; }
    public uint RawPointer { get; init; }
    public uint RawSize { get; init; }
    public uint Characteristics { get; init; }
    public double Entropy { get; set; }
    public bool IsExecutable => (Characteristics & 0x20000000) != 0 || (Characteristics & 0x20) != 0;
    public bool IsWritable => (Characteristics & 0x80000000) != 0;
    public bool IsReadable => (Characteristics & 0x40000000) != 0;
    public string Flags => (IsReadable ? "R" : "-") + (IsWritable ? "W" : "-") + (IsExecutable ? "X" : "-");
}

public sealed record PeImport(string Dll, string Function);

/// <summary>
/// Parser PE próprio, tolerante a arquivos malformados (todas as leituras com verificação de limites).
/// Extrai cabeçalhos, seções, entropia, importações, exportações, TLS, overlay e diretórios relevantes.
/// </summary>
public sealed class PeFile
{
    public bool Valid { get; private set; }
    public string? ParseError { get; private set; }
    public ushort Machine { get; private set; }
    public bool Is64 { get; private set; }
    public bool IsDll { get; private set; }
    public ushort Subsystem { get; private set; }
    public ushort DllCharacteristics { get; private set; }
    public uint TimeDateStamp { get; private set; }
    public uint EntryPointRva { get; private set; }
    public ulong ImageBase { get; private set; }
    public uint SizeOfImage { get; private set; }
    public uint SizeOfHeaders { get; private set; }
    public uint CheckSumField { get; private set; }
    public uint CheckSumOffset { get; private set; }
    public List<PeSection> Sections { get; } = new();
    public List<PeImport> Imports { get; } = new();
    public HashSet<string> ImportedDlls { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> ImportedFunctions { get; } = new(StringComparer.Ordinal);
    public List<string> Exports { get; } = new();
    public string? ExportDllName { get; private set; }
    public bool HasTls { get; private set; }
    public int TlsCallbackCount { get; private set; }
    public bool IsDotNet { get; private set; }
    public uint CertificateTableOffset { get; private set; }
    public uint CertificateTableSize { get; private set; }
    public uint ResourceSize { get; private set; }
    public long OverlayOffset { get; private set; }
    public long OverlaySize { get; private set; }
    public double OverlayEntropy { get; private set; }
    public bool ImportsTruncated { get; private set; }
    public bool HeadersOnly { get; private set; }
    public long FileSize { get; private set; }

    public bool IsDriver => Subsystem == 1 /*NATIVE*/ && (ImportedDlls.Contains("ntoskrnl.exe") || ImportedDlls.Contains("hal.dll") || ImportedDlls.Contains("fltmgr.sys"));

    public PeSection? EntrySection => Sections.FirstOrDefault(s => EntryPointRva >= s.VirtualAddress && EntryPointRva < s.VirtualAddress + Math.Max(s.VirtualSize, s.RawSize));

    public DateTime? CompileTime => TimeDateStamp == 0 ? null : DateTimeOffset.FromUnixTimeSeconds(TimeDateStamp).UtcDateTime;

    public string MachineName => Machine switch
    {
        0x14c => "x86", 0x8664 => "x64", 0xAA64 => "ARM64", 0x1c0 => "ARM", 0x1c4 => "ARMv7", 0x200 => "IA64", 0 => "desconhecida", _ => $"0x{Machine:X}"
    };

    public string SubsystemName => Subsystem switch
    {
        1 => "Nativo (driver/kernel)", 2 => "GUI Windows", 3 => "Console Windows", 9 => "Windows CE", 10 => "EFI Application",
        11 => "EFI Boot Driver", 12 => "EFI Runtime Driver", 16 => "Windows Boot Application", _ => Subsystem.ToString()
    };

    /// <param name="data">Conteúdo do arquivo (pode ser apenas o início em arquivos enormes).</param>
    /// <param name="fileSize">Tamanho real do arquivo no disco.</param>
    public static PeFile Parse(ReadOnlySpan<byte> data, long fileSize)
    {
        var pe = new PeFile { FileSize = fileSize, HeadersOnly = data.Length < fileSize };
        try { pe.ParseCore(data); }
        catch (Exception ex) { pe.Valid = false; pe.ParseError = ex.Message; }
        return pe;
    }

    private void ParseCore(ReadOnlySpan<byte> d)
    {
        if (d.Length < 64 || d[0] != 'M' || d[1] != 'Z') { ParseError = "Sem cabeçalho MZ"; return; }
        int peOff = I32(d, 0x3C);
        if (peOff <= 0 || peOff > d.Length - 24 || d[peOff] != 'P' || d[peOff + 1] != 'E' || d[peOff + 2] != 0 || d[peOff + 3] != 0)
        { ParseError = "Assinatura PE ausente/inválida"; return; }

        int fh = peOff + 4;
        Machine = U16(d, fh);
        int nSections = U16(d, fh + 2);
        TimeDateStamp = U32(d, fh + 4);
        int optSize = U16(d, fh + 16);
        ushort characteristics = U16(d, fh + 18);
        IsDll = (characteristics & 0x2000) != 0;

        int opt = fh + 20;
        if (opt + 2 > d.Length) { ParseError = "Cabeçalho opcional truncado"; return; }
        ushort magic = U16(d, opt);
        Is64 = magic == 0x20B;
        if (magic != 0x10B && magic != 0x20B) { ParseError = $"Magic do cabeçalho opcional inválido (0x{magic:X})"; return; }

        EntryPointRva = U32(d, opt + 16);
        ImageBase = Is64 ? U64(d, opt + 24) : U32(d, opt + 28);
        SizeOfImage = U32(d, opt + 56);
        SizeOfHeaders = U32(d, opt + 60);
        CheckSumOffset = (uint)(opt + 64);
        CheckSumField = U32(d, opt + 64);
        Subsystem = U16(d, opt + 68);
        DllCharacteristics = U16(d, opt + 70);
        _ddOff = opt + (Is64 ? 112 : 96);
        _numDirs = Math.Min(U32(d, opt + (Is64 ? 108 : 92)), 16);

        // Seções
        int secOff = opt + optSize;
        nSections = Math.Min(nSections, 96);
        for (int i = 0; i < nSections; i++)
        {
            int s = secOff + i * 40;
            if (s + 40 > d.Length) break;
            var nameBytes = d.Slice(s, 8);
            int z = nameBytes.IndexOf((byte)0);
            var name = Encoding.ASCII.GetString(z >= 0 ? nameBytes[..z] : nameBytes);
            var sec = new PeSection
            {
                Name = name,
                VirtualSize = U32(d, s + 8),
                VirtualAddress = U32(d, s + 12),
                RawSize = U32(d, s + 16),
                RawPointer = U32(d, s + 20),
                Characteristics = U32(d, s + 36)
            };
            if (sec.RawPointer < d.Length && sec.RawSize > 0)
            {
                long len = Math.Min(sec.RawSize, d.Length - sec.RawPointer);
                sec.Entropy = Entropy.Shannon(d.Slice((int)sec.RawPointer, (int)len));
            }
            Sections.Add(sec);
        }
        Valid = true;

        // Overlay: dados após o fim da última seção
        long endOfImage = SizeOfHeaders;
        foreach (var s in Sections)
            if (s.RawSize > 0) endOfImage = Math.Max(endOfImage, (long)s.RawPointer + s.RawSize);
        var cert = Dir(d, 4);
        CertificateTableOffset = cert.rva; // para o diretório de segurança o "rva" é offset de arquivo
        CertificateTableSize = cert.size;
        long overlayEnd = FileSize;
        if (cert.size > 0 && cert.rva >= endOfImage && cert.rva + (long)cert.size <= overlayEnd)
            overlayEnd = cert.rva; // a assinatura Authenticode não conta como overlay suspeito
        if (endOfImage < overlayEnd)
        {
            OverlayOffset = endOfImage;
            OverlaySize = overlayEnd - endOfImage;
            if (endOfImage < d.Length)
            {
                int len = (int)Math.Min(Math.Min(OverlaySize, d.Length - endOfImage), 4 * 1024 * 1024);
                OverlayEntropy = Entropy.Shannon(d.Slice((int)endOfImage, len));
            }
        }

        var clr = Dir(d, 14);
        IsDotNet = clr.rva != 0 && clr.size != 0;
        var tls = Dir(d, 9);
        if (tls.rva != 0)
        {
            HasTls = true;
            int tOff = RvaToOffset(tls.rva, d.Length);
            if (tOff >= 0)
            {
                ulong cbVa = Is64 ? U64(d, tOff + 24) : U32(d, tOff + 12);
                if (cbVa > ImageBase)
                {
                    int cbOff = RvaToOffset((uint)(cbVa - ImageBase), d.Length);
                    int ptr = Is64 ? 8 : 4;
                    for (int i = 0; cbOff >= 0 && i < 32 && cbOff + (i + 1) * ptr <= d.Length; i++)
                    {
                        ulong v = Is64 ? U64(d, cbOff + i * 8) : U32(d, cbOff + i * 4);
                        if (v == 0) break;
                        TlsCallbackCount++;
                    }
                }
            }
        }
        ResourceSize = Dir(d, 2).size;

        ParseImports(d, Dir(d, 1).rva);
        ParseExports(d, Dir(d, 0).rva, Dir(d, 0).size);
    }

    private void ParseImports(ReadOnlySpan<byte> d, uint rva)
    {
        if (rva == 0) return;
        int off = RvaToOffset(rva, d.Length);
        if (off < 0) { ImportsTruncated = HeadersOnly; return; }
        int total = 0;
        for (int i = 0; i < 512; i++)
        {
            int desc = off + i * 20;
            if (desc + 20 > d.Length) { ImportsTruncated = true; break; }
            uint origThunk = U32(d, desc), nameRva = U32(d, desc + 12), firstThunk = U32(d, desc + 16);
            if (origThunk == 0 && nameRva == 0 && firstThunk == 0) break;
            string dll = ReadAsciiz(d, RvaToOffset(nameRva, d.Length), 256);
            if (dll.Length == 0) continue;
            ImportedDlls.Add(dll);
            int thunkOff = RvaToOffset(origThunk != 0 ? origThunk : firstThunk, d.Length);
            if (thunkOff < 0) continue;
            int step = Is64 ? 8 : 4;
            for (int j = 0; j < 4096 && total < 20000; j++)
            {
                int t = thunkOff + j * step;
                if (t + step > d.Length) { ImportsTruncated = true; break; }
                ulong val = Is64 ? U64(d, t) : U32(d, t);
                if (val == 0) break;
                bool byOrdinal = Is64 ? (val & 0x8000000000000000UL) != 0 : (val & 0x80000000UL) != 0;
                string fn;
                if (byOrdinal) fn = "#" + (val & 0xFFFF);
                else
                {
                    int hn = RvaToOffset((uint)(val & 0x7FFFFFFF), d.Length);
                    fn = hn >= 0 ? ReadAsciiz(d, hn + 2, 256) : "";
                }
                if (fn.Length == 0) continue;
                Imports.Add(new PeImport(dll, fn));
                ImportedFunctions.Add(fn);
                total++;
            }
        }
    }

    private void ParseExports(ReadOnlySpan<byte> d, uint rva, uint size)
    {
        if (rva == 0 || size == 0) return;
        int off = RvaToOffset(rva, d.Length);
        if (off < 0 || off + 40 > d.Length) return;
        ExportDllName = ReadAsciiz(d, RvaToOffset(U32(d, off + 12), d.Length), 256);
        uint nNames = Math.Min(U32(d, off + 24), 8192);
        int namesOff = RvaToOffset(U32(d, off + 32), d.Length);
        if (namesOff < 0) return;
        for (int i = 0; i < nNames; i++)
        {
            if (namesOff + i * 4 + 4 > d.Length) break;
            var name = ReadAsciiz(d, RvaToOffset(U32(d, namesOff + i * 4), d.Length), 256);
            if (name.Length > 0) Exports.Add(name);
        }
    }

    private int _ddOff;
    private uint _numDirs;

    private (uint rva, uint size) Dir(ReadOnlySpan<byte> d, int i) =>
        i < _numDirs && _ddOff + i * 8 + 8 <= d.Length ? (U32(d, _ddOff + i * 8), U32(d, _ddOff + i * 8 + 4)) : (0u, 0u);

    public int RvaToOffset(uint rva, int dataLength)
    {
        if (rva == 0) return -1;
        if (rva < SizeOfHeaders) return rva < dataLength ? (int)rva : -1;
        foreach (var s in Sections)
        {
            uint size = Math.Max(s.VirtualSize, s.RawSize);
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + size)
            {
                long off = (long)rva - s.VirtualAddress + s.RawPointer;
                return off >= 0 && off < dataLength ? (int)off : -1;
            }
        }
        return -1;
    }

    /// <summary>Calcula o checksum PE (mesmo algoritmo de CheckSumMappedFile). Requer o arquivo inteiro.</summary>
    public uint ComputeChecksum(ReadOnlySpan<byte> d)
    {
        ulong sum = 0;
        int len = d.Length;
        for (int i = 0; i + 1 < len; i += 2)
        {
            if (i == CheckSumOffset || i == CheckSumOffset + 2) continue;
            sum += BinaryPrimitives.ReadUInt16LittleEndian(d.Slice(i, 2));
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        if ((len & 1) != 0) { sum += d[len - 1]; sum = (sum & 0xFFFF) + (sum >> 16); }
        sum = (sum & 0xFFFF) + (sum >> 16);
        return (uint)sum + (uint)len;
    }

    private static string ReadAsciiz(ReadOnlySpan<byte> d, int off, int max)
    {
        if (off < 0 || off >= d.Length) return "";
        var s = d.Slice(off, Math.Min(max, d.Length - off));
        int z = s.IndexOf((byte)0);
        if (z >= 0) s = s[..z];
        foreach (var b in s) if (b < 0x20 || b > 0x7E) return "";
        return Encoding.ASCII.GetString(s);
    }

    private static ushort U16(ReadOnlySpan<byte> d, int o) => o >= 0 && o + 2 <= d.Length ? BinaryPrimitives.ReadUInt16LittleEndian(d.Slice(o, 2)) : (ushort)0;
    private static uint U32(ReadOnlySpan<byte> d, int o) => o >= 0 && o + 4 <= d.Length ? BinaryPrimitives.ReadUInt32LittleEndian(d.Slice(o, 4)) : 0u;
    private static int I32(ReadOnlySpan<byte> d, int o) => o >= 0 && o + 4 <= d.Length ? BinaryPrimitives.ReadInt32LittleEndian(d.Slice(o, 4)) : 0;
    private static ulong U64(ReadOnlySpan<byte> d, int o) => o >= 0 && o + 8 <= d.Length ? BinaryPrimitives.ReadUInt64LittleEndian(d.Slice(o, 8)) : 0UL;
}
