using System.Diagnostics;
using System.Formats.Tar;
using System.IO.Compression;
using DefenderCheck.Analysis.FileTypes;
using DefenderCheck.Core.IO;
using DefenderCheck.Core.Models;

namespace DefenderCheck.Analysis.Archives;

public sealed record ArchiveMember(string Name, byte[] Data, long DeclaredSize, bool Truncated);

public sealed class ArchiveResult
{
    public int EntriesSeen { get; set; }
    public int EntriesExamined { get; set; }
    public long BytesExtracted { get; set; }
    public List<string> Issues { get; } = new();
    /// <summary>Conteúdo não pôde ser examinado integralmente (criptografia, formato, limites).</summary>
    public bool Incomplete { get; set; }
    public bool Encrypted { get; set; }
    public bool PossibleBomb { get; set; }
    public string Method { get; set; } = "";
}

/// <summary>
/// Lê o conteúdo de compactados SEM extraí-los no disco: tudo é processado em memória, com limites de
/// profundidade, quantidade de entradas, tamanho por entrada, tamanho total, taxa de compressão e tempo.
/// ZIP/OOXML/JAR/GZIP: nativo (.NET). RAR, 7Z, CAB, ISO, TAR, BZIP2, XZ: libarchive do próprio Windows
/// (System32\tar.exe), convertendo o compactado em fluxo TAR lido diretamente pelo motor.
/// </summary>
public static class ArchiveInspector
{
    private static readonly string SystemTar = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "tar.exe");
    public static bool LibArchiveAvailable => File.Exists(SystemTar);

    public static ArchiveResult Enumerate(FileTypeInfo type, string? diskPath, ReadOnlyMemory<byte> content, long fileSize,
        ArchiveLimits limits, Action<ArchiveMember> onMember, CancellationToken ct)
    {
        var result = new ArchiveResult();
        var budget = new Budget(limits, result);
        try
        {
            switch (type.Kind)
            {
                case FileKind.Zip or FileKind.Jar or FileKind.Apk or FileKind.Ooxml:
                    result.Method = "ZIP nativo";
                    EnumerateZip(diskPath, content, fileSize, budget, onMember, ct);
                    break;
                case FileKind.Gzip:
                    result.Method = "GZIP nativo";
                    EnumerateGzip(diskPath, content, fileSize, type, budget, onMember, ct);
                    break;
                default:
                    result.Method = "libarchive (tar.exe do Windows)";
                    EnumerateWithLibArchive(diskPath, content, fileSize, budget, onMember, ct);
                    break;
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (BudgetExceededException ex) { result.Incomplete = true; result.Issues.Add(ex.Message); }
        catch (InvalidDataException ex) { result.Incomplete = true; result.Issues.Add("Compactado corrompido ou formato não suportado: " + ex.Message); }
        catch (Exception ex) { result.Incomplete = true; result.Issues.Add($"Falha ao ler o compactado: {ex.GetType().Name}: {ex.Message}"); }
        return result;
    }

    private sealed class BudgetExceededException(string msg) : Exception(msg);

    private sealed class Budget(ArchiveLimits limits, ArchiveResult result)
    {
        public readonly ArchiveLimits Limits = limits;
        public readonly ArchiveResult Result = result;
        public readonly Stopwatch Clock = Stopwatch.StartNew();

        public void Check(CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            if (Result.EntriesSeen > Limits.MaxEntries)
                throw new BudgetExceededException($"Limite de {Limits.MaxEntries} entradas atingido — restante não examinado");
            if (Result.BytesExtracted > Limits.MaxTotalUncompressed)
                throw new BudgetExceededException($"Limite de {Limits.MaxTotalUncompressed / 1048576} MB descompactados atingido — restante não examinado");
            if (Clock.Elapsed > Limits.Timeout)
                throw new BudgetExceededException($"Tempo limite de {Limits.Timeout.TotalSeconds:F0}s por compactado atingido — restante não examinado");
        }
    }

    private static void EnumerateZip(string? diskPath, ReadOnlyMemory<byte> content, long fileSize, Budget b, Action<ArchiveMember> onMember, CancellationToken ct)
    {
        Stream stream;
        OpenResult? open = null;
        if (content.Length >= fileSize || diskPath == null)
            stream = new MemoryStream(content.ToArray(), writable: false);
        else
        {
            open = SafeFileReader.OpenRead(diskPath, sequential: false);
            if (!open.Success) throw new IOException(open.ErrorMessage);
            stream = open.Stream!;
        }
        using (open)
        using (stream)
        using (var zip = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true))
        {
            foreach (var e in zip.Entries)
            {
                if (e.FullName.EndsWith('/') || e.FullName.EndsWith('\\')) continue;
                b.Result.EntriesSeen++;
                b.Check(ct);
                if (e.IsEncrypted)
                {
                    b.Result.Encrypted = true;
                    b.Result.Incomplete = true;
                    if (b.Result.Issues.Count < 20) b.Result.Issues.Add($"Entrada protegida por senha: {e.FullName}");
                    continue;
                }
                if (e.CompressedLength > 0 && e.Length > 10 * 1024 * 1024 && (double)e.Length / e.CompressedLength > b.Limits.MaxCompressionRatio)
                {
                    b.Result.PossibleBomb = true;
                    b.Result.Incomplete = true;
                    b.Result.Issues.Add($"Taxa de compressão anormal ({e.Length / Math.Max(1, e.CompressedLength)}:1) em {e.FullName} — possível 'zip bomb', não extraída");
                    continue;
                }
                long take = Math.Min(e.Length, b.Limits.MaxEntrySize);
                byte[] data;
                using (var es = e.Open())
                    data = ReadUpTo(es, take);
                b.Result.BytesExtracted += data.Length;
                b.Result.EntriesExamined++;
                onMember(new ArchiveMember(e.FullName, data, e.Length, data.Length < e.Length));
            }
        }
    }

    private static void EnumerateGzip(string? diskPath, ReadOnlyMemory<byte> content, long fileSize, FileTypeInfo type, Budget b, Action<ArchiveMember> onMember, CancellationToken ct)
    {
        using var src = content.Length >= fileSize || diskPath == null
            ? (Stream)new MemoryStream(content.ToArray(), writable: false)
            : SafeFileReader.OpenRead(diskPath).Stream ?? throw new IOException("Falha ao abrir");
        using var gz = new GZipStream(src, CompressionMode.Decompress);
        var data = ReadUpTo(gz, b.Limits.MaxEntrySize + 1);
        bool truncated = data.Length > b.Limits.MaxEntrySize;
        if (truncated) Array.Resize(ref data, (int)b.Limits.MaxEntrySize);
        b.Result.BytesExtracted += data.Length;
        b.Result.EntriesSeen++;
        // .tar.gz: o conteúdo é TAR — enumerar as entradas internas
        if (data.Length > 262 && data.AsSpan(257, 5).SequenceEqual("ustar"u8))
        {
            ReadTar(new MemoryStream(data, writable: false), b, onMember, ct);
            if (truncated) { b.Result.Incomplete = true; b.Result.Issues.Add("TAR interno maior que o limite — parcialmente examinado"); }
            return;
        }
        b.Result.EntriesExamined++;
        var name = diskPath != null ? Path.GetFileNameWithoutExtension(diskPath) : "conteúdo";
        onMember(new ArchiveMember(name, data, data.Length, truncated));
    }

    private static void EnumerateWithLibArchive(string? diskPath, ReadOnlyMemory<byte> content, long fileSize, Budget b, Action<ArchiveMember> onMember, CancellationToken ct)
    {
        if (!LibArchiveAvailable)
            throw new InvalidDataException("tar.exe (libarchive) não disponível neste Windows — formato não suportado");
        bool fromDisk = diskPath != null && content.Length < fileSize || diskPath != null && fileSize > 16 * 1024 * 1024;
        var psi = new ProcessStartInfo(SystemTar)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = !fromDisk,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetTempPath()
        };
        // "-c -f - --format pax @arquivo": recompacta as entradas como TAR para a saída padrão (nada é gravado em disco)
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("-f");
        psi.ArgumentList.Add("-");
        psi.ArgumentList.Add("--format");
        psi.ArgumentList.Add("pax");
        psi.ArgumentList.Add(fromDisk ? "@" + diskPath : "@-");

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Falha ao iniciar tar.exe");
        try { proc.PriorityClass = ProcessPriorityClass.BelowNormal; } catch { }
        var stderrTask = proc.StandardError.ReadToEndAsync(ct);
        Task? feeder = null;
        if (!fromDisk)
        {
            var bytes = content;
            feeder = Task.Run(async () =>
            {
                try
                {
                    await proc.StandardInput.BaseStream.WriteAsync(bytes, ct);
                    proc.StandardInput.Close();
                }
                catch { /* processo encerrado */ }
            }, ct);
        }
        try
        {
            ReadTar(proc.StandardOutput.BaseStream, b, onMember, ct);
        }
        finally
        {
            if (!proc.HasExited) { try { proc.Kill(true); } catch { } }
            proc.WaitForExit(5000);
            try { feeder?.Wait(2000); } catch { }
        }
        string err = "";
        try { err = stderrTask.Wait(2000) ? stderrTask.Result : ""; } catch { }
        if (!string.IsNullOrWhiteSpace(err))
        {
            if (err.Contains("ncrypt", StringComparison.OrdinalIgnoreCase) || err.Contains("passphrase", StringComparison.OrdinalIgnoreCase))
            {
                b.Result.Encrypted = true;
                b.Result.Issues.Add("Compactado protegido por senha/criptografado — conteúdo não pôde ser examinado");
            }
            else
                b.Result.Issues.Add("libarchive: " + err.Trim().Split('\n')[0].Trim());
            b.Result.Incomplete = true;
        }
    }

    private static void ReadTar(Stream tarStream, Budget b, Action<ArchiveMember> onMember, CancellationToken ct)
    {
        using var reader = new TarReader(tarStream, leaveOpen: true);
        TarEntry? entry;
        while ((entry = reader.GetNextEntry(copyData: false)) != null)
        {
            if (entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile or TarEntryType.ContiguousFile)) continue;
            b.Result.EntriesSeen++;
            b.Check(ct);
            long size = entry.Length;
            long take = Math.Min(size, b.Limits.MaxEntrySize);
            byte[] data = entry.DataStream != null ? ReadUpTo(entry.DataStream, take) : Array.Empty<byte>();
            b.Result.BytesExtracted += data.Length;
            b.Result.EntriesExamined++;
            onMember(new ArchiveMember(entry.Name, data, size, data.Length < size));
        }
    }

    private static byte[] ReadUpTo(Stream s, long max)
    {
        if (max <= 0) return Array.Empty<byte>();
        using var ms = new MemoryStream((int)Math.Min(max, 1 << 20));
        var buf = new byte[81920];
        long total = 0;
        while (total < max)
        {
            int n = s.Read(buf, 0, (int)Math.Min(buf.Length, max - total));
            if (n <= 0) break;
            ms.Write(buf, 0, n);
            total += n;
        }
        return ms.ToArray();
    }
}
