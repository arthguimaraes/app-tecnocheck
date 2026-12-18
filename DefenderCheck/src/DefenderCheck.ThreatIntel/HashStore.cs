using System.IO.MemoryMappedFiles;
using System.Text.Json;
using DefenderCheck.Core.Abstractions;
using DefenderCheck.Core.Models;
using DefenderCheck.Core.Util;

namespace DefenderCheck.ThreatIntel;

/// <summary>
/// Armazenamento de hashes SHA-256 conhecidos em arquivo binário ordenado, consultado por busca binária
/// sobre arquivo mapeado em memória (baixo consumo de RAM mesmo com milhões de hashes).
/// Formato: cabeçalho "DCH1" + int64 count + 4 bytes reservados; registros de 36 bytes:
/// [32 hash][uint16 família][uint8 categoria][uint8 fonte].
/// </summary>
public sealed unsafe class HashStore : IDisposable
{
    public const int RecordSize = 36;
    public const int HeaderSize = 16;
    private static readonly byte[] Magic = "DCH1"u8.ToArray();

    private readonly MemoryMappedFile? _mmf;
    private readonly MemoryMappedViewAccessor? _view;
    private readonly byte* _base;
    private readonly long _count;
    private readonly string[] _families;
    private readonly string[] _sources;

    public long Count => _count;

    private HashStore(MemoryMappedFile? mmf, MemoryMappedViewAccessor? view, long count, string[] families, string[] sources)
    {
        _mmf = mmf; _view = view; _count = count; _families = families; _sources = sources;
        if (view != null)
        {
            byte* p = null;
            view.SafeMemoryMappedViewHandle.AcquirePointer(ref p);
            _base = p + view.PointerOffset;
        }
    }

    public static HashStore Empty() => new(null, null, 0, Array.Empty<string>(), Array.Empty<string>());

    public static HashStore Open(string binPath, string metaPath)
    {
        if (!File.Exists(binPath) || new FileInfo(binPath).Length < HeaderSize) return Empty();
        var meta = File.Exists(metaPath)
            ? JsonSerializer.Deserialize<HashMeta>(File.ReadAllText(metaPath), Json.Options) ?? new HashMeta()
            : new HashMeta();

        var mmf = MemoryMappedFile.CreateFromFile(new FileStream(binPath, FileMode.Open, FileAccess.Read, FileShare.Read),
            null, 0, MemoryMappedFileAccess.Read, HandleInheritability.None, leaveOpen: false);
        var view = mmf.CreateViewAccessor(0, 0, MemoryMappedFileAccess.Read);
        Span<byte> header = stackalloc byte[HeaderSize];
        for (int i = 0; i < HeaderSize; i++) header[i] = view.ReadByte(i);
        if (!header[..4].SequenceEqual(Magic))
        {
            view.Dispose(); mmf.Dispose();
            throw new InvalidDataException("hashes.bin com formato inválido");
        }
        long count = BitConverter.ToInt64(header[4..12]);
        long expected = HeaderSize + count * RecordSize;
        if (view.Capacity < expected)
        {
            view.Dispose(); mmf.Dispose();
            throw new InvalidDataException("hashes.bin truncado");
        }
        return new HashStore(mmf, view, count, meta.Families.ToArray(), meta.Sources.ToArray());
    }

    public HashMatch? Lookup(ReadOnlySpan<byte> sha256)
    {
        if (_count == 0 || sha256.Length != 32) return null;
        long lo = 0, hi = _count - 1;
        while (lo <= hi)
        {
            long mid = lo + ((hi - lo) >> 1);
            var rec = new ReadOnlySpan<byte>(_base + HeaderSize + mid * RecordSize, RecordSize);
            int cmp = rec[..32].SequenceCompareTo(sha256);
            if (cmp == 0)
            {
                int fam = rec[32] | (rec[33] << 8);
                var cat = (ThreatCategory)rec[34];
                int src = rec[35];
                return new HashMatch(Hex.Of(sha256),
                    fam < _families.Length ? _families[fam] : "Desconhecida",
                    cat,
                    src < _sources.Length ? _sources[src] : "desconhecida");
            }
            if (cmp < 0) lo = mid + 1; else hi = mid - 1;
        }
        return null;
    }

    /// <summary>Enumera todos os registros (usado ao mesclar atualizações).</summary>
    public IEnumerable<HashRecord> EnumerateAll()
    {
        for (long i = 0; i < _count; i++)
        {
            var bytes = new byte[RecordSize];
            _view!.ReadArray(HeaderSize + i * RecordSize, bytes, 0, RecordSize);
            int fam = bytes[32] | (bytes[33] << 8);
            yield return new HashRecord(bytes[..32],
                fam < _families.Length ? _families[fam] : "Desconhecida",
                (ThreatCategory)bytes[34],
                bytes[35] < _sources.Length ? _sources[bytes[35]] : "desconhecida");
        }
    }

    private int _disposed;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        if (_view != null)
        {
            _view.SafeMemoryMappedViewHandle.ReleasePointer();
            _view.Dispose();
        }
        _mmf?.Dispose();
    }

    public sealed class HashMeta
    {
        public List<string> Families { get; set; } = new();
        public List<string> Sources { get; set; } = new();
    }

    public sealed record HashRecord(byte[] Hash, string Family, ThreatCategory Category, string Source);

    /// <summary>Grava um conjunto de registros ordenado e sem duplicatas.</summary>
    public static (long count, int families) Write(IEnumerable<HashRecord> records, string binPath, string metaPath)
    {
        var famIndex = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var srcIndex = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var meta = new HashMeta();
        var list = new List<(byte[] h, int fam, byte cat, byte src)>();

        foreach (var r in records)
        {
            if (r.Hash.Length != 32) continue;
            if (!famIndex.TryGetValue(r.Family, out int f))
            {
                if (meta.Families.Count >= ushort.MaxValue) f = 0;
                else { f = meta.Families.Count; famIndex[r.Family] = f; meta.Families.Add(r.Family); }
            }
            if (!srcIndex.TryGetValue(r.Source, out int s))
            {
                if (meta.Sources.Count >= 255) s = 0;
                else { s = meta.Sources.Count; srcIndex[r.Source] = s; meta.Sources.Add(r.Source); }
            }
            list.Add((r.Hash, f, (byte)r.Category, (byte)s));
        }

        list.Sort((a, b) => a.h.AsSpan().SequenceCompareTo(b.h));
        var tmp = binPath + ".tmp";
        long written = 0;
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16))
        {
            fs.Write(Magic);
            fs.Write(new byte[12]);
            byte[]? prev = null;
            Span<byte> rec = stackalloc byte[RecordSize];
            foreach (var (h, fam, cat, src) in list)
            {
                if (prev != null && prev.AsSpan().SequenceEqual(h)) continue; // remove duplicatas (mantém a primeira)
                h.CopyTo(rec);
                rec[32] = (byte)(fam & 0xFF); rec[33] = (byte)(fam >> 8); rec[34] = cat; rec[35] = src;
                fs.Write(rec);
                prev = h;
                written++;
            }
            fs.Position = 4;
            fs.Write(BitConverter.GetBytes(written));
        }
        File.Move(tmp, binPath, true);
        File.WriteAllText(metaPath, JsonSerializer.Serialize(meta, Json.Options));
        return (written, meta.Families.Count);
    }
}
