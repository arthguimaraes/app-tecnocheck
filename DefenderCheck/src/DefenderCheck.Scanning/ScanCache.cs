using System.Collections.Concurrent;
using DefenderCheck.Core.IO;
using DefenderCheck.Core.Storage;

namespace DefenderCheck.Scanning;

/// <summary>
/// Cache de arquivos já analisados e considerados seguros. Um arquivo só é pulado se TODOS coincidirem:
/// tamanho, data de modificação, ChangeTime do NTFS (alterado em qualquer mudança de conteúdo ou metadados),
/// ID do arquivo no volume, versão do motor e versão do banco de ameaças. Arquivos com qualquer achado
/// nunca entram no cache. O arquivo de cache é protegido por HMAC: se for adulterado, é descartado.
/// </summary>
public sealed class ScanCache
{
    private readonly record struct Entry(long Size, long LastWrite, long ChangeTime, ulong FileId, uint Volume, ulong Versions);

    private readonly ConcurrentDictionary<ulong, Entry> _entries = new();
    private readonly string _file;
    private readonly SecureStore _store;
    private readonly ulong _versions;
    public int Count => _entries.Count;
    public bool LoadedIntact { get; private set; } = true;
    private const int MaxEntries = 3_000_000;

    public ScanCache(DataPaths paths, SecureStore store, string engineVersion, string dbVersion)
    {
        _file = Path.Combine(paths.Cache, "scancache.bin");
        _store = store;
        _versions = Fnv(engineVersion + "|" + dbVersion);
    }

    public void Load()
    {
        if (!File.Exists(_file)) return;
        try
        {
            var data = _store.Read(_file, out bool intact);
            LoadedIntact = intact;
            if (!intact) return; // cache adulterado: ignorado por segurança
            using var br = new BinaryReader(new MemoryStream(data));
            if (br.ReadInt32() != 0x31434344) return; // "DCC1"
            int n = br.ReadInt32();
            for (int i = 0; i < n; i++)
            {
                ulong key = br.ReadUInt64();
                var e = new Entry(br.ReadInt64(), br.ReadInt64(), br.ReadInt64(), br.ReadUInt64(), br.ReadUInt32(), br.ReadUInt64());
                if (e.Versions == _versions) _entries[key] = e;
            }
        }
        catch { _entries.Clear(); }
    }

    public void Save()
    {
        try
        {
            using var ms = new MemoryStream();
            using (var bw = new BinaryWriter(ms, System.Text.Encoding.UTF8, leaveOpen: true))
            {
                bw.Write(0x31434344);
                var items = _entries.Take(MaxEntries).ToList();
                bw.Write(items.Count);
                foreach (var (k, e) in items)
                {
                    bw.Write(k); bw.Write(e.Size); bw.Write(e.LastWrite); bw.Write(e.ChangeTime); bw.Write(e.FileId); bw.Write(e.Volume); bw.Write(e.Versions);
                }
            }
            _store.Write(_file, ms.ToArray());
        }
        catch { /* cache é otimização: falha não afeta a verificação */ }
    }

    public bool IsUnchangedAndClean(string path, out FileStamp? stamp)
    {
        stamp = SafeFileReader.GetStamp(path);
        if (stamp is not { } s) return false;
        return _entries.TryGetValue(Fnv(path.ToLowerInvariant()), out var e)
               && e.Versions == _versions && e.Size == s.Size && e.LastWrite == s.LastWriteUtcTicks
               && e.ChangeTime == s.ChangeTimeTicks && e.FileId == s.FileId && e.Volume == s.VolumeSerial;
    }

    public void MarkClean(string path, FileStamp? stamp)
    {
        if (stamp is not { } s || _entries.Count >= MaxEntries) return;
        _entries[Fnv(path.ToLowerInvariant())] = new Entry(s.Size, s.LastWriteUtcTicks, s.ChangeTimeTicks, s.FileId, s.VolumeSerial, _versions);
    }

    public void Invalidate(string path) => _entries.TryRemove(Fnv(path.ToLowerInvariant()), out _);

    public void Clear() { _entries.Clear(); try { File.Delete(_file); File.Delete(_file + ".mac"); } catch { } }

    private static ulong Fnv(string s)
    {
        ulong h = 14695981039346656037UL;
        foreach (char c in s) { h ^= c; h *= 1099511628211UL; }
        return h;
    }
}
