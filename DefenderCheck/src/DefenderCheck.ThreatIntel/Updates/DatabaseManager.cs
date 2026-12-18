using System.Text.Json;
using DefenderCheck.Core.Models;
using DefenderCheck.Core.Storage;
using DefenderCheck.Core.Util;

namespace DefenderCheck.ThreatIntel.Updates;

public sealed class UpdateRecord
{
    public DateTimeOffset Date { get; set; }
    public string Kind { get; set; } = "";          // seed, package, feed
    public string Source { get; set; } = "";
    public long FromVersion { get; set; }
    public long ToVersion { get; set; }
    public long HashesAdded { get; set; }
    public int DomainsAdded { get; set; }
    public int IpsAdded { get; set; }
    public bool Success { get; set; }
    public string? Error { get; set; }
}

/// <summary>
/// Gerencia o ciclo de vida do banco de ameaças: inicialização a partir da base distribuída,
/// e importação de feeds públicos. Toda alteração é feita em uma
/// cópia (staging), validada e só então trocada atomicamente — o banco em uso nunca fica corrompido.
/// O banco é independente do programa principal: pode ser atualizado sem reinstalar o motor.
/// </summary>
public sealed class DatabaseManager
{
    private readonly DataPaths _paths;
    public string SeedDirectory { get; }

    public DatabaseManager(DataPaths paths, string? seedDir = null)
    {
        _paths = paths;
        SeedDirectory = seedDir ?? Path.Combine(AppContext.BaseDirectory, "seed");
    }

    public ThreatDatabase OpenOrInitialize()
    {
        _paths.EnsureCreated();
        if (!File.Exists(Path.Combine(_paths.Database, DbFiles.Info)))
        {
            try { ImportBundleIfNewer(); } catch { }
            if (!File.Exists(Path.Combine(_paths.Database, DbFiles.Info))) InitializeFromSeed();
        }
        else { try { ImportBundleIfNewer(); } catch { } }
        return ThreatDatabase.Load(_paths.Database);
    }

    /// <summary>Banco completo levado junto com o app (seed\banco): para imagens de Windows e cópias pela rede.</summary>
    public string BundleDirectory => Path.Combine(SeedDirectory, "banco");

    private static long BundleVersion(string dir)
    {
        var f = Path.Combine(dir, DbFiles.Info);
        if (!File.Exists(f)) return 0;
        try { return JsonSerializer.Deserialize<DbInfo>(File.ReadAllText(f), Json.Options)?.Version ?? 0; } catch { return 0; }
    }

    /// <summary>Se o banco embutido for mais novo que o local, instala-o (com as regras YARA). Retorna true se instalou.</summary>
    public bool ImportBundleIfNewer()
    {
        var b = BundleDirectory;
        long bv = BundleVersion(b);
        if (bv == 0 || bv <= CurrentVersion()) return false;
        var rec = new UpdateRecord { Date = DateTimeOffset.Now, Kind = "seed", Source = "banco embutido no app" };
        Transact(staging =>
        {
            foreach (var f in new[] { DbFiles.HashesBin, DbFiles.HashesMeta, DbFiles.Domains, DbFiles.Ips, DbFiles.Rules, DbFiles.Families })
            {
                var src = Path.Combine(b, f);
                if (File.Exists(src)) File.Copy(src, Path.Combine(staging, f), true);
            }
            return (bv, "banco embutido no app");
        }, rec, startEmpty: true);
        foreach (var y in Directory.GetFiles(b, "*.yar"))
        {
            var dest = Path.Combine(_paths.Root, Path.GetFileName(y));
            try { File.Copy(y, dest + ".tmp", true); File.Move(dest + ".tmp", dest, true); } catch { }
        }
        return true;
    }

    /// <summary>Grava o banco atual (e arquivos extras, como as regras YARA) em seed\banco, trocando de uma vez.</summary>
    public void ExportBundle(IEnumerable<string> extras)
    {
        var b = BundleDirectory;
        var tmp = b + ".novo";
        if (Directory.Exists(tmp)) Directory.Delete(tmp, true);
        Directory.CreateDirectory(tmp);
        foreach (var f in new[] { DbFiles.Info, DbFiles.HashesBin, DbFiles.HashesMeta, DbFiles.Domains, DbFiles.Ips, DbFiles.Rules, DbFiles.Families })
        {
            var src = Path.Combine(_paths.Database, f);
            if (File.Exists(src)) File.Copy(src, Path.Combine(tmp, f), true);
        }
        foreach (var e in extras) if (File.Exists(e)) File.Copy(e, Path.Combine(tmp, Path.GetFileName(e)), true);
        var old = b + ".velho";
        if (Directory.Exists(old)) Directory.Delete(old, true);
        if (Directory.Exists(b)) Directory.Move(b, old);
        Directory.Move(tmp, b);
        try { Directory.Delete(old, true); } catch { }
    }

    public void InitializeFromSeed()
    {
        if (!Directory.Exists(SeedDirectory))
            throw new DirectoryNotFoundException("Base inicial não encontrada em " + SeedDirectory);
        var rec = new UpdateRecord { Date = DateTimeOffset.Now, Kind = "seed", Source = SeedDirectory };
        Transact(staging =>
        {
            foreach (var f in new[] { DbFiles.Rules, DbFiles.Families, DbFiles.Domains, DbFiles.Ips })
            {
                var src = Path.Combine(SeedDirectory, f);
                if (File.Exists(src)) File.Copy(src, Path.Combine(staging, f), true);
            }
            var seedHashes = Path.Combine(SeedDirectory, "hashes.tsv");
            var records = File.Exists(seedHashes) ? ParseHashTsv(seedHashes, "seed").ToList() : new();
            var (count, _) = HashStore.Write(records, Path.Combine(staging, DbFiles.HashesBin), Path.Combine(staging, DbFiles.HashesMeta));
            rec.HashesAdded = count;
            return (1L, "base inicial");
        }, rec, startEmpty: true);
    }

    /// <summary>Mescla dados obtidos de feeds públicos já baixados e validados.</summary>
    public UpdateRecord ApplyFeedData(FeedData data)
    {
        var rec = new UpdateRecord { Date = DateTimeOffset.Now, Kind = "feed", Source = string.Join(", ", data.Sources) };
        try
        {
            Transact(staging =>
            {
                var tmpHashes = Path.Combine(staging, "_feed_hashes.tsv");
                File.WriteAllLines(tmpHashes, data.Hashes.Select(h => $"{h.sha256}\t{h.family}\t{h.category}\t{h.source}"));
                MergeHashes(staging, tmpHashes, "feed", rec);
                File.Delete(tmpHashes);
                var tmpD = Path.Combine(staging, "_feed_domains.txt");
                File.WriteAllLines(tmpD, data.Domains.Select(d => $"{d.value}\t{d.source}\t{d.threat}"));
                rec.DomainsAdded = MergeIoc(staging, DbFiles.Domains, tmpD);
                File.Delete(tmpD);
                var tmpI = Path.Combine(staging, "_feed_ips.txt");
                File.WriteAllLines(tmpI, data.Ips.Select(d => $"{d.value}\t{d.source}\t{d.threat}"));
                rec.IpsAdded = MergeIoc(staging, DbFiles.Ips, tmpI, expira: true);
                File.Delete(tmpI);
                long v = Math.Max(CurrentVersion() + 1, long.Parse(DateTime.UtcNow.ToString("yyyyMMddHHmm")));
                return (v, "feeds: " + rec.Source);
            }, rec, startEmpty: false);
        }
        catch (Exception ex)
        {
            rec.Success = false; rec.Error = ex.Message; AppendHistory(rec);
            throw;
        }
        return rec;
    }

    public long CurrentVersion()
    {
        var f = Path.Combine(_paths.Database, DbFiles.Info);
        if (!File.Exists(f)) return 0;
        return JsonSerializer.Deserialize<DbInfo>(File.ReadAllText(f), Json.Options)?.Version ?? 0;
    }

    public List<UpdateRecord> History()
    {
        var f = Path.Combine(_paths.Root, DbFiles.History);
        if (!File.Exists(f)) return new();
        try { return JsonSerializer.Deserialize<List<UpdateRecord>>(File.ReadAllText(f), Json.Options) ?? new(); }
        catch { return new(); }
    }

    // ---------------------------------------------------------------------

    private void Transact(Func<string, (long version, string source)> apply, UpdateRecord rec, bool startEmpty)
    {
        _paths.EnsureCreated();
        var staging = _paths.DatabaseStaging;
        if (Directory.Exists(staging)) Directory.Delete(staging, true);
        Directory.CreateDirectory(staging);
        if (!startEmpty && Directory.Exists(_paths.Database))
            foreach (var f in Directory.GetFiles(_paths.Database))
                File.Copy(f, Path.Combine(staging, Path.GetFileName(f)));

        rec.FromVersion = CurrentVersion();
        var (version, source) = apply(staging);

        // Validação: o banco em staging precisa carregar sem erros antes da troca.
        DbInfo info;
        using (var test = ThreatDatabase.Load(staging))
        {
            if (test.LoadWarnings.Any(w => w.StartsWith("Base de hashes", StringComparison.Ordinal)))
                throw new InvalidDataException("Banco gerado inválido: " + string.Join("; ", test.LoadWarnings));
            info = new DbInfo
            {
                Version = version, UpdatedAt = DateTimeOffset.Now, LastSource = source,
                HashCount = test.HashCount, DomainCount = test.DomainCount, IpCount = test.IpCount, RuleCount = test.Rules.Count
            };
        }
        File.WriteAllText(Path.Combine(staging, DbFiles.Info), JsonSerializer.Serialize(info, Json.Options));

        var old = _paths.Database + ".old";
        if (Directory.Exists(old)) Directory.Delete(old, true);
        if (Directory.Exists(_paths.Database)) Directory.Move(_paths.Database, old);
        try
        {
            Directory.Move(staging, _paths.Database);
        }
        catch
        {
            if (Directory.Exists(old) && !Directory.Exists(_paths.Database)) Directory.Move(old, _paths.Database);
            throw;
        }
        try { if (Directory.Exists(old)) Directory.Delete(old, true); } catch { }

        rec.ToVersion = version;
        rec.Success = true;
        AppendHistory(rec);
    }

    private void AppendHistory(UpdateRecord rec)
    {
        var list = History();
        list.Add(rec);
        if (list.Count > 500) list = list.Skip(list.Count - 500).ToList();
        SecureStore.AtomicWrite(Path.Combine(_paths.Root, DbFiles.History),
            System.Text.Encoding.UTF8.GetBytes(JsonSerializer.Serialize(list, Json.Options)));
    }

    private static void MergeHashes(string staging, string addFile, string defaultSource, UpdateRecord rec)
    {
        var bin = Path.Combine(staging, DbFiles.HashesBin);
        var meta = Path.Combine(staging, DbFiles.HashesMeta);
        var all = new Dictionary<string, HashStore.HashRecord>(StringComparer.Ordinal);
        using (var existing = HashStore.Open(bin, meta))
            foreach (var r in existing.EnumerateAll()) all[Hex.Of(r.Hash)] = r;
        long before = all.Count;
        if (File.Exists(addFile))
            foreach (var r in ParseHashTsv(addFile, defaultSource))
                all[Hex.Of(r.Hash)] = r;
        rec.HashesAdded = all.Count - before;
        HashStore.Write(all.Values, bin, meta);
    }

    /// <summary>Formato: sha256 \t família \t categoria \t fonte (apenas sha256 é obrigatório).</summary>
    public static IEnumerable<HashStore.HashRecord> ParseHashTsv(string file, string defaultSource)
    {
        foreach (var raw in File.ReadLines(file))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            var p = line.Split('\t');
            if (!Hex.TryParseSha256(p[0], out var hash)) continue;
            var family = p.Length > 1 && p[1].Length > 0 ? p[1] : "Desconhecida";
            var cat = p.Length > 2 && Enum.TryParse<ThreatCategory>(p[2], true, out var c) ? c : ThreatCategory.GenericMalware;
            var src = p.Length > 3 && p[3].Length > 0 ? p[3] : defaultSource;
            yield return new HashStore.HashRecord(hash, family, cat, src);
        }
    }

    /// <summary>expira: guarda a data na 4ª coluna e descarta o que não aparece nas fontes há 90 dias (IPs mudam de dono).</summary>
    private static int MergeIoc(string staging, string fileName, string addFile, bool expira = false)
    {
        if (!File.Exists(addFile)) return 0;
        var target = Path.Combine(staging, fileName);
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var hoje = DateTime.UtcNow.Date;
        string Datada(string l, DateTime d)
        {
            var c = l.Split('\t');
            return $"{c[0]}\t{(c.Length > 1 ? c[1] : "local")}\t{(c.Length > 2 ? c[2] : "")}\t{d:yyyy-MM-dd}";
        }
        if (File.Exists(target))
            foreach (var l in File.ReadLines(target))
            {
                var t = l.Trim();
                if (t.Length == 0 || t[0] == '#') continue;
                var c = t.Split('\t');
                if (expira)
                {
                    // sem data (base antiga): o prazo começa a contar hoje
                    var visto = c.Length > 3 && DateTime.TryParseExact(c[3], "yyyy-MM-dd", null, System.Globalization.DateTimeStyles.None, out var d) ? d : hoje;
                    if (visto < hoje.AddDays(-90)) continue;
                    t = Datada(t, visto);
                }
                map[c[0]] = t;
            }
        int before = map.Count;
        foreach (var l in File.ReadLines(addFile))
        {
            var t = l.Trim();
            if (t.Length == 0 || t[0] == '#') continue;
            map[t.Split('\t')[0]] = expira ? Datada(t, hoje) : t;
        }
        File.WriteAllLines(target, map.Values.OrderBy(v => v, StringComparer.Ordinal));
        return map.Count - before;
    }
}
