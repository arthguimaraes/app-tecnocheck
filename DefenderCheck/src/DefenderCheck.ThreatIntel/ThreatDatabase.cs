using System.Text.Json;
using DefenderCheck.Core.Abstractions;
using DefenderCheck.Core.Models;
using DefenderCheck.Core.Util;

namespace DefenderCheck.ThreatIntel;

public static class DbFiles
{
    public const string Info = "dbinfo.json";
    public const string HashesBin = "hashes.bin";
    public const string HashesMeta = "hashes.meta.json";
    public const string Domains = "ioc_domains.txt";
    public const string Ips = "ioc_ips.txt";
    public const string Rules = "rules.json";
    public const string Families = "families.json";
    public const string History = "update_history.json";
}

public sealed class DbInfo
{
    public long Version { get; set; }
    public DateTimeOffset? UpdatedAt { get; set; }
    public string? LastSource { get; set; }
    public long HashCount { get; set; }
    public int DomainCount { get; set; }
    public int IpCount { get; set; }
    public int RuleCount { get; set; }
}

public sealed class FamilyEntry
{
    public string Name { get; set; } = "";
    public ThreatCategory Category { get; set; }
    public string Description { get; set; } = "";
    public List<string> Aliases { get; set; } = new();
}

/// <summary>Banco de ameaças carregado (somente leitura, thread-safe).</summary>
public sealed class ThreatDatabase : IThreatDatabase, IDisposable
{
    private readonly HashStore _hashes;
    private readonly IocStore _iocs;
    private readonly Dictionary<string, FamilyInfo> _families;

    public DbInfo Info { get; }
    public string Directory { get; }
    public string Version => Info.Version.ToString();
    public DateTimeOffset? UpdatedAt => Info.UpdatedAt;
    public long HashCount => _hashes.Count;
    public int DomainCount => _iocs.DomainCount;
    public int IpCount => _iocs.IpCount;
    public IReadOnlyList<DetectionRule> Rules { get; }
    public IReadOnlyList<string> LoadWarnings { get; }

    private ThreatDatabase(string dir, DbInfo info, HashStore hashes, IocStore iocs, List<DetectionRule> rules,
        Dictionary<string, FamilyInfo> families, List<string> warnings)
    {
        Directory = dir; Info = info; _hashes = hashes; _iocs = iocs; Rules = rules; _families = families; LoadWarnings = warnings;
    }

    public static ThreatDatabase Load(string dir)
    {
        var warnings = new List<string>();
        var info = File.Exists(Path.Combine(dir, DbFiles.Info))
            ? JsonSerializer.Deserialize<DbInfo>(File.ReadAllText(Path.Combine(dir, DbFiles.Info)), Json.Options) ?? new DbInfo()
            : new DbInfo();

        HashStore hashes;
        try { hashes = HashStore.Open(Path.Combine(dir, DbFiles.HashesBin), Path.Combine(dir, DbFiles.HashesMeta)); }
        catch (Exception ex) { warnings.Add("Base de hashes ilegível: " + ex.Message); hashes = HashStore.Empty(); }

        var iocs = IocStore.Load(Path.Combine(dir, DbFiles.Domains), Path.Combine(dir, DbFiles.Ips));
        var rules = LoadRules(Path.Combine(dir, DbFiles.Rules), warnings);
        var families = new Dictionary<string, FamilyInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in LoadFamilies(Path.Combine(dir, DbFiles.Families)))
        {
            var fi = new FamilyInfo(f.Name, f.Category, f.Description);
            families[f.Name] = fi;
            foreach (var a in f.Aliases) families[a] = fi;
        }
        return new ThreatDatabase(dir, info, hashes, iocs, rules, families, warnings);
    }

    public static List<FamilyEntry> LoadFamilies(string file)
    {
        if (!File.Exists(file)) return new();
        return JsonSerializer.Deserialize<List<FamilyEntry>>(File.ReadAllText(file), Json.Options) ?? new();
    }

    public static List<DetectionRule> LoadRules(string file, List<string> warnings)
    {
        var result = new List<DetectionRule>();
        if (!File.Exists(file)) return result;
        List<DetectionRule>? rules;
        try { rules = JsonSerializer.Deserialize<List<DetectionRule>>(File.ReadAllText(file), Json.Options); }
        catch (Exception ex) { warnings.Add("rules.json inválido: " + ex.Message); return result; }
        foreach (var r in rules ?? new())
        {
            if (string.IsNullOrWhiteSpace(r.Id) || r.Strings.Count == 0) { warnings.Add($"Regra ignorada (sem id/strings): {r.Name}"); continue; }
            bool ok = true;
            foreach (var s in r.Strings)
            {
                if (s.Text == null && s.Hex == null) ok = false;
                if (s.Hex != null)
                {
                    try { Convert.FromHexString(s.Hex.Replace(" ", "")); } catch { ok = false; }
                }
            }
            if (!ok) { warnings.Add($"Regra {r.Id} com string inválida — ignorada"); continue; }
            r.Confidence = Math.Clamp(r.Confidence, 0, 100);
            result.Add(r);
        }
        return result;
    }

    public HashMatch? LookupSha256(ReadOnlySpan<byte> sha256)
    {
        var m = _hashes.Lookup(sha256);
        if (m == null) return null;
        // A categoria registrada pode ser refinada pelo catálogo de famílias
        if (m.Category is ThreatCategory.GenericMalware or ThreatCategory.Unknown && _families.TryGetValue(m.Family, out var fam))
            return m with { Category = fam.Category };
        return m;
    }

    public IocMatch? LookupDomain(string domain) => _iocs.LookupDomain(domain);
    public IocMatch? LookupIp(string ip) => _iocs.LookupIp(ip);
    public FamilyInfo? GetFamily(string name) => _families.TryGetValue(name, out var f) ? f : null;

    public void Dispose() => _hashes.Dispose();
}
