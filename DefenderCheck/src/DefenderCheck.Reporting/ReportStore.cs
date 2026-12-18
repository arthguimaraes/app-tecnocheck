using System.Text.Json;
using DefenderCheck.Core.Models;
using DefenderCheck.Core.Storage;
using DefenderCheck.Core.Util;

namespace DefenderCheck.Reporting;

/// <summary>Resumo de uma verificação no histórico.</summary>
public sealed class ScanSummary
{
    public string Id { get; set; } = "";
    public ScanType Type { get; set; }
    public DateTimeOffset StartedAt { get; set; }
    public TimeSpan Duration { get; set; }
    public bool Completed { get; set; }
    public bool Cancelled { get; set; }
    public List<string> Targets { get; set; } = new();
    public long FilesExamined { get; set; }
    public long FilesNotExamined { get; set; }
    public long ConfirmedThreats { get; set; }
    public long Suspicious { get; set; }
    public long PotentiallyUnwanted { get; set; }
    public string DatabaseVersion { get; set; } = "";
    public string Verdict { get; set; } = "";
}

public sealed record ThreatHistoryEntry(DateTimeOffset Date, string ReportId, ScanType ScanType, string Title, RiskLevel Risk, int Confidence,
    FindingKind Kind, ThreatCategory Category, string Location, string? Sha256);

/// <summary>
/// Histórico de verificações. Cada relatório é gravado em JSON com HMAC (SecureStore); relatórios
/// alterados fora do programa são sinalizados na leitura.
/// </summary>
public sealed class ReportStore
{
    private readonly DataPaths _paths;
    private readonly SecureStore _store;
    private string IndexFile => Path.Combine(_paths.Reports, "index.json");

    public ReportStore(DataPaths paths, SecureStore store) { _paths = paths; _store = store; _paths.EnsureCreated(); }

    public void Save(ScanReport report)
    {
        _store.WriteText(Path.Combine(_paths.Reports, report.Id + ".json"), JsonSerializer.Serialize(report, Json.Options));
        var index = List();
        index.RemoveAll(s => s.Id == report.Id);
        index.Add(new ScanSummary
        {
            Id = report.Id, Type = report.Type, StartedAt = report.StartedAt, Duration = report.Duration, Completed = report.Completed,
            Cancelled = report.Cancelled, Targets = report.Targets.Take(20).ToList(), FilesExamined = report.Counters.FilesExamined,
            FilesNotExamined = report.Counters.FilesNotExamined, ConfirmedThreats = report.Counters.ConfirmedThreats,
            Suspicious = report.Counters.Suspicious, PotentiallyUnwanted = report.Counters.PotentiallyUnwanted,
            DatabaseVersion = report.DatabaseVersion, Verdict = report.Verdict
        });
        _store.WriteText(IndexFile, JsonSerializer.Serialize(index.OrderByDescending(i => i.StartedAt).ToList(), Json.Options));
    }

    public List<ScanSummary> List()
    {
        if (!File.Exists(IndexFile)) return new();
        try { return JsonSerializer.Deserialize<List<ScanSummary>>(_store.ReadText(IndexFile, out _), Json.Options) ?? new(); }
        catch { return new(); }
    }

    public ScanReport? Load(string idOrPrefix, out bool intact)
    {
        intact = false;
        var id = List().FirstOrDefault(s => s.Id.StartsWith(idOrPrefix, StringComparison.OrdinalIgnoreCase))?.Id ?? idOrPrefix;
        var file = Path.Combine(_paths.Reports, id + ".json");
        if (!File.Exists(file)) return null;
        return JsonSerializer.Deserialize<ScanReport>(_store.ReadText(file, out intact), Json.Options);
    }

    public ScanReport? Latest(out bool intact)
    {
        intact = false;
        var last = List().FirstOrDefault();
        return last == null ? null : Load(last.Id, out intact);
    }

    /// <summary>Histórico consolidado de ameaças de todas as verificações salvas.</summary>
    public List<ThreatHistoryEntry> ThreatHistory(bool includeInformational = false)
    {
        var list = new List<ThreatHistoryEntry>();
        foreach (var s in List())
        {
            var r = Load(s.Id, out _);
            if (r == null) continue;
            foreach (var f in r.Findings)
            {
                if (!includeInformational && f.Kind is FindingKind.Informational or FindingKind.Inconclusive) continue;
                list.Add(new ThreatHistoryEntry(f.DetectedAt, r.Id, r.Type, f.Title, f.Risk, f.Confidence, f.Kind, f.Category, f.Location, f.Sha256));
            }
        }
        return list.OrderByDescending(t => t.Date).ToList();
    }
}
