using DefenderCheck.Analysis;
using DefenderCheck.Analysis.Heuristics;
using DefenderCheck.Core.Models;

namespace DefenderCheck.SystemInspection;

/// <summary>Resultado comum dos módulos de inspeção do sistema.</summary>
public sealed class InspectionResult
{
    public List<Finding> Findings { get; } = new();
    public List<CheckResult> Checks { get; } = new();
    public List<NotExaminedItem> NotExamined { get; } = new();
    public List<string> Limitations { get; } = new();
    public List<ProcessRecord> Processes { get; } = new();
    public List<StartupEntry> StartupEntries { get; } = new();
    public List<NetworkConnection> Connections { get; } = new();
    public long FilesExamined { get; set; }

    public void Check(string module, string check, CheckStatus status, string detail) => Checks.Add(new CheckResult(module, check, status, detail));
}

/// <summary>Função de análise de arquivo fornecida pelo orquestrador (com cache e contadores).</summary>
public delegate FileAnalysisResult? AnalyzeFileFunc(string path);

internal static class FindingFactory
{
    public static Finding Create(string title, ThreatCategory cat, RiskLevel risk, int conf, FindingKind kind, FindingSource src, string location, string? filePath = null)
        => FileAnalyzer.NewFinding(title, cat, risk, conf, kind, src, location, filePath);

    /// <summary>Converte um conjunto de indícios (linha de comando etc.) em achado, se o escore justificar.</summary>
    public static Finding? FromIndicators(string titlePrefix, IReadOnlyList<Indicator> indicators, FindingSource src, string location, string? filePath, int minScore = 40)
    {
        if (indicators.Count == 0) return null;
        int score = HeuristicScore.Combine(indicators.Select(i => i.Weight));
        if (score < minScore) return null;
        var cat = HeuristicScore.DominantCategory(indicators);
        var risk = score >= 80 ? RiskLevel.High : score >= 60 ? RiskLevel.Medium : RiskLevel.Low;
        var f = Create($"{titlePrefix}: {cat.ToPt()}", cat, risk, Math.Min(80, score), score >= 60 ? FindingKind.Suspicious : FindingKind.Informational, src, location, filePath);
        foreach (var i in indicators.OrderByDescending(i => i.Weight))
            f.Evidence.Add(new Evidence(i.Method, i.Description, i.Detail, i.Weight));
        f.RecommendedAction = FileAnalyzer.Recommend(f, filePath != null);
        return f;
    }
}
