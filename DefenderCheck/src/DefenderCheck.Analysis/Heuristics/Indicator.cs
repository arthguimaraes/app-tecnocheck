using DefenderCheck.Core.Models;

namespace DefenderCheck.Analysis.Heuristics;

/// <summary>Um indício heurístico com peso (0–100) e justificativa técnica.</summary>
public sealed record Indicator(
    string Id,
    string Description,
    int Weight,
    ThreatCategory Category,
    DetectionMethod Method,
    string? Detail = null,
    /// <summary>Se true, a confiança na assinatura digital do arquivo NÃO reduz este indício (ex.: disfarce, adulteração).</summary>
    bool IgnoresTrust = false);

public static class HeuristicScore
{
    /// <summary>
    /// Combina pesos como probabilidades independentes: 1 - Π(1 - w).
    /// Dois indícios de 50 resultam em 75 — nunca ultrapassa 100 e indícios fracos não "somam" linearmente.
    /// </summary>
    public static int Combine(IEnumerable<int> weights)
    {
        double p = 1;
        foreach (var w in weights) p *= 1 - Math.Clamp(w, 0, 99) / 100.0;
        return (int)Math.Round((1 - p) * 100);
    }

    /// <summary>Categoria predominante (maior soma de pesos), ignorando categorias genéricas quando há específicas.</summary>
    public static ThreatCategory DominantCategory(IEnumerable<Indicator> indicators)
    {
        var groups = indicators
            .GroupBy(i => i.Category)
            .Select(g => (cat: g.Key, w: g.Sum(i => i.Weight)))
            .OrderByDescending(x => x.cat is ThreatCategory.Suspicious or ThreatCategory.Anomaly or ThreatCategory.Unknown ? 0 : 1)
            .ThenByDescending(x => x.w)
            .ToList();
        return groups.Count == 0 ? ThreatCategory.Suspicious : groups[0].cat;
    }
}
