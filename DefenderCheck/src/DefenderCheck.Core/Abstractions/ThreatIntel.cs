using DefenderCheck.Core.Models;

namespace DefenderCheck.Core.Abstractions;

/// <summary>Resultado de uma consulta de hash no banco local.</summary>
public sealed record HashMatch(string Sha256, string Family, ThreatCategory Category, string Source);

/// <summary>Indicador de comprometimento de rede (domínio ou IP).</summary>
public sealed record IocMatch(string Value, string Kind, string Source, string? Threat);

public sealed record FamilyInfo(string Name, ThreatCategory Category, string Description);

/// <summary>Uma string de uma regra de assinatura.</summary>
public sealed class RuleString
{
    public string Id { get; set; } = "";
    /// <summary>Texto literal (codificado como ASCII/UTF-8 e/ou UTF-16LE).</summary>
    public string? Text { get; set; }
    /// <summary>Bytes em hexadecimal ("4d5a90").</summary>
    public string? Hex { get; set; }
    public bool NoCase { get; set; }
    public bool Wide { get; set; }
    public bool Ascii { get; set; } = true;
}

/// <summary>
/// Regra de assinatura por conteúdo.
/// Mode "detection": gera detecção própria. Mode "indicator": soma peso na análise heurística.
/// </summary>
public sealed class DetectionRule
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public ThreatCategory Category { get; set; } = ThreatCategory.GenericMalware;
    public RiskLevel Risk { get; set; } = RiskLevel.High;
    public int Confidence { get; set; } = 80;
    public string Mode { get; set; } = "detection";
    public int Weight { get; set; } = 20;
    /// <summary>pe, script, document, pdf, lnk, text, archive, any.</summary>
    public List<string> FileTypes { get; set; } = new() { "any" };
    public List<RuleString> Strings { get; set; } = new();
    /// <summary>"any", "all" ou número mínimo de strings ("2").</summary>
    public string Condition { get; set; } = "any";
    public long? MaxFileSize { get; set; }

    public bool IsIndicator => Mode.Equals("indicator", StringComparison.OrdinalIgnoreCase);
}

/// <summary>Acesso somente-leitura ao banco de ameaças.</summary>
public interface IThreatDatabase
{
    string Version { get; }
    DateTimeOffset? UpdatedAt { get; }
    long HashCount { get; }
    HashMatch? LookupSha256(ReadOnlySpan<byte> sha256);
    IocMatch? LookupDomain(string domain);
    IocMatch? LookupIp(string ip);
    IReadOnlyList<DetectionRule> Rules { get; }
    FamilyInfo? GetFamily(string name);
}

public sealed record ReputationResult(string Provider, bool Known, int MaliciousVotes, int TotalVotes, string? ThreatName, string? Permalink);

/// <summary>Fonte externa de reputação (somente o hash é enviado).</summary>
public interface IReputationProvider
{
    string Name { get; }
    Task<ReputationResult?> LookupSha256Async(string sha256, CancellationToken ct);
}
