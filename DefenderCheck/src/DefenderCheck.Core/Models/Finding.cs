namespace DefenderCheck.Core.Models;

/// <summary>Uma evidência técnica verificável que sustenta uma detecção.</summary>
public sealed record Evidence(DetectionMethod Method, string Description, string? Detail = null, int Weight = 0);

/// <summary>Ocorrência encontrada por qualquer módulo do motor.</summary>
public sealed class Finding
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public required string Title { get; set; }
    public ThreatCategory Category { get; set; }
    public RiskLevel Risk { get; set; }
    /// <summary>Confiança da detecção, 0 a 100.</summary>
    public int Confidence { get; set; }
    public FindingKind Kind { get; set; }
    public FindingSource Source { get; set; }
    /// <summary>Local legível: caminho, "arquivo.zip > interno.exe", "PID 1234", chave de Registro...</summary>
    public required string Location { get; set; }
    /// <summary>Caminho do arquivo no disco relacionado (se houver), usado para quarentena.</summary>
    public string? FilePath { get; set; }
    public string? Sha256 { get; set; }
    public string? FamilyName { get; set; }
    public List<Evidence> Evidence { get; set; } = new();
    public string RecommendedAction { get; set; } = "";
    public FileDetails? File { get; set; }
    public Dictionary<string, string> Properties { get; set; } = new();
    public DateTimeOffset DetectedAt { get; set; } = DateTimeOffset.Now;

    public override string ToString() => $"[{Risk.ToPt()}/{Confidence}%] {Title} — {Location}";
}

/// <summary>Detalhes coletados sobre um arquivo analisado.</summary>
public sealed class FileDetails
{
    public string Path { get; set; } = "";
    public string? ContainerPath { get; set; }
    public long Size { get; set; }
    public string? Sha256 { get; set; }
    public string Extension { get; set; } = "";
    public string RealType { get; set; } = "";
    public bool ExtensionMismatch { get; set; }
    public DateTime? Created { get; set; }
    public DateTime? Modified { get; set; }
    public string? Attributes { get; set; }
    public double? Entropy { get; set; }
    public SignatureInfo? Signature { get; set; }
    public string? CompanyName { get; set; }
    public string? ProductName { get; set; }
    public string? FileDescription { get; set; }
    public string? OriginalFileName { get; set; }
    public string? FileVersion { get; set; }
    public PeSummary? Pe { get; set; }
    public bool PartiallyExamined { get; set; }
    public string? PartialReason { get; set; }
}

public sealed class SignatureInfo
{
    public SignatureStatus Status { get; set; }
    public bool IsCatalogSigned { get; set; }
    public string? Signer { get; set; }
    public string? Issuer { get; set; }
    public string? Thumbprint { get; set; }
    public DateTime? NotAfter { get; set; }
    public bool IsMicrosoft { get; set; }
    public string? ErrorCode { get; set; }

    public bool IsTrusted => Status == SignatureStatus.Valid;
}

public sealed class PeSummary
{
    public string Machine { get; set; } = "";
    public bool Is64Bit { get; set; }
    public bool IsDll { get; set; }
    public bool IsDriver { get; set; }
    public bool IsDotNet { get; set; }
    public string Subsystem { get; set; } = "";
    public DateTime? CompileTime { get; set; }
    public List<PeSectionSummary> Sections { get; set; } = new();
    public int ImportedDllCount { get; set; }
    public int ImportedFunctionCount { get; set; }
    public long OverlaySize { get; set; }
    public bool HasTlsCallbacks { get; set; }
    public bool HasEmbeddedSignature { get; set; }
}

public sealed record PeSectionSummary(string Name, uint VirtualSize, uint RawSize, double Entropy, string Flags);

public static class DisplayExtensions
{
    public static string ToPt(this RiskLevel r) => r switch
    {
        RiskLevel.Critical => "CRÍTICO",
        RiskLevel.High => "ALTO",
        RiskLevel.Medium => "MÉDIO",
        RiskLevel.Low => "BAIXO",
        _ => "INFORMATIVO"
    };

    public static string ToPt(this FindingKind k) => k switch
    {
        FindingKind.ConfirmedThreat => "Ameaça confirmada",
        FindingKind.Suspicious => "Suspeito",
        FindingKind.PotentiallyUnwanted => "Potencialmente indesejado (PUP)",
        FindingKind.Inconclusive => "Inconclusivo",
        _ => "Informativo"
    };

    public static string ToPt(this ThreatCategory c) => c switch
    {
        ThreatCategory.Virus => "Vírus",
        ThreatCategory.Trojan => "Trojan",
        ThreatCategory.Worm => "Worm",
        ThreatCategory.Ransomware => "Ransomware",
        ThreatCategory.Spyware => "Spyware",
        ThreatCategory.Adware => "Adware",
        ThreatCategory.Rootkit => "Rootkit",
        ThreatCategory.Keylogger => "Keylogger",
        ThreatCategory.Backdoor => "Backdoor",
        ThreatCategory.Cryptojacker => "Cryptojacker (minerador)",
        ThreatCategory.Dropper => "Dropper",
        ThreatCategory.Downloader => "Downloader",
        ThreatCategory.MaliciousScript => "Script malicioso",
        ThreatCategory.PotentiallyUnwanted => "PUP",
        ThreatCategory.HackTool => "Ferramenta de ataque",
        ThreatCategory.Exploit => "Exploit",
        ThreatCategory.Stealer => "Ladrão de dados (stealer)",
        ThreatCategory.GenericMalware => "Malware",
        ThreatCategory.Suspicious => "Suspeito",
        ThreatCategory.Anomaly => "Anomalia",
        ThreatCategory.TestFile => "Arquivo de teste",
        _ => "Desconhecido"
    };

    public static string ToPt(this SignatureStatus s) => s switch
    {
        SignatureStatus.Valid => "Válida",
        SignatureStatus.NotSigned => "Sem assinatura",
        SignatureStatus.HashMismatch => "INVÁLIDA: conteúdo alterado após assinatura",
        SignatureStatus.Expired => "Certificado expirado",
        SignatureStatus.Revoked => "Certificado revogado",
        SignatureStatus.UntrustedRoot => "Raiz não confiável",
        SignatureStatus.ExplicitlyDistrusted => "Explicitamente não confiável",
        SignatureStatus.Invalid => "Inválida",
        SignatureStatus.Unsupported => "Formato não suporta assinatura",
        SignatureStatus.Error => "Erro na verificação",
        _ => "Não verificada"
    };

    public static string ToPt(this CheckStatus s) => s switch
    {
        CheckStatus.Passed => "OK",
        CheckStatus.Detected => "DETECTADO",
        CheckStatus.Inconclusive => "INCONCLUSIVO",
        _ => "IGNORADO"
    };
}
