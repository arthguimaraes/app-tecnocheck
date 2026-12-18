namespace DefenderCheck.Core.Models;

/// <summary>Nível de risco de uma ocorrência (ordem crescente de gravidade).</summary>
public enum RiskLevel
{
    Info = 0,      // INFORMATIVO
    Low = 1,       // BAIXO
    Medium = 2,    // MÉDIO
    High = 3,      // ALTO
    Critical = 4   // CRÍTICO
}

/// <summary>Classe de ameaça atribuída a uma detecção.</summary>
public enum ThreatCategory
{
    Unknown = 0,
    Virus,
    Trojan,
    Worm,
    Ransomware,
    Spyware,
    Adware,
    Rootkit,
    Keylogger,
    Backdoor,
    Cryptojacker,
    Dropper,
    Downloader,
    MaliciousScript,
    PotentiallyUnwanted,
    HackTool,
    Exploit,
    Stealer,
    GenericMalware,
    Suspicious,
    Anomaly,
    TestFile
}

/// <summary>Técnica que originou uma evidência.</summary>
public enum DetectionMethod
{
    HashMatch,
    SignatureRule,
    Heuristic,
    Structural,
    DigitalSignature,
    Behavioral,
    Reputation,
    AmsiProvider,
    OsAntivirusBlock,
    IocMatch,
    CrossView,
    Configuration,
    Location,
    Naming
}

/// <summary>Módulo/área onde a ocorrência foi encontrada.</summary>
public enum FindingSource
{
    File,
    ArchiveMember,
    Process,
    Startup,
    Network,
    Rootkit,
    System
}

/// <summary>Classificação final usada nos relatórios.</summary>
public enum FindingKind
{
    /// <summary>Ameaça confirmada por evidência forte e verificável (hash conhecido, AV do sistema, regra de alta confiança).</summary>
    ConfirmedThreat,
    /// <summary>Indícios relevantes, exige investigação.</summary>
    Suspicious,
    /// <summary>Programa/arquivo potencialmente indesejado.</summary>
    PotentiallyUnwanted,
    /// <summary>Ocorrência que merece conhecimento, mas não é necessariamente ameaça.</summary>
    Informational,
    /// <summary>Não foi possível confirmar nem descartar (limitação de acesso, ocultação, criptografia).</summary>
    Inconclusive
}

public enum ScanType
{
    Quick,
    Full,
    Custom,
    SingleFile,
    Processes,
    Startup,
    Network,
    Rootkit
}

public enum AmsiPolicy
{
    /// <summary>Não usa AMSI.</summary>
    Off,
    /// <summary>Scripts, documentos e arquivos já marcados como suspeitos.</summary>
    Suspicious,
    /// <summary>Todo arquivo cujo conteúdo foi lido (mais lento).</summary>
    All
}

public enum SignatureStatus
{
    NotChecked,
    Valid,
    NotSigned,
    /// <summary>Conteúdo alterado após a assinatura (TRUST_E_BAD_DIGEST).</summary>
    HashMismatch,
    Expired,
    Revoked,
    UntrustedRoot,
    ExplicitlyDistrusted,
    Invalid,
    Unsupported,
    Error
}

public enum CheckStatus
{
    Passed,
    Detected,
    Inconclusive,
    Skipped
}
