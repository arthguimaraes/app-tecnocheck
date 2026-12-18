namespace DefenderCheck.Core.Models;

/// <summary>Limites para análise de arquivos compactados (proteção contra "zip bombs").</summary>
public sealed class ArchiveLimits
{
    public bool Enabled { get; set; } = true;
    public int MaxDepth { get; set; } = 3;
    public int MaxEntries { get; set; } = 5000;
    public long MaxEntrySize { get; set; } = 64L * 1024 * 1024;
    public long MaxTotalUncompressed { get; set; } = 512L * 1024 * 1024;
    /// <summary>Taxa de compressão acima da qual a entrada é tratada como possível bomba.</summary>
    public double MaxCompressionRatio { get; set; } = 250;
    /// <summary>Tempo máximo gasto em um único compactado.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromMinutes(2);
    /// <summary>Compactados maiores que isso não são abertos (só o próprio arquivo é examinado).</summary>
    public long MaxArchiveFileSize { get; set; } = long.MaxValue;
}

/// <summary>Configuração de uma verificação.</summary>
public sealed class ScanOptions
{
    public ScanType Type { get; set; } = ScanType.Quick;

    /// <summary>Alvos da verificação personalizada: discos ("D:\"), volumes ("\\?\Volume{...}\"), pastas ou arquivos.</summary>
    public List<string> Targets { get; set; } = new();

    /// <summary>Inclui unidades removíveis na verificação completa.</summary>
    public bool IncludeRemovableDrives { get; set; }
    /// <summary>Inclui volumes sem letra (partições acessíveis via \\?\Volume{GUID}).</summary>
    public bool IncludeUnmountedVolumes { get; set; } = true;

    public bool InspectProcesses { get; set; } = true;
    public bool InspectStartup { get; set; } = true;
    public bool InspectNetwork { get; set; } = true;
    public bool InspectRootkit { get; set; } = true;
    /// <summary>Procura fluxos de dados alternativos (ADS) em cada arquivo.</summary>
    public bool CheckAlternateDataStreams { get; set; } = true;

    /// <summary>Conteúdo lido para inspeção profunda (regras, heurística). Acima disso a inspeção é parcial.</summary>
    public long MaxContentBytes { get; set; } = 48L * 1024 * 1024;
    /// <summary>Arquivos maiores que isso não têm SHA-256 calculado (marcados como parcialmente examinados).</summary>
    public long MaxHashBytes { get; set; } = 2L * 1024 * 1024 * 1024;

    public ArchiveLimits Archives { get; set; } = new();
    public AmsiPolicy Amsi { get; set; } = AmsiPolicy.Suspicious;

    /// <summary>Paralelismo máximo (0 = automático).</summary>
    public int MaxDegreeOfParallelism { get; set; }
    /// <summary>Uso alvo de CPU do processo (1–100). 100 = sem limite.</summary>
    public int CpuLimitPercent { get; set; } = 60;
    /// <summary>Memória privada alvo do processo durante a verificação (MB); acima dela o paralelismo é reduzido.</summary>
    public int MemoryLimitMB { get; set; } = 768;
    /// <summary>Executa em modo de I/O e memória de baixa prioridade.</summary>
    public bool BackgroundPriority { get; set; } = true;

    public bool UseCache { get; set; } = true;

    /// <summary>Consulta reputação online (somente hashes SHA-256 são enviados).</summary>
    public bool OnlineReputation { get; set; }
    public string? VirusTotalApiKey { get; set; }
    public string? MalwareBazaarApiKey { get; set; }

    /// <summary>Segue junções/links simbólicos de diretório (padrão: não, evita laços e duplicidade).</summary>
    public bool FollowReparsePoints { get; set; }

    /// <summary>Quantidade máxima de itens "não examinados" detalhados no relatório (o total é sempre contado).</summary>
    public int MaxNotExaminedDetails { get; set; } = 5000;
}
