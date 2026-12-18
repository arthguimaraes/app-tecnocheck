namespace DefenderCheck.Core.Models;

public sealed record NotExaminedItem(string Path, string Reason, string? ErrorCode = null);

public sealed record CheckResult(string Module, string Check, CheckStatus Status, string Detail);

public sealed class VolumeInfo
{
    public string DeviceId { get; set; } = "";          // \\?\Volume{GUID}\
    public List<string> MountPoints { get; set; } = new();
    public string? Label { get; set; }
    public string? FileSystem { get; set; }
    public string DriveType { get; set; } = "";
    public long TotalBytes { get; set; }
    public long FreeBytes { get; set; }
    public bool IsReady { get; set; }
    public string? Error { get; set; }
    public string RootPath => MountPoints.FirstOrDefault() ?? DeviceId;
}

public sealed class ProcessRecord
{
    public int Pid { get; set; }
    public int ParentPid { get; set; }
    public string Name { get; set; } = "";
    public string? Path { get; set; }
    public string? CommandLine { get; set; }
    public string? Publisher { get; set; }
    public SignatureStatus SignatureStatus { get; set; }
    public string? Sha256 { get; set; }
    public RiskLevel Risk { get; set; }
    public string? Note { get; set; }
}

public sealed class StartupEntry
{
    public string Kind { get; set; } = "";          // Registro Run, Serviço, Driver, Tarefa, Pasta de inicialização...
    public string Origin { get; set; } = "";        // chave/pasta/tarefa de origem
    public string Name { get; set; } = "";
    public string Command { get; set; } = "";
    public string? ResolvedPath { get; set; }
    public bool FileExists { get; set; }
    public string? Publisher { get; set; }
    public SignatureStatus SignatureStatus { get; set; }
    public bool Enabled { get; set; } = true;
    public RiskLevel Risk { get; set; }
    public string? Note { get; set; }
}

public sealed class NetworkConnection
{
    public string Protocol { get; set; } = "";
    public string LocalAddress { get; set; } = "";
    public int LocalPort { get; set; }
    public string RemoteAddress { get; set; } = "";
    public int RemotePort { get; set; }
    public string State { get; set; } = "";
    public int Pid { get; set; }
    public string? ProcessName { get; set; }
    public string? ProcessPath { get; set; }
    public RiskLevel Risk { get; set; }
    public string? Note { get; set; }
}

public sealed class ScanCounters
{
    public long FilesExamined { get; set; }
    public long FilesPartiallyExamined { get; set; }
    public long FilesNotExamined { get; set; }
    public long FilesFromCache { get; set; }
    public long BytesExamined { get; set; }
    public long DirectoriesNotAccessible { get; set; }
    public long ArchivesExamined { get; set; }
    public long ArchiveEntriesExamined { get; set; }
    public long AlternateStreamsExamined { get; set; }
    public long FilesConsideredSafe { get; set; }
    public long ConfirmedThreats { get; set; }
    public long Suspicious { get; set; }
    public long PotentiallyUnwanted { get; set; }
    public long Informational { get; set; }
    public long Inconclusive { get; set; }
}

/// <summary>Relatório completo de uma análise.</summary>
public sealed class ScanReport
{
    public string Id { get; set; } = DateTime.Now.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..6];
    public ScanType Type { get; set; }
    public DateTimeOffset StartedAt { get; set; }
    public DateTimeOffset EndedAt { get; set; }
    public TimeSpan Duration => EndedAt - StartedAt;
    public bool Completed { get; set; }
    public bool Cancelled { get; set; }
    public string EngineVersion { get; set; } = EngineInfo.Version;
    public string DatabaseVersion { get; set; } = "";
    public string MachineName { get; set; } = Environment.MachineName;
    public string UserName { get; set; } = Environment.UserName;
    public bool RanElevated { get; set; }

    public List<string> Targets { get; set; } = new();
    public List<VolumeInfo> Volumes { get; set; } = new();
    public ScanCounters Counters { get; set; } = new();
    public List<Finding> Findings { get; set; } = new();
    public List<NotExaminedItem> NotExamined { get; set; } = new();
    public List<string> Limitations { get; set; } = new();
    public List<CheckResult> Checks { get; set; } = new();
    public List<ProcessRecord> Processes { get; set; } = new();
    public List<StartupEntry> StartupEntries { get; set; } = new();
    public List<NetworkConnection> Connections { get; set; } = new();
    public List<string> Errors { get; set; } = new();

    /// <summary>Conclusão em texto. Nunca afirma "limpo" se houve áreas não examinadas.</summary>
    public string Verdict { get; set; } = "";
}
