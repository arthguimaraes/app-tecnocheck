using System.Collections.Concurrent;
using System.Diagnostics;
using System.Threading.Channels;
using DefenderCheck.Analysis;
using DefenderCheck.Analysis.Amsi;
using DefenderCheck.Core;
using DefenderCheck.Core.Abstractions;
using DefenderCheck.Core.Interop;
using DefenderCheck.Core.IO;
using DefenderCheck.Core.Models;
using DefenderCheck.Core.Security;
using DefenderCheck.Core.Storage;
using DefenderCheck.Core.Util;
using DefenderCheck.SystemInspection;

namespace DefenderCheck.Scanning;

public sealed class ScanProgress
{
    public string Phase { get; init; } = "";
    public string? CurrentItem { get; init; }
    public long FilesExamined { get; init; }
    public long FilesNotExamined { get; init; }
    public long BytesExamined { get; init; }
    public long? FilesTotalEstimate { get; init; }
    public long? BytesTotalEstimate { get; init; }
    public int Findings { get; init; }
    public TimeSpan Elapsed { get; init; }
    public TimeSpan? Remaining { get; init; }
    public double? Percent { get; init; }
    /// <summary>Arquivos da fase de arquivos já processados, e o total quando a contagem terminou.</summary>
    public long FilesDone { get; init; }
    public long? FilesTotal { get; init; }
    public bool Paused { get; init; }
    public int ActiveWorkers { get; init; }
    public double CpuPercent { get; init; }
}

/// <summary>
/// Orquestrador das verificações rápida, completa e personalizada. Combina os módulos de inspeção do sistema
/// com a análise paralela e controlada de arquivos, e produz um relatório que nunca declara o computador "limpo"
/// quando houve áreas não examinadas.
/// </summary>
public sealed class ScanEngine
{
    private readonly IThreatDatabase _db;
    private readonly DataPaths _paths;
    private readonly SecureStore _store;
    private readonly IReadOnlyList<IReputationProvider> _reputation;

    public ScanEngine(IThreatDatabase db, DataPaths paths, SecureStore store, IReadOnlyList<IReputationProvider>? reputation = null)
    {
        _db = db; _paths = paths; _store = store; _reputation = reputation ?? Array.Empty<IReputationProvider>();
    }

    public async Task<ScanReport> RunAsync(ScanOptions options, ScanControl control, IProgress<ScanProgress>? progress = null)
    {
        var report = new ScanReport { Type = options.Type, StartedAt = DateTimeOffset.Now, DatabaseVersion = _db.Version, RanElevated = Privileges.IsElevated };
        var ct = control.Token;
        var sw = Stopwatch.StartNew();
        var state = new ScanState(report, options);

        if (report.RanElevated)
        {
            var privs = Privileges.EnableAnalysisPrivileges();
            Log.Info("Privilégios habilitados: " + string.Join(", ", privs));
        }
        else
            report.Limitations.Add("Executado sem privilégios de administrador: arquivos protegidos do sistema, outros perfis de usuário e parte das verificações de rootkit podem não ser examinados.");

        if (options.BackgroundPriority)
        {
            CoreNative.SetPriorityClass(CoreNative.GetCurrentProcess(), CoreNative.BELOW_NORMAL_PRIORITY_CLASS);
        }
        if (_db.HashCount <= 1)
            report.Limitations.Add("Banco de hashes praticamente vazio: execute 'db import-feeds' ou aplique um pacote de atualização para ativar a detecção por assinaturas de malware conhecidos.");

        using var amsi = new AmsiScanner();
        if (options.Amsi != AmsiPolicy.Off && !amsi.Available)
            report.Limitations.Add("AMSI indisponível (" + (amsi.InitError ?? "sem provedor antivírus registrado") + "): segunda opinião do antivírus instalado não utilizada.");
        else if (options.Amsi != AmsiPolicy.Off && amsi.ScanString("DefenderCheck probe", "dcheck-probe") is { Verdict: AmsiVerdict.Unavailable } probe)
            report.Limitations.Add("AMSI sem resposta (" + probe.Error + "): segunda opinião do antivírus instalado não utilizada.");
        if (options.Type == ScanType.Quick)
        {
            // Rapida = minutos: compactados so no primeiro nivel e pequenos, sem hash de arquivos enormes (ISOs, backups).
            // O exame profundo de tudo fica para a verificacao completa.
            options.MaxHashBytes = Math.Min(options.MaxHashBytes, 200L << 20);
            options.MaxContentBytes = Math.Min(options.MaxContentBytes, 16L << 20);
            options.Archives.MaxDepth = Math.Min(options.Archives.MaxDepth, 1);
            options.Archives.MaxTotalUncompressed = Math.Min(options.Archives.MaxTotalUncompressed, 64L << 20);
            options.Archives.MaxEntries = Math.Min(options.Archives.MaxEntries, 500);
            options.Archives.Timeout = TimeSpan.FromSeconds(10);
            options.Archives.MaxArchiveFileSize = 100L << 20;
            report.Limitations.Add("Verificação rápida: compactados acima de 100 MB e o hash de arquivos acima de 200 MB ficam para a verificação completa.");
        }
        var analyzer = new FileAnalyzer(_db, options, amsi, _reputation);
        if (SelfFiles.AppDirs.Length > 0)
            report.Limitations.Add("Pastas do próprio TecnoCheck não verificadas: " + string.Join("; ", SelfFiles.AppDirs) + ".");

        var cache = new ScanCache(_paths, _store, EngineInfo.Version, _db.Version);
        if (options.UseCache)
        {
            cache.Load();
            if (!cache.LoadedIntact) report.Limitations.Add("Cache de verificação com integridade inválida foi descartado (possível adulteração).");
        }

        // Timer de progresso
        using var progressTimer = new Timer(_ => progress?.Report(state.Snapshot(sw.Elapsed, control.IsPaused)), null, 250, 250);

        try
        {
            // ---------- Fase 1: inspeção do sistema ----------
            bool systemPhase = options.Type is ScanType.Quick or ScanType.Full || options.Type == ScanType.Custom &&
                (options.InspectProcesses || options.InspectStartup || options.InspectNetwork || options.InspectRootkit);
            state.HasSystemPhase = systemPhase;

            List<ScanTarget> targets;
            switch (options.Type)
            {
                case ScanType.Quick:
                    targets = ScanTargets.Quick();
                    break;
                case ScanType.Full:
                    var (t, vols, lim) = ScanTargets.Full(options);
                    targets = t;
                    report.Volumes = vols;
                    report.Limitations.AddRange(lim);
                    break;
                default:
                    targets = ScanTargets.Custom(options.Targets);
                    break;
            }
            report.Targets = targets.Select(t => t.Label != null ? $"{t.Label}: {t.Path}" : t.Path).ToList();
            // a contagem comeca ja na fase do sistema: quando os arquivos comecam, o total costuma estar pronto
            StartCounting(targets, options, state, ct);
            if (systemPhase)
                await Task.Run(() => SystemPhase(options, analyzer, cache, state, control), ct);

            // ---------- Fase 2: arquivos ----------
            await FilePhase(targets, options, analyzer, cache, state, control);
            report.Completed = true;
        }
        catch (OperationCanceledException)
        {
            report.Cancelled = true;
            report.Limitations.Add("Verificação cancelada pelo usuário: os resultados são parciais.");
        }
        finally
        {
            progressTimer.Change(Timeout.Infinite, Timeout.Infinite);
            if (options.BackgroundPriority)
                CoreNative.SetPriorityClass(CoreNative.GetCurrentProcess(), 0x20 /*NORMAL*/);
        }

        report.EndedAt = DateTimeOffset.Now;
        Finalize(report, state);
        if (options.UseCache && !report.Cancelled) cache.Save();
        progress?.Report(state.Snapshot(sw.Elapsed, false, "Concluído"));
        return report;
    }

    // =====================================================================

    private void SystemPhase(ScanOptions options, FileAnalyzer analyzer, ScanCache cache, ScanState state, ScanControl control)
    {
        var ct = control.Token;
        FileAnalysisResult? AnalyzeTracked(string path)
        {
            if (ct.IsCancellationRequested) return null; // cancelado: os inspetores terminam rapido sem analisar mais nada
            control.WaitIfPaused();
            state.Current = path;
            var r = AnalyzeWithCache(path, analyzer, cache, state, ct, countInState: true);
            state.MarkAnalyzed(path);
            return r;
        }

        state.Phase = "Proteção do sistema";
        try { Merge(state, SecurityCenterInspector.Inspect()); } catch (Exception ex) { Log.Error("WSC", ex); }

        Dictionary<int, (string, string?)>? procMap = null;
        if (options.InspectProcesses)
        {
            state.Phase = "Processos em execução";
            var pi = new ProcessInspector(analyzer, AnalyzeTracked) { ScanMemory = true, ScanModules = true };
            var r = pi.Inspect(ct);
            Merge(state, r);
            procMap = r.Processes.ToDictionary(p => p.Pid, p => (p.Name, p.Path));
        }
        control.WaitIfPaused();
        ct.ThrowIfCancellationRequested();
        if (options.InspectStartup)
        {
            state.Phase = "Inicialização e persistência";
            Merge(state, new StartupInspector(analyzer, AnalyzeTracked).Inspect(ct));
        }
        control.WaitIfPaused();
        ct.ThrowIfCancellationRequested();
        if (options.InspectNetwork)
        {
            state.Phase = "Conexões de rede";
            Merge(state, new NetworkInspector(_db).Inspect(procMap, ct));
        }
        control.WaitIfPaused();
        ct.ThrowIfCancellationRequested();
        if (options.InspectRootkit)
        {
            state.Phase = "Rootkits e ameaças ocultas";
            Merge(state, new RootkitInspector().Inspect(ct));
        }
    }

    private static void Merge(ScanState state, InspectionResult r)
    {
        lock (state.Lock)
        {
            state.Report.Findings.AddRange(r.Findings);
            state.Report.Checks.AddRange(r.Checks);
            state.Report.Limitations.AddRange(r.Limitations);
            state.Report.Processes.AddRange(r.Processes);
            state.Report.StartupEntries.AddRange(r.StartupEntries);
            state.Report.Connections.AddRange(r.Connections);
            foreach (var n in r.NotExamined) state.AddNotExamined(n);
        }
    }

    private async Task FilePhase(List<ScanTarget> targets, ScanOptions options, FileAnalyzer analyzer, ScanCache cache, ScanState state, ScanControl control)
    {
        var ct = control.Token;
        state.BeginFiles();
        int workers = options.MaxDegreeOfParallelism > 0 ? options.MaxDegreeOfParallelism : Math.Clamp(Environment.ProcessorCount - 1, 1, 8);
        using var governor = new ResourceGovernor(workers, options.CpuLimitPercent, Math.Max(256, options.MemoryLimitMB) * 1024L * 1024);
        state.Governor = governor;
        var channel = Channel.CreateBounded<FileItem>(new BoundedChannelOptions(4096) { SingleWriter = true, FullMode = BoundedChannelFullMode.Wait });

        void DirError(string dir, string reason)
        {
            Interlocked.Increment(ref state.DirsNotAccessible);
            state.AddNotExamined(new NotExaminedItem(dir, "Pasta não examinada: " + reason));
        }

        var producer = Task.Run(async () =>
        {
            try
            {
                var walker = new FileWalker(options, DirError);
                foreach (var t in targets)
                    foreach (var f in walker.Walk(t, ct, () => control.WaitIfPaused()))
                        await channel.Writer.WriteAsync(f, ct);
            }
            finally { channel.Writer.TryComplete(); }
        }, ct);

        var consumers = Enumerable.Range(0, workers).Select(_ => Task.Factory.StartNew(() =>
        {
            Thread.CurrentThread.Priority = ThreadPriority.BelowNormal;
            while (channel.Reader.WaitToReadAsync(ct).AsTask().GetAwaiter().GetResult())
            {
                while (channel.Reader.TryRead(out var item))
                {
                    control.WaitIfPaused();
                    if (state.WasAnalyzed(item.Path)) { state.CountSkippedDuplicate(item); continue; }
                    // Dados do próprio DefenderCheck (regras, relatórios, quarentena cifrada) não são alvo de análise.
                    if (PathUtil.IsUnder(item.Path, _paths.Root)) { state.CountSkippedDuplicate(item); continue; }
                    governor.Acquire(ct);
                    try
                    {
                        state.Current = item.Path;
                        AnalyzeWithCache(item.Path, analyzer, cache, state, ct, countInState: true, item);
                    }
                    finally { governor.Release(); }
                }
            }
        }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default)).ToArray();

        await Task.WhenAll(consumers.Append(producer));
    }

    /// <summary>Contagem antecipada para a porcentagem e o "faltam" (somente metadados, thread própria).</summary>
    private static void StartCounting(List<ScanTarget> targets, ScanOptions options, ScanState state, CancellationToken ct)
    {
        new Thread(() =>
        {
            try
            {
                var walker = new FileWalker(options, (_, _) => { });
                long files = 0, bytes = 0;
                foreach (var t in targets)
                    foreach (var f in walker.Walk(t, ct))
                    {
                        files++;
                        bytes += f.Size;
                        if ((files & 255) == 0) { Interlocked.Exchange(ref state.TotalFiles, files); Interlocked.Exchange(ref state.TotalBytes, bytes); }
                    }
                Interlocked.Exchange(ref state.TotalFiles, files); Interlocked.Exchange(ref state.TotalBytes, bytes); state.TotalsFinal = true;
            }
            catch { /* estimativa é opcional */ }
        }) { IsBackground = true, Priority = ThreadPriority.BelowNormal, Name = "contagem" }.Start();
    }

    /// <summary>Análise de um arquivo com cache, contadores e registro de itens não examinados.</summary>
    private static FileAnalysisResult? AnalyzeWithCache(string path, FileAnalyzer analyzer, ScanCache cache, ScanState state, CancellationToken ct,
        bool countInState, FileItem? item = null)
    {
        Core.IO.FileStamp? stamp = null;
        if (state.Options.UseCache && cache.IsUnchangedAndClean(path, out stamp))
        {
            if (countInState) state.CountCached(item?.Size ?? stamp?.Size ?? 0);
            return new FileAnalysisResult { Path = path, Examined = true, Size = stamp?.Size ?? 0 };
        }
        FileAnalysisResult r;
        try { r = analyzer.AnalyzeFile(path, ct); }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            Log.Error("Falha analisando " + path, ex);
            state.AddNotExamined(new NotExaminedItem(path, "Erro interno na análise: " + ex.Message));
            state.CountNotExamined();
            return null;
        }
        if (countInState) state.Record(r);
        if (state.Options.UseCache)
        {
            if (r.IsClean && r.InnerNotExamined.Count == 0) cache.MarkClean(path, stamp ?? Core.IO.SafeFileReader.GetStamp(path));
            else cache.Invalidate(path);
        }
        return r;
    }

    // =====================================================================

    private static void Finalize(ScanReport report, ScanState state)
    {
        var c = report.Counters;
        c.FilesExamined = state.FilesExamined;
        c.FilesPartiallyExamined = state.FilesPartial;
        c.FilesNotExamined = state.FilesNotExamined;
        c.FilesFromCache = state.FilesCached;
        c.BytesExamined = state.BytesExamined;
        c.DirectoriesNotAccessible = state.DirsNotAccessible;
        c.ArchivesExamined = state.Archives;
        c.ArchiveEntriesExamined = state.ArchiveEntries;
        c.AlternateStreamsExamined = state.AdsExamined;
        c.FilesConsideredSafe = state.FilesClean;
        report.NotExamined = state.NotExaminedList.ToList();
        if (state.NotExaminedOverflow > 0)
            report.Limitations.Add($"Lista de itens não examinados truncada: mais {state.NotExaminedOverflow} item(ns) omitido(s) do detalhamento (contados nos totais).");

        // Remoção de duplicatas: o mesmo arquivo pode ser encontrado como processo, inicialização e arquivo.
        var merged = new List<Finding>();
        static string DedupKey(Finding f) =>
            f.FilePath != null && f.Source is FindingSource.File or FindingSource.Process or FindingSource.Startup && !f.Location.Contains(" > ")
                ? "file:" + f.FilePath.ToLowerInvariant()
                : "loc:" + f.Location.ToLowerInvariant();
        foreach (var g in report.Findings.GroupBy(f => (f.Title, Key: DedupKey(f))))
        {
            var best = g.OrderByDescending(f => (int)f.Risk * 1000 + f.Confidence).First();
            var contexts = g.Select(f => f.Source.ToString() + ": " + f.Location).Distinct().ToList();
            if (contexts.Count > 1) best.Properties["contextos"] = string.Join(" | ", contexts);
            merged.Add(best);
        }
        report.Findings = merged.OrderByDescending(f => f.Risk).ThenByDescending(f => f.Confidence).ToList();
        report.Limitations = report.Limitations.Distinct().ToList();

        c.ConfirmedThreats = report.Findings.Count(f => f.Kind == FindingKind.ConfirmedThreat && f.Category != ThreatCategory.TestFile);
        c.Suspicious = report.Findings.Count(f => f.Kind == FindingKind.Suspicious);
        c.PotentiallyUnwanted = report.Findings.Count(f => f.Kind == FindingKind.PotentiallyUnwanted);
        c.Informational = report.Findings.Count(f => f.Kind == FindingKind.Informational || f.Category == ThreatCategory.TestFile);
        c.Inconclusive = report.Findings.Count(f => f.Kind == FindingKind.Inconclusive) + report.Checks.Count(k => k.Status == CheckStatus.Inconclusive);

        report.Verdict = BuildVerdict(report);
    }

    public static string BuildVerdict(ScanReport r)
    {
        var c = r.Counters;
        long gaps = c.FilesNotExamined + c.DirectoriesNotAccessible + c.FilesPartiallyExamined;
        string scope = r.Type switch
        {
            ScanType.Quick => "verificação rápida (locais prioritários)",
            ScanType.Full => "verificação completa",
            _ => "verificação personalizada"
        };
        var parts = new List<string>();
        if (r.Cancelled) parts.Add("VERIFICAÇÃO CANCELADA — resultados parciais.");
        if (c.ConfirmedThreats > 0) parts.Add($"{c.ConfirmedThreats} ameaça(s) confirmada(s). Ação recomendada: quarentena imediata.");
        if (c.Suspicious > 0) parts.Add($"{c.Suspicious} ocorrência(s) suspeita(s) que exigem investigação.");
        if (c.PotentiallyUnwanted > 0) parts.Add($"{c.PotentiallyUnwanted} item(ns) potencialmente indesejado(s).");
        if (c.ConfirmedThreats == 0 && c.Suspicious == 0 && c.PotentiallyUnwanted == 0)
            parts.Add($"Nenhuma ameaça foi encontrada nos itens examinados nesta {scope}.");
        if (gaps > 0 || c.Inconclusive > 0)
            parts.Add($"Atenção: {c.FilesNotExamined} arquivo(s) e {c.DirectoriesNotAccessible} pasta(s) não puderam ser examinados, {c.FilesPartiallyExamined} foram examinados parcialmente e {c.Inconclusive} verificação(ões) ficaram inconclusivas. " +
                      "Por isso NÃO é possível afirmar que o computador está livre de ameaças.");
        else if (r.Type != ScanType.Full && c.ConfirmedThreats == 0)
            parts.Add("Áreas fora do escopo desta verificação não foram examinadas.");
        parts.Add($"Banco de ameaças versão {r.DatabaseVersion}.");
        return string.Join(" ", parts);
    }
}

/// <summary>Estado compartilhado (thread-safe) de uma verificação em andamento.</summary>
internal sealed class ScanState
{
    public readonly object Lock = new();
    public ScanReport Report { get; }
    public ScanOptions Options { get; }
    public volatile string Phase = "Preparando";
    public volatile string? Current;
    public ResourceGovernor? Governor;

    public long FilesExamined, FilesPartial, FilesNotExamined, FilesCached, BytesExamined, DirsNotAccessible, Archives, ArchiveEntries, AdsExamined, FilesClean;
    public long TotalFiles, TotalBytes;
    public volatile bool TotalsFinal;
    public long NotExaminedOverflow;
    public readonly ConcurrentQueue<NotExaminedItem> NotExaminedList = new();
    private int _notExaminedCount;
    private readonly ConcurrentDictionary<string, byte> _analyzed = new(StringComparer.OrdinalIgnoreCase);
    private long _processedForEta;
    private int _findingCount;
    public bool HasSystemPhase;
    private long _filesBase;
    private readonly Stopwatch _phaseClock = Stopwatch.StartNew();
    private readonly Stopwatch _filesClock = new();
    private string _clockPhase = "";
    private double _lastPct;

    public void BeginFiles()
    {
        _filesBase = Interlocked.Read(ref _processedForEta);   // a fase do sistema tambem analisa arquivos: nao conta aqui
        _filesClock.Start();
        Phase = "Arquivos";
    }

    // Fatia de cada etapa do sistema na porcentagem geral (0 a 30%); o resto e dos arquivos.
    private static readonly (string Phase, double From, double To, double Tau)[] SystemSteps =
    {
        ("Preparando", 0, 1, 3), ("Proteção do sistema", 1, 2, 3), ("Processos em execução", 2, 16, 25),
        ("Inicialização e persistência", 16, 23, 15), ("Conexões de rede", 23, 24, 3), ("Rootkits e ameaças ocultas", 24, 30, 15)
    };

    /// <summary>
    /// Porcentagem geral, que nunca volta para trás. Nas etapas do sistema não há total conhecido: é uma estimativa
    /// pelo tempo, que desacelera e não passa da fatia da etapa. Nos arquivos é a contagem real.
    /// </summary>
    private double OverallPercent(long done, long total)
    {
        double p = 0, start = HasSystemPhase ? 30 : 0;
        var phase = Phase;
        if (phase == "Arquivos")
        {
            // sem a contagem pronta: usa o dobro do que ja foi contado, para nao disparar e depois parar
            double den = TotalsFinal ? total : Math.Max(total, done) * 2.0;
            p = start + (den > 0 ? Math.Min(1, done / den) : 0) * (100 - start);
        }
        else if (HasSystemPhase)
        {
            if (phase != _clockPhase) { _clockPhase = phase; _phaseClock.Restart(); }
            foreach (var s in SystemSteps)
                if (s.Phase == phase) p = s.From + (s.To - s.From) * (1 - Math.Exp(-_phaseClock.Elapsed.TotalSeconds / s.Tau));
        }
        _lastPct = Math.Max(_lastPct, p);
        return _lastPct;
    }

    public ScanState(ScanReport report, ScanOptions options) { Report = report; Options = options; }

    public void MarkAnalyzed(string path) => _analyzed.TryAdd(path, 0);
    public bool WasAnalyzed(string path) => _analyzed.ContainsKey(path);

    public void CountSkippedDuplicate(FileItem item) => Interlocked.Increment(ref _processedForEta);

    public void AddNotExamined(NotExaminedItem item)
    {
        if (Interlocked.Increment(ref _notExaminedCount) <= Options.MaxNotExaminedDetails) NotExaminedList.Enqueue(item);
        else Interlocked.Increment(ref NotExaminedOverflow);
    }

    public void CountNotExamined()
    {
        Interlocked.Increment(ref FilesNotExamined);
        Interlocked.Increment(ref _processedForEta);
    }

    public void CountCached(long size)
    {
        Interlocked.Increment(ref FilesExamined);
        Interlocked.Increment(ref FilesCached);
        Interlocked.Increment(ref FilesClean);
        Interlocked.Increment(ref _processedForEta);
        Interlocked.Add(ref BytesExamined, size);
    }

    public void Record(FileAnalysisResult r)
    {
        Interlocked.Increment(ref _processedForEta);
        if (!r.Examined)
        {
            Interlocked.Increment(ref FilesNotExamined);
            AddNotExamined(new NotExaminedItem(r.Path, r.NotExaminedReason ?? "Não examinado", r.ErrorCode));
            return;
        }
        Interlocked.Increment(ref FilesExamined);
        Interlocked.Add(ref BytesExamined, Math.Max(r.BytesRead, 0));
        if (r.Partial) Interlocked.Increment(ref FilesPartial);
        if (r.IsClean) Interlocked.Increment(ref FilesClean);
        Interlocked.Add(ref Archives, r.ArchivesExamined);
        Interlocked.Add(ref ArchiveEntries, r.ArchiveEntriesExamined);
        Interlocked.Add(ref AdsExamined, r.AlternateStreamsExamined);
        foreach (var n in r.InnerNotExamined) AddNotExamined(n);
        if (r.Findings.Count > 0)
        {
            lock (Lock) Report.Findings.AddRange(r.Findings);
            Interlocked.Add(ref _findingCount, r.Findings.Count);
        }
    }

    public ScanProgress Snapshot(TimeSpan elapsed, bool paused, string? phaseOverride = null)
    {
        bool inFiles = Phase == "Arquivos";
        long processed = inFiles ? Interlocked.Read(ref _processedForEta) - _filesBase : 0;
        long total = Interlocked.Read(ref TotalFiles);
        if (TotalsFinal && processed > total) processed = total;   // arquivo criado depois da contagem
        double pct;
        lock (_phaseClock) pct = phaseOverride != null ? 100 : OverallPercent(processed, total);
        TimeSpan? remaining = null;
        if (TotalsFinal && total > 0 && inFiles)
        {
            double secs = _filesClock.Elapsed.TotalSeconds;
            if (processed > 50 && secs > 3)
            {
                double rate = processed / secs;
                remaining = TimeSpan.FromSeconds(Math.Max(0, (total - processed) / Math.Max(rate, 0.001)));
            }
        }
        int findings;
        lock (Lock) findings = Report.Findings.Count;
        return new ScanProgress
        {
            Phase = phaseOverride ?? Phase, CurrentItem = Current, FilesExamined = Interlocked.Read(ref FilesExamined),
            FilesNotExamined = Interlocked.Read(ref FilesNotExamined), BytesExamined = Interlocked.Read(ref BytesExamined),
            FilesTotalEstimate = total > 0 ? total : null, BytesTotalEstimate = TotalBytes > 0 ? TotalBytes : null,
            Findings = findings, Elapsed = elapsed, Remaining = remaining, Percent = pct, FilesDone = processed, FilesTotal = TotalsFinal ? total : null, Paused = paused,
            ActiveWorkers = Governor?.Allowed ?? 0, CpuPercent = Governor?.LastCpuPercent ?? 0
        };
    }
}
