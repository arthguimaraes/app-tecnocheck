using System.Security.Cryptography;
using DefenderCheck.Analysis.Amsi;
using DefenderCheck.Analysis.Archives;
using DefenderCheck.Analysis.FileTypes;
using DefenderCheck.Analysis.Heuristics;
using DefenderCheck.Analysis.Pe;
using DefenderCheck.Analysis.Rules;
using DefenderCheck.Core.Abstractions;
using DefenderCheck.Core.IO;
using DefenderCheck.Core.Models;
using DefenderCheck.Core.Util;

namespace DefenderCheck.Analysis;

/// <summary>Resultado da análise de um arquivo.</summary>
public sealed class FileAnalysisResult
{
    public required string Path { get; init; }
    /// <summary>Examinado (total ou parcialmente). False = não pôde ser lido.</summary>
    public bool Examined { get; set; }
    public bool Partial { get; set; }
    public string? NotExaminedReason { get; set; }
    public string? ErrorCode { get; set; }
    public long Size { get; set; }
    public long BytesRead { get; set; }
    public string? Sha256 { get; set; }
    public FileTypeInfo? Type { get; set; }
    public FileDetails? Details { get; set; }
    public List<Finding> Findings { get; } = new();
    public int HeuristicScore { get; set; }
    public List<Indicator> Indicators { get; } = new();
    public int ArchivesExamined { get; set; }
    public int ArchiveEntriesExamined { get; set; }
    public int AlternateStreamsExamined { get; set; }
    public List<NotExaminedItem> InnerNotExamined { get; } = new();
    public bool IsClean => Examined && !Partial && Findings.Count == 0;
}

/// <summary>
/// Orquestra a análise de um arquivo: leitura somente-leitura, SHA-256, consulta ao banco, regras,
/// heurísticas específicas por tipo, assinatura digital, AMSI, reputação online e compactados.
/// Cada detecção carrega as evidências técnicas que a justificam.
/// </summary>
public sealed class FileAnalyzer
{
    private readonly IThreatDatabase _db;
    private readonly RuleEngine _rules;
    private readonly AmsiScanner? _amsi;
    private readonly IReadOnlyList<IReputationProvider> _reputation;
    private readonly ScanOptions _options;

    public FileAnalyzer(IThreatDatabase db, ScanOptions options, AmsiScanner? amsi = null, IReadOnlyList<IReputationProvider>? reputation = null)
    {
        _db = db;
        _options = options;
        _rules = new RuleEngine(db.Rules);
        _amsi = options.Amsi == AmsiPolicy.Off ? null : amsi;
        _reputation = options.OnlineReputation ? reputation ?? Array.Empty<IReputationProvider>() : Array.Empty<IReputationProvider>();
    }

    public FileAnalysisResult AnalyzeFile(string path, CancellationToken ct = default)
    {
        var result = new FileAnalysisResult { Path = path };
        FileInfo fi;
        try
        {
            fi = new FileInfo(path);
            if (!fi.Exists) { result.NotExaminedReason = "Arquivo não encontrado"; return result; }
            result.Size = fi.Length;
        }
        catch (Exception ex) { result.NotExaminedReason = ex.Message; return result; }

        // arquivos do proprio DefenderCheck (motor, regras, quarentena, codigo-fonte): nunca acusar
        if (SelfFiles.IsOwnPath(path)) { result.Examined = true; return result; }

        if (SafeFileReader.IsCloudPlaceholder(fi.Attributes))
        {
            result.NotExaminedReason = "Arquivo somente na nuvem (não baixado para evitar download/alteração)";
            return result;
        }

        using var open = SafeFileReader.OpenRead(path);
        if (!open.Success)
        {
            result.ErrorCode = open.Win32Error.ToString();
            if (open.BlockedByAntivirus)
            {
                // O próprio filtro antivírus do Windows recusou a leitura: evidência forte e verificável.
                result.Examined = true;
                var f = NewFinding("Malware (bloqueado pelo antivírus do sistema)", ThreatCategory.GenericMalware, RiskLevel.Critical, 95,
                    FindingKind.ConfirmedThreat, FindingSource.File, path, path);
                f.Evidence.Add(new Evidence(DetectionMethod.OsAntivirusBlock, open.ErrorMessage ?? "ERROR_VIRUS_INFECTED",
                    $"Código Win32 {open.Win32Error} retornado ao abrir o arquivo para leitura"));
                f.RecommendedAction = "O antivírus do Windows já identificou este arquivo. Verifique o Histórico de Proteção do Windows Security e mantenha-o em quarentena/removido.";
                f.File = new FileDetails { Path = path, Size = fi.Length, Extension = fi.Extension, Modified = fi.LastWriteTime, Created = fi.CreationTime };
                result.Findings.Add(f);
                return result;
            }
            result.NotExaminedReason = open.ErrorMessage;
            return result;
        }

        var stream = open.Stream!;
        long size = stream.Length;
        result.Size = size;

        // Lê o prefixo para inspeção e calcula o SHA-256 do arquivo inteiro em uma única passada.
        byte[] content;
        byte[]? sha = null;
        long maxContent = _options.MaxContentBytes;
        try
        {
            if (size <= maxContent)
            {
                content = SafeFileReader.ReadPrefix(stream, size);
                if (content.Length == size) sha = SHA256.HashData(content);
                result.BytesRead = content.Length;
            }
            else
            {
                using var inc = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                content = SafeFileReader.ReadPrefix(stream, maxContent);
                inc.AppendData(content);
                long read = content.Length;
                if (size <= _options.MaxHashBytes)
                {
                    var buf = new byte[1 << 20];
                    int n;
                    while ((n = stream.Read(buf, 0, buf.Length)) > 0)
                    {
                        ct.ThrowIfCancellationRequested();
                        inc.AppendData(buf, 0, n);
                        read += n;
                    }
                    if (read == size) sha = inc.GetHashAndReset();
                }
                result.BytesRead = read;
                result.Partial = true;
            }
        }
        catch (IOException ex)
        {
            int code = ex.HResult & 0xFFFF;
            if (code is 225 or 226)
            {
                result.Examined = true;
                var f = NewFinding("Malware (bloqueado pelo antivírus do sistema)", ThreatCategory.GenericMalware, RiskLevel.Critical, 95,
                    FindingKind.ConfirmedThreat, FindingSource.File, path, path);
                f.Evidence.Add(new Evidence(DetectionMethod.OsAntivirusBlock, SafeFileReader.DescribeError(code)));
                result.Findings.Add(f);
                return result;
            }
            result.NotExaminedReason = "Erro de leitura: " + ex.Message;
            return result;
        }

        var ctx = new AnalysisContext
        {
            DisplayPath = path,
            DiskPath = path,
            FileName = fi.Name,
            Type = FileTypeDetector.Detect(content, fi.Extension),
            Content = content,
            FileSize = size,
            Attributes = fi.Attributes
        };
        var details = new FileDetails
        {
            Path = path, Size = size, Extension = fi.Extension, Created = fi.CreationTime, Modified = fi.LastWriteTime,
            Attributes = fi.Attributes.ToString()
        };
        if (result.Partial)
        {
            details.PartiallyExamined = true;
            details.PartialReason = sha == null
                ? $"Arquivo maior que o limite de hash ({_options.MaxHashBytes / 1048576} MB): inspecionados os primeiros {maxContent / 1048576} MB, sem SHA-256"
                : $"Inspeção de conteúdo limitada aos primeiros {maxContent / 1048576} MB (SHA-256 calculado sobre o arquivo inteiro)";
        }
        AnalyzeCore(ctx, sha, details, result, ct);
        if (_options.CheckAlternateDataStreams) AnalyzeAlternateStreams(path, result, ct);
        return result;
    }

    /// <summary>Analisa um conteúdo em memória (membro de compactado ou fluxo alternativo).</summary>
    public FileAnalysisResult AnalyzeBuffer(byte[] data, string logicalPath, string fileName, string containerPath, long declaredSize, bool truncated, int depth, CancellationToken ct)
    {
        var result = new FileAnalysisResult { Path = logicalPath, Size = declaredSize, BytesRead = data.Length, Partial = truncated };
        var ctx = new AnalysisContext
        {
            DisplayPath = logicalPath,
            DiskPath = null,
            FileName = fileName,
            Type = FileTypeDetector.Detect(data, Path.GetExtension(fileName)),
            Content = data,
            FileSize = declaredSize,
            ArchiveDepth = depth
        };
        var details = new FileDetails { Path = logicalPath, ContainerPath = containerPath, Size = declaredSize, Extension = Path.GetExtension(fileName) };
        if (truncated) { details.PartiallyExamined = true; details.PartialReason = "Entrada maior que o limite configurado; examinada parcialmente"; }
        AnalyzeCore(ctx, truncated ? null : SHA256.HashData(data), details, result, ct);
        return result;
    }

    /// <summary>
    /// Verificação rápida: YARA só em arquivos já com indícios, ou em executáveis pequenos sem assinatura embutida fora
    /// da pasta do Windows, ou em scripts/documentos/atalhos pequenos. Completa, personalizada e arquivo único: sempre.
    /// </summary>
    private bool YaraWorthIt(AnalysisContext ctx, int len, bool suspeito)
    {
        if (_options.Type != ScanType.Quick || suspeito) return true;
        if (ctx.Type.Kind != FileKind.PE) return len <= 4 << 20;
        if (len > 6 << 20) return false;
        if (ctx.Pe is { CertificateTableSize: > 0 }) return false;   // assinado (validado depois, se houver indícios)
        var p = ctx.DiskPath ?? "";
        return !p.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase);
    }

    private void AnalyzeCore(AnalysisContext ctx, byte[]? sha, FileDetails details, FileAnalysisResult result, CancellationToken ct)
    {
        result.Examined = true;
        result.Type = ctx.Type;
        result.Details = details;
        details.RealType = ctx.Type.Description;
        var span = ctx.Content.Span;
        details.Entropy = Math.Round(Entropy.Shannon(span[..Math.Min(span.Length, 8 << 20)]), 3);
        if (sha != null) { result.Sha256 = details.Sha256 = Hex.Of(sha); }
        if (SelfFiles.IsOwnHash(result.Sha256)) return;   // copia do motor em outra pasta
        if (AllowList.Contains(result.Sha256)) return;     // marcado como confiavel pelo tecnico

        var evidence = new List<Evidence>();
        Finding? strongest = null;

        // 1) Hash conhecido no banco
        if (sha != null && _db.LookupSha256(sha) is { } hm)
        {
            var (risk, kind) = hm.Category switch
            {
                ThreatCategory.TestFile => (RiskLevel.Low, FindingKind.ConfirmedThreat),
                ThreatCategory.PotentiallyUnwanted or ThreatCategory.Adware => (RiskLevel.Low, FindingKind.PotentiallyUnwanted),
                // MalShare recebe envios sem triagem: sozinho, o hash indica suspeita, nao ameaca confirmada
                _ when string.Equals(hm.Source, "malshare", StringComparison.OrdinalIgnoreCase) => (RiskLevel.High, FindingKind.Suspicious),
                _ => (RiskLevel.Critical, FindingKind.ConfirmedThreat)
            };
            strongest = NewFinding($"{hm.Category.ToPt()}.{hm.Family}", hm.Category, risk, kind == FindingKind.Suspicious ? 70 : 99, kind, Source(ctx), ctx.DisplayPath, ctx.DiskPath);
            strongest.FamilyName = hm.Family;
            strongest.Evidence.Add(new Evidence(DetectionMethod.HashMatch, $"SHA-256 presente no banco de ameaças (família {hm.Family})",
                $"{hm.Sha256} — fonte: {hm.Source}"));
        }

        // 2) PE
        if (ctx.Type.Kind == FileKind.PE)
        {
            ctx.Pe = PeFile.Parse(span, ctx.FileSize);
            details.Pe = Summarize(ctx.Pe);
        }

        // 3) Regras de conteúdo
        var hits = _rules.Match(span, ctx.Type.RuleGroup, ctx.FileSize);
        var indicators = result.Indicators;
        var ruleDetections = new List<RuleHit>();
        foreach (var h in hits)
        {
            if (h.Rule.IsIndicator)
                indicators.Add(new Indicator(h.Rule.Id, h.Rule.Name, h.Rule.Weight, h.Rule.Category, DetectionMethod.SignatureRule,
                    "Strings: " + string.Join(", ", h.MatchedStrings)));
            else ruleDetections.Add(h);
        }

        // 4) Heurísticas por tipo
        switch (ctx.Type.Kind)
        {
            case FileKind.PE: PeHeuristics.Analyze(ctx, indicators); break;
            case FileKind.Lnk: LnkAnalyzer.Analyze(ctx, indicators, out _); break;
            case FileKind.Ole or FileKind.Ooxml or FileKind.Rtf or FileKind.Pdf: DocumentHeuristics.Analyze(ctx, indicators); break;
        }
        ScriptHeuristics.Analyze(ctx, indicators);
        NameHeuristics.Analyze(ctx, indicators);

        // 4b) Regras YARA (signature-base): executáveis, scripts, documentos e atalhos.
        // YARA custa ~0,5 s por MB de executável; na verificação rápida só roda onde agrega.
        var yaraHits = new List<DefenderCheck.Analysis.Yara.YaraHit>();
        if (DefenderCheck.Analysis.Yara.YaraEngine.Ready && span.Length <= 32 << 20
            && (ctx.Type.Kind is FileKind.PE or FileKind.Lnk or FileKind.Ole or FileKind.Ooxml or FileKind.Rtf or FileKind.Pdf || ctx.Type.IsScript || ctx.Type.IsDocument)
            && YaraWorthIt(ctx, span.Length, indicators.Count > 0 || ruleDetections.Count > 0 || strongest != null))
            yaraHits = DefenderCheck.Analysis.Yara.YaraEngine.Scan(span);

        // 5) Assinatura digital (somente quando agrega: há indícios, detecção por regra, ou é PE com detalhes pedidos)
        bool needSignature = ctx.DiskPath != null && (indicators.Count > 0 || ruleDetections.Count > 0 || strongest != null || ctx.Type.Kind == FileKind.PE && _options.Type == ScanType.SingleFile);
        var sig = needSignature ? ctx.Signature : (ctx.SignatureEvaluated ? ctx.Signature : null);
        if (sig != null)
        {
            details.Signature = sig;
            if (sig.Status == SignatureStatus.HashMismatch)
                indicators.Add(new Indicator("Sig.Tampered", "Assinatura digital inválida: o arquivo foi modificado depois de assinado", 55,
                    ThreatCategory.Virus, DetectionMethod.DigitalSignature, $"Assinante declarado: {sig.Signer ?? "?"} ({sig.ErrorCode})", IgnoresTrust: true));
            else if (sig.Status is SignatureStatus.Revoked or SignatureStatus.ExplicitlyDistrusted)
                indicators.Add(new Indicator("Sig.Revoked", $"Certificado de assinatura {sig.Status.ToPt().ToLowerInvariant()}", 45,
                    ThreatCategory.Trojan, DetectionMethod.DigitalSignature, sig.Signer, IgnoresTrust: true));
        }
        if (ctx.VersionInfo is { } vi)
        {
            details.CompanyName = vi.CompanyName; details.ProductName = vi.ProductName; details.FileDescription = vi.FileDescription;
            details.OriginalFileName = vi.OriginalFilename; details.FileVersion = vi.FileVersion;
            if (needSignature && vi.CompanyName?.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) == true && sig is { IsMicrosoft: false })
                indicators.Add(new Indicator("Ver.FakeMicrosoft", "Declara 'Microsoft' como fabricante, mas não tem assinatura válida da Microsoft", 35,
                    ThreatCategory.Trojan, DetectionMethod.DigitalSignature, $"CompanyName='{vi.CompanyName}', assinatura: {sig.Status.ToPt()} {sig.Signer}", IgnoresTrust: true));
        }

        // 5b) Componente legitimo da Microsoft (assinatura valida da Microsoft, ou Defender/PowerShell/AMSI
        // instalado em pasta do sistema): regras e heuristicas sao falso positivo conhecido (esses arquivos
        // contem de proposito as strings de AMSI/comandos codificados). Hash no banco ainda vale.
        if (ctx.DiskPath != null && (indicators.Count > 0 || ruleDetections.Count > 0 || yaraHits.Count > 0)
            && MicrosoftTrust.IsTrusted(ctx.DiskPath, sig ?? ctx.Signature, ctx.VersionInfo))
        {
            yaraHits.Clear();
            ruleDetections.Clear();
            indicators.Clear();
            result.Indicators.Clear();
        }

        // 6) Escore heurístico, considerando a confiança do assinante
        bool trusted = sig is { Status: SignatureStatus.Valid };
        double trustFactor = sig is { IsMicrosoft: true } ? 0.15 : trusted ? 0.4 : 1.0;
        var weights = indicators.Select(i => i.IgnoresTrust ? i.Weight : (int)Math.Round(i.Weight * trustFactor));
        int score = HeuristicScore.Combine(weights);
        result.HeuristicScore = score;

        // 7) AMSI (antivírus instalado)
        AmsiResult? amsi = null;
        if (_amsi != null && span.Length > 0)
        {
            bool eligible = _options.Amsi == AmsiPolicy.All || ctx.Type.IsScript || ctx.Type.IsDocument || ctx.Type.Kind == FileKind.Lnk
                            || score >= 30 || ruleDetections.Count > 0;
            if (eligible) amsi = _amsi.Scan(span, ctx.DisplayPath);
        }

        // 8) Reputação online (somente hash; somente se já há algum indício)
        ReputationResult? rep = null;
        if (sha != null && _reputation.Count > 0 && strongest == null && (score >= 35 || ruleDetections.Count > 0))
        {
            foreach (var p in _reputation)
            {
                try { rep = p.LookupSha256Async(Hex.Of(sha), ct).GetAwaiter().GetResult(); } catch { rep = null; }
                if (rep is { Known: true }) break;
            }
        }

        // ---------------- Composição do veredito ----------------
        foreach (var h in ruleDetections)
        {
            var r = h.Rule;
            var risk = r.Risk;
            int conf = r.Confidence;
            var ev = new Evidence(DetectionMethod.SignatureRule, $"Regra {r.Id}: {r.Description}", "Strings encontradas: " + string.Join(", ", h.MatchedStrings));
            if (trusted && r.Category != ThreatCategory.TestFile)
            {
                // Arquivo com assinatura válida: reduz a gravidade, sem descartar (assinaturas podem ser roubadas).
                conf = Math.Max(20, conf - 35);
                risk = (RiskLevel)Math.Max((int)RiskLevel.Info, (int)risk - 1);
            }
            var kind = r.Category switch
            {
                ThreatCategory.PotentiallyUnwanted or ThreatCategory.Adware => FindingKind.PotentiallyUnwanted,
                _ when conf >= 85 => FindingKind.ConfirmedThreat,
                _ => FindingKind.Suspicious
            };
            if (strongest == null || Rank(risk, conf) > Rank(strongest.Risk, strongest.Confidence))
            {
                var prev = strongest;
                strongest = NewFinding(r.Name, r.Category, risk, conf, kind, Source(ctx), ctx.DisplayPath, ctx.DiskPath);
                if (prev != null) strongest.Evidence.AddRange(prev.Evidence);
            }
            strongest.Evidence.Add(ev);
        }

        // YARA: a nota "score" da regra define a gravidade; SUSP_/PUA_/HKTL_ nunca viram ameaça confirmada
        foreach (var y in yaraHits.OrderByDescending(y => y.Score))
        {
            var nome = y.Rule;
            bool pua = nome.StartsWith("PUA_", StringComparison.OrdinalIgnoreCase);
            bool fraca = pua || nome.StartsWith("SUSP_", StringComparison.OrdinalIgnoreCase) || nome.StartsWith("HKTL_", StringComparison.OrdinalIgnoreCase)
                         || nome.StartsWith("Gen_", StringComparison.OrdinalIgnoreCase) || nome.StartsWith("Generic", StringComparison.OrdinalIgnoreCase);
            int conf = Math.Min(y.Score, fraca ? 70 : 92);
            var risk = y.Score >= 80 ? (fraca ? RiskLevel.High : RiskLevel.Critical) : y.Score >= 60 ? RiskLevel.High : RiskLevel.Medium;
            if (trusted) { conf = Math.Max(20, conf - 35); risk = (RiskLevel)Math.Max((int)RiskLevel.Info, (int)risk - 1); }
            var kind = pua ? FindingKind.PotentiallyUnwanted : !fraca && !trusted && y.Score >= 80 ? FindingKind.ConfirmedThreat : FindingKind.Suspicious;
            var cat = pua ? ThreatCategory.PotentiallyUnwanted : fraca ? ThreatCategory.Suspicious : ThreatCategory.GenericMalware;
            var ev = new Evidence(DetectionMethod.SignatureRule, $"Regra YARA {nome}" + (y.Description != null ? ": " + y.Description : ""),
                $"signature-base · nota {y.Score}" + (y.Author != null ? " · autor: " + y.Author : ""), y.Score);
            if (strongest == null || Rank(risk, conf) > Rank(strongest.Risk, strongest.Confidence))
            {
                var prev = strongest;
                strongest = NewFinding(nome, cat, risk, conf, kind, Source(ctx), ctx.DisplayPath, ctx.DiskPath);
                if (prev != null) strongest.Evidence.AddRange(prev.Evidence);
            }
            strongest.Evidence.Add(ev);
        }

        if (amsi is { Verdict: AmsiVerdict.Detected or AmsiVerdict.BlockedByAdmin })
        {
            var ev = new Evidence(DetectionMethod.AmsiProvider, amsi.Verdict == AmsiVerdict.Detected
                    ? "O antivírus instalado (via AMSI) classificou o conteúdo como malicioso"
                    : "Conteúdo bloqueado por política do administrador (AMSI)",
                $"AMSI_RESULT = {amsi.RawResult}");
            if (strongest == null || strongest.Risk < RiskLevel.High)
            {
                var prev = strongest;
                strongest = NewFinding("Malware (detectado pelo antivírus do sistema via AMSI)", HeuristicScore.DominantCategory(indicators) is var c && c != ThreatCategory.Suspicious ? c : ThreatCategory.GenericMalware,
                    RiskLevel.Critical, 90, FindingKind.ConfirmedThreat, Source(ctx), ctx.DisplayPath, ctx.DiskPath);
                if (prev != null) strongest.Evidence.AddRange(prev.Evidence);
            }
            strongest.Evidence.Add(ev);
        }

        if (rep is { Known: true })
        {
            var ev = new Evidence(DetectionMethod.Reputation, $"{rep.Provider}: {rep.MaliciousVotes}/{rep.TotalVotes} detecções" + (rep.ThreatName != null ? $" ({rep.ThreatName})" : ""),
                rep.Permalink);
            if (rep.MaliciousVotes > 0)
            {
                var (risk, conf) = rep.Provider == "MalwareBazaar" ? (RiskLevel.Critical, 95)
                    : rep.MaliciousVotes >= 10 ? (RiskLevel.Critical, 90)
                    : rep.MaliciousVotes >= 3 ? (RiskLevel.High, 70)
                    : (RiskLevel.Medium, 40);
                if (strongest == null || Rank(risk, conf) > Rank(strongest.Risk, strongest.Confidence))
                {
                    var prev = strongest;
                    strongest = NewFinding(rep.ThreatName ?? "Malware (reputação)", HeuristicScore.DominantCategory(indicators) is var c && c != ThreatCategory.Suspicious ? c : ThreatCategory.GenericMalware,
                        risk, conf, conf >= 85 ? FindingKind.ConfirmedThreat : FindingKind.Suspicious, Source(ctx), ctx.DisplayPath, ctx.DiskPath);
                    if (prev != null) strongest.Evidence.AddRange(prev.Evidence);
                }
            }
            strongest?.Evidence.Add(ev);
        }

        // Heurística isolada: nunca CRÍTICO, confiança limitada
        if (strongest == null && score >= 40 && ExecutableLike(ctx))
        {
            var cat = HeuristicScore.DominantCategory(indicators);
            var (risk, kind) = score switch
            {
                >= 80 => (RiskLevel.High, FindingKind.Suspicious),
                >= 60 => (RiskLevel.Medium, FindingKind.Suspicious),
                _ => (RiskLevel.Info, FindingKind.Informational)
            };
            int conf = Math.Min(75, score - 10);
            strongest = NewFinding($"Heurística.{cat}", cat, risk, conf, kind, Source(ctx), ctx.DisplayPath, ctx.DiskPath);
        }

        if (strongest != null)
        {
            foreach (var i in indicators.OrderByDescending(i => i.Weight))
                strongest.Evidence.Add(new Evidence(i.Method, i.Description, i.Detail, i.Weight));
            if (sig != null)
                strongest.Evidence.Add(new Evidence(DetectionMethod.DigitalSignature, "Assinatura digital: " + sig.Status.ToPt(),
                    sig.Signer != null ? $"Assinante: {sig.Signer}; emissor: {sig.Issuer}" + (sig.IsCatalogSigned ? " (catálogo)" : "") : null));
            if (amsi is { Verdict: AmsiVerdict.Clean or AmsiVerdict.NotDetected })
                strongest.Evidence.Add(new Evidence(DetectionMethod.AmsiProvider, "AMSI: o antivírus instalado não detectou ameaça neste conteúdo"));
            strongest.Sha256 = result.Sha256;
            strongest.File = details;
            strongest.Properties["heuristicScore"] = score.ToString();
            if (strongest.Category == ThreatCategory.Unknown) strongest.Category = ThreatCategory.Suspicious;
            strongest.RecommendedAction = Recommend(strongest, ctx.DiskPath != null);
            result.Findings.Add(strongest);
        }

        // 9) Compactados: análise recursiva do conteúdo interno
        if (ctx.Type.IsArchive && _options.Archives.Enabled && ctx.ArchiveDepth < _options.Archives.MaxDepth && ctx.FileSize <= _options.Archives.MaxArchiveFileSize)
            AnalyzeArchive(ctx, result, ct);
    }

    private void AnalyzeArchive(AnalysisContext ctx, FileAnalysisResult result, CancellationToken ct)
    {
        var limits = _options.Archives;
        var container = ctx.DisplayPath;
        var archiveResult = ArchiveInspector.Enumerate(ctx.Type, ctx.DiskPath, ctx.Content, ctx.FileSize, limits, member =>
        {
            var inner = AnalyzeBuffer(member.Data, container + " > " + member.Name, Path.GetFileName(member.Name), container,
                member.DeclaredSize, member.Truncated, ctx.ArchiveDepth + 1, ct);
            result.ArchiveEntriesExamined += 1 + inner.ArchiveEntriesExamined;
            result.ArchivesExamined += inner.ArchivesExamined;
            foreach (var f in inner.Findings)
            {
                f.Source = FindingSource.ArchiveMember;
                f.FilePath = ctx.DiskPath ?? f.FilePath; // quarentena atua sobre o compactado no disco
                f.Properties["container"] = container;
                result.Findings.Add(f);
            }
            if (inner.Partial) result.InnerNotExamined.Add(new NotExaminedItem(inner.Path, "Entrada examinada parcialmente (limite de tamanho)"));
            result.InnerNotExamined.AddRange(inner.InnerNotExamined);
        }, ct);
        result.ArchivesExamined++;
        if (archiveResult.Incomplete)
        {
            foreach (var issue in archiveResult.Issues.Take(20))
                result.InnerNotExamined.Add(new NotExaminedItem(container, issue));
            if (archiveResult.Encrypted || archiveResult.PossibleBomb)
            {
                var f = NewFinding(archiveResult.Encrypted ? "Compactado protegido por senha" : "Possível bomba de compressão",
                    archiveResult.PossibleBomb ? ThreatCategory.Anomaly : ThreatCategory.Unknown,
                    archiveResult.PossibleBomb ? RiskLevel.Medium : RiskLevel.Info, archiveResult.PossibleBomb ? 60 : 100,
                    archiveResult.PossibleBomb ? FindingKind.Suspicious : FindingKind.Inconclusive, Source(ctx), container, ctx.DiskPath);
                f.Evidence.Add(new Evidence(DetectionMethod.Structural, string.Join("; ", archiveResult.Issues.Take(5))));
                f.RecommendedAction = archiveResult.Encrypted
                    ? "O conteúdo não pôde ser verificado. Só extraia se confiar na origem; compactados com senha são usados para driblar antivírus."
                    : "Não extraia este arquivo: a taxa de compressão indica tentativa de esgotar disco/memória.";
                result.Findings.Add(f);
            }
            else result.Partial = true;
        }
    }

    private void AnalyzeAlternateStreams(string path, FileAnalysisResult result, CancellationToken ct)
    {
        foreach (var (name, size) in AlternateStreams.List(path))
        {
            if (name.Equals(":Zone.Identifier:$DATA", StringComparison.OrdinalIgnoreCase) || name.Equals(":SmartScreen:$DATA", StringComparison.OrdinalIgnoreCase)) continue;
            if (size == 0) continue;
            var streamPath = path + name.Replace(":$DATA", "");
            using var open = SafeFileReader.OpenRead(streamPath);
            if (!open.Success) { result.InnerNotExamined.Add(new NotExaminedItem(streamPath, open.ErrorMessage ?? "ADS inacessível")); continue; }
            var data = SafeFileReader.ReadPrefix(open.Stream!, Math.Min(size, _options.MaxContentBytes));
            var inner = AnalyzeBuffer(data, streamPath, Path.GetFileName(path) + name, path, size, data.Length < size, 0, ct);
            result.AlternateStreamsExamined++;
            if (inner.Type is { } t && (t.IsExecutable || t.IsScript))
            {
                var f = NewFinding("Conteúdo executável oculto em fluxo alternativo (ADS)", ThreatCategory.Suspicious, RiskLevel.Medium, 70,
                    FindingKind.Suspicious, FindingSource.File, streamPath, path);
                f.Evidence.Add(new Evidence(DetectionMethod.Structural, $"Fluxo de dados alternativo NTFS '{name}' contém {t.Description}",
                    $"{size} bytes — invisível no Explorer e em listagens comuns"));
                f.RecommendedAction = "Investigue a origem. Executáveis em ADS são uma técnica de ocultação; a remoção do fluxo não afeta o arquivo principal.";
                result.Findings.Add(f);
            }
            foreach (var f in inner.Findings) { f.FilePath = path; result.Findings.Add(f); }
        }
    }

    /// <summary>
    /// Avalia uma linha de comando (processo em execução, entrada de inicialização, tarefa agendada)
    /// com as mesmas regras de scripts e padrões de abuso de binários do sistema (LOLBins).
    /// </summary>
    public List<Indicator> AnalyzeCommandLine(string? commandLine)
    {
        var list = new List<Indicator>();
        if (string.IsNullOrWhiteSpace(commandLine)) return list;
        var bytes = System.Text.Encoding.UTF8.GetBytes(commandLine);
        var seen = new HashSet<string>();
        foreach (var group in new[] { "lnk", "script" })
            foreach (var h in _rules.Match(bytes, group, bytes.Length))
                if (seen.Add(h.Rule.Id))
                    list.Add(new Indicator(h.Rule.Id, h.Rule.Name, h.Rule.IsIndicator ? h.Rule.Weight : Math.Max(h.Rule.Weight, h.Rule.Confidence / 2),
                        h.Rule.Category, DetectionMethod.Behavioral, "Linha de comando: " + string.Join(", ", h.MatchedStrings)));

        var lower = commandLine.ToLowerInvariant();
        string exe = Path.GetFileName(Core.IO.PathUtil.ExtractExecutable(commandLine) ?? "").ToLowerInvariant();
        if (exe == "rundll32.exe" && (lower.Contains("javascript:") || lower.Contains("vbscript:")))
            list.Add(new("Cmd.Rundll32Script", "rundll32 executando script (técnica de execução sem arquivo)", 50, ThreatCategory.MaliciousScript, DetectionMethod.Behavioral, commandLine));
        if (exe == "mshta.exe" && (lower.Contains("http") || lower.Contains("javascript:") || lower.Contains("vbscript:")))
            list.Add(new("Cmd.MshtaRemote", "mshta executando código remoto/embutido", 45, ThreatCategory.MaliciousScript, DetectionMethod.Behavioral, commandLine));
        if (exe == "regsvr32.exe" && lower.Contains("scrobj.dll"))
            list.Add(new("Cmd.Regsvr32Scriptlet", "regsvr32 carregando scriptlet (Squiblydoo)", 45, ThreatCategory.MaliciousScript, DetectionMethod.Behavioral, commandLine));
        if (exe is "wscript.exe" or "cscript.exe")
        {
            var script = commandLine.Split('"', ' ').FirstOrDefault(t => t.EndsWith(".js", StringComparison.OrdinalIgnoreCase) || t.EndsWith(".vbs", StringComparison.OrdinalIgnoreCase)
                                                                         || t.EndsWith(".jse", StringComparison.OrdinalIgnoreCase) || t.EndsWith(".vbe", StringComparison.OrdinalIgnoreCase));
            if (script != null && Core.IO.PathUtil.IsUserWritableUnusualLocation(script))
                list.Add(new("Cmd.ScriptFromTemp", "Script do Windows Script Host executado de pasta temporária/perfil", 25, ThreatCategory.MaliciousScript, DetectionMethod.Behavioral, script));
        }
        if ((exe is "powershell.exe" or "pwsh.exe") && commandLine.Length > 1000)
            list.Add(new("Cmd.LongPowerShell", "PowerShell com linha de comando muito longa (código embutido)", 20, ThreatCategory.MaliciousScript, DetectionMethod.Behavioral, $"{commandLine.Length} caracteres"));
        return list;
    }

    // ---------------- utilitários ----------------

    private static bool ExecutableLike(AnalysisContext ctx) =>
        ctx.Type.IsExecutable || ctx.Type.IsScript || ctx.Type.IsDocument || ctx.Type.Kind == FileKind.Lnk || ctx.Type.Kind == FileKind.Chm;

    private static FindingSource Source(AnalysisContext ctx) => ctx.DiskPath == null ? FindingSource.ArchiveMember : FindingSource.File;

    private static int Rank(RiskLevel r, int conf) => (int)r * 1000 + conf;

    public static Finding NewFinding(string title, ThreatCategory cat, RiskLevel risk, int conf, FindingKind kind, FindingSource src, string location, string? filePath) =>
        new()
        {
            Title = title, Category = cat, Risk = risk, Confidence = Math.Clamp(conf, 0, 100), Kind = kind, Source = src,
            Location = location, FilePath = filePath
        };

    public static string Recommend(Finding f, bool onDisk)
    {
        if (f.Category == ThreatCategory.TestFile)
            return "Arquivo de teste inofensivo. Remova se não for necessário.";
        return f.Kind switch
        {
            FindingKind.ConfirmedThreat when f.Risk >= RiskLevel.High =>
                onDisk ? "Colocar em quarentena imediatamente e investigar como o arquivo chegou ao computador. Considere trocar senhas usadas neste PC."
                       : "Excluir o compactado que contém a ameaça (ou colocá-lo em quarentena).",
            FindingKind.ConfirmedThreat => "Colocar em quarentena ou remover.",
            FindingKind.PotentiallyUnwanted => "Desinstale o programa se você não o instalou conscientemente.",
            FindingKind.Suspicious when f.Risk >= RiskLevel.High =>
                "Isolar em quarentena e enviar o hash para análise (ex.: VirusTotal). Não execute o arquivo até confirmar sua origem.",
            FindingKind.Suspicious => "Verifique a origem do arquivo. Se não reconhecê-lo, coloque em quarentena.",
            _ => "Nenhuma ação obrigatória; avalie se reconhece o arquivo."
        };
    }

    private static PeSummary Summarize(PeFile pe) => new()
    {
        Machine = pe.MachineName, Is64Bit = pe.Is64, IsDll = pe.IsDll, IsDriver = pe.IsDriver, IsDotNet = pe.IsDotNet,
        Subsystem = pe.SubsystemName, CompileTime = pe.CompileTime,
        Sections = pe.Sections.Select(s => new PeSectionSummary(s.Name, s.VirtualSize, s.RawSize, Math.Round(s.Entropy, 2), s.Flags)).ToList(),
        ImportedDllCount = pe.ImportedDlls.Count, ImportedFunctionCount = pe.ImportedFunctions.Count, OverlaySize = pe.OverlaySize,
        HasTlsCallbacks = pe.TlsCallbackCount > 0, HasEmbeddedSignature = pe.CertificateTableSize > 0
    };
}
