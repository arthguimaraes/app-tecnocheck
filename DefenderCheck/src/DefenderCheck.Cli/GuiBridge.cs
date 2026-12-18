using System.Text;
using System.Text.Json;
using DefenderCheck.Analysis;
using DefenderCheck.Analysis.Amsi;
using DefenderCheck.Core;
using DefenderCheck.Core.Models;
using DefenderCheck.Core.Security;
using DefenderCheck.Core.Storage;
using DefenderCheck.Core.Util;
using DefenderCheck.Quarantine;
using DefenderCheck.Reporting;
using DefenderCheck.Scanning;
using DefenderCheck.SystemInspection;
using DefenderCheck.ThreatIntel.Updates;

namespace DefenderCheck.Cli;

/// <summary>
/// Ponte para interfaces externas (aba "Virus Scanner" do TecnoCheck): "dcheck ui &lt;ação&gt;".
/// Saída: uma linha JSON por evento ({"ev":...}). Sem perguntas no console — a interface que chama já confirmou com o usuário.
/// Durante "ui scan", linhas P / R / C na entrada padrão pausam, retomam e cancelam.
/// </summary>
internal static class GuiBridge
{
    private static readonly object _lock = new();
    private static readonly JsonSerializerOptions _json = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private static void Emit(object o)
    {
        var s = JsonSerializer.Serialize(o, _json);
        lock (_lock) { Console.Out.WriteLine(s); Console.Out.Flush(); }
    }
    private static void Text(string s) => Emit(new { ev = "text", text = s });
    private static int Fail(string m) { Emit(new { ev = "error", message = m }); return 3; }

    public static async Task<int> Run(Args a, DataPaths paths, SecureStore store)
    {
        Console.InputEncoding = Encoding.UTF8;
        DefenderCheck.Analysis.AllowList.Load(AllowFile(paths));
        try
        {
            switch ((a.Pos(0) ?? "").ToLowerInvariant())
            {
                case "info": return Info(paths);
                case "scan": return await Scan(a, paths, store);
                case "analyze": return Analyze(a.Pos(1), paths);
                case "report": return OpenReport(a.Pos(1), paths, store);
                case "export": return Export(a, paths, store);
                case "history": return History(paths, store);
                case "qlist": return QList(paths, store);
                case "qcheck": return QCheck(a.Pos(1), paths, store);
                case "qadd": return QAdd(a, paths, store);
                case "qrestore": return QRestore(a.Pos(1), paths, store);
                case "qdelete": return QDelete(a.Pos(1), paths, store);
                case "db": return DbStatus(paths);
                case "dbupdate": return await DbUpdate(paths, !a.Has("sem-vt"));
                case "setkey": return SetKey(paths);
                case "vtsetkey": return VtSetKey(paths);
                case "vtcols": return await VtCols(a, paths);
                case "vtupdate": return await VtUpdate(paths, true);
                case "localadd": return LocalAdd(paths);
                case "keyset": return KeySet(a.Pos(1), paths);
                case "allow": return Allow(a, paths, store);
                case "refs": { var f = a.Pos(1); if (f == null) return Fail("Informe o arquivo."); Emit(new { ev = "refs", items = Leftovers.Find(f).Select(r => new { r.Kind, r.Where, r.Name, r.Command }) }); return 0; }
                case "refclean":
                {
                    var f = a.Pos(1); if (f == null) return Fail("Informe o arquivo.");
                    var (ok, erros) = Leftovers.Clean(f, paths);
                    Emit(new { ev = "ok", message = ok == 0 && erros.Count == 0 ? "Nada a limpar." : $"{ok} sobra(s) desativada(s)/removida(s)" + (erros.Count > 0 ? $"; {erros.Count} não puderam ser limpas" : "") + ".", errors = erros });
                    return 0;
                }
                case "vtlookup":
                {
                    var sha = (a.Pos(1) ?? "").Trim().ToLowerInvariant();
                    if (sha.Length != 64 || !sha.All(Uri.IsHexDigit)) return Fail("SHA-256 inválido.");
                    var key = VtKey.Load(paths);
                    if (key == null) return Fail("Salve a chave do VirusTotal na aba Banco para consultar arquivos.");
                    Emit(await VtLookup.Lookup(key, sha, CancellationToken.None));
                    return 0;
                }
                case "yaraupdate": { int n = await YaraRulesUpdater.UpdateAsync(paths, s => Emit(new { ev = "line", text = s }), CancellationToken.None); Emit(new { ev = "ok", message = $"{n:N0} regras YARA prontas." }); return 0; }
                case "system": return SystemInfo();
                case "stress": return Stress.Run(Emit, a.Pos(1), a.Pos(2));
                case "gpulist": Emit(new { ev = "gpulist", items = GpuStress.Listar().Select(p => new { index = p.Indice, name = p.Nome, vramMB = p.VramMB, integrated = p.Integrada }) }); return 0;
                default: return Fail("Ação desconhecida.");
            }
        }
        catch (Exception ex) { return Fail(ex.Message); }
    }

    // ------------------------------------------------------------ info

    private static int Info(DataPaths paths)
    {
        using var db = new DatabaseManager(paths).OpenOrInitialize();
        Emit(new
        {
            ev = "info", version = EngineInfo.Version, elevated = Privileges.IsElevated, db = db.Info.Version.ToString(),
            updated = $"{db.Info.UpdatedAt:dd/MM/yyyy HH:mm}", hashes = db.HashCount, rules = db.Rules.Count,
            key = AbuseKey.Load(paths) != null, vtKey = VtKey.Load(paths) != null, vtCols = VtKey.LoadCollections(paths),
            malshareKey = NamedKey.Load(paths, "malshare") != null, otxKey = NamedKey.Load(paths, "otx") != null
        });
        return 0;
    }

    // ------------------------------------------------------------ verificação

    private static async Task<int> Scan(Args a, DataPaths paths, SecureStore store)
    {
        var kind = (a.Pos(1) ?? "quick").ToLowerInvariant();
        var o = new ScanOptions
        {
            Type = kind == "full" ? ScanType.Full : kind == "custom" ? ScanType.Custom : ScanType.Quick,
            IncludeRemovableDrives = a.Has("removable")
        };
        if (o.Type == ScanType.Custom)
        {
            o.Targets = a.Positional.Skip(2).ToList();
            o.InspectProcesses = o.InspectStartup = o.InspectNetwork = o.InspectRootkit = false;
            if (o.Targets.Count == 0) return Fail("Adicione ao menos uma pasta ou arquivo.");
        }

        // a preparacao (banco, regras YARA) usava todos os nucleos em prioridade normal e travava a tela do app
        static void Baixa() { try { System.Diagnostics.Process.GetCurrentProcess().PriorityClass = System.Diagnostics.ProcessPriorityClass.BelowNormal; } catch { } }
        Baixa();
        using var db = new DatabaseManager(paths).OpenOrInitialize();
        var engine = new ScanEngine(db, paths, store, Array.Empty<Core.Abstractions.IReputationProvider>());
        using var control = new ScanControl();

        // comandos da interface pela entrada padrão; se ela fechar (TecnoCheck encerrado), cancela
        // thread dedicada: com Task.Run o leitor podia nunca rodar (pool ocupado pelos trabalhadores da verificação)
        new Thread(() =>
        {
            try
            {
                string? line;
                while ((line = Console.In.ReadLine()) != null)
                {
                    switch (line.Trim().ToUpperInvariant())
                    {
                        case "P": control.Pause(); break;
                        case "R": control.Resume(); break;
                        case "C": control.Cancel(); return;
                    }
                }
                control.Cancel();
            }
            catch { }
        }) { IsBackground = true, Name = "ui-stdin" }.Start();

        var last = DateTime.MinValue;
        var progress = new Progress<ScanProgress>(p =>
        {
            var now = DateTime.UtcNow;
            if ((now - last).TotalMilliseconds < 300) return;
            last = now;
            var sb = new StringBuilder();
            sb.Append(p.Paused ? "PAUSADO — " : "").Append(p.Phase).Append($" | {p.FilesExamined:N0} arquivos");
            if (p.Percent is { } x) sb.Append($" ({x:F0}%)");
            if (p.Remaining is { } rem) sb.Append($" | faltam ~{ReportExporter.Duration(rem)}");
            sb.Append($" | {p.Findings} ocorrência(s) | {ReportExporter.Duration(p.Elapsed)}");
            Emit(new { ev = "progress", pct = p.Percent, status = sb.ToString(), current = p.CurrentItem ?? "", paused = p.Paused, findings = p.Findings,
                phase = p.Phase, files = p.FilesExamined, done = p.FilesDone, total = p.FilesTotal, bytes = p.BytesExamined, elapsed = Math.Round(p.Elapsed.TotalSeconds, 1), remaining = p.Remaining is { } rr ? Math.Round(rr.TotalSeconds) : (double?)null });
        });

        Emit(new { ev = "progress", pct = (double?)0, status = "Preparando as regras YARA", current = "", paused = false, findings = 0 });
        bool yara = DefenderCheck.Analysis.Yara.YaraEngine.Load(YaraRulesUpdater.RulesFile(paths));
        var report = await engine.RunAsync(o, control, progress);
        if (!yara && DefenderCheck.Analysis.Yara.YaraEngine.LoadError is { } ye) report.Limitations.Add("Regras YARA não usadas: " + ye + ".");
        Baixa();
        Emit(new { ev = "progress", pct = (double?)100, status = "Finalizando o relatório", current = "", paused = false, findings = report.Findings.Count, final = true });
        // ocorrencias fracas de arquivos que a CIRCL/NSRL conhece como legitimos viram informativas
        int legit = await KnownGood.ApplyAsync(report, null, CancellationToken.None);
        if (legit > 0) report.Limitations.Add($"{legit} ocorrência(s) rebaixada(s) para informativa: arquivo legítimo conhecido na base CIRCL hashlookup / NSRL.");
        new ReportStore(paths, store).Save(report);
        EmitReport(report, true);
        return 0;
    }

    private static void EmitReport(ScanReport r, bool intact)
    {
        var c = r.Counters;
        int i = 0;
        // relatorios antigos podem ter acusado arquivos do proprio DefenderCheck: nao mostrar
        r.Findings.RemoveAll(f => f.FilePath != null && DefenderCheck.Analysis.SelfFiles.IsOwnPath(f.FilePath) || DefenderCheck.Analysis.AllowList.Contains(f.Sha256));
        var findings = r.Findings.OrderByDescending(f => f.Risk).ThenByDescending(f => f.Confidence).Select(f => new
        {
            idx = r.Findings.IndexOf(f), n = ++i, risk = f.Risk.ToString(), riskPt = f.Risk.ToPt(), kind = f.Kind.ToPt(), title = f.Title,
            conf = f.Confidence, loc = f.Location, file = f.FilePath, details = Describe(f),
            kindId = f.Kind.ToString(), category = f.Category.ToPt(), family = f.FamilyName, sha256 = f.Sha256 ?? f.File?.Sha256,
            source = f.Source.ToString(), action = f.RecommendedAction, detected = f.DetectedAt.ToString("dd/MM/yyyy HH:mm:ss"),
            evidence = f.Evidence.Select(e => new { method = e.Method.ToString(), desc = e.Description, detail = e.Detail, weight = e.Weight }).ToList(),
            props = f.Properties,
            fi = f.File == null ? null : new
            {
                size = f.File.Size, ext = f.File.Extension, realType = f.File.RealType, mismatch = f.File.ExtensionMismatch,
                created = f.File.Created?.ToString("dd/MM/yyyy HH:mm"), modified = f.File.Modified?.ToString("dd/MM/yyyy HH:mm"),
                attrs = f.File.Attributes, entropy = f.File.Entropy, container = f.File.ContainerPath,
                sig = f.File.Signature == null ? null : f.File.Signature.Status.ToPt(), signer = f.File.Signature?.Signer,
                company = f.File.CompanyName, product = f.File.ProductName, desc = f.File.FileDescription, origName = f.File.OriginalFileName,
                version = f.File.FileVersion, arch = f.File.Pe == null ? null : (f.File.Pe.Is64Bit ? "64 bits" : "32 bits") + (f.File.Pe.IsDll ? " · DLL" : f.File.Pe.IsDriver ? " · driver" : "") + (f.File.Pe.IsDotNet ? " · .NET" : ""),
                compiled = f.File.Pe?.CompileTime?.ToString("dd/MM/yyyy HH:mm"), partial = f.File.PartialReason
            }
        }).ToList();
        var checks = r.Checks.Where(k => k.Status != CheckStatus.Passed).Select(k => new { status = k.Status.ToPt(), name = k.Module + " / " + k.Check, detail = k.Detail }).ToList();
        Emit(new
        {
            ev = "report", id = r.Id, intact, cancelled = r.Cancelled,
            summary = $"{(r.Cancelled ? "Cancelada" : "Concluída")} em {ReportExporter.Duration(r.Duration)} | {c.FilesExamined:N0} examinados | {c.FilesNotExamined:N0} não examinados | confirmadas {c.ConfirmedThreats} | suspeitas {c.Suspicious} | PUP {c.PotentiallyUnwanted}",
            verdict = r.Verdict, level = c.ConfirmedThreats > 0 ? "danger" : c.Suspicious > 0 ? "warn" : "ok",
            findings, checks, limitations = r.Limitations,
            counters = new { examined = c.FilesExamined, notExamined = c.FilesNotExamined, confirmed = c.ConfirmedThreats, suspicious = c.Suspicious, pup = c.PotentiallyUnwanted, duration = ReportExporter.Duration(r.Duration) }
        });
    }

    private static string Describe(Finding f)
    {
        var sb = new StringBuilder();
        sb.AppendLine(f.Title);
        sb.AppendLine($"Risco: {f.Risk.ToPt()}   Classificação: {f.Kind.ToPt()}   Categoria: {f.Category.ToPt()}   Confiança: {f.Confidence}%");
        sb.AppendLine($"Local: {f.Location}");
        if (f.Sha256 != null) sb.AppendLine($"SHA-256: {f.Sha256}");
        if (f.File is { } d)
        {
            sb.AppendLine($"Tipo real: {d.RealType}   Tamanho: {d.Size:N0} bytes   Assinatura: {d.Signature?.Status.ToPt() ?? "?"} {d.Signature?.Signer}");
            if (d.CompanyName != null || d.ProductName != null) sb.AppendLine($"Fabricante/produto: {d.CompanyName} | {d.ProductName}");
        }
        sb.AppendLine().AppendLine("POR QUE FOI SINALIZADO (evidências):");
        foreach (var e in f.Evidence)
            sb.AppendLine($" • {e.Description}{(e.Weight > 0 ? $"  [peso {e.Weight}]" : "")}{(e.Detail != null ? "\r\n     " + e.Detail : "")}");
        sb.AppendLine().AppendLine("O QUE FAZER: " + f.RecommendedAction);
        return sb.ToString();
    }

    // ------------------------------------------------------------ relatórios

    private static ScanReport? Load(string? id, DataPaths paths, SecureStore store, out bool intact)
    {
        var rs = new ReportStore(paths, store);
        intact = true;
        return id == null || id == "latest" ? rs.Latest(out intact) : rs.Load(id, out intact);
    }

    private static int OpenReport(string? id, DataPaths paths, SecureStore store)
    {
        var r = Load(id, paths, store, out var intact);
        if (r == null) return Fail("Relatório não encontrado.");
        EmitReport(r, intact);
        return 0;
    }

    private static int Export(Args a, DataPaths paths, SecureStore store)
    {
        var r = Load(a.Pos(1), paths, store, out _);
        if (r == null) return Fail("Relatório não encontrado.");
        var fmt = Enum.TryParse<ExportFormat>(a.Pos(2) ?? "html", true, out var ef) ? ef : ExportFormat.Html;
        var file = a.Pos(3);
        if (string.IsNullOrWhiteSpace(file)) return Fail("Informe o arquivo de saída.");
        ReportExporter.ExportToFile(r, fmt, file);
        Emit(new { ev = "ok", message = "Relatório salvo em " + file, path = file });
        return 0;
    }

    private static int History(DataPaths paths, SecureStore store)
    {
        var list = new ReportStore(paths, store).List().Select(s => new
        {
            id = s.Id, date = s.StartedAt.ToString("dd/MM/yyyy HH:mm"), type = ReportExporter.TypeName(s.Type) + (s.Cancelled ? " (cancelada)" : ""),
            duration = ReportExporter.Duration(s.Duration), examined = s.FilesExamined.ToString("N0"), confirmed = s.ConfirmedThreats, suspicious = s.Suspicious
        }).ToList();
        Emit(new { ev = "history", items = list });
        return 0;
    }

    // ------------------------------------------------------------ análise de arquivo

    private static int Analyze(string? file, DataPaths paths)
    {
        if (string.IsNullOrWhiteSpace(file)) return Fail("Informe o arquivo.");
        file = Path.GetFullPath(file);
        using var db = new DatabaseManager(paths).OpenOrInitialize();
        using var amsi = new AmsiScanner();
        DefenderCheck.Analysis.Yara.YaraEngine.Load(YaraRulesUpdater.RulesFile(paths));
        var r = new FileAnalyzer(db, new ScanOptions { Type = ScanType.SingleFile, Amsi = AmsiPolicy.All }, amsi).AnalyzeFile(file);
        EmitAnalysis(r, file);
        var sb = new StringBuilder();
        sb.AppendLine("Arquivo: " + r.Path).AppendLine();
        if (!r.Examined) { Text(sb.AppendLine("NÃO EXAMINADO: " + r.NotExaminedReason).ToString()); return 0; }
        var d = r.Details!;
        sb.AppendLine($"Tipo real:      {d.RealType} (extensão {d.Extension})");
        sb.AppendLine($"Tamanho:        {d.Size:N0} bytes   entropia {d.Entropy}");
        sb.AppendLine($"SHA-256:        {d.Sha256}");
        sb.AppendLine($"Criado/modif.:  {d.Created:dd/MM/yyyy HH:mm} / {d.Modified:dd/MM/yyyy HH:mm}");
        sb.AppendLine($"Assinatura:     {d.Signature?.Status.ToPt() ?? "não verificada"} {d.Signature?.Signer}");
        if (d.CompanyName != null || d.ProductName != null) sb.AppendLine($"Versão:         {d.CompanyName} | {d.ProductName} | {d.FileDescription} | {d.FileVersion}");
        if (d.Pe is { } pe)
        {
            sb.AppendLine($"Executável:     {pe.Machine} {(pe.IsDll ? "DLL" : pe.IsDriver ? "Driver" : "EXE")} {(pe.IsDotNet ? ".NET" : "")} compilado {pe.CompileTime:dd/MM/yyyy}");
            foreach (var s in pe.Sections) sb.AppendLine($"                seção {s.Name,-10} {s.Flags} entropia {s.Entropy:F2}");
        }
        if (d.PartiallyExamined) sb.AppendLine("Parcial:        " + d.PartialReason);
        sb.AppendLine().AppendLine($"Escore heurístico: {r.HeuristicScore}/100");
        foreach (var i in r.Indicators.OrderByDescending(i => i.Weight)) sb.AppendLine($"   [{i.Weight,2}] {i.Description}{(i.Detail != null ? " — " + i.Detail : "")}");
        foreach (var n in r.InnerNotExamined) sb.AppendLine("   Não examinado: " + n.Path + " — " + n.Reason);
        sb.AppendLine();
        if (r.Findings.Count == 0)
            sb.AppendLine(r.Partial ? "RESULTADO: nenhuma ameaça na parte examinada (análise parcial)."
                : "RESULTADO: nenhuma ameaça identificada. (Arquivo desconhecido não significa infectado, nem garantia de segurança.)");
        else foreach (var f in r.Findings) sb.AppendLine("=== OCORRÊNCIA ===").AppendLine(Describe(f));
        Text(sb.ToString());
        return 0;
    }

    /// <summary>Resultado da analise de um arquivo em campos (a aba "Analisar arquivo" monta a tela com isso).</summary>
    private static void EmitAnalysis(FileAnalysisResult r, string file)
    {
        var d = r.Details;
        var worst = r.Findings.OrderByDescending(f => f.Risk).ThenByDescending(f => f.Confidence).FirstOrDefault();
        string level = !r.Examined ? "na" : r.Findings.Any(f => f.Kind == FindingKind.ConfirmedThreat) ? "danger"
                     : r.Findings.Any(f => f.Kind is FindingKind.Suspicious or FindingKind.PotentiallyUnwanted && f.Risk >= RiskLevel.Medium) ? "warn"
                     : r.Findings.Count > 0 ? "info" : r.Partial ? "partial" : "ok";
        string verdict = level switch
        {
            "na" => "Não foi possível examinar o arquivo",
            "danger" => "Ameaça identificada",
            "warn" => "Arquivo suspeito",
            "info" => "Sem ameaça, com observações",
            "partial" => "Nenhuma ameaça na parte examinada",
            _ => "Nenhuma ameaça identificada"
        };
        string sub = level switch
        {
            "na" => r.NotExaminedReason ?? "",
            "danger" => $"{worst!.Title} · risco {worst.Risk.ToPt().ToLowerInvariant()} · confiança {worst.Confidence}%",
            "warn" => $"{worst!.Title} · confiança {worst.Confidence}%. Confira a origem antes de usar.",
            "info" => "Foram encontrados indícios fracos, que sozinhos não indicam ameaça.",
            "partial" => "Parte do arquivo não pôde ser examinada: " + (d?.PartialReason ?? "limite de tamanho"),
            _ => "Desconhecido não significa infectado, e nenhuma análise é garantia absoluta de segurança."
        };
        var sig = d?.Signature;
        var pe = d?.Pe;
        Emit(new
        {
            ev = "analysis", path = file, name = Path.GetFileName(file), dir = Path.GetDirectoryName(file),
            examined = r.Examined, partial = r.Partial, score = r.HeuristicScore, level, verdict, sub,
            file = d == null ? null : new
            {
                realType = d.RealType, ext = d.Extension, mismatch = d.ExtensionMismatch, size = d.Size, sha256 = d.Sha256, entropy = d.Entropy,
                created = d.Created?.ToString("dd/MM/yyyy HH:mm"), modified = d.Modified?.ToString("dd/MM/yyyy HH:mm"), attrs = d.Attributes,
                partial = d.PartialReason
            },
            sig = sig == null ? null : new
            {
                status = sig.Status.ToPt(), ok = sig.Status == SignatureStatus.Valid, bad = sig.Status is SignatureStatus.HashMismatch or SignatureStatus.Revoked or SignatureStatus.ExplicitlyDistrusted,
                signer = sig.Signer, issuer = sig.Issuer, thumb = sig.Thumbprint, notAfter = sig.NotAfter?.ToString("dd/MM/yyyy"), catalog = sig.IsCatalogSigned, microsoft = sig.IsMicrosoft
            },
            ver = d == null || (d.CompanyName ?? d.ProductName ?? d.FileDescription ?? d.OriginalFileName ?? d.FileVersion) == null ? null : new
            {
                company = d.CompanyName, product = d.ProductName, desc = d.FileDescription, origName = d.OriginalFileName, version = d.FileVersion
            },
            pe = pe == null ? null : new
            {
                machine = pe.Machine, bits = pe.Is64Bit ? "64 bits" : "32 bits", kind = pe.IsDriver ? "Driver" : pe.IsDll ? "Biblioteca (DLL)" : "Programa (EXE)",
                dotnet = pe.IsDotNet, subsystem = pe.Subsystem, compiled = pe.CompileTime?.ToString("dd/MM/yyyy HH:mm"),
                dlls = pe.ImportedDllCount, funcs = pe.ImportedFunctionCount, overlay = pe.OverlaySize, tls = pe.HasTlsCallbacks,
                sections = pe.Sections.Select(s => new { name = s.Name, vsize = s.VirtualSize, rsize = s.RawSize, entropy = Math.Round(s.Entropy, 2), flags = s.Flags })
            },
            indicators = r.Indicators.OrderByDescending(i => i.Weight).Select(i => new { weight = i.Weight, desc = i.Description, detail = i.Detail, category = i.Category.ToPt(), method = i.Method.ToString() }),
            notExamined = r.InnerNotExamined.Select(n => new { path = n.Path, reason = n.Reason }),
            findings = r.Findings.OrderByDescending(f => f.Risk).ThenByDescending(f => f.Confidence).Select(f => new
            {
                risk = f.Risk.ToString(), riskPt = f.Risk.ToPt(), kind = f.Kind.ToPt(), kindId = f.Kind.ToString(), title = f.Title, conf = f.Confidence,
                category = f.Category.ToPt(), family = f.FamilyName, action = f.RecommendedAction, loc = f.Location,
                evidence = f.Evidence.Select(e => new { method = e.Method.ToString(), desc = e.Description, detail = e.Detail, weight = e.Weight })
            })
        });
    }

    // ------------------------------------------------------------ quarentena

    private static int QList(DataPaths paths, SecureStore store)
    {
        var q = new QuarantineStore(paths, store);
        var items = q.List().Select(i => new
        {
            id = i.Id, shortId = i.Id[..12], date = i.QuarantinedAt.ToString("dd/MM/yyyy HH:mm"), threat = i.ThreatTitle ?? "(manual)",
            path = i.OriginalPath, size = i.Size.ToString("N0")
        }).ToList();
        Emit(new { ev = "qlist", intact = q.IndexIntact, items });
        return 0;
    }

    private static int QCheck(string? file, DataPaths paths, SecureStore store)
    {
        if (string.IsNullOrWhiteSpace(file) || !File.Exists(file)) return Fail("Arquivo não encontrado no disco.");
        var (allowed, extra, reason) = new QuarantineStore(paths, store).CanQuarantine(file);
        Emit(new { ev = "qcheck", allowed, extra, reason });
        return 0;
    }

    /// <summary>qadd &lt;arquivo&gt; [--report id --finding n]: isola (a interface já confirmou).</summary>
    private static int QAdd(Args a, DataPaths paths, SecureStore store)
    {
        var file = a.Pos(1);
        if (string.IsNullOrWhiteSpace(file) || !File.Exists(file)) return Fail("Arquivo não encontrado no disco.");
        var q = new QuarantineStore(paths, store);
        var (allowed, _, reason) = q.CanQuarantine(file);
        if (!allowed) return Fail(reason);
        Finding? f = null;
        if (a.Get("report") is { } rid && int.TryParse(a.Get("finding"), out var idx))
        {
            var r = Load(rid, paths, store, out _);
            if (r != null && idx >= 0 && idx < r.Findings.Count) f = r.Findings[idx];
        }
        var item = f != null ? q.Quarantine(file, f) : q.Quarantine(file);
        Emit(new { ev = "ok", message = $"Arquivo isolado na quarentena (id {item.Id[..12]})." });
        return 0;
    }

    private static int QRestore(string? id, DataPaths paths, SecureStore store)
    {
        if (id == null) return Fail("Informe o id.");
        var to = new QuarantineStore(paths, store).Restore(id);
        Emit(new { ev = "ok", message = "Restaurado em: " + to });
        return 0;
    }

    private static int QDelete(string? id, DataPaths paths, SecureStore store)
    {
        if (id == null) return Fail("Informe o id.");
        new QuarantineStore(paths, store).DeletePermanently(id, confirmed: true);
        Emit(new { ev = "ok", message = "Item excluído permanentemente." });
        return 0;
    }

    // ------------------------------------------------------------ banco

    private static string DbText(DataPaths paths)
    {
        using var db = new DatabaseManager(paths).OpenOrInitialize();
        var sb = new StringBuilder();
        sb.AppendLine($"Versão do banco:   {db.Info.Version}");
        sb.AppendLine($"Atualizado em:     {db.Info.UpdatedAt:dd/MM/yyyy HH:mm} ({db.Info.LastSource})");
        sb.AppendLine($"Hashes de malware: {db.HashCount:N0}");
        sb.AppendLine($"Domínios / IPs:    {db.DomainCount:N0} / {db.IpCount:N0}");
        sb.AppendLine($"Regras:            {db.Rules.Count} próprias + {YaraRulesUpdater.CountRules(paths):N0} YARA (signature-base)");
        sb.AppendLine($"Chave abuse.ch:    {(AbuseKey.Load(paths) != null ? "configurada" : "não configurada")}");
        sb.AppendLine($"Chave VirusTotal:  {(VtKey.Load(paths) != null ? "configurada" : "não configurada")}");
        sb.AppendLine($"Chave MalShare:    {(NamedKey.Load(paths, "malshare") != null ? "configurada" : "não configurada")}");
        sb.AppendLine($"Chave OTX:         {(NamedKey.Load(paths, "otx") != null ? "configurada" : "não configurada")}");
        var cols = VtKey.LoadCollections(paths);
        sb.AppendLine($"Coleções VT:       {(cols.Count == 0 ? "nenhuma" : string.Join(", ", cols))}");
        foreach (var w in db.LoadWarnings) sb.AppendLine("AVISO: " + w);
        return sb.ToString();
    }

    private static int DbStatus(DataPaths paths) { Text(DbText(paths)); return 0; }

    private static async Task<int> DbUpdate(DataPaths paths, bool comVt = true)
    {
        var key = Environment.GetEnvironmentVariable("DEFENDERCHECK_ABUSECH_KEY") ?? AbuseKey.Load(paths);
        if (key == null) Emit(new { ev = "line", text = "Sem chave do abuse.ch: só a lista de IPs do Feodo Tracker será baixada." });
        var mgr = new DatabaseManager(paths);
        FeedData data;
        var current = mgr.OpenOrInitialize();
        try
        {
            var imp = new FeedImporter(fam => current.GetFamily(fam)?.Category ?? ThreatCategory.GenericMalware, key);
            data = await imp.DownloadAsync(FeedImporter.KnownFeeds.Select(f => f.Id), new Progress<string>(s => Emit(new { ev = "line", text = s })), CancellationToken.None);
        }
        finally { current.Dispose(); }
        foreach (var (nome, fonte) in new[] { ("malshare", "MalShare"), ("otx", "AlienVault OTX") })
        {
            var k = NamedKey.Load(paths, nome);
            if (k == null) continue;
            Emit(new { ev = "line", text = $"Baixando {fonte}..." });
            try
            {
                int c = nome == "malshare"
                    ? await ExtraFeeds.MalShare(k, data, s => Emit(new { ev = "line", text = s }), CancellationToken.None)
                    : await ExtraFeeds.Otx(k, paths, data, s => Emit(new { ev = "line", text = s }), CancellationToken.None);
                if (c > 0) data.Sources.Add(nome);
            }
            catch (Exception ex) { data.Errors.Add($"{nome}: {ex.Message.Replace(k, "***")}"); }
        }
        try { await YaraRulesUpdater.UpdateAsync(paths, s => Emit(new { ev = "line", text = s }), CancellationToken.None); }
        catch (Exception ex) { data.Errors.Add("yara: " + ex.Message); }
        int nLocal = LocalList.AddTo(paths, data);
        if (nLocal > 0) Emit(new { ev = "line", text = $"  lista local: {nLocal:N0} indicadores" });
        foreach (var e in data.Errors) Emit(new { ev = "line", text = "AVISO: " + e });
        if (data.Sources.Count > 0)
        {
            var rec = mgr.ApplyFeedData(data);
            Emit(new { ev = "line", text = $"Banco atualizado para a versão {rec.ToVersion}: +{rec.HashesAdded:N0} hashes, +{rec.DomainsAdded:N0} domínios, +{rec.IpsAdded:N0} IPs." });
        }
        else Emit(new { ev = "line", text = "Nenhuma fonte do abuse.ch pôde ser importada." });
        ExportBundle(paths);
        if (comVt && VtKey.Load(paths) != null && VtKey.LoadCollections(paths).Count > 0) return await VtUpdate(paths, true);
        Text(DbText(paths));
        return 0;
    }

    /// <summary>ui keyset malshare|otx: chave pela entrada padrão (vazia = remover).</summary>
    private static int KeySet(string? nome, DataPaths paths)
    {
        nome = (nome ?? "").ToLowerInvariant();
        if (nome is not ("malshare" or "otx")) return Fail("Fonte desconhecida.");
        var key = (Console.In.ReadLine() ?? "").Replace("\uFEFF", "").Trim();
        var rot = nome == "otx" ? "AlienVault OTX" : "MalShare";
        if (key.Length == 0) { NamedKey.Delete(paths, nome); Emit(new { ev = "ok", message = $"Chave do {rot} removida." }); return 0; }
        if (!NamedKey.Valid(key)) return Fail($"Chave do {rot} com formato inválido.");
        NamedKey.Save(paths, nome, key);
        Emit(new { ev = "ok", message = $"Chave do {rot} salva (cifrada só para este usuário do Windows)." });
        return 0;
    }

    /// <summary>Leva o banco atualizado junto com o app (seed\banco). Pasta sem permissão de escrita (servidor só-leitura) = ignora.</summary>
    private static void ExportBundle(DataPaths paths)
    {
        try
        {
            new DatabaseManager(paths).ExportBundle(new[] { YaraRulesUpdater.RulesFile(paths) });
            Emit(new { ev = "line", text = "Banco copiado para a pasta do app (seed\\banco): cópias novas do TecnoCheck já saem com ele." });
        }
        catch (Exception ex) { Emit(new { ev = "line", text = "AVISO: não foi possível copiar o banco para a pasta do app: " + ex.Message }); }
    }

    // ------------------------------------------------------------ arquivos confiáveis

    private static string AllowFile(DataPaths p) => Path.Combine(p.Root, "permitidos.txt");

    /// <summary>ui allow list | allow add SHA CAMINHO [nota] | allow remove SHA</summary>
    private static int Allow(Args a, DataPaths paths, SecureStore store)
    {
        var f = AllowFile(paths);
        var sub = (a.Pos(1) ?? "list").ToLowerInvariant();
        if (sub is "add" or "remove")
        {
            var sha = (a.Pos(2) ?? "").Trim().ToLowerInvariant();
            if (sha.Length != 64 || !sha.All(Uri.IsHexDigit)) return Fail("SHA-256 inválido.");
            var linhas = DefenderCheck.Analysis.AllowList.Entries(f).Where(e => !e[0].Trim().Equals(sha, StringComparison.OrdinalIgnoreCase)).Select(e => string.Join("\t", e)).ToList();
            if (sub == "add")
            {
                var caminho = (a.Pos(3) ?? "").Replace("\t", " ");
                var nota = (a.Pos(4) ?? "").Replace("\t", " ");
                linhas.Add($"{sha}\t{caminho}\t{DateTime.Now:dd/MM/yyyy HH:mm}\t{nota}");
            }
            Directory.CreateDirectory(paths.Root);
            File.WriteAllLines(f, linhas);
            // o arquivo confiável entrou no cache como limpo: sem isto continuaria pulado depois de sair da lista
            if (sub == "remove") new ScanCache(paths, store, EngineInfo.Version, "").Clear();
            Emit(new { ev = "ok", message = sub == "add" ? "Arquivo marcado como confiável: não aparece mais nas verificações (enquanto não for modificado)." : "Arquivo removido da lista de confiáveis." });
        }
        Emit(new { ev = "allow", items = DefenderCheck.Analysis.AllowList.Entries(f).Select(e => new { sha = e[0].Trim(), path = e.ElementAtOrDefault(1) ?? "", date = e.ElementAtOrDefault(2) ?? "", note = e.ElementAtOrDefault(3) ?? "" }) });
        return 0;
    }

    // ------------------------------------------------------------ lista local (hashes/dominios/IPs avulsos)

    /// <summary>ui localadd: le da entrada padrao linhas "valor;nome" (SHA-256, dominio ou IP), grava na lista local e aplica no banco.</summary>
    private static int LocalAdd(DataPaths paths)
    {
        var novas = new List<string>();
        string? l;
        while ((l = Console.In.ReadLine()) != null) { l = l.Replace("\uFEFF", "").Trim(); if (l.Length > 0) novas.Add(l); }
        var tmp = new FeedData();
        int ok = LocalList.Parse(novas, tmp);
        if (ok == 0) return Fail("Nenhum indicador válido. Use uma linha por item: SHA-256, domínio ou IP, opcionalmente seguido de ;nome.");
        File.AppendAllLines(LocalList.FilePath(paths), novas);
        tmp.Sources.Add("local");
        var rec = new DatabaseManager(paths).ApplyFeedData(tmp);
        Emit(new { ev = "ok", message = $"{ok} indicador(es) adicionados à lista local (banco {rec.ToVersion})." });
        return 0;
    }

    // ------------------------------------------------------------ VirusTotal

    private static int VtSetKey(DataPaths paths)
    {
        var key = (Console.In.ReadLine() ?? "").Replace("\uFEFF", "").Trim();
        if (key.Length == 0) { VtKey.Delete(paths); Emit(new { ev = "ok", message = "Chave do VirusTotal removida." }); return 0; }
        if (!VtCollectionImporter.ValidKey(key)) return Fail("Chave do VirusTotal com formato inválido.");
        VtKey.Save(paths, key);
        Emit(new { ev = "ok", message = "Chave do VirusTotal salva (cifrada só para este usuário do Windows)." });
        return 0;
    }

    /// <summary>"vtcols" lista; "vtcols set" lê os IDs da entrada padrão (separados por espaço, vírgula ou linha).</summary>
    private static async Task<int> VtCols(Args a, DataPaths paths)
    {
        if ((a.Pos(1) ?? "").Equals("set", StringComparison.OrdinalIgnoreCase))
        {
            var txt = (Console.In.ReadLine() ?? "").Replace("\uFEFF", "");
            var tokens = txt.Split(new[] { ' ', ',', ';', '\t' }, StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).ToList();
            var ids = new List<string>();
            foreach (var s in tokens)
            {
                // link de usuário (…/gui/user/NOME/collections): importa a lista de coleções dele, sem as de Android/macOS/Linux
                if (s.Contains("/user/", StringComparison.OrdinalIgnoreCase))
                {
                    var user = s[(s.IndexOf("/user/", StringComparison.OrdinalIgnoreCase) + 6)..].Split('/', '?', '#')[0];
                    var key = VtKey.Load(paths);
                    if (key == null) return Fail("Salve a chave do VirusTotal antes de importar as coleções de um usuário.");
                    Emit(new { ev = "line", text = $"Listando as coleções de {user}…" });
                    var lista = await new VtCollectionImporter(key) { Spacing = TimeSpan.FromSeconds(15.5) }.ListUserCollections(user, new Progress<string>(m => Emit(new { ev = "line", text = m })), CancellationToken.None);
                    try { File.AppendAllLines(Path.Combine(paths.Root, "vt-nomes.txt"), lista.Select(x => x.id + "\t" + x.name)); } catch { }
                    var uteis = lista.Where(x => !VtCollectionImporter.IsNonWindows(x.name)).Select(x => x.id).ToList();
                    Emit(new { ev = "line", text = $"{user}: {lista.Count} coleções, {uteis.Count} relevantes para Windows." });
                    ids.AddRange(uteis);
                }
                else ids.Add(s.Contains("/collection/") ? s[(s.IndexOf("/collection/") + 12)..].Split('/', '?')[0] : s);
            }
            if ((a.Pos(2) ?? "") == "add") ids.InsertRange(0, VtKey.LoadCollections(paths));
            ids = ids.Distinct().ToList();
            var bad = ids.Where(i => !VtCollectionImporter.ValidId(i)).ToList();
            if (bad.Count > 0) return Fail("ID inválido: " + string.Join(", ", bad));
            VtKey.SaveCollections(paths, ids);
            Emit(new { ev = "ok", message = ids.Count == 0 ? "Lista de coleções apagada." : $"{ids.Count} coleção(ões) salva(s)." });
        }
        Emit(new { ev = "vtcols", items = VtKey.LoadCollections(paths) });
        return 0;
    }

    private static async Task<int> VtUpdate(DataPaths paths, bool mostrarBanco)
    {
        var key = VtKey.Load(paths);
        if (key == null) return Fail("Configure a chave do VirusTotal primeiro.");
        var ids = VtKey.LoadCollections(paths);
        if (ids.Count == 0) return Fail("Informe ao menos um ID de coleção do VirusTotal.");
        // lista grande (ex.: todas as coleções de um usuário): rodízio com cota por atualização,
        // sem tentar o download em lote (plano pago) e só as páginas mais recentes de cada coleção
        bool rodizio = ids.Count > 12;
        var nomesF = Path.Combine(paths.Root, "vt-nomes.txt");
        var nomes = new Dictionary<string, string>();
        try { if (File.Exists(nomesF)) foreach (var l in File.ReadAllLines(nomesF)) { var p = l.Split('\t', 2); if (p.Length == 2) nomes[p[0]] = p[1]; } } catch { }
        var posF = Path.Combine(paths.Root, "vt-rodizio.txt");
        int inicio = 0;
        if (rodizio) { try { if (File.Exists(posF)) int.TryParse(File.ReadAllText(posF).Trim(), out inicio); } catch { } inicio = ((inicio % ids.Count) + ids.Count) % ids.Count; }
        var ordem = rodizio ? ids.Skip(inicio).Concat(ids.Take(inicio)).ToList() : ids;
        var imp = rodizio
            ? new VtCollectionImporter(key) { MaxRequests = 100, FilePages = 2, OtherPages = 1, SkipDownload = true, Spacing = TimeSpan.FromSeconds(15.5), NameCache = i => nomes.GetValueOrDefault(i) }
            : new VtCollectionImporter(key) { NameCache = i => nomes.GetValueOrDefault(i) };
        if (rodizio) Emit(new { ev = "line", text = $"VirusTotal: {ids.Count} coleções em rodízio — esta atualização começa na nº {inicio + 1} (cota de 100 pedidos, ~26 min)." });
        var data = await imp.DownloadAsync(ordem, new Progress<string>(s => Emit(new { ev = "line", text = s })), CancellationToken.None);
        foreach (var kv in imp.Names) nomes[kv.Key] = kv.Value;
        try { File.WriteAllLines(nomesF, nomes.Select(kv => kv.Key + "\t" + kv.Value)); } catch { }
        if (rodizio)
        {
            int prox = (inicio + imp.Processed) % ids.Count;
            try { File.WriteAllText(posF, prox.ToString()); } catch { }
            Emit(new { ev = "line", text = $"VirusTotal: {imp.Processed} coleção(ões) nesta rodada; a próxima atualização continua na nº {prox + 1} de {ids.Count}." });
        }
        foreach (var e in data.Errors) Emit(new { ev = "line", text = "AVISO: " + e });
        if (data.Sources.Count > 0)
        {
            var rec = new DatabaseManager(paths).ApplyFeedData(data);
        ExportBundle(paths);
            Emit(new { ev = "line", text = $"VirusTotal: banco na versão {rec.ToVersion}: +{rec.HashesAdded:N0} hashes, +{rec.DomainsAdded:N0} domínios, +{rec.IpsAdded:N0} IPs." });
        }
        else Emit(new { ev = "line", text = "Nenhuma coleção do VirusTotal pôde ser importada." });
        if (mostrarBanco) Text(DbText(paths));
        return 0;
    }

    /// <summary>Lê a chave da entrada padrão (nunca da linha de comando). Vazio = remover.</summary>
    private static int SetKey(DataPaths paths)
    {
        var key = (Console.In.ReadLine() ?? "").Trim();
        if (key.Length == 0) { AbuseKey.Delete(paths); Emit(new { ev = "ok", message = "Chave removida." }); return 0; }
        try { _ = new FeedImporter(_ => ThreatCategory.GenericMalware, key); }
        catch (ArgumentException ex) { return Fail("Chave inválida: " + ex.Message); }
        AbuseKey.Save(paths, key);
        Emit(new { ev = "ok", message = "Chave salva (cifrada só para este usuário do Windows). Clique em \"Atualizar banco\"." });
        return 0;
    }

    // ------------------------------------------------------------ sistema

    private static int SystemInfo()
    {
        var sb = new StringBuilder();
        foreach (var p in SecurityCenterInspector.Products())
            sb.AppendLine($"{p.Kind}: {p.Name}").AppendLine($"   tempo real: {(p.RealTimeEnabled ? "ativo" : "INATIVO")}  ·  definições: {(p.UpToDate ? "atualizadas" : "desatualizadas")}");
        sb.AppendLine($"Provedores AMSI: {SecurityCenterInspector.AmsiProviderCount()}");
        sb.AppendLine();
        foreach (var c in SecurityCenterInspector.Inspect().Checks.Where(c => c.Status != CheckStatus.Passed))
            sb.AppendLine($"[{c.Status.ToPt()}] {c.Check}: {c.Detail}");
        sb.AppendLine().AppendLine("Discos:");
        foreach (var v in VolumeEnumerator.Enumerate())
            sb.AppendLine($"  {(v.MountPoints.Count > 0 ? string.Join(",", v.MountPoints) : "(sem letra)"),-11} {v.DriveType,-10} {v.FileSystem,-6} {v.TotalBytes / 1073741824.0,7:F1} GB  {v.Label}");
        Text(sb.ToString());
        return 0;
    }
}

/// <summary>Lista local de indicadores ("valor;nome" por linha, # comenta). Reaplicada a cada atualização do banco.</summary>
internal static class LocalList
{
    public static string FilePath(DataPaths p) => Path.Combine(p.Root, "lista-local.txt");
    public static int AddTo(DataPaths p, FeedData data)
    {
        var f = FilePath(p);
        if (!File.Exists(f)) return 0;
        int n = Parse(File.ReadAllLines(f), data);
        if (n > 0) data.Sources.Add("local");
        return n;
    }
    public static int Parse(IEnumerable<string> lines, FeedData data)
    {
        int n = 0;
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            var parts = line.Split(';', 2);
            var v = parts[0].Trim().ToLowerInvariant();
            var name = parts.Length > 1 && parts[1].Trim().Length > 0 ? parts[1].Trim() : "Lista local";
            if (name.Length > 80) name = name[..80];
            if (v.Length == 64 && v.All(Uri.IsHexDigit)) { data.Hashes.Add((v, name, ThreatCategory.GenericMalware, "local")); n++; }
            else if (System.Net.IPAddress.TryParse(v, out var ip)) { data.Ips.Add((ip.ToString(), "local", name)); n++; }
            else if (v.Contains('.') && v.Length <= 253 && v.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_')) { data.Domains.Add((v.TrimEnd('.'), "local", name)); n++; }
        }
        return n;
    }
}