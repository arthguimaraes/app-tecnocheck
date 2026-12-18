using System.Net;
using System.Text;
using System.Text.Json;
using DefenderCheck.Core.Models;
using DefenderCheck.Core.Util;

namespace DefenderCheck.Reporting;

public enum ExportFormat { Txt, Csv, Json, Html }

/// <summary>Exporta relatórios em TXT, CSV, JSON e HTML (autocontido, sem recursos externos).</summary>
public static class ReportExporter
{
    public static string Export(ScanReport r, ExportFormat format) => format switch
    {
        ExportFormat.Json => JsonSerializer.Serialize(r, Json.Options),
        ExportFormat.Csv => Csv(r),
        ExportFormat.Html => Html(r),
        _ => Txt(r)
    };

    public static void ExportToFile(ScanReport r, ExportFormat format, string path)
    {
        var enc = format == ExportFormat.Csv ? new UTF8Encoding(true) : new UTF8Encoding(false); // BOM no CSV para o Excel
        File.WriteAllText(path, Export(r, format), enc);
    }

    public static string TypeName(ScanType t) => t switch
    {
        ScanType.Quick => "Verificação rápida", ScanType.Full => "Verificação completa", ScanType.Custom => "Verificação personalizada",
        ScanType.SingleFile => "Análise de arquivo", ScanType.Processes => "Análise de processos", ScanType.Startup => "Análise de inicialização",
        ScanType.Network => "Análise de rede", ScanType.Rootkit => "Análise de rootkits", _ => t.ToString()
    };

    public static string Duration(TimeSpan d) => d.TotalHours >= 1 ? $"{(int)d.TotalHours}h {d.Minutes:D2}min {d.Seconds:D2}s" : d.TotalMinutes >= 1 ? $"{d.Minutes}min {d.Seconds:D2}s" : $"{d.TotalSeconds:F1}s";

    // ------------------------------------------------------------- TXT
    private static string Txt(ScanReport r)
    {
        var sb = new StringBuilder();
        var c = r.Counters;
        sb.AppendLine("==========================================================================");
        sb.AppendLine($" DefenderCheck — {TypeName(r.Type)}");
        sb.AppendLine("==========================================================================");
        sb.AppendLine($"Relatório:        {r.Id}");
        sb.AppendLine($"Computador:       {r.MachineName} (usuário {r.UserName}{(r.RanElevated ? ", administrador" : "")})");
        sb.AppendLine($"Início / fim:     {r.StartedAt:dd/MM/yyyy HH:mm:ss} / {r.EndedAt:dd/MM/yyyy HH:mm:ss}");
        sb.AppendLine($"Duração:          {Duration(r.Duration)}");
        sb.AppendLine($"Motor / banco:    {r.EngineVersion} / {r.DatabaseVersion}");
        sb.AppendLine($"Situação:         {(r.Cancelled ? "CANCELADA (parcial)" : r.Completed ? "Concluída" : "Interrompida")}");
        sb.AppendLine();
        sb.AppendLine("CONCLUSÃO");
        sb.AppendLine(Wrap(r.Verdict, 74, "  "));
        sb.AppendLine();
        sb.AppendLine("RESUMO");
        sb.AppendLine($"  Arquivos examinados ............ {c.FilesExamined:N0} ({c.FilesFromCache:N0} inalterados desde a última verificação)");
        sb.AppendLine($"  Examinados parcialmente ........ {c.FilesPartiallyExamined:N0}");
        sb.AppendLine($"  Arquivos NÃO examinados ........ {c.FilesNotExamined:N0}");
        sb.AppendLine($"  Pastas inacessíveis ............ {c.DirectoriesNotAccessible:N0}");
        sb.AppendLine($"  Dados lidos .................... {c.BytesExamined / 1048576.0:N1} MB");
        sb.AppendLine($"  Compactados / entradas internas  {c.ArchivesExamined:N0} / {c.ArchiveEntriesExamined:N0}");
        sb.AppendLine($"  Ameaças confirmadas ............ {c.ConfirmedThreats:N0}");
        sb.AppendLine($"  Suspeitos ...................... {c.Suspicious:N0}");
        sb.AppendLine($"  Potencialmente indesejados ..... {c.PotentiallyUnwanted:N0}");
        sb.AppendLine($"  Informativos ................... {c.Informational:N0}");
        sb.AppendLine($"  Inconclusivos .................. {c.Inconclusive:N0}");
        sb.AppendLine($"  Considerados seguros ........... {c.FilesConsideredSafe:N0}");
        var types = r.Findings.Where(f => f.Kind != FindingKind.Informational).GroupBy(f => f.Category).Select(g => $"{g.Key.ToPt()} ({g.Count()})").ToList();
        if (types.Count > 0) sb.AppendLine($"  Tipos encontrados: {string.Join(", ", types)}");
        sb.AppendLine();

        if (r.Targets.Count > 0)
        {
            sb.AppendLine("ÁREAS VERIFICADAS");
            foreach (var t in r.Targets) sb.AppendLine("  - " + t);
            sb.AppendLine();
        }

        sb.AppendLine($"OCORRÊNCIAS ({r.Findings.Count})");
        int i = 0;
        foreach (var f in r.Findings)
        {
            i++;
            sb.AppendLine("--------------------------------------------------------------------------");
            sb.AppendLine($"#{i} [{f.Risk.ToPt()}] {f.Title}");
            sb.AppendLine($"   Classificação: {f.Kind.ToPt()} — {f.Category.ToPt()} — confiança {f.Confidence}%");
            sb.AppendLine($"   Local:  {f.Location}");
            if (f.FilePath != null && f.FilePath != f.Location) sb.AppendLine($"   Arquivo: {f.FilePath}");
            if (f.Sha256 != null) sb.AppendLine($"   SHA-256: {f.Sha256}");
            if (f.File is { } fd)
            {
                sb.AppendLine($"   Tipo real: {fd.RealType}; extensão: {fd.Extension}; {fd.Size:N0} bytes; entropia {fd.Entropy}");
                if (fd.Signature != null) sb.AppendLine($"   Assinatura: {fd.Signature.Status.ToPt()}{(fd.Signature.Signer != null ? " — " + fd.Signature.Signer : "")}");
                if (fd.CompanyName != null) sb.AppendLine($"   Fabricante declarado: {fd.CompanyName}");
                if (fd.Created != null) sb.AppendLine($"   Criado: {fd.Created:dd/MM/yyyy HH:mm}; modificado: {fd.Modified:dd/MM/yyyy HH:mm}");
            }
            sb.AppendLine("   Evidências:");
            foreach (var e in f.Evidence)
                sb.AppendLine($"     • [{e.Method}] {e.Description}{(e.Weight > 0 ? $" (peso {e.Weight})" : "")}{(e.Detail != null ? Environment.NewLine + "         " + e.Detail : "")}");
            foreach (var p in f.Properties.Where(p => p.Key is "contextos" or "commandLine" or "command" or "container"))
                sb.AppendLine($"   {p.Key}: {p.Value}");
            sb.AppendLine($"   Ação recomendada: {f.RecommendedAction}");
        }
        sb.AppendLine();

        if (r.Checks.Count > 0)
        {
            sb.AppendLine("VERIFICAÇÕES DO SISTEMA");
            foreach (var k in r.Checks) sb.AppendLine($"  [{k.Status.ToPt(),-12}] {k.Module} / {k.Check}: {k.Detail}");
            sb.AppendLine();
        }
        if (r.Limitations.Count > 0)
        {
            sb.AppendLine("LIMITAÇÕES DESTA VERIFICAÇÃO");
            foreach (var l in r.Limitations) sb.AppendLine(Wrap("- " + l, 74, "  "));
            sb.AppendLine();
        }
        if (r.NotExamined.Count > 0)
        {
            sb.AppendLine($"ITENS NÃO EXAMINADOS (detalhados: {r.NotExamined.Count})");
            foreach (var g in r.NotExamined.GroupBy(n => n.Reason).OrderByDescending(g => g.Count()))
            {
                sb.AppendLine($"  {g.Key}: {g.Count()}");
                foreach (var n in g.Take(25)) sb.AppendLine("     " + n.Path);
                if (g.Count() > 25) sb.AppendLine($"     … e mais {g.Count() - 25}");
            }
            sb.AppendLine();
        }
        if (r.StartupEntries.Count > 0)
        {
            sb.AppendLine($"ENTRADAS DE INICIALIZAÇÃO ({r.StartupEntries.Count})");
            foreach (var s in r.StartupEntries.OrderByDescending(s => s.Risk))
                sb.AppendLine($"  [{s.Risk.ToPt()}] {s.Kind} | {s.Name} | {s.Command} | origem: {s.Origin} | {(s.FileExists ? s.SignatureStatus.ToPt() + (s.Publisher != null ? " (" + s.Publisher + ")" : "") : "arquivo ausente")}{(s.Note != null ? " | " + s.Note : "")}");
            sb.AppendLine();
        }
        if (r.Processes.Count > 0)
        {
            sb.AppendLine($"PROCESSOS ({r.Processes.Count})");
            foreach (var p in r.Processes.OrderByDescending(p => p.Risk).ThenBy(p => p.Name))
                sb.AppendLine($"  [{p.Risk.ToPt()}] PID {p.Pid,-6} {p.Name,-28} {p.Path ?? "(caminho indisponível)"} | {p.Publisher ?? p.SignatureStatus.ToPt()}");
            sb.AppendLine();
        }
        var risky = r.Connections.Where(x => x.Risk > RiskLevel.Info || x.State == "ESTABLISHED").ToList();
        if (risky.Count > 0)
        {
            sb.AppendLine($"CONEXÕES DE REDE ATIVAS ({risky.Count})");
            foreach (var x in risky.OrderByDescending(x => x.Risk))
                sb.AppendLine($"  [{x.Risk.ToPt()}] {x.Protocol} {x.LocalAddress}:{x.LocalPort} -> {x.RemoteAddress}:{x.RemotePort} {x.State} PID {x.Pid} {x.ProcessName}{(x.Note != null ? " | " + x.Note : "")}");
        }
        return sb.ToString();
    }

    private static string Wrap(string text, int width, string indent)
    {
        var sb = new StringBuilder();
        var line = new StringBuilder(indent);
        foreach (var w in text.Split(' '))
        {
            if (line.Length + w.Length + 1 > width && line.Length > indent.Length) { sb.AppendLine(line.ToString()); line.Clear().Append(indent); }
            line.Append(line.Length > indent.Length ? " " : "").Append(w);
        }
        sb.Append(line);
        return sb.ToString();
    }

    // ------------------------------------------------------------- CSV
    private static string Csv(ScanReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine("relatorio;tipo_verificacao;data;risco;classificacao;categoria;confianca;titulo;local;arquivo;sha256;assinatura;evidencias;acao_recomendada");
        foreach (var f in r.Findings)
            sb.AppendLine(string.Join(';', new[]
            {
                r.Id, TypeName(r.Type), f.DetectedAt.ToString("yyyy-MM-dd HH:mm:ss"), f.Risk.ToPt(), f.Kind.ToPt(), f.Category.ToPt(), f.Confidence.ToString(),
                f.Title, f.Location, f.FilePath ?? "", f.Sha256 ?? "", f.File?.Signature?.Status.ToPt() ?? "",
                string.Join(" | ", f.Evidence.Select(e => e.Description + (e.Detail != null ? " (" + e.Detail + ")" : ""))), f.RecommendedAction
            }.Select(CsvField)));
        // Itens não examinados em seção separada (mesmo arquivo, facilita auditoria)
        sb.AppendLine();
        sb.AppendLine("nao_examinado;motivo;codigo");
        foreach (var n in r.NotExamined) sb.AppendLine(string.Join(';', CsvField(n.Path), CsvField(n.Reason), CsvField(n.ErrorCode ?? "")));
        return sb.ToString();
    }

    private static string CsvField(string s)
    {
        s = s.Replace("\r", " ").Replace("\n", " ");
        // Neutraliza fórmulas (injeção em planilhas)
        if (s.Length > 0 && "=+-@\t".Contains(s[0])) s = "'" + s;
        return s.Contains(';') || s.Contains('"') ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
    }

    // ------------------------------------------------------------- HTML
    private static string Html(ScanReport r)
    {
        static string E(string? s) => WebUtility.HtmlEncode(s ?? "");
        string RiskClass(RiskLevel l) => l switch { RiskLevel.Critical => "crit", RiskLevel.High => "high", RiskLevel.Medium => "med", RiskLevel.Low => "low", _ => "info" };
        var c = r.Counters;
        var sb = new StringBuilder();
        sb.Append("""
<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Relatório DefenderCheck</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d232b;--muted:#5b6673;--line:#e3e6ea;--crit:#b3261e;--high:#d9480f;--med:#b7791f;--low:#2b6cb0;--info:#4a5568;--ok:#2f855a}
@media (prefers-color-scheme:dark){:root{--bg:#15181c;--card:#1d2127;--ink:#e6e9ed;--muted:#9aa5b1;--line:#2c323a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 "Segoe UI",system-ui,sans-serif}
main{max-width:1100px;margin:0 auto;padding:28px 20px 60px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px}
.meta{color:var(--muted);font-size:13px}.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin:10px 0}
.verdict{border-left:5px solid var(--ok)}.verdict.bad{border-left-color:var(--crit)}.verdict.warn{border-left-color:var(--med)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:10px}.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.stat b{display:block;font-size:22px;font-variant-numeric:tabular-nums}.stat span{color:var(--muted);font-size:12px}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;color:#fff;margin-right:6px;vertical-align:middle}
.crit{background:var(--crit)}.high{background:var(--high)}.med{background:var(--med)}.low{background:var(--low)}.info{background:var(--info)}
.f h3{font-size:15px;margin:0 0 6px}.kv{color:var(--muted);font-size:13px;word-break:break-all}.kv code{color:var(--ink)}
ul.ev{margin:8px 0 0;padding-left:18px}ul.ev li{margin:3px 0}.det{color:var(--muted);font-size:12px;word-break:break-all}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top;word-break:break-word}
th{color:var(--muted);font-weight:600}details summary{cursor:pointer;color:var(--muted)}.action{margin-top:8px;font-weight:600}
</style></head><body><main>
""");
        string vclass = c.ConfirmedThreats > 0 ? "bad" : c.Suspicious > 0 || c.FilesNotExamined > 0 || r.Cancelled ? "warn" : "";
        sb.Append($"<h1>{E(TypeName(r.Type))}</h1><div class=meta>Relatório {E(r.Id)} · {E(r.MachineName)} · {r.StartedAt:dd/MM/yyyy HH:mm} · duração {E(Duration(r.Duration))} · motor {E(r.EngineVersion)} · banco {E(r.DatabaseVersion)}{(r.RanElevated ? " · administrador" : " · sem privilégios de administrador")}</div>");
        sb.Append($"<div class='card verdict {vclass}'><b>Conclusão</b><br>{E(r.Verdict)}</div>");
        sb.Append("<div class=grid>");
        void Stat(string label, long v) => sb.Append($"<div class=stat><b>{v:N0}</b><span>{E(label)}</span></div>");
        Stat("Arquivos examinados", c.FilesExamined); Stat("Não examinados", c.FilesNotExamined); Stat("Examinados parcialmente", c.FilesPartiallyExamined);
        Stat("Ameaças confirmadas", c.ConfirmedThreats); Stat("Suspeitos", c.Suspicious); Stat("Potencialmente indesejados", c.PotentiallyUnwanted);
        Stat("Considerados seguros", c.FilesConsideredSafe); Stat("Pastas inacessíveis", c.DirectoriesNotAccessible); Stat("Entradas em compactados", c.ArchiveEntriesExamined);
        sb.Append("</div>");

        sb.Append($"<h2>Ocorrências ({r.Findings.Count})</h2>");
        if (r.Findings.Count == 0) sb.Append("<div class=card>Nenhuma ocorrência registrada nos itens examinados.</div>");
        foreach (var f in r.Findings)
        {
            sb.Append($"<div class='card f'><h3><span class='badge {RiskClass(f.Risk)}'>{E(f.Risk.ToPt())}</span>{E(f.Title)}</h3>");
            sb.Append($"<div class=kv>{E(f.Kind.ToPt())} · {E(f.Category.ToPt())} · confiança <b>{f.Confidence}%</b></div>");
            sb.Append($"<div class=kv>Local: <code>{E(f.Location)}</code></div>");
            if (f.Sha256 != null) sb.Append($"<div class=kv>SHA-256: <code>{E(f.Sha256)}</code></div>");
            if (f.File is { } fd)
            {
                sb.Append($"<div class=kv>Tipo real: {E(fd.RealType)} · extensão {E(fd.Extension)} · {fd.Size:N0} bytes");
                if (fd.Signature != null) sb.Append($" · assinatura: {E(fd.Signature.Status.ToPt())} {E(fd.Signature.Signer)}");
                if (fd.CompanyName != null) sb.Append($" · fabricante declarado: {E(fd.CompanyName)}");
                sb.Append("</div>");
            }
            sb.Append("<ul class=ev>");
            foreach (var e in f.Evidence)
                sb.Append($"<li>{E(e.Description)}{(e.Weight > 0 ? $" <span class=det>(peso {e.Weight})</span>" : "")}{(e.Detail != null ? $"<div class=det>{E(e.Detail)}</div>" : "")}</li>");
            sb.Append("</ul>");
            if (f.Properties.TryGetValue("contextos", out var ctxs)) sb.Append($"<div class=det>Encontrado também em: {E(ctxs)}</div>");
            sb.Append($"<div class=action>Ação recomendada: {E(f.RecommendedAction)}</div></div>");
        }

        if (r.Limitations.Count > 0)
        {
            sb.Append("<h2>Limitações desta verificação</h2><div class=card><ul>");
            foreach (var l in r.Limitations) sb.Append($"<li>{E(l)}</li>");
            sb.Append("</ul></div>");
        }
        if (r.Checks.Count > 0)
        {
            sb.Append("<h2>Verificações do sistema</h2><div class=card><table><tr><th>Situação</th><th>Módulo</th><th>Verificação</th><th>Detalhe</th></tr>");
            foreach (var k in r.Checks)
                sb.Append($"<tr><td>{E(k.Status.ToPt())}</td><td>{E(k.Module)}</td><td>{E(k.Check)}</td><td>{E(k.Detail)}</td></tr>");
            sb.Append("</table></div>");
        }
        if (r.NotExamined.Count > 0)
        {
            sb.Append($"<h2>Itens não examinados</h2><div class=card>");
            foreach (var g in r.NotExamined.GroupBy(n => n.Reason).OrderByDescending(g => g.Count()))
            {
                sb.Append($"<details><summary>{E(g.Key)} — {g.Count()}</summary><ul>");
                foreach (var n in g.Take(500)) sb.Append($"<li class=det>{E(n.Path)}</li>");
                sb.Append("</ul></details>");
            }
            sb.Append("</div>");
        }
        if (r.StartupEntries.Count > 0)
        {
            sb.Append($"<h2>Inicialização ({r.StartupEntries.Count})</h2><div class=card><details><summary>Mostrar entradas</summary><table><tr><th>Risco</th><th>Tipo</th><th>Nome</th><th>Comando</th><th>Origem</th><th>Assinatura</th></tr>");
            foreach (var s in r.StartupEntries.OrderByDescending(s => s.Risk))
                sb.Append($"<tr><td><span class='badge {RiskClass(s.Risk)}'>{E(s.Risk.ToPt())}</span></td><td>{E(s.Kind)}</td><td>{E(s.Name)}</td><td class=det>{E(s.Command)}</td><td class=det>{E(s.Origin)}</td><td>{E(s.FileExists ? s.SignatureStatus.ToPt() + " " + s.Publisher : "arquivo ausente")}</td></tr>");
            sb.Append("</table></details></div>");
        }
        if (r.Processes.Count > 0)
        {
            sb.Append($"<h2>Processos ({r.Processes.Count})</h2><div class=card><details><summary>Mostrar processos</summary><table><tr><th>Risco</th><th>PID</th><th>Nome</th><th>Caminho</th><th>Editor</th></tr>");
            foreach (var p in r.Processes.OrderByDescending(p => p.Risk).ThenBy(p => p.Name))
                sb.Append($"<tr><td><span class='badge {RiskClass(p.Risk)}'>{E(p.Risk.ToPt())}</span></td><td>{p.Pid}</td><td>{E(p.Name)}</td><td class=det>{E(p.Path)}</td><td>{E(p.Publisher ?? p.SignatureStatus.ToPt())}</td></tr>");
            sb.Append("</table></details></div>");
        }
        var conns = r.Connections.Where(x => x.State is "ESTABLISHED" or "LISTEN" || x.Risk > RiskLevel.Info).ToList();
        if (conns.Count > 0)
        {
            sb.Append($"<h2>Rede ({conns.Count})</h2><div class=card><details><summary>Mostrar conexões</summary><table><tr><th>Risco</th><th>Protocolo</th><th>Local</th><th>Remoto</th><th>Estado</th><th>Processo</th></tr>");
            foreach (var x in conns.OrderByDescending(x => x.Risk))
                sb.Append($"<tr><td><span class='badge {RiskClass(x.Risk)}'>{E(x.Risk.ToPt())}</span></td><td>{E(x.Protocol)}</td><td>{E(x.LocalAddress)}:{x.LocalPort}</td><td>{E(x.RemoteAddress)}:{x.RemotePort}</td><td>{E(x.State)}</td><td>{x.Pid} {E(x.ProcessName)}</td></tr>");
            sb.Append("</table></details></div>");
        }
        sb.Append("</main></body></html>");
        return sb.ToString();
    }
}
