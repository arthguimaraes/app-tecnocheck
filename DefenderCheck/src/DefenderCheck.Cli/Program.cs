using System.Text;
using DefenderCheck.Analysis;
using DefenderCheck.Analysis.Amsi;
using DefenderCheck.Analysis.Signatures;
using DefenderCheck.Cli;
using DefenderCheck.Core;
using DefenderCheck.Core.Abstractions;
using DefenderCheck.Core.Models;
using DefenderCheck.Core.Security;
using DefenderCheck.Core.Storage;
using DefenderCheck.Core.Util;
using DefenderCheck.Quarantine;
using DefenderCheck.Reporting;
using DefenderCheck.Scanning;
using DefenderCheck.SystemInspection;
using DefenderCheck.ThreatIntel;
using DefenderCheck.ThreatIntel.Reputation;
using DefenderCheck.ThreatIntel.Updates;

Console.OutputEncoding = Encoding.UTF8;
var paths = DataPaths.Default;
try { paths.EnsureCreated(); } catch (Exception ex) { Ui.Error("Não foi possível preparar a pasta de dados " + paths.Root + ": " + ex.Message); return 3; }
Log.Initialize(paths.Logs);
var store = new SecureStore(paths);
var argList = new Args(args);

try
{
    return argList.Command switch
    {
        "ui" => await GuiBridge.Run(argList, paths, store),
        "scan" => await Commands.Scan(argList, paths, store),
        "analyze" => Commands.Analyze(argList, paths),
        "processes" => await Commands.Module(ScanType.Processes, argList, paths, store),
        "startup" => await Commands.Module(ScanType.Startup, argList, paths, store),
        "network" => await Commands.Module(ScanType.Network, argList, paths, store),
        "rootkit" => await Commands.Module(ScanType.Rootkit, argList, paths, store),
        "volumes" => Commands.Volumes(),
        "security" => Commands.Security(),
        "quarantine" => Commands.Quarantine(argList, paths, store),
        "remove" => Commands.Remove(argList, paths, store),
        "history" => Commands.History(argList, paths, store),
        "report" => Commands.Report(argList, paths, store),
        "db" => await Commands.Db(argList, paths),
        "selftest" => SelfTest.Run(paths),
        "version" => Commands.Version(paths),
        _ => Commands.Help()
    };
}
catch (OperationCanceledException) { Ui.Warn("Operação cancelada."); return 4; }
catch (Exception ex)
{
    Log.Error("Falha não tratada", ex);
    Ui.Error($"{ex.GetType().Name}: {ex.Message}");
    return 3;
}

namespace DefenderCheck.Cli
{
    /// <summary>Parser simples: comando, subcomando, posicionais e --opções.</summary>
    internal sealed class Args
    {
        public string Command { get; }
        public List<string> Positional { get; } = new();
        private readonly Dictionary<string, string?> _opts = new(StringComparer.OrdinalIgnoreCase);

        public Args(string[] args)
        {
            Command = args.Length > 0 ? args[0].ToLowerInvariant() : "help";
            for (int i = 1; i < args.Length; i++)
            {
                var a = args[i];
                if (a.StartsWith("--"))
                {
                    var key = a[2..];
                    string? val = null;
                    int eq = key.IndexOf('=');
                    if (eq > 0) { val = key[(eq + 1)..]; key = key[..eq]; }
                    else if (i + 1 < args.Length && !args[i + 1].StartsWith("--") && TakesValue(key)) val = args[++i];
                    _opts[key] = val;
                }
                else Positional.Add(a);
            }
        }

        private static bool TakesValue(string k) => k is "threads" or "cpu" or "memory" or "amsi" or "export" or "out" or "format" or "key" or "version"
            or "publisher" or "mode" or "notes" or "min-risk" or "max-depth" or "vt-key" or "mb-key" or "abuse-key" or "to" or "report" or "finding";

        public bool Has(string k) => _opts.ContainsKey(k);
        public string? Get(string k) => _opts.TryGetValue(k, out var v) ? v : null;
        public int GetInt(string k, int def) => int.TryParse(Get(k), out var v) ? v : def;
        public string? Pos(int i) => i < Positional.Count ? Positional[i] : null;
    }

    internal static class Ui
    {
        public static bool Interactive => !Console.IsInputRedirected && !Console.IsOutputRedirected;
        public static void Error(string m) { Console.ForegroundColor = ConsoleColor.Red; Console.Error.WriteLine("ERRO: " + m); Console.ResetColor(); }
        public static void Warn(string m) { Console.ForegroundColor = ConsoleColor.Yellow; Console.WriteLine(m); Console.ResetColor(); }
        public static void Ok(string m) { Console.ForegroundColor = ConsoleColor.Green; Console.WriteLine(m); Console.ResetColor(); }
        public static void Title(string m) { Console.ForegroundColor = ConsoleColor.Cyan; Console.WriteLine(m); Console.ResetColor(); }

        public static ConsoleColor RiskColor(RiskLevel r) => r switch
        {
            RiskLevel.Critical => ConsoleColor.Red, RiskLevel.High => ConsoleColor.DarkYellow, RiskLevel.Medium => ConsoleColor.Yellow,
            RiskLevel.Low => ConsoleColor.Cyan, _ => ConsoleColor.Gray
        };

        public static void PrintFinding(Finding f, int index, bool verbose)
        {
            Console.ForegroundColor = RiskColor(f.Risk);
            Console.Write($"  #{index} [{f.Risk.ToPt()}] ");
            Console.ResetColor();
            Console.WriteLine($"{f.Title}  ({f.Kind.ToPt()}, {f.Category.ToPt()}, confiança {f.Confidence}%)");
            Console.WriteLine($"      Local: {f.Location}");
            if (f.Sha256 != null) Console.WriteLine($"      SHA-256: {f.Sha256}");
            foreach (var e in f.Evidence.Take(verbose ? 50 : 6))
                Console.WriteLine($"      • {e.Description}{(e.Weight > 0 ? $" [peso {e.Weight}]" : "")}{(verbose && e.Detail != null ? Environment.NewLine + "          " + e.Detail : "")}");
            if (!verbose && f.Evidence.Count > 6) Console.WriteLine($"      • … (+{f.Evidence.Count - 6} evidências no relatório)");
            Console.WriteLine($"      Ação: {f.RecommendedAction}");
        }

        /// <summary>Confirmação explícita digitando uma palavra. Sem console interativo, a resposta é sempre "não".</summary>
        public static bool Confirm(string question, string word)
        {
            if (Console.IsInputRedirected) { Warn("Confirmação exige console interativo — operação não realizada."); return false; }
            Console.Write($"{question}\nDigite {word} para confirmar (ou Enter para cancelar): ");
            return string.Equals(Console.ReadLine()?.Trim(), word, StringComparison.Ordinal);
        }
    }

    /// <summary>Auth-Key do abuse.ch guardada cifrada com DPAPI (escopo do usuário).</summary>
    internal static class AbuseKey
    {
        private static string File(DataPaths p) => Path.Combine(p.Keys, "abusech.key");
        public static void Save(DataPaths p, string key)
        {
            Directory.CreateDirectory(p.Keys);
            System.IO.File.WriteAllBytes(File(p), Dpapi.Protect(Encoding.UTF8.GetBytes(key), machineScope: false));
        }
        public static string? Load(DataPaths p)
        {
            try { return System.IO.File.Exists(File(p)) ? Encoding.UTF8.GetString(Dpapi.Unprotect(System.IO.File.ReadAllBytes(File(p)))) : null; }
            catch { return null; }
        }
        public static void Delete(DataPaths p) { try { System.IO.File.Delete(File(p)); } catch { } }
    }

    /// <summary>Chave da API do VirusTotal (DPAPI, escopo do usuário) e IDs das coleções a importar.</summary>
    internal static class VtKey
    {
        private static string File(DataPaths p) => Path.Combine(p.Keys, "virustotal.key");
        private static string Cols(DataPaths p) => Path.Combine(p.Root, "vt-collections.txt");
        public static void Save(DataPaths p, string key)
        {
            Directory.CreateDirectory(p.Keys);
            System.IO.File.WriteAllBytes(File(p), Dpapi.Protect(Encoding.UTF8.GetBytes(key), machineScope: false));
        }
        public static string? Load(DataPaths p)
        {
            try { return System.IO.File.Exists(File(p)) ? Encoding.UTF8.GetString(Dpapi.Unprotect(System.IO.File.ReadAllBytes(File(p)))) : null; }
            catch { return null; }
        }
        public static void Delete(DataPaths p) { try { System.IO.File.Delete(File(p)); } catch { } }
        public static List<string> LoadCollections(DataPaths p)
        {
            try { return System.IO.File.Exists(Cols(p)) ? System.IO.File.ReadAllLines(Cols(p)).Select(l => l.Trim()).Where(l => l.Length > 0).Distinct().ToList() : new(); }
            catch { return new(); }
        }
        public static void SaveCollections(DataPaths p, IEnumerable<string> ids)
        {
            Directory.CreateDirectory(p.Root);
            System.IO.File.WriteAllLines(Cols(p), ids);
        }
    }
    internal static class Commands
    {
        public static int Help()
        {
            Console.WriteLine($"""
DefenderCheck {EngineInfo.Version} — analisador de ameaças para Windows (motor de análise)

USO: dcheck <comando> [opções]

Verificações
  scan quick                       Verificação rápida (processos, inicialização, rede, rootkits e locais críticos)
  scan full [--removable]          Verificação completa de todos os volumes acessíveis
  scan custom <caminhos...>        Discos (D:), partições (\\?\Volume<GUID>\), pastas ou arquivos
         [--with-system]           Inclui processos/inicialização/rede/rootkits na personalizada
  analyze <arquivo>                Análise detalhada de um arquivo
  processes | startup | network | rootkit    Executa apenas um módulo de inspeção
  volumes                          Lista discos, partições e sistemas de arquivos
  security                         Antivírus/firewall registrados e disponibilidade do AMSI

Opções de verificação
  --threads N      Trabalhadores paralelos (padrão: núcleos-1, máx. 8)
  --cpu N          Uso alvo de CPU em % (padrão 60; 100 = sem limite)
  --amsi off|suspicious|all   Uso do antivírus instalado via AMSI (padrão: suspicious)
  --memory MB      Memória alvo do processo (padrão 768)
  --no-cache       Reexamina arquivos inalterados
  --no-archives    Não examina o conteúdo de compactados
  --max-depth N    Profundidade máxima em compactados aninhados (padrão 3)
  --online         Consulta reputação (VirusTotal/MalwareBazaar) — envia SOMENTE o SHA-256
                   Chaves: --vt-key/--mb-key ou DEFENDERCHECK_VT_KEY/DEFENDERCHECK_MB_KEY
  --export html,json,csv,txt  --out <pasta>    Exporta o relatório ao final
  --verbose        Mostra todas as evidências
  Durante a verificação: [P] pausar  [R] retomar  [C] cancelar

Ameaças
  quarantine list | history
  quarantine add <arquivo>         Isola o arquivo (cifrado, não executável)
  quarantine restore <id> [--to <caminho>]
  quarantine delete <id>           Exclusão permanente (pede confirmação)
  remove <arquivo>                 Quarentena + exclusão permanente (pede confirmação)

Histórico e relatórios
  history [--threats]              Verificações anteriores / ameaças já encontradas
  report show <id|latest> [--verbose]
  report export <id|latest> --format html|json|csv|txt --out <arquivo>

Banco de ameaças
  db status | history
  db set-key                       Grava a Auth-Key gratuita do abuse.ch (https://auth.abuse.ch/), cifrada
  db import-feeds [malwarebazaar urlhaus threatfox feodo] [--abuse-key K]   Baixa fontes públicas (HTTPS)

  selftest                         Valida os componentes do motor com amostras de teste inofensivas
Pasta de dados: {DataPaths.Default.Root}
""");
            return 0;
        }

        public static int Version(DataPaths paths)
        {
            using var db = new DatabaseManager(paths).OpenOrInitialize();
            Console.WriteLine($"DefenderCheck {EngineInfo.Version}; banco {db.Version} ({db.HashCount:N0} hashes, {db.Rules.Count} regras, {db.DomainCount:N0} domínios, {db.IpCount:N0} IPs)");
            Console.WriteLine($"Administrador: {(Privileges.IsElevated ? "sim" : "não")}; libarchive: {(DefenderCheck.Analysis.Archives.ArchiveInspector.LibArchiveAvailable ? "disponível" : "ausente")}");
            return 0;
        }

        private static ScanOptions BuildOptions(Args a, ScanType type)
        {
            var o = new ScanOptions { Type = type };
            o.MaxDegreeOfParallelism = a.GetInt("threads", 0);
            o.CpuLimitPercent = a.GetInt("cpu", 60);
            o.MemoryLimitMB = a.GetInt("memory", 768);
            o.UseCache = !a.Has("no-cache");
            o.IncludeRemovableDrives = a.Has("removable");
            o.Archives.Enabled = !a.Has("no-archives");
            o.Archives.MaxDepth = a.GetInt("max-depth", 3);
            o.Amsi = (a.Get("amsi") ?? "suspicious").ToLowerInvariant() switch { "off" => AmsiPolicy.Off, "all" => AmsiPolicy.All, _ => AmsiPolicy.Suspicious };
            o.OnlineReputation = a.Has("online");
            o.VirusTotalApiKey = a.Get("vt-key") ?? Environment.GetEnvironmentVariable("DEFENDERCHECK_VT_KEY");
            o.MalwareBazaarApiKey = a.Get("mb-key") ?? Environment.GetEnvironmentVariable("DEFENDERCHECK_MB_KEY");
            if (type == ScanType.Custom)
            {
                bool sys = a.Has("with-system");
                o.InspectProcesses = o.InspectStartup = o.InspectNetwork = o.InspectRootkit = sys;
                o.Targets = a.Positional.Skip(1).ToList();
            }
            else if (type is ScanType.Processes or ScanType.Startup or ScanType.Network or ScanType.Rootkit)
            {
                o.InspectProcesses = type == ScanType.Processes || type == ScanType.Network;
                o.InspectStartup = type == ScanType.Startup;
                o.InspectNetwork = type == ScanType.Network;
                o.InspectRootkit = type == ScanType.Rootkit;
            }
            return o;
        }

        private static List<IReputationProvider> Reputation(ScanOptions o)
        {
            var list = new List<IReputationProvider>();
            if (!o.OnlineReputation) return list;
            if (!string.IsNullOrWhiteSpace(o.MalwareBazaarApiKey)) list.Add(new MalwareBazaarProvider(o.MalwareBazaarApiKey));
            if (!string.IsNullOrWhiteSpace(o.VirusTotalApiKey)) list.Add(new VirusTotalProvider(o.VirusTotalApiKey));
            if (list.Count == 0) Ui.Warn("--online sem chave de API: consulta de reputação desativada.");
            return list;
        }

        public static async Task<int> Scan(Args a, DataPaths paths, SecureStore store)
        {
            var kind = (a.Pos(0) ?? "quick").ToLowerInvariant();
            var type = kind switch { "full" or "completa" => ScanType.Full, "custom" or "personalizada" => ScanType.Custom, _ => ScanType.Quick };
            var o = BuildOptions(a, type);
            if (type == ScanType.Custom && o.Targets.Count == 0) { Ui.Error("Informe ao menos um disco, pasta ou arquivo."); return 3; }
            return await RunScan(o, a, paths, store);
        }

        public static async Task<int> Module(ScanType type, Args a, DataPaths paths, SecureStore store)
        {
            var o = BuildOptions(a, type);
            o.Type = ScanType.Custom; // sem varredura de arquivos por pastas
            o.Targets.Clear();
            var code = await RunScan(o, a, paths, store, type);
            return code;
        }

        private static async Task<int> RunScan(ScanOptions o, Args a, DataPaths paths, SecureStore store, ScanType? displayType = null)
        {
            using var db = new DatabaseManager(paths).OpenOrInitialize();
            foreach (var w in db.LoadWarnings) Ui.Warn("Banco: " + w);
            var rep = Reputation(o);
            var engine = new ScanEngine(db, paths, store, rep);
            using var control = new ScanControl();
            Console.CancelKeyPress += (_, e) => { e.Cancel = true; control.Cancel(); };

            Ui.Title($"DefenderCheck {EngineInfo.Version} — {ReportExporter.TypeName(displayType ?? o.Type)} (banco {db.Version}, {db.HashCount:N0} hashes, {db.Rules.Count} regras)");
            if (!Privileges.IsElevated) Ui.Warn("Executando sem privilégios de administrador: a cobertura será menor (as limitações constarão no relatório).");
            if (Ui.Interactive) Console.WriteLine("Teclas: [P] pausar  [R] retomar  [C] cancelar");

            var keyTask = Ui.Interactive ? Task.Run(() =>
            {
                while (!control.IsCancelled)
                {
                    if (Console.KeyAvailable)
                    {
                        var k = Console.ReadKey(true).Key;
                        if (k == ConsoleKey.P) control.Pause();
                        else if (k == ConsoleKey.R) control.Resume();
                        else if (k == ConsoleKey.C) control.Cancel();
                    }
                    Thread.Sleep(100);
                }
            }) : Task.CompletedTask;

            var lastLen = 0;
            var progress = new Progress<ScanProgress>(p =>
            {
                if (!Ui.Interactive) return;
                var sb = new StringBuilder();
                sb.Append(p.Paused ? "[PAUSADO] " : "").Append(p.Phase).Append(" | ").Append($"{p.FilesExamined:N0} arquivos");
                if (p.Percent is { } pct) sb.Append($" ({pct:F1}% de ~{p.FilesTotalEstimate:N0})");
                else if (p.FilesTotalEstimate is { } t) sb.Append($" (contando: {t:N0}…)");
                if (p.Remaining is { } rem) sb.Append($" | restante ~{ReportExporter.Duration(rem)}");
                sb.Append($" | {p.Findings} ocorrência(s) | {ReportExporter.Duration(p.Elapsed)}");
                if (p.CpuPercent > 0) sb.Append($" | CPU {p.CpuPercent:F0}% ({p.ActiveWorkers}t)");
                var line = sb.ToString();
                int width = Math.Max(40, Console.WindowWidth - 1);
                if (line.Length > width) line = line[..width];
                Console.Write("\r" + line.PadRight(Math.Max(lastLen, line.Length)));
                lastLen = line.Length;
            });

            var report = await engine.RunAsync(o, control, progress);
            if (displayType != null) report.Type = displayType.Value;
            control.Cancel(); // encerra o leitor de teclas
            await keyTask;
            if (Ui.Interactive) Console.WriteLine();
            foreach (var p in rep.OfType<IDisposable>()) p.Dispose();

            new ReportStore(paths, store).Save(report);
            PrintSummary(report, a.Has("verbose"));

            var export = a.Get("export");
            if (export != null)
            {
                var outDir = a.Get("out") ?? Environment.CurrentDirectory;
                Directory.CreateDirectory(outDir);
                foreach (var fmt in export.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (!Enum.TryParse<ExportFormat>(fmt, true, out var ef)) { Ui.Warn("Formato desconhecido: " + fmt); continue; }
                    var file = Path.Combine(outDir, $"defendercheck-{report.Id}.{fmt.ToLowerInvariant()}");
                    ReportExporter.ExportToFile(report, ef, file);
                    Console.WriteLine("Relatório exportado: " + file);
                }
            }
            Console.WriteLine($"Relatório salvo no histórico: {report.Id}  (dcheck report show {report.Id})");
            return report.Counters.ConfirmedThreats > 0 ? 1 : report.Counters.Suspicious > 0 ? 2 : 0;
        }

        private static void PrintSummary(ScanReport r, bool verbose)
        {
            var c = r.Counters;
            Console.WriteLine();
            Ui.Title("Resumo");
            Console.WriteLine($"  Duração: {ReportExporter.Duration(r.Duration)} | examinados: {c.FilesExamined:N0} (cache: {c.FilesFromCache:N0}) | parciais: {c.FilesPartiallyExamined:N0} | não examinados: {c.FilesNotExamined:N0} | pastas inacessíveis: {c.DirectoriesNotAccessible:N0}");
            Console.WriteLine($"  Confirmadas: {c.ConfirmedThreats} | suspeitas: {c.Suspicious} | PUP: {c.PotentiallyUnwanted} | informativas: {c.Informational} | inconclusivas: {c.Inconclusive} | seguros: {c.FilesConsideredSafe:N0}");
            if (r.Findings.Count > 0)
            {
                Console.WriteLine();
                Ui.Title($"Ocorrências ({r.Findings.Count})");
                int i = 0;
                foreach (var f in r.Findings) Ui.PrintFinding(f, ++i, verbose);
            }
            var issues = r.Checks.Where(k => k.Status != CheckStatus.Passed).ToList();
            if (issues.Count > 0)
            {
                Console.WriteLine();
                Ui.Title("Verificações com alerta ou inconclusivas");
                foreach (var k in issues) Console.WriteLine($"  [{k.Status.ToPt()}] {k.Module} / {k.Check}: {k.Detail}");
            }
            if (r.Limitations.Count > 0)
            {
                Console.WriteLine();
                Ui.Title("Limitações");
                foreach (var l in r.Limitations) Console.WriteLine("  - " + l);
            }
            Console.WriteLine();
            Console.ForegroundColor = c.ConfirmedThreats > 0 ? ConsoleColor.Red : c.Suspicious > 0 ? ConsoleColor.Yellow : ConsoleColor.Green;
            Console.WriteLine("Conclusão: " + r.Verdict);
            Console.ResetColor();
        }

        public static int Analyze(Args a, DataPaths paths)
        {
            var file = a.Pos(0);
            if (file == null) { Ui.Error("Informe o arquivo."); return 3; }
            using var db = new DatabaseManager(paths).OpenOrInitialize();
            var o = BuildOptions(a, ScanType.SingleFile);
            if (a.Get("amsi") == null) o.Amsi = AmsiPolicy.All;
            using var amsi = new AmsiScanner();
            var rep = Reputation(o);
            var analyzer = new FileAnalyzer(db, o, amsi, rep);
            var r = analyzer.AnalyzeFile(Path.GetFullPath(file));
            Ui.Title("Análise de arquivo: " + r.Path);
            if (!r.Examined) { Ui.Warn("Não examinado: " + r.NotExaminedReason); return 3; }
            var d = r.Details!;
            Console.WriteLine($"  Tipo real:     {d.RealType}{(d.Extension.Length > 0 ? $" (extensão {d.Extension})" : "")}");
            Console.WriteLine($"  Tamanho:       {d.Size:N0} bytes; entropia {d.Entropy}");
            Console.WriteLine($"  SHA-256:       {d.Sha256 ?? "(não calculado)"}");
            Console.WriteLine($"  Criado/modif.: {d.Created:dd/MM/yyyy HH:mm:ss} / {d.Modified:dd/MM/yyyy HH:mm:ss}; atributos {d.Attributes}");
            var sig = d.Signature ?? AuthenticodeVerifier.Verify(r.Path);
            Console.WriteLine($"  Assinatura:    {sig.Status.ToPt()}{(sig.Signer != null ? $" — {sig.Signer} (emissor {sig.Issuer}{(sig.IsCatalogSigned ? ", catálogo" : "")})" : "")}");
            if (d.CompanyName != null || d.ProductName != null)
                Console.WriteLine($"  Versão:        {d.CompanyName} | {d.ProductName} | {d.FileDescription} | {d.FileVersion} | original: {d.OriginalFileName}");
            if (d.Pe is { } pe)
            {
                Console.WriteLine($"  PE:            {pe.Machine} {(pe.IsDll ? "DLL" : pe.IsDriver ? "Driver" : "EXE")} {(pe.IsDotNet ? ".NET " : "")}| subsistema {pe.Subsystem} | compilado {pe.CompileTime:u}");
                Console.WriteLine($"                 {pe.ImportedDllCount} DLLs / {pe.ImportedFunctionCount} funções importadas | overlay {pe.OverlaySize:N0} bytes | TLS: {(pe.HasTlsCallbacks ? "sim" : "não")}");
                foreach (var s in pe.Sections) Console.WriteLine($"                 seção {s.Name,-10} {s.Flags} virt {s.VirtualSize,10:N0} raw {s.RawSize,10:N0} entropia {s.Entropy:F2}");
            }
            if (d.PartiallyExamined) Ui.Warn("  Parcial: " + d.PartialReason);
            Console.WriteLine($"  Escore heurístico: {r.HeuristicScore}/100 ({r.Indicators.Count} indício(s))");
            foreach (var i in r.Indicators.OrderByDescending(i => i.Weight))
                Console.WriteLine($"     [{i.Weight,2}] {i.Description}{(i.Detail != null ? " — " + i.Detail : "")}");
            if (r.ArchiveEntriesExamined > 0) Console.WriteLine($"  Compactado: {r.ArchiveEntriesExamined} entrada(s) interna(s) examinada(s)");
            foreach (var n in r.InnerNotExamined) Ui.Warn($"  Não examinado: {n.Path} — {n.Reason}");
            Console.WriteLine();
            if (r.Findings.Count == 0)
            {
                Ui.Ok(r.Partial ? "Nenhuma ameaça identificada na parte examinada (análise parcial)." : "Nenhuma ameaça identificada. Arquivo desconhecido não significa arquivo infectado — nem garantia de segurança.");
                return 0;
            }
            int k = 0;
            foreach (var f in r.Findings) Ui.PrintFinding(f, ++k, true);
            foreach (var p in rep.OfType<IDisposable>()) p.Dispose();
            return r.Findings.Any(f => f.Kind == FindingKind.ConfirmedThreat) ? 1 : 2;
        }

        public static int Security()
        {
            Ui.Title("Proteção do sistema (Central de Segurança do Windows)");
            foreach (var p in SecurityCenterInspector.Products())
                Console.WriteLine($"  {p.Kind,-12} {p.Name,-28} tempo real: {(p.RealTimeEnabled ? "ativo" : "INATIVO"),-8} definições: {(p.UpToDate ? "atualizadas" : "desatualizadas")}  (0x{p.RawState:X6})");
            int amsi = SecurityCenterInspector.AmsiProviderCount();
            Console.WriteLine($"  Provedores AMSI registrados: {(amsi < 0 ? "?" : amsi.ToString())}");
            foreach (var c in SecurityCenterInspector.Inspect().Checks.Where(c => c.Status != CheckStatus.Passed))
                Ui.Warn($"  [{c.Status.ToPt()}] {c.Check}: {c.Detail}");
            return 0;
        }

        public static int Volumes()
        {
            Ui.Title("Volumes e partições");
            foreach (var v in VolumeEnumerator.Enumerate())
            {
                var mount = v.MountPoints.Count > 0 ? string.Join(", ", v.MountPoints) : "(sem letra)";
                Console.WriteLine($"  {mount,-12} {v.DriveType,-10} {v.FileSystem ?? "?",-6} {v.TotalBytes / 1073741824.0,8:F1} GB  livre {v.FreeBytes / 1073741824.0,8:F1} GB  {v.Label}");
                Console.WriteLine($"               {v.DeviceId}{(v.IsReady ? "" : "  [inacessível: " + v.Error + "]")}");
            }
            return 0;
        }

        public static int Quarantine(Args a, DataPaths paths, SecureStore store)
        {
            var q = new QuarantineStore(paths, store);
            if (!q.IndexIntact) Ui.Warn("ATENÇÃO: o índice da quarentena foi alterado fora do programa (falha de integridade).");
            switch ((a.Pos(0) ?? "list").ToLowerInvariant())
            {
                case "list":
                    var items = q.List(a.Has("all"));
                    if (items.Count == 0) { Console.WriteLine("Quarentena vazia."); return 0; }
                    foreach (var i in items)
                        Console.WriteLine($"  {i.Id[..12]}  {i.QuarantinedAt:dd/MM/yyyy HH:mm}  [{i.Risk.ToPt()}] {i.ThreatTitle ?? "(manual)"}  {i.OriginalPath}  {i.Size:N0} bytes  {i.Status}");
                    return 0;
                case "history":
                    foreach (var h in q.History())
                        Console.WriteLine($"  {h.Date:dd/MM/yyyy HH:mm:ss} {h.Action,-12} {(h.Success ? "OK  " : "FALHA")} {h.Path} {h.Detail}");
                    return 0;
                case "add":
                {
                    var path = a.Pos(1);
                    if (path == null) { Ui.Error("Informe o arquivo."); return 3; }
                    var (allowed, extra, reason) = q.CanQuarantine(path);
                    if (!allowed) { Ui.Error(reason); return 3; }
                    if (extra && !Ui.Confirm(reason, "CONFIRMO")) return 4;
                    var item = q.Quarantine(path);
                    Ui.Ok($"Arquivo isolado na quarentena (id {item.Id[..12]}, SHA-256 {item.Sha256}).");
                    return 0;
                }
                case "restore":
                {
                    var id = a.Pos(1);
                    if (id == null) { Ui.Error("Informe o id."); return 3; }
                    var item = q.Get(id);
                    if (item == null) { Ui.Error("Id não encontrado."); return 3; }
                    if (!Ui.Confirm($"Restaurar '{item.OriginalPath}' ({item.ThreatTitle ?? "manual"})? O arquivo voltará a poder ser executado.", "RESTAURAR")) return 4;
                    var to = q.Restore(id, a.Get("to"));
                    Ui.Ok("Restaurado em: " + to);
                    return 0;
                }
                case "delete":
                {
                    var id = a.Pos(1);
                    var item = id == null ? null : q.Get(id);
                    if (item == null) { Ui.Error("Id não encontrado."); return 3; }
                    if (!Ui.Confirm($"Excluir PERMANENTEMENTE '{item.OriginalPath}'? Esta ação não pode ser desfeita.", "EXCLUIR")) return 4;
                    q.DeletePermanently(item.Id, confirmed: true);
                    Ui.Ok("Item excluído permanentemente.");
                    return 0;
                }
                default: return Help();
            }
        }

        public static int Remove(Args a, DataPaths paths, SecureStore store)
        {
            var path = a.Pos(0);
            if (path == null) { Ui.Error("Informe o arquivo."); return 3; }
            var q = new QuarantineStore(paths, store);
            var (allowed, extra, reason) = q.CanQuarantine(path);
            if (!allowed) { Ui.Error(reason); return 3; }
            if (extra) Ui.Warn(reason);
            if (!Ui.Confirm($"Remover PERMANENTEMENTE '{Path.GetFullPath(path)}'? Ele será cifrado, registrado no histórico e apagado. Não pode ser desfeito.", "EXCLUIR")) return 4;
            var item = q.Remove(path, null, confirmed: true);
            Ui.Ok($"Removido (SHA-256 {item.Sha256}). Registro mantido no histórico da quarentena.");
            return 0;
        }

        public static int History(Args a, DataPaths paths, SecureStore store)
        {
            var rs = new ReportStore(paths, store);
            if (a.Has("threats"))
            {
                var t = rs.ThreatHistory();
                if (t.Count == 0) { Console.WriteLine("Nenhuma ameaça registrada no histórico."); return 0; }
                foreach (var e in t)
                    Console.WriteLine($"  {e.Date:dd/MM/yyyy HH:mm}  [{e.Risk.ToPt()}] {e.Title} ({e.Kind.ToPt()}, {e.Confidence}%)  {e.Location}  — relatório {e.ReportId}");
                return 0;
            }
            var list = rs.List();
            if (list.Count == 0) { Console.WriteLine("Nenhuma verificação registrada."); return 0; }
            foreach (var s in list)
                Console.WriteLine($"  {s.Id}  {s.StartedAt:dd/MM/yyyy HH:mm}  {ReportExporter.TypeName(s.Type),-26} {ReportExporter.Duration(s.Duration),12}  examinados {s.FilesExamined:N0}, não examinados {s.FilesNotExamined:N0}, confirmadas {s.ConfirmedThreats}, suspeitas {s.Suspicious}{(s.Cancelled ? " [cancelada]" : "")}");
            return 0;
        }

        public static int Report(Args a, DataPaths paths, SecureStore store)
        {
            var rs = new ReportStore(paths, store);
            var sub = (a.Pos(0) ?? "show").ToLowerInvariant();
            var id = a.Pos(1) ?? "latest";
            bool intact;
            var r = id == "latest" ? rs.Latest(out intact) : rs.Load(id, out intact);
            if (r == null) { Ui.Error("Relatório não encontrado."); return 3; }
            if (!intact) Ui.Warn("ATENÇÃO: este relatório foi modificado fora do DefenderCheck (falha na verificação de integridade).");
            if (sub == "export")
            {
                var fmt = Enum.TryParse<ExportFormat>(a.Get("format") ?? "html", true, out var ef) ? ef : ExportFormat.Html;
                var outFile = a.Get("out") ?? Path.Combine(Environment.CurrentDirectory, $"defendercheck-{r.Id}.{fmt.ToString().ToLowerInvariant()}");
                ReportExporter.ExportToFile(r, fmt, outFile);
                Ui.Ok("Exportado: " + outFile);
                return 0;
            }
            Console.WriteLine(ReportExporter.Export(r, ExportFormat.Txt));
            return 0;
        }

        public static async Task<int> Db(Args a, DataPaths paths)
        {
            var mgr = new DatabaseManager(paths);
            switch ((a.Pos(0) ?? "status").ToLowerInvariant())
            {
                case "status":
                case "init":
                {
                    if (a.Pos(0) == "init" && a.Has("reset")) mgr.InitializeFromSeed();
                    using var db = mgr.OpenOrInitialize();
                    Console.WriteLine($"  Versão:        {db.Info.Version}");
                    Console.WriteLine($"  Atualizado em: {db.Info.UpdatedAt:dd/MM/yyyy HH:mm} ({db.Info.LastSource})");
                    Console.WriteLine($"  Hashes:        {db.HashCount:N0}");
                    Console.WriteLine($"  Domínios/IPs:  {db.DomainCount:N0} / {db.IpCount:N0}");
                    Console.WriteLine($"  Regras:        {db.Rules.Count} ({db.Rules.Count(r => r.IsIndicator)} indicadores heurísticos)");
                    Console.WriteLine($"  Pasta:         {db.Directory}");
                    foreach (var w in db.LoadWarnings) Ui.Warn("  " + w);
                    return 0;
                }
                case "history":
                    foreach (var h in mgr.History())
                        Console.WriteLine($"  {h.Date:dd/MM/yyyy HH:mm} {h.Kind,-8} {(h.Success ? "OK   " : "FALHA")} v{h.FromVersion} → v{h.ToVersion}  +{h.HashesAdded:N0} hashes, +{h.DomainsAdded:N0} domínios, +{h.IpsAdded:N0} IPs  {h.Source} {h.Error}");
                    return 0;
                case "set-key":
                {
                    if (Console.IsInputRedirected) { Ui.Error("Execute em um console interativo."); return 3; }
                    Console.Write("Cole a Auth-Key do abuse.ch (não será exibida) e pressione Enter: ");
                    var sb = new StringBuilder();
                    while (true)
                    {
                        var k = Console.ReadKey(true);
                        if (k.Key == ConsoleKey.Enter) break;
                        if (k.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; continue; }
                        if (!char.IsControl(k.KeyChar)) sb.Append(k.KeyChar);
                    }
                    Console.WriteLine();
                    if (sb.Length == 0) { AbuseKey.Delete(paths); Ui.Ok("Chave removida."); return 0; }
                    try { _ = new FeedImporter(_ => ThreatCategory.GenericMalware, sb.ToString()); }
                    catch (ArgumentException ex) { Ui.Error(ex.Message); return 3; }
                    AbuseKey.Save(paths, sb.ToString().Trim());
                    Ui.Ok("Chave gravada protegida por DPAPI (somente este usuário do Windows pode lê-la).");
                    return 0;
                }
                case "import-feeds":
                {
                    var ids = a.Positional.Skip(1).ToList();
                    if (ids.Count == 0) ids = FeedImporter.KnownFeeds.Select(f => f.Id).ToList();
                    var key = a.Get("abuse-key") ?? Environment.GetEnvironmentVariable("DEFENDERCHECK_ABUSECH_KEY") ?? AbuseKey.Load(paths);
                    if (key == null) Ui.Warn("Sem Auth-Key do abuse.ch: só o Feodo Tracker pode ser baixado. Obtenha uma chave gratuita em https://auth.abuse.ch/ e grave com 'dcheck db set-key'.");
                    FeedData data;
                    var current = mgr.OpenOrInitialize();
                    try
                    {
                        var importer = new FeedImporter(fam => current.GetFamily(fam)?.Category ?? ThreatCategory.GenericMalware, key);
                        data = await importer.DownloadAsync(ids, new Progress<string>(Console.WriteLine), CancellationToken.None);
                    }
                    finally { current.Dispose(); }
                    foreach (var e in data.Errors) Ui.Warn("  " + e);
                    if (data.Sources.Count == 0) { Ui.Error("Nenhuma fonte pôde ser importada."); return 3; }
                    var rec = mgr.ApplyFeedData(data);
                    Ui.Ok($"Banco atualizado para a versão {rec.ToVersion}: +{rec.HashesAdded:N0} hashes, +{rec.DomainsAdded:N0} domínios, +{rec.IpsAdded:N0} IPs.");
                    return 0;
                }
                default: return Help();
            }
        }
    }
}
