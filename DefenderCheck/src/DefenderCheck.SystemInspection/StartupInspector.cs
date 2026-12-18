using System.Diagnostics;
using System.Xml.Linq;
using DefenderCheck.Analysis;
using DefenderCheck.Analysis.Signatures;
using DefenderCheck.Core.IO;
using DefenderCheck.Core.Models;
using Microsoft.Win32;

namespace DefenderCheck.SystemInspection;

/// <summary>
/// Pontos de execução automática e persistência: chaves Run/RunOnce, Winlogon, AppInit_DLLs, IFEO,
/// SilentProcessExit, BootExecute, LSA, AutoRun do cmd, Active Setup, BHOs, monitores de impressão,
/// pastas de inicialização, serviços, drivers, tarefas agendadas e assinaturas WMI permanentes.
/// Cada entrada é registrada com origem e caminho; os executáveis referenciados são analisados.
/// </summary>
public sealed class StartupInspector
{
    private readonly FileAnalyzer _analyzer;
    private readonly AnalyzeFileFunc _analyzeFile;
    private readonly Dictionary<string, FileAnalysisResult?> _analyzed = new(StringComparer.OrdinalIgnoreCase);

    private static readonly string[] AccessibilityBinaries = { "sethc.exe", "utilman.exe", "osk.exe", "narrator.exe", "magnify.exe", "displayswitch.exe", "atbroker.exe" };

    public StartupInspector(FileAnalyzer analyzer, AnalyzeFileFunc analyzeFile)
    {
        _analyzer = analyzer;
        _analyzeFile = analyzeFile;
    }

    public InspectionResult Inspect(CancellationToken ct)
    {
        var res = new InspectionResult();
        Step(res, "Chaves Run/RunOnce", () => RunKeys(res));
        Step(res, "Winlogon", () => Winlogon(res));
        Step(res, "AppInit_DLLs/AppCertDlls", () => AppInit(res));
        Step(res, "Image File Execution Options", () => Ifeo(res));
        Step(res, "BootExecute/LSA", () => SessionAndLsa(res));
        Step(res, "AutoRun do Prompt de Comando", () => CmdAutoRun(res));
        Step(res, "Active Setup", () => ActiveSetup(res));
        Step(res, "Extensões do Explorer/BHO", () => ExplorerHooks(res));
        Step(res, "Monitores de impressão", () => PrintMonitors(res));
        Step(res, "Pastas de inicialização", () => StartupFolders(res));
        ct.ThrowIfCancellationRequested();
        Step(res, "Serviços e drivers", () => Services(res, ct));
        ct.ThrowIfCancellationRequested();
        Step(res, "Tarefas agendadas", () => ScheduledTasks(res, ct));
        Step(res, "Assinaturas WMI permanentes", () => WmiSubscriptions(res));
        return res;
    }

    private static void Step(InspectionResult res, string name, Action a)
    {
        try { a(); res.Check("Inicialização", name, CheckStatus.Passed, "Verificado"); }
        catch (OperationCanceledException) { throw; }
        catch (UnauthorizedAccessException ex)
        {
            res.Check("Inicialização", name, CheckStatus.Inconclusive, "Acesso negado: " + ex.Message);
            res.Limitations.Add($"Inicialização/{name}: acesso negado — execute como administrador para cobertura completa.");
        }
        catch (Exception ex) { res.Check("Inicialização", name, CheckStatus.Inconclusive, $"{ex.GetType().Name}: {ex.Message}"); }
    }

    // ------------------------------------------------------------------ Registro

    private static IEnumerable<(RegistryKey hive, string hiveName, RegistryView view)> Hives(bool includeUser = true)
    {
        yield return (Registry.LocalMachine, "HKLM", RegistryView.Registry64);
        yield return (Registry.LocalMachine, "HKLM", RegistryView.Registry32);
        if (includeUser) yield return (Registry.CurrentUser, "HKCU", RegistryView.Registry64);
    }

    private static RegistryKey? Open(RegistryHive hive, RegistryView view, string path)
    {
        try { return RegistryKey.OpenBaseKey(hive, view).OpenSubKey(path, false); }
        catch (System.Security.SecurityException) { throw new UnauthorizedAccessException(path); }
    }

    private void RunKeys(InspectionResult res)
    {
        string[] paths =
        {
            @"Software\Microsoft\Windows\CurrentVersion\Run",
            @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            @"Software\Microsoft\Windows\CurrentVersion\RunOnceEx",
            @"Software\Microsoft\Windows\CurrentVersion\RunServices",
            @"Software\Microsoft\Windows\CurrentVersion\RunServicesOnce",
            @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
            @"Software\Microsoft\Windows NT\CurrentVersion\Windows"
        };
        foreach (var (hive, view) in new[] { (RegistryHive.LocalMachine, RegistryView.Registry64), (RegistryHive.LocalMachine, RegistryView.Registry32), (RegistryHive.CurrentUser, RegistryView.Registry64) })
        {
            foreach (var p in paths)
            {
                using var k = Open(hive, view, p);
                if (k == null) continue;
                string origin = $"{(hive == RegistryHive.LocalMachine ? "HKLM" : "HKCU")}\\{p}" + (view == RegistryView.Registry32 && hive == RegistryHive.LocalMachine ? " (32 bits)" : "");
                if (p.EndsWith(@"NT\CurrentVersion\Windows", StringComparison.Ordinal))
                {
                    foreach (var v in new[] { "Load", "Run" })
                        if (k.GetValue(v) is string s && s.Trim().Length > 0)
                            AddEntry(res, "Registro (Windows\\" + v + ")", origin, v, s, extraRisk: RiskLevel.Medium,
                                note: "Valor legado de inicialização raramente usado por software legítimo");
                    continue;
                }
                bool approved = true;
                foreach (var name in k.GetValueNames())
                {
                    var cmd = k.GetValue(name)?.ToString();
                    if (string.IsNullOrWhiteSpace(cmd)) continue;
                    approved = IsStartupApproved(hive, name);
                    AddEntry(res, "Registro (Run)", origin, name.Length == 0 ? "(padrão)" : name, cmd, enabled: approved);
                }
                foreach (var sub in k.GetSubKeyNames()) // RunOnceEx
                {
                    using var sk = k.OpenSubKey(sub);
                    if (sk == null) continue;
                    foreach (var name in sk.GetValueNames())
                        if (sk.GetValue(name) is string s && s.Length > 0)
                            AddEntry(res, "Registro (RunOnceEx)", origin + "\\" + sub, name, s);
                }
            }
        }
    }

    private static bool IsStartupApproved(RegistryHive hive, string name)
    {
        try
        {
            using var k = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64)
                .OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run");
            if (k?.GetValue(name) is byte[] b && b.Length > 0) return (b[0] & 1) == 0; // 02/06 = habilitado, 03/07 = desabilitado
        }
        catch { }
        return true;
    }

    private void Winlogon(InspectionResult res)
    {
        foreach (var (hive, hn) in new[] { (RegistryHive.LocalMachine, "HKLM"), (RegistryHive.CurrentUser, "HKCU") })
        {
            using var k = Open(hive, RegistryView.Registry64, @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon");
            if (k == null) continue;
            string origin = hn + @"\Software\Microsoft\Windows NT\CurrentVersion\Winlogon";
            if (k.GetValue("Shell") is string shell && shell.Length > 0)
            {
                bool ok = shell.Trim().Equals("explorer.exe", StringComparison.OrdinalIgnoreCase) || shell.Trim().Equals(Path.Combine(PathUtil.WindowsDir, "explorer.exe"), StringComparison.OrdinalIgnoreCase);
                AddEntry(res, "Winlogon Shell", origin, "Shell", shell, extraRisk: ok ? null : RiskLevel.High,
                    note: ok ? null : "O shell do Windows foi substituído/complementado — técnica de persistência conhecida");
            }
            if (k.GetValue("Userinit") is string ui && ui.Length > 0)
            {
                var parts = ui.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                bool ok = parts.All(p => Path.GetFileName(p).Equals("userinit.exe", StringComparison.OrdinalIgnoreCase));
                AddEntry(res, "Winlogon Userinit", origin, "Userinit", ui, extraRisk: ok ? null : RiskLevel.High,
                    note: ok ? null : "Programa adicional executado a cada logon via Userinit");
            }
            foreach (var v in new[] { "Taskman", "AppSetup", "VmApplet" })
                if (k.GetValue(v) is string s && s.Length > 0 && !(v == "VmApplet" && s.Contains("SystemPropertiesPerformance", StringComparison.OrdinalIgnoreCase)))
                    AddEntry(res, "Winlogon " + v, origin, v, s, extraRisk: RiskLevel.Medium);
            using var notify = k.OpenSubKey("Notify");
            if (notify != null)
                foreach (var sub in notify.GetSubKeyNames())
                {
                    using var nk = notify.OpenSubKey(sub);
                    if (nk?.GetValue("DLLName") is string dll)
                        AddEntry(res, "Winlogon Notify", origin + @"\Notify\" + sub, sub, dll, extraRisk: RiskLevel.Medium);
                }
        }
    }

    private void AppInit(InspectionResult res)
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var k = Open(RegistryHive.LocalMachine, view, @"Software\Microsoft\Windows NT\CurrentVersion\Windows");
            if (k?.GetValue("AppInit_DLLs") is string dlls && dlls.Trim().Length > 0)
            {
                bool load = k.GetValue("LoadAppInit_DLLs") is int l && l != 0;
                foreach (var dll in dlls.Split(new[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                    AddEntry(res, "AppInit_DLLs", $@"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows ({view})", "AppInit_DLLs", dll,
                        extraRisk: load ? RiskLevel.Medium : RiskLevel.Low, enabled: load,
                        note: "DLL carregada em todo processo que usa user32.dll" + (load ? "" : " (desativado: LoadAppInit_DLLs=0)"));
            }
        }
        using var ac = Open(RegistryHive.LocalMachine, RegistryView.Registry64, @"System\CurrentControlSet\Control\Session Manager\AppCertDlls");
        if (ac != null)
            foreach (var n in ac.GetValueNames())
                if (ac.GetValue(n) is string dll)
                    AddEntry(res, "AppCertDlls", @"HKLM\System\CurrentControlSet\Control\Session Manager\AppCertDlls", n, dll, extraRisk: RiskLevel.Medium,
                        note: "DLL carregada em processos que chamam CreateProcess");
    }

    private void Ifeo(InspectionResult res)
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var k = Open(RegistryHive.LocalMachine, view, @"Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options");
            if (k == null) continue;
            foreach (var exe in k.GetSubKeyNames())
            {
                using var sk = k.OpenSubKey(exe);
                if (sk?.GetValue("Debugger") is string dbg && dbg.Trim().Length > 0)
                {
                    bool access = AccessibilityBinaries.Contains(exe, StringComparer.OrdinalIgnoreCase);
                    AddEntry(res, "IFEO Debugger", $@"HKLM\...\Image File Execution Options\{exe}", exe, dbg,
                        extraRisk: access ? RiskLevel.Critical : RiskLevel.Medium,
                        note: access
                            ? "Backdoor de acessibilidade: o programa é executado na tela de logon, sem senha, com privilégio SYSTEM"
                            : $"Toda execução de {exe} é redirecionada para este programa");
                }
                if (sk?.GetValue("GlobalFlag") is int gf && (gf & 0x200) != 0)
                {
                    using var spe = Open(RegistryHive.LocalMachine, view, @"Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\" + exe);
                    if (spe?.GetValue("MonitorProcess") is string mon)
                        AddEntry(res, "SilentProcessExit", $@"HKLM\...\SilentProcessExit\{exe}", exe, mon, extraRisk: RiskLevel.High,
                            note: $"Programa executado sempre que {exe} encerra (técnica de persistência)");
                }
            }
        }
    }

    private void SessionAndLsa(InspectionResult res)
    {
        using (var sm = Open(RegistryHive.LocalMachine, RegistryView.Registry64, @"System\CurrentControlSet\Control\Session Manager"))
        {
            if (sm?.GetValue("BootExecute") is string[] be)
                foreach (var item in be.Where(s => s.Trim().Length > 0))
                {
                    bool std = item.Trim().Equals("autocheck autochk *", StringComparison.OrdinalIgnoreCase)
                               || item.StartsWith("autocheck autochk ", StringComparison.OrdinalIgnoreCase);
                    if (!std)
                        AddEntry(res, "BootExecute", @"HKLM\System\CurrentControlSet\Control\Session Manager", "BootExecute", item, extraRisk: RiskLevel.Medium,
                            note: "Programa nativo executado antes do Windows carregar (usado também por ferramentas de disco legítimas)");
                }
        }
        using var lsa = Open(RegistryHive.LocalMachine, RegistryView.Registry64, @"System\CurrentControlSet\Control\Lsa");
        if (lsa == null) return;
        var known = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { "msv1_0", "scecli", "rassfm", "kerberos", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", "negoexts", "livessp", "\"\"", "" };
        foreach (var v in new[] { "Authentication Packages", "Notification Packages", "Security Packages" })
            if (lsa.GetValue(v) is string[] pkgs)
                foreach (var pkg in pkgs.Where(p => !known.Contains(p.Trim())))
                {
                    var dll = Path.Combine(PathUtil.System32, pkg.Trim() + ".dll");
                    AddEntry(res, "LSA " + v, @"HKLM\System\CurrentControlSet\Control\Lsa", v, File.Exists(dll) ? dll : pkg, extraRisk: RiskLevel.Medium,
                        note: "Pacote carregado pelo LSASS (pode capturar senhas). Alguns produtos de segurança legítimos usam este ponto.");
                }
    }

    private void CmdAutoRun(InspectionResult res)
    {
        foreach (var (hive, hn) in new[] { (RegistryHive.LocalMachine, "HKLM"), (RegistryHive.CurrentUser, "HKCU") })
        {
            using var k = Open(hive, RegistryView.Registry64, @"Software\Microsoft\Command Processor");
            if (k?.GetValue("AutoRun") is string s && s.Trim().Length > 0)
                AddEntry(res, "Command Processor AutoRun", hn + @"\Software\Microsoft\Command Processor", "AutoRun", s, extraRisk: RiskLevel.Medium,
                    note: "Comando executado sempre que cmd.exe é aberto");
        }
    }

    private void ActiveSetup(InspectionResult res)
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var k = Open(RegistryHive.LocalMachine, view, @"Software\Microsoft\Active Setup\Installed Components");
            if (k == null) continue;
            foreach (var id in k.GetSubKeyNames())
            {
                using var sk = k.OpenSubKey(id);
                if (sk?.GetValue("StubPath") is string stub && stub.Trim().Length > 0 && !(sk.GetValue("IsInstalled") is int inst && inst == 0))
                    AddEntry(res, "Active Setup", $@"HKLM\Software\Microsoft\Active Setup\Installed Components\{id}", sk.GetValue("")?.ToString() ?? id, stub,
                        onlyReportIfFlagged: true);
            }
        }
    }

    private void ExplorerHooks(InspectionResult res)
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var bho = Open(RegistryHive.LocalMachine, view, @"Software\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects");
            if (bho != null)
                foreach (var clsid in bho.GetSubKeyNames())
                    if (ResolveClsid(clsid, view) is { } dll)
                        AddEntry(res, "Browser Helper Object", @"HKLM\...\Browser Helper Objects\" + clsid, clsid, dll);
            using var ssodl = Open(RegistryHive.LocalMachine, view, @"Software\Microsoft\Windows\CurrentVersion\ShellServiceObjectDelayLoad");
            if (ssodl != null)
                foreach (var n in ssodl.GetValueNames())
                    if (ssodl.GetValue(n) is string clsid && ResolveClsid(clsid, view) is { } dll)
                        AddEntry(res, "ShellServiceObjectDelayLoad", @"HKLM\...\ShellServiceObjectDelayLoad", n, dll, extraRisk: RiskLevel.Low);
            using var hooks = Open(RegistryHive.LocalMachine, view, @"Software\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks");
            if (hooks != null)
                foreach (var clsid in hooks.GetValueNames())
                    if (ResolveClsid(clsid, view) is { } dll)
                        AddEntry(res, "ShellExecuteHooks", @"HKLM\...\Explorer\ShellExecuteHooks", clsid, dll, extraRisk: RiskLevel.Low);
        }
    }

    private static string? ResolveClsid(string clsid, RegistryView view)
    {
        try
        {
            using var k = RegistryKey.OpenBaseKey(RegistryHive.ClassesRoot, view).OpenSubKey($@"CLSID\{clsid}\InprocServer32");
            return k?.GetValue("")?.ToString();
        }
        catch { return null; }
    }

    private void PrintMonitors(InspectionResult res)
    {
        using var k = Open(RegistryHive.LocalMachine, RegistryView.Registry64, @"System\CurrentControlSet\Control\Print\Monitors");
        if (k == null) return;
        foreach (var m in k.GetSubKeyNames())
        {
            using var sk = k.OpenSubKey(m);
            if (sk?.GetValue("Driver") is string drv && drv.Length > 0)
            {
                var path = Path.IsPathRooted(drv) ? drv : Path.Combine(PathUtil.System32, drv);
                AddEntry(res, "Monitor de impressão", @"HKLM\System\CurrentControlSet\Control\Print\Monitors\" + m, m, path, onlyReportIfFlagged: true);
            }
        }
    }

    private void StartupFolders(InspectionResult res)
    {
        var folders = new List<string>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
        };
        // Pastas de inicialização de todos os perfis acessíveis
        try
        {
            foreach (var profile in Directory.GetDirectories(PathUtil.UsersRoot))
                folders.Add(Path.Combine(profile, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
        }
        catch { }
        foreach (var folder in folders.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(folder)) continue;
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(folder, "*", new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false }).ToList(); }
            catch (UnauthorizedAccessException) { res.NotExamined.Add(new NotExaminedItem(folder, "Acesso negado à pasta de inicialização")); continue; }
            foreach (var f in files)
            {
                if (Path.GetFileName(f).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                string cmd = f;
                if (f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                {
                    // Analisa o atalho em si e o destino
                    AnalyzeAndAttach(res, f, "Pasta de inicialização", folder);
                    try
                    {
                        var info = Analysis.Heuristics.LnkAnalyzer.Parse(File.ReadAllBytes(f));
                        if (info != null && info.Target.Length > 0) cmd = $"\"{info.Target}\" {info.Arguments}";
                    }
                    catch { }
                }
                AddEntry(res, "Pasta de inicialização", folder, Path.GetFileName(f), cmd);
            }
        }
    }

    private void Services(InspectionResult res, CancellationToken ct)
    {
        using var root = Open(RegistryHive.LocalMachine, RegistryView.Registry64, @"System\CurrentControlSet\Services");
        if (root == null) return;
        foreach (var name in root.GetSubKeyNames())
        {
            ct.ThrowIfCancellationRequested();
            using var k = root.OpenSubKey(name);
            if (k == null) continue;
            if (k.GetValue("Type") is not int type || k.GetValue("Start") is not int start) continue;
            if (k.GetValue("ImagePath") is not string imagePath || imagePath.Length == 0) continue;
            bool driver = (type & 0x3) != 0;      // 1 = kernel, 2 = sistema de arquivos
            bool service = (type & 0x30) != 0;    // 0x10 próprio, 0x20 compartilhado
            if (!driver && !service) continue;
            if (start > 2 && !driver) continue;   // serviços manuais/desativados não iniciam sozinhos
            if (start == 4) continue;             // desativado

            string kind = driver ? "Driver" : "Serviço";
            string startText = start switch { 0 => "boot", 1 => "sistema", 2 => "automático", 3 => "sob demanda", _ => start.ToString() };
            string origin = @"HKLM\System\CurrentControlSet\Services\" + name + $" (início: {startText})";
            string command = imagePath;

            if (service && imagePath.Contains("svchost.exe", StringComparison.OrdinalIgnoreCase))
            {
                using var pk = k.OpenSubKey("Parameters");
                var sdll = pk?.GetValue("ServiceDll", null, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString() ?? k.GetValue("ServiceDll")?.ToString();
                if (sdll != null) command = Environment.ExpandEnvironmentVariables(sdll);
            }

            var resolved = ResolveServicePath(command, driver);
            if (driver && start == 3 && resolved != null && PathUtil.IsUnder(resolved, PathUtil.WindowsDir))
                continue; // drivers sob demanda do próprio Windows: muitos e pouco relevantes
            RiskLevel? extra = null;
            string? note = null;
            if (resolved != null && driver && !PathUtil.IsUnder(resolved, PathUtil.WindowsDir) && !PathUtil.IsUnder(resolved, PathUtil.ProgramFiles)
                && !PathUtil.IsUnder(resolved, PathUtil.ProgramFilesX86) && !PathUtil.IsUnder(resolved, PathUtil.ProgramData))
            {
                extra = RiskLevel.Medium;
                note = "Driver fora das pastas padrão";
            }
            if (resolved != null && PathUtil.IsUserWritableUnusualLocation(resolved))
            {
                extra = RiskLevel.High;
                note = $"{kind} executado a partir de pasta gravável por usuários";
            }
            AddEntry(res, kind, origin, name + (k.GetValue("DisplayName") is string dn && !dn.StartsWith('@') ? $" ({dn})" : ""), command,
                extraRisk: extra, note: note, resolvedOverride: resolved, isDriver: driver);
        }
    }

    private static string? ResolveServicePath(string imagePath, bool driver)
    {
        var p = imagePath.Trim();
        if (driver)
        {
            p = Native.SysNative.NormalizeNtPath(p.Trim('"'));
            if (!Path.IsPathRooted(p)) p = Path.Combine(PathUtil.WindowsDir, p);
            return p;
        }
        return PathUtil.ExtractExecutable(p);
    }

    private void ScheduledTasks(InspectionResult res, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(Path.Combine(PathUtil.System32, "schtasks.exe"), "/query /xml ONE")
        {
            UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true,
            StandardOutputEncoding = System.Text.Encoding.Unicode
        };
        string xml;
        using (var proc = Process.Start(psi)!)
        {
            var outTask = proc.StandardOutput.ReadToEndAsync(ct);
            if (!proc.WaitForExit(120_000)) { try { proc.Kill(); } catch { } throw new TimeoutException("schtasks não respondeu"); }
            xml = outTask.GetAwaiter().GetResult();
        }
        if (xml.Length > 0 && xml[0] != '<')
        {
            // Saída pode vir em outra codificação conforme a versão do Windows
            int idx = xml.IndexOf('<');
            if (idx > 0) xml = xml[idx..];
        }
        var doc = XDocument.Parse(xml, LoadOptions.None);
        string? currentName = null;
        int count = 0;
        foreach (var node in doc.Root!.Nodes())
        {
            ct.ThrowIfCancellationRequested();
            if (node is XComment c) { currentName = c.Value.Trim(); continue; }
            if (node is not XElement task) continue;
            XNamespace ns = task.Name.Namespace;
            bool enabled = !string.Equals(task.Element(ns + "Settings")?.Element(ns + "Enabled")?.Value, "false", StringComparison.OrdinalIgnoreCase);
            bool hidden = string.Equals(task.Element(ns + "Settings")?.Element(ns + "Hidden")?.Value, "true", StringComparison.OrdinalIgnoreCase);
            var author = task.Element(ns + "RegistrationInfo")?.Element(ns + "Author")?.Value;
            foreach (var exec in task.Element(ns + "Actions")?.Elements(ns + "Exec") ?? Enumerable.Empty<XElement>())
            {
                var cmd = exec.Element(ns + "Command")?.Value ?? "";
                var args = exec.Element(ns + "Arguments")?.Value ?? "";
                var full = cmd.Contains(' ') && !cmd.StartsWith('"') ? $"\"{cmd}\" {args}" : $"{cmd} {args}";
                bool microsoftTask = currentName?.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase) == true;
                count++;
                AddEntry(res, "Tarefa agendada", currentName ?? "(sem nome)", (currentName ?? "?") + (author != null ? $" — autor: {author}" : ""),
                    full.Trim(), enabled: enabled, onlyReportIfFlagged: microsoftTask,
                    note: hidden && !microsoftTask ? "Tarefa marcada como oculta" : null);
            }
        }
        res.Check("Inicialização", "Tarefas agendadas lidas", CheckStatus.Passed, $"{count} ações de execução");
        HiddenTasksCheck(res);
    }

    /// <summary>
    /// Tarefas sem o valor "SD" (descritor de segurança) na TaskCache ficam invisíveis para schtasks e para o
    /// Agendador — técnica usada por malware (ex.: Tarrask). Requer administrador.
    /// </summary>
    private static void HiddenTasksCheck(InspectionResult res)
    {
        try
        {
            using var tree = Registry.LocalMachine.OpenSubKey(@"Software\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree");
            if (tree == null) { res.Check("Inicialização", "Tarefas ocultas (TaskCache)", CheckStatus.Inconclusive, "Chave inacessível"); return; }
            var hidden = new List<string>();
            void Walk(RegistryKey k, string path)
            {
                foreach (var sub in k.GetSubKeyNames())
                {
                    using var sk = k.OpenSubKey(sub);
                    if (sk == null) continue;
                    var names = sk.GetValueNames();
                    if (names.Contains("Id", StringComparer.OrdinalIgnoreCase) && !names.Contains("SD", StringComparer.OrdinalIgnoreCase))
                        hidden.Add(path + "\\" + sub);
                    Walk(sk, path + "\\" + sub);
                }
            }
            Walk(tree, "");
            if (hidden.Count == 0)
                res.Check("Inicialização", "Tarefas ocultas (TaskCache)", CheckStatus.Passed, "Nenhuma tarefa sem descritor de segurança");
            else
            {
                res.Check("Inicialização", "Tarefas ocultas (TaskCache)", CheckStatus.Detected, string.Join(", ", hidden));
                foreach (var t in hidden)
                {
                    var f = FindingFactory.Create("Tarefa agendada oculta (descritor de segurança removido)", ThreatCategory.Backdoor, RiskLevel.High, 80,
                        FindingKind.Suspicious, FindingSource.Startup, @"HKLM\...\Schedule\TaskCache\Tree" + t);
                    f.Evidence.Add(new Evidence(DetectionMethod.CrossView, "A tarefa existe no registro do Agendador mas foi tornada invisível (valor SD ausente)",
                        "Técnica de ocultação documentada em campanhas reais (Tarrask/HAFNIUM)."));
                    f.RecommendedAction = "Investigue a ação da tarefa no Registro (TaskCache\\Tasks\\{Id}) e remova-a se não for reconhecida.";
                    res.Findings.Add(f);
                }
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        {
            res.Check("Inicialização", "Tarefas ocultas (TaskCache)", CheckStatus.Inconclusive, "Requer administrador");
        }
    }

    private void WmiSubscriptions(InspectionResult res)
    {
        try
        {
            var scope = new System.Management.ManagementScope(@"\\.\root\subscription");
            scope.Connect();
            using var consumers = new System.Management.ManagementObjectSearcher(scope, new System.Management.ObjectQuery("SELECT * FROM __EventConsumer"));
            int n = 0;
            foreach (System.Management.ManagementObject mo in consumers.Get())
            {
                n++;
                var cls = mo.ClassPath.ClassName;
                var name = mo["Name"]?.ToString() ?? "?";
                string? cmd = cls switch
                {
                    "CommandLineEventConsumer" => mo["CommandLineTemplate"]?.ToString() ?? mo["ExecutablePath"]?.ToString(),
                    "ActiveScriptEventConsumer" => "[" + mo["ScriptingEngine"] + "] " + (mo["ScriptText"]?.ToString() ?? mo["ScriptFileName"]?.ToString()),
                    _ => null
                };
                if (cmd == null) continue;
                bool knownBenign = name.Equals("SCM Event Log Consumer", StringComparison.OrdinalIgnoreCase);
                if (knownBenign) continue;
                AddEntry(res, "Assinatura WMI permanente (" + cls + ")", @"root\subscription", name, cmd, extraRisk: RiskLevel.High,
                    note: "Consumidores WMI executam código em resposta a eventos do sistema — persistência 'sem arquivo' muito usada por malware");
            }
            res.Check("Inicialização", "Consumidores WMI", CheckStatus.Passed, $"{n} consumidor(es) encontrados");
        }
        catch (System.Management.ManagementException ex) when (ex.ErrorCode == System.Management.ManagementStatus.AccessDenied)
        {
            throw new UnauthorizedAccessException("root\\subscription");
        }
    }

    // ------------------------------------------------------------------ comum

    private void AddEntry(InspectionResult res, string kind, string origin, string name, string command,
        RiskLevel? extraRisk = null, string? note = null, bool enabled = true, bool onlyReportIfFlagged = false,
        string? resolvedOverride = null, bool isDriver = false)
    {
        var resolved = resolvedOverride ?? PathUtil.ExtractExecutable(command);
        var entry = new StartupEntry
        {
            Kind = kind, Origin = origin, Name = name, Command = command, ResolvedPath = resolved, Enabled = enabled, Note = note,
            FileExists = resolved != null && File.Exists(resolved)
        };
        string location = $"{kind}: {origin} → {name}";
        var findings = new List<Finding>();

        // Linha de comando (scripts, LOLBins)
        var ind = _analyzer.AnalyzeCommandLine(command);
        if (FindingFactory.FromIndicators("Inicialização com comando suspeito", ind, FindingSource.Startup, location, null, 45) is { } cf)
        {
            cf.Properties["command"] = command;
            findings.Add(cf);
        }

        // Arquivo referenciado
        FileAnalysisResult? fr = null;
        if (entry.FileExists && resolved != null)
        {
            fr = AnalyzeAndAttach(res, resolved, kind, location, findings);
            var sig = fr?.Details?.Signature ?? AuthenticodeVerifier.Verify(resolved);
            entry.SignatureStatus = sig.Status;
            entry.Publisher = sig.Signer ?? fr?.Details?.CompanyName;

            // Driver carregável sem assinatura válida
            if (isDriver && sig.Status != SignatureStatus.Valid)
            {
                var f = FindingFactory.Create("Driver sem assinatura digital válida", ThreatCategory.Rootkit, RiskLevel.High, 65, FindingKind.Suspicious,
                    FindingSource.Startup, location, resolved);
                f.Evidence.Add(new Evidence(DetectionMethod.DigitalSignature, "Assinatura: " + sig.Status.ToPt(),
                    "O Windows de 64 bits exige drivers assinados; drivers sem assinatura válida indicam modo de teste ou contorno da proteção."));
                f.RecommendedAction = "Identifique o fabricante do driver. Se desconhecido, desative o serviço e investigue.";
                findings.Add(f);
            }
            // Executável não assinado iniciando de local incomum (persistência + local)
            else if (!isDriver && sig.Status != SignatureStatus.Valid && PathUtil.IsUserWritableUnusualLocation(resolved) && (fr?.Findings.Count ?? 0) == 0)
            {
                var f = FindingFactory.Create("Programa sem assinatura iniciando automaticamente de pasta temporária/perfil", ThreatCategory.Suspicious,
                    RiskLevel.Medium, 45, FindingKind.Suspicious, FindingSource.Startup, location, resolved);
                f.Evidence.Add(new Evidence(DetectionMethod.Location, "Persistência apontando para local gravável por qualquer processo do usuário", resolved));
                f.Evidence.Add(new Evidence(DetectionMethod.DigitalSignature, "Assinatura: " + sig.Status.ToPt()));
                f.RecommendedAction = "Verifique se reconhece o programa. Desconhecido: desative a entrada e coloque o arquivo em quarentena.";
                findings.Add(f);
            }
        }
        else if (resolved != null && !entry.FileExists && command.Trim().Length > 0)
        {
            entry.Note = (entry.Note != null ? entry.Note + "; " : "") + "Arquivo de destino não encontrado (entrada órfã)";
        }

        if (extraRisk is { } er && (er >= RiskLevel.Medium || findings.Count > 0))
        {
            bool signedMs = entry.SignatureStatus == SignatureStatus.Valid && (entry.Publisher?.StartsWith("Microsoft", StringComparison.Ordinal) ?? false);
            var risk = signedMs && er < RiskLevel.Critical ? RiskLevel.Low : er;
            if (risk >= RiskLevel.Medium || note != null)
            {
                var f = FindingFactory.Create($"Persistência em ponto sensível: {kind}", ThreatCategory.Suspicious, risk,
                    er == RiskLevel.Critical ? 85 : er == RiskLevel.High ? 65 : 45,
                    er >= RiskLevel.High ? FindingKind.Suspicious : FindingKind.Informational, FindingSource.Startup, location, entry.FileExists ? resolved : null);
                f.Evidence.Add(new Evidence(DetectionMethod.Configuration, note ?? $"Entrada em {kind}", command));
                if (entry.SignatureStatus != SignatureStatus.NotChecked)
                    f.Evidence.Add(new Evidence(DetectionMethod.DigitalSignature, "Assinatura do destino: " + entry.SignatureStatus.ToPt(), entry.Publisher));
                f.RecommendedAction = er == RiskLevel.Critical
                    ? "Remova a entrada imediatamente (após conferir) e investigue acesso não autorizado ao computador."
                    : "Confirme se a entrada pertence a software instalado por você; caso contrário, remova-a.";
                if (er == RiskLevel.Critical) f.Category = ThreatCategory.Backdoor;
                findings.Add(f);
            }
        }

        entry.Risk = findings.Count == 0 ? RiskLevel.Info : findings.Max(f => f.Risk);
        if (onlyReportIfFlagged && findings.Count == 0) return;
        res.StartupEntries.Add(entry);
        res.Findings.AddRange(findings);
    }

    private FileAnalysisResult? AnalyzeAndAttach(InspectionResult res, string path, string kind, string location, List<Finding>? sink = null)
    {
        if (_analyzed.TryGetValue(path, out var cached)) return cached;
        var fr = _analyzeFile(path);
        _analyzed[path] = fr;
        if (fr == null) return null;
        if (fr.Examined) res.FilesExamined++;
        else if (fr.NotExaminedReason != null) res.NotExamined.Add(new NotExaminedItem(path, fr.NotExaminedReason, fr.ErrorCode));
        foreach (var f in fr.Findings)
        {
            f.Source = FindingSource.Startup;
            f.Properties["startup"] = location;
            // Persistência ativa eleva a relevância de um arquivo já suspeito
            if (f.Kind == FindingKind.Suspicious && f.Risk == RiskLevel.Medium && f.Confidence >= 55) f.Risk = RiskLevel.High;
            f.Evidence.Add(new Evidence(DetectionMethod.Configuration, $"Executado automaticamente via {kind}", location));
            (sink ?? res.Findings).Add(f);
        }
        return fr;
    }
}
