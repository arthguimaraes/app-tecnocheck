using System.Diagnostics;
using System.Text;
using Microsoft.Win32;
using DefenderCheck.Core.Storage;

namespace DefenderCheck.Cli;

public sealed record LeftoverRef(string Id, string Kind, string Where, string Name, string Command);

/// <summary>
/// Sobras de um arquivo isolado: o que ainda tenta iniciá-lo (Run/RunOnce, pasta Inicializar, tarefa agendada, serviço).
/// A limpeza é a menos destrutiva possível e reversível: valores do Registro vão para um backup em texto antes de sair,
/// atalhos são movidos para uma pasta de backup, tarefas são desativadas e serviços passam a "Desativado".
/// </summary>
internal static class Leftovers
{
    private static readonly (RegistryHive hive, RegistryView view, string key)[] RunKeys =
    {
        (RegistryHive.CurrentUser, RegistryView.Default, @"Software\Microsoft\Windows\CurrentVersion\Run"),
        (RegistryHive.CurrentUser, RegistryView.Default, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (RegistryHive.LocalMachine, RegistryView.Registry64, @"Software\Microsoft\Windows\CurrentVersion\Run"),
        (RegistryHive.LocalMachine, RegistryView.Registry64, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (RegistryHive.LocalMachine, RegistryView.Registry32, @"Software\Microsoft\Windows\CurrentVersion\Run"),
        (RegistryHive.LocalMachine, RegistryView.Registry32, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    };

    private static bool Refers(string? text, string path)
    {
        if (string.IsNullOrWhiteSpace(text)) return false;
        var t = Environment.ExpandEnvironmentVariables(text);
        return t.Contains(path, StringComparison.OrdinalIgnoreCase);
    }

    private static string HiveName(RegistryHive h, RegistryView v) => (h == RegistryHive.CurrentUser ? "HKCU" : "HKLM") + (v == RegistryView.Registry32 ? " (32 bits)" : "");

    public static List<LeftoverRef> Find(string path)
    {
        path = Path.GetFullPath(path);
        var res = new List<LeftoverRef>();
        // 1) Run / RunOnce
        foreach (var (hive, view, key) in RunKeys)
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var k = root.OpenSubKey(key);
                if (k == null) continue;
                foreach (var n in k.GetValueNames())
                {
                    var v = k.GetValue(n, null, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString();
                    if (Refers(v, path)) res.Add(new($"reg|{(int)hive}|{(int)view}|{key}|{n}", "Inicialização (Registro)", $@"{HiveName(hive, view)}\{key}", n, v!));
                }
            }
            catch { }
        }
        // 2) pastas Inicializar (atalhos e cópias)
        foreach (var dir in new[] { Environment.GetFolderPath(Environment.SpecialFolder.Startup), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup) })
        {
            try
            {
                if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;
                foreach (var f in Directory.EnumerateFiles(dir))
                {
                    bool hit = string.Equals(Path.GetFileName(f), Path.GetFileName(path), StringComparison.OrdinalIgnoreCase) && new FileInfo(f).Length == SafeLen(path);
                    if (!hit && f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) && new FileInfo(f).Length < 1 << 20)
                    {
                        var b = File.ReadAllBytes(f);
                        hit = Encoding.Unicode.GetString(b).Contains(path, StringComparison.OrdinalIgnoreCase)
                              || Encoding.Latin1.GetString(b).Contains(path, StringComparison.OrdinalIgnoreCase);
                    }
                    if (hit) res.Add(new("lnk|" + f, "Pasta Inicializar", dir, Path.GetFileName(f), f));
                }
            }
            catch { }
        }
        // 3) tarefas agendadas (XML em System32\Tasks; ler pode exigir administrador)
        var tasks = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Tasks");
        try
        {
            foreach (var f in Directory.EnumerateFiles(tasks, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }))
            {
                try
                {
                    if (new FileInfo(f).Length > 2 << 20) continue;
                    var x = File.ReadAllText(f);
                    if (!Refers(x, path)) continue;
                    var tn = "\\" + Path.GetRelativePath(tasks, f);
                    res.Add(new("task|" + tn, "Tarefa agendada", "Agendador de Tarefas", tn, ExtractExec(x)));
                }
                catch { }
            }
        }
        catch { }
        // 4) serviços
        try
        {
            using var svcs = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (svcs != null)
                foreach (var s in svcs.GetSubKeyNames())
                {
                    try
                    {
                        using var k = svcs.OpenSubKey(s);
                        var img = k?.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString();
                        if (Refers(img, path) && k?.GetValue("Start") is int st && st != 4)
                            res.Add(new("svc|" + s, "Serviço", "Serviços do Windows", s, img!));
                    }
                    catch { }
                }
        }
        catch { }
        return res;
    }

    private static long SafeLen(string p) { try { return new FileInfo(p).Length; } catch { return -1; } }
    private static string ExtractExec(string xml)
    {
        int i = xml.IndexOf("<Command>", StringComparison.OrdinalIgnoreCase), j = xml.IndexOf("</Command>", StringComparison.OrdinalIgnoreCase);
        var cmd = i >= 0 && j > i ? xml[(i + 9)..j] : "";
        i = xml.IndexOf("<Arguments>", StringComparison.OrdinalIgnoreCase); j = xml.IndexOf("</Arguments>", StringComparison.OrdinalIgnoreCase);
        if (i >= 0 && j > i) cmd += " " + xml[(i + 11)..j];
        return System.Net.WebUtility.HtmlDecode(cmd.Trim());
    }

    /// <summary>Limpa as sobras do arquivo. Retorna (limpos, falhas com motivo).</summary>
    public static (int ok, List<string> erros) Clean(string path, DataPaths paths)
    {
        var refs = Find(path);
        var erros = new List<string>();
        int ok = 0;
        var bdir = Path.Combine(paths.Root, "sobras-backup");
        Directory.CreateDirectory(bdir);
        var log = Path.Combine(bdir, "registro.txt");
        foreach (var r in refs)
        {
            try
            {
                var p = r.Id.Split('|');
                switch (p[0])
                {
                    case "reg":
                    {
                        using var root = RegistryKey.OpenBaseKey((RegistryHive)int.Parse(p[1]), (RegistryView)int.Parse(p[2]));
                        using var k = root.OpenSubKey(p[3], writable: true) ?? throw new InvalidOperationException("chave não encontrada");
                        var kind = k.GetValueKind(p[4]);
                        var v = k.GetValue(p[4], null, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString();
                        File.AppendAllText(log, $"{DateTime.Now:yyyy-MM-dd HH:mm}\tREGISTRO\t{r.Where}\t{p[4]}\t{kind}\t{v}{Environment.NewLine}");
                        k.DeleteValue(p[4], throwOnMissingValue: false);
                        break;
                    }
                    case "lnk":
                    {
                        var dest = Path.Combine(bdir, DateTime.Now.ToString("yyyyMMdd-HHmmss") + "_" + Path.GetFileName(p[1]));
                        File.Move(p[1], dest);
                        File.AppendAllText(log, $"{DateTime.Now:yyyy-MM-dd HH:mm}\tINICIALIZAR\t{p[1]}\tmovido para\t{dest}{Environment.NewLine}");
                        break;
                    }
                    case "task":
                    {
                        var psi = new ProcessStartInfo("schtasks.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
                        psi.ArgumentList.Add("/Change"); psi.ArgumentList.Add("/TN"); psi.ArgumentList.Add(p[1]); psi.ArgumentList.Add("/DISABLE");
                        using var pr = Process.Start(psi)!;
                        var err = pr.StandardError.ReadToEnd(); pr.WaitForExit(15000);
                        if (pr.ExitCode != 0) throw new InvalidOperationException(err.Trim().Length > 0 ? err.Trim() : "schtasks falhou (execute como administrador)");
                        File.AppendAllText(log, $"{DateTime.Now:yyyy-MM-dd HH:mm}\tTAREFA\t{p[1]}\tdesativada{Environment.NewLine}");
                        break;
                    }
                    case "svc":
                    {
                        using var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + p[1], writable: true) ?? throw new InvalidOperationException("serviço não encontrado");
                        var old = k.GetValue("Start");
                        File.AppendAllText(log, $"{DateTime.Now:yyyy-MM-dd HH:mm}\tSERVIÇO\t{p[1]}\tStart era {old}{Environment.NewLine}");
                        k.SetValue("Start", 4, RegistryValueKind.DWord);
                        break;
                    }
                }
                ok++;
            }
            catch (UnauthorizedAccessException) { erros.Add($"{r.Kind} \"{r.Name}\": acesso negado (execute o TecnoCheck como administrador)"); }
            catch (Exception ex) { erros.Add($"{r.Kind} \"{r.Name}\": {ex.Message}"); }
        }
        return (ok, erros);
    }
}

/// <summary>Segunda opinião: consulta um SHA-256 no VirusTotal (só o hash é enviado).</summary>
internal static class VtLookup
{
    public static async Task<object> Lookup(string key, string sha, CancellationToken ct)
    {
        using var http = SecureHttp.Create(TimeSpan.FromSeconds(30));
        using var req = new HttpRequestMessage(HttpMethod.Get, "https://www.virustotal.com/api/v3/files/" + sha);
        req.Headers.Add("x-apikey", key);
        using var resp = await http.SendAsync(req, ct);
        var link = "https://www.virustotal.com/gui/file/" + sha;
        if (resp.StatusCode == System.Net.HttpStatusCode.NotFound) return new { ev = "vt", found = false, link };
        if (resp.StatusCode == System.Net.HttpStatusCode.TooManyRequests) throw new InvalidDataException("limite de consultas da chave gratuita atingido (4 por minuto); tente de novo em instantes");
        if (!resp.IsSuccessStatusCode) throw new InvalidDataException($"VirusTotal respondeu HTTP {(int)resp.StatusCode}");
        using var doc = await System.Text.Json.JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync(ct), default, ct);
        var a = doc.RootElement.GetProperty("data").GetProperty("attributes");
        int St(string k) => a.TryGetProperty("last_analysis_stats", out var s) && s.TryGetProperty(k, out var v) && v.TryGetInt32(out var n) ? n : 0;
        string? label = a.TryGetProperty("popular_threat_classification", out var c) && c.TryGetProperty("suggested_threat_label", out var l) ? l.GetString() : null;
        string? nome = a.TryGetProperty("meaningful_name", out var mn) ? mn.GetString() : null;
        long? quando = a.TryGetProperty("last_analysis_date", out var d) && d.TryGetInt64(out var t) ? t : null;
        return new
        {
            ev = "vt", found = true, link, malicious = St("malicious"), suspicious = St("suspicious"), undetected = St("undetected"), harmless = St("harmless"),
            label, name = nome, date = quando is { } q ? DateTimeOffset.FromUnixTimeSeconds(q).ToLocalTime().ToString("dd/MM/yyyy") : null
        };
    }
}
