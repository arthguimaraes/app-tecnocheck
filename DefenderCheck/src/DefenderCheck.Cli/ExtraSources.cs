using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Text;
using System.Text.Json;
using DefenderCheck.Core.Models;
using DefenderCheck.Core.Security;
using DefenderCheck.Core.Storage;
using DefenderCheck.ThreatIntel.Updates;

namespace DefenderCheck.Cli;

/// <summary>Chave de API genérica guardada com DPAPI (escopo do usuário): malshare, otx...</summary>
internal static class NamedKey
{
    private static string File(DataPaths p, string name) => Path.Combine(p.Keys, name + ".key");
    public static void Save(DataPaths p, string name, string key)
    {
        Directory.CreateDirectory(p.Keys);
        System.IO.File.WriteAllBytes(File(p, name), Dpapi.Protect(Encoding.UTF8.GetBytes(key), machineScope: false));
    }
    public static string? Load(DataPaths p, string name)
    {
        try { return System.IO.File.Exists(File(p, name)) ? Encoding.UTF8.GetString(Dpapi.Unprotect(System.IO.File.ReadAllBytes(File(p, name)))) : null; }
        catch { return null; }
    }
    public static void Delete(DataPaths p, string name) { try { System.IO.File.Delete(File(p, name)); } catch { } }
    public static bool Valid(string k) => k.Length is >= 16 and <= 128 && k.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');
}

internal static class SecureHttp
{
    public static HttpClient Create(TimeSpan timeout)
    {
        var h = new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            AllowAutoRedirect = false,
            SslOptions = new SslClientAuthenticationOptions
            { EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13 }
        };
        var c = new HttpClient(h, disposeHandler: true) { Timeout = timeout };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("DefenderCheck/" + Core.EngineInfo.Version);
        return c;
    }
    public static async Task<JsonDocument> GetJson(HttpClient http, HttpRequestMessage req, CancellationToken ct)
    {
        using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
        if (resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden) throw new InvalidDataException($"chave recusada (HTTP {(int)resp.StatusCode})");
        if (!resp.IsSuccessStatusCode) throw new InvalidDataException($"HTTP {(int)resp.StatusCode}");
        await using var s = await resp.Content.ReadAsStreamAsync(ct);
        using var lim = new FeedImporter.LimitedStream(s, 256L * 1024 * 1024);
        return await JsonDocument.ParseAsync(lim, default, ct);
    }
}

/// <summary>
/// Fontes extras do banco: MalShare (hashes das últimas 24 h) e AlienVault OTX (pulsos da comunidade).
/// As chaves vão só em cabeçalho/consulta HTTPS para os hosts fixos e nunca aparecem em mensagens.
/// </summary>
internal static class ExtraFeeds
{
    public const string MalShareSrc = "malshare";
    public const string OtxSrc = "otx";

    private static bool IsSha(string s) => s.Length == 64 && s.All(Uri.IsHexDigit);

    // ---------- MalShare ----------
    public static async Task<int> MalShare(string key, FeedData data, Action<string> log, CancellationToken ct)
    {
        using var http = SecureHttp.Create(TimeSpan.FromMinutes(3));
        var url = "https://malshare.com/api.php?api_key=" + Uri.EscapeDataString(key) + "&action=getlist";
        JsonDocument doc;
        try { doc = await SecureHttp.GetJson(http, new HttpRequestMessage(HttpMethod.Get, url), ct); }
        catch (Exception ex) when (ex is not OperationCanceledException) { throw new InvalidDataException(ex.Message.Replace(key, "***")); }
        int n = 0;
        var seen = new HashSet<string>();
        using (doc)
        {
            // formato: lista de objetos com md5/sha1/sha256 (aceita também lista de strings)
            void Walk(JsonElement e)
            {
                switch (e.ValueKind)
                {
                    case JsonValueKind.Array: foreach (var x in e.EnumerateArray()) Walk(x); break;
                    case JsonValueKind.Object: foreach (var p in e.EnumerateObject()) Walk(p.Value); break;
                    case JsonValueKind.String:
                        var v = (e.GetString() ?? "").Trim().ToLowerInvariant();
                        if (IsSha(v) && seen.Add(v)) { data.Hashes.Add((v, "MalShare.Amostra", ThreatCategory.GenericMalware, MalShareSrc)); n++; }
                        break;
                }
            }
            Walk(doc.RootElement);
        }
        log($"  malshare: {n:N0} hashes (últimas 24 h)");
        return n;
    }

    // ---------- AlienVault OTX ----------
    private static readonly string[] OtxBusca =
    {
        "Lumma", "RedLine", "Vidar", "StealC", "AsyncRAT", "Remcos", "XWorm", "njRAT", "DCRat", "AgentTesla",
        "FormBook", "Grandoreiro", "Mekotio", "Casbaneiro", "Astaroth", "Coyote banking", "Amadey", "SmokeLoader", "STOP Djvu", "XMRig"
    };

    public static async Task<int> Otx(string key, DataPaths paths, FeedData data, Action<string> log, CancellationToken ct)
    {
        using var http = SecureHttp.Create(TimeSpan.FromMinutes(2));
        HttpRequestMessage Req(string url) { var r = new HttpRequestMessage(HttpMethod.Get, url); r.Headers.Add("X-OTX-API-KEY", key); return r; }
        var stamp = Path.Combine(paths.Root, "otx-desde.txt");
        var desde = DateTime.UtcNow.AddDays(-30);
        try { if (System.IO.File.Exists(stamp) && DateTime.TryParse(System.IO.File.ReadAllText(stamp).Trim(), null, System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out var d) && d > desde) desde = d.AddDays(-1); } catch { }
        var inicio = DateTime.UtcNow;
        int n = 0, pulsos = 0;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddInd(JsonElement ind, string nome)
        {
            if (!ind.TryGetProperty("indicator", out var iv) || !ind.TryGetProperty("type", out var tv)) return;
            var v = (iv.GetString() ?? "").Trim();
            if (!seen.Add(v)) return;
            switch (tv.GetString())
            {
                case "FileHash-SHA256":
                    v = v.ToLowerInvariant();
                    if (IsSha(v)) { data.Hashes.Add((v, nome, ThreatCategory.GenericMalware, OtxSrc)); n++; }
                    break;
                case "domain" or "hostname":
                    v = v.TrimEnd('.').ToLowerInvariant();
                    if (v.Contains('.') && v.Length <= 253 && v.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_')) { data.Domains.Add((v, OtxSrc, nome)); n++; }
                    break;
                case "IPv4":
                    if (IPAddress.TryParse(v, out var ip) && DefenderCheck.ThreatIntel.IocStore.IsPublicAddress(ip)) { data.Ips.Add((ip.ToString(), OtxSrc, nome)); n++; }
                    break;
            }
        }
        static string Nome(JsonElement p)
        {
            var s = p.TryGetProperty("name", out var nm) ? nm.GetString() ?? "" : "";
            s = s.Trim(); if (s.Length == 0) s = "OTX"; return s.Length > 80 ? s[..80] : s;
        }

        // 1) pulsos assinados (quem a conta segue), desde a última atualização
        string? next = $"https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&modified_since={Uri.EscapeDataString(desde.ToString("yyyy-MM-ddTHH:mm:ss"))}";
        for (int pag = 0; next != null && pag < 40; pag++)
        {
            if (!next.StartsWith("https://otx.alienvault.com/", StringComparison.OrdinalIgnoreCase)) break;
            using var doc = await SecureHttp.GetJson(http, Req(next), ct);
            next = doc.RootElement.TryGetProperty("next", out var nx) && nx.ValueKind == JsonValueKind.String ? nx.GetString() : null;
            if (!doc.RootElement.TryGetProperty("results", out var res)) break;
            foreach (var p in res.EnumerateArray())
            {
                pulsos++;
                var nome = Nome(p);
                if (p.TryGetProperty("indicators", out var inds)) foreach (var ind in inds.EnumerateArray()) AddInd(ind, nome);
            }
        }
        log($"  otx: {pulsos:N0} pulso(s) assinados");

        // 2) busca automática por famílias comuns em PCs (não precisa escolher pulso por pulso)
        var vistos = new HashSet<string>();
        foreach (var q in OtxBusca)
        {
            ct.ThrowIfCancellationRequested();
            JsonDocument sd;
            try { sd = await SecureHttp.GetJson(http, Req($"https://otx.alienvault.com/api/v1/search/pulses?q={Uri.EscapeDataString(q)}&sort=-modified&limit=5&page=1"), ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) { log($"  otx busca '{q}': {ex.Message}"); continue; }
            using (sd)
            {
                if (!sd.RootElement.TryGetProperty("results", out var res)) continue;
                foreach (var p in res.EnumerateArray())
                {
                    if (!p.TryGetProperty("id", out var idv) || idv.GetString() is not { } id || id.Length != 24 || !id.All(Uri.IsHexDigit) || !vistos.Add(id)) continue;
                    if (p.TryGetProperty("modified", out var mv) && DateTime.TryParse(mv.GetString(), out var mod) && mod < DateTime.UtcNow.AddDays(-180)) continue;
                    var nome = Nome(p);
                    try
                    {
                        using var idoc = await SecureHttp.GetJson(http, Req($"https://otx.alienvault.com/api/v1/pulses/{id}/indicators?limit=2000"), ct);
                        if (idoc.RootElement.TryGetProperty("results", out var inds)) foreach (var ind in inds.EnumerateArray()) AddInd(ind, nome);
                        pulsos++;
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException) { log($"  otx pulso {id[..8]}: {ex.Message}"); }
                }
            }
        }
        try { Directory.CreateDirectory(paths.Root); System.IO.File.WriteAllText(stamp, inicio.ToString("o")); } catch { }
        log($"  otx: {n:N0} indicadores de {pulsos:N0} pulso(s)");
        return n;
    }
}

/// <summary>
/// Segunda opinião de "arquivo legítimo conhecido": CIRCL hashlookup (inclui a base NSRL do NIST).
/// Só os SHA-256 de arquivos com ocorrência fraca (heurística/regra, sem hash de malware) são consultados.
/// Achou como legítimo e sem marca de malicioso: a ocorrência vira informativa.
/// </summary>
internal static class KnownGood
{
    public static async Task<int> ApplyAsync(ScanReport report, Action<string>? log, CancellationToken ct)
    {
        var alvo = report.Findings
            .Where(f => f.Sha256 is { Length: 64 } && f.Kind is FindingKind.Suspicious or FindingKind.PotentiallyUnwanted or FindingKind.Informational
                        && !f.Evidence.Any(e => e.Method is DetectionMethod.HashMatch or DetectionMethod.OsAntivirusBlock or DetectionMethod.AmsiProvider))
            .GroupBy(f => f.Sha256!.ToLowerInvariant()).Take(60).ToList();
        if (alvo.Count == 0) return 0;
        int n = 0;
        try
        {
            using var http = SecureHttp.Create(TimeSpan.FromSeconds(8));
            using var gate = new SemaphoreSlim(4);
            await Task.WhenAll(alvo.Select(async g =>
            {
                await gate.WaitAsync(ct);
                try
                {
                    using var req = new HttpRequestMessage(HttpMethod.Get, "https://hashlookup.circl.lu/lookup/sha256/" + g.Key);
                    using var resp = await http.SendAsync(req, ct);
                    if (resp.StatusCode != HttpStatusCode.OK) return;
                    using var doc = await JsonDocument.ParseAsync(await resp.Content.ReadAsStreamAsync(ct), default, ct);
                    var r = doc.RootElement;
                    if (r.TryGetProperty("KnownMalicious", out _)) return;
                    string prod = r.TryGetProperty("ProductCode", out var pc) && pc.TryGetProperty("ProductName", out var pn) ? pn.GetString() ?? "" : "";
                    string nome = r.TryGetProperty("FileName", out var fn) ? fn.GetString() ?? "" : "";
                    lock (report)
                    {
                        foreach (var f in g)
                        {
                            f.Kind = FindingKind.Informational;
                            f.Risk = RiskLevel.Info;
                            f.Evidence.Add(new Evidence(DetectionMethod.Reputation, "Arquivo legítimo conhecido (CIRCL hashlookup / NSRL): provável falso positivo",
                                string.Join(" — ", new[] { prod, nome }.Where(s => s.Length > 0))));
                            n++;
                        }
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { }
                finally { gate.Release(); }
            }));
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { log?.Invoke("Consulta de arquivos legítimos (CIRCL) indisponível: " + ex.Message); }
        return n;
    }
}
