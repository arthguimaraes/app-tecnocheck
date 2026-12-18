using System.Net;
using System.Net.Security;
using System.Text.Json;
using System.Text.RegularExpressions;
using DefenderCheck.Core.Models;

namespace DefenderCheck.ThreatIntel.Updates;

/// <summary>
/// Importa indicadores (IoCs) de coleções do VirusTotal (API v3):
///   GET https://www.virustotal.com/api/v3/collections/{id}/download/{format}   (format = json, depois csv)
/// Se o download não estiver liberado para a chave (403/404), cai para as relações paginadas da coleção
/// (/collections/{id}/files, /domains, /ip_addresses). Só aceita www.virustotal.com por HTTPS com validação
/// completa do certificado; a chave vai no cabeçalho x-apikey e nunca aparece em mensagens.
/// Hashes: SHA-256 (64 hex). Domínios e IPs só são aceitos quando o próprio dado diz que é domínio/IP.
/// </summary>
public sealed partial class VtCollectionImporter
{
    private const string Host = "www.virustotal.com";
    private const string Base = "https://www.virustotal.com/api/v3/";
    private const long MaxDownload = 256L * 1024 * 1024;
    private const int MaxPages = 50;   // relações paginadas: até 50 páginas x 40 itens por tipo
    private readonly string _key;
    // cota da chave gratuita: 4 pedidos/min e ~500/dia. Pedidos espaçados e limite por execução (rodízio entre coleções).
    private int _usados;
    private DateTime _ultimo = DateTime.MinValue;
    public int MaxRequests { get; init; } = int.MaxValue;
    public int FilePages { get; init; } = MaxPages;
    public int OtherPages { get; init; } = MaxPages;
    public bool SkipDownload { get; init; }
    public TimeSpan Spacing { get; init; } = TimeSpan.Zero;
    public Func<string, string?>? NameCache { get; init; }
    /// <summary>Quantas coleções da lista foram processadas antes de a cota acabar.</summary>
    public int Processed { get; private set; }
    public bool BudgetExhausted { get; private set; }
    public Dictionary<string, string> Names { get; } = new();
    private sealed class BudgetException : Exception { }
    /// <summary>A chave atingiu a cota diaria do VirusTotal (429 persistente).</summary>
    public bool QuotaExceeded { get; private set; }

    [GeneratedRegex("^[A-Za-z0-9_\\-]{4,128}$")] private static partial Regex IdRx();
    [GeneratedRegex("^[0-9a-fA-F]{64}$")] private static partial Regex ShaRx();
    [GeneratedRegex("^(?=.{4,253}$)([a-z0-9](?:[a-z0-9\\-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$")] private static partial Regex DomRx();

    public VtCollectionImporter(string apiKey)
    {
        _key = (apiKey ?? "").Trim();
        if (!ValidKey(_key)) throw new ArgumentException("Chave do VirusTotal com formato inválido (esperado: 64 caracteres hexadecimais).");
    }

    public static bool ValidKey(string k) => k.Length is >= 32 and <= 128 && k.All(char.IsAsciiLetterOrDigit);
    public static bool ValidId(string id) => IdRx().IsMatch(id);

    public async Task<FeedData> DownloadAsync(IEnumerable<string> collectionIds, IProgress<string>? progress, CancellationToken ct)
    {
        var data = new FeedData();
        using var handler = new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            AllowAutoRedirect = false,
            SslOptions = new SslClientAuthenticationOptions { EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13 }
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(10) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("DefenderCheck/" + Core.EngineInfo.Version);
        http.DefaultRequestHeaders.Add("x-apikey", _key);

        foreach (var raw in collectionIds)
        {
            if (BudgetExhausted) break;
            var id = raw.Trim();
            if (id.Length == 0) { Processed++; continue; }
            if (!ValidId(id)) { data.Errors.Add($"ID de coleção inválido: {id}"); continue; }
            try
            {
                var name = NameCache?.Invoke(id) ?? await CollectionName(http, id, ct) ?? id;
                Names[id] = name;
                var fam = Clean(name);
                var src = "virustotal/" + id;
                progress?.Report($"VirusTotal: coleção \"{name}\"…");
                int before = data.Hashes.Count + data.Domains.Count + data.Ips.Count;
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                bool ok = false;
                foreach (var fmt in SkipDownload ? Array.Empty<string>() : new[] { "json", "csv" })
                {
                    var (status, body) = await Get(http, $"collections/{id}/download/{fmt}", ct);
                    if (status == HttpStatusCode.OK && body != null)
                    {
                        if (fmt == "json") ParseJson(body, fam, src, data, seen); else ParseCsv(body, fam, src, data, seen);
                        ok = data.Hashes.Count + data.Domains.Count + data.Ips.Count > before;
                        if (ok) { progress?.Report($"  download ({fmt}) concluído"); break; }
                    }
                    else if (status == HttpStatusCode.Unauthorized) throw new InvalidDataException("chave recusada pelo VirusTotal (HTTP 401) — confira a chave");
                    else progress?.Report($"  download {fmt}: HTTP {(int)status}{(status == HttpStatusCode.Forbidden ? " (recurso não liberado para esta chave)" : "")}");
                }
                if (!ok)
                {
                    progress?.Report("  tentando as listas da coleção (arquivos, domínios, IPs)…");
                    foreach (var rel in new[] { "files", "domains", "ip_addresses" })
                        await Relationship(http, id, rel, fam, src, data, seen, ct, rel == "files" ? FilePages : OtherPages);
                }
                int added = data.Hashes.Count + data.Domains.Count + data.Ips.Count - before;
                if (added == 0) throw new InvalidDataException("nenhum indicador válido (coleção vazia, privada ou sem acesso para esta chave)");
                data.Sources.Add(src);
                progress?.Report($"  {name}: {added:N0} indicadores");
                Processed++;
            }
            catch (BudgetException)
            {
                BudgetExhausted = true;
                // o que ja veio desta colecao fica; ela sera refeita no proximo rodizio
                progress?.Report(QuotaExceeded ? "  a chave do VirusTotal atingiu a cota do dia (cerca de 500 consultas); o rodízio continua na próxima atualização" : $"  cota desta atualização atingida ({_usados} pedidos); continua na próxima");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                data.Errors.Add($"VirusTotal {id}: {Redact(ex.Message)}");
                Processed++;
            }
        }
        if (data.Hashes.Count + data.Domains.Count + data.Ips.Count > 0 && !data.Sources.Any()) data.Sources.Add("virustotal");
        return data;
    }

    private string Redact(string s) => s.Replace(_key, "***");

    // famílias só de Android, macOS ou Linux: nunca batem com arquivos de um PC Windows (gastariam a cota à toa)
    private static readonly HashSet<string> NaoWindows = new(StringComparer.OrdinalIgnoreCase)
    {
        "Aberebot","AhMyth","Anatsa","AndroRAT","Anubis","BRATA","BingoMod","Cerberus","Chameleon","Coper","Copybara","CraxsRAT","ERMAC","Eventbot",
        "FluBot","FluHorse","GoatRAT","Godfather","Hook","Hydra","IRATA","Joker","MoqHao","SharkBot","SmsAgent","SoumniBot","SOVA","SpyMax","SpyNote",
        "TangleBot","Triada","TrickMo","Vultur","Xenomorph","Zanubis","Gigabud","Alien","Hermit","badbazaar","BrasDex","Slocker","DAAM","FurBall","Octo",
        "Gmera","Shlayer","SilverSparrow","EvilQuest","amosstealer","Aisuru","Bashlite","BPFDoor","Ebury","EnemyBot","mozi","prometei_elf","Rekoobe",
        "Symbiote","XOR DDoS","ZeroBot","Dark_Nexus","panchan","Echobot","SEASPY","SALTWATER","Brickstorm","AmpleBot","Gofing","ToxicEye","CryCryptor","Statc"
    };
    public static bool IsNonWindows(string name) => NaoWindows.Contains(name.Trim());

    /// <summary>Lista as coleções públicas de um usuário do VirusTotal (id, nome).</summary>
    public async Task<List<(string id, string name)>> ListUserCollections(string user, IProgress<string>? progress, CancellationToken ct)
    {
        if (!IdRx().IsMatch(user)) throw new ArgumentException("Nome de usuário inválido.");
        using var http = new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            SslOptions = new SslClientAuthenticationOptions { EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13 }
        }) { Timeout = TimeSpan.FromMinutes(2) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("DefenderCheck/" + Core.EngineInfo.Version);
        http.DefaultRequestHeaders.Add("x-apikey", _key);
        var res = new List<(string, string)>();
        string? cursor = null;
        for (int page = 0; page < 30; page++)
        {
            var (st, body) = await Get(http, $"users/{user}/collections?limit=40" + (cursor != null ? "&cursor=" + Uri.EscapeDataString(cursor) : ""), ct);
            if (st == HttpStatusCode.NotFound) throw new InvalidDataException($"usuário {user} não encontrado no VirusTotal");
            if (st == HttpStatusCode.Unauthorized) throw new InvalidDataException("chave recusada pelo VirusTotal (HTTP 401)");
            if (body == null) break;
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("data", out var arr) && arr.ValueKind == JsonValueKind.Array)
                foreach (var o in arr.EnumerateArray())
                {
                    var id = o.TryGetProperty("id", out var iv) ? iv.GetString() : null;
                    var nm = o.TryGetProperty("attributes", out var a) && a.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
                    if (id != null && ValidId(id)) res.Add((id, Clean(nm)));
                }
            progress?.Report($"  {res.Count} coleção(ões) listadas…");
            cursor = doc.RootElement.TryGetProperty("meta", out var m) && m.TryGetProperty("cursor", out var c) ? c.GetString() : null;
            if (string.IsNullOrEmpty(cursor)) break;
        }
        return res;
    }
    private static string Clean(string s) => Regex.Replace(s, "[\\t\\r\\n]", " ").Trim() is var c && c.Length > 80 ? c[..80] : c;

    private async Task<(HttpStatusCode, string?)> Get(HttpClient http, string rel, CancellationToken ct)
    {
        if (_usados >= MaxRequests) throw new BudgetException();
        _usados++;
        var espera = _ultimo + Spacing - DateTime.UtcNow;
        if (espera > TimeSpan.Zero) await Task.Delay(espera, ct);
        _ultimo = DateTime.UtcNow;
        var uri = new Uri(Base + rel);
        if (uri.Scheme != Uri.UriSchemeHttps || !uri.Host.Equals(Host, StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException("host não permitido");
        for (int tentativa = 0; ; tentativa++)
        {
            using var resp = await http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct);
            // chave gratuita: 4 pedidos por minuto
            if (resp.StatusCode == HttpStatusCode.TooManyRequests)
            {
                // 1 nova tentativa (limite por minuto); se continuar 429 e a cota do dia: para o rodizio
                if (tentativa < 1) { await Task.Delay(TimeSpan.FromSeconds(20), ct); continue; }
                _usados = MaxRequests; QuotaExceeded = true;
                throw new BudgetException();
            }
            if (!resp.IsSuccessStatusCode) return (resp.StatusCode, null);
            if (resp.Content.Headers.ContentLength > MaxDownload) throw new InvalidDataException("resposta grande demais");
            await using var s = await resp.Content.ReadAsStreamAsync(ct);
            using var lim = new FeedImporter.LimitedStream(s, MaxDownload);
            using var r = new StreamReader(lim);
            return (resp.StatusCode, await r.ReadToEndAsync(ct));
        }
    }

    private async Task<string?> CollectionName(HttpClient http, string id, CancellationToken ct)
    {
        var (st, body) = await Get(http, $"collections/{id}", ct);
        if (st == HttpStatusCode.Unauthorized) throw new InvalidDataException("chave recusada pelo VirusTotal (HTTP 401) — confira a chave");
        if (st == HttpStatusCode.NotFound) throw new InvalidDataException("coleção não encontrada (HTTP 404) — confira o ID");
        if (body == null) return null;
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("data", out var d) && d.TryGetProperty("attributes", out var a) && a.TryGetProperty("name", out var n))
                return n.GetString();
        }
        catch (JsonException) { }
        return null;
    }

    private async Task Relationship(HttpClient http, string id, string rel, string fam, string src, FeedData data, HashSet<string> seen, CancellationToken ct, int maxPages)
    {
        string? cursor = null;
        for (int page = 0; page < maxPages; page++)
        {
            var path = $"collections/{id}/{rel}?limit=40" + (cursor != null ? "&cursor=" + Uri.EscapeDataString(cursor) : "");
            var (st, body) = await Get(http, path, ct);
            if (st == HttpStatusCode.Forbidden) throw new InvalidDataException("acesso negado à coleção (HTTP 403) — a chave não tem permissão (coleções costumam exigir plano pago)");
            if (body == null) return;
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("data", out var arr) && arr.ValueKind == JsonValueKind.Array)
                foreach (var o in arr.EnumerateArray()) AddObject(o, fam, src, data, seen);
            cursor = doc.RootElement.TryGetProperty("meta", out var m) && m.TryGetProperty("cursor", out var c) ? c.GetString() : null;
            if (string.IsNullOrEmpty(cursor)) return;
        }
    }

    // objeto da API: {"type":"file|domain|ip_address|url", "id":"..."} (ou atributos com sha256)
    private void AddObject(JsonElement o, string fam, string src, FeedData data, HashSet<string> seen)
    {
        if (o.ValueKind != JsonValueKind.Object) return;
        string? type = o.TryGetProperty("type", out var t) && t.ValueKind == JsonValueKind.String ? t.GetString() : null;
        string? id = o.TryGetProperty("id", out var i) && i.ValueKind == JsonValueKind.String ? i.GetString() : null;
        if (id == null && o.TryGetProperty("value", out var v) && v.ValueKind == JsonValueKind.String) id = v.GetString();
        if (type is "url" && o.TryGetProperty("attributes", out var ua) && ua.TryGetProperty("url", out var uu) && Uri.TryCreate(uu.GetString(), UriKind.Absolute, out var url))
        { AddValue("domain", url.Host, fam, src, data, seen); return; }
        if (o.TryGetProperty("attributes", out var at) && at.ValueKind == JsonValueKind.Object && at.TryGetProperty("sha256", out var sh) && sh.ValueKind == JsonValueKind.String)
        { AddValue("file", sh.GetString(), fam, src, data, seen); return; }
        AddValue(type, id, fam, src, data, seen);
    }

    private void AddValue(string? type, string? val, string fam, string src, FeedData data, HashSet<string> seen)
    {
        if (string.IsNullOrWhiteSpace(val)) return;
        val = val.Trim();
        if ((type is null or "file" or "sha256") && ShaRx().IsMatch(val))
        { if (seen.Add(val)) data.Hashes.Add((val.ToLowerInvariant(), fam, ThreatCategory.GenericMalware, src)); return; }
        if (type is "ip_address" or "ip" && IPAddress.TryParse(val, out var ip))
        { if (seen.Add(ip.ToString())) data.Ips.Add((ip.ToString(), src, fam)); return; }
        if (type is "domain" or "hostname")
        {
            var d = val.TrimEnd('.').ToLowerInvariant();
            if (DomRx().IsMatch(d) && seen.Add(d)) data.Domains.Add((d, src, fam));
        }
    }

    // json do download: percorre a estrutura toda procurando objetos com type/id, ou listas por tipo
    private void ParseJson(string body, string fam, string src, FeedData data, HashSet<string> seen)
    {
        try { using var doc = JsonDocument.Parse(body); Walk(doc.RootElement, null, fam, src, data, seen, 0); }
        catch (JsonException) { }
    }

    private void Walk(JsonElement e, string? hint, string fam, string src, FeedData data, HashSet<string> seen, int depth)
    {
        if (depth > 12) return;
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                if (e.TryGetProperty("type", out _) || e.TryGetProperty("attributes", out _)) AddObject(e, fam, src, data, seen);
                foreach (var p in e.EnumerateObject())
                {
                    var h = p.Name.ToLowerInvariant() switch
                    {
                        "files" or "file" or "sha256" or "hashes" => "file",
                        "domains" or "domain" or "hostnames" => "domain",
                        "ip_addresses" or "ips" or "ip_address" or "ip" => "ip_address",
                        "urls" or "url" => "url",
                        _ => hint
                    };
                    Walk(p.Value, h, fam, src, data, seen, depth + 1);
                }
                break;
            case JsonValueKind.Array:
                foreach (var x in e.EnumerateArray()) Walk(x, hint, fam, src, data, seen, depth + 1);
                break;
            case JsonValueKind.String:
                var s = e.GetString();
                if (hint == "url") { if (Uri.TryCreate(s, UriKind.Absolute, out var u)) AddValue("domain", u.Host, fam, src, data, seen); }
                else if (hint != null) AddValue(hint, s, fam, src, data, seen);
                else if (s != null && ShaRx().IsMatch(s)) AddValue("file", s, fam, src, data, seen);
                break;
        }
    }

    // csv do download: usa o cabeçalho para saber o tipo de cada coluna/linha
    private void ParseCsv(string body, string fam, string src, FeedData data, HashSet<string> seen)
    {
        var lines = body.Split('\n');
        if (lines.Length == 0) return;
        var head = lines[0].Split(',').Select(c => c.Trim().Trim('"').ToLowerInvariant()).ToArray();
        int typeCol = Array.FindIndex(head, h => h is "type" or "ioc_type" or "indicator_type");
        int valCol = Array.FindIndex(head, h => h is "id" or "value" or "ioc" or "indicator" or "entity");
        foreach (var raw in lines.Skip(1))
        {
            var cols = raw.Split(',').Select(c => c.Trim().Trim('"')).ToArray();
            if (typeCol >= 0 && valCol >= 0 && cols.Length > Math.Max(typeCol, valCol))
            {
                var t = cols[typeCol].ToLowerInvariant();
                if (t == "url") { if (Uri.TryCreate(cols[valCol], UriKind.Absolute, out var u)) AddValue("domain", u.Host, fam, src, data, seen); }
                else AddValue(t, cols[valCol], fam, src, data, seen);
                continue;
            }
            for (int c = 0; c < cols.Length; c++)
            {
                var h = c < head.Length ? head[c] : "";
                if (h.Contains("sha256")) AddValue("file", cols[c], fam, src, data, seen);
                else if (h.Contains("domain") || h.Contains("hostname")) AddValue("domain", cols[c], fam, src, data, seen);
                else if (h == "ip" || h.Contains("ip_address")) AddValue("ip_address", cols[c], fam, src, data, seen);
                else if (ShaRx().IsMatch(cols[c])) AddValue("file", cols[c], fam, src, data, seen);
            }
        }
    }
}
