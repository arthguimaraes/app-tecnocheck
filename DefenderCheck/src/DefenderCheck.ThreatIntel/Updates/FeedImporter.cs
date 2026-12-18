using System.Net;
using System.Net.Security;
using DefenderCheck.Core.Models;

namespace DefenderCheck.ThreatIntel.Updates;

public sealed class FeedData
{
    public List<string> Sources { get; } = new();
    public List<(string sha256, string family, ThreatCategory category, string source)> Hashes { get; } = new();
    public List<(string value, string source, string? threat)> Domains { get; } = new();
    public List<(string value, string source, string? threat)> Ips { get; } = new();
    public List<string> Errors { get; } = new();
}

public sealed record FeedSource(string Id, string Url, string Description, string Kind, bool NeedsKey);

/// <summary>
/// Importação de fontes públicas de inteligência de ameaças (abuse.ch).
/// Autenticidade: somente hosts de uma lista fixa, via HTTPS com validação completa do certificado TLS
/// (nenhuma exceção de certificado é aceita), com limite de tamanho e verificação de formato linha a linha.
/// Desde 2025 o abuse.ch exige uma Auth-Key gratuita (https://auth.abuse.ch/) nas exportações, enviada no
/// caminho da URL; a chave nunca é registrada em logs nem em mensagens de erro.
/// </summary>
public sealed class FeedImporter
{
    private const string KeyToken = "{KEY}";

    public static readonly FeedSource[] KnownFeeds =
    {
        new("malwarebazaar", "https://mb-api.abuse.ch/v2/files/exports/{KEY}/recent.csv", "MalwareBazaar — amostras das últimas 48 h (SHA-256 + família)", "bazaar", true),
        new("urlhaus", "https://urlhaus-api.abuse.ch/v2/files/exports/{KEY}/recent.csv", "URLhaus — domínios/IPs distribuindo malware", "urlhaus", true),
        new("threatfox", "https://threatfox-api.abuse.ch/v2/files/exports/{KEY}/full.csv.zip", "ThreatFox — IOCs de C2/malware (domínios, IPs, hashes)", "threatfox", true),
        new("feodo", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "Feodo Tracker — IPs de servidores C2 de botnets", "ips", false),
        // signature-base de Florian Roth / Nextron Systems (github.com/Neo23x0/signature-base), licença Detection Rule License 1.1
        new("sigbase-hash", "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt", "signature-base (Neo23x0) — hashes de malware/APT", "sigbasehash", false),
        new("sigbase-c2", "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/c2-iocs.txt", "signature-base (Neo23x0) — servidores C2 (domínios/IPs)", "sigbasec2", false),
    };

    private static readonly HashSet<string> AllowedHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "mb-api.abuse.ch", "urlhaus-api.abuse.ch", "threatfox-api.abuse.ch", "feodotracker.abuse.ch", "raw.githubusercontent.com"
    };

    private const long MaxDownload = 512L * 1024 * 1024;
    private readonly Func<string, ThreatCategory> _familyCategory;
    private readonly string? _authKey;

    public FeedImporter(Func<string, ThreatCategory> familyCategory, string? abuseChAuthKey = null)
    {
        _familyCategory = familyCategory;
        _authKey = string.IsNullOrWhiteSpace(abuseChAuthKey) ? null : abuseChAuthKey.Trim();
        if (_authKey != null && !_authKey.All(ch => char.IsAsciiLetterOrDigit(ch) || ch is '-' or '_'))
            throw new ArgumentException("Auth-Key do abuse.ch com formato inválido.");
    }

    public async Task<FeedData> DownloadAsync(IEnumerable<string> feedIds, IProgress<string>? progress, CancellationToken ct)
    {
        var data = new FeedData();
        using var handler = new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            AllowAutoRedirect = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                // Nenhum callback: a validação padrão do Windows é obrigatória.
                EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13
            }
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(10) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("DefenderCheck/" + Core.EngineInfo.Version);

        foreach (var id in feedIds)
        {
            var feed = KnownFeeds.FirstOrDefault(f => f.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
            if (feed == null) { data.Errors.Add("Fonte desconhecida: " + id); continue; }
            if (feed.NeedsKey && _authKey == null)
            { data.Errors.Add($"{feed.Id}: requer Auth-Key gratuita do abuse.ch (https://auth.abuse.ch/) — use 'db set-key' ou --abuse-key"); continue; }
            var uri = new Uri(feed.Url.Replace(KeyToken, _authKey ?? ""));
            if (uri.Scheme != Uri.UriSchemeHttps || !AllowedHosts.Contains(uri.Host))
            { data.Errors.Add("Fonte fora da lista permitida: " + uri.Host); continue; }
            try
            {
                progress?.Report($"Baixando {feed.Description}...");
                using var resp = await http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct);
                if (resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                {
                    // 403 = chave reconhecida, mas sem acesso a exportacao em lote: usa a API de consultas
                    // (mesma chave, no cabecalho Auth-Key), que traz os registros mais recentes.
                    if (resp.StatusCode == HttpStatusCode.Forbidden && _authKey != null)
                    {
                        progress?.Report($"  {feed.Id}: exportação em lote não liberada para esta chave; usando a API de consultas…");
                        int b0 = data.Hashes.Count + data.Domains.Count + data.Ips.Count;
                        await ApiFallback(http, feed, data, ct);
                        int n0 = data.Hashes.Count + data.Domains.Count + data.Ips.Count - b0;
                        if (n0 == 0) throw new InvalidDataException("a API também não retornou registros");
                        data.Sources.Add(feed.Id + "-api");
                        progress?.Report($"  {feed.Id} (API): {n0:N0} registros válidos");
                        continue;
                    }
                    throw new InvalidDataException($"acesso recusado (HTTP {(int)resp.StatusCode}) — verifique a Auth-Key");
                }
                if (!resp.IsSuccessStatusCode) throw new InvalidDataException($"HTTP {(int)resp.StatusCode} {resp.ReasonPhrase}");
                if (resp.Content.Headers.ContentLength > MaxDownload) throw new InvalidDataException("Resposta grande demais");
                await using var stream = await resp.Content.ReadAsStreamAsync(ct);
                using var limited = new LimitedStream(stream, MaxDownload);
                int before = data.Hashes.Count + data.Domains.Count + data.Ips.Count;
                switch (feed.Kind)
                {
                    case "bazaar": using (var r = new StreamReader(limited)) await ParseBazaarCsv(r, feed.Id, data, ct); break;
                    case "urlhaus": using (var r = new StreamReader(limited)) await ParseUrlhausCsv(r, feed.Id, data, ct); break;
                    case "threatfox": await ParseThreatFoxZip(limited, feed.Id, data, ct); break;
                    case "ips": using (var r = new StreamReader(limited)) await ParseIpList(r, feed.Id, data, ct); break;
                    case "sigbasehash": using (var r = new StreamReader(limited)) await ParseSigBaseHashes(r, data, ct); break;
                    case "sigbasec2": using (var r = new StreamReader(limited)) await ParseSigBaseC2(r, data, ct); break;
                }
                int added = data.Hashes.Count + data.Domains.Count + data.Ips.Count - before;
                if (added == 0) throw new InvalidDataException("Nenhum registro válido — formato inesperado");
                data.Sources.Add(feed.Id);
                progress?.Report($"  {feed.Id}: {added:N0} registros válidos");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                data.Errors.Add($"{feed.Id}: {Redact(ex.Message)}");
            }
        }
        return data;
    }

    /// <summary>APIs de consulta do abuse.ch (Auth-Key no cabeçalho): recentes do MalwareBazaar, URLhaus e ThreatFox.</summary>
    private async Task ApiFallback(HttpClient http, FeedSource feed, FeedData data, CancellationToken ct)
    {
        async Task<System.Text.Json.JsonDocument?> Send(HttpRequestMessage req)
        {
            if (req.RequestUri is not { } u || u.Scheme != Uri.UriSchemeHttps || !AllowedHosts.Contains(u.Host)) throw new InvalidDataException("host fora da lista permitida");
            req.Headers.Add("Auth-Key", _authKey);
            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
            if (!resp.IsSuccessStatusCode) throw new InvalidDataException($"API: HTTP {(int)resp.StatusCode}");
            await using var s = await resp.Content.ReadAsStreamAsync(ct);
            using var lim = new LimitedStream(s, MaxDownload);
            return await System.Text.Json.JsonDocument.ParseAsync(lim, default, ct);
        }
        static string? Str(System.Text.Json.JsonElement e, string p) => e.TryGetProperty(p, out var v) && v.ValueKind == System.Text.Json.JsonValueKind.String ? v.GetString() : null;
        var src = "abuse.ch/" + feed.Id;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        switch (feed.Kind)
        {
            case "bazaar":
                foreach (var sel in new[] { "time", "100" })
                {
                    using var doc = await Send(new HttpRequestMessage(HttpMethod.Post, "https://mb-api.abuse.ch/api/v1/")
                    { Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["query"] = "get_recent", ["selector"] = sel }) });
                    if (doc == null || !doc.RootElement.TryGetProperty("data", out var arr) || arr.ValueKind != System.Text.Json.JsonValueKind.Array) continue;
                    foreach (var o in arr.EnumerateArray())
                    {
                        var sha = (Str(o, "sha256_hash") ?? "").Trim().ToLowerInvariant();
                        if (sha.Length != 64 || !sha.All(Uri.IsHexDigit) || !seen.Add(sha)) continue;
                        var fam = Str(o, "signature");
                        if (string.IsNullOrWhiteSpace(fam)) fam = "MalwareBazaar.Desconhecida";
                        data.Hashes.Add((sha, fam!, _familyCategory(fam!), src));
                    }
                }
                break;
            case "urlhaus":
            {
                using var doc = await Send(new HttpRequestMessage(HttpMethod.Get, "https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/"));
                if (doc != null && doc.RootElement.TryGetProperty("urls", out var arr) && arr.ValueKind == System.Text.Json.JsonValueKind.Array)
                    foreach (var o in arr.EnumerateArray())
                        if (Uri.TryCreate(Str(o, "url"), UriKind.Absolute, out var u)) AddHost(u.Host, src, Str(o, "threat"), data, seen);
                break;
            }
            case "threatfox":
            {
                using var doc = await Send(new HttpRequestMessage(HttpMethod.Post, "https://threatfox-api.abuse.ch/api/v1/")
                { Content = new StringContent("{\"query\":\"get_iocs\",\"days\":7}", System.Text.Encoding.UTF8, "application/json") });
                if (doc != null && doc.RootElement.TryGetProperty("data", out var arr) && arr.ValueKind == System.Text.Json.JsonValueKind.Array)
                    foreach (var o in arr.EnumerateArray())
                    {
                        var val = (Str(o, "ioc") ?? "").Trim();
                        var type = (Str(o, "ioc_type") ?? "").ToLowerInvariant();
                        var mal = Str(o, "malware_printable") ?? "";
                        var threat = (Str(o, "threat_type") ?? "") + (mal.Length > 0 ? " / " + mal : "");
                        switch (type)
                        {
                            case "domain": AddHost(val, src, threat, data, seen); break;
                            case "url": if (Uri.TryCreate(val, UriKind.Absolute, out var u)) AddHost(u.Host, src, threat, data, seen); break;
                            case "ip:port":
                                var ipPart = val.StartsWith('[') && val.Contains(']') ? val[1..val.IndexOf(']')] : val[..Math.Max(0, val.LastIndexOf(':'))];
                                if (IPAddress.TryParse(ipPart, out var ip) && IocStore.IsPublicAddress(ip) && seen.Add(ip.ToString())) data.Ips.Add((ip.ToString(), src, threat));
                                break;
                            case "sha256_hash":
                                var sha = val.ToLowerInvariant();
                                if (sha.Length == 64 && sha.All(Uri.IsHexDigit) && seen.Add(sha))
                                    data.Hashes.Add((sha, mal.Length > 0 ? mal : "ThreatFox.Desconhecida", ThreatCategory.GenericMalware, src));
                                break;
                        }
                    }
                break;
            }
        }
    }
    private string Redact(string s) => _authKey == null ? s : s.Replace(_authKey, "***");

    /// <summary>Índices de colunas a partir do cabeçalho (linha comentada "# "col1","col2"...).</summary>
    private static Dictionary<string, int>? Header(string line)
    {
        var t = line.TrimStart('#', ' ');
        if (!t.StartsWith('"') && !t.Contains(',')) return null;
        var cols = SplitCsv(t);
        if (cols.Count < 3) return null;
        var d = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < cols.Count; i++) d.TryAdd(cols[i].Trim(), i);
        return d;
    }

    private static int Col(Dictionary<string, int>? h, string name, int fallback) => h != null && h.TryGetValue(name, out var i) ? i : fallback;

    private async Task ParseBazaarCsv(StreamReader r, string src, FeedData data, CancellationToken ct)
    {
        // "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type","signature",...
        Dictionary<string, int>? h = null;
        string? line;
        while ((line = await r.ReadLineAsync(ct)) != null)
        {
            if (line.Length == 0) continue;
            if (line[0] == '#') { if (line.Contains("sha256", StringComparison.OrdinalIgnoreCase)) h = Header(line); continue; }
            var cols = SplitCsv(line);
            int iSha = Col(h, "sha256_hash", 1), iSig = Col(h, "signature", 8);
            if (cols.Count <= Math.Max(iSha, iSig)) continue;
            var sha = cols[iSha].Trim().ToLowerInvariant();
            if (sha.Length != 64 || !sha.All(Uri.IsHexDigit)) continue;
            var fam = cols[iSig].Trim();
            if (fam.Length == 0 || fam.Equals("n/a", StringComparison.OrdinalIgnoreCase)) fam = "MalwareBazaar.Desconhecida";
            data.Hashes.Add((sha, fam, _familyCategory(fam), "abuse.ch/" + src));
        }
    }

    private static async Task ParseUrlhausCsv(StreamReader r, string src, FeedData data, CancellationToken ct)
    {
        // id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
        Dictionary<string, int>? h = null;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string? line;
        while ((line = await r.ReadLineAsync(ct)) != null)
        {
            if (line.Length == 0) continue;
            if (line[0] == '#') { if (line.Contains("url", StringComparison.OrdinalIgnoreCase) && line.Contains(',')) h = Header(line); continue; }
            var cols = SplitCsv(line);
            int iUrl = Col(h, "url", 2), iThreat = Col(h, "threat", 5);
            if (cols.Count <= iUrl) continue;
            if (!Uri.TryCreate(cols[iUrl].Trim(), UriKind.Absolute, out var u) || u.Host.Length == 0) continue;
            var threat = cols.Count > iThreat ? cols[iThreat].Trim() : null;
            AddHost(u.Host, "abuse.ch/" + src, threat, data, seen);
        }
    }

    private static async Task ParseThreatFoxZip(Stream s, string src, FeedData data, CancellationToken ct)
    {
        // ZIP com CSV: "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable",...
        var ms = new MemoryStream();
        await s.CopyToAsync(ms, ct);
        ms.Position = 0;
        using var zip = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Read);
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var e in zip.Entries.Where(e => e.FullName.EndsWith(".csv", StringComparison.OrdinalIgnoreCase)))
        {
            if (e.Length > MaxDownload) throw new InvalidDataException("Entrada do ZIP grande demais");
            using var r = new StreamReader(e.Open());
            Dictionary<string, int>? h = null;
            string? line;
            while ((line = await r.ReadLineAsync(ct)) != null)
            {
                if (line.Length == 0) continue;
                if (line[0] == '#') { if (line.Contains("ioc_value", StringComparison.OrdinalIgnoreCase)) h = Header(line); continue; }
                var cols = SplitCsv(line);
                int iVal = Col(h, "ioc_value", 2), iType = Col(h, "ioc_type", 3), iMal = Col(h, "malware_printable", 7), iThr = Col(h, "threat_type", 4);
                if (cols.Count <= Math.Max(iVal, iType)) continue;
                var val = cols[iVal].Trim();
                var type = cols[iType].Trim().ToLowerInvariant();
                var mal = cols.Count > iMal ? cols[iMal].Trim() : "";
                var threat = (cols.Count > iThr ? cols[iThr].Trim() : "") + (mal.Length > 0 ? " / " + mal : "");
                switch (type)
                {
                    case "domain": AddHost(val, "abuse.ch/" + src, threat, data, seen); break;
                    case "url": if (Uri.TryCreate(val, UriKind.Absolute, out var u)) AddHost(u.Host, "abuse.ch/" + src, threat, data, seen); break;
                    case "ip:port":
                        var ipPart = val.StartsWith('[') ? val[1..val.IndexOf(']')] : val[..Math.Max(0, val.LastIndexOf(':'))];
                        if (IPAddress.TryParse(ipPart, out var ip) && IocStore.IsPublicAddress(ip) && seen.Add(ip.ToString()))
                            data.Ips.Add((ip.ToString(), "abuse.ch/" + src, threat));
                        break;
                    case "sha256_hash":
                        var sha = val.ToLowerInvariant();
                        if (sha.Length == 64 && sha.All(Uri.IsHexDigit))
                        {
                            var fam = mal.Length > 0 ? mal : "ThreatFox.Desconhecida";
                            data.Hashes.Add((sha, fam, ThreatCategory.GenericMalware, "abuse.ch/" + src));
                        }
                        break;
                }
            }
        }
    }

    private static void AddHost(string host, string src, string? threat, FeedData data, HashSet<string> seen)
    {
        host = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (host.Length == 0 || host.Length > 253 || !seen.Add(host)) return;
        if (IPAddress.TryParse(host.Trim('[', ']'), out var ip))
        {
            if (IocStore.IsPublicAddress(ip)) data.Ips.Add((ip.ToString(), src, threat));
            return;
        }
        if (!host.Contains('.') || host is "localhost" || !host.All(c => char.IsLetterOrDigit(c) || c is '.' or '-' or '_')) return;
        data.Domains.Add((host, src, threat));
    }

    private const string SigBaseSrc = "neo23x0/signature-base";
    // "# secao" vira o nome da ameaca dos itens seguintes; URLs e lixo saem do texto
    private static string SigBaseLabel(string s)
    {
        s = System.Text.RegularExpressions.Regex.Replace(s, @"https?://\S+", "").Trim().TrimEnd('\\', '-', ' ', ':');
        return s.Length > 80 ? s[..80] : s;
    }
    private static bool SigBaseSection(string line, out string label)
    {
        label = SigBaseLabel(line.TrimStart('#'));
        return label.Length > 2 && !label.Contains("LOKI", StringComparison.OrdinalIgnoreCase) && !label.Contains("Format", StringComparison.OrdinalIgnoreCase);
    }
    private static async Task ParseSigBaseHashes(StreamReader r, FeedData data, CancellationToken ct)
    {
        // HASH;COMENTARIO (MD5, SHA1 ou SHA256 misturados; o banco guarda so SHA-256)
        string? line; string sec = "";
        while ((line = await r.ReadLineAsync(ct)) != null)
        {
            line = line.Trim();
            if (line.Length == 0) continue;
            if (line[0] == '#') { if (SigBaseSection(line, out var c)) sec = c; continue; }
            var parts = line.Split(';', 2);
            var sha = parts[0].Trim().ToLowerInvariant();
            if (sha.Length != 64 || !sha.All(Uri.IsHexDigit)) continue;
            var fam = parts.Length > 1 ? SigBaseLabel(parts[1]) : "";
            if (fam.Length == 0) fam = sec.Length > 0 ? sec : "signature-base";
            data.Hashes.Add((sha, fam, ThreatCategory.GenericMalware, SigBaseSrc));
        }
    }
    private static async Task ParseSigBaseC2(StreamReader r, FeedData data, CancellationToken ct)
    {
        // um dominio ou IP por linha (as vezes com ";pontuacao"); "# secao" nomeia o grupo
        string? line; string sec = "C2 (signature-base)";
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        while ((line = await r.ReadLineAsync(ct)) != null)
        {
            line = line.Trim();
            if (line.Length == 0) continue;
            if (line[0] == '#') { if (SigBaseSection(line, out var c)) sec = "C2 / " + c; continue; }
            var v = line.Split(';')[0].Trim();
            if (v.Length == 0 || v.Contains(' ') || v.Contains('/')) continue;
            AddHost(v, SigBaseSrc, sec, data, seen);
        }
    }

    private static async Task ParseIpList(StreamReader r, string src, FeedData data, CancellationToken ct)
    {
        string? line;
        while ((line = await r.ReadLineAsync(ct)) != null)
        {
            line = line.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            var token = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)[0];
            if (IPAddress.TryParse(token, out var ip) && IocStore.IsPublicAddress(ip))
                data.Ips.Add((ip.ToString(), "abuse.ch/" + src, "Botnet C2"));
        }
    }
    private static List<string> SplitCsv(string line)
    {
        var cols = new List<string>();
        var sb = new System.Text.StringBuilder();
        bool quoted = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '"')
            {
                if (quoted && i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                else quoted = !quoted;
            }
            else if (c == ',' && !quoted) { cols.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(c);
        }
        cols.Add(sb.ToString());
        return cols;
    }

    public sealed class LimitedStream(Stream inner, long limit) : Stream
    {
        private long _read;
        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = inner.Read(buffer, offset, count);
            _read += n;
            if (_read > limit) throw new InvalidDataException("Download excedeu o limite de tamanho");
            return n;
        }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _read; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) inner.Dispose(); base.Dispose(disposing); }
    }
}
