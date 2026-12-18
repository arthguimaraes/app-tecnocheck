using System.Net;
using System.Text.Json;
using DefenderCheck.Core.Abstractions;

namespace DefenderCheck.ThreatIntel.Reputation;

/// <summary>
/// VirusTotal API v3 (exige chave do usuário). Envia somente o SHA-256 — nunca o arquivo.
/// Respeita o limite da API pública (4 consultas/minuto) com espaçamento entre chamadas.
/// </summary>
public sealed class VirusTotalProvider : IReputationProvider, IDisposable
{
    private readonly HttpClient _http;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private DateTime _last = DateTime.MinValue;
    private readonly TimeSpan _minInterval;

    public string Name => "VirusTotal";

    public VirusTotalProvider(string apiKey, TimeSpan? minInterval = null)
    {
        _http = new HttpClient { BaseAddress = new Uri("https://www.virustotal.com/api/v3/"), Timeout = TimeSpan.FromSeconds(30) };
        _http.DefaultRequestHeaders.Add("x-apikey", apiKey);
        _minInterval = minInterval ?? TimeSpan.FromSeconds(15);
    }

    public async Task<ReputationResult?> LookupSha256Async(string sha256, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            var wait = _last + _minInterval - DateTime.UtcNow;
            if (wait > TimeSpan.Zero) await Task.Delay(wait, ct);
            _last = DateTime.UtcNow;
            using var resp = await _http.GetAsync("files/" + sha256, ct);
            if (resp.StatusCode == HttpStatusCode.NotFound)
                return new ReputationResult(Name, false, 0, 0, null, null);
            if (!resp.IsSuccessStatusCode) return null;
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            var attr = doc.RootElement.GetProperty("data").GetProperty("attributes");
            var stats = attr.GetProperty("last_analysis_stats");
            int mal = stats.GetProperty("malicious").GetInt32();
            int total = 0;
            foreach (var p in stats.EnumerateObject()) total += p.Value.GetInt32();
            string? label = null;
            if (attr.TryGetProperty("popular_threat_classification", out var ptc) && ptc.TryGetProperty("suggested_threat_label", out var l))
                label = l.GetString();
            return new ReputationResult(Name, true, mal, total, label, "https://www.virustotal.com/gui/file/" + sha256);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return null; }
        finally { _gate.Release(); }
    }

    public void Dispose() => _http.Dispose();
}

/// <summary>MalwareBazaar (abuse.ch) — consulta por hash; exige Auth-Key gratuita.</summary>
public sealed class MalwareBazaarProvider : IReputationProvider, IDisposable
{
    private readonly HttpClient _http;
    public string Name => "MalwareBazaar";

    public MalwareBazaarProvider(string authKey)
    {
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        _http.DefaultRequestHeaders.Add("Auth-Key", authKey);
    }

    public async Task<ReputationResult?> LookupSha256Async(string sha256, CancellationToken ct)
    {
        try
        {
            using var content = new FormUrlEncodedContent(new Dictionary<string, string> { ["query"] = "get_info", ["hash"] = sha256 });
            using var resp = await _http.PostAsync("https://mb-api.abuse.ch/api/v1/", content, ct);
            if (!resp.IsSuccessStatusCode) return null;
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
            var status = doc.RootElement.GetProperty("query_status").GetString();
            if (status == "hash_not_found") return new ReputationResult(Name, false, 0, 0, null, null);
            if (status != "ok") return null;
            var first = doc.RootElement.GetProperty("data")[0];
            string? sig = first.TryGetProperty("signature", out var s) ? s.GetString() : null;
            return new ReputationResult(Name, true, 1, 1, sig ?? "malware", "https://bazaar.abuse.ch/sample/" + sha256 + "/");
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { return null; }
    }

    public void Dispose() => _http.Dispose();
}
