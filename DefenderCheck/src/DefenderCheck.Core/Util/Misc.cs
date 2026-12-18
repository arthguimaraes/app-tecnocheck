using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DefenderCheck.Core.Util;

public static class Entropy
{
    /// <summary>Entropia de Shannon em bits por byte (0–8).</summary>
    public static double Shannon(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0) return 0;
        Span<int> counts = stackalloc int[256];
        foreach (var b in data) counts[b]++;
        double e = 0, len = data.Length;
        foreach (var c in counts)
        {
            if (c == 0) continue;
            double p = c / len;
            e -= p * Math.Log2(p);
        }
        return e;
    }
}

public static class Hex
{
    public static string Of(ReadOnlySpan<byte> b) => Convert.ToHexString(b).ToLowerInvariant();

    public static bool TryParseSha256(string s, out byte[] hash)
    {
        hash = Array.Empty<byte>();
        s = s.Trim();
        if (s.Length != 64) return false;
        try { hash = Convert.FromHexString(s); return true; }
        catch { return false; }
    }
}

public static class Json
{
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        PropertyNameCaseInsensitive = true
    };

    public static string Serialize<T>(T value) => JsonSerializer.Serialize(value, Options);
    public static T? Deserialize<T>(string json) => JsonSerializer.Deserialize<T>(json, Options);
}

/// <summary>Log simples, thread-safe, em arquivo diário.</summary>
public static class Log
{
    private static readonly object Sync = new();
    private static string? _dir;

    public static void Initialize(string dir) { _dir = dir; try { Directory.CreateDirectory(dir); } catch { } }

    public static void Info(string msg) => Write("INFO", msg);
    public static void Warn(string msg) => Write("WARN", msg);
    public static void Error(string msg, Exception? ex = null) => Write("ERRO", ex == null ? msg : $"{msg}: {ex.GetType().Name}: {ex.Message}");

    private static void Write(string level, string msg)
    {
        if (_dir == null) return;
        try
        {
            lock (Sync)
                File.AppendAllText(Path.Combine(_dir, $"defendercheck-{DateTime.Now:yyyyMMdd}.log"),
                    $"{DateTime.Now:HH:mm:ss.fff} [{level}] {msg}{Environment.NewLine}");
        }
        catch { /* log nunca derruba a análise */ }
    }
}

public static class StringDistance
{
    public static int Levenshtein(string a, string b)
    {
        a = a.ToLowerInvariant(); b = b.ToLowerInvariant();
        var prev = new int[b.Length + 1];
        var cur = new int[b.Length + 1];
        for (int j = 0; j <= b.Length; j++) prev[j] = j;
        for (int i = 1; i <= a.Length; i++)
        {
            cur[0] = i;
            for (int j = 1; j <= b.Length; j++)
            {
                int cost = a[i - 1] == b[j - 1] ? 0 : 1;
                cur[j] = Math.Min(Math.Min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
            }
            (prev, cur) = (cur, prev);
        }
        return prev[b.Length];
    }
}
