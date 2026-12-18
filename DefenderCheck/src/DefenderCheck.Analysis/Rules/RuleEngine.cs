using System.Text;
using DefenderCheck.Core.Abstractions;

namespace DefenderCheck.Analysis.Rules;

public sealed record RuleHit(DetectionRule Rule, IReadOnlyList<string> MatchedStrings);

/// <summary>
/// Motor de regras por conteúdo: todas as strings de todas as regras são compiladas em dois autômatos
/// Aho-Corasick (sensível e insensível a maiúsculas) e o buffer é percorrido uma única vez em cada um —
/// custo linear no tamanho do arquivo, independente do número de regras.
/// </summary>
public sealed class RuleEngine
{
    private readonly IReadOnlyList<DetectionRule> _rules;
    private readonly AhoCorasick _exact;
    private readonly AhoCorasick _nocase;
    private readonly List<(int rule, string stringId)> _patternOwners = new();

    public int RuleCount => _rules.Count;

    public RuleEngine(IReadOnlyList<DetectionRule> rules)
    {
        _rules = rules;
        var exact = new List<(byte[] pattern, int id)>();
        var nocase = new List<(byte[] pattern, int id)>();
        for (int r = 0; r < rules.Count; r++)
        {
            foreach (var s in rules[r].Strings)
            {
                foreach (var bytes in Encode(s))
                {
                    if (bytes.Length < 3) continue;
                    int id = _patternOwners.Count;
                    _patternOwners.Add((r, s.Id));
                    if (s.NoCase) nocase.Add((LowerAscii(bytes), id));
                    else exact.Add((bytes, id));
                }
            }
        }
        _exact = new AhoCorasick(exact);
        _nocase = new AhoCorasick(nocase);
    }

    private static IEnumerable<byte[]> Encode(RuleString s)
    {
        byte[] baseBytes = s.Hex != null
            ? Convert.FromHexString(s.Hex.Replace(" ", ""))
            : Encoding.UTF8.GetBytes(s.Text ?? "");
        if (s.Ascii || !s.Wide) yield return baseBytes;
        if (s.Wide)
        {
            if (s.Hex != null)
            {
                var w = new byte[baseBytes.Length * 2];
                for (int i = 0; i < baseBytes.Length; i++) w[i * 2] = baseBytes[i];
                yield return w;
            }
            else yield return Encoding.Unicode.GetBytes(s.Text ?? "");
        }
    }

    private static byte[] LowerAscii(byte[] b)
    {
        var r = (byte[])b.Clone();
        for (int i = 0; i < r.Length; i++) if (r[i] >= 'A' && r[i] <= 'Z') r[i] = (byte)(r[i] + 32);
        return r;
    }

    /// <param name="fileGroup">Grupo do tipo de arquivo (pe, script, document, ...).</param>
    public List<RuleHit> Match(ReadOnlySpan<byte> data, string fileGroup, long fileSize)
    {
        var matched = new Dictionary<int, HashSet<string>>();
        void OnHit(int patternId)
        {
            var (r, sid) = _patternOwners[patternId];
            if (!matched.TryGetValue(r, out var set)) matched[r] = set = new HashSet<string>(StringComparer.Ordinal);
            set.Add(sid);
        }
        _exact.Search(data, OnHit, lowerCase: false);
        _nocase.Search(data, OnHit, lowerCase: true);

        var hits = new List<RuleHit>();
        foreach (var (r, ids) in matched)
        {
            var rule = _rules[r];
            if (rule.MaxFileSize.HasValue && fileSize > rule.MaxFileSize.Value) continue;
            if (!AppliesTo(rule, fileGroup)) continue;
            int needed = rule.Condition.ToLowerInvariant() switch
            {
                "all" => rule.Strings.Select(s => s.Id).Distinct().Count(),
                "any" => 1,
                var n when int.TryParse(n, out int k) => Math.Max(1, k),
                _ => 1
            };
            if (ids.Count >= needed) hits.Add(new RuleHit(rule, ids.ToList()));
        }
        return hits;
    }

    private static bool AppliesTo(DetectionRule r, string group)
    {
        foreach (var t in r.FileTypes)
            if (t.Equals("any", StringComparison.OrdinalIgnoreCase) || t.Equals(group, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }
}

/// <summary>Autômato Aho-Corasick sobre bytes.</summary>
internal sealed class AhoCorasick
{
    private readonly List<Dictionary<byte, int>> _next = new() { new() };
    private readonly List<int> _fail = new() { 0 };
    private readonly List<List<int>?> _out = new() { null };
    private readonly bool _empty;

    public AhoCorasick(List<(byte[] pattern, int id)> patterns)
    {
        _empty = patterns.Count == 0;
        foreach (var (p, id) in patterns)
        {
            int s = 0;
            foreach (var b in p)
            {
                if (!_next[s].TryGetValue(b, out int n))
                {
                    n = _next.Count;
                    _next.Add(new Dictionary<byte, int>());
                    _fail.Add(0);
                    _out.Add(null);
                    _next[s][b] = n;
                }
                s = n;
            }
            (_out[s] ??= new List<int>()).Add(id);
        }
        // BFS: links de falha + compilação para DFA denso (uma consulta de tabela por byte)
        _delta = new int[_next.Count * 256];
        var q = new Queue<int>();
        for (int b = 0; b < 256; b++)
        {
            if (_next[0].TryGetValue((byte)b, out int n)) { _delta[b] = n; _fail[n] = 0; q.Enqueue(n); }
            else _delta[b] = 0;
        }
        while (q.Count > 0)
        {
            int s = q.Dequeue();
            if (_out[_fail[s]] is { } inherited && _fail[s] != s)
                (_out[s] ??= new List<int>()).AddRange(inherited);
            for (int b = 0; b < 256; b++)
            {
                if (_next[s].TryGetValue((byte)b, out int n))
                {
                    _fail[n] = _delta[_fail[s] * 256 + b];
                    _delta[s * 256 + b] = n;
                    q.Enqueue(n);
                }
                else _delta[s * 256 + b] = _delta[_fail[s] * 256 + b];
            }
        }
        _outArr = _out.Select(o => o?.Distinct().ToArray()).ToArray();
    }

    private readonly int[] _delta;
    private readonly int[]?[] _outArr;

    public void Search(ReadOnlySpan<byte> data, Action<int> onMatch, bool lowerCase)
    {
        if (_empty) return;
        int s = 0;
        var delta = _delta;
        var outs = _outArr;
        foreach (var raw in data)
        {
            int b = lowerCase && raw >= 'A' && raw <= 'Z' ? raw + 32 : raw;
            s = delta[(s << 8) | b];
            if (outs[s] is { } o) foreach (var id in o) onMatch(id);
        }
    }
}
