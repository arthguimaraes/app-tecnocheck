using System.Runtime.InteropServices;
using YRules = libyaraNET.Rules;
using libyaraNET;

namespace DefenderCheck.Analysis.Yara;

public sealed record YaraHit(string Rule, int Score, string? Description, string? Author, IReadOnlyList<string> Tags);

/// <summary>
/// Regras YARA (libyara 4.5 via libyara.NET da Microsoft). As regras ficam num único arquivo já validado
/// pela atualização do banco (yara-regras.yar); são compiladas uma vez por execução do motor.
/// Um Scanner por thread; as regras compiladas são compartilhadas (somente leitura).
/// </summary>
public static class YaraEngine
{
    private static YaraContext? _ctx;
    private static YRules? _rules;
    private static readonly object Gate = new();
    [ThreadStatic] private static Scanner? _scanner;

    public static int RuleCount { get; private set; }
    public static string? LoadError { get; private set; }
    public static bool Ready => _rules != null;

    /// <summary>Compila o arquivo de regras. Falha não é fatal: a verificação segue sem YARA.</summary>
    public static bool Load(string rulesFile)
    {
        lock (Gate)
        {
            if (_rules != null) return true;
            if (!File.Exists(rulesFile)) { LoadError = "regras YARA ainda não baixadas (atualize o banco)"; return false; }
            try
            {
                _ctx ??= new YaraContext();
                using var c = new Compiler();
                c.AddRuleFile(rulesFile);
                _rules = c.GetRules();
                RuleCount = _rules.GetRules().Count;
                return true;
            }
            catch (CompilationException ex) { LoadError = "regras YARA inválidas: " + string.Join("; ", ex.Errors.Take(3)); }
            catch (Exception ex) { LoadError = "YARA indisponível: " + ex.Message; }
            return false;
        }
    }

    /// <summary>Valida um texto de regras isoladamente (usado na atualização). Retorna null se compila.</summary>
    public static string? Validate(string ruleText)
    {
        try
        {
            lock (Gate) _ctx ??= new YaraContext();
            using var c = new Compiler();
            c.AddRuleString(ruleText);
            using var r = c.GetRules();
            return null;
        }
        catch (CompilationException ex) { return string.Join("; ", ex.Errors.Take(2)); }
        catch (Exception ex) { return ex.Message; }
    }

    public static unsafe List<YaraHit> Scan(ReadOnlySpan<byte> data)
    {
        var res = new List<YaraHit>();
        var rules = _rules;
        if (rules == null || data.Length == 0) return res;
        _scanner ??= new Scanner();
        List<ScanResult> hits;
        fixed (byte* p = data)
        {
            try { hits = _scanner.ScanMemory((IntPtr)p, data.Length, rules); }
            catch { return res; }   // timeout/limite interno: a análise segue sem YARA neste arquivo
        }
        foreach (var h in hits)
        {
            var r = h.MatchingRule;
            if (r == null) continue;
            string? Meta(string k) => r.Metas?.FirstOrDefault(m => string.Equals(m.Identifier, k, StringComparison.OrdinalIgnoreCase))?.Value;
            int score = int.TryParse(Meta("score"), out var s) ? Math.Clamp(s, 0, 100) : 70;
            res.Add(new YaraHit(r.Identifier, score, Meta("description"), Meta("author"), r.Tags ?? new List<string>()));
        }
        return res;
    }
}
