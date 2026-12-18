using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using DefenderCheck.Analysis.Yara;
using DefenderCheck.Core.Storage;
using DefenderCheck.ThreatIntel.Updates;

namespace DefenderCheck.Cli;

/// <summary>
/// Baixa as regras YARA do signature-base (Florian Roth / Nextron Systems, Detection Rule License 1.1,
/// https://github.com/Neo23x0/signature-base), valida arquivo por arquivo e grava um único yara-regras.yar.
/// Ficam de fora: regras que dependem de variáveis externas do LOKI/THOR, arquivos que não compilam
/// e regras com nome repetido.
/// </summary>
internal static class YaraRulesUpdater
{
    private const string ZipUrl = "https://codeload.github.com/Neo23x0/signature-base/zip/refs/heads/master";
    public static string RulesFile(DataPaths p) => Path.Combine(p.Root, "yara-regras.yar");

    // listadas em yara/external-variable-rules.txt (usam filename/filepath/extension do LOKI/THOR)
    private static readonly HashSet<string> ExternalVars = new(StringComparer.OrdinalIgnoreCase)
    {
        "generic_anomalies.yar", "general_cloaking.yar", "gen_webshells_ext_vars.yar", "thor_inverse_matches.yar", "yara_mixed_ext_vars.yar",
        "configured_vulns_ext_vars.yar", "gen_fake_amsi_dll.yar", "expl_citrix_netscaler_adc_exploitation_cve_2023_3519.yar",
        "expl_connectwise_screenconnect_vuln_feb24.yar", "gen_mal_3cx_compromise_mar23.yar", "gen_susp_obfuscation.yar",
        "gen_vcruntime140_dll_sideloading.yar", "yara-rules_vuln_drivers_strict_renamed.yar"
    };
    private static readonly Regex RuleName = new(@"^\s*(?:(?:private|global)\s+)*rule\s+([A-Za-z_][A-Za-z0-9_]*)", RegexOptions.Multiline | RegexOptions.Compiled);

    public static async Task<int> UpdateAsync(DataPaths paths, Action<string> log, CancellationToken ct)
    {
        log("Baixando regras YARA do signature-base (GitHub)...");
        using var http = SecureHttp.Create(TimeSpan.FromMinutes(5));
        using var resp = await http.GetAsync(ZipUrl, HttpCompletionOption.ResponseHeadersRead, ct);
        if (!resp.IsSuccessStatusCode) throw new InvalidDataException($"HTTP {(int)resp.StatusCode}");
        var ms = new MemoryStream();
        await using (var s = await resp.Content.ReadAsStreamAsync(ct))
        using (var lim = new FeedImporter.LimitedStream(s, 300L * 1024 * 1024))
            await lim.CopyToAsync(ms, ct);
        ms.Position = 0;

        // texto extra das variaveis externas, se a lista do repositorio mudar
        using var zip = new ZipArchive(ms, ZipArchiveMode.Read);
        var extra = zip.Entries.FirstOrDefault(e => e.FullName.EndsWith("/yara/external-variable-rules.txt", StringComparison.OrdinalIgnoreCase)
                                                   || e.FullName.EndsWith("/external-variable-rules.txt", StringComparison.OrdinalIgnoreCase));
        var pular = new HashSet<string>(ExternalVars, StringComparer.OrdinalIgnoreCase);
        if (extra != null)
            using (var r = new StreamReader(extra.Open()))
                foreach (var l in (await r.ReadToEndAsync(ct)).Split('\n'))
                { var n = Path.GetFileName(l.Trim()); if (n.EndsWith(".yar", StringComparison.OrdinalIgnoreCase)) pular.Add(n); }

        var nomes = new HashSet<string>(StringComparer.Ordinal);
        var sb = new StringBuilder();
        sb.AppendLine("// Regras YARA do signature-base — Florian Roth / Nextron Systems — https://github.com/Neo23x0/signature-base");
        sb.AppendLine("// Licença: Detection Rule License (DRL) 1.1 — https://github.com/Neo23x0/signature-base/blob/master/LICENSE");
        sb.AppendLine("// Os autores de cada regra estão no campo meta \"author\".");
        sb.AppendLine("import \"pe\"").AppendLine("import \"math\"").AppendLine("import \"hash\"");
        int ok = 0, ruim = 0, reg = 0;
        foreach (var e in zip.Entries.Where(e => e.FullName.Contains("/yara/", StringComparison.OrdinalIgnoreCase)
                                               && (e.Name.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) || e.Name.EndsWith(".yara", StringComparison.OrdinalIgnoreCase)))
                                     .OrderBy(e => e.FullName, StringComparer.Ordinal))
        {
            ct.ThrowIfCancellationRequested();
            if (pular.Contains(e.Name) || e.Length > 4 << 20) continue;
            string txt;
            using (var r = new StreamReader(e.Open())) txt = await r.ReadToEndAsync(ct);
            var ids = RuleName.Matches(txt).Select(m => m.Groups[1].Value).ToList();
            if (ids.Count == 0 || ids.Any(nomes.Contains)) { ruim++; continue; }
            if (YaraEngine.Validate(txt) != null) { ruim++; continue; }
            foreach (var id in ids) nomes.Add(id);
            sb.AppendLine().AppendLine("// ---- " + e.Name).AppendLine(txt);
            ok++; reg += ids.Count;
        }
        if (ok == 0) throw new InvalidDataException("nenhum arquivo de regras válido no pacote");
        var dest = RulesFile(paths);
        var tmp = dest + ".novo";
        Directory.CreateDirectory(paths.Root);
        await File.WriteAllTextAsync(tmp, sb.ToString(), new UTF8Encoding(false), ct);
        // confere o conjunto inteiro antes de trocar o arquivo em uso
        var erro = YaraEngine.Validate(await File.ReadAllTextAsync(tmp, ct));
        if (erro != null) { File.Delete(tmp); throw new InvalidDataException("o conjunto de regras não compilou: " + erro); }
        File.Move(tmp, dest, overwrite: true);
        log($"  yara: {reg:N0} regras de {ok} arquivos ({ruim} arquivos ignorados por incompatibilidade)");
        return reg;
    }

    public static int CountRules(DataPaths p)
    {
        try { return File.Exists(RulesFile(p)) ? RuleName.Matches(File.ReadAllText(RulesFile(p))).Count : 0; } catch { return 0; }
    }
}
