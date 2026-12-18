using System.Management;
using DefenderCheck.Core.Models;
using Microsoft.Win32;

namespace DefenderCheck.SystemInspection;

/// <summary>Produto de segurança registrado na Central de Segurança do Windows (WSC).</summary>
public sealed record SecurityProduct(string Name, string Kind, bool RealTimeEnabled, bool UpToDate, uint RawState, string? ReportingExe);

/// <summary>
/// Estado da proteção do sistema: antivírus/firewall registrados no WSC (root\SecurityCenter2) e
/// provedores AMSI. Somente leitura; usa apenas interfaces documentadas do Windows — não lê nem
/// usa bancos de dados, assinaturas ou componentes proprietários de outros produtos.
/// </summary>
public static class SecurityCenterInspector
{
    public static List<SecurityProduct> Products()
    {
        var list = new List<SecurityProduct>();
        foreach (var (cls, kind) in new[] { ("AntiVirusProduct", "Antivírus"), ("AntiSpywareProduct", "Antispyware"), ("FirewallProduct", "Firewall") })
        {
            try
            {
                using var s = new ManagementObjectSearcher(@"root\SecurityCenter2", $"SELECT displayName, productState, pathToSignedReportingExe FROM {cls}");
                foreach (ManagementObject o in s.Get())
                {
                    uint st = Convert.ToUInt32(o["productState"] ?? 0u);
                    // productState (não documentado oficialmente, formato amplamente usado): byte do meio = estado
                    // (0x10/0x11 ativo), byte baixo = assinaturas (0x00 atualizado, 0x10 desatualizado).
                    byte scanner = (byte)((st >> 8) & 0xFF);
                    byte sig = (byte)(st & 0xFF);
                    list.Add(new SecurityProduct(o["displayName"]?.ToString() ?? "?", kind, (scanner & 0x10) != 0, sig == 0x00, st,
                        o["pathToSignedReportingExe"]?.ToString()));
                }
            }
            catch { /* WSC indisponível (ex.: Windows Server) */ }
        }
        return list;
    }

    public static int AmsiProviderCount()
    {
        try { using var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\AMSI\Providers"); return k?.SubKeyCount ?? 0; }
        catch { return -1; }
    }

    public static InspectionResult Inspect()
    {
        var r = new InspectionResult();
        const string M = "Proteção do sistema";
        var products = Products();
        var av = products.Where(p => p.Kind == "Antivírus").ToList();
        if (products.Count == 0)
            r.Check(M, "Central de Segurança", CheckStatus.Inconclusive, "Não foi possível consultar a Central de Segurança do Windows.");
        else if (av.Count == 0)
            r.Check(M, "Antivírus", CheckStatus.Detected, "Nenhum antivírus registrado na Central de Segurança do Windows.");
        else
        {
            foreach (var p in av)
                r.Check(M, "Antivírus: " + p.Name, p.RealTimeEnabled && p.UpToDate ? CheckStatus.Passed : CheckStatus.Detected,
                    $"proteção em tempo real {(p.RealTimeEnabled ? "ativa" : "inativa")}, definições {(p.UpToDate ? "atualizadas" : "desatualizadas")} (estado 0x{p.RawState:X6})");
            if (!av.Any(p => p.RealTimeEnabled))
                r.Check(M, "Proteção em tempo real", CheckStatus.Detected,
                    "Nenhum antivírus registrado está com proteção em tempo real ativa. O DefenderCheck é um analisador sob demanda e não substitui essa proteção.");
        }
        foreach (var p in products.Where(p => p.Kind == "Firewall"))
            r.Check(M, "Firewall: " + p.Name, p.RealTimeEnabled ? CheckStatus.Passed : CheckStatus.Detected, p.RealTimeEnabled ? "ativo" : "inativo");

        int amsi = AmsiProviderCount();
        if (amsi == 0)
            r.Check(M, "Provedores AMSI", CheckStatus.Inconclusive,
                "Nenhum provedor AMSI registrado: a segunda opinião do antivírus instalado não está disponível" +
                (av.Count > 0 ? $" ({string.Join(", ", av.Select(a => a.Name))} não expõe AMSI no estado atual; o Microsoft Defender só responde via AMSI quando é o antivírus ativo)." : "."));
        else if (amsi > 0)
            r.Check(M, "Provedores AMSI", CheckStatus.Passed, $"{amsi} provedor(es) registrado(s).");
        return r;
    }
}
