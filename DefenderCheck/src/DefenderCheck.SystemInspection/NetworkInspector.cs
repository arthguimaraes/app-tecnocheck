using System.Net;
using System.Runtime.InteropServices;
using DefenderCheck.Analysis.Signatures;
using DefenderCheck.Core.Abstractions;
using DefenderCheck.Core.IO;
using DefenderCheck.Core.Models;
using DefenderCheck.SystemInspection.Native;
using Microsoft.Win32;

namespace DefenderCheck.SystemInspection;

/// <summary>
/// Conexões de rede por processo (TCP/UDP, IPv4/IPv6), comparação com IOCs do banco (IPs de C2,
/// domínios maliciosos no cache DNS), portas associadas a mineração/backdoors, arquivo hosts e proxy/PAC.
/// </summary>
public sealed class NetworkInspector
{
    private readonly IThreatDatabase _db;

    private static readonly Dictionary<int, string> MiningPorts = new()
    {
        [3333] = "pool de mineração (Stratum)", [5555] = "pool de mineração (Stratum)", [7777] = "pool de mineração (Stratum)",
        [14444] = "pool de mineração Monero", [14433] = "pool de mineração Monero (TLS)", [45560] = "pool de mineração", [9999] = "pool de mineração"
    };

    private static readonly Dictionary<int, string> BackdoorPorts = new()
    {
        [4444] = "porta padrão do Metasploit/Meterpreter", [1337] = "porta comum de backdoors", [31337] = "porta clássica de backdoors",
        [6667] = "IRC (canal de controle de botnets antigas)", [5552] = "porta padrão do njRAT", [1604] = "porta padrão do DarkComet"
    };

    private static readonly int[] TorPorts = { 9001, 9030, 9050, 9150 };

    private static readonly string[] ProtectedDomains =
    {
        "microsoft.com", "windowsupdate.com", "update.microsoft.com", "virustotal.com", "google.com", "bing.com", "kaspersky.com", "avast.com",
        "avg.com", "eset.com", "malwarebytes.com", "bitdefender.com", "norton.com", "mcafee.com", "sophos.com", "trendmicro.com",
        "itau.com.br", "bb.com.br", "caixa.gov.br", "bradesco.com.br", "santander.com.br", "nubank.com.br", "paypal.com", "facebook.com"
    };

    public NetworkInspector(IThreatDatabase db) => _db = db;

    public InspectionResult Inspect(IReadOnlyDictionary<int, (string name, string? path)>? processMap, CancellationToken ct)
    {
        var res = new InspectionResult();
        var map = processMap ?? BuildProcessMap();
        var sigCache = new Dictionary<string, Core.Models.SignatureInfo>(StringComparer.OrdinalIgnoreCase);

        try
        {
            var conns = ReadTcp(SysNative.AF_INET).Concat(ReadTcp(SysNative.AF_INET6)).Concat(ReadUdp(SysNative.AF_INET)).Concat(ReadUdp(SysNative.AF_INET6)).ToList();
            foreach (var c in conns)
            {
                ct.ThrowIfCancellationRequested();
                if (map.TryGetValue(c.Pid, out var pinfo)) { c.ProcessName = pinfo.name; c.ProcessPath = pinfo.path; }
                Evaluate(c, res, sigCache);
                res.Connections.Add(c);
            }
            res.Check("Rede", "Conexões TCP/UDP", CheckStatus.Passed, $"{conns.Count} conexões/portas verificadas contra IOCs");
        }
        catch (Exception ex) { res.Check("Rede", "Conexões TCP/UDP", CheckStatus.Inconclusive, ex.Message); }

        try { DnsCache(res); } catch (Exception ex) { res.Check("Rede", "Cache DNS", CheckStatus.Inconclusive, ex.Message); }
        try { HostsFile(res); } catch (Exception ex) { res.Check("Rede", "Arquivo hosts", CheckStatus.Inconclusive, ex.Message); }
        try { ProxySettings(res); } catch (Exception ex) { res.Check("Rede", "Proxy/PAC", CheckStatus.Inconclusive, ex.Message); }
        return res;
    }

    public static Dictionary<int, (string name, string? path)> BuildProcessMap()
    {
        var map = new Dictionary<int, (string, string?)>();
        foreach (var p in ProcessInspector.Snapshot())
        {
            string? path = null;
            using var h = SysNative.OpenProcess(SysNative.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)p.Pid);
            if (!h.IsInvalid) path = SysNative.QueryImagePath(h);
            map[p.Pid] = (p.Name, path);
        }
        return map;
    }

    private void Evaluate(NetworkConnection c, InspectionResult res, Dictionary<string, Core.Models.SignatureInfo> sigCache)
    {
        string where = $"{c.Protocol} {c.LocalAddress}:{c.LocalPort} → {c.RemoteAddress}:{c.RemotePort} ({c.State}) — PID {c.Pid} {c.ProcessName}";
        bool remotePublic = IPAddress.TryParse(c.RemoteAddress, out var rip) && c.RemotePort != 0 && ThreatIntelHelpers.IsPublic(rip);

        if (remotePublic && _db.LookupIp(c.RemoteAddress) is { } ioc)
        {
            var f = FindingFactory.Create($"Conexão com servidor malicioso conhecido ({ioc.Threat ?? "C2"})", ThreatCategory.Backdoor, RiskLevel.Critical, 85,
                FindingKind.ConfirmedThreat, FindingSource.Network, where, c.ProcessPath);
            f.Evidence.Add(new Evidence(DetectionMethod.IocMatch, $"Endereço {ioc.Value} consta na lista de IOCs ({ioc.Kind})", "Fonte: " + ioc.Source));
            f.RecommendedAction = "Desconecte o computador da rede, encerre o processo e coloque o executável em quarentena. Faça verificação completa.";
            res.Findings.Add(f);
            c.Risk = RiskLevel.Critical;
            c.Note = "IP de IOC";
            return;
        }

        if (c.Protocol.StartsWith("TCP") && c.State == "ESTABLISHED" && remotePublic)
        {
            if (MiningPorts.TryGetValue(c.RemotePort, out var mdesc))
                Add(res, c, where, "Conexão em porta típica de mineração de criptomoedas", ThreatCategory.Cryptojacker, RiskLevel.Medium, 45, $"Porta {c.RemotePort}: {mdesc}");
            else if (BackdoorPorts.TryGetValue(c.RemotePort, out var bdesc))
                Add(res, c, where, "Conexão em porta associada a backdoors", ThreatCategory.Backdoor, RiskLevel.Medium, 40, $"Porta {c.RemotePort}: {bdesc}");
            else if (TorPorts.Contains(c.RemotePort))
                Add(res, c, where, "Conexão com porta da rede Tor", ThreatCategory.Suspicious, RiskLevel.Info, 50, $"Porta {c.RemotePort}");
        }

        // Processo de local incomum e sem assinatura comunicando-se com a internet ou escutando em todas as interfaces
        if (c.ProcessPath != null && PathUtil.IsUserWritableUnusualLocation(c.ProcessPath))
        {
            bool listeningAll = c.State == "LISTEN" && (c.LocalAddress is "0.0.0.0" or "::");
            bool external = c.State == "ESTABLISHED" && remotePublic;
            if (listeningAll || external)
            {
                if (!sigCache.TryGetValue(c.ProcessPath, out var sig)) sigCache[c.ProcessPath] = sig = AuthenticodeVerifier.Verify(c.ProcessPath);
                if (sig.Status != SignatureStatus.Valid)
                    Add(res, c, where, listeningAll ? "Programa sem assinatura, em pasta temporária/perfil, aceitando conexões da rede"
                                                    : "Programa sem assinatura, em pasta temporária/perfil, conectado à internet",
                        listeningAll ? ThreatCategory.Backdoor : ThreatCategory.Suspicious, RiskLevel.Medium, listeningAll ? 55 : 40,
                        $"{c.ProcessPath} (assinatura: {sig.Status.ToPt()})");
            }
        }
    }

    private static void Add(InspectionResult res, NetworkConnection c, string where, string title, ThreatCategory cat, RiskLevel risk, int conf, string detail)
    {
        var f = FindingFactory.Create(title, cat, risk, conf, risk >= RiskLevel.Medium ? FindingKind.Suspicious : FindingKind.Informational,
            FindingSource.Network, where, c.ProcessPath);
        f.Evidence.Add(new Evidence(DetectionMethod.Behavioral, title, detail));
        f.RecommendedAction = "Confirme se o programa é conhecido e se a comunicação é esperada. Caso contrário, encerre-o e analise o executável.";
        res.Findings.Add(f);
        if (risk > c.Risk) c.Risk = risk;
        c.Note = title;
    }

    private void DnsCache(InspectionResult res)
    {
        if (!SysNative.DnsGetCacheDataTable(out var table) || table == IntPtr.Zero)
        {
            res.Check("Rede", "Cache DNS", CheckStatus.Inconclusive, "Não foi possível ler o cache DNS");
            return;
        }
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        IntPtr cur = table;
        int guard = 0;
        while (cur != IntPtr.Zero && guard++ < 100_000)
        {
            var e = Marshal.PtrToStructure<SysNative.DNS_CACHE_ENTRY>(cur);
            if (e.pszName != IntPtr.Zero)
            {
                var n = Marshal.PtrToStringUni(e.pszName);
                if (!string.IsNullOrEmpty(n)) names.Add(n);
            }
            cur = e.pNext;
        }
        int hits = 0;
        foreach (var n in names)
        {
            if (_db.LookupDomain(n) is not { } ioc) continue;
            hits++;
            var f = FindingFactory.Create("Acesso recente a domínio malicioso conhecido", ThreatCategory.Trojan, RiskLevel.High, 75, FindingKind.Suspicious,
                FindingSource.Network, "Cache DNS: " + n);
            f.Evidence.Add(new Evidence(DetectionMethod.IocMatch, $"{n} consta na lista de domínios maliciosos ({ioc.Kind})", "Fonte: " + ioc.Source));
            f.Evidence.Add(new Evidence(DetectionMethod.Behavioral, "O cache DNS não identifica qual processo fez a consulta",
                "Correlacione com as conexões ativas e o histórico do navegador."));
            f.RecommendedAction = "Identifique o programa que acessou o domínio (navegador, script, processo desconhecido) e faça verificação completa.";
            res.Findings.Add(f);
        }
        res.Check("Rede", "Cache DNS", hits > 0 ? CheckStatus.Detected : CheckStatus.Passed, $"{names.Count} nomes no cache; {hits} em listas de IOC");
    }

    private static void HostsFile(InspectionResult res)
    {
        var hosts = Path.Combine(PathUtil.System32, @"drivers\etc\hosts");
        if (!File.Exists(hosts)) { res.Check("Rede", "Arquivo hosts", CheckStatus.Passed, "Inexistente"); return; }
        int entries = 0;
        foreach (var raw in File.ReadLines(hosts))
        {
            var line = raw.Split('#')[0].Trim();
            if (line.Length == 0) continue;
            var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;
            var ip = parts[0];
            foreach (var host in parts.Skip(1))
            {
                entries++;
                bool sinkhole = ip is "127.0.0.1" or "0.0.0.0" or "::1" or "::";
                var target = ProtectedDomains.FirstOrDefault(d => host.Equals(d, StringComparison.OrdinalIgnoreCase) || host.EndsWith("." + d, StringComparison.OrdinalIgnoreCase));
                if (target == null) continue;
                bool redirect = !sinkhole;
                var f = FindingFactory.Create(redirect ? "Arquivo hosts redireciona site sensível para outro servidor" : "Arquivo hosts bloqueia site de segurança/atualização",
                    ThreatCategory.Trojan, redirect ? RiskLevel.High : RiskLevel.Medium, redirect ? 80 : 60, FindingKind.Suspicious, FindingSource.Network,
                    hosts, hosts);
                f.Evidence.Add(new Evidence(DetectionMethod.Configuration, $"{host} → {ip}",
                    redirect ? "Técnica de phishing/fraude bancária (pharming)" : "Malware costuma impedir acesso a antivírus e Windows Update"));
                f.RecommendedAction = "Remova a linha do arquivo hosts (requer administrador) se não foi você quem a adicionou.";
                res.Findings.Add(f);
            }
        }
        res.Check("Rede", "Arquivo hosts", CheckStatus.Passed, $"{entries} mapeamento(s) ativo(s)");
    }

    private static void ProxySettings(InspectionResult res)
    {
        using var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
        if (k == null) return;
        var pac = k.GetValue("AutoConfigURL") as string;
        bool proxyOn = k.GetValue("ProxyEnable") is int pe && pe != 0;
        var proxy = k.GetValue("ProxyServer") as string;
        if (!string.IsNullOrWhiteSpace(pac))
        {
            bool odd = pac.StartsWith("file:", StringComparison.OrdinalIgnoreCase) || Uri.TryCreate(pac, UriKind.Absolute, out var u) && IPAddress.TryParse(u.Host, out var pip) && ThreatIntelHelpers.IsPublic(pip);
            var f = FindingFactory.Create("Script de configuração automática de proxy (PAC) definido", ThreatCategory.Trojan, odd ? RiskLevel.Medium : RiskLevel.Info,
                odd ? 55 : 40, odd ? FindingKind.Suspicious : FindingKind.Informational, FindingSource.Network, @"HKCU\...\Internet Settings\AutoConfigURL");
            f.Evidence.Add(new Evidence(DetectionMethod.Configuration, "AutoConfigURL = " + pac,
                "Trojans bancários usam PAC malicioso para desviar o tráfego de sites de bancos. Em empresas, PAC é comum e legítimo."));
            f.RecommendedAction = "Se você não usa proxy corporativo, remova o PAC em Configurações > Rede > Proxy.";
            res.Findings.Add(f);
        }
        res.Check("Rede", "Proxy/PAC", CheckStatus.Passed, proxyOn ? $"Proxy ativo: {proxy}" : "Sem proxy manual" + (pac != null ? "; PAC configurado" : ""));
    }

    // --------------------------- tabelas IP Helper ---------------------------

    private static readonly string[] TcpStates = { "?", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB" };

    private static int Port(uint p) => (int)(((p & 0xFF) << 8) | ((p >> 8) & 0xFF));

    private static IEnumerable<NetworkConnection> ReadTcp(int af)
    {
        int size = 0;
        SysNative.GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, SysNative.TCP_TABLE_OWNER_PID_ALL, 0);
        var buf = Marshal.AllocHGlobal(size + 1024);
        var list = new List<NetworkConnection>();
        try
        {
            size += 1024;
            if (SysNative.GetExtendedTcpTable(buf, ref size, true, af, SysNative.TCP_TABLE_OWNER_PID_ALL, 0) != 0) return list;
            int n = Marshal.ReadInt32(buf);
            int rowSize = af == SysNative.AF_INET ? 24 : 56;
            for (int i = 0; i < n; i++)
            {
                IntPtr row = buf + 4 + i * rowSize;
                if (af == SysNative.AF_INET)
                {
                    uint state = (uint)Marshal.ReadInt32(row);
                    list.Add(new NetworkConnection
                    {
                        Protocol = "TCP", State = state < TcpStates.Length ? TcpStates[state] : state.ToString(),
                        LocalAddress = new IPAddress((uint)Marshal.ReadInt32(row, 4)).ToString(), LocalPort = Port((uint)Marshal.ReadInt32(row, 8)),
                        RemoteAddress = new IPAddress((uint)Marshal.ReadInt32(row, 12)).ToString(), RemotePort = Port((uint)Marshal.ReadInt32(row, 16)),
                        Pid = Marshal.ReadInt32(row, 20)
                    });
                }
                else
                {
                    var la = new byte[16]; Marshal.Copy(row, la, 0, 16);
                    var ra = new byte[16]; Marshal.Copy(row + 24, ra, 0, 16);
                    uint state = (uint)Marshal.ReadInt32(row, 48);
                    list.Add(new NetworkConnection
                    {
                        Protocol = "TCPv6", State = state < TcpStates.Length ? TcpStates[state] : state.ToString(),
                        LocalAddress = new IPAddress(la).ToString(), LocalPort = Port((uint)Marshal.ReadInt32(row, 20)),
                        RemoteAddress = new IPAddress(ra).ToString(), RemotePort = Port((uint)Marshal.ReadInt32(row, 44)),
                        Pid = Marshal.ReadInt32(row, 52)
                    });
                }
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return list;
    }

    private static IEnumerable<NetworkConnection> ReadUdp(int af)
    {
        int size = 0;
        SysNative.GetExtendedUdpTable(IntPtr.Zero, ref size, false, af, SysNative.UDP_TABLE_OWNER_PID, 0);
        var buf = Marshal.AllocHGlobal(size + 1024);
        var list = new List<NetworkConnection>();
        try
        {
            size += 1024;
            if (SysNative.GetExtendedUdpTable(buf, ref size, true, af, SysNative.UDP_TABLE_OWNER_PID, 0) != 0) return list;
            int n = Marshal.ReadInt32(buf);
            int rowSize = af == SysNative.AF_INET ? 12 : 28;
            for (int i = 0; i < n; i++)
            {
                IntPtr row = buf + 4 + i * rowSize;
                if (af == SysNative.AF_INET)
                    list.Add(new NetworkConnection
                    {
                        Protocol = "UDP", State = "LISTEN", LocalAddress = new IPAddress((uint)Marshal.ReadInt32(row)).ToString(),
                        LocalPort = Port((uint)Marshal.ReadInt32(row, 4)), RemoteAddress = "*", Pid = Marshal.ReadInt32(row, 8)
                    });
                else
                {
                    var la = new byte[16]; Marshal.Copy(row, la, 0, 16);
                    list.Add(new NetworkConnection
                    {
                        Protocol = "UDPv6", State = "LISTEN", LocalAddress = new IPAddress(la).ToString(),
                        LocalPort = Port((uint)Marshal.ReadInt32(row, 20)), RemoteAddress = "*", Pid = Marshal.ReadInt32(row, 24)
                    });
                }
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return list;
    }
}

internal static class ThreatIntelHelpers
{
    public static bool IsPublic(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return false;
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return !(b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254)
                     || b[0] == 127 || b[0] == 0 || b[0] >= 224 || (b[0] == 100 && b[1] >= 64 && b[1] <= 127));
        }
        return !(ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.IsIPv6UniqueLocal);
    }
}
