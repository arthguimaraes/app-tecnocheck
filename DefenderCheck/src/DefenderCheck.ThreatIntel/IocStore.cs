using System.Net;
using System.Net.Sockets;
using DefenderCheck.Core.Abstractions;

namespace DefenderCheck.ThreatIntel;

/// <summary>
/// Indicadores de comprometimento de rede. Arquivos texto, uma entrada por linha, separada por TAB:
/// valor \t fonte \t ameaça. IPs aceitam notação CIDR (ex.: 203.0.113.0/24).
/// </summary>
public sealed class IocStore
{
    private readonly Dictionary<string, (string src, string? threat)> _domains = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (string src, string? threat)> _ips = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<(IPAddress net, int prefix, string src, string? threat)> _cidrs = new();

    public int DomainCount => _domains.Count;
    public int IpCount => _ips.Count + _cidrs.Count;

    public static IocStore Load(string domainsFile, string ipsFile)
    {
        var s = new IocStore();
        foreach (var (v, src, threat) in ReadLines(domainsFile))
            s._domains[v.TrimEnd('.')] = (src, threat);
        foreach (var (v, src, threat) in ReadLines(ipsFile))
        {
            int slash = v.IndexOf('/');
            if (slash > 0 && IPAddress.TryParse(v[..slash], out var net) && int.TryParse(v[(slash + 1)..], out int prefix))
                s._cidrs.Add((net, prefix, src, threat));
            else if (IPAddress.TryParse(v, out var ip))
                s._ips[ip.ToString()] = (src, threat);
        }
        return s;
    }

    private static IEnumerable<(string v, string src, string? threat)> ReadLines(string file)
    {
        if (!File.Exists(file)) yield break;
        foreach (var raw in File.ReadLines(file))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            var parts = line.Split('\t');
            yield return (parts[0].Trim(), parts.Length > 1 ? parts[1] : "local", parts.Length > 2 && parts[2].Length > 0 ? parts[2] : null);
        }
    }

    // Serviços comuns: as listas os trazem porque alguém hospedou vírus lá, mas acessá-los é normal.
    private static readonly HashSet<string> TrustedDomains = new()
    {
        "google.com", "googleapis.com", "gstatic.com", "youtube.com", "microsoft.com", "live.com", "office.com", "windows.com", "1drv.ms", "sharepoint.com",
        "apple.com", "icloud.com", "amazon.com", "facebook.com", "instagram.com", "whatsapp.com", "whatsapp.net", "t.me", "telegram.org",
        "discord.com", "discordapp.com", "steamcommunity.com", "steampowered.com", "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org",
        "sourceforge.net", "dropbox.com", "mediafire.com", "mega.nz", "wetransfer.com", "catbox.moe", "pastebin.com", "archive.org",
        "cloudflare.com", "jsdelivr.net", "unpkg.com"
    };
    private static readonly HashSet<string> TrustedIps = new()
    { "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220" };

    public IocMatch? LookupDomain(string domain)
    {
        domain = domain.Trim().TrimEnd('.').ToLowerInvariant();
        if (TrustedDomains.Any(t => domain == t || domain.EndsWith("." + t, StringComparison.Ordinal))) return null;
        // Verifica o domínio e os domínios-pai (a.b.mal.com -> b.mal.com -> mal.com), sem chegar ao TLD.
        var d = domain;
        while (d.Contains('.'))
        {
            if (_domains.TryGetValue(d, out var hit))
                return new IocMatch(domain, d == domain ? "domínio" : $"subdomínio de {d}", hit.src, hit.threat);
            d = d[(d.IndexOf('.') + 1)..];
        }
        return null;
    }

    public IocMatch? LookupIp(string ipText)
    {
        if (!IPAddress.TryParse(ipText, out var ip)) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (TrustedIps.Contains(ip.ToString())) return null;
        if (_ips.TryGetValue(ip.ToString(), out var hit)) return new IocMatch(ip.ToString(), "IP", hit.src, hit.threat);
        foreach (var (net, prefix, src, threat) in _cidrs)
            if (InSubnet(ip, net, prefix)) return new IocMatch(ip.ToString(), $"IP na faixa {net}/{prefix}", src, threat);
        return null;
    }

    private static bool InSubnet(IPAddress ip, IPAddress net, int prefix)
    {
        if (ip.AddressFamily != net.AddressFamily) return false;
        var a = ip.GetAddressBytes(); var b = net.GetAddressBytes();
        int full = prefix / 8, rem = prefix % 8;
        for (int i = 0; i < full && i < a.Length; i++) if (a[i] != b[i]) return false;
        if (rem == 0 || full >= a.Length) return true;
        int mask = 0xFF << (8 - rem) & 0xFF;
        return (a[full] & mask) == (b[full] & mask);
    }

    public static bool IsPublicAddress(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (IPAddress.IsLoopback(ip) || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return false;
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return !(b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168)
                     || (b[0] == 169 && b[1] == 254) || b[0] == 127 || b[0] == 0 || b[0] >= 224
                     || (b[0] == 100 && b[1] >= 64 && b[1] <= 127));
        }
        return !(ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.IsIPv6UniqueLocal);
    }
}
