using System.Runtime.InteropServices;

namespace DefenderCheck.Analysis.Amsi;

public enum AmsiVerdict { NotScanned, Clean, NotDetected, BlockedByAdmin, Detected, Unavailable }

public sealed record AmsiResult(AmsiVerdict Verdict, int RawResult, string? Error = null);

/// <summary>
/// Integração com a Antimalware Scan Interface do Windows: envia conteúdo em memória ao(s) provedor(es)
/// antivírus registrados (ex.: Microsoft Defender) e recebe o veredito. É uma segunda opinião real,
/// baseada no motor do antivírus instalado — não substitui nem depende da proteção em tempo real.
/// </summary>
public sealed class AmsiScanner : IDisposable
{
    private IntPtr _context;
    private readonly object _initLock = new();
    private bool _initialized;
    public string? InitError { get; private set; }
    public bool Available { get { EnsureInit(); return _context != IntPtr.Zero; } }

    public const long MaxBufferSize = 32L * 1024 * 1024;

    private void EnsureInit()
    {
        if (_initialized) return;
        lock (_initLock)
        {
            if (_initialized) return;
            try
            {
                int hr = AmsiInitialize("DefenderCheck", out _context);
                if (hr != 0) { InitError = $"AmsiInitialize falhou (0x{hr:X8})"; _context = IntPtr.Zero; }
            }
            catch (DllNotFoundException) { InitError = "amsi.dll indisponível neste sistema"; }
            catch (EntryPointNotFoundException) { InitError = "AMSI não suportado"; }
            _initialized = true;
        }
    }

    public AmsiResult Scan(ReadOnlySpan<byte> content, string contentName)
    {
        EnsureInit();
        if (_context == IntPtr.Zero) return new(AmsiVerdict.Unavailable, 0, InitError);
        if (content.Length == 0) return new(AmsiVerdict.NotScanned, 0);
        if (content.Length > MaxBufferSize) content = content[..(int)MaxBufferSize];
        unsafe
        {
            fixed (byte* p = content)
            {
                int hr = AmsiScanBuffer(_context, (IntPtr)p, (uint)content.Length, contentName, IntPtr.Zero, out int result);
                if (hr != 0) return new(AmsiVerdict.Unavailable, 0, Describe("AmsiScanBuffer", hr));
                return new(Classify(result), result);
            }
        }
    }

    public AmsiResult ScanString(string text, string contentName)
    {
        EnsureInit();
        if (_context == IntPtr.Zero) return new(AmsiVerdict.Unavailable, 0, InitError);
        int hr = AmsiScanString(_context, text, contentName, IntPtr.Zero, out int result);
        if (hr != 0) return new(AmsiVerdict.Unavailable, 0, Describe("AmsiScanString", hr));
        return new(Classify(result), result);
    }

    private static string Describe(string fn, int hr) => unchecked((uint)hr) == 0x80070015
        ? "nenhum provedor antivírus AMSI pronto (a proteção em tempo real do antivírus instalado pode estar desativada)"
        : $"{fn} falhou (0x{hr:X8})";

    private static AmsiVerdict Classify(int r) => r switch
    {
        0 => AmsiVerdict.Clean,
        1 => AmsiVerdict.NotDetected,
        >= 0x4000 and <= 0x4FFF => AmsiVerdict.BlockedByAdmin,
        >= 32768 => AmsiVerdict.Detected,
        _ => AmsiVerdict.NotDetected
    };

    public void Dispose()
    {
        if (_context != IntPtr.Zero) { AmsiUninitialize(_context); _context = IntPtr.Zero; }
    }

    [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
    private static extern int AmsiInitialize(string appName, out IntPtr amsiContext);

    [DllImport("amsi.dll")]
    private static extern void AmsiUninitialize(IntPtr amsiContext);

    [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
    private static extern int AmsiScanBuffer(IntPtr amsiContext, IntPtr buffer, uint length, string contentName, IntPtr session, out int result);

    [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
    private static extern int AmsiScanString(IntPtr amsiContext, string str, string contentName, IntPtr session, out int result);
}
