using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace DefenderCheck.Cli;

/// <summary>
/// Estresse de GPU para o teste de estresse: compute shader do Direct3D 11 (vem com o Windows, nada a instalar)
/// com contas de ponto flutuante em laço, despachado sem parar na placa escolhida (ou em todas).
/// Os lotes são ajustados para ~40 ms cada, longe do limite de 2 s do Windows (TDR) que reiniciaria o driver
/// de vídeo. Acesso COM direto pela vtable (sem bibliotecas extras).
/// "dcheck ui gpulist" lista as placas (índice usado em "gpu0", "gpu1"... no "ui stress").
/// </summary>
internal sealed class GpuStress
{
    public volatile string Nome = "";
    public volatile string Info = "";
    public volatile bool Falhou;         // o driver caiu durante o teste
    public readonly int Indice;           // -1 = placa padrao do Windows
    private long _flop, _flopAnt, _tAnt;

    public GpuStress(int indice) { Indice = indice; }

    public double TaxaGflops()
    {
        long f = Interlocked.Read(ref _flop), t = Environment.TickCount64;
        double r = _tAnt == 0 ? 0 : (f - _flopAnt) / Math.Max(1, t - _tAnt) / 1e6;
        _flopAnt = f; _tAnt = t;
        return Math.Round(r, 1);
    }

    private const int Iter = 2048;      // voltas do laco por thread do shader (8 FMA cada)
    private const string Hlsl = @"
RWByteAddressBuffer o : register(u0);
[numthreads(256,1,1)]
void main(uint3 id : SV_DispatchThreadID)
{
    float a = id.x * 1e-6, b = 1.0001, c = 0.9999, d = 0.5;
    float e = 0.25, f = 0.75, g = 0.125, h = 0.375;
    [loop] for (int i = 0; i < 2048; i++)
    {
        a = mad(a, b, c); b = mad(b, c, d); c = mad(c, d, e); d = mad(d, e, f);
        e = mad(e, f, g); f = mad(f, g, h); g = mad(g, h, a); h = mad(h, a, b);
        a = frac(a); b = frac(b) + 0.5; c = frac(c); d = frac(d) + 0.5;
        e = frac(e); f = frac(f) + 0.5; g = frac(g); h = frac(h) + 0.5;
    }
    o.Store(id.x * 4, asuint(a + b + c + d + e + f + g + h));
}";

    // ---------- P/Invoke ----------
    [DllImport("d3d11.dll")]
    private static extern int D3D11CreateDevice(IntPtr adapter, int driverType, IntPtr software, uint flags, IntPtr levels, uint nLevels,
                                                uint sdk, out IntPtr device, out int level, out IntPtr context);
    [DllImport("d3dcompiler_47.dll", CharSet = CharSet.Ansi)]
    private static extern int D3DCompile(byte[] src, IntPtr size, string? name, IntPtr defines, IntPtr include, string entry, string target,
                                         uint f1, uint f2, out IntPtr code, out IntPtr errors);
    [DllImport("dxgi.dll")] private static extern int CreateDXGIFactory1(ref Guid iid, out IntPtr factory);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate uint DRelease(IntPtr self);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate IntPtr DBlobPtr(IntPtr self);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate IntPtr DBlobSize(IntPtr self);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int DCreateBuffer(IntPtr self, ref BufferDesc d, IntPtr init, out IntPtr buf);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int DCreateUav(IntPtr self, IntPtr res, ref UavDesc d, out IntPtr uav);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int DCreateCs(IntPtr self, IntPtr code, IntPtr len, IntPtr link, out IntPtr cs);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int DCreateQuery(IntPtr self, ref QueryDesc d, out IntPtr q);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate void DSetCs(IntPtr self, IntPtr cs, IntPtr inst, uint n);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate void DSetUavs(IntPtr self, uint start, uint n, IntPtr[] uavs, IntPtr counts);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate void DDispatch(IntPtr self, uint x, uint y, uint z);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate void DEnd(IntPtr self, IntPtr async);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int DGetData(IntPtr self, IntPtr async, IntPtr data, uint size, uint flags);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate void DFlush(IntPtr self);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int DEnumAdapters1(IntPtr self, uint i, out IntPtr adapter);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)] private delegate int DGetDesc(IntPtr self, IntPtr desc);

    [StructLayout(LayoutKind.Sequential)] private struct BufferDesc { public uint ByteWidth, Usage, BindFlags, CpuAccess, Misc, Stride; }
    [StructLayout(LayoutKind.Sequential)] private struct UavDesc { public uint Format, Dim, First, Num, Flags; }
    [StructLayout(LayoutKind.Sequential)] private struct QueryDesc { public uint Query, Misc; }

    private static T Fn<T>(IntPtr obj, int slot) where T : Delegate
        => Marshal.GetDelegateForFunctionPointer<T>(Marshal.ReadIntPtr(Marshal.ReadIntPtr(obj), slot * IntPtr.Size));
    private static void Rel(IntPtr p) { if (p != IntPtr.Zero) try { Fn<DRelease>(p, 2)(p); } catch { } }

    public record Placa(int Indice, string Nome, long VramMB, bool Integrada);

    /// <summary>Placas de vídeo reais (sem o "Microsoft Basic Render Driver"), na ordem do DXGI.</summary>
    public static List<Placa> Listar()
    {
        var r = new List<Placa>();
        IntPtr fac = 0;
        try
        {
            var iid = new Guid("770aae78-f26f-4dba-a829-253c83d1b387");   // IDXGIFactory1
            if (CreateDXGIFactory1(ref iid, out fac) < 0) return r;
            var enumA = Fn<DEnumAdapters1>(fac, 12);
            var desc = Marshal.AllocHGlobal(512);
            try
            {
                for (uint i = 0; i < 16; i++)
                {
                    if (enumA(fac, i, out var ad) < 0) break;   // DXGI_ERROR_NOT_FOUND = fim
                    try
                    {
                        if (Fn<DGetDesc>(ad, 10)(ad, desc) < 0) continue;              // GetDesc1
                        uint flags = (uint)Marshal.ReadInt32(desc, 304);
                        if ((flags & 2) != 0) continue;                                // SOFTWARE
                        string nome = (Marshal.PtrToStringUni(desc, 128) ?? "").Split('\0')[0].Trim();
                        long vram = Marshal.ReadIntPtr(desc, 272).ToInt64() >> 20;     // DedicatedVideoMemory
                        uint vendor = (uint)Marshal.ReadInt32(desc, 256);
                        bool integ = vendor == 0x8086 || vram < 600;                     // Intel ou pouca VRAM propria
                        r.Add(new Placa((int)i, nome, vram, integ));
                    }
                    finally { Rel(ad); }
                }
            }
            finally { Marshal.FreeHGlobal(desc); }
        }
        catch { }
        finally { Rel(fac); }
        return r;
    }

    public void Run(Func<bool> parar)
    {
        IntPtr fac = 0, adp = 0, dev = 0, ctx = 0, code = 0, err = 0, cs = 0, buf = 0, uav = 0, q = 0;
        try
        {
            int tipo = 1; // HARDWARE (placa padrao)
            if (Indice >= 0)
            {
                var iid = new Guid("770aae78-f26f-4dba-a829-253c83d1b387");
                if (CreateDXGIFactory1(ref iid, out fac) < 0 || Fn<DEnumAdapters1>(fac, 12)(fac, (uint)Indice, out adp) < 0) { Info = "placa não encontrada"; return; }
                tipo = 0; // UNKNOWN: obrigatorio quando a placa e informada
                var placa = Listar().FirstOrDefault(p => p.Indice == Indice);
                Nome = placa?.Nome ?? "";
            }
            int hr = D3D11CreateDevice(adp, tipo, 0, 0, 0, 0, 7, out dev, out int nivel, out ctx);
            if (hr < 0) { Info = $"sem Direct3D 11 (0x{hr:X8})"; return; }
            if (Nome == "") Nome = Listar().FirstOrDefault()?.Nome ?? "placa padrão";
            if (nivel < 0xb000) { Info = "a placa não suporta compute shader (nível DirectX < 11)"; return; }

            var src = Encoding.ASCII.GetBytes(Hlsl);
            hr = D3DCompile(src, (IntPtr)src.Length, "stress", 0, 0, "main", "cs_5_0", 1u << 15 /*OPTIMIZATION_LEVEL3*/, 0, out code, out err);
            if (hr < 0) { Info = "falha ao compilar o shader" + (err != 0 ? ": " + Marshal.PtrToStringAnsi(Fn<DBlobPtr>(err, 3)(err)) : ""); return; }
            hr = Fn<DCreateCs>(dev, 18)(dev, Fn<DBlobPtr>(code, 3)(code), Fn<DBlobSize>(code, 4)(code), 0, out cs);
            if (hr < 0) { Info = $"falha ao criar o shader (0x{hr:X8})"; return; }

            const uint maxThreads = 65535u * 256u;
            var bd = new BufferDesc { ByteWidth = maxThreads * 4, Usage = 0, BindFlags = 0x80 /*UAV*/, Misc = 0x20 /*RAW*/ };
            hr = Fn<DCreateBuffer>(dev, 3)(dev, ref bd, 0, out buf);
            if (hr < 0) { Info = $"sem memória de vídeo para o teste (0x{hr:X8})"; return; }
            var ud = new UavDesc { Format = 39 /*R32_TYPELESS*/, Dim = 1 /*BUFFER*/, First = 0, Num = maxThreads, Flags = 1 /*RAW*/ };
            hr = Fn<DCreateUav>(dev, 8)(dev, buf, ref ud, out uav);
            if (hr < 0) { Info = $"falha ao criar a visão do buffer (0x{hr:X8})"; return; }
            var qd = new QueryDesc { Query = 0 /*EVENT*/, Misc = 0 };
            hr = Fn<DCreateQuery>(dev, 24)(dev, ref qd, out q);
            if (hr < 0) { Info = $"falha ao criar a consulta (0x{hr:X8})"; return; }

            var setCs = Fn<DSetCs>(ctx, 69); var setUav = Fn<DSetUavs>(ctx, 68); var dispatch = Fn<DDispatch>(ctx, 41);
            var end = Fn<DEnd>(ctx, 28); var getData = Fn<DGetData>(ctx, 29); var flush = Fn<DFlush>(ctx, 111);
            setCs(ctx, cs, 0, 0);
            setUav(ctx, 0, 1, new[] { uav }, 0);
            var dado = Marshal.AllocHGlobal(8);
            uint grupos = 64;
            Info = "rodando";
            var sw = new Stopwatch();
            while (!parar())
            {
                sw.Restart();
                dispatch(ctx, grupos, 1, 1);
                end(ctx, q);
                flush(ctx);
                // espera a GPU terminar o lote (sem isso a fila cresce e o Parar demora)
                int rd;
                while ((rd = getData(ctx, q, dado, 4, 0)) == 1 /*S_FALSE*/) { if (sw.ElapsedMilliseconds > 1500) break; Thread.Yield(); }
                if (rd < 0) { Info = $"falha 0x{rd:X8}"; Falhou = true; break; }
                double ms = sw.Elapsed.TotalMilliseconds;
                Interlocked.Add(ref _flop, (long)grupos * 256 * Iter * 8 * 2);
                // ajusta o lote para ~40 ms (resposta rapida ao Parar e longe do TDR de 2 s)
                if (ms < 25 && grupos < 65535) grupos = (uint)Math.Min(65535, grupos * 2);
                else if (ms > 80 && grupos > 1) grupos = Math.Max(1, grupos / 2);
            }
            Marshal.FreeHGlobal(dado);
            if (!Falhou) Info = "parado";
        }
        catch (Exception e) { Info = "erro: " + e.Message; }
        finally { Rel(q); Rel(uav); Rel(buf); Rel(cs); Rel(code); Rel(err); Rel(ctx); Rel(dev); Rel(adp); Rel(fac); }
    }
}
