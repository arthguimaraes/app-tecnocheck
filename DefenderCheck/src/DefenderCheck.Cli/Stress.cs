using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace DefenderCheck.Cli;

/// <summary>
/// Teste de estresse para a aba Testes do TecnoCheck: "dcheck ui stress cpu,fpu,cache,mem,disk [pasta]".
/// Uma thread por processador lógico alterna as cargas marcadas (CPU inteiro, FPU/AVX, cache, memória);
/// o disco tem uma thread própria. Cada carga confere o próprio resultado: diferença = erro de estabilidade
/// (o mesmo critério do AIDA64). Para com "C" na entrada padrão ou quando ela fecha (TecnoCheck encerrado).
/// Eventos: {"ev":"stress",...} a cada segundo, {"ev":"stresserr",...} no primeiro erro de cada carga, {"ev":"ok"} no fim.
/// </summary>
internal static class Stress
{
    [StructLayout(LayoutKind.Sequential)]
    private struct MemStatus
    {
        public uint Length, Load;
        public ulong TotalPhys, AvailPhys, TotalPage, AvailPage, TotalVirt, AvailVirt, AvailExt;
    }
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GlobalMemoryStatusEx(ref MemStatus m);

    private static volatile bool _stop;
    private static readonly long[] _ops = new long[5];     // voltas concluidas por carga
    private static readonly long[] _err = new long[5];     // erros por carga
    private static readonly int[] _avisado = new int[5];
    private static readonly string[] _nome = { "cpu", "fpu", "cache", "mem", "disk" };
    private static long _diskBytes;
    private static string _diskInfo = "", _diskErro = "o arquivo gravado voltou diferente na leitura";
    private static int _memFalta;                          // partes que nao conseguiram reservar RAM
    private static readonly System.Collections.Concurrent.ConcurrentQueue<string> _avisos = new();   // teste nao feito (nao e defeito)

    public static int Run(Action<object> emit, string? kinds, string? dir)
    {
        var set = new HashSet<string>((kinds ?? "cpu,fpu,cache").ToLowerInvariant().Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        bool cpu = set.Contains("cpu"), fpu = set.Contains("fpu"), cache = set.Contains("cache"), mem = set.Contains("mem"), disk = set.Contains("disk");
        // "gpu" = placa padrao do Windows; "gpu0", "gpu1"... = placa pelo indice do "ui gpulist"
        var gpus = set.Where(s => s.StartsWith("gpu")).Select(s => new GpuStress(int.TryParse(s.AsSpan(3), out var gi) ? gi : -1)).ToList();
        bool gpu = gpus.Count > 0;
        if (!(cpu || fpu || cache || mem || disk || gpu)) { emit(new { ev = "error", message = "Marque ao menos um item para estressar." }); return 3; }

        new Thread(() =>
        {
            try { string? l; while ((l = Console.In.ReadLine()) != null) if (l.Replace("\uFEFF", "").Trim().ToUpperInvariant() == "C") break; } catch { }
            _stop = true;
        }) { IsBackground = true, Name = "stress-stdin" }.Start();

        int n = Environment.ProcessorCount;
        // memoria: toda a RAM livre menos ~400 MB de folga para o Windows (uso fica perto de 100%), repartida entre as threads
        long memPorThread = 0;
        if (mem)
        {
            var ms = new MemStatus { Length = (uint)Marshal.SizeOf<MemStatus>() };
            ulong livre = GlobalMemoryStatusEx(ref ms) ? ms.AvailPhys : 2UL << 30;
            long alvo = (long)livre - (400L << 20);
            if (alvo < (64L << 20)) alvo = 64L << 20;
            memPorThread = Math.Max(8L << 20, alvo / n) / 8 * 8;
        }
        var cargas = new List<int>();
        if (cpu) cargas.Add(0); if (fpu) cargas.Add(1); if (cache) cargas.Add(2); if (mem) cargas.Add(3);

        var ths = new List<Thread>();
        if (cargas.Count > 0)
            for (int i = 0; i < n; i++)
            {
                int id = i;
                var t = new Thread(() => Worker(id, cargas.ToArray(), memPorThread)) { IsBackground = true, Priority = ThreadPriority.BelowNormal, Name = "stress-" + i };
                ths.Add(t);
            }
        string? arq = null;
        if (disk)
        {
            var pasta = string.IsNullOrWhiteSpace(dir) ? Path.GetTempPath() : dir!;
            arq = Path.Combine(pasta, "tecnocheck-stress-" + Environment.ProcessId + ".tmp");
            ths.Add(new Thread(() => DiskWorker(arq)) { IsBackground = true, Name = "stress-disk" });
        }
        foreach (var g in gpus) ths.Add(new Thread(() => g.Run(() => _stop)) { IsBackground = true, Name = "stress-gpu" });
        foreach (var t in ths) t.Start();

        var falhas = new HashSet<GpuStress>();
        var sw = Stopwatch.StartNew();
        long[] ant = new long[5]; long antDisk = 0; double antT = 0;
        emit(new { ev = "stressstart", threads = n, kinds = set.ToArray(), memMB = memPorThread * n / (1 << 20),
                   avx = Avx2.IsSupported, fma = Fma.IsSupported, disk = arq ?? "" });
        while (!_stop)
        {
            Thread.Sleep(1000);
            double t = sw.Elapsed.TotalSeconds, dt = Math.Max(0.001, t - antT);
            var taxa = new double[5];
            for (int k = 0; k < 5; k++) { long v = Interlocked.Read(ref _ops[k]); taxa[k] = (v - ant[k]) / dt; ant[k] = v; }
            long db = Interlocked.Read(ref _diskBytes);
            double mbs = (db - antDisk) / dt / (1 << 20); antDisk = db; antT = t;
            for (int k = 0; k < 5; k++)
                if (Interlocked.Read(ref _err[k]) > 0 && Interlocked.Exchange(ref _avisado[k], 1) == 0)
                    emit(new { ev = "stresserr", kind = _nome[k], t = Math.Round(t), message = Msg(k) });
            foreach (var g in gpus)
                if (g.Falhou && falhas.Add(g)) emit(new { ev = "stresserr", kind = "gpu", t = Math.Round(t), message = $"A placa de vídeo {g.Nome} parou de responder ({g.Info})." });
            while (_avisos.TryDequeue(out var av)) emit(new { ev = "stressaviso", message = av });
            emit(new { ev = "stress", t = Math.Round(t, 1), memPass = Interlocked.Read(ref _memPass), memPadrao = _padNome[Volatile.Read(ref _memPadraoAtual)],
                       rate = new { cpu = taxa[0], fpu = taxa[1], cache = taxa[2], mem = taxa[3] },
                       errors = new { cpu = _err[0], fpu = _err[1], cache = _err[2], mem = _err[3], disk = _err[4] },
                       diskMBs = Math.Round(mbs, 1), diskInfo = _diskInfo,
                       gpus = gpus.Select(g => new { name = g.Nome, info = g.Info, rate = g.TaxaGflops() }).ToArray() });
        }
        foreach (var t in ths) t.Join(4000);
        if (arq != null) try { File.Delete(arq); } catch { }
        emit(new { ev = "ok", message = "Teste de estresse encerrado." });
        return 0;
    }

    private static string Msg(int k) => k switch
    {
        0 => "Erro de cálculo inteiro na CPU (instabilidade: temperatura, energia ou overclock).",
        1 => "Erro de cálculo de ponto flutuante (FPU/AVX) — instabilidade da CPU.",
        2 => "Erro de leitura no cache da CPU.",
        3 => MemMsg(),
        _ => "Erro no disco: " + _diskErro + "."
    };

    private static void Falha(int k) => Interlocked.Increment(ref _err[k]);

    private static void Worker(int id, int[] cargas, long memBytes)
    {
        ulong refCpu = 0; double refFpu = double.NaN;
        var cacheBuf = new long[256 * 1024 / 8];   // 256 KB: cabe no L2
        long[]? memBuf = null;
        if (memBytes > 0) try { memBuf = GC.AllocateUninitializedArray<long>((int)Math.Min(memBytes / 8, Array.MaxLength)); }
            catch { if (Interlocked.Increment(ref _memFalta) == 1) _avisos.Enqueue("O Windows não liberou toda a RAM pedida: a memória NÃO foi testada por completo. Feche programas e repita."); }
        if (memBytes > 0 && memBuf == null)
        {
            cargas = cargas.Where(k => k != 3).ToArray();
            if (cargas.Length == 0) return;
        }
        ulong seed = 0x9E3779B97F4A7C15UL * (ulong)(id + 1), seedCpu = seed;
        while (!_stop)
            foreach (int k in cargas)
            {
                if (_stop) break;
                var fim = Environment.TickCount64 + 250;      // ~250 ms em cada carga
                do
                {
                    switch (k)
                    {
                        case 0: { ulong r = IntKernel(seedCpu); if (refCpu == 0) refCpu = r; else if (r != refCpu) Falha(0); break; }
                        case 1: { double r = FpuKernel(id); if (double.IsNaN(refFpu)) refFpu = r; else if (r != refFpu) Falha(1); break; }
                        case 2: CacheKernel(cacheBuf, ref seed); break;
                        case 3: MemKernel(memBuf!, ref seed); break;
                    }
                    Interlocked.Increment(ref _ops[k]);
                } while (!_stop && Environment.TickCount64 < fim && k != 3);
            }
    }

    // inteiros: multiplicacao, rotacao e xor encadeados (deterministico)
    private static ulong IntKernel(ulong s)
    {
        ulong a = s, b = s ^ 0xD1B54A32D192ED03UL, c = 0x8CB92BA72F3D8DD7UL;
        for (int i = 0; i < 200_000; i++)
        {
            a = a * 6364136223846793005UL + 1442695040888963407UL;
            b ^= (a >> 29) | (a << 35);
            c += b * 0x9E3779B97F4A7C15UL; c = (c << 13) | (c >> 51);
        }
        return a ^ b ^ c;
    }

    // ponto flutuante: FMA vetorial (AVX) quando houver, que e o que mais esquenta
    private static double FpuKernel(int id)
    {
        double s0 = 1.0 + id * 1e-9;
        if (Fma.IsSupported && Avx.IsSupported)
        {
            var m = Vector256.Create(0.9999999, 0.9999998, 0.9999997, 0.9999996);
            var add = Vector256.Create(1e-7, 2e-7, 3e-7, 4e-7);
            Vector256<double> v0 = Vector256.Create(s0), v1 = Vector256.Create(s0 + 1), v2 = Vector256.Create(s0 + 2), v3 = Vector256.Create(s0 + 3),
                              v4 = Vector256.Create(s0 + 4), v5 = Vector256.Create(s0 + 5), v6 = Vector256.Create(s0 + 6), v7 = Vector256.Create(s0 + 7);
            for (int i = 0; i < 100_000; i++)
            {
                v0 = Fma.MultiplyAdd(v0, m, add); v1 = Fma.MultiplyAdd(v1, m, add); v2 = Fma.MultiplyAdd(v2, m, add); v3 = Fma.MultiplyAdd(v3, m, add);
                v4 = Fma.MultiplyAdd(v4, m, add); v5 = Fma.MultiplyAdd(v5, m, add); v6 = Fma.MultiplyAdd(v6, m, add); v7 = Fma.MultiplyAdd(v7, m, add);
            }
            var t = Avx.Add(Avx.Add(Avx.Add(v0, v1), Avx.Add(v2, v3)), Avx.Add(Avx.Add(v4, v5), Avx.Add(v6, v7)));
            return t.GetElement(0) + t.GetElement(1) + t.GetElement(2) + t.GetElement(3);
        }
        double x0 = s0, x1 = s0 + 1, x2 = s0 + 2, x3 = s0 + 3;
        for (int i = 0; i < 400_000; i++)
        {
            x0 = Math.FusedMultiplyAdd(x0, 0.9999999, 1e-7); x1 = Math.FusedMultiplyAdd(x1, 0.9999998, 2e-7);
            x2 = Math.FusedMultiplyAdd(x2, 0.9999997, 3e-7); x3 = Math.FusedMultiplyAdd(x3, 0.9999996, 4e-7);
            x0 += Math.Sqrt(x1) * 1e-12;
        }
        return x0 + x1 + x2 + x3;
    }

    // cache: grava um padrao no bloco de 256 KB e confere (varias passadas)
    private static void CacheKernel(long[] b, ref ulong seed)
    {
        seed = seed * 6364136223846793005UL + 1;
        long s = (long)seed;
        for (int p = 0; p < 8; p++)
        {
            long q = s + p;
            for (int i = 0; i < b.Length; i++) b[i] = q ^ (i * 0x5851F42D4C957F2DL);
            for (int i = 0; i < b.Length; i++) if (b[i] != (q ^ (i * 0x5851F42D4C957F2DL))) { Falha(2); break; }
        }
    }

    // memoria: padroes do tipo MemTest86 sobre toda a RAM livre. Cada chamada roda um padrao no bloco da thread:
    // 0 tudo 0 / tudo 1, 1 xadrez 0x55/0xAA, 2 um bit andando, 3 endereco no proprio endereco (acha erro de
    // enderecamento), 4 aleatorio com semente, 5 inversao movel (sobe gravando o inverso, desce conferindo).
    private static readonly string[] _padNome = { "0/1 sólido", "xadrez", "bit andando", "endereço próprio", "aleatório", "inversão móvel" };
    private static long _memPass;
    private static int _memPadraoAtual;
    private static long _memErrAddr; private static ulong _memErrExp, _memErrGot; private static int _memErrPad = -1, _memErrCount;
    private static void MemFalha(ref long[] b, int i, ulong exp, ulong got, int pad)
    {
        if (Interlocked.Increment(ref _memErrCount) == 1)
            unsafe { fixed (long* p = b) { _memErrAddr = (long)(p + i); } _memErrExp = exp; _memErrGot = got; _memErrPad = pad; }
        Falha(3);
    }
    private static string MemMsg()
    {
        if (_memErrPad < 0) return "Erro na memória RAM: o valor gravado voltou diferente (pente ou slot com defeito).";
        ulong x = _memErrExp ^ _memErrGot;
        int bits = System.Numerics.BitOperations.PopCount(x);
        int bit = System.Numerics.BitOperations.TrailingZeroCount(x);
        return $"Erro na memória RAM (padrão \"{_padNome[_memErrPad]}\"): no endereço 0x{_memErrAddr:X} gravou 0x{_memErrExp:X16} e leu 0x{_memErrGot:X16} " +
               $"({bits} bit(s) trocado(s), a partir do bit {bit}). Pente ou slot com defeito: teste um pente por vez para achar qual.";
    }
    private static void MemKernel(long[] b, ref ulong seed)
    {
        int pad = (int)(Interlocked.Increment(ref _memPass) % 6);
        Volatile.Write(ref _memPadraoAtual, pad);
        var u = MemoryMarshal.Cast<long, ulong>(b.AsSpan());
        int n = u.Length;
        switch (pad)
        {
            case 0:
                foreach (ulong v in new[] { 0UL, ~0UL })
                {
                    u.Fill(v);
                    for (int i = 0; i < n && !_stop; i++) if (u[i] != v) { MemFalha(ref b, i, v, u[i], pad); break; }
                }
                break;
            case 1:
                foreach (ulong v in new[] { 0x5555555555555555UL, 0xAAAAAAAAAAAAAAAAUL })
                {
                    for (int i = 0; i < n && !_stop; i++) u[i] = (i & 1) == 0 ? v : ~v;
                    for (int i = 0; i < n && !_stop; i++) { ulong e = (i & 1) == 0 ? v : ~v; if (u[i] != e) { MemFalha(ref b, i, e, u[i], pad); break; } }
                }
                break;
            case 2:
                for (int i = 0; i < n && !_stop; i++) u[i] = 1UL << (i & 63);
                for (int i = 0; i < n && !_stop; i++) { ulong e = 1UL << (i & 63); if (u[i] != e) { MemFalha(ref b, i, e, u[i], pad); break; } }
                for (int i = 0; i < n && !_stop; i++) u[i] = ~(1UL << (i & 63));
                for (int i = 0; i < n && !_stop; i++) { ulong e = ~(1UL << (i & 63)); if (u[i] != e) { MemFalha(ref b, i, e, u[i], pad); break; } }
                break;
            case 3:
                unsafe
                {
                    fixed (long* p0 = b)
                    {
                        ulong* p = (ulong*)p0;
                        for (int i = 0; i < n && !_stop; i++) p[i] = (ulong)(p + i);
                        for (int i = 0; i < n && !_stop; i++) if (p[i] != (ulong)(p + i)) { MemFalha(ref b, i, (ulong)(p + i), p[i], pad); break; }
                    }
                }
                break;
            case 4:
            {
                seed = seed * 6364136223846793005UL + 1;
                ulong s = seed, r = s;
                for (int i = 0; i < n && !_stop; i++) { r ^= r << 13; r ^= r >> 7; r ^= r << 17; u[i] = r; }
                r = s;
                for (int i = 0; i < n && !_stop; i++) { r ^= r << 13; r ^= r >> 7; r ^= r << 17; if (u[i] != r) { MemFalha(ref b, i, r, u[i], pad); break; } }
                break;
            }
            default:
            {
                const ulong v = 0x0F0F0F0FF0F0F0F0UL;
                u.Fill(v);
                for (int i = 0; i < n && !_stop; i++) { if (u[i] != v) { MemFalha(ref b, i, v, u[i], pad); break; } u[i] = ~v; }
                for (int i = n - 1; i >= 0 && !_stop; i--) { if (u[i] != ~v) { MemFalha(ref b, i, ~v, u[i], pad); break; } u[i] = v; }
                break;
            }
        }
    }
    // disco: grava ate 1 GB (ou 5% do espaco livre) sem cache e le de volta conferindo
    private static void DiskWorker(string arq)
    {
        try
        {
            long livre = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(arq))!).AvailableFreeSpace;
            long tam = Math.Min(1L << 30, livre / 20) / (4 << 20) * (4 << 20);
            if (tam < (16 << 20)) { _diskInfo = "pouco espaço livre"; _avisos.Enqueue("Disco NÃO testado: pouco espaço livre."); return; }
            _diskInfo = $"{tam >> 20} MB em {Path.GetPathRoot(arq)}";
            // sem cache do Windows (NO_BUFFERING): o buffer precisa estar alinhado a 4 KB
            var raw = GC.AllocateUninitializedArray<byte>((4 << 20) + 4096, pinned: true);
            long ad = (long)Marshal.UnsafeAddrOfPinnedArrayElement(raw, 0);
            int off = (int)((4096 - ad % 4096) % 4096);
            var buf = new ArraySegment<byte>(raw, off, 4 << 20);
            int volta = 0;
            while (!_stop)
            {
                // 20 voltas gravando; depois so le, para nao gastar a vida util do SSD
                if (volta < 20)
                {
                volta++;
                using (var fs = new FileStream(arq, FileMode.Create, FileAccess.Write, FileShare.None, 0, FileOptions.WriteThrough | (FileOptions)0x20000000))
                    for (long pos = 0; pos < tam && !_stop; pos += buf.Count)
                    {
                        Preenche(buf, pos, volta);
                        fs.Write(buf.Array!, buf.Offset, buf.Count);
                        Interlocked.Add(ref _diskBytes, buf.Count);
                    }
                }
                if (_stop) break;
                using (var fs = new FileStream(arq, FileMode.Open, FileAccess.Read, FileShare.None, 0, (FileOptions)0x20000000))
                    for (long pos = 0; pos < tam && !_stop; pos += buf.Count)
                    {
                        int lidos = 0; while (lidos < buf.Count) { int r = fs.Read(buf.Array!, buf.Offset + lidos, buf.Count - lidos); if (r <= 0) break; lidos += r; }
                        Interlocked.Add(ref _diskBytes, lidos);
                        if (lidos != buf.Count || !Confere(buf, pos, volta)) { Falha(4); }
                    }
                Interlocked.Increment(ref _ops[4]);
            }
        }
        catch (Exception e) when (e is UnauthorizedAccessException || e.HResult == unchecked((int)0x80070070))   // sem permissao / disco cheio
        { _diskInfo = e.Message; _avisos.Enqueue("Disco NÃO testado por completo: " + e.Message); }
        catch (Exception e) { _diskInfo = "erro: " + e.Message; _diskErro = e.Message.TrimEnd('.'); Falha(4); }
    }
    private static void Preenche(ArraySegment<byte> b, long pos, int volta)
    {
        var l = MemoryMarshal.Cast<byte, long>(b.AsSpan());
        long q = (pos >> 3) ^ ((long)volta << 48);
        for (int i = 0; i < l.Length; i++) l[i] = q + i;
    }
    private static bool Confere(ArraySegment<byte> b, long pos, int volta)
    {
        var l = MemoryMarshal.Cast<byte, long>(b.AsSpan());
        long q = (pos >> 3) ^ ((long)volta << 48);
        for (int i = 0; i < l.Length; i++) if (l[i] != q + i) return false;
        return true;
    }
}
