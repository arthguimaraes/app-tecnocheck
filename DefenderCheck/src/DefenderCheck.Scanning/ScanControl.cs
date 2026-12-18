using System.Diagnostics;

namespace DefenderCheck.Scanning;

/// <summary>Controle externo de uma verificação: pausar, retomar e cancelar com segurança.</summary>
public sealed class ScanControl : IDisposable
{
    private readonly ManualResetEventSlim _running = new(true);
    private readonly CancellationTokenSource _cts = new();

    public CancellationToken Token => _cts.Token;
    public bool IsPaused => !_running.IsSet;
    public bool IsCancelled => _cts.IsCancellationRequested;

    public void Pause() => _running.Reset();
    public void Resume() => _running.Set();
    /// <summary>Cancelamento seguro: os arquivos em análise terminam, nada fica pela metade (a análise é somente leitura).</summary>
    public void Cancel() { _cts.Cancel(); _running.Set(); }

    /// <summary>Bloqueia enquanto pausado.</summary>
    public void WaitIfPaused() => _running.Wait(_cts.Token);

    public void Dispose() { _running.Dispose(); _cts.Dispose(); }
}

/// <summary>
/// Limita o consumo de CPU e memória ajustando dinamicamente quantos trabalhadores podem analisar ao mesmo tempo.
/// </summary>
public sealed class ResourceGovernor : IDisposable
{
    private readonly int _max;
    private readonly int _cpuLimit;
    private readonly long _memoryLimit;
    private volatile int _allowed;
    private int _active;
    private readonly Timer _timer;
    private TimeSpan _lastCpu;
    private DateTime _lastWall;
    private DateTime _lastCollect = DateTime.MinValue;
    private readonly Process _self = Process.GetCurrentProcess();

    public int Allowed => _allowed;
    public double LastCpuPercent { get; private set; }

    public ResourceGovernor(int maxWorkers, int cpuLimitPercent, long memoryLimitBytes)
    {
        _max = Math.Max(1, maxWorkers);
        _allowed = _max;
        _cpuLimit = Math.Clamp(cpuLimitPercent, 5, 100);
        _memoryLimit = memoryLimitBytes;
        _lastCpu = _self.TotalProcessorTime;
        _lastWall = DateTime.UtcNow;
        _timer = new Timer(_ => Adjust(), null, 500, 500);
    }

    private void Adjust()
    {
        try
        {
            _self.Refresh();
            var cpu = _self.TotalProcessorTime;
            var now = DateTime.UtcNow;
            double wall = (now - _lastWall).TotalMilliseconds;
            if (wall <= 0) return;
            double pct = (cpu - _lastCpu).TotalMilliseconds / (wall * Environment.ProcessorCount) * 100;
            _lastCpu = cpu; _lastWall = now;
            LastCpuPercent = pct;
            bool memoryHigh = _memoryLimit > 0 && _self.PrivateMemorySize64 > _memoryLimit;
            if (memoryHigh && (now - _lastCollect).TotalSeconds >= 2)
            {
                // Os buffers de conteúdo ficam no Large Object Heap (geração 2): coleta completa com compactação.
                System.Runtime.GCSettings.LargeObjectHeapCompactionMode = System.Runtime.GCLargeObjectHeapCompactionMode.CompactOnce;
                GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
                _lastCollect = DateTime.UtcNow;
                _self.Refresh();
                memoryHigh = _self.PrivateMemorySize64 > _memoryLimit;
            }
            if ((_cpuLimit < 100 && pct > _cpuLimit) || memoryHigh) _allowed = Math.Max(1, _allowed - 1);
            else if (pct < _cpuLimit * 0.75 && _allowed < _max) _allowed++;
        }
        catch { }
    }

    public void Acquire(CancellationToken ct)
    {
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            int a = Volatile.Read(ref _active);
            if (a < _allowed && Interlocked.CompareExchange(ref _active, a + 1, a) == a) return;
            Thread.Sleep(15);
        }
    }

    public void Release() => Interlocked.Decrement(ref _active);

    public void Dispose() { _timer.Dispose(); _self.Dispose(); }
}
