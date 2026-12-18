using DefenderCheck.Core.Interop;
using DefenderCheck.Core.IO;

namespace DefenderCheck.Analysis;

/// <summary>Enumeração de fluxos de dados alternativos (ADS) do NTFS, usados para esconder conteúdo.</summary>
public static class AlternateStreams
{
    private static readonly IntPtr Invalid = new(-1);

    /// <summary>Lista fluxos nomeados (exclui o fluxo principal "::$DATA").</summary>
    public static List<(string name, long size)> List(string path)
    {
        var list = new List<(string, long)>();
        IntPtr h = CoreNative.FindFirstStreamW(PathUtil.ToExtendedPath(path), 0, out var data, 0);
        if (h == Invalid || h == IntPtr.Zero) return list;
        try
        {
            do
            {
                if (!string.IsNullOrEmpty(data.cStreamName) && data.cStreamName != "::$DATA")
                    list.Add((data.cStreamName, data.StreamSize));
                if (list.Count > 64) break;
            } while (CoreNative.FindNextStreamW(h, out data));
        }
        finally { CoreNative.FindClose(h); }
        return list;
    }
}
