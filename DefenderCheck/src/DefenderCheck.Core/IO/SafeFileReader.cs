using System.ComponentModel;
using System.Runtime.InteropServices;
using DefenderCheck.Core.Interop;
using Microsoft.Win32.SafeHandles;

namespace DefenderCheck.Core.IO;

/// <summary>Resultado da abertura somente-leitura de um arquivo.</summary>
public sealed class OpenResult : IDisposable
{
    public FileStream? Stream { get; init; }
    public SafeFileHandle? Handle { get; init; }
    public int Win32Error { get; init; }
    public string? ErrorMessage { get; init; }
    public bool Success => Stream != null;
    /// <summary>O antivírus instalado bloqueou a leitura por detectar malware (ERROR_VIRUS_INFECTED/DELETED).</summary>
    public bool BlockedByAntivirus => Win32Error is CoreNative.ERROR_VIRUS_INFECTED or CoreNative.ERROR_VIRUS_DELETED;
    public void Dispose() { Stream?.Dispose(); Handle?.Dispose(); }
}

/// <summary>Metadados obtidos pelo handle do arquivo (inclui ChangeTime, difícil de falsificar).</summary>
public readonly record struct FileStamp(long Size, long LastWriteUtcTicks, long ChangeTimeTicks, ulong FileId, uint VolumeSerial);

/// <summary>
/// Abre arquivos exclusivamente para leitura, sem bloquear outros processos e sem alterar o conteúdo.
/// Usa FILE_FLAG_BACKUP_SEMANTICS para que, com SeBackupPrivilege habilitado (administrador),
/// arquivos protegidos por ACL possam ser lidos sem modificar permissões.
/// Arquivos "somente na nuvem" (OneDrive etc.) não são abertos para evitar downloads.
/// </summary>
public static class SafeFileReader
{
    public static bool IsCloudPlaceholder(FileAttributes attrs)
    {
        uint a = (uint)attrs;
        return (a & (CoreNative.FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | CoreNative.FILE_ATTRIBUTE_RECALL_ON_OPEN)) != 0
               || (a & CoreNative.FILE_ATTRIBUTE_OFFLINE) != 0;
    }

    public static OpenResult OpenRead(string path, bool sequential = true)
    {
        uint flags = CoreNative.FILE_FLAG_BACKUP_SEMANTICS | CoreNative.FILE_FLAG_OPEN_NO_RECALL;
        if (sequential) flags |= CoreNative.FILE_FLAG_SEQUENTIAL_SCAN;
        var handle = CoreNative.CreateFileW(PathUtil.ToExtendedPath(path), CoreNative.GENERIC_READ,
            CoreNative.FILE_SHARE_READ | CoreNative.FILE_SHARE_WRITE | CoreNative.FILE_SHARE_DELETE,
            IntPtr.Zero, CoreNative.OPEN_EXISTING, flags, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            int err = Marshal.GetLastWin32Error();
            handle.Dispose();
            return new OpenResult { Win32Error = err, ErrorMessage = DescribeError(err) };
        }
        try
        {
            var fs = new FileStream(handle, FileAccess.Read, 0, false);
            return new OpenResult { Stream = fs, Handle = handle };
        }
        catch (Exception ex)
        {
            handle.Dispose();
            return new OpenResult { Win32Error = -1, ErrorMessage = ex.Message };
        }
    }

    public static FileStamp? GetStamp(SafeFileHandle handle)
    {
        if (!CoreNative.GetFileInformationByHandle(handle, out var bhi)) return null;
        long change = 0;
        if (CoreNative.GetFileInformationByHandleEx(handle, 0 /*FileBasicInfo*/, out var basic, Marshal.SizeOf<CoreNative.FILE_BASIC_INFO>()))
            change = basic.ChangeTime;
        long size = ((long)bhi.FileSizeHigh << 32) | bhi.FileSizeLow;
        ulong id = ((ulong)bhi.FileIndexHigh << 32) | bhi.FileIndexLow;
        return new FileStamp(size, bhi.LastWriteTime, change, id, bhi.VolumeSerialNumber);
    }

    /// <summary>Obtém o carimbo de um arquivo abrindo apenas atributos (não lê conteúdo).</summary>
    public static FileStamp? GetStamp(string path)
    {
        using var h = CoreNative.CreateFileW(PathUtil.ToExtendedPath(path), CoreNative.FILE_READ_ATTRIBUTES,
            CoreNative.FILE_SHARE_READ | CoreNative.FILE_SHARE_WRITE | CoreNative.FILE_SHARE_DELETE,
            IntPtr.Zero, CoreNative.OPEN_EXISTING, CoreNative.FILE_FLAG_BACKUP_SEMANTICS | CoreNative.FILE_FLAG_OPEN_NO_RECALL, IntPtr.Zero);
        if (h.IsInvalid) return null;
        return GetStamp(h);
    }

    /// <summary>Lê até <paramref name="max"/> bytes do início do stream.</summary>
    public static byte[] ReadPrefix(Stream s, long max)
    {
        long len = s.CanSeek ? Math.Min(s.Length - s.Position, max) : max;
        if (len <= 0) return Array.Empty<byte>();
        var buf = new byte[len];
        int total = 0;
        while (total < len)
        {
            int n = s.Read(buf, total, (int)Math.Min(len - total, 1 << 20));
            if (n <= 0) break;
            total += n;
        }
        if (total < buf.Length) Array.Resize(ref buf, total);
        return buf;
    }

    public static string DescribeError(int err) => err switch
    {
        CoreNative.ERROR_ACCESS_DENIED => "Acesso negado",
        CoreNative.ERROR_SHARING_VIOLATION => "Arquivo em uso exclusivo por outro processo",
        CoreNative.ERROR_LOCK_VIOLATION => "Arquivo bloqueado",
        CoreNative.ERROR_FILE_NOT_FOUND or CoreNative.ERROR_PATH_NOT_FOUND => "Arquivo não encontrado (removido durante a análise?)",
        CoreNative.ERROR_VIRUS_INFECTED => "Leitura bloqueada pelo antivírus do sistema: arquivo contém vírus",
        CoreNative.ERROR_VIRUS_DELETED => "Leitura bloqueada pelo antivírus do sistema: arquivo removido por conter vírus",
        CoreNative.ERROR_CLOUD_FILE_PROVIDER_NOT_RUNNING => "Provedor de arquivos na nuvem indisponível",
        CoreNative.ERROR_CANT_ACCESS_FILE => "O sistema não consegue acessar o arquivo",
        _ => new Win32Exception(err).Message
    };
}
