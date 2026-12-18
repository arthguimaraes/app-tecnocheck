using System.Text;
using DefenderCheck.Core.Models;
using DefenderCheck.SystemInspection.Native;

namespace DefenderCheck.SystemInspection;

/// <summary>
/// Enumera todos os volumes do sistema (com e sem letra), identificando sistema de arquivos
/// (NTFS, FAT32, exFAT, ReFS...), tipo de unidade e espaço. Partições sem letra ficam acessíveis
/// pelo caminho \\?\Volume{GUID}\.
/// </summary>
public static class VolumeEnumerator
{
    public static List<VolumeInfo> Enumerate()
    {
        var result = new List<VolumeInfo>();
        uint oldMode = SysNative.SetErrorMode(0x0001 | 0x8000); // sem diálogos "insira um disco"
        try
        {
            var sb = new StringBuilder(260);
            IntPtr h = SysNative.FindFirstVolumeW(sb, sb.Capacity);
            if (h == new IntPtr(-1)) return FallbackDrives();
            try
            {
                do
                {
                    var guid = sb.ToString();
                    result.Add(Describe(guid));
                    sb.Clear();
                } while (SysNative.FindNextVolumeW(h, sb, sb.Capacity));
            }
            finally { SysNative.FindVolumeClose(h); }
        }
        finally { SysNative.SetErrorMode(oldMode); }

        // Unidades de rede/mapeadas não aparecem em FindFirstVolume
        foreach (var d in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Network))
            if (!result.Any(v => v.MountPoints.Contains(d.Name, StringComparer.OrdinalIgnoreCase)))
                result.Add(FromDriveInfo(d));
        return result.OrderBy(v => v.MountPoints.Count == 0).ThenBy(v => v.RootPath).ToList();
    }

    private static VolumeInfo Describe(string guidPath)
    {
        var v = new VolumeInfo { DeviceId = guidPath };
        var names = new char[4096];
        if (SysNative.GetVolumePathNamesForVolumeNameW(guidPath, names, names.Length, out _))
            v.MountPoints = new string(names).Split('\0', StringSplitOptions.RemoveEmptyEntries).ToList();
        v.DriveType = SysNative.GetDriveTypeW(guidPath) switch
        {
            2 => "Removível", 3 => "Fixo", 4 => "Rede", 5 => "CD/DVD", 6 => "RAM disk", _ => "Desconhecido"
        };
        var label = new StringBuilder(261);
        var fs = new StringBuilder(261);
        if (SysNative.GetVolumeInformationW(guidPath, label, label.Capacity, out _, out _, out _, fs, fs.Capacity))
        {
            v.Label = label.ToString();
            v.FileSystem = fs.ToString();
            v.IsReady = true;
            if (SysNative.GetDiskFreeSpaceExW(guidPath, out _, out ulong total, out ulong free))
            {
                v.TotalBytes = (long)total;
                v.FreeBytes = (long)free;
            }
        }
        else
        {
            v.IsReady = false;
            v.Error = new System.ComponentModel.Win32Exception(System.Runtime.InteropServices.Marshal.GetLastWin32Error()).Message;
        }
        return v;
    }

    private static List<VolumeInfo> FallbackDrives() => DriveInfo.GetDrives().Select(FromDriveInfo).ToList();

    private static VolumeInfo FromDriveInfo(DriveInfo d)
    {
        var v = new VolumeInfo { DeviceId = d.Name, MountPoints = new() { d.Name }, DriveType = d.DriveType.ToString() };
        try
        {
            v.IsReady = d.IsReady;
            if (d.IsReady)
            {
                v.FileSystem = d.DriveFormat; v.Label = d.VolumeLabel; v.TotalBytes = d.TotalSize; v.FreeBytes = d.TotalFreeSpace;
            }
        }
        catch (Exception ex) { v.Error = ex.Message; }
        return v;
    }
}
