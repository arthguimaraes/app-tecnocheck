using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace DefenderCheck.SystemInspection.Native;

internal static class SysNative
{
    public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    public const uint PROCESS_QUERY_INFORMATION = 0x0400;
    public const uint PROCESS_VM_READ = 0x0010;
    public const uint STILL_ACTIVE = 259;

    // ---------------- Processos ----------------
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);
    public const uint TH32CS_SNAPPROCESS = 0x2;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool QueryFullProcessImageNameW(SafeProcessHandle hProcess, uint flags, StringBuilder name, ref uint size);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetExitCodeProcess(SafeProcessHandle hProcess, out uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetProcessTimes(SafeProcessHandle h, out long creation, out long exit, out long kernel, out long user);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool IsWow64Process(SafeProcessHandle h, out bool wow64);

    [DllImport("ntdll.dll")]
    public static extern int NtQueryInformationProcess(SafeProcessHandle h, int infoClass, IntPtr info, int length, out int returnLength);
    public const int ProcessCommandLineInformation = 60;

    [DllImport("ntdll.dll")]
    public static extern int NtQuerySystemInformation(int infoClass, IntPtr info, int length, out int returnLength);
    public const int SystemProcessInformation = 5;

    [StructLayout(LayoutKind.Sequential)]
    public struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr VirtualQueryEx(SafeProcessHandle h, IntPtr address, out MEMORY_BASIC_INFORMATION mbi, IntPtr length);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool ReadProcessMemory(SafeProcessHandle h, IntPtr baseAddress, byte[] buffer, IntPtr size, out IntPtr read);

    public const uint MEM_COMMIT = 0x1000, MEM_PRIVATE = 0x20000, MEM_IMAGE = 0x1000000;
    public const uint PAGE_EXECUTE = 0x10, PAGE_EXECUTE_READ = 0x20, PAGE_EXECUTE_READWRITE = 0x40, PAGE_EXECUTE_WRITECOPY = 0x80, PAGE_GUARD = 0x100;

    [DllImport("psapi.dll", SetLastError = true)]
    public static extern bool EnumProcessModulesEx(SafeProcessHandle h, [Out] IntPtr[] modules, int cb, out int needed, uint filter);
    public const uint LIST_MODULES_ALL = 0x3;

    [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern uint GetModuleFileNameExW(SafeProcessHandle h, IntPtr module, StringBuilder name, uint size);

    // ---------------- Drivers ----------------
    [DllImport("psapi.dll", SetLastError = true)]
    public static extern bool EnumDeviceDrivers([Out] IntPtr[] drivers, uint cb, out uint needed);

    [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern uint GetDeviceDriverFileNameW(IntPtr imageBase, StringBuilder name, uint size);

    [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern uint GetDeviceDriverBaseNameW(IntPtr imageBase, StringBuilder name, uint size);

    // ---------------- Rede ----------------
    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    public const int AF_INET = 2, AF_INET6 = 23;
    public const int TCP_TABLE_OWNER_PID_ALL = 5;
    public const int UDP_TABLE_OWNER_PID = 1;

    [StructLayout(LayoutKind.Sequential)]
    public struct DNS_CACHE_ENTRY
    {
        public IntPtr pNext;
        public IntPtr pszName;
        public ushort wType;
        public ushort wDataLength;
        public uint dwFlags;
    }

    [DllImport("dnsapi.dll", EntryPoint = "DnsGetCacheDataTable", SetLastError = true)]
    public static extern bool DnsGetCacheDataTable(out IntPtr table);

    [DllImport("dnsapi.dll")]
    public static extern void DnsFree(IntPtr data, int freeType);

    // ---------------- Volumes ----------------
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr FindFirstVolumeW(StringBuilder name, int len);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool FindNextVolumeW(IntPtr h, StringBuilder name, int len);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool FindVolumeClose(IntPtr h);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool GetVolumePathNamesForVolumeNameW(string volumeName, [Out] char[] names, int len, out int needed);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool GetVolumeInformationW(string root, StringBuilder? label, int labelLen, out uint serial, out uint maxComp, out uint flags, StringBuilder? fs, int fsLen);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    public static extern uint GetDriveTypeW(string root);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool GetDiskFreeSpaceExW(string dir, out ulong freeToCaller, out ulong total, out ulong totalFree);

    [DllImport("kernel32.dll")]
    public static extern uint SetErrorMode(uint mode);

    // ---------------- NTFS / MFT ----------------
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool DeviceIoControl(SafeFileHandle h, uint code, ref MFT_ENUM_DATA_V0 inBuf, int inSize, IntPtr outBuf, int outSize, out int returned, IntPtr overlapped);
    public const uint FSCTL_ENUM_USN_DATA = 0x000900B3;

    [StructLayout(LayoutKind.Sequential)]
    public struct MFT_ENUM_DATA_V0
    {
        public ulong StartFileReferenceNumber;
        public long LowUsn;
        public long HighUsn;
    }

    // ---------------- Serviços (SCM) ----------------
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr OpenSCManagerW(string? machine, string? db, uint access);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool EnumServicesStatusExW(IntPtr hSCManager, int infoLevel, uint serviceType, uint serviceState, IntPtr services,
        int bufSize, out int bytesNeeded, out int servicesReturned, ref int resumeHandle, string? groupName);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool CloseServiceHandle(IntPtr h);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct ENUM_SERVICE_STATUS_PROCESSW
    {
        public IntPtr lpServiceName;
        public IntPtr lpDisplayName;
        public uint dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode, dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint, dwProcessId, dwServiceFlags;
    }

    // ---------------- Módulos do próprio processo ----------------
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr GetModuleHandleW(string? name);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern IntPtr GetProcAddress(IntPtr module, string name);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool GetModuleHandleExW(uint flags, IntPtr address, out IntPtr module);
    public const uint GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS = 0x4, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT = 0x2;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetModuleFileNameW(IntPtr module, StringBuilder name, uint size);

    public static string? QueryImagePath(SafeProcessHandle h)
    {
        var sb = new StringBuilder(1024);
        uint size = (uint)sb.Capacity;
        return QueryFullProcessImageNameW(h, 0, sb, ref size) ? sb.ToString() : null;
    }

    public static string? QueryCommandLine(SafeProcessHandle h)
    {
        int len = 4096;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            IntPtr buf = Marshal.AllocHGlobal(len);
            try
            {
                int st = NtQueryInformationProcess(h, ProcessCommandLineInformation, buf, len, out int ret);
                if (st == 0)
                {
                    ushort l = (ushort)Marshal.ReadInt16(buf);
                    IntPtr p = Marshal.ReadIntPtr(buf, IntPtr.Size == 8 ? 8 : 4);
                    return l == 0 || p == IntPtr.Zero ? "" : Marshal.PtrToStringUni(p, l / 2);
                }
                if (ret > len && ret < 1 << 20) { len = ret; continue; }
                return null;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        return null;
    }

    public static DateTime? QueryStartTime(SafeProcessHandle h) =>
        GetProcessTimes(h, out long c, out _, out _, out _) && c > 0 ? DateTime.FromFileTime(c) : null;

    /// <summary>Converte caminhos de dispositivo/NT (\Device\HarddiskVolume3\..., \SystemRoot\..., \??\C:\...) em caminhos DOS.</summary>
    public static string NormalizeNtPath(string p)
    {
        if (p.StartsWith(@"\??\", StringComparison.Ordinal)) p = p[4..];
        if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) return Path.Combine(Core.IO.PathUtil.WindowsDir, p[12..]);
        if (p.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase)) return Path.Combine(Core.IO.PathUtil.WindowsDir, p);
        if (p.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var d in DriveInfo.GetDrives())
            {
                var letter = d.Name.TrimEnd('\\');
                var sb = new StringBuilder(512);
                if (QueryDosDeviceW(letter, sb, sb.Capacity) > 0)
                {
                    var dev = sb.ToString();
                    if (p.StartsWith(dev + "\\", StringComparison.OrdinalIgnoreCase)) return letter + p[dev.Length..];
                }
            }
        }
        return p;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint QueryDosDeviceW(string device, StringBuilder target, int max);
}
