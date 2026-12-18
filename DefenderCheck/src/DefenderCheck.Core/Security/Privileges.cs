using System.Runtime.InteropServices;
using System.Security.Principal;
using DefenderCheck.Core.Interop;

namespace DefenderCheck.Core.Security;

public static class Privileges
{
    public static bool IsElevated
    {
        get
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    /// <summary>
    /// Habilita um privilégio já concedido ao token (ex.: SeBackupPrivilege, SeDebugPrivilege).
    /// Só tem efeito quando executado como administrador. Não concede nada novo.
    /// </summary>
    public static bool TryEnable(string privilege)
    {
        const uint TOKEN_ADJUST_PRIVILEGES = 0x20, TOKEN_QUERY = 0x8, SE_PRIVILEGE_ENABLED = 2;
        if (!CoreNative.OpenProcessToken(CoreNative.GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out var token))
            return false;
        try
        {
            if (!CoreNative.LookupPrivilegeValueW(null, privilege, out long luid)) return false;
            var tp = new CoreNative.TOKEN_PRIVILEGES { PrivilegeCount = 1, Luid = luid, Attributes = SE_PRIVILEGE_ENABLED };
            if (!CoreNative.AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return false;
            return Marshal.GetLastWin32Error() == 0; // ERROR_NOT_ALL_ASSIGNED = 1300
        }
        finally { CoreNative.CloseHandle(token); }
    }

    /// <summary>Habilita privilégios de leitura usados pela análise (somente leitura).</summary>
    public static IReadOnlyList<string> EnableAnalysisPrivileges()
    {
        var enabled = new List<string>();
        foreach (var p in new[] { "SeBackupPrivilege", "SeDebugPrivilege", "SeSecurityPrivilege" })
            if (TryEnable(p)) enabled.Add(p);
        return enabled;
    }
}

/// <summary>Proteção de dados via DPAPI (sem dependências externas).</summary>
public static class Dpapi
{
    private const int CRYPTPROTECT_UI_FORBIDDEN = 0x1;
    private const int CRYPTPROTECT_LOCAL_MACHINE = 0x4;

    public static byte[] Protect(byte[] data, bool machineScope)
    {
        var flags = CRYPTPROTECT_UI_FORBIDDEN | (machineScope ? CRYPTPROTECT_LOCAL_MACHINE : 0);
        return Transform(data, true, flags);
    }

    public static byte[] Unprotect(byte[] data) => Transform(data, false, CRYPTPROTECT_UI_FORBIDDEN);

    private static byte[] Transform(byte[] data, bool protect, int flags)
    {
        var inPtr = Marshal.AllocHGlobal(data.Length);
        try
        {
            Marshal.Copy(data, 0, inPtr, data.Length);
            var input = new CoreNative.DATA_BLOB { cbData = data.Length, pbData = inPtr };
            bool ok = protect
                ? CoreNative.CryptProtectData(ref input, "DefenderCheck", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, flags, out var output)
                : CoreNative.CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, flags, out output);
            if (!ok) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            try
            {
                var result = new byte[output.cbData];
                Marshal.Copy(output.pbData, result, 0, output.cbData);
                return result;
            }
            finally { CoreNative.LocalFree(output.pbData); }
        }
        finally { Marshal.FreeHGlobal(inPtr); }
    }
}
