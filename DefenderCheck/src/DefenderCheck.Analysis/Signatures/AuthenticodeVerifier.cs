using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using DefenderCheck.Core.IO;
using DefenderCheck.Core.Models;
using Microsoft.Win32.SafeHandles;

namespace DefenderCheck.Analysis.Signatures;

/// <summary>
/// Verificação real de assinaturas Authenticode via WinVerifyTrust, incluindo arquivos assinados por
/// catálogo (.cat) — que é como a maior parte dos binários do Windows é assinada.
/// Sem consulta de revogação online (evita tráfego de rede e lentidão); usa apenas o cache local.
/// </summary>
public static class AuthenticodeVerifier
{
    private static readonly ConcurrentDictionary<string, (long stamp, SignatureInfo info)> Cache = new(StringComparer.OrdinalIgnoreCase);

    public static SignatureInfo Verify(string path)
    {
        long stamp = 0;
        try { var fi = new FileInfo(path); stamp = fi.LastWriteTimeUtc.Ticks ^ fi.Length; } catch { }
        if (Cache.TryGetValue(path, out var c) && c.stamp == stamp) return c.info;
        SignatureInfo info;
        try { info = VerifyCore(path); }
        catch (Exception ex) { info = new SignatureInfo { Status = SignatureStatus.Error, ErrorCode = ex.Message }; }
        if (Cache.Count > 50_000) Cache.Clear();
        Cache[path] = (stamp, info);
        return info;
    }

    private static SignatureInfo VerifyCore(string path)
    {
        var embedded = VerifyEmbedded(path);
        if (embedded.Status != SignatureStatus.NotSigned && embedded.Status != SignatureStatus.Unsupported)
            return embedded;
        var cat = VerifyCatalog(path);
        return cat ?? embedded;
    }

    private static SignatureInfo VerifyEmbedded(string path)
    {
        var fileInfo = new WINTRUST_FILE_INFO
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
            pcwszFilePath = path
        };
        IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, pFile, false);
            var data = NewData(WTD_CHOICE_FILE, pFile);
            return RunTrust(ref data, catalog: false);
        }
        finally
        {
            Marshal.DestroyStructure<WINTRUST_FILE_INFO>(pFile);
            Marshal.FreeHGlobal(pFile);
        }
    }

    private static SignatureInfo? VerifyCatalog(string path)
    {
        using var open = SafeFileReader.OpenRead(path, sequential: false);
        if (!open.Success || open.Handle == null) return null;
        // Tenta SHA-256 e depois SHA-1 (catálogos antigos)
        foreach (var alg in new[] { "SHA256", null })
        {
            var r = TryCatalog(path, open.Handle, alg);
            if (r != null) return r;
        }
        return null;
    }

    private static SignatureInfo? TryCatalog(string path, SafeFileHandle hFile, string? alg)
    {
        IntPtr hCatAdmin;
        bool ok = alg != null
            ? CryptCATAdminAcquireContext2(out hCatAdmin, IntPtr.Zero, alg, IntPtr.Zero, 0)
            : CryptCATAdminAcquireContext(out hCatAdmin, IntPtr.Zero, 0);
        if (!ok) return null;
        IntPtr hCatInfo = IntPtr.Zero;
        try
        {
            uint cb = 0;
            if (alg != null) CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref cb, null, 0);
            else CryptCATAdminCalcHashFromFileHandle(hFile, ref cb, null, 0);
            if (cb == 0 || cb > 256) return null;
            var hash = new byte[cb];
            bool hashed = alg != null
                ? CryptCATAdminCalcHashFromFileHandle2(hCatAdmin, hFile, ref cb, hash, 0)
                : CryptCATAdminCalcHashFromFileHandle(hFile, ref cb, hash, 0);
            if (!hashed) return null;
            IntPtr prev = IntPtr.Zero;
            hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash, cb, 0, ref prev);
            if (hCatInfo == IntPtr.Zero) return null;
            var ci = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
            if (!CryptCATCatalogInfoFromContext(hCatInfo, ref ci, 0)) return null;

            string memberTag = Convert.ToHexString(hash);
            IntPtr pHash = Marshal.AllocHGlobal(hash.Length);
            Marshal.Copy(hash, 0, pHash, hash.Length);
            var catInfo = new WINTRUST_CATALOG_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                pcwszCatalogFilePath = ci.wszCatalogFile,
                pcwszMemberTag = memberTag,
                pcwszMemberFilePath = path,
                hMemberFile = IntPtr.Zero,
                pbCalculatedFileHash = pHash,
                cbCalculatedFileHash = (uint)hash.Length,
                hCatAdmin = hCatAdmin
            };
            IntPtr pCat = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
            try
            {
                Marshal.StructureToPtr(catInfo, pCat, false);
                var data = NewData(WTD_CHOICE_CATALOG, pCat);
                var r = RunTrust(ref data, catalog: true);
                return r;
            }
            finally
            {
                Marshal.DestroyStructure<WINTRUST_CATALOG_INFO>(pCat);
                Marshal.FreeHGlobal(pCat);
                Marshal.FreeHGlobal(pHash);
            }
        }
        finally
        {
            if (hCatInfo != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
            CryptCATAdminReleaseContext(hCatAdmin, 0);
        }
    }

    private static WINTRUST_DATA NewData(uint choice, IntPtr union) => new()
    {
        cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
        dwUIChoice = WTD_UI_NONE,
        fdwRevocationChecks = WTD_REVOKE_NONE,
        dwUnionChoice = choice,
        pUnion = union,
        dwStateAction = WTD_STATEACTION_VERIFY,
        dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE
    };

    private static SignatureInfo RunTrust(ref WINTRUST_DATA data, bool catalog)
    {
        var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        int hr = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
        var info = new SignatureInfo { IsCatalogSigned = catalog, Status = MapStatus(hr), ErrorCode = hr == 0 ? null : $"0x{hr:X8}" };
        try
        {
            if (data.hWVTStateData != IntPtr.Zero && info.Status != SignatureStatus.NotSigned)
                FillSigner(data.hWVTStateData, info);
        }
        catch { /* dados do assinante são complementares */ }
        finally
        {
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(new IntPtr(-1), ref action, ref data);
        }
        if (info.Signer != null)
            info.IsMicrosoft = info.Status == SignatureStatus.Valid &&
                               (info.Signer.StartsWith("Microsoft ", StringComparison.Ordinal) && (info.Issuer?.Contains("Microsoft", StringComparison.Ordinal) ?? false));
        return info;
    }

    private static void FillSigner(IntPtr state, SignatureInfo info)
    {
        IntPtr provData = WTHelperProvDataFromStateData(state);
        if (provData == IntPtr.Zero) return;
        IntPtr sgnr = WTHelperGetProvSignerFromChain(provData, 0, false, 0);
        if (sgnr == IntPtr.Zero) return;
        // CRYPT_PROVIDER_SGNR: cbStruct(4) + FILETIME(8) + csCertChain(4) => pasCertChain no offset 16 (x64) / 16 (x86 com pack 4? → 16)
        int chainCount = Marshal.ReadInt32(sgnr, 12);
        IntPtr pasCertChain = Marshal.ReadIntPtr(sgnr, IntPtr.Size == 8 ? 16 : 16);
        if (chainCount <= 0 || pasCertChain == IntPtr.Zero) return;
        // CRYPT_PROVIDER_CERT: cbStruct(4) [+4 alinhamento em x64] + pCert
        IntPtr pCert = Marshal.ReadIntPtr(pasCertChain, IntPtr.Size == 8 ? 8 : 4);
        if (pCert == IntPtr.Zero) return;
        using var cert = new X509Certificate2(pCert);
        info.Signer = cert.GetNameInfo(X509NameType.SimpleName, false);
        info.Issuer = cert.GetNameInfo(X509NameType.SimpleName, true);
        info.Thumbprint = cert.Thumbprint;
        info.NotAfter = cert.NotAfter;
    }

    private static SignatureStatus MapStatus(int hr) => unchecked((uint)hr) switch
    {
        0 => SignatureStatus.Valid,
        0x800B0100 => SignatureStatus.NotSigned,          // TRUST_E_NOSIGNATURE
        0x800B0003 => SignatureStatus.Unsupported,        // TRUST_E_SUBJECT_FORM_UNKNOWN
        0x800B0001 => SignatureStatus.Unsupported,        // TRUST_E_PROVIDER_UNKNOWN
        0x80096010 => SignatureStatus.HashMismatch,       // TRUST_E_BAD_DIGEST
        0x80096019 => SignatureStatus.Invalid,            // TRUST_E_BASIC_CONSTRAINTS
        0x800B0101 => SignatureStatus.Expired,            // CERT_E_EXPIRED
        0x800B010C => SignatureStatus.Revoked,            // CERT_E_REVOKED
        0x800B0109 => SignatureStatus.UntrustedRoot,      // CERT_E_UNTRUSTEDROOT
        0x800B010A => SignatureStatus.UntrustedRoot,      // CERT_E_CHAINING
        0x800B0111 => SignatureStatus.ExplicitlyDistrusted,
        0x800B0004 => SignatureStatus.Invalid,            // TRUST_E_SUBJECT_NOT_TRUSTED
        0x80092026 => SignatureStatus.Invalid,            // CRYPT_E_SECURITY_SETTINGS
        0x80092003 => SignatureStatus.Error,              // CRYPT_E_FILE_ERROR
        0x800B0110 => SignatureStatus.Invalid,            // CERT_E_WRONG_USAGE
        _ => SignatureStatus.Invalid
    };

    // ---------------------- Interop ----------------------
    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_CHOICE_CATALOG = 2;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_REVOCATION_CHECK_NONE = 0x10;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;
    private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszCatalogFilePath;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberTag;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pUnion;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WINTRUST_DATA pWVTData);

    [DllImport("wintrust.dll")]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);

    [DllImport("wintrust.dll")]
    private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr pProvData, uint idxSigner, bool fCounterSigner, uint idxCounterSigner);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext(out IntPtr phCatAdmin, IntPtr pgSubsystem, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem, string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle(SafeFileHandle hFile, ref uint pcbHash, byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, SafeFileHandle hFile, ref uint pcbHash, byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, ref IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);
}
