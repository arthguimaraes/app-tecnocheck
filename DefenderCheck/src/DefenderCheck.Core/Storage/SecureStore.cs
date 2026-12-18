using System.Security.Cryptography;
using DefenderCheck.Core.Security;

namespace DefenderCheck.Core.Storage;

/// <summary>
/// Gravação de dados próprios (relatórios, histórico, metadados de quarentena) com verificação de integridade:
/// cada arquivo recebe um ".mac" com HMAC-SHA256, cuja chave fica protegida por DPAPI (escopo da máquina)
/// em uma pasta com ACL restrita. Alterações externas nos relatórios são detectadas na leitura.
/// </summary>
public sealed class SecureStore
{
    private readonly DataPaths _paths;
    private readonly Lazy<byte[]> _key;

    public SecureStore(DataPaths paths)
    {
        _paths = paths;
        _key = new Lazy<byte[]>(LoadOrCreateKey, LazyThreadSafetyMode.ExecutionAndPublication);
    }

    private byte[] LoadOrCreateKey()
    {
        _paths.EnsureCreated();
        var keyFile = Path.Combine(_paths.Keys, "integrity.key");
        if (File.Exists(keyFile))
            return Dpapi.Unprotect(File.ReadAllBytes(keyFile));
        var key = RandomNumberGenerator.GetBytes(32);
        AtomicWrite(keyFile, Dpapi.Protect(key, machineScope: true));
        return key;
    }

    public void Write(string path, byte[] content)
    {
        AtomicWrite(path, content);
        AtomicWrite(path + ".mac", HMACSHA256.HashData(_key.Value, content));
    }

    public void WriteText(string path, string text) => Write(path, System.Text.Encoding.UTF8.GetBytes(text));

    /// <summary>Lê e valida. <paramref name="intact"/> = false se o arquivo foi alterado ou o MAC está ausente.</summary>
    public byte[] Read(string path, out bool intact)
    {
        var content = File.ReadAllBytes(path);
        var macPath = path + ".mac";
        intact = false;
        if (File.Exists(macPath))
        {
            var expected = HMACSHA256.HashData(_key.Value, content);
            intact = CryptographicOperations.FixedTimeEquals(expected, File.ReadAllBytes(macPath));
        }
        return content;
    }

    public string ReadText(string path, out bool intact) => System.Text.Encoding.UTF8.GetString(Read(path, out intact));

    public static void AtomicWrite(string path, byte[] content)
    {
        var dir = Path.GetDirectoryName(path)!;
        Directory.CreateDirectory(dir);
        var tmp = Path.Combine(dir, "." + Path.GetFileName(path) + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp");
        using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
            fs.Write(content);
        File.Move(tmp, path, overwrite: true);
    }
}
