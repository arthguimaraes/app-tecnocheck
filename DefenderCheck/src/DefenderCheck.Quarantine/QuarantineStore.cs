using System.Security.Cryptography;
using System.Text.Json;
using DefenderCheck.Analysis.Signatures;
using DefenderCheck.Core.IO;
using DefenderCheck.Core.Models;
using DefenderCheck.Core.Security;
using DefenderCheck.Core.Storage;
using DefenderCheck.Core.Util;

namespace DefenderCheck.Quarantine;

public enum QuarantineStatus { Quarantined, Restored, Deleted }

public sealed class QuarantineItem
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string OriginalPath { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public long Size { get; set; }
    public DateTimeOffset QuarantinedAt { get; set; }
    public string? User { get; set; }
    public string? ThreatTitle { get; set; }
    public RiskLevel Risk { get; set; }
    public ThreatCategory Category { get; set; }
    public string? FindingId { get; set; }
    public FileAttributes OriginalAttributes { get; set; }
    public DateTime OriginalCreatedUtc { get; set; }
    public DateTime OriginalModifiedUtc { get; set; }
    /// <summary>Chave AES-256 do item, protegida por DPAPI (escopo da máquina).</summary>
    public string WrappedKey { get; set; } = "";
    public QuarantineStatus Status { get; set; }
    public DateTimeOffset? StatusChangedAt { get; set; }
    public string? RestoredTo { get; set; }
}

public sealed class QuarantineHistoryEntry
{
    public DateTimeOffset Date { get; set; }
    public string Action { get; set; } = "";
    public string ItemId { get; set; } = "";
    public string Path { get; set; } = "";
    public string? Sha256 { get; set; }
    public bool Success { get; set; }
    public string? Detail { get; set; }
}

public sealed class QuarantineException(string message) : Exception(message);

/// <summary>
/// Quarentena protegida: o arquivo é cifrado com AES-256-GCM (chave única por item, protegida por DPAPI),
/// gravado sem extensão executável em pasta com ACL restrita e negação explícita de execução, e só então o
/// original é removido. Não há execução acidental possível: o conteúdo armazenado não é o binário original.
/// Nenhuma exclusão permanente ocorre sem confirmação explícita.
/// </summary>
public sealed class QuarantineStore
{
    private const int ChunkSize = 1 << 20;
    private static readonly byte[] Magic = "DCQ1"u8.ToArray();
    private readonly DataPaths _paths;
    private readonly SecureStore _store;
    private readonly object _lock = new();
    private string IndexFile => Path.Combine(_paths.Quarantine, "index.json");
    private string HistoryFile => Path.Combine(_paths.Quarantine, "history.json");

    public QuarantineStore(DataPaths paths, SecureStore store)
    {
        _paths = paths;
        _store = store;
        _paths.EnsureCreated();
    }

    public List<QuarantineItem> List(bool includeInactive = false)
    {
        var all = LoadIndex(out _);
        return includeInactive ? all : all.Where(i => i.Status == QuarantineStatus.Quarantined).ToList();
    }

    public QuarantineItem? Get(string idOrPrefix) =>
        LoadIndex(out _).FirstOrDefault(i => i.Id.StartsWith(idOrPrefix, StringComparison.OrdinalIgnoreCase));

    public List<QuarantineHistoryEntry> History()
    {
        if (!File.Exists(HistoryFile)) return new();
        try { return JsonSerializer.Deserialize<List<QuarantineHistoryEntry>>(_store.ReadText(HistoryFile, out _), Json.Options) ?? new(); }
        catch { return new(); }
    }

    public bool IndexIntact { get { LoadIndex(out bool ok); return ok; } }

    /// <summary>
    /// Verifica se o arquivo pode ir para a quarentena sem danificar o Windows.
    /// Arquivos do sistema com assinatura válida da Microsoft são recusados.
    /// </summary>
    public (bool allowed, bool needsExtraConfirmation, string reason) CanQuarantine(string path)
    {
        if (!File.Exists(path)) return (false, false, "Arquivo não encontrado");
        var full = Path.GetFullPath(path);
        if (PathUtil.IsUnder(full, _paths.Root)) return (false, false, "O arquivo pertence ao próprio DefenderCheck");
        if (PathUtil.IsUnder(full, PathUtil.WindowsDir))
        {
            var sig = AuthenticodeVerifier.Verify(full);
            if (sig.IsMicrosoft)
                return (false, false, "Arquivo do Windows com assinatura válida da Microsoft — removê-lo danificaria o sistema. Use 'sfc /scannow' se suspeitar de alteração.");
            return (true, true, "Arquivo dentro da pasta do Windows (sem assinatura Microsoft válida): confirme que não é componente do sistema.");
        }
        return (true, false, "");
    }

    public QuarantineItem Quarantine(string path, Finding? finding = null)
    {
        var (allowed, _, reason) = CanQuarantine(path);
        var full = Path.GetFullPath(path);
        if (!allowed) { AddHistory("quarentena", "", full, null, false, reason); throw new QuarantineException(reason); }

        var fi = new FileInfo(full);
        var item = new QuarantineItem
        {
            OriginalPath = full, Size = fi.Length, QuarantinedAt = DateTimeOffset.Now, User = Environment.UserName,
            ThreatTitle = finding?.Title, Risk = finding?.Risk ?? RiskLevel.Medium, Category = finding?.Category ?? ThreatCategory.Unknown,
            FindingId = finding?.Id, OriginalAttributes = fi.Attributes, OriginalCreatedUtc = fi.CreationTimeUtc, OriginalModifiedUtc = fi.LastWriteTimeUtc,
            Status = QuarantineStatus.Quarantined
        };
        var key = RandomNumberGenerator.GetBytes(32);
        item.WrappedKey = Convert.ToBase64String(Dpapi.Protect(key, machineScope: true));
        var dataFile = DataFile(item.Id);

        try
        {
            // Abre impedindo escrita concorrente durante a cópia
            using (var src = new FileStream(PathUtil.ToExtendedPath(full), FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, ChunkSize, FileOptions.SequentialScan))
            using (var dst = new FileStream(dataFile, FileMode.CreateNew, FileAccess.Write, FileShare.None, ChunkSize, FileOptions.WriteThrough))
            {
                item.Sha256 = EncryptStream(src, dst, key);
            }
            if (finding?.Sha256 != null && !finding.Sha256.Equals(item.Sha256, StringComparison.OrdinalIgnoreCase))
                AddHistory("aviso", item.Id, full, item.Sha256, true, "O arquivo mudou desde a detecção (hash diferente).");

            // Chave no índice ANTES de apagar: se a luz cair aqui, sobra o original; na ordem inversa a cópia cifrada ficaria sem chave
            lock (_lock)
            {
                var idx = LoadIndex(out _);
                idx.Add(item);
                SaveIndex(idx);
            }
            if ((fi.Attributes & FileAttributes.ReadOnly) != 0) File.SetAttributes(full, fi.Attributes & ~FileAttributes.ReadOnly);
            File.Delete(full);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // desfaz o índice primeiro; se nem isso der, a cópia cifrada fica para o índice não apontar para o nada
            try
            {
                lock (_lock)
                {
                    var idx = LoadIndex(out _);
                    if (idx.RemoveAll(i => i.Id == item.Id) > 0) SaveIndex(idx);
                }
                File.Delete(dataFile);
            }
            catch { }
            var msg = ex is UnauthorizedAccessException
                ? "Sem permissão para mover o arquivo (execute como administrador)."
                : $"O arquivo está em uso ({ex.Message}). Encerre o processo que o utiliza e tente novamente.";
            AddHistory("quarentena", item.Id, full, null, false, msg);
            throw new QuarantineException(msg);
        }

        AddHistory("quarentena", item.Id, full, item.Sha256, true, finding?.Title);
        return item;
    }

    /// <summary>Restaura um item. Se o caminho original estiver ocupado, restaura com sufixo.</summary>
    public string Restore(string id, string? alternatePath = null)
    {
        lock (_lock)
        {
            var idx = LoadIndex(out _);
            var item = idx.FirstOrDefault(i => i.Id.StartsWith(id, StringComparison.OrdinalIgnoreCase) && i.Status == QuarantineStatus.Quarantined)
                       ?? throw new QuarantineException("Item não encontrado na quarentena: " + id);
            var target = alternatePath ?? item.OriginalPath;
            if (File.Exists(target))
                target = Path.Combine(Path.GetDirectoryName(target)!, Path.GetFileNameWithoutExtension(target) + ".restaurado" + Path.GetExtension(target));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            var key = Dpapi.Unprotect(Convert.FromBase64String(item.WrappedKey));
            var tmp = target + ".dctmp";
            string sha;
            using (var src = File.OpenRead(DataFile(item.Id)))
            using (var dst = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                sha = DecryptStream(src, dst, key);
            if (!sha.Equals(item.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(tmp);
                AddHistory("restauração", item.Id, target, sha, false, "Hash divergente — restauração abortada");
                throw new QuarantineException("Integridade do item comprometida (hash divergente). Restauração abortada.");
            }
            File.Move(tmp, target);
            try
            {
                File.SetCreationTimeUtc(target, item.OriginalCreatedUtc);
                File.SetLastWriteTimeUtc(target, item.OriginalModifiedUtc);
                File.SetAttributes(target, item.OriginalAttributes & ~FileAttributes.ReadOnly);
            }
            catch { }
            File.Delete(DataFile(item.Id));
            item.Status = QuarantineStatus.Restored;
            item.StatusChangedAt = DateTimeOffset.Now;
            item.RestoredTo = target;
            SaveIndex(idx);
            AddHistory("restauração", item.Id, target, sha, true, null);
            return target;
        }
    }

    /// <summary>Exclusão permanente. Exige <paramref name="confirmed"/> = true (confirmação explícita do usuário).</summary>
    public void DeletePermanently(string id, bool confirmed)
    {
        if (!confirmed) throw new QuarantineException("Exclusão permanente exige confirmação explícita do usuário.");
        lock (_lock)
        {
            var idx = LoadIndex(out _);
            var item = idx.FirstOrDefault(i => i.Id.StartsWith(id, StringComparison.OrdinalIgnoreCase) && i.Status == QuarantineStatus.Quarantined)
                       ?? throw new QuarantineException("Item não encontrado na quarentena: " + id);
            var f = DataFile(item.Id);
            if (File.Exists(f))
            {
                // Sobrescreve o conteúdo cifrado antes de apagar
                try
                {
                    using var fs = new FileStream(f, FileMode.Open, FileAccess.Write);
                    var zeros = new byte[ChunkSize];
                    for (long left = fs.Length; left > 0; left -= zeros.Length) fs.Write(zeros, 0, (int)Math.Min(zeros.Length, left));
                }
                catch { }
                File.Delete(f);
            }
            item.Status = QuarantineStatus.Deleted;
            item.StatusChangedAt = DateTimeOffset.Now;
            item.WrappedKey = "";
            SaveIndex(idx);
            AddHistory("exclusão", item.Id, item.OriginalPath, item.Sha256, true, "Excluído permanentemente com confirmação do usuário");
        }
    }

    /// <summary>Remove uma ameaça: quarentena seguida de exclusão permanente (fica registrada no histórico).</summary>
    public QuarantineItem Remove(string path, Finding? finding, bool confirmed)
    {
        if (!confirmed) throw new QuarantineException("Remoção exige confirmação explícita do usuário.");
        var item = Quarantine(path, finding);
        DeletePermanently(item.Id, confirmed: true);
        return item;
    }

    // ----------------------------------------------------------- cifragem

    private static string EncryptStream(Stream src, Stream dst, byte[] key)
    {
        using var aes = new AesGcm(key, 16);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var baseNonce = RandomNumberGenerator.GetBytes(12);
        dst.Write(Magic);
        dst.Write(baseNonce);
        var plain = new byte[ChunkSize];
        var cipher = new byte[ChunkSize];
        var tag = new byte[16];
        var nonce = new byte[12];
        long chunk = 0;
        int n;
        while ((n = ReadFull(src, plain)) > 0)
        {
            sha.AppendData(plain, 0, n);
            MakeNonce(baseNonce, chunk++, nonce);
            aes.Encrypt(nonce, plain.AsSpan(0, n), cipher.AsSpan(0, n), tag, BitConverter.GetBytes(chunk));
            dst.Write(BitConverter.GetBytes(n));
            dst.Write(tag);
            dst.Write(cipher, 0, n);
        }
        dst.Write(BitConverter.GetBytes(0)); // terminador: impede truncamento silencioso
        dst.Flush();
        return Hex.Of(sha.GetHashAndReset());
    }

    private static string DecryptStream(Stream src, Stream dst, byte[] key)
    {
        using var aes = new AesGcm(key, 16);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var header = new byte[4];
        ReadFull(src, header);
        if (!header.AsSpan().SequenceEqual(Magic)) throw new QuarantineException("Arquivo de quarentena com formato inválido");
        var baseNonce = new byte[12];
        ReadFull(src, baseNonce);
        var lenBuf = new byte[4];
        var tag = new byte[16];
        var cipher = new byte[ChunkSize];
        var plain = new byte[ChunkSize];
        var nonce = new byte[12];
        long chunk = 0;
        while (true)
        {
            if (ReadFull(src, lenBuf) != 4) throw new QuarantineException("Arquivo de quarentena truncado");
            int n = BitConverter.ToInt32(lenBuf);
            if (n == 0) break;
            if (n < 0 || n > ChunkSize) throw new QuarantineException("Bloco inválido");
            ReadFull(src, tag);
            if (ReadFull(src, cipher.AsSpan(0, n)) != n) throw new QuarantineException("Arquivo de quarentena truncado");
            MakeNonce(baseNonce, chunk++, nonce);
            aes.Decrypt(nonce, cipher.AsSpan(0, n), tag, plain.AsSpan(0, n), BitConverter.GetBytes(chunk));
            sha.AppendData(plain, 0, n);
            dst.Write(plain, 0, n);
        }
        return Hex.Of(sha.GetHashAndReset());
    }

    private static void MakeNonce(byte[] baseNonce, long counter, byte[] nonce)
    {
        baseNonce.CopyTo(nonce, 0);
        var c = BitConverter.GetBytes(counter);
        for (int i = 0; i < 8; i++) nonce[4 + i] ^= c[i];
    }

    private static int ReadFull(Stream s, Span<byte> buf)
    {
        int total = 0;
        while (total < buf.Length)
        {
            int n = s.Read(buf[total..]);
            if (n <= 0) break;
            total += n;
        }
        return total;
    }

    private static int ReadFull(Stream s, byte[] buf) => ReadFull(s, buf.AsSpan());

    // ----------------------------------------------------------- índice

    private string DataFile(string id) => Path.Combine(_paths.Quarantine, id + ".dcq");

    private List<QuarantineItem> LoadIndex(out bool intact)
    {
        intact = true;
        if (!File.Exists(IndexFile)) return new();
        var json = _store.ReadText(IndexFile, out intact);
        return JsonSerializer.Deserialize<List<QuarantineItem>>(json, Json.Options) ?? new();
    }

    private void SaveIndex(List<QuarantineItem> items) => _store.WriteText(IndexFile, JsonSerializer.Serialize(items, Json.Options));

    private void AddHistory(string action, string id, string path, string? sha, bool ok, string? detail)
    {
        lock (_lock)
        {
            var h = History();
            h.Add(new QuarantineHistoryEntry { Date = DateTimeOffset.Now, Action = action, ItemId = id, Path = path, Sha256 = sha, Success = ok, Detail = detail });
            _store.WriteText(HistoryFile, JsonSerializer.Serialize(h, Json.Options));
        }
    }
}
