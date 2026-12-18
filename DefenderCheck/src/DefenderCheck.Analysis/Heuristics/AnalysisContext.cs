using DefenderCheck.Analysis.FileTypes;
using DefenderCheck.Analysis.Pe;
using DefenderCheck.Analysis.Signatures;
using DefenderCheck.Core.Models;

namespace DefenderCheck.Analysis.Heuristics;

/// <summary>Dados compartilhados entre os analisadores de um arquivo.</summary>
public sealed class AnalysisContext
{
    /// <summary>Caminho no disco, ou caminho lógico "compactado.zip > interno.exe" para membros de compactados.</summary>
    public required string DisplayPath { get; init; }
    /// <summary>Caminho real no disco (null para membros de compactados).</summary>
    public string? DiskPath { get; init; }
    public required string FileName { get; init; }
    public string Extension => Path.GetExtension(FileName);
    public required FileTypeInfo Type { get; init; }
    public required ReadOnlyMemory<byte> Content { get; init; }
    public long FileSize { get; init; }
    public bool ContentComplete => Content.Length >= FileSize;
    public FileAttributes? Attributes { get; init; }
    public PeFile? Pe { get; set; }
    public int ArchiveDepth { get; init; }

    private SignatureInfo? _sig;
    private bool _sigChecked;

    /// <summary>Verificação de assinatura sob demanda (é cara: só é feita quando necessária).</summary>
    public SignatureInfo? Signature
    {
        get
        {
            if (!_sigChecked)
            {
                _sigChecked = true;
                if (DiskPath != null && (Type.Kind == FileKind.PE || Type.IsScript || Extension.Equals(".msi", StringComparison.OrdinalIgnoreCase)))
                    _sig = AuthenticodeVerifier.Verify(DiskPath);
            }
            return _sig;
        }
    }

    public bool SignatureEvaluated => _sigChecked;

    private System.Diagnostics.FileVersionInfo? _ver;
    private bool _verChecked;
    public System.Diagnostics.FileVersionInfo? VersionInfo
    {
        get
        {
            if (!_verChecked)
            {
                _verChecked = true;
                if (DiskPath != null && Type.Kind == FileKind.PE)
                {
                    try { _ver = System.Diagnostics.FileVersionInfo.GetVersionInfo(DiskPath); } catch { }
                }
            }
            return _ver;
        }
    }
}
