using System.Security.AccessControl;
using System.Security.Principal;

namespace DefenderCheck.Core.Storage;

/// <summary>
/// Diretórios de dados do DefenderCheck. Por padrão em %ProgramData%\DefenderCheck,
/// ou no caminho definido pela variável DEFENDERCHECK_HOME.
/// As pastas recebem ACL restrita (SYSTEM, Administradores e o usuário que as criou), sem herança.
/// </summary>
public sealed class DataPaths
{
    public string Root { get; }
    public string Database => Path.Combine(Root, "db");
    public string DatabaseStaging => Path.Combine(Root, "db.staging");
    public string Quarantine => Path.Combine(Root, "quarantine");
    public string Reports => Path.Combine(Root, "reports");
    public string Cache => Path.Combine(Root, "cache");
    public string Logs => Path.Combine(Root, "logs");
    public string Keys => Path.Combine(Root, "keys");

    public DataPaths(string? root = null)
    {
        Root = root
               ?? Environment.GetEnvironmentVariable("DEFENDERCHECK_HOME")
               ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "DefenderCheck");
    }

    public static DataPaths Default { get; } = new();

    public void EnsureCreated()
    {
        foreach (var dir in new[] { Root, Database, Quarantine, Reports, Cache, Logs, Keys })
            EnsureSecureDirectory(dir, restrictToOwner: dir == Quarantine || dir == Keys);
    }

    /// <summary>Cria a pasta com ACL protegida. Se já existir, não altera a ACL (evita sobrescrever ajustes do administrador).</summary>
    public static void EnsureSecureDirectory(string dir, bool restrictToOwner)
    {
        if (Directory.Exists(dir)) return;
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        using (var me = WindowsIdentity.GetCurrent())
        {
            if (me.User != null)
            {
                // Na quarentena/chaves o usuário não recebe permissão de execução.
                var rights = restrictToOwner
                    ? FileSystemRights.Read | FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ListDirectory
                    : FileSystemRights.Modify;
                sec.AddAccessRule(new FileSystemAccessRule(me.User, rights, inherit, PropagationFlags.None, AccessControlType.Allow));
            }
        }
        if (restrictToOwner)
        {
            // Negação explícita de execução para todos — a quarentena nunca deve executar nada.
            // Aplicada só a arquivos (InheritOnly + ObjectInherit): em pastas ExecuteFile equivale a "Traverse".
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                FileSystemRights.ExecuteFile, InheritanceFlags.ObjectInherit, PropagationFlags.InheritOnly, AccessControlType.Deny));
        }
        try
        {
            new DirectoryInfo(dir).Create(sec);
        }
        catch (UnauthorizedAccessException)
        {
            // Inclui PrivilegeNotHeldException: cria com a ACL herdada.
            Directory.CreateDirectory(dir);
        }
    }
}
