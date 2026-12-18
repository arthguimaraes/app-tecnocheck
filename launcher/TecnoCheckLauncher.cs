// Inicializador do TECNOCHECK: abre o TecnoCheck.ps1 (mesma pasta) no PowerShell 64 bits, como administrador.
// Compilar: launcher\compilar.ps1
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;

[assembly: AssemblyTitle("TECNOCHECK - Assistente de Formatação")]
[assembly: AssemblyProduct("TECNOCHECK")]
[assembly: AssemblyCompany("TECNOCHECK Informática")]
[assembly: AssemblyFileVersion("4.5.0.0")]
[assembly: AssemblyVersion("4.5.0.0")]

static class TecnoCheckLauncher
{
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern int MessageBoxW(IntPtr h, string texto, string titulo, uint tipo);

    [STAThread]
    static int Main()
    {
        string pasta = AppDomain.CurrentDomain.BaseDirectory;
        string script = Path.Combine(pasta, "TecnoCheck.ps1");
        if (!File.Exists(script))
        {
            MessageBoxW(IntPtr.Zero, "Não encontrei o TecnoCheck.ps1 nesta pasta:\r\n" + pasta + "\r\n\r\nDeixe este .exe na mesma pasta do TecnoCheck.ps1.", "TECNOCHECK", 0x10);
            return 1;
        }
        // PowerShell 64 bits mesmo se este .exe rodar como 32 bits (Sysnative)
        string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string ps = Path.Combine(win, @"Sysnative\WindowsPowerShell\v1.0\powershell.exe");
        if (!File.Exists(ps)) ps = Path.Combine(win, @"System32\WindowsPowerShell\v1.0\powershell.exe");
        if (!File.Exists(ps)) ps = "powershell.exe";

        var psi = new ProcessStartInfo();
        psi.FileName = ps;
        psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File \"" + script + "\"";
        psi.WorkingDirectory = pasta;
        bool admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        psi.UseShellExecute = true;
        psi.WindowStyle = ProcessWindowStyle.Hidden;
        if (!admin) psi.Verb = "runas";
        try { Process.Start(psi); }
        catch (System.ComponentModel.Win32Exception ex)
        {
            if (ex.NativeErrorCode == 1223) return 0;   // usuario cancelou o UAC
            MessageBoxW(IntPtr.Zero, "Não foi possível abrir o TECNOCHECK:\r\n" + ex.Message, "TECNOCHECK", 0x10);
            return 1;
        }
        return 0;
    }
}
