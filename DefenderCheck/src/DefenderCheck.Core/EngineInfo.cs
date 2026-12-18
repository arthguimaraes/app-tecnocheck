using System.Reflection;

namespace DefenderCheck.Core;

public static class EngineInfo
{
    public const string Name = "DefenderCheck";
    public static string Version { get; } =
        typeof(EngineInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0]
        ?? "0.0.0";
}
