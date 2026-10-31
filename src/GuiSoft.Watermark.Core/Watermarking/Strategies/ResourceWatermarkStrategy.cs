using Mono.Cecil;

namespace GuiSoft.Watermark.Core.Watermarking.Strategies;

/// <summary>
/// Insère le watermark comme ressource embarquée privée du module.
/// Robuste à la copie et au renommage de l'assembly ; en revanche visible
/// dans les métadonnées (un attaquant averti peut la retirer). Stratégie
/// par défaut : simple, fiable, idéale comme référence de base (baseline).
/// </summary>
public sealed class ResourceWatermarkStrategy : IWatermarkStrategy
{
    /// <summary>Nom de la ressource embarquée.</summary>
    public const string ResourceName = "__guisoft.wm";

    /// <inheritdoc />
    public string Name => "resource";

    /// <inheritdoc />
    public void Embed(AssemblyDefinition assembly, byte[] watermarkBytes)
    {
        var module = assembly.MainModule;

        var existing = module.Resources.FirstOrDefault(r => r.Name == ResourceName);
        if (existing is not null)
            module.Resources.Remove(existing);

        module.Resources.Add(new EmbeddedResource(
            ResourceName, ManifestResourceAttributes.Private, watermarkBytes));
    }

    /// <inheritdoc />
    public byte[]? TryExtract(AssemblyDefinition assembly)
    {
        var res = assembly.MainModule.Resources
            .OfType<EmbeddedResource>()
            .FirstOrDefault(r => r.Name == ResourceName);
        return res?.GetResourceData();
    }
}
