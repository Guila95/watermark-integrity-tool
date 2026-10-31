using Mono.Cecil;

namespace GuiSoft.Watermark.Core.Watermarking;

/// <summary>
/// Stratégie d'insertion/extraction d'un watermark dans un assembly .NET.
/// Travaille sur des octets déjà sérialisés (et éventuellement chiffrés) :
/// la stratégie ne s'occupe QUE de la localisation du marquage dans le module,
/// pas de la sémantique de la charge utile.
/// </summary>
public interface IWatermarkStrategy
{
    /// <summary>Nom court de la stratégie (ex. « resource », « attribute »).</summary>
    string Name { get; }

    /// <summary>Insère les octets du watermark dans l'assembly (remplace un marquage existant).</summary>
    void Embed(AssemblyDefinition assembly, byte[] watermarkBytes);

    /// <summary>Tente d'extraire les octets du watermark ; retourne null si absent.</summary>
    byte[]? TryExtract(AssemblyDefinition assembly);
}
