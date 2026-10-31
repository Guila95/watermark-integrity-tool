using GuiSoft.Watermark.Core.Crypto;
using Mono.Cecil;

namespace GuiSoft.Watermark.Core.Watermarking;

/// <summary>
/// Orchestration de l'insertion et de l'extraction d'un watermark dans un
/// assembly .NET, pour une stratégie donnée. Gère la (dé)sérialisation et le
/// chiffrement optionnel de la charge utile.
/// </summary>
public sealed class WatermarkService
{
    private readonly IWatermarkStrategy _strategy;

    /// <summary>Crée le service pour une stratégie d'insertion/extraction donnée.</summary>
    public WatermarkService(IWatermarkStrategy strategy)
        => _strategy = strategy ?? throw new ArgumentNullException(nameof(strategy));

    /// <summary>Stratégie courante.</summary>
    public string StrategyName => _strategy.Name;

    /// <summary>
    /// Insère <paramref name="payload"/> dans l'assembly <paramref name="inputPath"/>
    /// et écrit le résultat dans <paramref name="outputPath"/>.
    /// Si <paramref name="passphrase"/> est fourni, la charge utile est chiffrée (AES-GCM).
    /// </summary>
    public void Embed(string inputPath, string outputPath, WatermarkPayload payload, string? passphrase = null)
    {
        ArgumentNullException.ThrowIfNull(payload);

        var bytes = payload.Serialize();
        if (!string.IsNullOrEmpty(passphrase))
            bytes = PayloadProtector.Protect(bytes, passphrase);

        using var assembly = AssemblyDefinition.ReadAssembly(
            inputPath, new ReaderParameters { ReadWrite = false, InMemory = true });

        _strategy.Embed(assembly, bytes);
        assembly.Write(outputPath);
    }

    /// <summary>
    /// Extrait la charge utile de l'assembly <paramref name="path"/>.
    /// Retourne null si aucun watermark n'est présent. Lève si la phrase
    /// secrète est incorrecte ou si la charge utile est corrompue.
    /// </summary>
    public WatermarkPayload? Extract(string path, string? passphrase = null)
    {
        using var assembly = AssemblyDefinition.ReadAssembly(
            path, new ReaderParameters { ReadWrite = false, InMemory = true });

        var bytes = _strategy.TryExtract(assembly);
        if (bytes is null)
            return null;

        if (!string.IsNullOrEmpty(passphrase))
            bytes = PayloadProtector.Unprotect(bytes, passphrase);

        return WatermarkPayload.Deserialize(bytes);
    }

    /// <summary>Indique si un watermark (de cette stratégie) est présent, sans le déchiffrer.</summary>
    public bool IsWatermarked(string path)
    {
        using var assembly = AssemblyDefinition.ReadAssembly(
            path, new ReaderParameters { ReadWrite = false, InMemory = true });
        return _strategy.TryExtract(assembly) is not null;
    }
}
