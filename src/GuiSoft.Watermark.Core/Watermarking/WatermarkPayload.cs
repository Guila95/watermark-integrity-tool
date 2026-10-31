using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace GuiSoft.Watermark.Core.Watermarking;

/// <summary>
/// Charge utile du watermark (цифровой водяной знак / ЦВЗ) inséré dans un module.
/// Identifie l'origine légitime du module et permet de prouver l'authenticité.
/// </summary>
public sealed class WatermarkPayload
{
    /// <summary>Identifiant unique du watermark.</summary>
    public string Id { get; set; } = Guid.NewGuid().ToString("N");

    /// <summary>Propriétaire / éditeur du module (ex. Gui&amp;Soft).</summary>
    public string Owner { get; set; } = string.Empty;

    /// <summary>Projet ou produit auquel le module appartient.</summary>
    public string Project { get; set; } = string.Empty;

    /// <summary>Date d'émission (UTC).</summary>
    public DateTimeOffset IssuedUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>Note libre.</summary>
    public string? Note { get; set; }

    /// <summary>Métadonnées additionnelles (clé/valeur).</summary>
    public Dictionary<string, string> Extra { get; set; } = new();

    private static readonly JsonSerializerOptions Compact = new()
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private static readonly JsonSerializerOptions Pretty = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>Sérialise la charge utile en UTF-8 compact (forme stockée dans le module).</summary>
    public byte[] Serialize() => JsonSerializer.SerializeToUtf8Bytes(this, Compact);

    /// <summary>Reconstruit une charge utile à partir de sa forme sérialisée.</summary>
    public static WatermarkPayload Deserialize(byte[] data)
        => JsonSerializer.Deserialize<WatermarkPayload>(data, Compact)
           ?? throw new InvalidOperationException("Watermark illisible : charge utile vide ou corrompue.");

    /// <summary>Représentation JSON lisible (affichage).</summary>
    public string ToJson() => JsonSerializer.Serialize(this, Pretty);
}
