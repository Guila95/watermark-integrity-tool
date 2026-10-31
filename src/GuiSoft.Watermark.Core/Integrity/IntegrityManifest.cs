using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace GuiSoft.Watermark.Core.Integrity;

/// <summary>
/// Manifeste d'intégrité : empreinte cryptographique d'un module, avec
/// signature numérique optionnelle. Sert de preuve de non-modification
/// (détection de « possibilités non déclarées » introduites après coup).
/// </summary>
public sealed class IntegrityManifest
{
    /// <summary>Chemin complet du fichier au moment du calcul.</summary>
    public string FilePath { get; set; } = string.Empty;

    /// <summary>Nom du fichier.</summary>
    public string FileName { get; set; } = string.Empty;

    /// <summary>Taille en octets.</summary>
    public long FileSize { get; set; }

    /// <summary>Empreinte SHA-256 (hexadécimal majuscule).</summary>
    public string Sha256 { get; set; } = string.Empty;

    /// <summary>MVID du module .NET (identifiant unique de version du module), si applicable.</summary>
    public string? ModuleMvid { get; set; }

    /// <summary>Horodatage UTC du calcul.</summary>
    public DateTimeOffset ComputedUtc { get; set; } = DateTimeOffset.UtcNow;

    /// <summary>Signature numérique (Base64) de l'empreinte, si le manifeste a été signé.</summary>
    public string? Signature { get; set; }

    /// <summary>Algorithme de signature utilisé.</summary>
    public string? SignatureAlgorithm { get; set; }

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>Sérialise le manifeste en JSON lisible.</summary>
    public string ToJson() => JsonSerializer.Serialize(this, Options);

    /// <summary>Reconstruit un manifeste depuis sa représentation JSON.</summary>
    public static IntegrityManifest FromJson(string json)
        => JsonSerializer.Deserialize<IntegrityManifest>(json, Options)
           ?? throw new InvalidOperationException("Manifeste d'intégrité invalide ou illisible.");
}
