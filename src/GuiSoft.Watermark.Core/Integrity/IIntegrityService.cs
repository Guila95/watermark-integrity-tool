using System.Security.Cryptography;

namespace GuiSoft.Watermark.Core.Integrity;

/// <summary>Service de calcul et de vérification d'intégrité.</summary>
public interface IIntegrityService
{
    /// <summary>Calcule le manifeste d'intégrité d'un fichier.</summary>
    IntegrityManifest Compute(string path);

    /// <summary>Vérifie que le fichier correspond toujours au manifeste (empreinte).</summary>
    bool Verify(string path, IntegrityManifest manifest);

    /// <summary>Signe l'empreinte du manifeste avec une clé RSA privée.</summary>
    void Sign(IntegrityManifest manifest, RSA rsa);

    /// <summary>Vérifie la signature du manifeste avec la clé RSA (publique ou privée).</summary>
    bool VerifySignature(IntegrityManifest manifest, RSA rsa);
}
