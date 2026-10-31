using System.Security.Cryptography;
using Mono.Cecil;

namespace GuiSoft.Watermark.Core.Integrity;

/// <inheritdoc />
public sealed class IntegrityService : IIntegrityService
{
    /// <inheritdoc />
    public IntegrityManifest Compute(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists)
            throw new FileNotFoundException("Fichier introuvable.", path);

        byte[] hash;
        using (var stream = File.OpenRead(path))
            hash = SHA256.HashData(stream);

        string? mvid = null;
        try
        {
            using var asm = AssemblyDefinition.ReadAssembly(
                path, new ReaderParameters { ReadWrite = false, InMemory = true });
            mvid = asm.MainModule.Mvid.ToString();
        }
        catch
        {
            // Pas un assembly .NET : on conserve uniquement l'empreinte binaire.
        }

        return new IntegrityManifest
        {
            FilePath = info.FullName,
            FileName = info.Name,
            FileSize = info.Length,
            Sha256 = Convert.ToHexString(hash),
            ModuleMvid = mvid,
        };
    }

    /// <inheritdoc />
    public bool Verify(string path, IntegrityManifest manifest)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        var current = Compute(path);
        return string.Equals(current.Sha256, manifest.Sha256, StringComparison.OrdinalIgnoreCase);
    }

    /// <inheritdoc />
    public void Sign(IntegrityManifest manifest, RSA rsa)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(rsa);
        var data = Convert.FromHexString(manifest.Sha256);
        var signature = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        manifest.Signature = Convert.ToBase64String(signature);
        manifest.SignatureAlgorithm = "RSA-SHA256-PKCS1";
    }

    /// <inheritdoc />
    public bool VerifySignature(IntegrityManifest manifest, RSA rsa)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(rsa);
        if (string.IsNullOrEmpty(manifest.Signature))
            return false;
        var data = Convert.FromHexString(manifest.Sha256);
        var signature = Convert.FromBase64String(manifest.Signature);
        return rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }
}
