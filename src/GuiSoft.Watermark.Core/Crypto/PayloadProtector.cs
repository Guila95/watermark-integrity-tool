using System.Security.Cryptography;
using System.Text;

namespace GuiSoft.Watermark.Core.Crypto;

/// <summary>
/// Chiffre/déchiffre une charge utile (le watermark) avec AES-256-GCM.
/// La clé est dérivée d'une phrase secrète via PBKDF2 (SHA-256).
/// Format de sortie : [salt(16) | nonce(12) | tag(16) | ciphertext].
/// AES-GCM fournit confidentialité ET authenticité : un watermark modifié
/// ou une mauvaise phrase secrète fait échouer le déchiffrement.
/// </summary>
public static class PayloadProtector
{
    private const int SaltSize = 16;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int KeySize = 32; // AES-256
    private const int Iterations = 100_000;

    /// <summary>Chiffre <paramref name="plaintext"/> avec AES-256-GCM ; la clé dérive de <paramref name="passphrase"/>.</summary>
    public static byte[] Protect(byte[] plaintext, string passphrase)
    {
        ArgumentNullException.ThrowIfNull(plaintext);

        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var key = DeriveKey(passphrase, salt);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagSize];

        using (var aes = new AesGcm(key, TagSize))
            aes.Encrypt(nonce, plaintext, ciphertext, tag);

        var output = new byte[SaltSize + NonceSize + TagSize + ciphertext.Length];
        Buffer.BlockCopy(salt, 0, output, 0, SaltSize);
        Buffer.BlockCopy(nonce, 0, output, SaltSize, NonceSize);
        Buffer.BlockCopy(tag, 0, output, SaltSize + NonceSize, TagSize);
        Buffer.BlockCopy(ciphertext, 0, output, SaltSize + NonceSize + TagSize, ciphertext.Length);
        return output;
    }

    /// <summary>Déchiffre des données produites par <see cref="Protect"/> ; lève si la phrase secrète est incorrecte.</summary>
    public static byte[] Unprotect(byte[] protectedData, string passphrase)
    {
        ArgumentNullException.ThrowIfNull(protectedData);
        if (protectedData.Length < SaltSize + NonceSize + TagSize)
            throw new ArgumentException("Données protégées invalides ou tronquées.", nameof(protectedData));

        var salt = new byte[SaltSize];
        var nonce = new byte[NonceSize];
        var tag = new byte[TagSize];
        Buffer.BlockCopy(protectedData, 0, salt, 0, SaltSize);
        Buffer.BlockCopy(protectedData, SaltSize, nonce, 0, NonceSize);
        Buffer.BlockCopy(protectedData, SaltSize + NonceSize, tag, 0, TagSize);

        var cipherLen = protectedData.Length - SaltSize - NonceSize - TagSize;
        var ciphertext = new byte[cipherLen];
        Buffer.BlockCopy(protectedData, SaltSize + NonceSize + TagSize, ciphertext, 0, cipherLen);

        var key = DeriveKey(passphrase, salt);
        var plaintext = new byte[cipherLen];
        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(nonce, ciphertext, tag, plaintext); // lève si tag/clé invalides
        return plaintext;
    }

    private static byte[] DeriveKey(string passphrase, byte[] salt)
        => Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(passphrase ?? string.Empty),
            salt, Iterations, HashAlgorithmName.SHA256, KeySize);
}
