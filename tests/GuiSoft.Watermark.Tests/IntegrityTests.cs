using System.Security.Cryptography;
using GuiSoft.Watermark.Core.Integrity;
using Xunit;

namespace GuiSoft.Watermark.Tests;

public class IntegrityTests
{
    [Fact]
    public void Verify_Detects_Tampering()
    {
        var service = new IntegrityService();
        var tmp = Path.Combine(Path.GetTempPath(), $"it_{Guid.NewGuid():N}.bin");
        File.WriteAllText(tmp, "hello");

        try
        {
            var manifest = service.Compute(tmp);
            Assert.True(service.Verify(tmp, manifest));

            File.WriteAllText(tmp, "hello!"); // modification
            Assert.False(service.Verify(tmp, manifest));
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
    }

    [Fact]
    public void Signature_Roundtrips()
    {
        var service = new IntegrityService();
        var tmp = Path.Combine(Path.GetTempPath(), $"it_{Guid.NewGuid():N}.bin");
        File.WriteAllText(tmp, "contenu signé");

        try
        {
            var manifest = service.Compute(tmp);
            using var rsa = RSA.Create(2048);

            service.Sign(manifest, rsa);
            Assert.False(string.IsNullOrEmpty(manifest.Signature));
            Assert.True(service.VerifySignature(manifest, rsa));

            // Une empreinte falsifiée invalide la signature.
            manifest.Sha256 = manifest.Sha256.Replace(manifest.Sha256[0], manifest.Sha256[0] == 'A' ? 'B' : 'A');
            Assert.False(service.VerifySignature(manifest, rsa));
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
    }
}
