using GuiSoft.Watermark.Core.Watermarking.Native;
using Xunit;

namespace GuiSoft.Watermark.Tests;

public class NativeWatermarkServiceTests
{
    private static byte[] TilePairs(int count)
    {
        var code = new byte[count * 4];
        for (int i = 0; i < count; i++)
        {
            int o = i * 4;
            code[o + 0] = 0x74; code[o + 1] = 0x04;
            code[o + 2] = 0xEB; code[o + 3] = 0x02;
        }
        return code;
    }

    [Fact]
    public void Fichier_Brut_Embed_Extract_Roundtrip_Et_Taille_Preservee()
    {
        var svc = new NativeWatermarkService();
        var tmpIn = Path.Combine(Path.GetTempPath(), $"nw_{Guid.NewGuid():N}.bin");
        var tmpOut = Path.Combine(Path.GetTempPath(), $"nw_{Guid.NewGuid():N}.wm.bin");
        File.WriteAllBytes(tmpIn, TilePairs(16)); // 16 bits -> 2 octets

        try
        {
            var payload = new byte[] { 0xC3, 0x5A };
            svc.EmbedBytes(tmpIn, tmpOut, payload, bitnessHint: 64);

            var extracted = svc.ExtractBytes(tmpOut, payload.Length, 64);

            Assert.Equal(payload, extracted);
            Assert.Equal(new FileInfo(tmpIn).Length, new FileInfo(tmpOut).Length);
        }
        finally
        {
            if (File.Exists(tmpIn)) File.Delete(tmpIn);
            if (File.Exists(tmpOut)) File.Delete(tmpOut);
        }
    }
}
