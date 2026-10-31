using GuiSoft.Watermark.Core.Watermarking.Native;
using Xunit;

namespace GuiSoft.Watermark.Tests;

public class JccWatermarkCodecTests
{
    // Chaque bloc de 4 octets = « JE +4 ; JMP +2 » : une paire inversible.
    private static byte[] TilePairs(int count)
    {
        var code = new byte[count * 4];
        for (int i = 0; i < count; i++)
        {
            int o = i * 4;
            code[o + 0] = 0x74; code[o + 1] = 0x04; // JE +4
            code[o + 2] = 0xEB; code[o + 3] = 0x02; // JMP +2
        }
        return code;
    }

    [Fact]
    public void Capacite_Egale_Le_Nombre_De_Paires()
    {
        var codec = new JccWatermarkCodec();
        Assert.Equal(8, codec.Capacity(TilePairs(8), 64, 0x1000));
    }

    [Fact]
    public void Embed_Puis_Extract_Rend_Les_Memes_Bits()
    {
        var codec = new JccWatermarkCodec();
        var code = TilePairs(8);
        var bits = new[] { true, false, true, true, false, false, true, false };

        var wm = codec.Embed(code, 64, 0x1000, bits);
        var outBits = codec.Extract(wm, 64, 0x1000, bits.Length);

        Assert.Equal(bits, outBits);
        Assert.Equal(code.Length, wm.Length); // taille préservée (insertion en place)
    }

    [Fact]
    public void Embed_Extract_Sur_Octets()
    {
        var codec = new JccWatermarkCodec();
        var code = TilePairs(16);                 // 16 bits -> 2 octets
        var payload = new byte[] { 0xA5, 0x3C };

        var wm = codec.EmbedBytes(code, 64, 0x1000, payload);
        var outBytes = codec.ExtractBytes(wm, 64, 0x1000, payload.Length);

        Assert.Equal(payload, outBytes);
    }

    [Fact]
    public void Capacite_Insuffisante_Leve_Une_Exception()
    {
        var codec = new JccWatermarkCodec();
        var code = TilePairs(3);
        Assert.Throws<InvalidOperationException>(
            () => { codec.Embed(code, 64, 0x1000, new[] { true, true, true, true }); });
    }
}
