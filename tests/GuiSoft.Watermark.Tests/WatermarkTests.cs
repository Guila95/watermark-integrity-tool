using GuiSoft.Watermark.Core.Watermarking;
using GuiSoft.Watermark.Core.Watermarking.Strategies;
using Xunit;

namespace GuiSoft.Watermark.Tests;

public class WatermarkTests
{
    private static string TempDll() =>
        Path.Combine(Path.GetTempPath(), $"wm_{Guid.NewGuid():N}.dll");

    private static IWatermarkStrategy Make(string name) => name switch
    {
        "attribute" => new AttributeWatermarkStrategy(),
        _ => new ResourceWatermarkStrategy(),
    };

    [Theory]
    [InlineData("resource")]
    [InlineData("attribute")]
    public void Embed_Then_Extract_Roundtrips(string strategyName)
    {
        var service = new WatermarkService(Make(strategyName));
        var input = typeof(WatermarkTests).Assembly.Location;
        var output = TempDll();
        var payload = new WatermarkPayload
        {
            Owner = "Gui&Soft",
            Project = "Test",
            Note = "roundtrip",
        };

        try
        {
            service.Embed(input, output, payload);
            var extracted = service.Extract(output);

            Assert.NotNull(extracted);
            Assert.Equal(payload.Id, extracted!.Id);
            Assert.Equal("Gui&Soft", extracted.Owner);
            Assert.Equal("Test", extracted.Project);
        }
        finally
        {
            if (File.Exists(output)) File.Delete(output);
        }
    }

    [Fact]
    public void Encrypted_Watermark_Roundtrips_And_Rejects_Wrong_Passphrase()
    {
        var service = new WatermarkService(new ResourceWatermarkStrategy());
        var input = typeof(WatermarkTests).Assembly.Location;
        var output = TempDll();
        var payload = new WatermarkPayload { Owner = "Gui&Soft" };

        try
        {
            service.Embed(input, output, payload, passphrase: "secret");

            var ok = service.Extract(output, "secret");
            Assert.NotNull(ok);
            Assert.Equal(payload.Id, ok!.Id);

            Assert.ThrowsAny<Exception>(() => service.Extract(output, "mauvaise"));
        }
        finally
        {
            if (File.Exists(output)) File.Delete(output);
        }
    }

    [Fact]
    public void Extract_Returns_Null_When_No_Watermark()
    {
        var service = new WatermarkService(new ResourceWatermarkStrategy());
        var input = typeof(WatermarkTests).Assembly.Location;
        Assert.Null(service.Extract(input));
    }
}
