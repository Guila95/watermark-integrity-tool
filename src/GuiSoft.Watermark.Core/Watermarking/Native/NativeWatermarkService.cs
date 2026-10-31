using System.Reflection.PortableExecutable;

namespace GuiSoft.Watermark.Core.Watermarking.Native;

/// <summary>
/// Applique le <see cref="JccWatermarkCodec"/> à un fichier réel : exécutable
/// PE (.exe / .dll natif) ou binaire brut (.bin). Pour un PE, le watermark est
/// inséré dans la première section exécutable, puis réécrit en place (même
/// taille) : le fichier reste exécutable.
///
/// Attention : modifier un binaire SIGNÉ (ex. un exécutable système) invalide
/// sa signature Authenticode et son checksum PE. Pour la recherche, travaille
/// sur tes propres binaires compilés, non signés.
/// </summary>
public sealed class NativeWatermarkService
{
    private readonly JccWatermarkCodec _codec = new();

    /// <summary>Région de code retenue pour le marquage.</summary>
    public readonly record struct CodeRegion(
        byte[] Code, int Bitness, ulong BaseVa, int FileOffset,
        bool IsPe, bool IsManaged, string SectionName);

    /// <summary>Charge la région de code primaire d'un fichier.</summary>
    public CodeRegion Load(string path, int? bitnessHint = null)
        => Load(File.ReadAllBytes(path), bitnessHint);

    /// <summary>Capacité (bits) du fichier.</summary>
    public int Capacity(string path, int? bitnessHint = null)
    {
        var r = Load(path, bitnessHint);
        return _codec.Capacity(r.Code, r.Bitness, r.BaseVa);
    }

    /// <summary>Insère <paramref name="payload"/> et écrit le fichier marqué.</summary>
    public CodeRegion EmbedBytes(string inputPath, string outputPath, byte[] payload, int? bitnessHint = null)
    {
        var all = File.ReadAllBytes(inputPath);
        var region = Load(all, bitnessHint);

        var modified = _codec.EmbedBytes(region.Code, region.Bitness, region.BaseVa, payload);

        if (region.IsPe)
            Array.Copy(modified, 0, all, region.FileOffset, modified.Length);
        else
            all = modified;

        File.WriteAllBytes(outputPath, all);
        return region;
    }

    /// <summary>Extrait <paramref name="byteCount"/> octets du fichier.</summary>
    public byte[] ExtractBytes(string path, int byteCount, int? bitnessHint = null)
    {
        var r = Load(path, bitnessHint);
        return _codec.ExtractBytes(r.Code, r.Bitness, r.BaseVa, byteCount);
    }

    private static CodeRegion Load(byte[] bytes, int? bitnessHint)
    {
        if (bytes.Length >= 2 && bytes[0] == 0x4D && bytes[1] == 0x5A)
        {
            try
            {
                return LoadPe(bytes);
            }
            catch (BadImageFormatException)
            {
                // PE illisible : on bascule en binaire brut.
            }
        }

        int bitness = bitnessHint ?? 64;
        return new CodeRegion(bytes, bitness, 0, 0, false, false, "(brut)");
    }

    private static CodeRegion LoadPe(byte[] bytes)
    {
        using var ms = new MemoryStream(bytes);
        using var pe = new PEReader(ms, PEStreamOptions.PrefetchEntireImage);
        var h = pe.PEHeaders;
        if (h.PEHeader is null)
            throw new InvalidOperationException("En-tête PE optionnel manquant.");

        int bitness = h.CoffHeader.Machine switch
        {
            Machine.Amd64 => 64,
            Machine.I386 => 32,
            var m => throw new NotSupportedException($"Architecture PE non prise en charge : {m}.")
        };

        bool managed = h.CorHeader is not null;
        ulong imageBase = h.PEHeader.ImageBase;
        var image = pe.GetEntireImage();

        foreach (var sec in h.SectionHeaders)
        {
            if ((sec.SectionCharacteristics & SectionCharacteristics.MemExecute) == 0) continue;

            int rawSize = sec.SizeOfRawData;
            int size = sec.VirtualSize > 0 ? Math.Min(sec.VirtualSize, rawSize) : rawSize;
            if (size <= 0 || sec.PointerToRawData <= 0) continue;

            var code = image.GetReader(sec.PointerToRawData, size).ReadBytes(size);
            ulong va = imageBase + (ulong)sec.VirtualAddress;
            return new CodeRegion(code, bitness, va, sec.PointerToRawData, true, managed, sec.Name);
        }

        throw new InvalidOperationException("Aucune section exécutable trouvée dans le PE.");
    }
}
