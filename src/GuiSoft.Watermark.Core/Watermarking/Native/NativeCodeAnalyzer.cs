using System.Reflection.PortableExecutable;
using Iced.Intel;

namespace GuiSoft.Watermark.Core.Watermarking.Native;

/// <summary>Mode d'analyse retenu pour un fichier.</summary>
public enum AnalysisMode
{
    /// <summary>Fichier PE : seules les sections exécutables ont été désassemblées.</summary>
    PeSections,

    /// <summary>Fichier brut (.bin) : tout le contenu a été désassemblé « à plat ».</summary>
    RawFlat,
}

/// <summary>
/// Analyse le code machine x86/x64 d'un fichier (PE .exe/.dll natif ou binaire
/// brut .bin) et recense les sauts conditionnels. Repère en particulier les
/// paires « Jcc + JMP » inversibles en place, qui constituent la capacité de
/// watermarking réellement exploitable (1 bit par paire).
///
/// Remarque : balayage linéaire (linear sweep) ; les données mêlées au code
/// produisent des instructions invalides, ignorées. Une traversée récursive du
/// flot de contrôle (recensement exact) est l'amélioration prévue.
/// </summary>
public sealed class NativeCodeAnalyzer
{
    /// <summary>Résultat d'analyse.</summary>
    public sealed record Report(
        AnalysisMode Mode,
        int Bitness,
        ulong ImageBase,
        bool IsManaged,
        IReadOnlyList<BranchSite> Branches)
    {
        /// <summary>Nombre total de sauts conditionnels trouvés.</summary>
        public int ConditionalBranchCount => Branches.Count;

        /// <summary>Nombre de branchements de la famille JE/JZ / JNE/JNZ.</summary>
        public int EqualityBranchCount => Branches.Count(b => b.IsEqualityBranch);

        /// <summary>Nombre de paires Jcc+JMP inversibles en place.</summary>
        public int InvertibleBranchCount => Branches.Count(b => b.FollowedByJmp);

        /// <summary>Capacité brute (tous les sauts conditionnels).</summary>
        public int CapacityBits => ConditionalBranchCount;

        /// <summary>Capacité réellement exploitable : 1 bit par paire inversible.</summary>
        public int UsableCapacityBits => InvertibleBranchCount;
    }

    /// <summary>
    /// Analyse un fichier. Signature « MZ » => lecture PE structurée (sections
    /// exécutables). Sinon, binaire brut désassemblé à plat avec l'architecture
    /// <paramref name="bitnessHint"/> (défaut 64 bits).
    /// </summary>
    public Report Analyze(string path, int? bitnessHint = null)
    {
        var bytes = File.ReadAllBytes(path);

        if (bytes.Length >= 2 && bytes[0] == 0x4D && bytes[1] == 0x5A)
        {
            try { return AnalyzePe(bytes); }
            catch { /* PE illisible : analyse brute */ }
        }

        int bitness = bitnessHint ?? 64;
        return new Report(AnalysisMode.RawFlat, bitness, 0, false,
            DecodeBranches(bytes, bitness, 0));
    }

    /// <summary>Analyse directement un tampon de code (tests, bloc isolé).</summary>
    public Report AnalyzeCode(byte[] code, int bitness, ulong baseAddress)
        => new(AnalysisMode.RawFlat, bitness, baseAddress, false,
               DecodeBranches(code, bitness, baseAddress));

    private static Report AnalyzePe(byte[] bytes)
    {
        using var ms = new MemoryStream(bytes);
        using var pe = new PEReader(ms, PEStreamOptions.PrefetchEntireImage);
        var headers = pe.PEHeaders;
        if (headers.PEHeader is null)
            throw new InvalidOperationException("En-tête PE optionnel manquant.");

        var machine = headers.CoffHeader.Machine;
        int bitness = machine switch
        {
            Machine.Amd64 => 64,
            Machine.I386 => 32,
            _ => throw new NotSupportedException($"Architecture PE non prise en charge : {machine}.")
        };

        bool managed = headers.CorHeader is not null;
        ulong imageBase = headers.PEHeader.ImageBase;
        var image = pe.GetEntireImage();
        var all = new List<BranchSite>();

        foreach (var section in headers.SectionHeaders)
        {
            if ((section.SectionCharacteristics & SectionCharacteristics.MemExecute) == 0) continue;

            int rawSize = section.SizeOfRawData;
            int size = section.VirtualSize > 0 ? Math.Min(section.VirtualSize, rawSize) : rawSize;
            if (size <= 0 || section.PointerToRawData <= 0) continue;

            var blob = image.GetReader(section.PointerToRawData, size);
            var code = blob.ReadBytes(size);
            ulong sectionVa = imageBase + (ulong)section.VirtualAddress;
            all.AddRange(DecodeBranches(code, bitness, sectionVa));
        }

        return new Report(AnalysisMode.PeSections, bitness, imageBase, managed, all);
    }

    private static List<BranchSite> DecodeBranches(byte[] code, int bitness, ulong baseAddress)
    {
        var branches = new List<BranchSite>();
        var reader = new ByteArrayCodeReader(code);
        var decoder = Decoder.Create(bitness, reader, baseAddress);
        ulong endIp = baseAddress + (ulong)code.Length;

        BranchSite? previous = null;
        ulong previousEnd = 0;

        while (decoder.IP < endIp)
        {
            decoder.Decode(out var instr);
            if (instr.IsInvalid)
            {
                previous = null;
                continue;
            }

            // La paire est-elle « Jcc précédent + JMP inconditionnel direct ici » ?
            if (previous is not null
                && instr.IP == previousEnd
                && instr.FlowControl == FlowControl.UnconditionalBranch)
            {
                previous.FollowedByJmp = true;
            }

            if (instr.FlowControl == FlowControl.ConditionalBranch
                && instr.ConditionCode != ConditionCode.None)
            {
                var cc = instr.ConditionCode;
                var site = new BranchSite
                {
                    Address = instr.IP,
                    Mnemonic = instr.Mnemonic.ToString(),
                    ConditionCode = cc.ToString(),
                    Target = instr.NearBranchTarget,
                    Length = instr.Length,
                    IsEqualityBranch = cc is ConditionCode.e or ConditionCode.ne,
                };
                branches.Add(site);
                previous = site;
                previousEnd = instr.IP + (ulong)instr.Length;
            }
            else
            {
                previous = null; // adjacence rompue
            }
        }

        return branches;
    }
}
