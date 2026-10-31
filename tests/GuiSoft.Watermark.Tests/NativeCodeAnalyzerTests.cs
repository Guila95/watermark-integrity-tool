using GuiSoft.Watermark.Core.Watermarking.Native;
using Xunit;

namespace GuiSoft.Watermark.Tests;

public class NativeCodeAnalyzerTests
{
    [Fact]
    public void Detecte_Les_Branchements_Conditionnels()
    {
        // NOP ; JE +5 ; NOP ; JNE +2 ; JE rel32 (0) ; RET
        byte[] code =
        {
            0x90,
            0x74, 0x05,
            0x90,
            0x75, 0x02,
            0x0F, 0x84, 0x00, 0x00, 0x00, 0x00,
            0xC3,
        };

        var report = new NativeCodeAnalyzer().AnalyzeCode(code, bitness: 64, baseAddress: 0x1000);

        Assert.Equal(3, report.ConditionalBranchCount);
        Assert.Equal(3, report.EqualityBranchCount); // les 3 sont JE / JNE
        Assert.Equal(3, report.CapacityBits);
        Assert.All(report.Branches, b => Assert.True(b.IsEqualityBranch));
    }

    [Fact]
    public void Distingue_La_Famille_Egalite_Des_Autres_Conditions()
    {
        // JG +2 (7F 02) ; JE +2 (74 02) ; RET
        byte[] code = { 0x7F, 0x02, 0x74, 0x02, 0xC3 };

        var report = new NativeCodeAnalyzer().AnalyzeCode(code, 64, 0x2000);

        Assert.Equal(2, report.ConditionalBranchCount);
        Assert.Equal(1, report.EqualityBranchCount); // seul JE relève de l'égalité ; JG non
    }

    [Fact]
    public void Compte_Les_Paires_Inversibles_Jcc_Jmp()
    {
        // JE +2 ; JMP +0 ; RET  -> 1 paire inversible
        byte[] code = { 0x74, 0x02, 0xEB, 0x00, 0xC3 };
        var report = new NativeCodeAnalyzer().AnalyzeCode(code, 64, 0x1000);

        Assert.Equal(1, report.ConditionalBranchCount);
        Assert.Equal(1, report.InvertibleBranchCount);
        Assert.True(report.Branches[0].FollowedByJmp);
    }

    [Fact]
    public void Un_Jcc_Isole_N_Est_Pas_Inversible()
    {
        // JE +1 ; NOP ; RET  -> 0 paire inversible
        byte[] code = { 0x74, 0x01, 0x90, 0xC3 };
        var report = new NativeCodeAnalyzer().AnalyzeCode(code, 64, 0x2000);

        Assert.Equal(1, report.ConditionalBranchCount);
        Assert.Equal(0, report.InvertibleBranchCount);
        Assert.False(report.Branches[0].FollowedByJmp);
    }
}
