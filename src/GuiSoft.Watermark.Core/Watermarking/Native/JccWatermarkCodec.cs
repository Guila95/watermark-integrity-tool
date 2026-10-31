using System.Buffers.Binary;
using Iced.Intel;

namespace GuiSoft.Watermark.Core.Watermarking.Native;

/// <summary>
/// Codec d'insertion/extraction de bits dans un tampon de code machine x86/x64,
/// par inversion en place des paires « Jcc + JMP inconditionnel ».
///
/// Pour chaque paire inversible, le bit caché est le bit de négation de la
/// condition (bit de poids faible de l'opcode Jcc : JE/JB/…=0, JNE/JAE/…=1).
/// Inverser une paire = négation de la condition + permutation des deux cibles.
/// L'opération préserve la taille (octets) et la sémantique du programme.
///
/// NB : ce codec travaille sur un tampon de code. L'application à un vrai
/// fichier PE (remettre le code modifié dans la section .text) est l'étape 2c.
/// </summary>
public sealed class JccWatermarkCodec
{
    /// <summary>Nombre de bits insérables dans le tampon (paires réellement inversibles).</summary>
    public int Capacity(byte[] code, int bitness, ulong baseAddress)
        => FindUsablePairs(code, bitness, baseAddress).Count;

    /// <summary>Insère <paramref name="bits"/> et retourne une copie modifiée (même taille).</summary>
    public byte[] Embed(byte[] code, int bitness, ulong baseAddress, bool[] bits)
    {
        var pairs = FindUsablePairs(code, bitness, baseAddress);
        if (bits.Length > pairs.Count)
            throw new InvalidOperationException(
                $"Capacité insuffisante : {bits.Length} bits demandés, {pairs.Count} disponibles.");

        var copy = (byte[])code.Clone();
        for (int i = 0; i < bits.Length; i++)
            SetBit(copy, pairs[i], bits[i]);
        return copy;
    }

    /// <summary>Extrait <paramref name="count"/> bits du tampon.</summary>
    public bool[] Extract(byte[] code, int bitness, ulong baseAddress, int count)
    {
        var pairs = FindUsablePairs(code, bitness, baseAddress);
        if (count > pairs.Count)
            throw new InvalidOperationException(
                $"Demande de {count} bits, seulement {pairs.Count} sites disponibles.");

        var bits = new bool[count];
        for (int i = 0; i < count; i++)
            bits[i] = (code[pairs[i].JccOpcodeIndex] & 1) != 0;
        return bits;
    }

    /// <summary>Insère une charge utile d'octets (bits de poids fort en premier).</summary>
    public byte[] EmbedBytes(byte[] code, int bitness, ulong baseAddress, byte[] payload)
        => Embed(code, bitness, baseAddress, ToBits(payload));

    /// <summary>Extrait <paramref name="byteCount"/> octets.</summary>
    public byte[] ExtractBytes(byte[] code, int bitness, ulong baseAddress, int byteCount)
        => ToBytes(Extract(code, bitness, baseAddress, byteCount * 8));

    // ---------------------------------------------------------------------

    private static void SetBit(byte[] code, Pair p, bool bit)
    {
        bool current = (code[p.JccOpcodeIndex] & 1) != 0;
        if (current == bit) return;

        // Inversion : négation de la condition (bit de poids faible de l'opcode)
        // + permutation des deux cibles (Jcc -> ancienne cible du JMP, et inversement).
        code[p.JccOpcodeIndex] ^= 1;
        WriteDisp(code, p.JccDispOff, p.JccDispSize, (long)p.JmpTarget - (long)p.JccEnd);
        WriteDisp(code, p.JmpDispOff, p.JmpDispSize, (long)p.JccTarget - (long)p.JmpEnd);
    }

    private static List<Pair> FindUsablePairs(byte[] code, int bitness, ulong baseAddress)
    {
        var result = new List<Pair>();
        var reader = new ByteArrayCodeReader(code);
        var decoder = Decoder.Create(bitness, reader, baseAddress);
        ulong endIp = baseAddress + (ulong)code.Length;

        Instruction prev = default;
        bool prevIsJcc = false;

        while (decoder.IP < endIp)
        {
            decoder.Decode(out var instr);
            if (instr.IsInvalid)
            {
                prevIsJcc = false;
                continue;
            }

            bool isUncondJmp = instr.FlowControl == FlowControl.UnconditionalBranch;
            if (prevIsJcc && isUncondJmp && instr.IP == prev.IP + (ulong)prev.Length)
            {
                var pair = TryBuildPair(code, baseAddress, prev, instr);
                if (pair is { } p && p.OppositeFits)
                    result.Add(p);
            }

            prevIsJcc = instr.FlowControl == FlowControl.ConditionalBranch
                        && instr.ConditionCode != ConditionCode.None;
            prev = instr;
        }

        return result;
    }

    private static Pair? TryBuildPair(byte[] code, ulong baseAddress, Instruction jcc, Instruction jmp)
    {
        int jccOff = (int)(jcc.IP - baseAddress);
        int jmpOff = (int)(jmp.IP - baseAddress);
        if (jccOff < 0 || jmpOff < 0) return null;

        // Jcc : court (70-7F, 2o) ou proche (0F 80-8F, 6o), sans préfixe.
        int jccOpcodeIndex, jccDispOff, jccDispSize;
        if (jcc.Length == 2 && code[jccOff] is >= 0x70 and <= 0x7F)
        {
            jccOpcodeIndex = jccOff;
            jccDispOff = jccOff + 1;
            jccDispSize = 1;
        }
        else if (jcc.Length == 6 && code[jccOff] == 0x0F && code[jccOff + 1] is >= 0x80 and <= 0x8F)
        {
            jccOpcodeIndex = jccOff + 1;
            jccDispOff = jccOff + 2;
            jccDispSize = 4;
        }
        else return null;

        // JMP : court (EB, 2o) ou proche (E9, 5o), sans préfixe.
        int jmpDispOff, jmpDispSize;
        if (jmp.Length == 2 && code[jmpOff] == 0xEB)
        {
            jmpDispOff = jmpOff + 1;
            jmpDispSize = 1;
        }
        else if (jmp.Length == 5 && code[jmpOff] == 0xE9)
        {
            jmpDispOff = jmpOff + 1;
            jmpDispSize = 4;
        }
        else return null;

        return new Pair(
            jccOpcodeIndex, jccDispOff, jccDispSize, jcc.IP + (ulong)jcc.Length,
            jmpDispOff, jmpDispSize, jmp.IP + (ulong)jmp.Length,
            jcc.NearBranchTarget, jmp.NearBranchTarget);
    }

    private static bool[] ToBits(byte[] data)
    {
        var bits = new bool[data.Length * 8];
        for (int i = 0; i < data.Length; i++)
            for (int b = 0; b < 8; b++)
                bits[i * 8 + b] = (data[i] & (1 << (7 - b))) != 0; // bit de poids fort d'abord
        return bits;
    }

    private static byte[] ToBytes(bool[] bits)
    {
        var data = new byte[bits.Length / 8];
        for (int i = 0; i < data.Length; i++)
        {
            byte value = 0;
            for (int b = 0; b < 8; b++)
                if (bits[i * 8 + b]) value |= (byte)(1 << (7 - b));
            data[i] = value;
        }
        return data;
    }

    private static void WriteDisp(byte[] code, int off, int size, long value)
    {
        if (size == 1) code[off] = (byte)(sbyte)value;
        else BinaryPrimitives.WriteInt32LittleEndian(code.AsSpan(off, 4), (int)value);
    }

    private static bool Fits(long value, int size)
        => size == 1
            ? value is >= sbyte.MinValue and <= sbyte.MaxValue
            : value is >= int.MinValue and <= int.MaxValue;

    // ---------------------------------------------------------------------

    private readonly struct Pair
    {
        public Pair(int jccOpcodeIndex, int jccDispOff, int jccDispSize, ulong jccEnd,
                    int jmpDispOff, int jmpDispSize, ulong jmpEnd,
                    ulong jccTarget, ulong jmpTarget)
        {
            JccOpcodeIndex = jccOpcodeIndex;
            JccDispOff = jccDispOff;
            JccDispSize = jccDispSize;
            JccEnd = jccEnd;
            JmpDispOff = jmpDispOff;
            JmpDispSize = jmpDispSize;
            JmpEnd = jmpEnd;
            JccTarget = jccTarget;   // T1
            JmpTarget = jmpTarget;   // T2
        }

        public int JccOpcodeIndex { get; }
        public int JccDispOff { get; }
        public int JccDispSize { get; }
        public ulong JccEnd { get; }
        public int JmpDispOff { get; }
        public int JmpDispSize { get; }
        public ulong JmpEnd { get; }
        public ulong JccTarget { get; }
        public ulong JmpTarget { get; }

        /// <summary>Vrai si la forme inversée (cibles permutées) tient dans les mêmes encodages.</summary>
        public bool OppositeFits
            => Fits((long)JmpTarget - (long)JccEnd, JccDispSize)
               && Fits((long)JccTarget - (long)JmpEnd, JmpDispSize);
    }
}
