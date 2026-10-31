namespace GuiSoft.Watermark.Core.Watermarking.Native;

/// <summary>
/// Un site de saut conditionnel repéré dans le code machine : emplacement
/// potentiel pour cacher 1 bit de watermark par inversion de condition
/// (JE/JZ &lt;-&gt; JNE/JNZ avec permutation des cibles).
/// </summary>
public sealed class BranchSite
{
    /// <summary>Adresse virtuelle (VA) de l'instruction de saut.</summary>
    public ulong Address { get; init; }

    /// <summary>Mnémonique décodé (Je, Jne, Jg, Jle, …). JZ/JNZ = Je/Jne (synonymes).</summary>
    public string Mnemonic { get; init; } = string.Empty;

    /// <summary>Code de condition (e, ne, g, le, …).</summary>
    public string ConditionCode { get; init; } = string.Empty;

    /// <summary>Cible du saut (VA).</summary>
    public ulong Target { get; init; }

    /// <summary>Longueur de l'instruction en octets (forme courte = 2, longue = 6).</summary>
    public int Length { get; init; }

    /// <summary>Vrai si la condition relève de l'égalité/zéro : JE/JZ ou JNE/JNZ.</summary>
    public bool IsEqualityBranch { get; init; }

    /// <summary>
    /// Vrai si ce Jcc est immédiatement suivi d'un JMP inconditionnel direct.
    /// C'est le motif « inversible en place » : on peut échanger la condition
    /// et les deux cibles sans changer la taille ni le comportement — donc
    /// porteur d'1 bit de watermark exploitable.
    /// </summary>
    public bool FollowedByJmp { get; set; }

    /// <inheritdoc />
    public override string ToString()
        => $"0x{Address:X8}  {Mnemonic,-5} -> 0x{Target:X8}  (cc={ConditionCode}, {Length}o"
           + (IsEqualityBranch ? ", JE/JZ|JNE/JNZ" : "")
           + (FollowedByJmp ? ", +JMP inversible" : "")
           + ")";
}
