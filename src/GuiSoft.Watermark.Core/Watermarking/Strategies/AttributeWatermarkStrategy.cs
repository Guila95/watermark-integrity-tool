using Mono.Cecil;

namespace GuiSoft.Watermark.Core.Watermarking.Strategies;

/// <summary>
/// Insère le watermark via un attribut <c>[AssemblyMetadata("GuiSoftWatermark", "...")]</c>
/// au niveau de l'assembly, la valeur étant la charge utile encodée en Base64.
/// Variante « métadonnées » : lisible par réflexion standard, utile pour
/// comparer la robustesse face aux outils d'obfuscation/optimisation.
/// </summary>
public sealed class AttributeWatermarkStrategy : IWatermarkStrategy
{
    /// <summary>Clé de l'attribut AssemblyMetadata.</summary>
    public const string MetadataKey = "GuiSoftWatermark";

    private const string AttrFullName = "System.Reflection.AssemblyMetadataAttribute";

    /// <inheritdoc />
    public string Name => "attribute";

    /// <inheritdoc />
    public void Embed(AssemblyDefinition assembly, byte[] watermarkBytes)
    {
        var module = assembly.MainModule;
        var stringType = module.TypeSystem.String;

        // Référence au constructeur AssemblyMetadataAttribute(string, string).
        var attrType = new TypeReference(
            "System.Reflection", "AssemblyMetadataAttribute", module, module.TypeSystem.CoreLibrary);
        var ctor = new MethodReference(".ctor", module.TypeSystem.Void, attrType) { HasThis = true };
        ctor.Parameters.Add(new ParameterDefinition(stringType));
        ctor.Parameters.Add(new ParameterDefinition(stringType));

        // Retire un éventuel marquage précédent portant notre clé.
        var toRemove = assembly.CustomAttributes
            .Where(a => a.AttributeType.FullName == AttrFullName
                        && a.ConstructorArguments.Count == 2
                        && (a.ConstructorArguments[0].Value as string) == MetadataKey)
            .ToList();
        foreach (var a in toRemove)
            assembly.CustomAttributes.Remove(a);

        var value = Convert.ToBase64String(watermarkBytes);
        var attribute = new CustomAttribute(ctor);
        attribute.ConstructorArguments.Add(new CustomAttributeArgument(stringType, MetadataKey));
        attribute.ConstructorArguments.Add(new CustomAttributeArgument(stringType, value));
        assembly.CustomAttributes.Add(attribute);
    }

    /// <inheritdoc />
    public byte[]? TryExtract(AssemblyDefinition assembly)
    {
        var attribute = assembly.CustomAttributes.FirstOrDefault(a =>
            a.AttributeType.FullName == AttrFullName
            && a.ConstructorArguments.Count == 2
            && (a.ConstructorArguments[0].Value as string) == MetadataKey);

        if (attribute is null)
            return null;

        var base64 = attribute.ConstructorArguments[1].Value as string;
        return base64 is null ? null : Convert.FromBase64String(base64);
    }
}
