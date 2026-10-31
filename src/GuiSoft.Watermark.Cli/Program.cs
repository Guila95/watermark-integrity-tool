using System.Security.Cryptography;
using GuiSoft.Watermark.Core.Integrity;
using GuiSoft.Watermark.Core.Watermarking;
using GuiSoft.Watermark.Core.Watermarking.Strategies;
using GuiSoft.Watermark.Core.Watermarking.Native;

// ---------------------------------------------------------------------------
// wmtool — Outil d'intégrité & watermark (Gui&Soft / Michel Gauss)
// Usage : wmtool <commande> [options]
// ---------------------------------------------------------------------------

if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
{
    PrintHelp();
    return 0;
}

var opts = new ArgMap(args);

try
{
    return args[0].ToLowerInvariant() switch
    {
        "embed"     => CmdEmbed(opts),
        "extract"   => CmdExtract(opts),
        "integrity" => CmdIntegrity(opts),
        "verify"    => CmdVerify(opts),
        "keygen"    => CmdKeygen(opts),
        "analyze"   => CmdAnalyze(opts),
        "embed-native"   => CmdEmbedNative(opts),
        "extract-native" => CmdExtractNative(opts),
        _           => Unknown(args[0]),
    };
}
catch (Exception ex)
{
    Console.Error.WriteLine($"[erreur] {ex.Message}");
    return 1;
}

// ---------------------------------------------------------------------------
// Commandes
// ---------------------------------------------------------------------------

static int CmdEmbed(ArgMap a)
{
    var input = a.Require("in");
    var output = a.Get("out") ?? DefaultOut(input);
    var strategy = MakeStrategy(a.Get("strategy"));
    var passphrase = a.Get("passphrase");

    var payload = new WatermarkPayload
    {
        Owner = a.Get("owner") ?? "Gui&Soft",
        Project = a.Get("project") ?? string.Empty,
        Note = a.Get("note"),
    };
    if (a.Get("id") is { } id) payload.Id = id;

    var service = new WatermarkService(strategy);
    service.Embed(input, output, payload, passphrase);

    Console.WriteLine($"[ok] Watermark inséré (stratégie : {strategy.Name}" +
                      (passphrase is null ? "" : ", chiffré") + ").");
    Console.WriteLine($"     Source : {input}");
    Console.WriteLine($"     Sortie : {output}");
    Console.WriteLine($"     Id     : {payload.Id}");
    return 0;
}

static int CmdExtract(ArgMap a)
{
    var input = a.Require("in");
    var strategy = MakeStrategy(a.Get("strategy"));
    var passphrase = a.Get("passphrase");

    var service = new WatermarkService(strategy);
    var payload = service.Extract(input, passphrase);

    if (payload is null)
    {
        Console.WriteLine($"[info] Aucun watermark « {strategy.Name} » trouvé dans : {input}");
        return 2;
    }

    Console.WriteLine($"[ok] Watermark extrait (stratégie : {strategy.Name}) :");
    Console.WriteLine(payload.ToJson());
    return 0;
}

static int CmdIntegrity(ArgMap a)
{
    var input = a.Require("in");
    var service = new IntegrityService();
    var manifest = service.Compute(input);

    if (a.Get("key") is { } keyPath)
    {
        using var rsa = RSA.Create();
        rsa.ImportFromPem(File.ReadAllText(keyPath));
        service.Sign(manifest, rsa);
        Console.WriteLine("[ok] Manifeste signé.");
    }

    var json = manifest.ToJson();
    if (a.Get("out") is { } outPath)
    {
        File.WriteAllText(outPath, json);
        Console.WriteLine($"[ok] Manifeste écrit : {outPath}");
    }
    else
    {
        Console.WriteLine(json);
    }
    return 0;
}

static int CmdVerify(ArgMap a)
{
    var input = a.Require("in");
    var manifestPath = a.Require("manifest");
    var service = new IntegrityService();
    var manifest = IntegrityManifest.FromJson(File.ReadAllText(manifestPath));

    var hashOk = service.Verify(input, manifest);
    Console.WriteLine(hashOk
        ? "[ok] Empreinte valide : le module n'a pas été modifié."
        : "[ALERTE] Empreinte INVALIDE : le module a été modifié !");

    var exit = hashOk ? 0 : 3;

    if (a.Get("key") is { } keyPath)
    {
        using var rsa = RSA.Create();
        rsa.ImportFromPem(File.ReadAllText(keyPath));
        var sigOk = service.VerifySignature(manifest, rsa);
        Console.WriteLine(sigOk
            ? "[ok] Signature valide : manifeste authentique."
            : "[ALERTE] Signature INVALIDE : manifeste non authentique ou mauvaise clé.");
        if (!sigOk) exit = 3;
    }

    return exit;
}

static int CmdKeygen(ArgMap a)
{
    var prefix = a.Get("out") ?? "wmtool-key";
    var bits = int.TryParse(a.Get("bits"), out var b) ? b : 3072;

    using var rsa = RSA.Create(bits);
    var priv = prefix + ".private.pem";
    var pub = prefix + ".public.pem";
    File.WriteAllText(priv, rsa.ExportRSAPrivateKeyPem());
    File.WriteAllText(pub, rsa.ExportSubjectPublicKeyInfoPem());

    Console.WriteLine($"[ok] Paire de clés RSA-{bits} générée :");
    Console.WriteLine($"     Clé privée  : {priv}  (À GARDER SECRÈTE)");
    Console.WriteLine($"     Clé publique: {pub}");
    return 0;
}

static int CmdAnalyze(ArgMap a)
{
    var input = a.Require("in");
    int? bits = int.TryParse(a.Get("bits"), out var bv) ? bv : (int?)null;
    var report = new NativeCodeAnalyzer().Analyze(input, bits);

    Console.WriteLine($"[ok] Analyse de : {input}");
    Console.WriteLine($"     Mode                : {(report.Mode == AnalysisMode.PeSections ? "PE (sections executables)" : "binaire brut (a plat)")}");
    if (report.IsManaged)
        Console.WriteLine("     [!] PE .NET manage : le code est de l'IL, l'analyse x86 n'est pas significative.");
    Console.WriteLine($"     Architecture        : x{(report.Bitness == 64 ? "64" : "86")} (bitness {report.Bitness})");
    Console.WriteLine($"     Base image          : 0x{report.ImageBase:X}");
    Console.WriteLine($"     Sauts conditionnels : {report.ConditionalBranchCount}");
    Console.WriteLine($"     Dont JE/JZ|JNE/JNZ  : {report.EqualityBranchCount}");
    Console.WriteLine($"     Dont inversibles    : {report.InvertibleBranchCount} (Jcc+JMP, inserables en place)");
    Console.WriteLine($"     Capacite brute      : {report.CapacityBits} bits");
    Console.WriteLine($"     Capacite utilisable : {report.UsableCapacityBits} bits (~{report.UsableCapacityBits / 8} octets)");

    if (a.Has("list"))
    {
        int limit = int.TryParse(a.Get("list"), out var n) ? n : 20;
        Console.WriteLine($"     --- {Math.Min(limit, report.ConditionalBranchCount)} premiers sites ---");
        foreach (var site in report.Branches.Take(limit))
            Console.WriteLine("     " + site);
    }
    return 0;
}

static int CmdEmbedNative(ArgMap a)
{
    var input = a.Require("in");
    var output = a.Get("out") ?? DefaultOut(input);
    int? bits = int.TryParse(a.Get("bits"), out var bv) ? bv : (int?)null;
    var payload = ParseHex(a.Require("hex"));

    var svc = new NativeWatermarkService();
    int cap = svc.Capacity(input, bits);
    if (payload.Length * 8 > cap)
    {
        Console.Error.WriteLine($"[erreur] Capacite insuffisante : {payload.Length * 8} bits demandes, {cap} disponibles.");
        return 1;
    }

    var region = svc.EmbedBytes(input, output, payload, bits);
    Console.WriteLine($"[ok] Watermark natif insere ({payload.Length} octets = {payload.Length * 8} bits).");
    Console.WriteLine($"     Cible  : {(region.IsPe ? $"PE section {region.SectionName}" : "binaire brut")}"
                      + (region.IsManaged ? "  [PE .NET manage : non pertinent]" : ""));
    Console.WriteLine($"     Sortie : {output}");
    return 0;
}

static int CmdExtractNative(ArgMap a)
{
    var input = a.Require("in");
    if (!int.TryParse(a.Get("bytes"), out var byteCount) || byteCount <= 0)
        throw new ArgumentException("Option requise : --bytes <N> (nombre d'octets a extraire).");
    int? bits = int.TryParse(a.Get("bits"), out var bv) ? bv : (int?)null;

    var svc = new NativeWatermarkService();
    var data = svc.ExtractBytes(input, byteCount, bits);
    Console.WriteLine($"[ok] {byteCount} octets extraits : {Convert.ToHexString(data)}");
    return 0;
}

static byte[] ParseHex(string hex)
{
    hex = hex.Replace(" ", "").Replace("-", "");
    if (hex.Length % 2 != 0)
        throw new ArgumentException("Chaine hexadecimale de longueur impaire.");
    return Convert.FromHexString(hex);
}

static int Unknown(string cmd)
{
    Console.Error.WriteLine($"[erreur] Commande inconnue : {cmd}");
    PrintHelp();
    return 1;
}

// ---------------------------------------------------------------------------
// Aides
// ---------------------------------------------------------------------------

static IWatermarkStrategy MakeStrategy(string? name) => (name ?? "resource").ToLowerInvariant() switch
{
    "resource" or "res" => new ResourceWatermarkStrategy(),
    "attribute" or "attr" => new AttributeWatermarkStrategy(),
    _ => throw new ArgumentException($"Stratégie inconnue : {name} (attendu : resource | attribute)"),
};

static string DefaultOut(string input)
{
    var full = Path.GetFullPath(input);
    var dir = Path.GetDirectoryName(full)!;
    var name = Path.GetFileNameWithoutExtension(full);
    var ext = Path.GetExtension(full);
    return Path.Combine(dir, $"{name}.wm{ext}");
}

static void PrintHelp()
{
    Console.WriteLine(
@"wmtool — Outil d'intégrité & watermark (Gui&Soft / Michel Gauss)

USAGE
  wmtool <commande> [options]

COMMANDES
  embed       Insère un watermark dans un assembly .NET
  extract     Extrait/affiche le watermark d'un assembly
  integrity   Calcule le manifeste d'intégrité (SHA-256, MVID), signe en option
  verify      Vérifie un module face à un manifeste d'intégrité
  keygen      Génère une paire de clés RSA (pour signer les manifestes)
  analyze     Analyse .exe/.dll/.bin : sauts conditionnels et capacité de watermark
  embed-native   Insère un watermark (hex) dans le code natif d'un .exe/.dll/.bin
  extract-native Extrait N octets du watermark natif

OPTIONS COMMUNES
  --in <chemin>         Fichier d'entrée
  --out <chemin>        Fichier de sortie
  --strategy <nom>      resource (défaut) | attribute
  --passphrase <texte>  Chiffre/déchiffre le watermark (AES-GCM)
  --bits <32|64>        architecture pour un binaire brut .bin (analyze/embed/extract-native)
  --hex <octets>        (embed-native) charge utile, ex: 47554953 (= ""GUIS"")
  --bytes <N>           (extract-native) nombre d'octets à extraire

EXEMPLES
  wmtool embed --in SampleTarget.dll --owner ""Gui&Soft"" --project ""Demo"" --note ""v1""
  wmtool extract --in SampleTarget.wm.dll
  wmtool embed --in a.dll --out a.wm.dll --passphrase ""secret""
  wmtool extract --in a.wm.dll --passphrase ""secret""
  wmtool keygen --out macle
  wmtool integrity --in a.wm.dll --key macle.private.pem --out a.manifest.json
  wmtool verify --in a.wm.dll --manifest a.manifest.json --key macle.public.pem
  wmtool analyze --in programme.exe --list 20
  wmtool analyze --in shellcode.bin --bits 64 --list 20
  wmtool embed-native --in mon.exe --hex 47554953 --out mon.wm.exe
  wmtool extract-native --in mon.wm.exe --bytes 4
");
}

// ---------------------------------------------------------------------------
// Analyse d'arguments minimaliste : --clé valeur / --drapeau
// ---------------------------------------------------------------------------
sealed class ArgMap
{
    private readonly Dictionary<string, string> _opts = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _flags = new(StringComparer.OrdinalIgnoreCase);

    public ArgMap(string[] args)
    {
        for (int i = 1; i < args.Length; i++)
        {
            var token = args[i];
            if (!token.StartsWith("--", StringComparison.Ordinal)) continue;
            var key = token[2..];
            if (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal))
                _opts[key] = args[++i];
            else
                _flags.Add(key);
        }
    }

    public string? Get(string key) => _opts.TryGetValue(key, out var v) ? v : null;
    public string Require(string key) => Get(key) ?? throw new ArgumentException($"Option requise manquante : --{key}");
    public bool Has(string key) => _flags.Contains(key) || _opts.ContainsKey(key);
}
