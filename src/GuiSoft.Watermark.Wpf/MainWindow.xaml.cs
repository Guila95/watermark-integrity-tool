using System.IO;
using System.Windows;
using System.Windows.Controls;
using GuiSoft.Watermark.Core.Integrity;
using GuiSoft.Watermark.Core.Watermarking;
using GuiSoft.Watermark.Core.Watermarking.Strategies;
using GuiSoft.Watermark.Core.Watermarking.Native;
using Microsoft.Win32;

namespace GuiSoft.Watermark.Wpf;

/// <summary>Fenêtre principale : façade graphique au-dessus de GuiSoft.Watermark.Core.</summary>
public partial class MainWindow : Window
{
    private IntegrityManifest? _lastManifest;

    public MainWindow()
    {
        InitializeComponent();
    }

    // ----- Sélection de fichier -----
    private void BrowseButton_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Choisir un module .NET",
            Filter = "Assemblys .NET (*.dll;*.exe)|*.dll;*.exe|Tous les fichiers (*.*)|*.*",
        };
        if (dialog.ShowDialog() == true)
            InputPathBox.Text = dialog.FileName;
    }

    // ----- Insérer -----
    private void EmbedButton_Click(object sender, RoutedEventArgs e)
    {
        if (!TryGetInput(out var input)) return;
        try
        {
            var service = new WatermarkService(CurrentStrategy());
            var payload = new WatermarkPayload
            {
                Owner = OwnerBox.Text,
                Project = ProjectBox.Text,
                Note = string.IsNullOrWhiteSpace(NoteBox.Text) ? null : NoteBox.Text,
            };
            var passphrase = Passphrase();
            var output = DefaultOut(input);

            service.Embed(input, output, payload, passphrase);

            Status("Watermark inséré.");
            Log($"[OK] Watermark inséré (stratégie : {service.StrategyName}" +
                (passphrase is null ? "" : ", chiffré") + ").");
            Log($"     Sortie : {output}");
            Log($"     Id     : {payload.Id}");
            Log($"     => Tu peux maintenant sélectionner ce fichier .wm pour l'extraire ou le vérifier.");
        }
        catch (Exception ex)
        {
            Fail(ex);
        }
    }

    // ----- Extraire -----
    private void ExtractButton_Click(object sender, RoutedEventArgs e)
    {
        if (!TryGetInput(out var input)) return;
        try
        {
            var service = new WatermarkService(CurrentStrategy());
            var payload = service.Extract(input, Passphrase());
            if (payload is null)
            {
                Status("Aucun watermark trouvé.");
                Log($"[info] Aucun watermark « {service.StrategyName} » dans : {input}");
                return;
            }
            Status("Watermark extrait.");
            Log($"[OK] Watermark extrait (stratégie : {service.StrategyName}) :");
            Log(payload.ToJson());
        }
        catch (Exception ex)
        {
            Fail(ex, "Extraction impossible (mauvaise phrase secrète ou charge corrompue ?)");
        }
    }

    // ----- Intégrité -----
    private void IntegrityButton_Click(object sender, RoutedEventArgs e)
    {
        if (!TryGetInput(out var input)) return;
        try
        {
            _lastManifest = new IntegrityService().Compute(input);
            Status("Empreinte calculée.");
            Log("[OK] Manifeste d'intégrité :");
            Log(_lastManifest.ToJson());
        }
        catch (Exception ex)
        {
            Fail(ex);
        }
    }

    private void SaveManifestButton_Click(object sender, RoutedEventArgs e)
    {
        if (_lastManifest is null)
        {
            Status("Calcule d'abord une empreinte.");
            Log("[info] Aucun manifeste à enregistrer : clique d'abord « Calculer l'empreinte ».");
            return;
        }
        var dialog = new SaveFileDialog
        {
            Title = "Enregistrer le manifeste",
            Filter = "Manifeste JSON (*.manifest.json)|*.manifest.json|JSON (*.json)|*.json",
            FileName = Path.GetFileNameWithoutExtension(_lastManifest.FileName) + ".manifest.json",
        };
        if (dialog.ShowDialog() == true)
        {
            File.WriteAllText(dialog.FileName, _lastManifest.ToJson());
            Status("Manifeste enregistré.");
            Log($"[OK] Manifeste écrit : {dialog.FileName}");
        }
    }


    // ----- Analyse code natif (jalon 1 de la thèse) -----
    private void AnalyzeButton_Click(object sender, RoutedEventArgs e)
    {
        if (!TryGetInput(out var input)) return;
        try
        {
            int? bits = (BitnessCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() == "x86" ? 32 : 64;
            var report = new NativeCodeAnalyzer().Analyze(input, bits);
            Status("Analyse terminée.");
            Log($"[OK] Analyse de : {input}");
            Log($"     Mode                : {(report.Mode == AnalysisMode.PeSections ? "PE (sections exécutables)" : "binaire brut (à plat)")}");
            if (report.IsManaged) Log("     [!] PE .NET managé : code = IL, l'analyse x86 n'est pas significative.");
            Log($"     Architecture        : x{(report.Bitness == 64 ? "64" : "86")} (bitness {report.Bitness})");
            Log($"     Base image          : 0x{report.ImageBase:X}");
            Log($"     Sauts conditionnels : {report.ConditionalBranchCount}");
            Log($"     Dont JE/JZ|JNE/JNZ  : {report.EqualityBranchCount}");
            Log($"     Dont inversibles    : {report.InvertibleBranchCount} (Jcc+JMP, insérables en place)");
            Log($"     Capacité brute      : {report.CapacityBits} bits");
            Log($"     Capacité utilisable : {report.UsableCapacityBits} bits (~{report.UsableCapacityBits / 8} octets)");

            const int limit = 50;
            Log($"     --- {Math.Min(limit, report.ConditionalBranchCount)} premiers sites ---");
            foreach (var site in report.Branches.Take(limit))
                Log("     " + site);
        }
        catch (Exception ex)
        {
            Fail(ex, "Analyse impossible (fichier illisible ou architecture non supportée ?).");
        }
    }


    // ----- Watermark natif par inversion Jcc (jalon 2c) -----
    private void EmbedNativeButton_Click(object sender, RoutedEventArgs e)
    {
        if (!TryGetInput(out var input)) return;
        try
        {
            var payload = ParseHex(HexTagBox.Text);
            int? bits = SelectedBitness();
            var svc = new NativeWatermarkService();
            int capacity = svc.Capacity(input, bits);
            if (payload.Length * 8 > capacity)
            {
                Status("Capacité insuffisante.");
                Log($"[Erreur] Capacité insuffisante : {payload.Length * 8} bits demandés, {capacity} disponibles.");
                return;
            }
            var output = DefaultOut(input);
            var region = svc.EmbedBytes(input, output, payload, bits);
            Status("Watermark natif inséré.");
            Log($"[OK] Watermark natif inséré ({payload.Length} octets) -> {output}");
            Log($"     Cible : {(region.IsPe ? $"PE section {region.SectionName}" : "binaire brut")}"
                + (region.IsManaged ? "  [PE .NET managé : non pertinent]" : ""));
        }
        catch (Exception ex) { Fail(ex); }
    }

    private void ExtractNativeButton_Click(object sender, RoutedEventArgs e)
    {
        if (!TryGetInput(out var input)) return;
        try
        {
            if (!int.TryParse(ExtractBytesBox.Text, out var n) || n <= 0)
            {
                Status("Nombre d'octets invalide.");
                Log("[info] Indique un nombre d'octets valide à extraire.");
                return;
            }
            var data = new NativeWatermarkService().ExtractBytes(input, n, SelectedBitness());
            Status("Extraction native terminée.");
            Log($"[OK] {n} octets extraits (natif) : {Convert.ToHexString(data)}");
        }
        catch (Exception ex) { Fail(ex); }
    }

    private int SelectedBitness()
        => (BitnessCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() == "x86" ? 32 : 64;

    private static byte[] ParseHex(string hex)
    {
        hex = (hex ?? string.Empty).Replace(" ", "").Replace("-", "");
        if (hex.Length % 2 != 0)
            throw new ArgumentException("Chaîne hexadécimale de longueur impaire.");
        return Convert.FromHexString(hex);
    }

    // ----- Aides -----
    private IWatermarkStrategy CurrentStrategy()
    {
        var name = (StrategyCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "resource";
        return name == "attribute"
            ? new AttributeWatermarkStrategy()
            : new ResourceWatermarkStrategy();
    }

    private string? Passphrase()
        => string.IsNullOrEmpty(PassphraseBox.Password) ? null : PassphraseBox.Password;

    private bool TryGetInput(out string input)
    {
        input = InputPathBox.Text?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(input) || !File.Exists(input))
        {
            Status("Sélectionne d'abord un module valide.");
            Log("[info] Aucun fichier valide sélectionné. Utilise « Parcourir… ».");
            return false;
        }
        return true;
    }

    private static string DefaultOut(string input)
    {
        var full = Path.GetFullPath(input);
        var dir = Path.GetDirectoryName(full)!;
        var name = Path.GetFileNameWithoutExtension(full);
        var ext = Path.GetExtension(full);
        return Path.Combine(dir, $"{name}.wm{ext}");
    }

    private void Log(string message)
    {
        OutputBox.AppendText(message + Environment.NewLine);
        OutputBox.ScrollToEnd();
    }

    private void Status(string message) => StatusText.Text = message;

    private void Fail(Exception ex, string? hint = null)
    {
        Status("Erreur.");
        if (hint is not null) Log("[Erreur] " + hint);
        Log("[Erreur] " + ex.Message);
    }
}
