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
            Title = "Choisir un fichier",
            Filter = "Exécutables et binaires (*.exe;*.dll;*.bin)|*.exe;*.dll;*.bin|Tous les fichiers (*.*)|*.*",
        };
        if (dialog.ShowDialog() == true)
            InputPathBox.Text = dialog.FileName;
    }

    // ----- Watermark .NET -----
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
        }
        catch (Exception ex) { Fail(ex); }
    }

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
        catch (Exception ex) { Fail(ex); }
    }

    private void SaveManifestButton_Click(object sender, RoutedEventArgs e)
    {
        if (_lastManifest is null)
        {
            ShowWarning("Aucun manifeste à enregistrer.\n\nClique d'abord « Calculer l'empreinte ».",
                        "Rien à enregistrer");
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

    // ----- Analyse code natif -----
    private void AnalyzeButton_Click(object sender, RoutedEventArgs e)
    {
        if (!TryGetInput(out var input)) return;
        try
        {
            int? bits = SelectedBitness();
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

    // ----- Watermark natif par inversion Jcc -----
    private void EmbedNativeButton_Click(object sender, RoutedEventArgs e)
    {
        if (!TryGetInput(out var input)) return;

        // 1) Valider le tag hexadécimal
        if (!TryParseHex(HexTagBox.Text, out var payload, out var hexError))
        {
            ShowWarning(
                $"Le tag hexadécimal est invalide : {hexError}.\n\n" +
                "Utilise uniquement les chiffres 0-9 et les lettres A-F, en nombre PAIR de " +
                "caractères (2 caractères = 1 octet).\n\nExemple valide : 47554953",
                "Tag invalide");
            return;
        }
        if (payload.Length == 0)
        {
            ShowWarning("Le tag est vide : saisis au moins 2 caractères hexadécimaux (ex. 47554953).",
                        "Tag vide");
            return;
        }

        try
        {
            int? bits = SelectedBitness();
            var svc = new NativeWatermarkService();

            // 2) Vérifier la capacité AVANT d'écrire
            int capacity = svc.Capacity(input, bits);
            if (payload.Length * 8 > capacity)
            {
                ShowWarning(
                    "Ce tag ne peut PAS être inséré dans ce fichier : il est trop grand.\n\n" +
                    $"• Taille du tag        : {payload.Length} octets ({payload.Length * 8} bits)\n" +
                    $"• Capacité du fichier  : {capacity / 8} octets ({capacity} bits)\n\n" +
                    "Solution : choisis un tag plus court, ou un fichier qui a plus de capacité " +
                    "(clique « Analyser (capacité) » pour la connaître).",
                    "Capacité insuffisante");
                return;
            }

            var output = DefaultOut(input);
            var region = svc.EmbedBytes(input, output, payload, bits);

            Status("Watermark natif inséré.");
            Log($"[OK] Watermark natif inséré ({payload.Length} octets) -> {output}");
            Log($"     Cible : {(region.IsPe ? $"PE section {region.SectionName}" : "binaire brut")}"
                + (region.IsManaged ? "  [PE .NET managé : non pertinent]" : ""));

            MessageBox.Show(
                $"Watermark inséré avec succès.\n\nFichier créé :\n{output}\n\n" +
                $"Pour vérifier : sélectionne ce fichier, mets « Octets » = {payload.Length}, " +
                "puis clique « Extraire (natif) ».",
                "Succès", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
            Fail(ex);
        }
    }

    private void ExtractNativeButton_Click(object sender, RoutedEventArgs e)
    {
        if (!TryGetInput(out var input)) return;

        if (!int.TryParse(ExtractBytesBox.Text, out var n) || n <= 0)
        {
            ShowWarning(
                "Le nombre d'octets est invalide.\n\n" +
                "Saisis un entier positif, ÉGAL à la longueur du tag inséré.\n\n" +
                "Exemple : pour le tag 47554953 (4 octets), mets 4.",
                "Nombre d'octets invalide");
            return;
        }

        try
        {
            var data = new NativeWatermarkService().ExtractBytes(input, n, SelectedBitness());
            var hex = Convert.ToHexString(data);
            Status("Extraction native terminée.");
            Log($"[OK] {n} octets extraits (natif) : {hex}");

            MessageBox.Show($"Watermark extrait :\n\n{hex}", "Extraction",
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            ShowError(ex.Message);
            Fail(ex);
        }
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

    private int SelectedBitness()
        => (BitnessCombo.SelectedItem as ComboBoxItem)?.Content?.ToString() == "x86" ? 32 : 64;

    private bool TryGetInput(out string input)
    {
        input = InputPathBox.Text?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(input) || !File.Exists(input))
        {
            ShowWarning("Aucun fichier valide sélectionné.\n\nUtilise « Parcourir… » pour choisir un fichier existant.",
                        "Fichier manquant");
            Status("Sélectionne d'abord un fichier valide.");
            return false;
        }
        return true;
    }

    private static bool TryParseHex(string? input, out byte[] bytes, out string error)
    {
        bytes = Array.Empty<byte>();
        error = string.Empty;
        var hex = (input ?? string.Empty).Replace(" ", "").Replace("-", "");
        if (hex.Length % 2 != 0)
        {
            error = "nombre de caractères impair";
            return false;
        }
        try
        {
            bytes = Convert.FromHexString(hex);
            return true;
        }
        catch (FormatException)
        {
            error = "caractère non hexadécimal (seuls 0-9 et A-F sont permis)";
            return false;
        }
    }

    private static string DefaultOut(string input)
    {
        var full = Path.GetFullPath(input);
        var dir = Path.GetDirectoryName(full)!;
        var name = Path.GetFileNameWithoutExtension(full);
        var ext = Path.GetExtension(full);
        return Path.Combine(dir, $"{name}.wm{ext}");
    }

    private static void ShowWarning(string message, string title)
        => MessageBox.Show(message, title, MessageBoxButton.OK, MessageBoxImage.Warning);

    private static void ShowError(string message, string title = "Erreur")
        => MessageBox.Show(message, title, MessageBoxButton.OK, MessageBoxImage.Error);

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
