using System.IO;
using System.Windows;
using System.Windows.Controls;
using GuiSoft.Watermark.Core.Integrity;
using GuiSoft.Watermark.Core.Watermarking;
using GuiSoft.Watermark.Core.Watermarking.Strategies;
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
