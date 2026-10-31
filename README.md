# Outil d'intégrité & watermark (ЦВЗ)

Outil de **marquage numérique (цифровой водяной знак, ЦВЗ)** et de **vérification
d'intégrité** des modules logiciels .NET. Prototype de recherche développé dans le
cadre de la thèse de doctorat (SPbGUT, chaire ЗСС) sur la **lutte contre les
possibilités non déclarées (недекларированные возможности)** dans les modules
logiciels, et base technique pour **Gui&Soft**.

> Projet en C# / .NET, pensé pour Visual Studio 2026.

## Ce que fait l'outil

1. **Watermark (ЦВЗ)** — insère un identifiant d'origine, vérifiable et optionnellement
   chiffré, dans un assembly .NET (`.dll` / `.exe` managé), puis le ré-extrait pour
   prouver l'origine légitime du module.
2. **Intégrité** — calcule une empreinte cryptographique (SHA-256 + MVID du module),
   la **signe** avec une clé RSA, et détecte toute modification ultérieure du module
   (preuve de non-altération).

Ces deux briques correspondent au couple *preuve d'origine* + *preuve d'intégrité*
nécessaire à un modèle de **centre de certification d'entreprise (УЦК)** pour le
contrôle des modules.

## Structure de la solution

```
WatermarkTool.sln
├── src/
│   ├── GuiSoft.Watermark.Core/   Bibliothèque : intégrité, crypto, watermark
│   └── GuiSoft.Watermark.Cli/    Outil en ligne de commande  (wmtool)
├── samples/
│   └── SampleTarget/             Assembly cible de démonstration
├── tests/
│   └── GuiSoft.Watermark.Tests/  Tests xUnit (roundtrip, chiffrement, intégrité)
└── docs/                         Architecture, usage, feuille de route
```

## Démarrage rapide (Visual Studio 2026)

1. Ouvrir `WatermarkTool.sln`.
2. Restaurer les paquets NuGet (automatique) — dépendance principale : **Mono.Cecil**.
3. Générer la solution (`Ctrl+Maj+B`).
4. Lancer les tests : **Test → Exécuter tous les tests**.

## Démarrage rapide (ligne de commande)

```bash
# Compiler l'exemple pour obtenir une cible
dotnet build samples/SampleTarget/SampleTarget.csproj -c Debug

# Insérer un watermark
dotnet run --project src/GuiSoft.Watermark.Cli -- embed \
  --in samples/SampleTarget/bin/Debug/net8.0/SampleTarget.dll \
  --owner "Gui&Soft" --project "Demo" --note "v1"

# Ré-extraire
dotnet run --project src/GuiSoft.Watermark.Cli -- extract \
  --in samples/SampleTarget/bin/Debug/net8.0/SampleTarget.wm.dll
```

Voir [`docs/usage.md`](docs/usage.md) pour toutes les commandes, et
[`docs/architecture.md`](docs/architecture.md) pour la conception.

## Version de .NET

Ciblé sur `net8.0` (défini dans `Directory.Build.props`). Pour changer de version
(ex. `net9.0`, `net10.0`), modifier la seule ligne `<TargetFramework>` de ce fichier.

## Avertissement

Prototype de recherche. Le marquage par ressource/attribut est une **référence de
base (baseline)** : il est volontairement simple et détectable. Les stratégies
réellement **robustes à l'obfuscation et à l'optimisation** sont l'objet des travaux
de thèse (voir [`docs/roadmap.md`](docs/roadmap.md)).

---
© Gui&Soft — Guilavogui Michel (Michel Gauss)
