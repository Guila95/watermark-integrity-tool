# Outil d'intégrité & watermark (ЦВЗ)

Outil qui **cache une signature invisible (watermark) dans un programme** et qui
**vérifie qu'un fichier n'a pas été modifié**. Développé en C# / .NET dans le cadre
d'une thèse de doctorat (SPbGUT) sur la lutte contre les modules logiciels
**non déclarés**, et comme base technique pour **Gui&Soft**.

---

## 1. À quoi ça sert, en une phrase ?

Imagine que tu écris ton nom à l'encre invisible à l'intérieur d'un logiciel : il
fonctionne toujours exactement pareil, mais tu peux **prouver plus tard qu'il vient
bien de toi**. C'est un **watermark** (цифровой водяной знак, ЦВЗ). L'outil sait
aussi calculer une **empreinte** d'un fichier pour détecter **toute modification**.

## 2. Les trois fonctions

| Fonction | Ce que ça fait |
|---|---|
| **Watermark natif** | Cache un identifiant dans le **code machine** d'un `.exe`/`.dll`/`.bin`, en inversant des sauts conditionnels (JE/JZ ↔ JNE/JNZ). Invisible, ne change ni la taille ni le comportement. |
| **Watermark .NET** | Cache un identifiant (chiffrable) dans un assembly .NET (`.dll`/`.exe` managé). |
| **Intégrité** | Calcule une empreinte SHA-256 (+ signature) pour prouver qu'un fichier n'a pas été altéré. |

## 3. Comment l'installer et le compiler

**Il te faut :** Windows + Visual Studio 2026 (ou le SDK .NET 8+).

1. Télécharge / clone le projet.
2. Ouvre **`WatermarkTool.sln`** dans Visual Studio.
3. Laisse les paquets NuGet se restaurer (dépendances : **Mono.Cecil**, **Iced**).
4. Menu **Générer → Générer la solution** (`Ctrl+Maj+B`).

> En ligne de commande : `dotnet build` à la racine du projet.

## 4. Prise en main en 5 minutes (le plus simple)

### a) Fabrique une cible de test
Le watermark natif s'applique à un **exécutable natif** (C/C++). Le plus simple :
dans Visual Studio, **Fichier → Nouveau → Application console (C++)**, génère-la, et
récupère le `.exe` dans `x64\Debug\`.
⚠️ **N'utilise pas un logiciel installé / signé** (ex. un installeur téléchargé) :
le modifier casse sa signature et peut alerter l'antivirus.

### b) Version avec fenêtre (WPF)
1. Projet de démarrage = **GuiSoft.Watermark.Wpf**, lance avec **F5**.
2. **Parcourir…** → ton `.exe`.
3. **Analyser (capacité)** → tu vois combien de bits tu peux cacher.
4. **Tag (hex)** = `47554953`, clique **Insérer (natif)** → crée `ton.wm.exe`.
5. Sélectionne `ton.wm.exe`, **Octets = 4**, **Extraire (natif)** → doit réafficher `47554953`.
6. Lance `ton.wm.exe` : il marche comme avant → le watermark est **invisible**.

### c) Version ligne de commande (`wmtool`)
```bash
# Voir la capacité
wmtool analyze --in ton.exe

# Cacher le watermark "GUIS" (47554953 en hexadécimal)
wmtool embed-native --in ton.exe --hex 47554953 --out ton.wm.exe

# Le relire (doit afficher 47554953)
wmtool extract-native --in ton.wm.exe --bytes 4
```

## 5. Comprendre les mots (FAQ)

- **Hexadécimal (hex)** : une façon d'écrire des octets. **2 caractères hex = 1 octet = 8 bits**.
  Exemple : `47554953` = 4 octets = 32 bits, et en texte ça dit « GUIS ».
- **Tag (hex)** : le watermark que tu caches (ton identifiant, en hex).
- **Octets** (à l'extraction) : combien d'octets relire. **Doit être égal** à la
  longueur du tag inséré (4 octets ici).
- **Capacité** : combien de bits tu peux cacher dans ce fichier précis. Si ton tag
  dépasse la capacité, l'outil refuse (message clair).
- **Paire inversible (Jcc+JMP)** : l'emplacement exact où l'on peut cacher 1 bit.
  C'est pour ça que la « capacité utilisable » est plus petite que le nombre total
  de sauts conditionnels.

## 6. Comment vérifier que ça a marché

Deux preuves :
1. **Extraction** : relis le watermark → tu retrouves exactement ce que tu as mis.
2. **Exécution** : lance le fichier marqué → il fonctionne comme l'original.

Si les deux sont vraies, le watermark est **présent et invisible**.

## 7. Toutes les commandes `wmtool`

| Commande | Rôle |
|---|---|
| `analyze` | Analyse un `.exe`/`.dll`/`.bin` : sauts conditionnels, capacité |
| `embed-native` | Cache un watermark (hex) dans le code natif |
| `extract-native` | Relit N octets du watermark natif |
| `embed` / `extract` | Watermark dans un assembly .NET |
| `integrity` / `verify` | Empreinte d'intégrité et vérification |
| `keygen` | Génère une paire de clés RSA (pour signer) |

Aide détaillée : lance `wmtool` sans argument, ou voir [`docs/usage.md`](docs/usage.md).

## 8. Structure du projet

```
WatermarkTool.sln
├── src/
│   ├── GuiSoft.Watermark.Core/   Moteur : intégrité, crypto, watermark .NET & natif
│   ├── GuiSoft.Watermark.Cli/    Outil ligne de commande (wmtool)
│   └── GuiSoft.Watermark.Wpf/    Application avec fenêtre (Windows)
├── samples/SampleTarget/         Exemple .NET
├── tests/                        Tests automatiques (xUnit)
└── docs/                         Architecture, usage, méthode, feuille de route
```

## 9. Contexte scientifique

La méthode native (inversion de sauts conditionnels JE/JZ, JNE/JNZ) est le cœur de
la thèse : un watermark **furtif** et la question de sa **robustesse** face à la
recompilation / l'obfuscation. Détails : [`docs/methode-jcc.md`](docs/methode-jcc.md)
et [`docs/roadmap.md`](docs/roadmap.md).

## 10. Avertissements

- Prototype de recherche.
- **Ne marque que tes propres binaires** (modifier un fichier signé casse sa
  signature ; un `.dll` .NET managé n'a pas de vrai code x86 à marquer).
- Analyse par balayage linéaire : amélioration prévue = traversée récursive du flot
  de contrôle (recensement exact).

---
© Gui&Soft — Guilavogui Michel (Michel Gauss)
