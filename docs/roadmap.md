# Feuille de route (alignée sur la thèse)

L'outil actuel fournit une **base de référence (baseline)** fonctionnelle. Les
étapes suivantes correspondent aux trois résultats scientifiques de la thèse.

## Résultat 1 — ЦВЗ furtif par substitution de sauts conditionnels (JE/JZ, JNE/JNZ)
Méthode cœur de la thèse (voir `methode-jcc.md`), sur exécutables natifs x86/x64.
- [x] **Analyseur** `NativeCodeAnalyzer` : recense les sauts conditionnels et la
      capacité d'insertion (bibliothèque Iced). CLI : `wmtool analyze`.
- [ ] Traversée récursive du flot de contrôle (recensement exact).
- [x] **Codec** `JccWatermarkCodec` : insertion/extraction des bits par inversion de
      paire Jcc+JMP, en place (taille et sémantique préservées), testé.
- [x] **Application fichier** `NativeWatermarkService` : insertion/extraction sur
      .exe/.dll (section .text) et .bin, réécriture en place. CLI : `embed-native`,
      `extract-native`.
- [ ] Banc de mesure : taux de survie après recompilation / optimisation.
- [ ] Banc de mesure : taux de survie après recompilation / optimisation.

> Relie le papier déjà publié : *« Оценка робастности методов цифровой стеганографии
> в исполнимых файлах при компиляции и оптимизации »* (Кибербезопасность 2026).

## Résultat 2 — ЦВЗ résistant aux attaques d'obfuscation
- [ ] `IlSteganographyStrategy` : encodage dans le flux d'instructions IL (choix
      d'instructions équivalentes, ordre des membres).
- [ ] Jeu d'attaques : renommage, contrôle de flux, chiffrement de chaînes, fusion.
- [ ] Métrique de robustesse comparée aux stratégies baseline.

## Résultat 3 — Modèle de centre de certification d'entreprise (УЦК)
- [ ] Format de certificat liant {module, watermark, empreinte, signature УЦК}.
- [ ] Service/CLI de certification et de révocation.
- [ ] Chaîne de confiance : clé УЦК → signature des manifestes.

## Transverse
- [ ] Support des exécutables natifs (PE) en complément des assemblies .NET.
- [ ] Rapport automatique de robustesse (CSV/graphiques) exploitable pour les articles.
- [ ] Interface graphique Gui&Soft (optionnelle) par-dessus la bibliothèque Core.
