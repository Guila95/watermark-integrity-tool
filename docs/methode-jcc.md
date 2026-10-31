# Méthode : watermark par substitution de sauts conditionnels (JE/JZ, JNE/JNZ)

## Principe

Sur x86/x64, `JE` et `JZ` sont **la même instruction** (opcodes `74` / `0F 84`) ;
`JNE` et `JNZ` également (`75` / `0F 85`). Changer seulement le *mnémonique* ne
modifie donc aucun octet — ce n'est pas un canal d'information.

Le canal exploitable est l'**inversion de condition avec permutation des cibles** :

```
Forme A (canonique)        Forme B (inversée, sémantiquement identique)
    JE   L_vrai                JNE  L_faux
    ...  (chemin faux)         JMP  L_vrai
                               L_faux:
                               ...
```

Les deux formes se comportent exactement pareil, mais leurs octets diffèrent.
À chaque branchement conditionnel « inversible », on choisit la forme :

- forme canonique  → bit **0**
- forme inversée   → bit **1**

La suite des bits lus sur l'ensemble des sites, dans l'ordre des adresses,
constitue le **watermark** (ЦВЗ) caché dans le flot d'instructions.

## Pourquoi c'est pertinent pour la thèse

- **Furtivité** : aucune donnée ajoutée, aucun octet « étranger » ; le code reste
  un code valide et fonctionnel.
- **Robustesse** : question centrale de la thèse — ces bits survivent-ils à une
  recompilation / à un optimiseur qui normalise les branchements ? C'est ce que
  mesure le banc de robustesse (jalon 3), dans la lignée de l'article déjà publié.

## Étapes d'implémentation

1. **Analyse (fait)** — `NativeCodeAnalyzer` : désassemble le `.text`, recense les
   sauts conditionnels, calcule la capacité (1 bit par site). CLI : `wmtool analyze`.
2. **Insertion / extraction** — `JccWatermarkStrategy` : encode/décode les bits en
   choisissant la forme de chaque branchement (réécriture via Iced).
3. **Robustesse** — insérer → recompiler/optimiser → ré-extraire → taux de survie.

## Limites connues (étape 1)

Le balayage est *linéaire* : des données mêlées au code peuvent produire des
instructions invalides (ignorées). Une **traversée récursive du flot de contrôle**
(suivre les cibles de saut depuis le point d'entrée) donnera un recensement exact —
ce sera une amélioration du jalon 1.
