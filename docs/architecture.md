# Architecture

## Vue d'ensemble

L'outil sépare clairement trois responsabilités, pour que les travaux de thèse
puissent faire évoluer chaque partie indépendamment.

```
          WatermarkPayload            IntegrityManifest
                 │                            │
   (sérialisation + chiffrement)     (SHA-256 + MVID + signature)
                 │                            │
          WatermarkService             IntegrityService
                 │
        IWatermarkStrategy  ← point d'extension clé
          ├── ResourceWatermarkStrategy   (ressource embarquée)
          └── AttributeWatermarkStrategy  (attribut AssemblyMetadata)
                 │
              Mono.Cecil  (lecture/écriture de l'assembly .NET)
```

## Projet `GuiSoft.Watermark.Core`

### `Watermarking/`
- **`WatermarkPayload`** — charge utile : identifiant, propriétaire, projet, date,
  note, métadonnées libres. Sérialisée en JSON/UTF-8.
- **`IWatermarkStrategy`** — contrat d'insertion/extraction. **C'est ici que se
  branchent les futures méthodes de ЦВЗ** (métadonnées cachées, réordonnancement,
  stéganographie dans le flux d'instructions IL, etc.).
- **`WatermarkService`** — orchestration : sérialise la charge utile, la chiffre
  éventuellement, délègue la localisation à la stratégie, écrit le module.

#### Stratégies fournies (baseline)
- **`ResourceWatermarkStrategy`** (défaut) — ressource embarquée privée `__guisoft.wm`.
  Fiable, mais visible dans les métadonnées.
- **`AttributeWatermarkStrategy`** — attribut `[AssemblyMetadata("GuiSoftWatermark", …)]`.
  Lisible par réflexion standard ; utile comme point de comparaison de robustesse.

### `Crypto/`
- **`PayloadProtector`** — AES-256-GCM, clé dérivée par PBKDF2-SHA256 (100 000
  itérations). Format : `salt | nonce | tag | ciphertext`. GCM garantit à la fois la
  confidentialité et l'authenticité (une charge utile modifiée est rejetée).

### `Integrity/`
- **`IntegrityManifest`** — empreinte SHA-256 (hex), taille, MVID du module,
  horodatage, et signature RSA optionnelle.
- **`IntegrityService`** — calcul, vérification, signature (RSA-SHA256-PKCS#1) et
  vérification de signature.

## Projet `GuiSoft.Watermark.Cli` (`wmtool`)
Façade en ligne de commande : `embed`, `extract`, `integrity`, `verify`, `keygen`.
Analyse d'arguments minimaliste, sans dépendance externe, pour rester lisible.

## Choix techniques
- **Mono.Cecil** : lecture/écriture bas niveau des assemblies .NET sans les charger
  dans le runtime — indispensable pour manipuler métadonnées, ressources et IL.
- **Lecture `InMemory`** : le module source n'est pas verrouillé, ce qui permet de
  réécrire vers un autre fichier (ou le même) sans conflit.
- **Séparation charge utile / localisation** : la cryptographie et la sémantique du
  watermark ne dépendent pas de l'endroit où il est caché — essentiel pour comparer
  objectivement les stratégies dans les mesures de robustesse.
