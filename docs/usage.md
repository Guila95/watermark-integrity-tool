# Guide d'utilisation — `wmtool`

Toutes les commandes s'exécutent soit via `dotnet run --project src/GuiSoft.Watermark.Cli -- <commande>`,
soit directement avec l'exécutable compilé `wmtool`.

## `embed` — insérer un watermark
```
wmtool embed --in <module.dll> [--out <sortie.dll>] \
             [--owner "Gui&Soft"] [--project "Nom"] [--note "texte"] \
             [--id <identifiant>] [--strategy resource|attribute] \
             [--passphrase "secret"]
```
- Sans `--out`, la sortie est `<nom>.wm.<ext>` à côté de l'entrée.
- Avec `--passphrase`, la charge utile est chiffrée (AES-GCM).

## `extract` — lire un watermark
```
wmtool extract --in <module.dll> [--strategy resource|attribute] [--passphrase "secret"]
```
- Code de sortie `0` si trouvé, `2` si absent.
- Une mauvaise phrase secrète provoque une erreur (charge utile authentifiée).

## `integrity` — calculer l'empreinte
```
wmtool integrity --in <module.dll> [--out manifest.json] [--key cle.private.pem]
```
- Produit un manifeste (SHA-256 + MVID). Avec `--key`, il est signé (RSA).

## `verify` — vérifier un module
```
wmtool verify --in <module.dll> --manifest <manifest.json> [--key cle.public.pem]
```
- Vérifie l'empreinte ; avec `--key`, vérifie aussi la signature.
- Code de sortie `0` si tout est valide, `3` en cas d'altération.

## `keygen` — générer une paire de clés RSA
```
wmtool keygen [--out prefixe] [--bits 3072]
```
- Produit `prefixe.private.pem` (à garder secrète) et `prefixe.public.pem`.

## Scénario complet
```bash
wmtool keygen --out macle
wmtool embed     --in SampleTarget.dll --owner "Gui&Soft" --project "Demo" --passphrase "p@ss"
wmtool integrity --in SampleTarget.wm.dll --key macle.private.pem --out demo.manifest.json
wmtool verify    --in SampleTarget.wm.dll --manifest demo.manifest.json --key macle.public.pem
wmtool extract   --in SampleTarget.wm.dll --passphrase "p@ss"
```
