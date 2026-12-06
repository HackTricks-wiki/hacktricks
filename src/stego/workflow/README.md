# <span class="translation-source-anchor" id="stego-workflow"></span>Flux de travail en stéganographie

{{#include ../../banners/hacktricks-training.md}}

La plupart des problèmes de stéganographie se résolvent plus rapidement avec un triage méthodique qu’en essayant des outils au hasard.

## <span class="translation-source-anchor" id="core-flow"></span>Déroulement général

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>Liste de vérification rapide

L’objectif est de répondre efficacement à deux questions :

1. Quel est le véritable conteneur ou format ?
2. La charge utile se trouve-t-elle dans les métadonnées, des octets ajoutés, des fichiers intégrés ou de la stéganographie au niveau du contenu ?

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) Identifier le conteneur

```bash
file target
ls -lah target
```

Si `file` et l’extension ne concordent pas, examinez la signature plutôt que de vous fier au suffixe. `file` repose également sur des heuristiques et peut être induit en erreur par des données mal formées ou polyglottes. Lorsque cela s’y prête, considérez les formats courants comme des conteneurs (par exemple, les documents OOXML sont des archives ZIP).<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) Rechercher les métadonnées et les chaînes évidentes

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

Essayez plusieurs encodages :

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) Rechercher des données ajoutées / des fichiers intégrés

```bash
binwalk target
binwalk -e target
```

Si l’extraction échoue, mais que des signatures sont signalées, découpez manuellement les offsets avec `dd`, puis relancez `file` sur la région extraite.

Si vous partez d’une image disque plutôt que d’un fichier récupéré, utilisez d’abord les [outils d’extraction et de récupération de fichiers en criminalistique numérique](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md) pour récupérer les fichiers candidats ; poursuivez ensuite ce flux de travail sur chaque fichier.

#### <span class="translation-source-anchor" id="4-if-image"></span>4) S’il s’agit d’une image

- Examinez les anomalies : `magick identify -verbose file`
- S’il s’agit d’un PNG/BMP, énumérez les plans de bits/LSB : `zsteg -a file.png`
- Validez la structure du PNG : `pngcheck -v file.png`
- Utilisez des filtres visuels (Stegsolve / StegoVeritas) lorsque le contenu peut être révélé par des transformations de canaux ou de plans

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) S’il s’agit d’un fichier audio

- Commencez par le spectrogramme (Sonic Visualiser)
- Décodez/inspectez les flux : `ffmpeg -v info -i file -f null -`
- Si l’audio ressemble à des tonalités structurées, essayez le décodage DTMF

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>Outils indispensables

Ces outils détectent les cas fréquents au niveau des conteneurs : charges utiles de métadonnées, octets ajoutés et fichiers intégrés dissimulés par leur extension.<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

Dépôt : https://github.com/ReFirmLabs/binwalk

#### Foremost

```bash
foremost -i file
```

Dépôt du projet : `korczis/foremost`.<sup>[[4]](#references)</sup>

#### Exiftool / Exiv2

```bash
exiftool file
exiv2 file
```

#### file / strings

```bash
file file
strings -n 6 file
```

#### cmp

```bash
cmp original.jpg stego.jpg -b -l
```

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>Conteneurs, données ajoutées et astuces polyglottes

De nombreux défis de stéganographie reposent sur des octets supplémentaires après un fichier valide ou sur des archives intégrées dissimulées par leur extension.

#### <span class="translation-source-anchor" id="appended-payloads"></span>Charges utiles ajoutées

De nombreux formats ignorent les octets de fin. Un ZIP/PDF/script peut être ajouté à un conteneur image/audio.

Vérifications rapides :

```bash
binwalk file
tail -c 200 file | xxd
```

Si vous connaissez le décalage, extrayez les données avec `dd` :

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>Octets magiques

Lorsque `file` ne parvient pas à identifier le fichier, recherchez des octets magiques avec `xxd` et comparez-les aux signatures connues :

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>ZIP déguisé

Essayez `7z` et `unzip`, même si l’extension n’indique pas qu’il s’agit d’un ZIP :

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>Curiosités proches de la stéganographie

Liens rapides vers des motifs qui apparaissent régulièrement à côté de la stéganographie (QR à partir de données binaires, braille, etc.).

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>Codes QR à partir de données binaires

Si la longueur d’un bloc de données est un carré parfait, il peut s’agir de pixels bruts pour une image/un code QR.

```python
import math
math.isqrt(2500)  # 50
```

Outil de conversion de données binaires en image :

- Outil dCode pour les images binaires.<sup>[[5]](#references)</sup>

#### Braille

- Traducteur Braille de Branah.<sup>[[6]](#references)</sup>

Pour consulter des collections plus vastes d’utilitaires de stéganographie et des ressources consacrées à des techniques spécifiques, voir le kit d’outils de stéganographie fourni et la liste sélectionnée par 0xRick.<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [DominicBreuker/stego-toolkit - Image Docker regroupant les outils de stéganographie les plus populaires](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston et al. — Conventions de packaging ouvert ECMA-376](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — Image binaire](https://www.dcode.fr/binary-image)
- [6] [Branah — Traducteur Braille](https://www.branah.com/braille-translator)
- [7] [0xRick - Ressources sur la stéganographie](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
