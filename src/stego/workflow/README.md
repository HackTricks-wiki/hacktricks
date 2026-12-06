# <span class="translation-source-anchor" id="stego-workflow"></span>Stego-werkvloei

{{#include ../../banners/hacktricks-training.md}}

Die meeste stego-probleme word vinniger opgelos deur sistematiese triage as deur lukraak gereedskap te probeer.

## <span class="translation-source-anchor" id="core-flow"></span>Kernvloei

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>Vinnige kontrolelys vir aanvanklike beoordeling

Die doel is om twee vrae doeltreffend te beantwoord:

1. Wat is die werklike houer/formaat?
2. Is die loonvrag in metadata, aangehegte grepe, ingebedde lêers of inhoudvlak-stego?

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) Identifiseer die houer

```bash
file target
ls -lah target
```

As `file` en die lêeruitbreiding nie ooreenstem nie, ondersoek die handtekening eerder as om die agtervoegsel te vertrou. `file` is ook heuristies en kan deur misvormde of poliglot-invoer verwar word. Behandel algemene formate waar gepas as houers (byvoorbeeld, OOXML-dokumente is ZIP-pakkette).<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) Soek metadata en ooglopende stringe

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

Probeer verskeie enkoderings:

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) Kyk vir aangehegte data / ingebedde lêers

```bash
binwalk target
binwalk -e target
```

As onttrekking misluk maar handtekeninge gerapporteer word, kerf die afsetpunte handmatig met `dd` uit en voer `file` weer op die uitgesnyde gebied uit.

As die beginpunt ’n skyfbeeld eerder as ’n herstelde lêer is, gebruik eers die [forensiese lêerkerf- en herstelnutsgoed](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md) om kandidaat-lêers te herstel; gaan dan voort met hierdie werkvloei vir elke lêer.

#### <span class="translation-source-anchor" id="4-if-image"></span>4) As dit ’n beeld is

- Inspekteer afwykings: `magick identify -verbose file`
- As dit PNG/BMP is, lys bitvlakke/LSB: `zsteg -a file.png`
- Valideer die PNG-struktuur: `pngcheck -v file.png`
- Gebruik visuele filters (Stegsolve / StegoVeritas) wanneer inhoud deur kanaal-/vlaktransformasies onthul kan word

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) As dit oudio is

- Begin met ’n spektrogram (Sonic Visualiser)
- Dekodeer/inspekteer strome: `ffmpeg -v info -i file -f null -`
- As die oudio soos gestruktureerde tone klink, toets DTMF-dekodering

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>Basiese gereedskap

Dit vang algemene gevalle op houervlak vas: metadata-vragte, aangehegte grepe en ingebedde lêers wat deur hul uitbreiding vermom word.<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

Bewaarplek: https://github.com/ReFirmLabs/binwalk

#### Foremost

```bash
foremost -i file
```

Projekbewaarplek: `korczis/foremost`.<sup>[[4]](#references)</sup>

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

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>Houers, aangehegte data en truuks met poliglotte

Baie steganografie-uitdagings behels ekstra grepe ná ’n geldige lêer, of ingebedde argiewe wat deur hul uitbreiding vermom word.

#### <span class="translation-source-anchor" id="appended-payloads"></span>Aangehegte vragte

Baie formate ignoreer agteraanstaande grepe. ’n ZIP/PDF/skriplêer kan aan ’n beeld-/klankhouer geheg word.

Vinnige kontroles:

```bash
binwalk file
tail -c 200 file | xxd
```

As jy ’n afset ken, haal data daaruit met `dd`:

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>Magiese grepe

Wanneer `file` deurmekaar raak, soek met `xxd` na magiese grepe en vergelyk dit met bekende handtekeninge:

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>Vermomde zip-lêer

Probeer `7z` en `unzip`, selfs al dui die uitbreiding nie op zip nie:

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>Ongewone dinge naby stego

Vinnige skakels na patrone wat gereeld saam met stego voorkom (QR uit binêre data, braille, ens.).

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>QR-kodes uit binêre data

As ’n blob se lengte ’n volmaakte vierkant is, kan dit rou pixels vir ’n beeld/QR-kode wees.

```python
import math
math.isqrt(2500)  # 50
```

Hulpmiddel om binêre data na ’n beeld om te skakel:

- dCode-binêrebeeldhulpmiddel.<sup>[[5]](#references)</sup>

#### Braille

- Branah-Braillevertaler.<sup>[[6]](#references)</sup>

Vir breër versamelings steganografiehulpmiddels en hulpbronne wat op spesifieke tegnieke fokus, sien die saamgestelde stego-gereedskapstel en 0xRick se saamgestelde lys.<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [DominicBreuker/stego-toolkit - Docker-beeld met die gewildste steganografiehulpmiddels saamgebundel](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston et al. — ECMA-376-oopverpakkingskonvensies](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — Binêre beeld](https://www.dcode.fr/binary-image)
- [6] [Branah — Braille-vertaler](https://www.branah.com/braille-translator)
- [7] [0xRick - Steganografie-hulpbronne](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
