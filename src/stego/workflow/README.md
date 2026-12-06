# Stego-Workflow

{{#include ../../banners/hacktricks-training.md}}

Die meisten Stego-Aufgaben lassen sich durch systematische Eingrenzung schneller lösen als durch das Ausprobieren zufälliger Tools.

## <span class="translation-source-anchor" id="core-flow"></span>Grundlegender Ablauf

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>Checkliste zur schnellen Ersteinschätzung

Ziel ist es, zwei Fragen effizient zu beantworten:

1. Was ist der tatsächliche Container bzw. das tatsächliche Format?
2. Befindet sich die Nutzlast in Metadaten, angehängten Bytes, eingebetteten Dateien oder in steganografischen Inhalten?

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) Container identifizieren

```bash
file target
ls -lah target
```

Wenn `file` und die Dateiendung nicht übereinstimmen, untersuche die Signatur, statt der Endung zu vertrauen. `file` arbeitet ebenfalls mit Heuristiken und kann durch fehlerhafte oder polyglotte Eingaben getäuscht werden. Behandle gängige Formate bei Bedarf als Container (OOXML-Dokumente sind beispielsweise ZIP-Pakete).<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) Nach Metadaten und offensichtlichen Zeichenfolgen suchen

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

Probiere mehrere Kodierungen aus:

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) Nach angehängten Daten und eingebetteten Dateien suchen

```bash
binwalk target
binwalk -e target
```

Wenn die Extraktion fehlschlägt, aber Signaturen gemeldet werden, extrahiere die Daten manuell anhand der Offsets mit `dd` und führe `file` erneut auf dem extrahierten Bereich aus.

Wenn die Ausgangsdatei ein Datenträgerabbild und keine wiederhergestellte Datei ist, verwende zunächst die [forensischen Tools zur Dateisignatur-basierten Extraktion und Wiederherstellung](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md), um mögliche Dateien wiederherzustellen; fahre dann für jede Datei mit diesem Workflow fort.

#### <span class="translation-source-anchor" id="4-if-image"></span>4) Bei Bildern

- Anomalien untersuchen: `magick identify -verbose file`
- Bei PNG/BMP die Bit-Ebenen und LSBs auflisten: `zsteg -a file.png`
- PNG-Struktur überprüfen: `pngcheck -v file.png`
- Visuelle Filter (Stegsolve / StegoVeritas) verwenden, wenn sich Inhalte möglicherweise durch Transformationen von Kanälen oder Ebenen sichtbar machen lassen

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) Bei Audiodateien

- Zuerst das Spektrogramm untersuchen (Sonic Visualiser)
- Streams dekodieren/untersuchen: `ffmpeg -v info -i file -f null -`
- Wenn das Audio wie strukturierte Töne klingt, DTMF-Dekodierung ausprobieren

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>Grundlegende Werkzeuge

Diese decken häufige Fälle auf Containerebene ab: Metadaten-Payloads, angehängte Bytes und eingebettete Dateien, die durch ihre Dateiendung getarnt werden.<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

Repository: https://github.com/ReFirmLabs/binwalk

#### Foremost

```bash
foremost -i file
```

Projekt-Repository: `korczis/foremost`.<sup>[[4]](#references)</sup>

#### Exiftool / Exiv2

```bash
exiftool file
exiv2 file
```

#### <span class="translation-source-anchor" id="file--strings"></span>Datei / Zeichenfolgen

```bash
file file
strings -n 6 file
```

#### cmp

```bash
cmp original.jpg stego.jpg -b -l
```

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>Container, angehängte Daten und Polyglott-Tricks

Bei vielen Steganografie-Herausforderungen handelt es sich um zusätzliche Bytes nach einer gültigen Datei oder um eingebettete Archive, die durch ihre Dateiendung getarnt werden.

#### <span class="translation-source-anchor" id="appended-payloads"></span>Angehängte Payloads

Viele Formate ignorieren nachgestellte Bytes. An einen Bild-/Audio-Container kann eine ZIP-Datei, PDF-Datei oder ein Skript angehängt werden.

Schnellprüfungen:

```bash
binwalk file
tail -c 200 file | xxd
```

Wenn du den Offset kennst, kannst du die Daten mit `dd` extrahieren:

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### Magic Bytes

Wenn `file` überfordert ist, suche mit `xxd` nach Magic Bytes und vergleiche sie mit bekannten Signaturen:

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>Als ZIP getarnt

Versuche es mit `7z` und `unzip`, auch wenn die Dateiendung nicht auf ZIP hindeutet:

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>Stego-nahe Auffälligkeiten

Schnellzugriffe auf Muster, die häufig im Umfeld von Stego auftauchen (QR-Codes aus Binärdaten, Braille usw.).

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>QR-Codes aus Binärdaten

Wenn die Länge eines Datenblocks eine perfekte Quadratzahl ist, könnte es sich um rohe Pixel für ein Bild oder einen QR-Code handeln.

```python
import math
math.isqrt(2500)  # 50
```

Hilfsprogramm zur Umwandlung von Binärdaten in Bilder:

- dCode-Helfer für Binärbilder.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="braille"></span>Blindenschrift

- Braille-Übersetzer von Branah.<sup>[[6]](#references)</sup>

Eine größere Sammlung von Steganografie-Tools und ressourcenspezifischen Informationen zu einzelnen Techniken finden Sie im gebündelten Stego-Toolkit und in der kuratierten Liste von 0xRick.<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [DominicBreuker/stego-toolkit – Docker-Image mit den beliebtesten Steganografie-Tools in einem Paket](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston et al. — Offene Paketierungskonventionen gemäß ECMA-376](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — Binärbild](https://www.dcode.fr/binary-image)
- [6] [Branah — Braille-Übersetzer](https://www.branah.com/braille-translator)
- [7] [0xRick – Ressourcen zur Steganografie](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
