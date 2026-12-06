# <span class="translation-source-anchor" id="stego-workflow"></span>Flusso di lavoro stego

{{#include ../../banners/hacktricks-training.md}}

La maggior parte dei problemi di steganografia si risolve più rapidamente con un triage sistematico che provando strumenti a caso.

## <span class="translation-source-anchor" id="core-flow"></span>Flusso principale

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>Checklist rapida per la valutazione iniziale

L’obiettivo è rispondere in modo efficiente a due domande:

1. Qual è il contenitore/formato effettivo?
2. Il payload si trova nei metadati, in byte aggiunti, in file incorporati oppure nella steganografia a livello di contenuto?

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) Identificare il contenitore

```bash
file target
ls -lah target
```

Se `file` e l’estensione non corrispondono, esamina la firma invece di fidarti del suffisso. Anche `file` usa euristiche e può essere tratto in inganno da input malformati o poliglotti. Quando opportuno, considera i formati comuni come contenitori (ad esempio, i documenti OOXML sono pacchetti ZIP).<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) Cerca metadati e stringhe evidenti

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

Prova più codifiche:

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) Controlla la presenza di dati aggiunti/file incorporati

```bash
binwalk target
binwalk -e target
```

Se l’estrazione non riesce ma vengono segnalate firme, ritaglia manualmente gli offset con `dd` e riesegui `file` sulla regione ritagliata.

Se il punto di partenza è un’immagine disco anziché un file recuperato, usa prima gli [strumenti forensi di carving e recupero dei file](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md) per recuperare i file candidati; poi prosegui questo flusso di lavoro su ciascun file.

#### <span class="translation-source-anchor" id="4-if-image"></span>4) Se si tratta di un’immagine

- Esamina le anomalie: `magick identify -verbose file`
- Se è PNG/BMP, elenca i bit-plane/LSB: `zsteg -a file.png`
- Convalida la struttura PNG: `pngcheck -v file.png`
- Usa filtri visivi (Stegsolve / StegoVeritas) quando il contenuto potrebbe emergere trasformando canali o piani

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) Se si tratta di audio

- Per prima cosa, esamina lo spettrogramma (Sonic Visualiser)
- Decodifica/esamina i flussi: `ffmpeg -v info -i file -f null -`
- Se l’audio somiglia a una sequenza di toni strutturata, prova la decodifica DTMF

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>Strumenti fondamentali

Questi strumenti individuano i casi più comuni a livello di contenitore: payload di metadati, byte aggiunti e file incorporati camuffati con un’estensione.<sup>[[1]](#references)[[3]](#references)</sup>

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

Repository del progetto: `korczis/foremost`.<sup>[[4]](#references)</sup>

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

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>Contenitori, dati aggiunti e trucchi poliglotti

Molte sfide di steganografia nascondono byte aggiuntivi dopo un file valido o archivi incorporati camuffati con un’estensione.

#### <span class="translation-source-anchor" id="appended-payloads"></span>Payload aggiunti

Molti formati ignorano i byte finali. A un contenitore di immagini o audio si può aggiungere un file ZIP, PDF o uno script.

Controlli rapidi:

```bash
binwalk file
tail -c 200 file | xxd
```

Se conosci un offset, estrai i dati con `dd`:

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>Byte magici

Quando `file` è in difficoltà, cerca i byte magici con `xxd` e confrontali con firme note:

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>ZIP camuffato

Prova `7z` e `unzip` anche se l’estensione non indica un file ZIP:

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>Curiosità simili alla steganografia

Link rapidi per schemi che spesso si trovano vicino alla steganografia (QR ricavati da dati binari, braille e così via).

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>Codici QR da dati binari

Se la lunghezza di un blob è un quadrato perfetto, potrebbe contenere pixel grezzi di un’immagine o di un codice QR.

```python
import math
math.isqrt(2500)  # 50
```

Strumento per convertire dati binari in immagini:

- dCode, strumento per immagini binarie.<sup>[[5]](#references)</sup>

#### Braille

- Traduttore Braille di Branah.<sup>[[6]](#references)</sup>

Per raccolte più ampie di strumenti di steganografia e risorse dedicate a tecniche specifiche, consulta il toolkit stego incluso e l'elenco curato da 0xRick.<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [DominicBreuker/stego-toolkit - Immagine Docker che riunisce gli strumenti di steganografia più diffusi](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston et al. — Convenzioni di packaging aperto ECMA-376](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — Immagine binaria](https://www.dcode.fr/binary-image)
- [6] [Branah — Traduttore Braille](https://www.branah.com/braille-translator)
- [7] [0xRick - Risorse sulla steganografia](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
