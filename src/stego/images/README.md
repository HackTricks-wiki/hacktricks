# <span class="translation-source-anchor" id="image-steganography"></span>Steganografia delle immagini

{{#include ../../banners/hacktricks-training.md}}

La maggior parte degli stego delle immagini nei CTF rientra in una di queste categorie:

- LSB/piani di bit (PNG/BMP)
- Payload nei metadati o nei commenti
- Anomalie nei chunk PNG / riparazione di file corrotti
- Strumenti per il dominio DCT JPEG (OutGuess, ecc.)
- Basati sui fotogrammi (GIF/APNG)

## <span class="translation-source-anchor" id="quick-triage"></span>Triage rapida

Dai priorità agli indizi a livello di contenitore prima di un’analisi approfondita del contenuto. Consulta il [flusso di lavoro generale per la steganografia](../workflow/) per identificare ed estrarre i file prima di eseguire test specifici per le immagini.

- Convalida il file e ispezionane la struttura: `file`, `magick identify -verbose`, validatori di formato (ad es. `pngcheck`).
- Estrai i metadati e le stringhe visibili: `exiftool -a -u -g1`, `strings`.
- Controlla la presenza di contenuti incorporati o aggiunti in coda: `binwalk` e ispeziona la fine del file (`tail | xxd`).
- Scegli il percorso in base al contenitore:
  - PNG/BMP: piani di bit/LSB e anomalie a livello di chunk.
  - JPEG: metadati e strumenti per il dominio DCT (famiglie simili a OutGuess/F5).
  - GIF/APNG: estrazione dei fotogrammi, confronto tra fotogrammi, trucchi con le palette.

## <span class="translation-source-anchor" id="bit-planes--lsb"></span>Piani di bit / LSB

### <span class="translation-source-anchor" id="technique"></span>Tecnica

PNG/BMP sono popolari nei CTF perché memorizzano i pixel in modo da facilitare la **manipolazione a livello di bit** . Il meccanismo classico per nascondere ed estrarre dati è il seguente:

- Ogni canale di un pixel (R/G/B/A) contiene più bit.
- Il **bit meno significativo** (LSB) di ciascun canale modifica pochissimo l’immagine.
- Gli attaccanti nascondono i dati nei bit meno significativi, a volte usando un passo, una permutazione o una scelta specifica del canale.

Cosa aspettarsi nelle challenge:

- Il payload si trova in un solo canale (ad es. LSB di `R`).
- Il payload si trova nel canale alpha.
- Il payload viene compresso/codificato dopo l'estrazione.
- Il messaggio è distribuito tra i piani oppure nascosto tramite XOR tra i piani.

Altre famiglie che potresti incontrare (a seconda dell'implementazione):

- **LSB matching** (non si inverte semplicemente il bit, ma si applicano modifiche di +/-1 per ottenere il bit desiderato)
- **Nascondimento basato su palette/indici** (PNG/GIF indicizzati: il payload è nei valori degli indici di colore, non nei valori RGB grezzi)
- **Payload solo nel canale alpha** (completamente invisibile nella visualizzazione RGB)

### <span class="translation-source-anchor" id="indexed-color-palette-indices"></span>Indici della palette di colori indicizzata

Un PNG o GIF indicizzato memorizza un **indice** della palette per ogni pixel, non una terna RGB. Due indici possono corrispondere allo stesso colore visibile, quindi la conversione in RGB prima dell'analisi può cancellare la distinzione nascosta. Esamina le voci duplicate o quasi duplicate della palette, quindi crea una maschera binaria dei pixel che usano ciascun indice sospetto. Questo metodo ha permesso di rivelare testo nascosto e modifiche ai codici QR in recenti challenge GIF.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>

Per un PNG indicizzato a fotogramma singolo (o il **primo fotogramma** di una GIF), mantieni la modalità `P` di Pillow e imposta `target` su un indice interessante segnalato dallo script. Quando scegli gli indici, controlla la trasparenza (`tRNS` o l'indice di trasparenza GIF) oltre ai valori RGB.<sup>[[3]](#references)[[5]](#references)</sup>

```python
from PIL import Image
im = Image.open("suspect.png")
assert im.mode == "P", "requires indexed pixels; do not convert to RGB"
used = sorted(set(im.getdata()))
palette = im.getpalette()
for i in used:
    same = [j for j in used if j != i and palette[3*i:3*i+3] == palette[3*j:3*j+3]]
    if same:
        print(i, "shares RGB with", same)
target = 1  # replace with an index to isolate
mask = bytes(255 if i == target else 0 for i in im.getdata())
Image.frombytes("L", im.size, mask).save("index-mask.png")
```

Per le GIF animate, esamina separatamente i fotogrammi. Pillow normalmente converte i fotogrammi successivi in RGB/RGBA durante la composizione; `GifImagePlugin.LOADING_STRATEGY = GifImagePlugin.LoadingStrategy.RGB_AFTER_DIFFERENT_PALETTE_ONLY` mantiene la modalità `P` solo se la palette non cambia. Se un fotogramma ha una palette locale o è già stato composto, esamina i dati originali del fotogramma indicizzato invece di trattare i pixel convertiti in RGB come indici.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="tooling"></span>Strumenti

#### zsteg

`zsteg` elenca molti schemi di estrazione LSB/piano di bit per PNG/BMP:

```bash
zsteg -a file.png
```

Repository: https://github.com/zed-0xff/zsteg

#### StegoVeritas / Stegsolve

- `stegoVeritas`: esegue una serie di trasformazioni (metadati, trasformazioni dell'immagine, ricerca esaustiva delle varianti LSB).
- `stegsolve`: filtri visivi manuali (isolamento dei canali, ispezione dei piani, XOR, ecc.).

Download di Stegsolve: https://github.com/eugenekolo/sec-tools/tree/master/stego/stegsolve/stegsolve

#### <span class="translation-source-anchor" id="fft-based-visibility-tricks"></span>Tecniche di visualizzazione basate su FFT

La FFT non è un’estrazione LSB; si usa quando il contenuto è nascosto intenzionalmente nello spazio delle frequenze o in schemi sottili.

- Demo EPFL: http://bigwww.epfl.ch/demo/ip/demos/FFT/
- Fourifier: https://www.ejectamenta.com/Fourifier-fullscreen/
- FFTStegPic: https://github.com/0xcomposure/FFTStegPic

Strumenti di analisi preliminare basati sul Web, spesso usati nei CTF:

- Aperi’Solve: https://aperisolve.com/
- StegOnline: https://stegonline.georgeom.net/

## <span class="translation-source-anchor" id="png-internals-chunks-corruption-and-hidden-data"></span>Struttura interna dei PNG: chunk, corruzione e dati nascosti

### <span class="translation-source-anchor" id="technique-1"></span>Tecnica

Il PNG è un formato suddiviso in chunk. In molte sfide il payload è memorizzato a livello di contenitore/chunk, anziché nei valori dei pixel:

- **Byte aggiuntivi dopo `IEND`** (molti visualizzatori ignorano i byte finali)
- **Chunk ausiliari non standard** che contengono payload; vedi [Procedura per esplorare i chunk PNG ed estrarre i dati](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/png-tricks.md#extract-ancillary-chunk-payloads).
- **Intestazioni corrotte** che nascondono le dimensioni o bloccano i parser finché non vengono corrette

Posizioni dei chunk da esaminare con particolare attenzione:

- `tEXt` / `iTXt` / `zTXt` (metadati testuali, talvolta compressi)
- `iCCP` (profilo ICC) e altri chunk ausiliari usati come vettore
- `eXIf` (dati EXIF nei PNG)

### <span class="translation-source-anchor" id="png-scanline-filter-bytes-as-a-carrier"></span>Byte di filtro delle linee di scansione PNG usati come vettore

Prima di ogni linea di scansione, il PNG memorizza un byte con il tipo di filtro (0–4) nel flusso `IDAT` decompresso. Questi byte non sono valori dei pixel; i pixel RGB decodificati non conservano le scelte originali dei filtri, che possono cambiare durante la ricodifica. Un codificatore può variare legittimamente i filtri, ma schemi intenzionali possono codificare un breve messaggio; in una recente sfida i valori di filtro da 1 a 4 sono stati usati come simboli a due bit. Esamina il **file originale** e concatena tutti i dati `IDAT` prima di decomprimerli. Nel caso seguente, non interlacciato e a 8 bit RGB/RGBA, lo stride è pari alla larghezza moltiplicata per il numero di canali; le immagini Adam7 richiedono larghezze delle linee di scansione specifiche per ogni passaggio.<sup>[[3]](#references)[[7]](#references)</sup>

<details>
<summary>Elencare i byte di filtro delle linee di scansione PNG senza ricodificare</summary>

```python
from pathlib import Path
import struct, sys, zlib
b = Path(sys.argv[1]).read_bytes()
assert b[:8] == b"\x89PNG\r\n\x1a\n"
w, h, depth, color, comp, method, interlace = struct.unpack(">IIBBBBB", b[16:29])
assert (depth, color, comp, method, interlace) in ((8, 2, 0, 0, 0), (8, 6, 0, 0, 0))
stride = w * (3 if color == 2 else 4)
off, parts = 8, []
while off + 12 <= len(b):
    n = int.from_bytes(b[off:off+4], "big")
    kind = b[off+4:off+8]
    assert off + n + 12 <= len(b)
    if kind == b"IDAT":
        parts.append(b[off+8:off+8+n])
    off += n + 12
    if kind == b"IEND":
        break
raw = zlib.decompress(b"".join(parts))
assert len(raw) == h * (stride + 1)
filters = raw[::stride+1]
assert all(f <= 4 for f in filters)
print(filters.hex(" "))
```

</details>

Eseguilo con `python3 filters.py suspect.png`. Verifica se la sequenza dei filtri, anziché i pixel decodificati, segue una mappatura plausibile dei simboli. La scelta della mappatura dipende dalla sfida; la sola variazione non prova la presenza di steganografia.<sup>[[3]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="triage-commands"></span>Comandi di triage

```bash
magick identify -verbose file.png
pngcheck -v file.png
```

Cosa cercare:

- Combinazioni insolite di larghezza/altezza/profondità di bit/tipo di colore
- Errori CRC/dei chunk (di solito pngcheck indica l'offset esatto)
- Avvisi sulla presenza di dati aggiuntivi dopo `IEND`

Se ti serve un'analisi più approfondita dei chunk:

```bash
pngcheck -vp file.png
exiftool -a -u -g1 file.png
```

Riferimenti utili:

- Specifiche PNG (struttura, chunk): https://www.w3.org/TR/PNG/
- Trucchi sui formati di file (casi particolari di PNG/JPEG/GIF): https://github.com/corkami/docs

## <span class="translation-source-anchor" id="jpeg-metadata-dct-domain-tools-and-ela-limitations"></span>JPEG: metadati, strumenti per il dominio DCT e limiti dell'ELA

### <span class="translation-source-anchor" id="technique-2"></span>Tecnica

JPEG non è memorizzato come pixel grezzi: è compresso nel dominio DCT. Per questo gli strumenti di steganografia per JPEG sono diversi da quelli per LSB in PNG:

- I payload di metadati/commenti sono a livello di file (facili da individuare e rapidi da esaminare)
- Gli strumenti di steganografia nel dominio DCT incorporano bit nei coefficienti di frequenza

In pratica, considera JPEG come:

- Un contenitore di segmenti di metadati (facili da individuare e rapidi da esaminare)
- Un dominio di segnali compressi (coefficienti DCT) in cui operano strumenti di steganografia specializzati

### <span class="translation-source-anchor" id="quick-checks"></span>Controlli rapidi

```bash
exiftool file.jpg
strings -n 6 file.jpg | head
binwalk file.jpg
```

Posizioni con alta probabilità di rilevamento:

- Metadati EXIF/XMP/IPTC
- Segmento di commento JPEG (`COM`)
- Segmenti applicativi (`APP1` per EXIF, `APPn` per dati dei produttori)

### <span class="translation-source-anchor" id="common-tools"></span>Strumenti comuni

- OutGuess: https://github.com/resurrecting-open-source-projects/outguess
- OpenStego: https://www.openstego.com/

Se hai a che fare specificamente con payload di steghide nei JPEG, valuta di usare `stegseek` (più veloce nel brute force rispetto agli script precedenti):

- [https://github.com/RickdeJager/stegseek](https://github.com/RickdeJager/stegseek)

### <span class="translation-source-anchor" id="error-level-analysis"></span>Analisi del livello di errore

L’ELA evidenzia diversi artefatti di ricompressione; può indicare le aree che sono state modificate, ma non è di per sé un rilevatore di steganografia:

- [https://29a.ch/sandbox/2012/imageerrorlevelanalysis/](https://29a.ch/sandbox/2012/imageerrorlevelanalysis/)

## <span class="translation-source-anchor" id="animated-images"></span>Immagini animate

### <span class="translation-source-anchor" id="technique-3"></span>Tecnica

Per le immagini animate, supponi che il messaggio sia:

- In un singolo fotogramma (facile), oppure
- Distribuito su più fotogrammi (l’ordine è importante), oppure
- Visibile solo confrontando fotogrammi consecutivi

### <span class="translation-source-anchor" id="extract-frames"></span>Estrai i fotogrammi

```bash
ffmpeg -i anim.gif frame_%04d.png
```

Poi tratta i fotogrammi come normali PNG: `zsteg`, `pngcheck`, isolamento dei canali.

Strumenti alternativi:

- `gifsicle --explode anim.gif` (estrazione rapida dei fotogrammi)
- `imagemagick`/`magick` per le trasformazioni dei singoli fotogrammi

Il confronto tra fotogrammi è spesso decisivo:

```bash
magick frame_0001.png frame_0002.png -compose difference -composite diff.png
```

### <span class="translation-source-anchor" id="apng-pixel-count-encoding"></span>Codifica tramite conteggio dei pixel APNG

- Rileva i contenitori APNG: `exiftool -a -G1 file.png | grep -i animation` oppure `file`.
- Estrai i fotogrammi senza modificarne la temporizzazione: `ffmpeg -i file.png -vsync 0 frames/frame_%03d.png`.
- Recupera i payload codificati come conteggi di pixel per fotogramma:

```python
from PIL import Image
import glob
out = []
for f in sorted(glob.glob('frames/frame_*.png')):
    counts = Image.open(f).getcolors()
    target = dict(counts).get((255, 0, 255, 255))  # adjust the target color
    out.append(target or 0)
print(bytes(out).decode('latin1'))
```

Le challenge animate possono codificare ogni byte come il conteggio di un colore specifico in ciascun fotogramma; concatenando i conteggi si ricostruisce il messaggio.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="password-protected-embedding"></span>Incorporamento protetto da password

Se sospetti un incorporamento protetto da passphrase anziché una manipolazione a livello di pixel, di solito questa è la strada più veloce.

### steghide

Supporta `JPEG, BMP, WAV, AU` e può incorporare/estrarre payload crittografati.

```bash
steghide info file
steghide extract -sf file --passphrase 'password'
```

Repository: https://github.com/StefanoDeVuono/steghide

### StegCracker

```bash
stegcracker file.jpg wordlist.txt
```

Repository: https://github.com/Paradoxis/StegCracker

### stegpy

Supporta PNG/BMP/GIF/WebP/WAV.

Repository: https://github.com/dhsdshdhk/stegpy





## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Flagvent 2025 (Medio) — pink, Santa’s Wishlist, Christmas Metadata, Captured Noise](https://0xdf.gitlab.io/flagvent2025/medium)
- [2] [Resoconto di HackVent 2024 — Twisted Colors](https://www.bigigloo.de/download/Write-Up_HackVent_2024.pdf)
- [3] [Specifiche Portable Network Graphics (PNG), terza edizione](https://www.w3.org/TR/png-3/)
- [4] [XESXOR — In profondità c'è qualcosa nell'acqua](https://www.xesxor.com/writeups/custom-other-deep-down-there-s-something-in-the-water)
- [5] [Formati di file immagine di Pillow — GIF](https://pillow.readthedocs.io/en/stable/handbook/image-file-formats.html)
- [6] [Specifiche GIF89a](https://giflib.sourceforge.net/gifstandard/GIF89a.html)
- [7] [Protocollo Afterimage — resoconto CTF](https://github.com/Team-Cyfer-Trace/Crest-CTF-2.0-Writeup-by-Cyfer-Trace/blob/main/stegno/Afterimage-Protocol/writeup.md)
{{#include ../../banners/hacktricks-training.md}}
