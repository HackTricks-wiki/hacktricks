# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>Analisi dei glifi SVG/font e deoffuscamento dei DRM web (hashing raster + SSIM)

{{#include ../../../banners/hacktricks-training.md}}

Questa pagina documenta tecniche pratiche per recuperare il testo dai lettori web che inviano sequenze di glifi posizionati insieme a definizioni vettoriali dei glifi (tracciati SVG) specifiche per ogni richiesta e randomizzano gli ID dei glifi a ogni richiesta per impedire lo scraping. L’idea centrale è ignorare gli ID numerici dei glifi, validi solo per la singola richiesta, e identificare le forme visive tramite hashing raster, quindi associare le forme ai caratteri usando SSIM e confrontandole con un atlante di riferimento del font. Lo stesso approccio può essere applicabile anche a visualizzatori con protezioni simili.<sup>[[1]](#references)</sup>

Avvertenza: usa queste tecniche solo per fare copie di contenuti di cui sei legittimamente proprietario e nel rispetto delle leggi e dei termini applicabili.

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>Acquisizione (esempio: Kindle Cloud Reader)

Endpoint osservato:<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

Materiale necessario per ogni sessione:<sup>[[1]](#references)</sup>
- Cookie di sessione del browser (normale accesso ad Amazon)
- Token di rendering ottenuto da una chiamata all’API startReading
- Token di sessione ADP aggiuntivo usato dal renderer

Comportamento:<sup>[[1]](#references)</sup>
- Ogni richiesta, se inviata con intestazioni e cookie equivalenti a quelli del browser, restituisce un archivio TAR limitato a 5 pagine.
- Per un libro lungo serviranno molti batch; ogni batch usa una mappatura diversa e casuale degli ID dei glifi.

Contenuti tipici del TAR:<sup>[[1]](#references)</sup>
- page_data_0_4.json — sequenze di testo posizionato, rappresentate come sequenze di ID dei glifi (non Unicode)
- glyphs.json — definizioni dei tracciati SVG per ogni glifo e fontFamily, specifiche per la singola richiesta
- toc.json — indice
- metadata.json — metadati del libro
- location_map.json — mappature delle posizioni logiche→visive

Struttura di esempio di una sequenza di pagina:<sup>[[1]](#references)</sup>
```json
{
  "type": "TextRun",
  "glyphs": [24, 25, 74, 123, 91],
  "rect": {"left": 100, "top": 200, "right": 850, "bottom": 220},
  "fontStyle": "italic",
  "fontWeight": 700,
  "fontSize": 12.5
}
```

Voce di esempio di glyphs.json:<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

Note sui trucchi anti-scraping basati sui tracciati:<sup>[[1]](#references)</sup>
- I tracciati possono includere piccoli spostamenti relativi (ad es., `m3,1 m1,6 m-4,-7`) che confondono molti parser vettoriali e i metodi ingenui di campionamento dei tracciati.
- Usa sempre un motore SVG robusto (ad es. CairoSVG) per renderizzare i percorsi completi riempiti, invece di confrontare comandi o coordinate.

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>Perché la decodifica ingenua non funziona

- Sostituzione dei glifi randomizzata per ogni richiesta: la corrispondenza ID glifo→carattere cambia a ogni batch; gli ID non hanno significato globale.<sup>[[1]](#references)</sup>
- Il confronto diretto delle coordinate SVG è fragile: forme identiche possono avere coordinate numeriche o codifiche dei comandi diverse a ogni richiesta.<sup>[[1]](#references)</sup>
- L’OCR sui glifi isolati dà risultati scarsi (≈50%), confonde la punteggiatura e i glifi simili e ignora le legature.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>Pipeline operativa: normalizzazione e mappatura dei glifi indipendenti dalla richiesta

1) Rasterizzare i glifi SVG di ogni richiesta
- Crea un documento SVG minimo per ogni glifo con il `path` fornito e renderizzalo su una tela di dimensioni fisse (ad es. 512×512) usando CairoSVG o un motore equivalente in grado di gestire sequenze di percorsi complesse.<sup>[[1]](#references)[[2]](#references)</sup>
- Renderizza i glifi in nero pieno su sfondo bianco; evita i tratti per eliminare gli artefatti dipendenti dal motore di rendering e dall’antialiasing.

2) Hash percettivo per identificare i glifi tra richieste diverse
- Calcola un hash percettivo (ad es. pHash tramite `imagehash.phash`) per ogni immagine del glifo.<sup>[[3]](#references)</sup>
- Usa l’hash come ID stabile: la stessa forma visiva in richieste diverse produce lo stesso hash percettivo, neutralizzando gli ID randomizzati.

3) Generazione dell’atlante di riferimento dei font
- Scarica i font TTF/OTF di destinazione (ad es. Bookerly normale/corsivo/grassetto/grassetto corsivo).<sup>[[1]](#references)</sup>
- Genera immagini di riferimento per A–Z, a–z, 0–9, punteggiatura, segni speciali (trattini lunghi e medi, virgolette) e legature esplicite: `ff`, `fi`, `fl`, `ffi`, `ffl`.
- Mantieni atlanti separati per ogni variante del font (normale/corsivo/grassetto/grassetto corsivo).
- Se desideri una resa fedele a livello di singolo glifo per le legature, usa un modellatore di testo adeguato (HarfBuzz); per i casi semplici può bastare la rasterizzazione con Pillow ImageFont, se renderizzi direttamente le stringhe delle legature e il motore di modellazione le risolve.

4) Confronto della somiglianza visiva con SSIM
- Per ogni immagine di glifo sconosciuta, calcola SSIM (Structural Similarity Index) confrontandola con tutte le immagini candidate di tutti gli atlanti delle varianti dei font.<sup>[[4]](#references)</sup>
- Assegna la stringa di caratteri della corrispondenza con il punteggio più alto. SSIM tollera piccole differenze di antialiasing, scala e coordinate meglio dei confronti esatti pixel per pixel.<sup>[[1]](#references)[[4]](#references)</sup>

5) Gestione dei bordi e ricostruzione
- Quando a un glifo corrisponde una legatura (più caratteri), espandila durante la decodifica.<sup>[[1]](#references)</sup>
- Usa i rettangoli delle righe (alto/sinistra/destra/basso) per dedurre le interruzioni di paragrafo (differenze Y), l’allineamento (schemi X), lo stile e le dimensioni.<sup>[[1]](#references)</sup>
- Serializza in HTML/EPUB preservando `fontStyle`, `fontWeight`, `fontSize` e i collegamenti interni.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>Suggerimenti per l’implementazione

- Prima di calcolare hash e SSIM, normalizza tutte le immagini portandole alle stesse dimensioni e convertendole in scala di grigi.
- Memorizza i risultati nella cache in base all’hash percettivo per evitare di ricalcolare SSIM per glifi ripetuti tra diversi batch.
- Usa immagini raster di alta qualità (ad es. 256–512 px) per distinguere meglio; ridimensionali prima del calcolo di SSIM, se necessario, per accelerare l’elaborazione.
- Se usi Pillow per renderizzare candidati TTF, imposta le stesse dimensioni del canvas e centra il glifo; aggiungi margini per evitare di tagliare ascendenti e discendenti.

<details>
<summary>Python: normalizzazione e confronto dei glifi dall’inizio alla fine (hash raster + SSIM)</summary>

```python
# pip install cairosvg pillow imagehash scikit-image uharfbuzz freetype-py
import io, json, tarfile, base64, math
from PIL import Image, ImageOps, ImageDraw, ImageFont
import imagehash
from skimage.metrics import structural_similarity as ssim
import cairosvg

CANVAS = (512, 512)
BGCOLOR = 255  # white
FGCOLOR = 0    # black

# --- SVG -> raster ---
def rasterize_svg_path(path_d: str, canvas=CANVAS) -> Image.Image:
    # Build a minimal SVG document; rely on CAIRO for correct path handling
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="{canvas[0]}" height="{canvas[1]}" viewBox="0 0 2048 2048">
<rect width="100%" height="100%" fill="white"/>
<path d="{path_d}" fill="black" fill-rule="nonzero"/>
</svg>'''
    png_bytes = cairosvg.svg2png(bytestring=svg.encode('utf-8'))
    img = Image.open(io.BytesIO(png_bytes)).convert('L')
    return img

# --- Perceptual hash ---
def phash_img(img: Image.Image) -> str:
    # Normalize to grayscale and fixed size
    img = ImageOps.grayscale(img).resize((128, 128), Image.LANCZOS)
    return str(imagehash.phash(img))

# --- Reference atlas from TTF ---
def render_char(candidate: str, ttf_path: str, canvas=CANVAS, size=420) -> Image.Image:
    # Render centered text on same canvas to approximate glyph shapes
    font = ImageFont.truetype(ttf_path, size=size)
    img = Image.new('L', canvas, color=BGCOLOR)
    draw = ImageDraw.Draw(img)
    w, h = draw.textbbox((0,0), candidate, font=font)[2:]
    dx = (canvas[0]-w)//2
    dy = (canvas[1]-h)//2
    draw.text((dx, dy), candidate, fill=FGCOLOR, font=font)
    return img

# --- Build atlases for variants ---
FONT_VARIANTS = {
    'normal':   '/path/to/Bookerly-Regular.ttf',
    'italic':   '/path/to/Bookerly-Italic.ttf',
    'bold':     '/path/to/Bookerly-Bold.ttf',
    'bolditalic':'/path/to/Bookerly-BoldItalic.ttf',
}
CANDIDATES = [
    *[chr(c) for c in range(0x20, 0x7F)],  # basic ASCII
    '–', '—', '“', '”', '‘', '’', '•',      # common punctuation
    'ff','fi','fl','ffi','ffl'              # ligatures
]

def build_atlases():
    atlases = {}  # variant -> list[(char, img)]
    for variant, ttf in FONT_VARIANTS.items():
        out = []
        for ch in CANDIDATES:
            img = render_char(ch, ttf)
            out.append((ch, img))
        atlases[variant] = out
    return atlases

# --- SSIM match ---

def best_match(img: Image.Image, atlases) -> tuple[str, float, str]:
    # Returns (char, score, variant)
    img_n = ImageOps.grayscale(img).resize((128,128), Image.LANCZOS)
    img_n = ImageOps.autocontrast(img_n)
    best = ('', -1.0, '')
    import numpy as np
    candA = np.array(img_n)
    for variant, entries in atlases.items():
        for ch, ref in entries:
            ref_n = ImageOps.grayscale(ref).resize((128,128), Image.LANCZOS)
            ref_n = ImageOps.autocontrast(ref_n)
            candB = np.array(ref_n)
            score = ssim(candA, candB)
            if score > best[1]:
                best = (ch, score, variant)
    return best

# --- Putting it together for one TAR batch ---

def process_tar(tar_path: str, cache: dict, atlases) -> list[dict]:
    # cache: perceptual-hash -> mapping {char, score, variant}
    out_runs = []
    with tarfile.open(tar_path, 'r:*') as tf:
        glyphs = json.load(tf.extractfile('glyphs.json'))
        # page_data_0_4.json may differ in name; list members to find it
        pd_name = next(m.name for m in tf.getmembers() if m.name.startswith('page_data_'))
        page_data = json.load(tf.extractfile(pd_name))

        # 1. Rasterize + hash all glyphs for this batch
        id2hash = {}
        for gid, meta in glyphs.items():
            img = rasterize_svg_path(meta['path'])
            h = phash_img(img)
            id2hash[int(gid)] = (h, img)

        # 2. Ensure all hashes are resolved to characters in cache
        for h, img in {v[0]: v[1] for v in id2hash.values()}.items():
            if h not in cache:
                ch, score, variant = best_match(img, atlases)
                cache[h] = { 'char': ch, 'score': float(score), 'variant': variant }

        # 3. Decode text runs
        for run in page_data:
            if run.get('type') != 'TextRun':
                continue
            decoded = []
            for gid in run['glyphs']:
                h, _ = id2hash[gid]
                decoded.append(cache[h]['char'])
            run_out = {
                'text': ''.join(decoded),
                'rect': run.get('rect'),
                'fontStyle': run.get('fontStyle'),
                'fontWeight': run.get('fontWeight'),
                'fontSize': run.get('fontSize'),
            }
            out_runs.append(run_out)
    return out_runs

# Usage sketch:
# atlases = build_atlases()
# cache = {}
# for tar in sorted(glob('batches/*.tar')):
#     runs = process_tar(tar, cache, atlases)
#     # accumulate runs for layout reconstruction → EPUB/HTML
```

</details>

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>Euristiche per la ricostruzione del layout/EPUB

Il report originale ha usato la geometria delle sequenze, i campi di stile e i metadati dei link per preservare la formattazione del documento ricostruito.<sup>[[1]](#references)</sup>

- Interruzioni di paragrafo: se la coordinata Y superiore della sequenza successiva supera la linea di base della riga precedente oltre una soglia (relativa alla dimensione del font), inizia un nuovo paragrafo.<sup>[[1]](#references)</sup>
- Allineamento: raggruppa in base a valori X sinistri simili per i paragrafi allineati a sinistra; rileva le righe centrate tramite margini simmetrici e quelle allineate a destra in base ai bordi destri.
- Stile: conserva il corsivo e il grassetto tramite `fontStyle`/`fontWeight`; varia le classi CSS in base agli intervalli di `fontSize` per approssimare la distinzione tra titoli e corpo del testo.
- Link: se le sequenze includono metadati dei link (ad es. `positionId`), genera ancore e href interni.

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>Come contrastare i trucchi anti-scraping basati sui percorsi SVG

- Usa percorsi pieni con `fill-rule: nonzero` e un renderer adeguato (CairoSVG, resvg). Non affidarti alla normalizzazione dei token dei percorsi.<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- Evita il rendering dei tratti; concentrati sulle forme piene per aggirare gli artefatti a linea sottile causati da piccoli spostamenti relativi.
- Mantieni un viewBox stabile per ogni rendering, così che forme identiche vengano rasterizzate in modo coerente tra i batch.

## <span class="translation-source-anchor" id="performance-notes"></span>Note sulle prestazioni

- In pratica, i libri convergono su poche centinaia di glifi unici (ad es. ~361, incluse le legature). Memorizza nella cache i risultati SSIM in base all’hash percettivo.<sup>[[1]](#references)</sup>
- Dopo la fase iniziale di rilevamento, i batch successivi riutilizzano prevalentemente hash già noti; la decodifica diventa limitata dalle operazioni di I/O.
- Il report citato ha rilevato una SSIM media di circa 0,95; segnala per una revisione manuale le corrispondenze con punteggi bassi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>Generalizzazione ad altri visualizzatori

Il flusso di lavoro per Kindle suggerisce che visualizzatori simili possano prestarsi alla stessa normalizzazione quando:<sup>[[1]](#references)</sup>
- restituiscono sequenze di glifi posizionate con ID numerici specifici per ogni richiesta
- forniscono glifi vettoriali per richiesta (percorsi SVG o font subset)
- pagine massime per richiesta

…si possono gestire con la stessa normalizzazione:
- Rasterizzare le forme per richiesta → hash percettivo → ID della forma
- Atlante dei glifi/legature candidati per variante del font
- SSIM (o una metrica percettiva simile) per assegnare i caratteri
- Ricostruire il layout dalle dimensioni e dagli stili dei blocchi di testo

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>Esempio minimo di acquisizione (schema)

Usa gli Strumenti per sviluppatori del browser per acquisire esattamente le intestazioni, i cookie e i token usati dal lettore quando richiede `/renderer/render`. Poi riproducili con uno script o curl.<sup>[[1]](#references)</sup> Esempio schematico:

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

Regola i parametri (ASIN del libro, intervallo di pagine, area visibile) per adattarli alle richieste del lettore. È previsto un limite di 5 pagine per richiesta.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>Risultati ottenibili

- Ridurre oltre 100 alfabeti randomizzati a un unico insieme di glifi tramite hashing percettivo.<sup>[[1]](#references)</sup>
- Nel test citato di 920 pagine, sono stati abbinati 361 glifi unici (100%) con un SSIM medio di 0,9527.<sup>[[1]](#references)</sup>
- Il resoconto citato descrive l’EPUB ricostruito come quasi indistinguibile dall’originale.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Come ho decifrato l’offuscamento del Kindle Web di Amazon perché la loro app faceva schifo (Pixelmelt)](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG – renderer da SVG a PNG](https://cairosvg.org/)
- [3] [imagehash – Hashing percettivo delle immagini (pHash)](https://pypi.org/project/ImageHash/)
- [4] [scikit-image – Indice di similarità strutturale (SSIM)](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 – Proprietà di riempimento](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg – Libreria di rendering SVG](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
