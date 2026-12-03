# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>SVG-/Font-Glyphenanalyse und Web-DRM-Deobfuskierung (Raster-Hashing + SSIM)

{{#include ../../../banners/hacktricks-training.md}}

Diese Seite dokumentiert praktische Techniken, um Text aus Web-Readern wiederherzustellen, die positionierte Glyphenläufe zusammen mit anfragebezogenen Vektorglyphendefinitionen (SVG-Pfaden) ausliefern und Glyphen-IDs bei jeder Anfrage neu vergeben, um Scraping zu verhindern. Die Grundidee besteht darin, anfragebezogene numerische Glyphen-IDs zu ignorieren und stattdessen die visuellen Formen per Raster-Hashing zu identifizieren. Anschließend werden die Formen mithilfe von SSIM mit einem Referenz-Fontatlas abgeglichen und den Zeichen zugeordnet. Derselbe Ansatz lässt sich möglicherweise auf Viewer mit ähnlichen Schutzmechanismen übertragen.<sup>[[1]](#references)</sup>

Warnung: Verwenden Sie diese Techniken nur, um Inhalte zu sichern, die Ihnen rechtmäßig gehören, und halten Sie dabei die geltenden Gesetze und Nutzungsbedingungen ein.

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>Abruf (Beispiel: Kindle Cloud Reader)

Beobachteter Endpunkt:<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

Pro Sitzung benötigte Materialien:<sup>[[1]](#references)</sup>
- Browser-Sitzungscookies (normale Amazon-Anmeldung)
- Rendering-Token aus einem startReading-API-Aufruf
- Zusätzliches ADP-Sitzungstoken, das vom Renderer verwendet wird

Verhalten:<sup>[[1]](#references)</sup>
- Jede Anfrage liefert, mit browseräquivalenten Headern und Cookies gesendet, ein TAR-Archiv mit höchstens 5 Seiten zurück.
- Für ein längeres Buch benötigen Sie viele Stapel; bei jedem Stapel wird eine andere, randomisierte Zuordnung der Glyphen-IDs verwendet.

Typischer TAR-Inhalt:<sup>[[1]](#references)</sup>
- page_data_0_4.json — positionierte Textläufe als Folgen von Glyphen-IDs (nicht Unicode)
- glyphs.json — anfragebezogene SVG-Pfaddefinitionen für jede Glyphe und fontFamily
- toc.json — Inhaltsverzeichnis
- metadata.json — Buchmetadaten
- location_map.json — Zuordnungen logischer zu visuellen Positionen

Beispielstruktur eines Seitenlaufs:<sup>[[1]](#references)</sup>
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

Beispieleintrag in glyphs.json:<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

Hinweise zu Anti-Scraping-Tricks mit Pfaden:<sup>[[1]](#references)</sup>
- Pfade können winzige relative Verschiebungen enthalten (z. B. `m3,1 m1,6 m-4,-7`), die viele Vektorparser und naive Pfadabtastungen durcheinanderbringen.
- Gerenderte vollständige Pfade immer mit einer robusten SVG-Engine (z. B. CairoSVG) darstellen, statt Befehle oder Koordinaten zu vergleichen.

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>Warum naives Dekodieren scheitert

- Pro Anfrage zufällige Glyphensubstitution: Die Zuordnung Glyphen-ID→Zeichen ändert sich bei jedem Durchlauf; IDs sind global bedeutungslos.<sup>[[1]](#references)</sup>
- Der direkte Vergleich von SVG-Koordinaten ist unzuverlässig: Identische Formen können sich je nach Anfrage in numerischen Koordinaten oder Befehlsdarstellung unterscheiden.<sup>[[1]](#references)</sup>
- OCR auf isolierten Glyphen liefert schlechte Ergebnisse (≈50 %), verwechselt Satzzeichen und ähnlich aussehende Glyphen und ignoriert Ligaturen.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>Funktionsfähige Pipeline: anfrageunabhängige Glyphennormalisierung und Zuordnung

1) SVG-Glyphen pro Anfrage rastern
- Ein minimales SVG-Dokument pro Glyphe mit dem bereitgestellten `path` erstellen und mit CairoSVG oder einer gleichwertigen Engine, die auch schwierige Pfadsequenzen verarbeitet, auf einer festen Zeichenfläche (z. B. 512×512) rendern.<sup>[[1]](#references)[[2]](#references)</sup>
- Gefüllt in Schwarz auf Weiß rendern; Konturen vermeiden, um Artefakte zu eliminieren, die vom Renderer oder Antialiasing abhängen.

2) Wahrnehmungsbasiertes Hashing zur anfrageübergreifenden Identifikation
- Für jedes Glyphenbild einen Wahrnehmungs-Hash berechnen (z. B. pHash mit `imagehash.phash`).<sup>[[3]](#references)</sup>
- Den Hash als stabile ID verwenden: Dieselbe visuelle Form ergibt über verschiedene Anfragen hinweg denselben Wahrnehmungs-Hash und macht so zufällige IDs wirkungslos.

3) Referenz-Font-Atlas erstellen
- Die benötigten TTF-/OTF-Schriftarten herunterladen (z. B. Bookerly normal/kursiv/fett/fett-kursiv).<sup>[[1]](#references)</sup>
- Kandidaten für A–Z, a–z, 0–9, Satzzeichen, Sonderzeichen (Geviert- und Halbgeviertstriche, Anführungszeichen) sowie explizite Ligaturen rendern: `ff`, `fi`, `fl`, `ffi`, `ffl`.
- Für jede Schriftvariante (normal/kursiv/fett/fett-kursiv) einen eigenen Atlas führen.
- Für glyphengenaue Wiedergabe von Ligaturen einen geeigneten Text-Shaper (HarfBuzz) verwenden; einfaches Rasterisieren mit Pillow ImageFont kann ausreichen, wenn die Ligaturen direkt als Zeichenfolgen gerendert werden und die Shaping-Engine sie korrekt auflöst.

4) Visuelle Ähnlichkeit mit SSIM abgleichen
- Für jedes unbekannte Glyphenbild den SSIM-Wert (Structural Similarity Index) mit allen Kandidatenbildern in sämtlichen Schriftvarianten-Atlanten berechnen.<sup>[[4]](#references)</sup>
- Die Zeichenfolge des Treffers mit dem höchsten Wert zuweisen. SSIM gleicht kleine Unterschiede bei Antialiasing, Skalierung und Koordinaten besser aus als pixelgenaue Vergleiche.<sup>[[1]](#references)[[4]](#references)</sup>

5) Umgang mit Rändern und Rekonstruktion
- Wenn eine Glyphe einer Ligatur (mehrere Zeichen) entspricht, diese beim Dekodieren erweitern.<sup>[[1]](#references)</sup>
- Anhand der Rechtecke der Textläufe (oben/links/rechts/unten) Absatzumbrüche (Y-Abstände), Ausrichtung (X-Muster), Stil und Schriftgrößen ermitteln.<sup>[[1]](#references)</sup>
- In HTML/EPUB serialisieren und dabei `fontStyle`, `fontWeight`, `fontSize` sowie interne Links beibehalten.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>Implementierungstipps

- Normalisieren Sie alle Bilder vor dem Hashing und SSIM auf dieselbe Größe und in Graustufen.
- Zwischenspeichern nach perceptuellem Hash vermeidet, dass SSIM für wiederkehrende Glyphen in verschiedenen Batches erneut berechnet werden muss.
- Verwenden Sie für eine bessere Unterscheidbarkeit eine hochwertige Rastergröße (z. B. 256–512 px); skalieren Sie die Bilder vor SSIM bei Bedarf herunter, um die Verarbeitung zu beschleunigen.
- Wenn Sie Pillow zum Rendern von TTF-Kandidaten verwenden, legen Sie dieselbe Leinwandgröße fest und zentrieren Sie die Glyphe; fügen Sie Ränder hinzu, damit Ober- und Unterlängen nicht abgeschnitten werden.

<details>
<summary>Python: durchgängige Normalisierung und Zuordnung von Glyphen (Raster-Hash + SSIM)</summary>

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

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>Heuristiken zur Layout-/EPUB-Rekonstruktion

Der Quellbericht nutzte Geometrie der Textläufe, Formatierungsfelder und Linkmetadaten, um die Formatierung des rekonstruierten Dokuments beizubehalten.<sup>[[1]](#references)</sup>

- Absatzumbrüche: Wenn die obere Y-Koordinate des nächsten Textlaufs die Grundlinie der vorherigen Zeile um einen Schwellenwert überschreitet (relativ zur Schriftgröße), beginnen Sie einen neuen Absatz.<sup>[[1]](#references)</sup>
- Ausrichtung: Gruppieren Sie linksbündige Absätze anhand ähnlicher linker X-Koordinaten; erkennen Sie zentrierte Zeilen an symmetrischen Rändern und rechtsbündige Zeilen an ihren rechten Kanten.
- Formatierung: Behalten Sie Kursiv- und Fettschrift über `fontStyle`/`fontWeight` bei; variieren Sie CSS-Klassen anhand von `fontSize`-Größenstufen, um Überschriften und Fließtext nachzubilden.
- Links: Wenn Textläufe Linkmetadaten enthalten (z. B. `positionId`), erzeugen Sie Anker und interne hrefs.

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>Umgehung von Anti-Scraping-Tricks mit SVG-Pfaden

- Verwenden Sie gefüllte Pfade mit `fill-rule: nonzero` und einen geeigneten Renderer (CairoSVG, resvg). Verlassen Sie sich nicht auf die Normalisierung von Pfad-Tokens.<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- Vermeiden Sie das Rendern von Konturen; verwenden Sie ausschließlich gefüllte Flächen, um haarfeine Artefakte durch minimale relative Verschiebungen zu umgehen.
- Behalten Sie pro Rendering ein stabiles viewBox bei, damit identische Formen über verschiedene Batches hinweg konsistent gerastert werden.

## <span class="translation-source-anchor" id="performance-notes"></span>Leistungshinweise

- In der Praxis beschränkt sich die Zahl der eindeutigen Glyphen in Büchern auf einige Hundert (z. B. etwa 361 einschließlich Ligaturen). Zwischenspeichern Sie SSIM-Ergebnisse anhand des perceptuellen Hashs.<sup>[[1]](#references)</sup>
- Nach der ersten Erkennung werden in zukünftigen Batches überwiegend bekannte Hashes wiederverwendet; das Dekodieren wird zum I/O-Engpass.
- Der zitierte Bericht stellte einen durchschnittlichen SSIM-Wert von etwa 0,95 fest; markieren Sie Übereinstimmungen mit niedrigen Werten zur manuellen Prüfung.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>Verallgemeinerung auf andere Viewer

Der Kindle-Workflow legt nahe, dass sich ähnliche Viewer mit derselben Normalisierung verarbeiten lassen, wenn sie:<sup>[[1]](#references)</sup>
- positionierte Glyphen-Textläufe mit anfragebezogenen numerischen IDs zurückgeben
- pro Anfrage Vektorglyphen (SVG-Pfade oder Teilzeichensätze) bereitstellen
- Seiten pro Anfrage begrenzen

…lässt sich mit derselben Normalisierung verarbeiten:
- Formen pro Anfrage rasterisieren → Wahrnehmungshash → Form-ID
- Atlas möglicher Glyphen/Ligaturen pro Schriftvariante
- SSIM (oder eine ähnliche Wahrnehmungsmetrik) zur Zuordnung von Zeichen
- Layout anhand von Rechtecken und Stilen der Textläufe rekonstruieren

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>Minimales Beispiel zur Beschaffung (Skizze)

Verwende die Entwicklertools deines Browsers, um die exakten Header, Cookies und Tokens zu erfassen, die der Reader bei Anfragen an `/renderer/render` verwendet. Repliziere diese anschließend mit einem Skript oder curl.<sup>[[1]](#references)</sup> Beispielhafter Ablauf:

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

Passe die Parameter (Buch-ASIN, Seitenbereich, Ansichtsfenster) an die Anfragen des Readers an. Rechne mit einer Begrenzung auf 5 Seiten pro Anfrage.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>Erzielbare Ergebnisse

- Über 100 randomisierte Alphabete lassen sich mithilfe von Wahrnehmungshashing auf einen einzigen Glyphenraum reduzieren.<sup>[[1]](#references)</sup>
- Im zitierten Test mit 920 Seiten wurden 361 eindeutige Glyphen zugeordnet (100 %) bei einem durchschnittlichen SSIM von 0,9527.<sup>[[1]](#references)</sup>
- Laut dem zitierten Bericht ist das rekonstruierte EPUB vom Original kaum zu unterscheiden.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Wie ich Amazons Kindle-Webverschleierung rückentwickelte, weil ihre App miserabel war (Pixelmelt)](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG – SVG-zu-PNG-Renderer](https://cairosvg.org/)
- [3] [imagehash – Perzeptuelles Bild-Hashing (pHash)](https://pypi.org/project/ImageHash/)
- [4] [scikit-image – Strukturähnlichkeitsindex (SSIM)](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 – Fülleigenschaften](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg – SVG-Rendering-Bibliothek](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
