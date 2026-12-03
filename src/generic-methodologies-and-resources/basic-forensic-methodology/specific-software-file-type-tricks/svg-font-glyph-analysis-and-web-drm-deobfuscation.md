# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>SVG-/fontglif-analise en web-DRM-deobfuskering (rasterhashing + SSIM)

{{#include ../../../banners/hacktricks-training.md}}

Hierdie bladsy dokumenteer praktiese tegnieke om teks te herwin uit weblesers wat geposisioneerde glifreekse saam met vektorglifdefinisies (SVG-paaie) per versoek lewer, en glif-ID's per versoek ewekansig verander om skraapwerk te voorkom. Die kernidee is om versoekspesifieke numeriese glif-ID's te ignoreer en die visuele vorms deur middel van rasterhashing te vingerafdruk, en dan vorms met behulp van SSIM teen 'n verwysingslettertipe-atlas aan karakters te koppel. Dieselfde benadering kan veralgemeen word na kykers met soortgelyke beskerming.<sup>[[1]](#references)</sup>

Waarskuwing: Gebruik hierdie tegnieke slegs om inhoud waarvan jy wettiglik die eienaar is, te rugsteun en in ooreenstemming met toepaslike wette en bepalings.

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>Verkryging (voorbeeld: Kindle Cloud Reader)

Waargenome eindpunt:<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

Benodigde materiaal per sessie:<sup>[[1]](#references)</sup>
- Blaaiersessiekoekies (gewone Amazon-aanmelding)
- Weergawe-token van 'n startReading-API-oproep
- Bykomende ADP-sessietoken wat deur die weergawe-enjin gebruik word

Werking:<sup>[[1]](#references)</sup>
- Elke versoek, wanneer dit met blaaier-ekwivalente opskrifte en koekies gestuur word, lewer 'n TAR-argief op wat tot 5 bladsye beperk is.
- Vir 'n lang boek het jy baie bondels nodig; elke bondel gebruik 'n ander ewekansige kartering van glif-ID's.

Tipiese TAR-inhoud:<sup>[[1]](#references)</sup>
- page_data_0_4.json — geposisioneerde teksreekse as rye glif-ID's (nie Unicode nie)
- glyphs.json — SVG-paddefinisies per versoek vir elke glif en fontFamily
- toc.json — inhoudsopgawe
- metadata.json — boekmetadata
- location_map.json — karterings van logiese na visuele posisies

Voorbeeld van bladsyreeksstruktuur:<sup>[[1]](#references)</sup>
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

Voorbeeld van 'n glyphs.json-inskrywing:<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

Aantekeninge oor padtruuks teen skraapwerk:<sup>[[1]](#references)</sup>
- Paaie kan klein relatiewe bewegings bevat (bv. `m3,1 m1,6 m-4,-7`) wat baie vektore-ontleders en naïewe padmonsterneming in die war stuur.
- Lewer altyd ingevulde, volledige paaie met ’n robuuste SVG-enjin (bv. CairoSVG) weer, eerder as om opdragte of koördinate te vergelyk.

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>Waarom naïewe dekodering misluk

- Ewekansige vervanging van glywe per versoek: die kartering van glyf-ID’s na karakters verander met elke bondel; ID’s het wêreldwyd geen betekenis nie.<sup>[[1]](#references)</sup>
- Direkte vergelyking van SVG-koördinate is broos: identiese vorms kan per versoek in numeriese koördinate of opdragkodering verskil.<sup>[[1]](#references)</sup>
- OCR op geïsoleerde glywe presteer swak (≈50%), verwar leestekens en glywe wat eenders lyk, en ignoreer ligature.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>Werkende pyplyn: versoek-onafhanklike normalisering en kartering van glywe

1) Rasteriseer SVG-glywe per versoek
- Bou ’n minimale SVG-dokument vir elke glyf met die verskafte `path` en lewer dit op ’n vaste doek (bv. 512×512) weer met CairoSVG of ’n soortgelyke enjin wat moeilike padreekse hanteer.<sup>[[1]](#references)[[2]](#references)</sup>
- Lewer dit met swart vulsel op ’n wit agtergrond weer; vermy strepe om artefakte wat van die weergewer en antialiasing afhang, uit te skakel.

2) Perseptuele hashing vir identiteit oor versoeke heen
- Bereken ’n perseptuele hash (bv. pHash met `imagehash.phash`) van elke glyfafbeelding.<sup>[[3]](#references)</sup>
- Behandel die hash as ’n stabiele ID: dieselfde visuele vorm oor versoeke heen kry dieselfde perseptuele hash, wat ewekansige ID’s neutraliseer.

3) Generering van ’n verwysingsfontatlas
- Laai die teiken- TTF-/OTF-lettertipes af (bv. Bookerly normaal/kursief/vet/vet-kursief).<sup>[[1]](#references)</sup>
- Lewer kandidate vir A–Z, a–z, 0–9, leestekens, spesiale tekens (en- en em-strepies, aanhalingstekens) en eksplisiete ligature: `ff`, `fi`, `fl`, `ffi`, `ffl`.
- Hou afsonderlike atlasse vir elke fontvariant (normaal/kursief/vet/vet-kursief).
- Gebruik ’n behoorlike teksvormer (HarfBuzz) as jy getrouheid op glyfvlak vir ligature wil hê; eenvoudige rasterisering met Pillow ImageFont kan voldoende wees as jy die ligatuurstringe direk weergee en die vormingsenjin hulle korrek vorm.

4) Visuele ooreenkomsvergelyking met SSIM
- Bereken vir elke onbekende glyfafbeelding SSIM (Structural Similarity Index) teenoor alle kandidaatbeelde in al die fontvariant-atlasse.<sup>[[4]](#references)</sup>
- Ken die karakterstring van die beste ooreenstemming toe. SSIM hanteer klein verskille in antialiasing, skaal en koördinate beter as presiese pixelvergelykings.<sup>[[1]](#references)[[4]](#references)</sup>

5) Randhantering en rekonstruksie
- Wanneer ’n glyf na ’n ligatuur (meer as een karakter) karteer, brei dit tydens dekodering uit.<sup>[[1]](#references)</sup>
- Gebruik reghoeke van teksreekse (bo/links/regs/onder) om paragraafbreuke (Y-verskille), belyning (X-patrone), styl en groottes af te lei.<sup>[[1]](#references)</sup>
- Serialiseer na HTML/EPUB en behou `fontStyle`, `fontWeight`, `fontSize` en interne skakels.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>Implementeringswenke

- Normaliseer alle beelde na dieselfde grootte en grysskaal voordat jy die hash en SSIM bereken.
- Kas volgens perseptuele hash om te verhoed dat SSIM vir herhaalde gliewe oor verskeie bondels heen herbereken word.
- Gebruik ’n hoëgehalte-rastergrootte (bv. 256–512 px) vir beter onderskeiding; verklein soos nodig voordat jy SSIM bereken om dit te bespoedig.
- As jy Pillow gebruik om TTF-kandidate weer te gee, stel dieselfde doekgrootte in en sentreer die glief; voeg opvulling by om te voorkom dat stygers en dalers afgesny word.

<details>
<summary>Python: end-tot-end-normalisering en -passing van gliewe (rasterhash + SSIM)</summary>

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

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>Heuristieke vir uitleg-/EPUB-heropbou

Die bronverslag het loopgeometrie, stylvelde en skakelmetadata gebruik om die formatering van die gerekonstrueerde dokument te behou.<sup>[[1]](#references)</sup>

- Paragraafbreuke: As die volgende loop se boonste Y-waarde ’n drempel (relatief tot die lettergrootte) oorskry vanaf die vorige reël se basislyn, begin ’n nuwe paragraaf.<sup>[[1]](#references)</sup>
- Belyning: Groepeer volgens soortgelyke linker-X-waardes vir linksbelynde paragrawe; bespeur gesentreerde reëls aan simmetriese kantlyne; bespeur regsgerigte belyning aan regterkante.
- Stylering: Behou kursief/vet met `fontStyle`/`fontWeight`; wissel CSS-klasse volgens `fontSize`-groottesegmente om opskrifte teenoor hoofteks te benader.
- Skakels: As lopies skakelmetadata bevat (bv. `positionId`), genereer ankers en interne href’s.

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>Beperking van SVG-padtruuks teen skraapwerk

- Gebruik gevulde paaie met `fill-rule: nonzero` en ’n geskikte weergewer (CairoSVG, resvg). Moenie op normalisering van padtekens staatmaak nie.<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- Vermy streepweergawe; fokus op soliede vulling om haarfynartefakte wat deur klein relatiewe verskuiwings veroorsaak word, te ontduik.
- Hou ’n stabiele viewBox per weergawe sodat identiese vorms konsekwent oor bondels heen gerasteriseer word.

## <span class="translation-source-anchor" id="performance-notes"></span>Notas oor werkverrigting

- In die praktyk kom boeke neer op ’n paar honderd unieke gliewe (bv. ongeveer 361, ligature ingesluit). Kas SSIM-resultate volgens perseptuele hash.<sup>[[1]](#references)</sup>
- Ná die aanvanklike ontdekking hergebruik toekomstige bondels hoofsaaklik bekende hashes; dekodering word I/O-gebonde.
- Die aangehaalde verslag het ’n gemiddelde SSIM van ongeveer 0,95 waargeneem; merk passings met lae tellings vir handmatige hersiening.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>Veralgemening na ander kykers

Die Kindle-werkvloei dui daarop dat soortgelyke kykers moontlik dieselfde normalisering kan gebruik wanneer hulle:<sup>[[1]](#references)</sup>
- geposisioneerde glieflopies met numeriese ID’s wat tot ’n versoek beperk is, terugstuur
- vektorgliewe per versoek verskaf (SVG-paaie of subset-lettertipes)
- bladsye per versoek beperk

…kan met dieselfde normalisering hanteer word:
- Rasteriseer vorms per versoek → perseptuele hash → vorm-ID
- Atlas van kandidaat-glywe/ligature per fontvariant
- SSIM (of ’n soortgelyke perseptuele maatstaf) om karakters toe te ken
- Herbou die uitleg op grond van reghoeke en style van tekslopies

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>Minimale voorbeeld van data-insameling (skets)

Gebruik jou blaaier se DevTools om die presiese opskrifte, koekies en tekens vas te lê wat die leser gebruik wanneer dit `/renderer/render` versoek. Repliseer dit dan vanuit ’n skrip of met curl.<sup>[[1]](#references)</sup> Voorbeeldraamwerk:

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

Pas die parameterisering (boek se ASIN, bladsyvenster, kykvenster) aan om by die leser se versoeke te pas. Verwag ’n beperking van 5 bladsye per versoek.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>Bereikbare resultate

- Verminder meer as 100 ewekansige alfabette tot ’n enkele glyfruimte met behulp van perseptuele hashing.<sup>[[1]](#references)</sup>
- In die aangehaalde toets van 920 bladsye is 361 unieke glywe (100%) met ’n gemiddelde SSIM van 0.9527 gepas.<sup>[[1]](#references)</sup>
- Die bronverslag beskryf die herboude EPUB as byna ononderskeibaar van die oorspronklike.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Hoe ek Amazon se Kindle-webobfuskasie omgekeer het omdat hul toepassing sleg was (Pixelmelt)](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG – SVG-na-PNG-weergaweerder](https://cairosvg.org/)
- [3] [imagehash – Perseptuele beeldhashing (pHash)](https://pypi.org/project/ImageHash/)
- [4] [scikit-image – Strukturele ooreenkomsindeks (SSIM)](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 – Vul-eienskappe](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg – SVG-weergawebiblioteek](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
