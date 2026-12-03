# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>Analiza SVG-a/glifova fonta i deobfuskacija veb DRM-a (heširanje rasterskih slika + SSIM)

{{#include ../../../banners/hacktricks-training.md}}

Ova stranica opisuje praktične tehnike za izdvajanje teksta iz veb čitača koji isporučuju nizove pozicioniranih glifova i njihove vektorske definicije (SVG putanje) za svaki zahtev, a koji nasumično menjaju ID-jeve glifova pri svakom zahtevu kako bi sprečili automatizovano prikupljanje sadržaja. Osnovna ideja je da se zanemare numerički ID-jevi glifova koji važe samo za određeni zahtev i da se vizuelni oblici prepoznaju pomoću heširanja rasterskih slika, a zatim da se oblici povežu sa znakovima pomoću SSIM-a, poređenjem sa referentnim atlasom fonta. Isti pristup može se primeniti i na prikazivače sa sličnim zaštitama.<sup>[[1]](#references)</sup>

Upozorenje: Ove tehnike koristite samo za pravljenje rezervnih kopija sadržaja koji zakonito posedujete i u skladu sa važećim zakonima i uslovima korišćenja.

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>Preuzimanje (primer: Kindle Cloud Reader)

Uočena krajnja tačka:<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

Potrebni materijali za svaku sesiju:<sup>[[1]](#references)</sup>
- Kolačići sesije pregledača (uobičajena prijava na Amazon)
- Token za prikazivanje iz poziva API-ja startReading
- Dodatni ADP token sesije koji koristi mehanizam za prikazivanje

Ponašanje:<sup>[[1]](#references)</sup>
- Svaki zahtev, kada se pošalje sa zaglavljima i kolačićima ekvivalentnim onima u pregledaču, vraća TAR arhivu ograničenu na 5 stranica.
- Za dužu knjigu biće potrebno mnogo grupa; svaka grupa koristi drugačije nasumično mapiranje ID-jeva glifova.

Uobičajeni sadržaj TAR arhive:<sup>[[1]](#references)</sup>
- page_data_0_4.json — nizovi pozicioniranog teksta predstavljeni kao sekvence ID-jeva glifova (ne Unicode znakova)
- glyphs.json — SVG definicije putanja za svaki glif i fontFamily, specifične za svaki zahtev
- toc.json — sadržaj
- metadata.json — metapodaci knjige
- location_map.json — mapiranja između logičkih i vizuelnih pozicija

Primer strukture niza glifova na stranici:<sup>[[1]](#references)</sup>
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

Primer unosa u glyphs.json:<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

Napomene o trikovima sa putanjama za sprečavanje automatizovanog prikupljanja:<sup>[[1]](#references)</sup>
- Putanje mogu sadržati sitne relativne pomake (npr. `m3,1 m1,6 m-4,-7`) koji zbunjuju mnoge vektorske analizatore i naivne metode uzorkovanja putanja.
- Uvek renderujte popunjene kompletne putanje pomoću robusnog SVG mehanizma (npr. CairoSVG), umesto da upoređujete komande i koordinate.

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>Zašto naivno dekodiranje ne uspeva

- Nasumična zamena glifova za svaki zahtev: mapiranje ID glifa→znak menja se u svakom paketu; ID-jevi nemaju globalno značenje.<sup>[[1]](#references)</sup>
- Direktno poređenje SVG koordinata je nepouzdano: identični oblici mogu imati različite numeričke koordinate ili kodiranje komandi za svaki zahtev.<sup>[[1]](#references)</sup>
- OCR nad izolovanim glifovima daje slabe rezultate (≈50%), meša interpunkciju i slične glifove i ne uzima u obzir ligature.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>Radni proces: normalizacija i mapiranje glifova nezavisni od zahteva

1) Rasterizacija SVG glifova za svaki zahtev
- Napravite minimalni SVG dokument za svaki glif pomoću date `path` putanje i renderujte ga na fiksno platno (npr. 512×512) pomoću CairoSVG-a ili ekvivalentnog mehanizma koji obrađuje složene nizove putanja.<sup>[[1]](#references)[[2]](#references)</sup>
- Renderujte crnom ispunom na beloj pozadini; izbegavajte poteze kako biste uklonili artefakte zavisne od mehanizma za renderovanje i antialiasinga.

2) Perceptivno heširanje za identifikaciju između zahteva
- Izračunajte perceptivni heš (npr. pHash pomoću `imagehash.phash`) za svaku sliku glifa.<sup>[[3]](#references)</sup>
- Tretirajte heš kao stabilan ID: isti vizuelni oblik u različitim zahtevima dobija isti perceptivni heš, čime se neutrališu nasumični ID-jevi.

3) Generisanje referentnog atlasa fontova
- Preuzmite ciljne TTF/OTF fontove (npr. Bookerly normal, kurziv, podebljano i podebljano-kurziv).<sup>[[1]](#references)</sup>
- Renderujte kandidate za A–Z, a–z, 0–9, interpunkciju, posebne znakove (crte em/en, navodnike) i eksplicitne ligature: `ff`, `fi`, `fl`, `ffi`, `ffl`.
- Vodite zasebne atlase za svaku varijantu fonta (normal, kurziv, podebljano i podebljano-kurziv).
- Koristite odgovarajući oblikovalac teksta (HarfBuzz) ako vam je potrebna vernost na nivou glifa za ligature; jednostavna rasterizacija pomoću Pillow ImageFont može biti dovoljna ako direktno renderujete nizove ligatura i mehanizam za oblikovanje ih pravilno obradi.

4) Uparivanje vizuelne sličnosti pomoću SSIM-a
- Za svaku nepoznatu sliku glifa izračunajte SSIM (indeks strukturne sličnosti) u odnosu na sve slike kandidata u svim atlasima varijanti fontova.<sup>[[4]](#references)</sup>
- Dodelite znakovni niz najboljeg podudaranja. SSIM bolje podnosi male razlike u antialiasingu, razmeri i koordinatama nego poređenje koje zahteva potpuno poklapanje piksela.<sup>[[1]](#references)[[4]](#references)</sup>

5) Obrada ivica i rekonstrukcija
- Kada se glif mapira na ligaturu (više znakova), proširite je tokom dekodiranja.<sup>[[1]](#references)</sup>
- Koristite pravougaonike nizova (gore/levo/desno/dole) da biste odredili prelome pasusa (razlike po Y-osi), poravnanje (obrasci po X-osi), stil i veličine.<sup>[[1]](#references)</sup>
- Serijalizujte u HTML/EPUB uz očuvanje `fontStyle`, `fontWeight`, `fontSize` i internih veza.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>Saveti za implementaciju

- Pre izračunavanja heša i SSIM-a, normalizujte sve slike na istu veličinu i pretvorite ih u nijanse sive.
- Keširajte rezultate prema perceptivnom hešu da biste izbegli ponovljeno izračunavanje SSIM-a za iste glifove u različitim grupama.
- Koristite visok kvalitet rasterizacije (npr. 256–512 px) radi boljeg razlikovanja; po potrebi smanjite dimenzije pre SSIM-a da biste ubrzali obradu.
- Ako Pillow koristite za iscrtavanje TTF kandidata, podesite istu veličinu platna i postavite glif u centar; dodajte margine da biste izbegli odsecanje uzlaznih i silaznih poteza.

<details>
<summary>Python: normalizacija i uparivanje glifova od početka do kraja (heš rasterizovane slike + SSIM)</summary>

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

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>Heuristike za rekonstrukciju rasporeda/EPUB-a

Izvorni izveštaj koristio je geometriju tekstualnih nizova, polja stila i metapodatke o vezama da bi sačuvao formatiranje rekonstruisanog dokumenta.<sup>[[1]](#references)</sup>

- Prelomi pasusa: Ako je gornja Y-koordinata sledećeg niza za više od zadatog praga (u odnosu na veličinu fonta) iznad osnovne linije prethodnog reda, započnite novi pasus.<sup>[[1]](#references)</sup>
- Poravnanje: Grupisanje prema sličnim levim X-koordinatama za pasuse poravnate ulevo; centrirane redove prepoznajte po simetričnim marginama, a pasuse poravnate udesno po desnim ivicama.
- Stilovi: Sačuvajte kurziv i podebljanje pomoću `fontStyle`/`fontWeight`; menjajte CSS klase prema opsezima vrednosti `fontSize` da biste približno razlikovali naslove od osnovnog teksta.
- Veze: Ako nizovi sadrže metapodatke o vezama (npr. `positionId`), generišite sidra i interne href-ove.

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>Ublažavanje trikova za sprečavanje preuzimanja SVG-a

- Koristite popunjene putanje sa `fill-rule: nonzero` i odgovarajući renderer (CairoSVG, resvg). Nemojte se oslanjati na normalizaciju tokena putanja.<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- Izbegavajte iscrtavanje poteza; koristite pune popunjene oblike da biste zaobišli artefakte tankih linija izazvane mikropomeranjima.
- Za svako iscrtavanje zadržite stabilan viewBox kako bi se isti oblici dosledno rasterizovali u različitim grupama.

## <span class="translation-source-anchor" id="performance-notes"></span>Napomene o performansama

- U praksi se broj jedinstvenih glifova u knjigama svede na nekoliko stotina (npr. oko 361, uključujući ligature). Keširajte rezultate SSIM-a prema perceptivnom hešu.<sup>[[1]](#references)</sup>
- Nakon početnog otkrivanja, u narednim grupama uglavnom se ponovo koriste poznati heševi; dekodiranje postaje ograničeno brzinom ulazno-izlaznih operacija.
- U navedenom izveštaju zabeležena je prosečna vrednost SSIM-a od oko 0,95; rezultate sa niskim vrednostima označite za ručnu proveru.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>Primena na druge čitače

Tok rada za Kindle ukazuje na to da bi se slični čitači mogli obraditi istom normalizacijom ako:<sup>[[1]](#references)</sup>
- vraćaju pozicionirane nizove glifova sa numeričkim ID-jevima ograničenim na pojedinačne zahteve
- isporučuju vektorske glifove za svaki zahtev (SVG putanje ili podskupove fontova)
- ograničiti broj stranica po zahtevu

…može da se obradi istom normalizacijom:
- Rasterizovati oblike po zahtevu → perceptivni heš → ID oblika
- Atlas kandidata za glifove/ligature za svaku varijantu fonta
- SSIM (ili slična perceptivna metrika) za dodeljivanje znakova
- Rekonstruisati raspored iz pravougaonika i stilova tekstualnih nizova

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>Minimalni primer pribavljanja (skica)

Koristite razvojne alatke pregledača da zabeležite tačna zaglavlja, kolačiće i tokene koje čitač koristi pri zahtevanju `/renderer/render`. Zatim ih preslikajte iz skripte ili pomoću curl-a.<sup>[[1]](#references)</sup> Primer okvira:

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

Podesite parametre (ASIN knjige, opseg stranica, okvir prikaza) tako da odgovaraju zahtevima čitača. Očekujte ograničenje od 5 stranica po zahtevu.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>Ostvarivi rezultati

- Svedite više od 100 nasumično generisanih alfabeta na jedinstven skup glifova pomoću perceptivnog heširanja.<sup>[[1]](#references)</sup>
- U navedenom testu sa 920 stranica upareno je 361 jedinstvenih glifova (100%), uz prosečni SSIM od 0,9527.<sup>[[1]](#references)</sup>
- U izvornom izveštaju rekonstruisani EPUB opisan je kao gotovo nerazlučiv od originala.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Kako sam razotkrio Amazonovu Kindle veb-obfuskaciju jer je njihova aplikacija bila užasna (Pixelmelt)](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG – alat za renderovanje SVG-a u PNG](https://cairosvg.org/)
- [3] [imagehash – perceptivno heširanje slika (pHash)](https://pypi.org/project/ImageHash/)
- [4] [scikit-image – indeks strukturne sličnosti (SSIM)](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 – svojstva popune](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg – biblioteka za renderovanje SVG-a](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
