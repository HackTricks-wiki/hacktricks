# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>Analiza glifów SVG i czcionek oraz dekodowanie webowego DRM (hashowanie rastrowe + SSIM)

{{#include ../../../banners/hacktricks-training.md}}

Ta strona opisuje praktyczne techniki odzyskiwania tekstu z czytników internetowych, które przesyłają rozmieszczone przebiegi glifów oraz definicje glifów wektorowych (ścieżki SVG) dla każdego żądania i losują identyfikatory glifów przy każdym żądaniu, aby uniemożliwić skrobanie. Podstawowa idea polega na pominięciu numerycznych identyfikatorów glifów przypisanych do konkretnego żądania i utworzeniu odcisków wizualnych kształtów za pomocą hashy rastrowych, a następnie przypisaniu kształtów do znaków przez porównanie SSIM z atlasem wzorcowej czcionki. To samo podejście można zastosować także do przeglądarek z podobnymi zabezpieczeniami.<sup>[[1]](#references)</sup>

Ostrzeżenie: Stosuj te techniki wyłącznie do tworzenia kopii zapasowych treści, do których masz legalne prawa, oraz zgodnie z obowiązującym prawem i warunkami.

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>Pobieranie (przykład: Kindle Cloud Reader)

Zaobserwowany punkt końcowy:<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

Materiały wymagane dla każdej sesji:<sup>[[1]](#references)</sup>
- Pliki cookie sesji przeglądarki (standardowe logowanie do Amazon)
- Token renderowania z wywołania API startReading
- Dodatkowy token sesji ADP używany przez renderer

Działanie:<sup>[[1]](#references)</sup>
- Każde żądanie wysłane z nagłówkami i plikami cookie odpowiadającymi tym z przeglądarki zwraca archiwum TAR obejmujące maksymalnie 5 stron.
- W przypadku długiej książki potrzebnych będzie wiele partii; każda partia używa innego, losowego mapowania identyfikatorów glifów.

Typowa zawartość archiwum TAR:<sup>[[1]](#references)</sup>
- page_data_0_4.json — rozmieszczone przebiegi tekstu w postaci sekwencji identyfikatorów glifów (nie znaków Unicode)
- glyphs.json — definicje ścieżek SVG dla każdego glifu i fontFamily, przypisane do konkretnego żądania
- toc.json — spis treści
- metadata.json — metadane książki
- location_map.json — mapowania pozycji logicznych na wizualne

Przykładowa struktura przebiegu strony:<sup>[[1]](#references)</sup>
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

Przykładowy wpis w glyphs.json:<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

Uwagi dotyczące sztuczek ze ścieżkami utrudniających skrobanie:<sup>[[1]](#references)</sup>
- Ścieżki mogą zawierać drobne ruchy względne (np. `m3,1 m1,6 m-4,-7`), które dezorientują wiele parserów wektorowych i naiwnych metod próbkowania ścieżek.
- Zawsze renderuj wypełnione, kompletne ścieżki za pomocą solidnego silnika SVG (np. CairoSVG), zamiast porównywać polecenia lub współrzędne.

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>Dlaczego naiwne dekodowanie zawodzi

- Losowa podmiana glifów dla każdego żądania: mapowanie identyfikatora glifu na znak zmienia się w każdej partii; identyfikatory nie mają globalnego znaczenia.<sup>[[1]](#references)</sup>
- Bezpośrednie porównywanie współrzędnych SVG jest zawodne: identyczne kształty mogą mieć różne współrzędne liczbowe lub kodowanie poleceń w zależności od żądania.<sup>[[1]](#references)</sup>
- OCR pojedynczych glifów działa słabo (≈50%), myli znaki interpunkcyjne z podobnymi glifami i nie uwzględnia ligatur.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>Działający potok: normalizacja glifów i mapowanie niezależne od żądania

1) Rasteryzacja glifów SVG dla każdego żądania
- Utwórz minimalny dokument SVG dla każdego glifu z podaną ścieżką `path` i wyrenderuj go na stałym obszarze roboczym (np. 512×512) za pomocą CairoSVG lub równoważnego silnika obsługującego złożone sekwencje ścieżek.<sup>[[1]](#references)[[2]](#references)</sup>
- Renderuj wypełnione glify na czarno na białym tle; unikaj obrysów, aby wyeliminować artefakty zależne od renderera i antyaliasingu.

2) Haszowanie percepcyjne w celu identyfikacji między żądaniami
- Oblicz hash percepcyjny (np. pHash za pomocą `imagehash.phash`) dla każdego obrazu glifu.<sup>[[3]](#references)</sup>
- Traktuj hash jako stabilny identyfikator: ten sam kształt wizualny w różnych żądaniach otrzyma ten sam hash percepcyjny, co pozwala zniwelować skutki losowych identyfikatorów.

3) Generowanie wzorcowego atlasu czcionek
- Pobierz docelowe czcionki TTF/OTF (np. Bookerly: zwykłą, kursywę, pogrubioną i pogrubioną kursywę).<sup>[[1]](#references)</sup>
- Wyrenderuj warianty znaków A–Z, a–z, 0–9, znaków interpunkcyjnych, znaków specjalnych (półpauzy, pauzy, cudzysłowów) oraz jawnych ligatur: `ff`, `fi`, `fl`, `ffi`, `ffl`.
- Przechowuj osobne atlasy dla każdego wariantu czcionki (zwykła, kursywa, pogrubiona, pogrubiona kursywa).
- Jeśli zależy Ci na wierności na poziomie glifów dla ligatur, użyj odpowiedniego mechanizmu kształtowania tekstu (HarfBuzz); prosta rasteryzacja za pomocą Pillow ImageFont może wystarczyć, jeśli bezpośrednio renderujesz ciągi ligatur i mechanizm kształtowania je obsługuje.

4) Dopasowywanie podobieństwa wizualnego za pomocą SSIM
- Dla każdego nieznanego obrazu glifu oblicz SSIM (Structural Similarity Index) względem wszystkich obrazów wzorcowych we wszystkich atlasach wariantów czcionek.<sup>[[4]](#references)</sup>
- Przypisz ciąg znaków odpowiadający najlepszemu dopasowaniu. SSIM lepiej niż porównania piksel po pikselu toleruje niewielkie różnice w antyaliasingu, skali i współrzędnych.<sup>[[1]](#references)[[4]](#references)</sup>

5) Obsługa brzegów i rekonstrukcja
- Gdy glif odpowiada ligaturze (wieloznakowej), rozwiń ją podczas dekodowania.<sup>[[1]](#references)</sup>
- Wykorzystaj prostokąty fragmentów (góra/lewo/prawo/dół), aby określić podziały akapitów (różnice Y), wyrównanie (układy X), styl i rozmiary.<sup>[[1]](#references)</sup>
- Zapisz wynik w formacie HTML/EPUB, zachowując `fontStyle`, `fontWeight`, `fontSize` oraz odnośniki wewnętrzne.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>Wskazówki dotyczące implementacji

- Przed obliczeniem skrótu i SSIM znormalizuj wszystkie obrazy do tego samego rozmiaru i skali szarości.
- Buforuj wyniki według skrótu percepcyjnego, aby uniknąć ponownego obliczania SSIM dla powtarzających się glifów w kolejnych partiach.
- Użyj wysokiej jakości rozmiaru rastra (np. 256–512 px), aby uzyskać lepsze rozróżnianie; w razie potrzeby zmniejsz obraz przed obliczeniem SSIM, aby przyspieszyć działanie.
- Jeśli do renderowania kandydatów TTF używasz Pillow, ustaw ten sam rozmiar płótna i wyśrodkuj glif; dodaj margines, aby uniknąć obcięcia wydłużeń górnych i dolnych.

<details>
<summary>Python: kompleksowa normalizacja i dopasowywanie glifów (hash rastra + SSIM)</summary>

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

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>Heurystyki rekonstrukcji układu/EPUB

Raport źródłowy wykorzystywał geometrię fragmentów tekstu, pola stylu i metadane linków, aby zachować formatowanie rekonstruowanego dokumentu.<sup>[[1]](#references)</sup>

- Podziały akapitów: jeśli górna współrzędna Y następnego fragmentu tekstu przekracza linię bazową poprzedniego wiersza o wartość progową (względem rozmiaru czcionki), rozpocznij nowy akapit.<sup>[[1]](#references)</sup>
- Wyrównanie: grupuj akapity wyrównane do lewej według zbliżonej lewej współrzędnej X; wykrywaj wyśrodkowane wiersze na podstawie symetrycznych marginesów, a wyrównane do prawej — na podstawie prawej krawędzi.
- Stylizacja: zachowaj kursywę/pogrubienie za pomocą `fontStyle`/`fontWeight`; różnicuj klasy CSS według przedziałów `fontSize`, aby przybliżyć formatowanie nagłówków i tekstu głównego.
- Linki: jeśli fragmenty tekstu zawierają metadane linków (np. `positionId`), generuj kotwice i wewnętrzne atrybuty href.

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>Ograniczanie sztuczek antyscrapingowych w SVG ze ścieżkami

- Używaj wypełnionych ścieżek z `fill-rule: nonzero` i odpowiedniego renderera (CairoSVG, resvg). Nie polegaj na normalizacji tokenów ścieżek.<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- Unikaj renderowania obrysów; skup się na jednolitych wypełnieniach, aby wyeliminować artefakty cienkich linii powodowane mikroskopijnymi przesunięciami względnymi.
- Dla każdego renderowania zachowuj stabilny viewBox, aby identyczne kształty były rasteryzowane w ten sam sposób w kolejnych partiach.

## <span class="translation-source-anchor" id="performance-notes"></span>Uwagi dotyczące wydajności

- W praktyce książki zawierają zaledwie kilkaset unikalnych glifów (np. ~361, wliczając ligatury). Buforuj wyniki SSIM według skrótu percepcyjnego.<sup>[[1]](#references)</sup>
- Po początkowym rozpoznaniu kolejne partie wykorzystują głównie znane skróty; dekodowanie staje się ograniczone przez operacje wejścia/wyjścia.
- W przywołanym raporcie odnotowano średnią wartość SSIM wynoszącą około 0.95; dopasowania z niskim wynikiem oznacz do ręcznej weryfikacji.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>Uogólnienie na inne czytniki

Przebieg pracy z Kindle sugeruje, że podobne czytniki mogą nadawać się do tej samej normalizacji, jeśli:<sup>[[1]](#references)</sup>
- zwracają pozycjonowane fragmenty tekstu z identyfikatorami numerycznymi przypisanymi do żądania
- przesyłają wektorowe glify dla każdego żądania (ścieżki SVG lub podzbiory czcionek)
- limit stron na żądanie

…można obsłużyć przy użyciu tej samej normalizacji:
- Rasteryzacja kształtów dla każdego żądania → hash percepcyjny → identyfikator kształtu
- Atlas glifów/ligatur dla poszczególnych wariantów czcionek
- SSIM (lub podobna metryka percepcyjna) do przypisywania znaków
- Odtworzenie układu na podstawie prostokątów i stylów fragmentów tekstu

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>Minimalny przykład pobierania (szkic)

Użyj narzędzi deweloperskich przeglądarki, aby przechwycić dokładne nagłówki, pliki cookie i tokeny używane przez czytnik podczas żądania `/renderer/render`. Następnie odtwórz je w skrypcie lub za pomocą curl.<sup>[[1]](#references)</sup> Przykładowy zarys:

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

Dostosuj parametry (ASIN książki, zakres stron, obszar widoku), aby odpowiadały żądaniom czytnika. Limit wynosi 5 stron na żądanie.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>Osiągalne wyniki

- Zredukuj ponad 100 losowo generowanych alfabetów do jednej przestrzeni glifów za pomocą haszowania percepcyjnego.<sup>[[1]](#references)</sup>
- W opisanym teście obejmującym 920 stron dopasowano 361 unikalnych glifów (100%), uzyskując średnią wartość SSIM równą 0,9527.<sup>[[1]](#references)</sup>
- Według raportu źródłowego odtworzony plik EPUB jest niemal nieodróżnialny od oryginału.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Jak odwróciłem obfuskację Kindle Web firmy Amazon, bo ich aplikacja była beznadziejna (Pixelmelt)](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG – konwerter SVG na PNG](https://cairosvg.org/)
- [3] [imagehash – haszowanie percepcyjne obrazów (pHash)](https://pypi.org/project/ImageHash/)
- [4] [scikit-image – wskaźnik podobieństwa strukturalnego (SSIM)](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 – właściwości wypełnienia](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg – biblioteka do renderowania SVG](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
