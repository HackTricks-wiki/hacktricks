# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>Uchambuzi wa Glyph za SVG/Fonti na Uondoaji wa Ufiche wa DRM ya Wavuti (Uchanganuzi wa Hash za Raster + SSIM)

{{#include ../../../banners/hacktricks-training.md}}

Ukurasa huu unaeleza mbinu za vitendo za kurejesha maandishi kutoka kwa visomaji vya wavuti vinavyotumia mfululizo wa glyph zilizowekwa mahali pamoja na fasili za glyph za vekta kwa kila ombi (njia za SVG), na kubadilisha nasibu vitambulishi vya glyph kwa kila ombi ili kuzuia uchanganuzi wa data. Wazo kuu ni kupuuza vitambulishi vya nambari vya glyph vinavyohusu ombi pekee na kutambua maumbo ya kuona kwa kutumia hashing ya raster, kisha kulinganisha maumbo na herufi kwa kutumia SSIM dhidi ya atlasi ya fonti ya marejeleo. Mbinu hiyo hiyo inaweza kutumika kwa upana zaidi kwa vitazamaji vyenye ulinzi unaofanana.<sup>[[1]](#references)</sup>

Onyo: Tumia mbinu hizi tu kuhifadhi nakala za maudhui unayomiliki kihalali na kwa kuzingatia sheria na masharti husika.

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>Upataji (mfano: Kindle Cloud Reader)

Mwisho wa API ulioonekana:<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

Vifaa vinavyohitajika kwa kila kipindi:<sup>[[1]](#references)</sup>
- Vidakuzi vya kipindi cha kivinjari (kuingia kwa kawaida kwenye Amazon)
- Tokeni ya uwasilishaji kutoka kwa ombi la API la startReading
- Tokeni ya ziada ya kipindi cha ADP inayotumiwa na programu ya uwasilishaji

Tabia:<sup>[[1]](#references)</sup>
- Kila ombi, linapotumwa pamoja na vichwa na vidakuzi vinavyolingana na vya kivinjari, hurejesha jalada la TAR lenye kikomo cha kurasa 5.
- Kwa kitabu kirefu utahitaji makundi mengi; kila kundi hutumia upangaji tofauti wa nasibu wa vitambulishi vya glyph.

Maudhui ya kawaida ya TAR:<sup>[[1]](#references)</sup>
- page_data_0_4.json — mfululizo wa maandishi yaliyowekwa mahali kama mfuatano wa vitambulishi vya glyph (si Unicode)
- glyphs.json — fasili za njia za SVG za kila glyph na fontFamily kwa kila ombi
- toc.json — jedwali la yaliyomo
- metadata.json — metadata ya kitabu
- location_map.json — upangaji wa mahali pa kimantiki→pa kuonekana

Muundo wa mfano wa mfululizo wa ukurasa:<sup>[[1]](#references)</sup>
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

Ingizo la mfano la glyphs.json:<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

Maelezo kuhusu mbinu za njia za kuzuia uchanganuzi wa data:<sup>[[1]](#references)</sup>
- Njia zinaweza kujumuisha miondoko midogo ya uhusiano (kwa mfano, `m3,1 m1,6 m-4,-7`) inayochanganya vichanganuzi vingi vya vekta na sampuli za njia zisizo za kisasa.
- Daima chora njia zilizojazwa na zilizokamilika kwa kutumia injini thabiti ya SVG (kwa mfano, CairoSVG), badala ya kulinganisha amri au viwianishi.

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>Kwa nini usimbuaji wa moja kwa moja hushindwa

- Ubadilishaji wa glyph unaobadilishwa nasibu kwa kila ombi: ulinganifu wa Kitambulisho cha glyph→herufi hubadilika kwa kila kundi; vitambulisho havina maana kwa ujumla.<sup>[[1]](#references)</sup>
- Ulinganisho wa moja kwa moja wa viwianishi vya SVG si thabiti: maumbo yanayofanana yanaweza kutofautiana katika viwianishi vya nambari au usimbaji wa amri kwa kila ombi.<sup>[[1]](#references)</sup>
- OCR kwenye glyph zilizotengwa hufanya vibaya (takriban 50%), huchanganya alama za uakifishaji na glyph zinazofanana, na hupuuza ligatures.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>Mchakato unaofanya kazi: urekebishaji na ulinganishaji wa glyph usiotegemea ombi

1) Rasterisha glyph za SVG za kila ombi
- Unda hati ndogo ya SVG kwa kila glyph ukitumia `path` iliyotolewa, kisha uichore kwenye turubai ya ukubwa usiobadilika (kwa mfano, 512×512) kwa kutumia CairoSVG au injini sawia inayoweza kushughulikia mfuatano tata wa njia.<sup>[[1]](#references)[[2]](#references)</sup>
- Chora kwa rangi nyeusi iliyojazwa kwenye mandharinyuma meupe; epuka mistari ya mipaka ili kuondoa mabaki yanayotegemea injini ya uchoraji na ulaini wa kingo (AA).

2) Uhashishaji wa kiutambuzi ili kutambua ulinganifu kati ya maombi
- Kokotoa heshi ya kiutambuzi (kwa mfano, pHash kupitia `imagehash.phash`) ya kila picha ya glyph.<sup>[[3]](#references)</sup>
- Chukulia heshi hiyo kama kitambulisho thabiti: umbo lilelile la kuona katika maombi tofauti litaishia kuwa na heshi ileile ya kiutambuzi, hivyo kushinda vitambulisho vinavyobadilishwa nasibu.

3) Uzalishaji wa atlasi ya fonti ya marejeleo
- Pakua fonti lengwa za TTF/OTF (kwa mfano, Bookerly ya kawaida/mliotiwa mlazo/nene/nene iliyotiwa mlazo).<sup>[[1]](#references)</sup>
- Chora herufi mbadala za A–Z, a–z, 0–9, alama za uakifishaji, alama maalum (mistari mirefu na mifupi, nukuu), na ligatures za wazi: `ff`, `fi`, `fl`, `ffi`, `ffl`.
- Weka atlasi tofauti kwa kila toleo la fonti (kawaida/iliyotiwa mlazo/nene/nene iliyotiwa mlazo).
- Tumia kiunda maandishi kinachofaa (HarfBuzz) ikiwa unataka uaminifu wa kiwango cha glyph kwa ligatures; urasterishaji rahisi kupitia Pillow ImageFont unaweza kutosha ikiwa utachora mifuatano ya ligature moja kwa moja na injini ya uundaji maandishi ikazishughulikia.

4) Ulinganishaji wa kufanana kwa kuona kwa kutumia SSIM
- Kwa kila picha ya glyph isiyojulikana, kokotoa SSIM (Kipimo cha Ufanano wa Kimuundo) kwa kuilinganisha na picha zote mbadala katika atlasi zote za matoleo ya fonti.<sup>[[4]](#references)</sup>
- Weka mfuatano wa herufi wa picha inayolingana iliyopata alama bora zaidi. SSIM hufidia vyema tofauti ndogo za ulaini wa kingo, ukubwa na viwianishi kuliko ulinganisho sahihi wa pikseli.<sup>[[1]](#references)[[4]](#references)</sup>

5) Ushughulikiaji wa kingo na ujenzi upya
- Glyph inapolingana na ligature (herufi nyingi), igawanye wakati wa kusimbua.<sup>[[1]](#references)</sup>
- Tumia mistatili ya sehemu za maandishi (juu/kushoto/kulia/chini) kukisia migawanyo ya aya (tofauti za Y), upangaji (mifumo ya X), mtindo na ukubwa.<sup>[[1]](#references)</sup>
- Badilisha kuwa HTML/EPUB huku ukihifadhi `fontStyle`, `fontWeight`, `fontSize` na viungo vya ndani.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>Vidokezo vya utekelezaji

- Sanifisha picha zote ziwe na ukubwa sawa na rangi za kijivu kabla ya kukokotoa heshi na SSIM.
- Weka akiba kwa kutumia heshi ya utambuzi wa picha ili kuepuka kukokotoa upya SSIM kwa herufi zinazojirudia katika makundi mbalimbali.
- Tumia ukubwa wa rasita wa ubora wa juu (kwa mfano, pikseli 256–512) kwa utambuzi bora zaidi; punguza ukubwa inapohitajika kabla ya SSIM ili kuharakisha.
- Ukitumia Pillow kutoa picha za wagombea wa TTF, weka ukubwa sawa wa turubai na uweke herufi katikati; ongeza nafasi pembezoni ili kuzuia sehemu za juu au chini ya herufi kukatwa.

<details>
<summary>Python: usanifishaji na ulinganishaji wa herufi kuanzia mwanzo hadi mwisho (heshi ya rasita + SSIM)</summary>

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

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>Mbinu za kubuni upya mpangilio/EPUB

Ripoti ya chanzo ilitumia jiometri ya vipande vya maandishi, sehemu za mtindo na metadata ya viungo ili kuhifadhi uumbizaji wa hati iliyoundwa upya.<sup>[[1]](#references)</sup>

- Mapumziko ya aya: Ikiwa Y ya juu ya kipande kinachofuata inazidi mstari wa msingi wa mstari uliotangulia kwa kizingiti fulani (kinachohusiana na ukubwa wa fonti), anza aya mpya.<sup>[[1]](#references)</sup>
- Upangiliaji: Panga kwa X za kushoto zinazofanana kwa aya zilizopangiliwa kushoto; tambua mistari iliyowekwa katikati kwa kuangalia ukingo ulio sawa pande zote; tambua iliyopangiliwa kulia kwa kutumia kingo za kulia.
- Mitindo: Hifadhi italiki/nene kupitia `fontStyle`/`fontWeight`; badilisha madarasa ya CSS kulingana na vikundi vya `fontSize` ili kukadiria tofauti kati ya vichwa na maandishi ya kawaida.
- Viungo: Ikiwa vipande vya maandishi vina metadata ya viungo (kwa mfano, `positionId`), toa viungo vya nanga na href za ndani.

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>Kuzuia ujanja wa njia za SVG wa kuzuia uchotaji wa data

- Tumia njia zilizojazwa zenye `fill-rule: nonzero` na kionyeshi sahihi (CairoSVG, resvg). Usitegemee usanifishaji wa tokeni za njia.<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- Epuka uchoraji wa mipigo; lenga maumbo thabiti yaliyojazwa ili kuepuka hitilafu za mistari myembamba zinazosababishwa na miondoko midogo ya kadiri.
- Dumisha viewBox isiyobadilika kwa kila uchoraji ili maumbo yanayofanana yarasitarishwe kwa uthabiti katika makundi mbalimbali.

## <span class="translation-source-anchor" id="performance-notes"></span>Maelezo kuhusu utendaji

- Kwa vitendo, vitabu huishia kuwa na herufi za kipekee mia chache (kwa mfano, takriban 361 zikiwemo viunganishi vya herufi). Weka akiba ya matokeo ya SSIM kwa kutumia heshi ya utambuzi wa picha.<sup>[[1]](#references)</sup>
- Baada ya ugunduzi wa awali, makundi yajayo hutumia tena zaidi heshi zinazojulikana; usimbuaji huwa kikwazo cha I/O.
- Ripoti iliyotajwa iliona wastani wa SSIM wa takriban 0.95; weka alama kwa ulinganifu wenye alama za chini ili ukaguliwe kwa mikono.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>Kupanua mbinu kwa visomaji vingine

Mtiririko wa kazi wa Kindle unaonyesha kuwa visomaji sawia vinaweza kufaa kwa usanifishaji huohuo ikiwa:<sup>[[1]](#references)</sup>
- vinarejesha mfululizo wa herufi uliowekwa kwenye nafasi, wenye vitambulisho vya nambari vinavyotumika kwa ombi husika
- vinatuma herufi za vekta kwa kila ombi (njia za SVG au fonti ndogo zilizochaguliwa)
- kurasa kurasa kwa kila ombi

…inaweza kushughulikiwa kwa urekebishaji uleule:
- Rasterisha maumbo ya kila ombi → hashi ya utambuzi wa picha → kitambulisho cha umbo
- Atlasi ya glyphi/ligature zinazowezekana kwa kila aina ya fonti
- SSIM (au kipimo kingine kinachofanana cha utambuzi wa picha) ili kuhusisha herufi
- Unda upya mpangilio kutoka kwa mistatili/mitindo ya vipande vya maandishi

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>Mfano mdogo wa upatikanaji (muhtasari)

Tumia DevTools za kivinjari chako kunasa vichwa, vidakuzi na tokeni halisi zinazotumiwa na kisomaji kinapoomba `/renderer/render`. Kisha zitekeleze tena kupitia hati au curl.<sup>[[1]](#references)</sup> Muhtasari wa mfano:

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

Rekebisha vigezo (ASIN ya kitabu, dirisha la kurasa, eneo la kutazama) ili vilingane na maombi ya kisomaji. Tarajia kikomo cha kurasa 5 kwa kila ombi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>Matokeo yanayoweza kupatikana

- Unganisha alfabeti 100+ zilizobadilishwa nasibu katika nafasi moja ya glyphi kwa kutumia hashing ya utambuzi wa picha.<sup>[[1]](#references)</sup>
- Katika jaribio lililotajwa la kurasa 920, glyphi 361 za kipekee zililinganishwa (100%) kwa wastani wa SSIM wa 0.9527.<sup>[[1]](#references)</sup>
- Ripoti ya chanzo inaeleza EPUB iliyoundwa upya kuwa karibu haiwezi kutofautishwa na ile ya awali.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Jinsi Nilivyobadili Ufiche wa Kindle Web wa Amazon kwa Uhandisi Rejeshi Kwa Sababu Programu Yao Haikufanya Kazi (Pixelmelt)](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG – Kionyeshi cha SVG hadi PNG](https://cairosvg.org/)
- [3] [imagehash – Hashing ya utambuzi wa picha (pHash)](https://pypi.org/project/ImageHash/)
- [4] [scikit-image – Kielezo cha Ulinganifu wa Kimuundo (SSIM)](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 – Sifa za ujazaji](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg – Maktaba ya uonyeshaji wa SVG](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
