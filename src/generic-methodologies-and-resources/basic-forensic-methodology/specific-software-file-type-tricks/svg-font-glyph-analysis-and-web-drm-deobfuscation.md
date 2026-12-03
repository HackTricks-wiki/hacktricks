# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>SVG/फ़ॉन्ट ग्लिफ़ विश्लेषण और वेब DRM डी-ऑबफ़स्केशन (रास्टर हैशिंग + SSIM)

{{#include ../../../banners/hacktricks-training.md}}

यह पृष्ठ उन वेब रीडरों से पाठ पुनः प्राप्त करने की व्यावहारिक तकनीकों का दस्तावेज़ीकरण करता है, जो स्थित ग्लिफ़ रन और हर अनुरोध के लिए वेक्टर ग्लिफ़ परिभाषाएँ (SVG पाथ) भेजते हैं, और स्क्रैपिंग रोकने के लिए हर अनुरोध पर ग्लिफ़ ID को यादृच्छिक बना देते हैं। मूल विचार यह है कि अनुरोध-विशिष्ट संख्यात्मक ग्लिफ़ ID को नज़रअंदाज़ करके रास्टर हैशिंग के ज़रिए दृश्य आकृतियों की पहचान की जाए, फिर संदर्भ फ़ॉन्ट एटलस से SSIM के आधार पर आकृतियों को अक्षरों से जोड़ा जाए। यही तरीका समान सुरक्षा वाले व्यूअर पर भी लागू हो सकता है।<sup>[[1]](#references)</sup>

चेतावनी: इन तकनीकों का उपयोग केवल ऐसी सामग्री का बैकअप बनाने के लिए करें, जिसके आप वैध रूप से स्वामी हैं, और लागू कानूनों व शर्तों का पालन करते हुए।

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>सामग्री प्राप्त करना (उदाहरण: Kindle Cloud Reader)

देखा गया एंडपॉइंट:<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

हर सत्र के लिए आवश्यक सामग्री:<sup>[[1]](#references)</sup>
- ब्राउज़र सत्र कुकीज़ (सामान्य Amazon लॉगिन)
- startReading API कॉल से प्राप्त रेंडरिंग टोकन
- रेंडरर द्वारा उपयोग किया जाने वाला अतिरिक्त ADP सत्र टोकन

व्यवहार:<sup>[[1]](#references)</sup>
- ब्राउज़र के समकक्ष हेडर और कुकीज़ के साथ भेजे जाने पर, हर अनुरोध अधिकतम 5 पृष्ठों तक सीमित TAR आर्काइव लौटाता है।
- लंबी किताब के लिए आपको कई बैचों की ज़रूरत होगी; हर बैच में ग्लिफ़ ID की अलग यादृच्छिक मैपिंग होती है।

TAR की सामान्य सामग्री:<sup>[[1]](#references)</sup>
- page_data_0_4.json — स्थित टेक्स्ट रन, ग्लिफ़ ID के क्रमों के रूप में (Unicode नहीं)
- glyphs.json — हर अनुरोध के लिए, प्रत्येक ग्लिफ़ और fontFamily की SVG पाथ परिभाषाएँ
- toc.json — विषय-सूची
- metadata.json — किताब का मेटाडेटा
- location_map.json — तार्किक→दृश्य स्थिति मैपिंग

पृष्ठ रन की संरचना का उदाहरण:<sup>[[1]](#references)</sup>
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

glyphs.json प्रविष्टि का उदाहरण:<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

स्क्रैपिंग-रोधी पाथ तकनीकों पर टिप्पणियाँ:<sup>[[1]](#references)</sup>
- पाथ में बहुत छोटे सापेक्ष मूव शामिल हो सकते हैं (जैसे, `m3,1 m1,6 m-4,-7`), जो कई वेक्टर पार्सर और भोले-भाले पाथ सैंपलिंग तरीकों को भ्रमित कर देते हैं।
- भरे हुए पूर्ण पथों को हमेशा कमांड/निर्देशांक का अंतर निकालने के बजाय किसी विश्वसनीय SVG इंजन (जैसे CairoSVG) से रेंडर करें।

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>भोलेपन से डिकोडिंग क्यों विफल होती है

- हर अनुरोध पर रैंडमाइज़ किया गया ग्लिफ़ प्रतिस्थापन: ग्लिफ़ ID→अक्षर मैपिंग हर बैच में बदलती है; ID वैश्विक रूप से अर्थहीन हैं।<sup>[[1]](#references)</sup>
- SVG निर्देशांकों की सीधे तुलना नाज़ुक है: एक जैसे आकारों के संख्यात्मक निर्देशांक या कमांड एन्कोडिंग हर अनुरोध में अलग हो सकते हैं।<sup>[[1]](#references)</sup>
- अलग-अलग ग्लिफ़ पर OCR का प्रदर्शन खराब रहता है (≈50%), यह विराम-चिह्नों और मिलते-जुलते ग्लिफ़ में भ्रम करता है, और लिगेचर को अनदेखा करता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>कारगर पाइपलाइन: अनुरोध से अप्रभावित ग्लिफ़ सामान्यीकरण और मैपिंग

1) हर अनुरोध के SVG ग्लिफ़ को रास्टराइज़ करें
- दिए गए `path` के साथ हर ग्लिफ़ के लिए एक न्यूनतम SVG दस्तावेज़ बनाएँ और उसे CairoSVG या ऐसे ही किसी इंजन से एक निश्चित कैनवास (जैसे, 512×512) पर रेंडर करें, जो पेचीदा पथ-क्रमों को संभाल सके।<sup>[[1]](#references)[[2]](#references)</sup>
- काले भरे हुए ग्लिफ़ को सफ़ेद पृष्ठभूमि पर रेंडर करें; रेंडरर और एंटी-अलियासिंग पर निर्भर आर्टिफ़ैक्ट से बचने के लिए स्ट्रोक का इस्तेमाल न करें।

2) अनुरोधों के बीच पहचान के लिए परसेप्चुअल हैशिंग
- हर ग्लिफ़ छवि का परसेप्चुअल हैश निकालें (जैसे, `imagehash.phash` के ज़रिए pHash)।<sup>[[3]](#references)</sup>
- हैश को एक स्थिर ID मानें: विभिन्न अनुरोधों में एक ही दृश्य आकार का परसेप्चुअल हैश समान होगा, जिससे रैंडमाइज़ की गई ID निष्प्रभावी हो जाती हैं।

3) संदर्भ फ़ॉन्ट एटलस तैयार करना
- लक्षित TTF/OTF फ़ॉन्ट डाउनलोड करें (जैसे, Bookerly सामान्य/इटैलिक/बोल्ड/बोल्ड-इटैलिक)।<sup>[[1]](#references)</sup>
- A–Z, a–z, 0–9, विराम-चिह्नों, विशेष चिह्नों (em/en डैश, उद्धरण-चिह्न) और स्पष्ट लिगेचर के लिए उम्मीदवार रेंडर करें: `ff`, `fi`, `fl`, `ffi`, `ffl`।
- हर फ़ॉन्ट वैरिएंट (सामान्य/इटैलिक/बोल्ड/बोल्ड-इटैलिक) के लिए अलग एटलस रखें।
- यदि आप लिगेचर के लिए ग्लिफ़-स्तर की सटीकता चाहते हैं, तो उचित टेक्स्ट शेपर (HarfBuzz) का उपयोग करें; यदि आप लिगेचर स्ट्रिंग सीधे रेंडर करते हैं और शेपिंग इंजन उन्हें सही ढंग से संसाधित करता है, तो Pillow ImageFont से साधारण रास्टराइज़ेशन पर्याप्त हो सकता है।

4) SSIM के साथ दृश्य समानता का मिलान
- हर अज्ञात ग्लिफ़ छवि के लिए, सभी फ़ॉन्ट वैरिएंट एटलस में मौजूद सभी उम्मीदवार छवियों के साथ SSIM (स्ट्रक्चरल सिमिलैरिटी इंडेक्स) की गणना करें।<sup>[[4]](#references)</sup>
- सबसे अधिक स्कोर वाले मिलान की अक्षर-स्ट्रिंग असाइन करें। SSIM, पिक्सेल-दर-पिक्सेल सटीक तुलना की तुलना में एंटी-अलियासिंग, स्केल और निर्देशांकों के छोटे अंतर को बेहतर ढंग से समायोजित करता है।<sup>[[1]](#references)[[4]](#references)</sup>

5) किनारों को संभालना और पुनर्निर्माण
- जब कोई ग्लिफ़ किसी लिगेचर (एक से अधिक अक्षरों) से मैप होता है, तो डिकोडिंग के दौरान उसका विस्तार करें।<sup>[[1]](#references)</sup>
- अनुच्छेद-विराम (Y-अंतर), संरेखण (X-पैटर्न), शैली और आकार का अनुमान लगाने के लिए रन आयतों (ऊपर/बाएँ/दाएँ/नीचे) का उपयोग करें।<sup>[[1]](#references)</sup>
- `fontStyle`, `fontWeight`, `fontSize` और आंतरिक लिंक सुरक्षित रखते हुए HTML/EPUB में क्रमबद्ध करें।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>कार्यान्वयन के सुझाव

- हैशिंग और SSIM से पहले सभी छवियों को एक ही आकार और ग्रेस्केल में सामान्यीकृत करें।
- बैचों में दोहराए गए ग्लिफ़ के लिए SSIM की दोबारा गणना से बचने हेतु परसेप्चुअल हैश के आधार पर कैश करें।
- बेहतर भेद करने के लिए उच्च-गुणवत्ता वाले रास्टर आकार (उदाहरण के लिए, 256–512 px) का उपयोग करें; गति बढ़ाने के लिए SSIM से पहले आवश्यकतानुसार आकार घटाएँ।
- यदि TTF विकल्पों को रेंडर करने के लिए Pillow का उपयोग कर रहे हैं, तो कैनवस का आकार समान रखें और ग्लिफ़ को बीच में रखें; ऊपर और नीचे के उभरे हिस्सों को कटने से बचाने के लिए अतिरिक्त जगह रखें।

<details>
<summary>Python: ग्लिफ़ का शुरू से अंत तक सामान्यीकरण और मिलान (रास्टर हैश + SSIM)</summary>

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

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>लेआउट/EPUB पुनर्निर्माण के अनुमानित नियम

स्रोत रिपोर्ट ने पुनर्निर्मित दस्तावेज़ का फ़ॉर्मैटिंग बनाए रखने के लिए रन ज्यामिति, शैली फ़ील्ड और लिंक मेटाडेटा का उपयोग किया।<sup>[[1]](#references)</sup>

- पैराग्राफ़ ब्रेक: यदि अगले रन का शीर्ष Y, पिछले लाइन के आधार-स्तर से एक सीमा से अधिक आगे हो (फ़ॉन्ट आकार के सापेक्ष), तो नया पैराग्राफ़ शुरू करें।<sup>[[1]](#references)</sup>
- संरेखण: बाएँ-संरेखित पैराग्राफ़ के लिए समान बाएँ X वाले रन को समूहित करें; सममित हाशियों से केंद्र-संरेखित पंक्तियों का पता लगाएँ; दाएँ किनारों से दाएँ-संरेखित पंक्तियों का पता लगाएँ।
- शैली: `fontStyle`/`fontWeight` के ज़रिए इटैलिक/बोल्ड बनाए रखें; शीर्षकों और मुख्य पाठ का अनुमान लगाने के लिए `fontSize` के समूहों के अनुसार CSS क्लास बदलें।
- लिंक: यदि रन में लिंक मेटाडेटा (उदाहरण के लिए, `positionId`) शामिल हो, तो एंकर और आंतरिक href बनाएँ।

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>SVG के एंटी-स्क्रैपिंग पाथ ट्रिक्स को कम करना

- `fill-rule: nonzero` वाले भरे हुए पाथ और उचित रेंडरर (CairoSVG, resvg) का उपयोग करें। पाथ टोकन के सामान्यीकरण पर निर्भर न रहें।<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- स्ट्रोक रेंडरिंग से बचें; सूक्ष्म सापेक्ष चालों से पैदा होने वाली बारीक रेखाओं की कलाकृतियों से बचने के लिए ठोस भरे हुए आकारों पर ध्यान दें।
- हर रेंडर के लिए स्थिर viewBox बनाए रखें, ताकि समान आकार अलग-अलग बैचों में लगातार एक जैसे रास्टराइज़ हों।

## <span class="translation-source-anchor" id="performance-notes"></span>प्रदर्शन संबंधी टिप्पणियाँ

- व्यवहार में, किताबों में कुछ सौ ही अद्वितीय ग्लिफ़ होते हैं (उदाहरण के लिए, लिगेचर सहित ~361)। SSIM परिणामों को परसेप्चुअल हैश के आधार पर कैश करें।<sup>[[1]](#references)</sup>
- शुरुआती पहचान के बाद, आगे के बैच मुख्यतः ज्ञात हैश का फिर से उपयोग करते हैं; डिकोडिंग की गति I/O से सीमित हो जाती है।
- उद्धृत रिपोर्ट में औसत SSIM लगभग 0.95 देखा गया; कम स्कोर वाले मिलानों को मैन्युअल समीक्षा के लिए चिह्नित करें।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>अन्य व्यूअर पर लागू करना

Kindle का वर्कफ़्लो संकेत देता है कि समान व्यूअर भी इसी सामान्यीकरण के लिए उपयुक्त हो सकते हैं, यदि वे:<sup>[[1]](#references)</sup>
- अनुरोध-विशिष्ट संख्यात्मक ID के साथ स्थिति-निर्धारित ग्लिफ़ रन लौटाते हों
- प्रति-अनुरोध वेक्टर ग्लिफ़ (SVG पाथ या सबसेट फ़ॉन्ट) भेजते हों
- प्रति अनुरोध पृष्ठों की सीमा

…को इसी सामान्यीकरण से संभाला जा सकता है:
- प्रति-अनुरोध आकृतियों को रास्टराइज़ करें → परसेप्चुअल हैश → आकृति ID
- प्रत्येक फ़ॉन्ट वैरिएंट के लिए संभावित ग्लिफ़/लिगेचर का एटलस
- अक्षर निर्धारित करने के लिए SSIM (या समान परसेप्चुअल मेट्रिक)
- रन आयतों/शैलियों से लेआउट का पुनर्निर्माण करें

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>न्यूनतम अधिग्रहण उदाहरण (रूपरेखा)

रीडर द्वारा `/renderer/render` का अनुरोध करते समय इस्तेमाल किए गए सटीक हेडर, कुकी और टोकन कैप्चर करने के लिए अपने ब्राउज़र के DevTools का उपयोग करें। फिर उन्हें किसी स्क्रिप्ट या curl से दोहराएँ।<sup>[[1]](#references)</sup> उदाहरण रूपरेखा:

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

रीडर के अनुरोधों से मेल खाने के लिए पैरामीटर (बुक ASIN, पेज विंडो, व्यूपोर्ट) समायोजित करें। प्रति अनुरोध 5 पृष्ठों की सीमा की अपेक्षा रखें।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>प्राप्त किए जा सकने वाले परिणाम

- परसेप्चुअल हैशिंग के ज़रिए 100+ यादृच्छिक वर्णमालाओं को एक ही ग्लिफ़ स्पेस में समेटें।<sup>[[1]](#references)</sup>
- उद्धृत 920-पृष्ठीय परीक्षण में, औसतन 0.9527 SSIM के साथ 361 विशिष्ट ग्लिफ़ का मिलान किया गया (100%)।<sup>[[1]](#references)</sup>
- स्रोत रिपोर्ट में पुनर्निर्मित EPUB को मूल से लगभग अप्रभेद्य बताया गया है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [मैंने Amazon के Kindle वेब ऑब्फ़स्केशन को कैसे रिवर्स किया, क्योंकि उनका ऐप बेकार था (Pixelmelt)](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG – SVG से PNG रेंडरर](https://cairosvg.org/)
- [3] [imagehash – परसेप्चुअल इमेज हैशिंग (pHash)](https://pypi.org/project/ImageHash/)
- [4] [scikit-image – स्ट्रक्चरल सिमिलैरिटी इंडेक्स (SSIM)](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 – फ़िल प्रॉपर्टीज़](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg – SVG रेंडरिंग लाइब्रेरी](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
