# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>Аналіз гліфів SVG/шрифтів і деобфускація вебзахисту DRM (хешування растрових зображень + SSIM)

{{#include ../../../banners/hacktricks-training.md}}

На цій сторінці описано практичні методи відновлення тексту з вебрідерів, які передають позиціоновані послідовності гліфів і векторні визначення гліфів для кожного запиту (контури SVG), а також рандомізують ідентифікатори гліфів для кожного запиту, щоб запобігти скрейпінгу. Основна ідея полягає в тому, щоб ігнорувати числові ідентифікатори гліфів, прив’язані до конкретного запиту, та ідентифікувати візуальні форми за допомогою растрового хешування, а потім зіставляти форми із символами за допомогою SSIM порівняно з атласом еталонного шрифту. Цей підхід може бути застосовним і до програм перегляду з подібними засобами захисту.<sup>[[1]](#references)</sup>

Попередження: застосовуйте ці методи лише для резервного копіювання вмісту, який вам законно належить, і з дотриманням чинного законодавства та умов використання.

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>Отримання даних (приклад: Kindle Cloud Reader)

Спостережувана кінцева точка:<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

Матеріали, потрібні для кожного сеансу:<sup>[[1]](#references)</sup>
- Файли cookie сеансу браузера (звичайний вхід в обліковий запис Amazon)
- Токен рендерингу з виклику API startReading
- Додатковий токен сеансу ADP, який використовує засіб рендерингу

Поведінка:<sup>[[1]](#references)</sup>
- Кожен запит, надісланий із заголовками та файлами cookie, еквівалентними браузерним, повертає архів TAR, обмежений 5 сторінками.
- Для великої книги знадобиться багато пакетів; у кожному пакеті використовується інше рандомізоване зіставлення ідентифікаторів гліфів.

Типовий вміст TAR:<sup>[[1]](#references)</sup>
- page_data_0_4.json — позиціоновані фрагменти тексту у вигляді послідовностей ідентифікаторів гліфів (не Unicode)
- glyphs.json — визначення контурів SVG для кожного гліфа та fontFamily, унікальні для кожного запиту
- toc.json — зміст
- metadata.json — метадані книги
- location_map.json — зіставлення логічних і візуальних позицій

Приклад структури фрагмента сторінки:<sup>[[1]](#references)</sup>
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

Приклад запису у glyphs.json:<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

Примітки щодо прийомів обходу скрейпінгу, пов’язаних із контурами:<sup>[[1]](#references)</sup>
- Контури можуть містити мікропереміщення відносними координатами (наприклад, `m3,1 m1,6 m-4,-7`), які ускладнюють роботу багатьох векторних парсерів і наївних методів вибірки точок контуру.
- Завжди відображайте заповнені цілісні контури за допомогою надійного рушія SVG (наприклад, CairoSVG), а не порівнюйте команди й координати.

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>Чому наївне декодування не працює

- Рандомізована підстановка гліфів для кожного запиту: відповідність «ID гліфа → символ» змінюється в кожному пакеті; ID не мають глобального значення.<sup>[[1]](#references)</sup>
- Безпосереднє порівняння координат SVG — ненадійний метод: однакові фігури можуть відрізнятися числовими координатами або кодуванням команд у різних запитах.<sup>[[1]](#references)</sup>
- OCR окремих гліфів працює погано (≈50%), плутає пунктуацію та схожі гліфи й не враховує лігатури.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>Робочий конвеєр: нормалізація та зіставлення гліфів незалежно від запиту

1) Растеризація SVG-гліфів для кожного запиту
- Створіть мінімальний SVG-документ для кожного гліфа, використовуючи наданий `path`, і візуалізуйте його на полотні фіксованого розміру (наприклад, 512×512) за допомогою CairoSVG або рівноцінного рушія, який обробляє складні послідовності контурів.<sup>[[1]](#references)[[2]](#references)</sup>
- Візуалізуйте чорним заповненням на білому тлі; уникайте обведень, щоб усунути артефакти, залежні від рушія та згладжування.

2) Перцептивне хешування для ідентифікації між запитами
- Обчисліть перцептивний хеш (наприклад, pHash за допомогою `imagehash.phash`) для кожного зображення гліфа.<sup>[[3]](#references)</sup>
- Вважайте хеш стабільним ідентифікатором: однакова візуальна форма в різних запитах матиме однаковий перцептивний хеш, що нівелює рандомізацію ID.

3) Створення еталонного атласу шрифтів
- Завантажте цільові шрифти TTF/OTF (наприклад, Bookerly звичайний/курсив/жирний/жирний курсив).<sup>[[1]](#references)</sup>
- Відобразіть варіанти для A–Z, a–z, 0–9, пунктуації, спеціальних знаків (коротке й довге тире, лапки) та явних лігатур: `ff`, `fi`, `fl`, `ffi`, `ffl`.
- Зберігайте окремі атласи для кожного варіанта шрифту (звичайний/курсив/жирний/жирний курсив).
- Використовуйте належний рушій формування тексту (HarfBuzz), якщо потрібна точність на рівні гліфів для лігатур; простої растеризації за допомогою Pillow ImageFont може бути достатньо, якщо безпосередньо відобразити рядки з лігатурами й рушій формування тексту їх обробить.

4) Зіставлення візуальної подібності за допомогою SSIM
- Для кожного невідомого зображення гліфа обчисліть SSIM (індекс структурної подібності) для порівняння з усіма зображеннями-кандидатами в усіх атласах варіантів шрифтів.<sup>[[4]](#references)</sup>
- Призначте рядок символів найкращого збігу. SSIM краще за точне попіксельне порівняння враховує незначні відмінності згладжування, масштабу й координат.<sup>[[1]](#references)[[4]](#references)</sup>

5) Обробка країв і відтворення
- Якщо гліф відповідає лігатурі (кільком символам), розгорніть її під час декодування.<sup>[[1]](#references)</sup>
- Використовуйте прямокутники фрагментів (верх/ліворуч/праворуч/низ), щоб визначати розриви абзаців (різницю Y), вирівнювання (закономірності X), стиль і розміри.<sup>[[1]](#references)</sup>
- Серіалізуйте в HTML/EPUB, зберігаючи `fontStyle`, `fontWeight`, `fontSize` та внутрішні посилання.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>Поради щодо реалізації

- Перед хешуванням і обчисленням SSIM нормалізуйте всі зображення до однакового розміру та відтінків сірого.
- Кешуйте результати за перцептивним хешем, щоб не обчислювати SSIM повторно для однакових гліфів у різних пакетах.
- Для кращого розрізнення використовуйте растр високої якості (наприклад, 256–512 px); за потреби зменшуйте розмір перед обчисленням SSIM, щоб пришвидшити його.
- Якщо для рендерингу кандидатів TTF використовуєте Pillow, задайте однаковий розмір полотна та розташуйте гліф по центру; додайте поля, щоб не обрізати верхні й нижні виносні елементи.

<details>
<summary>Python: наскрізна нормалізація та зіставлення гліфів (хешування растра + SSIM)</summary>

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

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>Евристики реконструкції макета/EPUB

У вихідному звіті для збереження форматування реконструйованого документа використовували геометрію фрагментів тексту, поля стилю та метадані посилань.<sup>[[1]](#references)</sup>

- Розриви абзаців: якщо координата Y верхнього краю наступного фрагмента перевищує базову лінію попереднього рядка на порогове значення (відносно розміру шрифту), починайте новий абзац.<sup>[[1]](#references)</sup>
- Вирівнювання: групуйте абзаци за близькими координатами лівого краю X для вирівнювання ліворуч; визначайте центровані рядки за симетричними полями, а вирівнювання праворуч — за правими краями.
- Стилізація: зберігайте курсив і жирний шрифт за допомогою `fontStyle`/`fontWeight`; варіюйте класи CSS за діапазонами `fontSize`, щоб наблизити вигляд заголовків до основного тексту.
- Посилання: якщо фрагменти містять метадані посилання (наприклад, `positionId`), створюйте якорі та внутрішні href.

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>Як протидіяти хитрощам із контурами SVG для обходу скрейпінгу

- Використовуйте заповнені контури з `fill-rule: nonzero` і належним засобом рендерингу (CairoSVG, resvg). Не покладайтеся на нормалізацію токенів контуру.<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- Уникайте рендерингу обведень; використовуйте суцільні заливки, щоб уникнути артефактів у вигляді надтонких ліній, спричинених мікропереміщеннями відносних координат.
- Для кожного рендерингу використовуйте стабільний viewBox, щоб однакові форми раструвалися однаково в різних пакетах.

## <span class="translation-source-anchor" id="performance-notes"></span>Примітки щодо продуктивності

- На практиці в книжках зазвичай трапляється кілька сотень унікальних гліфів (наприклад, близько 361 з урахуванням лігатур). Кешуйте результати SSIM за перцептивним хешем.<sup>[[1]](#references)</sup>
- Після початкового виявлення в наступних пакетах переважно повторно використовуються відомі хеші; декодування стає обмеженим швидкістю введення-виведення.
- У цитованому звіті середнє значення SSIM становило близько 0,95; збіги з низькими оцінками позначайте для ручної перевірки.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>Узагальнення для інших засобів перегляду

Робочий процес Kindle дає підстави вважати, що подібні засоби перегляду можна нормалізувати так само, якщо вони:<sup>[[1]](#references)</sup>
- повертають позиціоновані фрагменти гліфів із числовими ідентифікаторами, призначеними для запиту
- передають векторні гліфи для кожного запиту (контури SVG або підмножини шрифтів)
- сторінок за запит

…можна обробити за допомогою тієї самої нормалізації:
- Растеризація форм для кожного запиту → перцептивний хеш → ідентифікатор форми
- Атлас потенційних гліфів/лігатур для кожного варіанта шрифту
- SSIM (або подібна перцептивна метрика) для призначення символів
- Відновлення макета за прямокутниками текстових фрагментів і стилями

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>Мінімальний приклад отримання даних (схематично)

За допомогою інструментів розробника браузера зафіксуйте точні заголовки, файли cookie й токени, які рідер використовує під час запиту `/renderer/render`. Потім відтворіть їх у скрипті або за допомогою curl.<sup>[[1]](#references)</sup> Приблизний план:

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

Налаштуйте параметри (ASIN книги, діапазон сторінок, область перегляду), щоб вони відповідали запитам рідера. Очікуйте обмеження — 5 сторінок на запит.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>Досяжні результати

- Звести понад 100 рандомізованих абеток до єдиного набору гліфів за допомогою перцептивного хешування.<sup>[[1]](#references)</sup>
- У згаданому тесті на 920 сторінках зіставлено 361 унікальний гліф (100%) із середнім SSIM 0,9527.<sup>[[1]](#references)</sup>
- У звіті проєкту відновлений EPUB описано як майже невідрізний від оригіналу.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Як я здійснив реверс-інжиніринг обфускації Kindle Web від Amazon, бо їхній застосунок був жахливим (Pixelmelt)](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG — засіб перетворення SVG на PNG](https://cairosvg.org/)
- [3] [imagehash — перцептивне хешування зображень (pHash)](https://pypi.org/project/ImageHash/)
- [4] [scikit-image — індекс структурної подібності (SSIM)](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 — властивості заливки](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg — бібліотека для рендерингу SVG](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
