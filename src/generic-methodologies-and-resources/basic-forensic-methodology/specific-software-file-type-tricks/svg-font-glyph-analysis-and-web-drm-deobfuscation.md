# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>SVG/Yazı Tipi Glif Analizi ve Web DRM Gizleme Tekniklerini Çözme (Raster Özetleme + SSIM)

{{#include ../../../banners/hacktricks-training.md}}

Bu sayfada, konumlandırılmış glif dizilerini ve istek başına vektör glif tanımlarını (SVG yolları) birlikte sunan ve kazımayı önlemek için glif kimliklerini her istekte rastgeleleştiren web okuyucularındaki metni kurtarmaya yönelik pratik teknikler açıklanmaktadır. Temel fikir, isteğe özgü sayısal glif kimliklerini göz ardı edip raster özetleme yoluyla görsel şekillerin parmak izini çıkarmak, ardından şekilleri bir referans yazı tipi atlasıyla SSIM karşılaştırması yaparak karakterlerle eşleştirmektir. Aynı yaklaşım, benzer korumalara sahip görüntüleyicilere de uygulanabilir.<sup>[[1]](#references)</sup>

Uyarı: Bu teknikleri yalnızca yasal olarak sahip olduğunuz içerikleri yedeklemek ve yürürlükteki yasalara ve koşullara uymak amacıyla kullanın.

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>Veri edinme (örnek: Kindle Cloud Reader)

Gözlemlenen uç nokta:<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

Oturum başına gerekli malzemeler:<sup>[[1]](#references)</sup>
- Tarayıcı oturumu çerezleri (normal Amazon oturum açma bilgileri)
- startReading API çağrısından alınan işleme belirteci
- İşleyici tarafından kullanılan ek ADP oturum belirteci

Davranış:<sup>[[1]](#references)</sup>
- Tarayıcıyla eşdeğer başlıklar ve çerezlerle gönderilen her istek, en fazla 5 sayfayla sınırlı bir TAR arşivi döndürür.
- Uzun bir kitap için çok sayıda gruba ihtiyacınız olacak; her grup, glif kimliklerinin farklı bir rastgele eşlemesini kullanır.

Tipik TAR içeriği:<sup>[[1]](#references)</sup>
- page_data_0_4.json — glif kimlikleri dizileri biçiminde konumlandırılmış metin dizileri (Unicode değil)
- glyphs.json — her glif ve fontFamily için istek başına SVG yol tanımları
- toc.json — içindekiler tablosu
- metadata.json — kitap üst verileri
- location_map.json — mantıksal→görsel konum eşlemeleri

Örnek sayfa dizisi yapısı:<sup>[[1]](#references)</sup>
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

Örnek glyphs.json girdisi:<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

Kazımayı önlemeye yönelik yol hileleri hakkında notlar:<sup>[[1]](#references)</sup>
- Yollar, birçok vektör ayrıştırıcısını ve saf yol örnekleme yöntemlerini şaşırtan küçük göreli hareketler içerebilir (ör. `m3,1 m1,6 m-4,-7`).
- Doldurulmuş tam yolları, komut/koordinat farklarını karşılaştırmak yerine her zaman sağlam bir SVG motoruyla (ör. CairoSVG) işleyin.

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>Saf kod çözme neden başarısız olur?

- İstek başına rastgeleleştirilmiş glif değiştirme: glif kimliği→karakter eşlemesi her grupta değişir; kimliklerin genel olarak hiçbir anlamı yoktur.<sup>[[1]](#references)</sup>
- SVG koordinatlarını doğrudan karşılaştırmak kırılgandır: özdeş şekiller, her istekte farklı sayısal koordinatlara veya komut kodlamalarına sahip olabilir.<sup>[[1]](#references)</sup>
- Yalıtılmış gliflerde OCR kötü performans gösterir (≈%50), noktalama işaretlerini ve birbirine benzeyen glifleri karıştırır, ayrıca bitişik harfleri göz ardı eder.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>İşleyen işlem hattı: istekten bağımsız glif normalleştirme ve eşleme

1) İstek başına SVG gliflerini rasterleştirin
- Sağlanan `path` ile her glif için minimal bir SVG belgesi oluşturun ve CairoSVG ya da zorlayıcı yol dizilerini işleyebilen eşdeğer bir motor kullanarak sabit bir tuvale (ör. 512×512) dönüştürün.<sup>[[1]](#references)[[2]](#references)</sup>
- Siyah dolguyu beyaz zemin üzerinde oluşturun; oluşturucuya ve kenar yumuşatmaya bağlı bozulmaları ortadan kaldırmak için kontur kullanmayın.

2) İstekler arası kimlik için algısal karma
- Her glif görüntüsünün algısal karmasını (ör. `imagehash.phash` aracılığıyla pHash) hesaplayın.<sup>[[3]](#references)</sup>
- Karmayı kararlı bir kimlik olarak kullanın: İstekler arasındaki aynı görsel şekil aynı algısal karmaya indirgenir ve rastgeleleştirilmiş kimlikleri etkisiz kılar.

3) Referans yazı tipi atlası oluşturma
- Hedef TTF/OTF yazı tiplerini indirin (ör. Bookerly normal/italik/kalın/kalın-italik).<sup>[[1]](#references)</sup>
- A–Z, a–z, 0–9, noktalama işaretleri, özel işaretler (em/en çizgileri, tırnak işaretleri) ve açıkça belirtilmiş bitişik harfler için adayları oluşturun: `ff`, `fi`, `fl`, `ffi`, `ffl`.
- Her yazı tipi çeşidi için ayrı atlaslar tutun (normal/italik/kalın/kalın-italik).
- Bitişik harflerde glif düzeyinde doğruluk istiyorsanız uygun bir metin şekillendirici (HarfBuzz) kullanın; bitişik harf dizelerini doğrudan oluşturur ve şekillendirme motorunun bunları çözüme kavuşturmasını sağlarsanız Pillow ImageFont ile basit rasterleştirme yeterli olabilir.

4) SSIM ile görsel benzerlik eşleştirmesi
- Bilinmeyen her glif görüntüsü için tüm yazı tipi çeşidi atlaslarındaki bütün adaylarla SSIM'yi (Yapısal Benzerlik İndeksi) hesaplayın.<sup>[[4]](#references)</sup>
- En yüksek puanı alan eşleşmenin karakter dizisini atayın. SSIM; küçük kenar yumuşatma, ölçek ve koordinat farklılıklarını piksel düzeyinde birebir karşılaştırmalardan daha iyi tolere eder.<sup>[[1]](#references)[[4]](#references)</sup>

5) Kenarların işlenmesi ve yeniden oluşturma
- Bir glif bir bitişik harfe (birden fazla karakter) eşleniyorsa, kod çözme sırasında bunu genişletin.<sup>[[1]](#references)</sup>
- Paragraf sonlarını (Y farkları), hizalamayı (X örüntüleri), stili ve boyutları çıkarsamak için satır dikdörtgenlerini (üst/sol/sağ/alt) kullanın.<sup>[[1]](#references)</sup>
- `fontStyle`, `fontWeight`, `fontSize` ve dahili bağlantıları koruyarak HTML/EPUB biçiminde serileştirin.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>Uygulama ipuçları

- Karma ve SSIM hesaplamadan önce tüm görselleri aynı boyuta getirin ve gri tonlamaya dönüştürün.
- Farklı gruplardaki yinelenen glifler için SSIM'i yeniden hesaplamamak üzere algısal karma değerine göre önbelleğe alın.
- Daha iyi ayırt etme için yüksek kaliteli bir raster boyutu (ör. 256–512 px) kullanın; hızlandırmak için SSIM öncesinde gerektiği kadar küçültün.
- TTF adaylarını işlemek için Pillow kullanıyorsanız aynı tuval boyutunu ayarlayın ve glifi ortalayın; üst ve alt uzantıların kırpılmasını önlemek için kenar boşluğu bırakın.

<details>
<summary>Python: uçtan uca glif normalleştirme ve eşleştirme (raster karma + SSIM)</summary>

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

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>Düzen/EPUB yeniden oluşturma sezgisel yöntemleri

Kaynak rapor, yeniden oluşturulan belgenin biçimlendirmesini korumak için satır geometrisini, stil alanlarını ve bağlantı meta verilerini kullandı.<sup>[[1]](#references)</sup>

- Paragraf sonları: Sonraki satırın üst Y değeri, önceki satırın taban çizgisini yazı tipi boyutuna göre belirlenen bir eşikten fazla aşıyorsa yeni bir paragraf başlatın.<sup>[[1]](#references)</sup>
- Hizalama: Sola hizalanmış paragraflar için sol X değeri benzer olanları gruplayın; simetrik kenar boşluklarından ortalanmış satırları, sağ kenarlardan ise sağa hizalanmış satırları belirleyin.
- Biçimlendirme: `fontStyle`/`fontWeight` aracılığıyla italik/kalın biçimi koruyun; başlıkları gövdeden ayıracak yaklaşık bir görünüm için `fontSize` aralıklarına göre CSS sınıflarını değiştirin.
- Bağlantılar: Satırlar bağlantı meta verisi (ör. `positionId`) içeriyorsa bağlantı öğeleri ve dahili href'ler oluşturun.

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>SVG'de kazımayı engelleme amaçlı yol hilelerini etkisizleştirme

- `fill-rule: nonzero` kullanan dolu yollar ve uygun bir işleyici (CairoSVG, resvg) kullanın. Yol belirteçlerini normalleştirmeye güvenmeyin.<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- Mikro düzeydeki göreli hareketlerin neden olduğu ince çizgi kusurlarını önlemek için kontur oluşturmaktan kaçının; dolu şekillere odaklanın.
- Aynı şekillerin farklı gruplarda tutarlı biçimde rasterleştirilmesi için her işlemede sabit bir viewBox kullanın.

## <span class="translation-source-anchor" id="performance-notes"></span>Performans notları

- Uygulamada kitaplarda birkaç yüz benzersiz glif bulunur (ör. bitişik harfler dahil yaklaşık 361). SSIM sonuçlarını algısal karma değerine göre önbelleğe alın.<sup>[[1]](#references)</sup>
- İlk keşiften sonra sonraki gruplar çoğunlukla bilinen karma değerlerini yeniden kullanır; kod çözme işlemi G/Ç sınırına dayanır.
- Atıfta bulunulan raporda ortalama SSIM değeri yaklaşık 0,95 olarak gözlemlenmiştir; düşük puanlı eşleşmeleri elle inceleme için işaretleyin.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>Diğer görüntüleyicilere genelleme

Kindle iş akışı, benzer görüntüleyicilerde aşağıdaki koşullarda aynı normalleştirmenin işe yarayabileceğini gösteriyor:<sup>[[1]](#references)</sup>
- istek kapsamındaki sayısal kimliklerle konumlandırılmış glif satırları döndürmeleri
- istek başına vektör glifler (SVG yolları veya alt küme yazı tipleri) göndermeleri
- istek başına sayfa sınırı

…aynı normalleştirme yöntemiyle işlenebilir:
- İstek başına şekilleri rasterleştir → algısal özet → şekil kimliği
- Her yazı tipi varyantı için aday glif/ligatür atlası
- Karakterleri eşleştirmek için SSIM (veya benzer bir algısal metrik)
- Düzeni çalışma dikdörtgenlerinden/stillerinden yeniden oluşturma

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>En küçük edinim örneği (taslak)

Okuyucunun `/renderer/render` isteğinde kullandığı tam üstbilgileri, çerezleri ve belirteçleri yakalamak için tarayıcınızın Geliştirici Araçları'nı kullanın. Ardından bunları bir betikten veya curl ile taklit edin.<sup>[[1]](#references)</sup> Örnek taslak:

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

Parametreleri (kitap ASIN'i, sayfa aralığı, görüntü alanı) okuyucunun istekleriyle eşleşecek şekilde ayarlayın. İstek başına 5 sayfa sınırı olduğunu göz önünde bulundurun.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>Elde edilebilecek sonuçlar

- 100'den fazla rastgeleleştirilmiş alfabeyi algısal özetleme yoluyla tek bir glif uzayında birleştirin.<sup>[[1]](#references)</sup>
- Belirtilen 920 sayfalık testte, ortalama SSIM değeri 0,9527 olan 361 benzersiz glif (%100) eşleştirildi.<sup>[[1]](#references)</sup>
- Kaynak raporda, yeniden oluşturulan EPUB'un orijinalinden neredeyse ayırt edilemez olduğu belirtiliyor.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Amazon'un Kindle Web Gizlemesini Nasıl Tersine Mühendislikle Çözdüm (Çünkü Uygulamaları Berbattı) (Pixelmelt)](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG – SVG'den PNG'ye dönüştürücü](https://cairosvg.org/)
- [3] [imagehash – Algısal görüntü özeti (pHash)](https://pypi.org/project/ImageHash/)
- [4] [scikit-image – Yapısal Benzerlik İndeksi (SSIM)](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 – Dolgu özellikleri](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg – SVG işleme kütüphanesi](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
