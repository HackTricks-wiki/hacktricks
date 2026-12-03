# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>SVG/字体字形分析与 Web DRM 混淆还原（栅格哈希 + SSIM）

{{#include ../../../banners/hacktricks-training.md}}

本页介绍实用技术，用于从网页阅读器中还原文本。这些阅读器会发送经过定位的字形序列，以及每次请求对应的矢量字形定义（SVG 路径），并且会为每次请求随机化字形 ID，以防止抓取。核心思路是忽略请求级别的数字字形 ID，通过栅格哈希为视觉形状生成指纹，然后将形状与参考字体图集进行 SSIM 比对，从而映射到对应字符。同样的方法或许也适用于具有类似保护机制的阅读器。<sup>[[1]](#references)</sup>

警告：仅可使用这些技术备份您合法拥有的内容，并遵守适用法律及相关条款。

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>获取数据（示例：Kindle Cloud Reader）

观察到的端点：<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

每个会话所需材料：<sup>[[1]](#references)</sup>
- 浏览器会话 Cookie（正常的 Amazon 登录）
- 通过 startReading API 调用获取的渲染令牌
- 渲染器使用的额外 ADP 会话令牌

行为：<sup>[[1]](#references)</sup>
- 每次请求只要携带与浏览器等效的标头和 Cookie，返回的就是一个仅包含 5 页内容的 TAR 归档文件。
- 对于篇幅较长的书籍，需要分多批获取；每批都会使用不同的随机字形 ID 映射。

典型的 TAR 内容：<sup>[[1]](#references)</sup>
- page_data_0_4.json — 以字形 ID 序列（而非 Unicode）表示的定位文本片段
- glyphs.json — 每个字形及 fontFamily 对应的请求级别 SVG 路径定义
- toc.json — 目录
- metadata.json — 书籍元数据
- location_map.json — 逻辑位置→视觉位置映射

页面片段结构示例：<sup>[[1]](#references)</sup>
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

glyphs.json 条目示例：<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

反抓取路径技巧说明：<sup>[[1]](#references)</sup>
- 路径中可能包含微小的相对移动（例如 `m3,1 m1,6 m-4,-7`），这会令许多矢量解析器和简单的路径采样方法难以处理。
- 始终使用稳健的 SVG 引擎（例如 CairoSVG）渲染填充的完整路径，而不要进行命令或坐标差分。

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>朴素解码为何会失败

- 每个请求都会随机替换字形：字形 ID→字符的映射每批都会变化；ID 在全局范围内毫无意义。<sup>[[1]](#references)</sup>
- 直接比较 SVG 坐标很不可靠：相同形状在不同请求中可能有不同的数值坐标或命令编码。<sup>[[1]](#references)</sup>
- 对孤立字形进行 OCR 的效果很差（≈50%），容易混淆标点和形近字形，而且无法识别连字。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>有效流程：与请求无关的字形规范化与映射

1) 栅格化每个请求中的 SVG 字形
- 为每个字形构建一个最简 SVG 文档，其中包含给定的 `path`，然后使用 CairoSVG 或能够处理棘手路径序列的同类引擎，将其渲染到固定画布（例如 512×512）上。<sup>[[1]](#references)[[2]](#references)</sup>
- 渲染为白底黑色填充；避免使用描边，以消除依赖渲染器和抗锯齿产生的伪影。

2) 使用感知哈希识别跨请求的相同字形
- 为每张字形图像计算感知哈希（例如使用 `imagehash.phash` 计算 pHash）。<sup>[[3]](#references)</sup>
- 将哈希视为稳定 ID：不同请求中的相同视觉形状会得到相同的感知哈希，从而绕过随机 ID。

3) 生成参考字体字形集
- 下载目标 TTF/OTF 字体（例如 Bookerly 的常规、斜体、粗体和粗斜体）。<sup>[[1]](#references)</sup>
- 为 A–Z、a–z、0–9、标点符号、特殊符号（长短破折号、引号）以及明确的连字生成候选字形：`ff`、`fi`、`fl`、`ffi`、`ffl`。
- 为每种字体样式（常规、斜体、粗体、粗斜体）分别保留字形集。
- 如果需要达到连字级别的字形保真度，请使用合适的文本整形器（HarfBuzz）；如果直接渲染连字字符串并由整形引擎进行解析，使用 Pillow ImageFont 简单栅格化也可能足够。

4) 使用 SSIM 进行视觉相似度匹配
- 对于每张未知字形图像，计算其与所有字体样式字形集中的所有候选图像之间的 SSIM（结构相似性指数）。<sup>[[4]](#references)</sup>
- 将其映射为得分最高的匹配项对应的字符串。与逐像素精确比较相比，SSIM 更能适应细微的抗锯齿、缩放和坐标差异。<sup>[[1]](#references)[[4]](#references)</sup>

5) 边缘情况处理与重建
- 如果某个字形映射到连字（多个字符），则在解码时将其展开。<sup>[[1]](#references)</sup>
- 利用运行矩形（上、左、右、下）推断段落分隔（Y 轴差值）、对齐方式（X 轴规律）、样式和字号。<sup>[[1]](#references)</sup>
- 序列化为 HTML/EPUB，同时保留 `fontStyle`、`fontWeight`、`fontSize` 和内部链接。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>实施技巧

- 在计算哈希和 SSIM 之前，将所有图像归一化为相同尺寸和灰度。
- 按感知哈希缓存结果，避免在不同批次中对重复字形重复计算 SSIM。
- 使用高质量的栅格尺寸（例如 256–512 px）以提高区分度；根据需要在计算 SSIM 前缩小图像，加快处理速度。
- 如果使用 Pillow 渲染 TTF 候选字形，请设置相同的画布尺寸并将字形居中；添加留白以免裁切上伸部或下伸部。

<details>
<summary>Python：端到端字形归一化与匹配（栅格哈希 + SSIM）</summary>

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

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>版面/EPUB 重建启发式方法

源报告使用文本运行几何信息、样式字段和链接元数据，来保留重建文档的格式。<sup>[[1]](#references)</sup>

- 段落分隔：如果下一文本运行的顶部 Y 坐标超过前一行基线一定阈值（相对于字体大小），则开始新段落。<sup>[[1]](#references)</sup>
- 对齐方式：将左侧 X 坐标相近的文本归为左对齐段落；根据对称边距识别居中行；根据右边缘识别右对齐行。
- 样式：通过 `fontStyle`/`fontWeight` 保留斜体/粗体；按 `fontSize` 分桶设置不同的 CSS 类，以近似呈现标题与正文。
- 链接：如果文本运行包含链接元数据（例如 `positionId`），则生成锚点和内部 href。

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>缓解 SVG 反爬虫路径技巧

- 使用带 `fill-rule: nonzero` 的填充路径，并采用合适的渲染器（CairoSVG、resvg）。不要依赖路径标记的规范化。<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- 避免描边渲染；专注于纯色填充，以规避微小相对位移造成的细线瑕疵。
- 每次渲染都使用稳定的 viewBox，确保相同形状在不同批次中栅格化结果一致。

## <span class="translation-source-anchor" id="performance-notes"></span>性能注意事项

- 实际上，书籍中的唯一字形通常只有几百个（例如包含连字在内约 361 个）。按感知哈希缓存 SSIM 结果。<sup>[[1]](#references)</sup>
- 完成初始识别后，后续批次主要会重复使用已知哈希；解码过程将受 I/O 限制。
- 引用的报告测得 SSIM 平均值约为 0.95；应将得分较低的匹配项标记出来，以供人工检查。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>推广到其他阅读器

Kindle 工作流程表明，类似的阅读器可能也适用于相同的归一化方法，前提是它们：<sup>[[1]](#references)</sup>
- 返回带有请求级数字 ID 的定位字形运行
- 按请求提供矢量字形（SVG 路径或子集字体）
- 每次请求的页面上限

……可以通过相同的规范化方式处理：
- 按请求栅格化形状 → 感知哈希 → 形状 ID
- 为每种字体变体建立候选字形/连字图集
- 使用 SSIM（或类似的感知指标）分配字符
- 根据文本片段矩形/样式重建布局

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>最简获取示例（示意）

使用浏览器的开发者工具捕获阅读器请求 `/renderer/render` 时使用的确切标头、Cookie 和令牌。然后通过脚本或 curl 复现这些信息。<sup>[[1]](#references)</sup> 示例概要：

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

调整参数（图书 ASIN、页面范围、视口），使其与阅读器的请求相匹配。每次请求最多处理 5 页。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>可实现的结果

- 通过感知哈希，将 100 多种随机化字母表归并到单一字形空间。<sup>[[1]](#references)</sup>
- 在所引用的 920 页测试中，匹配到 361 个唯一字形（100%），平均 SSIM 为 0.9527。<sup>[[1]](#references)</sup>
- 来源报告称，重建后的 EPUB 与原版几乎无法区分。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [我如何逆向分析亚马逊 Kindle 网页版的混淆机制，因为他们的应用太烂了（Pixelmelt）](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG – SVG 转 PNG 渲染器](https://cairosvg.org/)
- [3] [imagehash – 感知图像哈希（pHash）](https://pypi.org/project/ImageHash/)
- [4] [scikit-image – 结构相似性指数（SSIM）](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 – 填充属性](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg – SVG 渲染库](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
