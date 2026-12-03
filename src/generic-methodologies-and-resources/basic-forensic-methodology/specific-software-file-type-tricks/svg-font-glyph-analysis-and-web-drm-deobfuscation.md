# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>SVG/폰트 글리프 분석 및 웹 DRM 난독화 해제(래스터 해싱 + SSIM)

{{#include ../../../banners/hacktricks-training.md}}

이 페이지에서는 위치가 지정된 글리프 런과 요청별 벡터 글리프 정의(SVG 경로)를 제공하고, 스크래핑을 방지하기 위해 요청마다 글리프 ID를 무작위화하는 웹 리더에서 텍스트를 복구하는 실용적인 기법을 설명합니다. 핵심 아이디어는 요청별 숫자 글리프 ID를 무시하고 래스터 해싱으로 시각적 형태의 지문을 만든 다음, 기준 폰트 아틀라스와 SSIM을 비교해 형태를 문자에 대응시키는 것입니다. 같은 접근 방식은 유사한 보호 기능을 갖춘 뷰어에도 적용될 수 있습니다.<sup>[[1]](#references)</sup>

경고: 이 기법은 합법적으로 소유한 콘텐츠를 관련 법률과 약관에 따라 백업하는 용도로만 사용하세요.

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>자료 수집(예: Kindle Cloud Reader)

관찰된 엔드포인트:<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

세션별 필수 자료:<sup>[[1]](#references)</sup>
- 브라우저 세션 쿠키(일반 Amazon 로그인)
- startReading API 호출에서 가져온 렌더링 토큰
- 렌더러가 사용하는 추가 ADP 세션 토큰

동작:<sup>[[1]](#references)</sup>
- 브라우저와 동등한 헤더 및 쿠키를 포함해 요청을 보내면, 매번 최대 5페이지로 제한된 TAR 아카이브가 반환됩니다.
- 긴 책은 여러 번 나누어 받아야 하며, 각 배치에는 글리프 ID의 무작위 매핑이 다르게 적용됩니다.

일반적인 TAR 구성:<sup>[[1]](#references)</sup>
- page_data_0_4.json — 글리프 ID 시퀀스로 표현된 위치 지정 텍스트 런(유니코드가 아님)
- glyphs.json — 각 글리프 및 fontFamily에 대한 요청별 SVG 경로 정의
- toc.json — 목차
- metadata.json — 도서 메타데이터
- location_map.json — 논리적 위치와 시각적 위치 간 매핑

페이지 런 구조 예시:<sup>[[1]](#references)</sup>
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

glyphs.json 항목 예시:<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

스크래핑 방지 경로 기법에 관한 참고 사항:<sup>[[1]](#references)</sup>
- 경로에는 미세한 상대 이동(예: `m3,1 m1,6 m-4,-7`)이 포함될 수 있어 많은 벡터 파서와 단순한 경로 샘플링을 혼란스럽게 합니다.
- 명령어/좌표 차이를 계산하는 대신, 채워진 완전한 경로는 항상 CairoSVG 같은 견고한 SVG 엔진으로 렌더링하세요.

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>순진한 디코딩이 실패하는 이유

- 요청마다 무작위로 글리프를 치환합니다. 글리프 ID→문자 매핑은 배치마다 바뀌므로, ID는 전역적으로 의미가 없습니다.<sup>[[1]](#references)</sup>
- SVG 좌표를 직접 비교하는 방식은 취약합니다. 요청마다 숫자 좌표나 명령어 인코딩이 달라질 수 있어 동일한 모양도 다르게 보일 수 있습니다.<sup>[[1]](#references)</sup>
- 분리된 글리프에 OCR을 적용하면 성능이 낮고(≈50%), 문장 부호와 비슷하게 생긴 글리프를 혼동하며 합자를 처리하지 못합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>작업 파이프라인: 요청에 구애받지 않는 글리프 정규화 및 매핑

1) 요청별 SVG 글리프 래스터화
- 제공된 `path`를 사용해 글리프마다 최소한의 SVG 문서를 만들고, 까다로운 경로 시퀀스를 처리하는 CairoSVG 또는 이에 준하는 엔진으로 고정 캔버스(예: 512×512)에 렌더링합니다.<sup>[[1]](#references)[[2]](#references)</sup>
- 렌더러와 앤티앨리어싱에 따라 달라지는 아티팩트를 없애려면 획은 사용하지 말고 흰색 바탕에 검은색으로 채워 렌더링합니다.

2) 요청 간 동일성 확인을 위한 지각 해시
- 각 글리프 이미지의 지각 해시(예: `imagehash.phash`를 사용한 pHash)를 계산합니다.<sup>[[3]](#references)</sup>
- 해시를 안정적인 ID로 취급합니다. 요청이 달라도 동일한 시각적 모양은 동일한 지각 해시로 통합되므로 무작위 ID 문제를 해결할 수 있습니다.

3) 참조 글꼴 아틀라스 생성
- 대상 TTF/OTF 글꼴(예: Bookerly 일반체/이탤릭체/볼드체/볼드 이탤릭체)을 다운로드합니다.<sup>[[1]](#references)</sup>
- A–Z, a–z, 0–9, 문장 부호, 특수 기호(엠 대시/엔 대시, 따옴표) 및 명시적 합자인 `ff`, `fi`, `fl`, `ffi`, `ffl`의 후보를 렌더링합니다.
- 글꼴 변형(일반체/이탤릭체/볼드체/볼드 이탤릭체)별로 아틀라스를 따로 유지합니다.
- 합자를 글리프 단위로 정확하게 처리하려면 적절한 텍스트 셰이퍼(HarfBuzz)를 사용하세요. 합자 문자열을 직접 렌더링하고 셰이핑 엔진이 이를 처리한다면 Pillow ImageFont를 사용한 단순 래스터화로도 충분할 수 있습니다.

4) SSIM을 사용한 시각적 유사도 매칭
- 알 수 없는 각 글리프 이미지에 대해 모든 글꼴 변형 아틀라스의 후보 이미지 전체와 SSIM(구조적 유사도 지수)을 계산합니다.<sup>[[4]](#references)</sup>
- 점수가 가장 높은 일치 항목의 문자 문자열을 할당합니다. SSIM은 픽셀 단위의 정확한 비교보다 작은 앤티앨리어싱, 크기 및 좌표 차이를 더 잘 흡수합니다.<sup>[[1]](#references)[[4]](#references)</sup>

5) 가장자리 처리 및 재구성
- 글리프가 합자(여러 문자)에 해당하면 디코딩 중에 이를 풀어 씁니다.<sup>[[1]](#references)</sup>
- 실행 영역의 사각형(위쪽/왼쪽/오른쪽/아래쪽)을 사용해 문단 나누기(Y 간격), 정렬(X 패턴), 스타일 및 크기를 추론합니다.<sup>[[1]](#references)</sup>
- `fontStyle`, `fontWeight`, `fontSize` 및 내부 링크를 보존하면서 HTML/EPUB으로 직렬화합니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>구현 팁

- 해싱과 SSIM을 수행하기 전에 모든 이미지를 동일한 크기의 그레이스케일로 정규화하세요.
- 배치 간에 반복되는 글리프의 SSIM을 다시 계산하지 않도록 지각 해시를 기준으로 캐시하세요.
- 더 정확히 구별하려면 고품질 래스터 크기(예: 256~512px)를 사용하고, 속도를 높이기 위해 SSIM을 수행하기 전에 필요에 따라 축소하세요.
- Pillow를 사용해 TTF 후보를 렌더링한다면 캔버스 크기를 동일하게 설정하고 글리프를 가운데에 배치하세요. 어센더와 디센더가 잘리지 않도록 여백을 추가하세요.

<details>
<summary>Python: 글리프 정규화 및 매칭의 전체 과정(래스터 해시 + SSIM)</summary>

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

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>레이아웃/EPUB 재구성 휴리스틱

원본 보고서는 재구성된 문서의 서식을 보존하기 위해 실행 영역의 기하 정보, 스타일 필드, 링크 메타데이터를 사용했습니다.<sup>[[1]](#references)</sup>

- 문단 나누기: 다음 실행 영역의 상단 Y 좌표가 이전 줄의 기준선보다 임계값(글꼴 크기에 비례)을 초과해 높으면 새 문단을 시작합니다.<sup>[[1]](#references)</sup>
- 정렬: 왼쪽 정렬 문단은 비슷한 왼쪽 X 좌표를 기준으로 묶고, 여백이 대칭인 줄은 가운데 정렬로, 오른쪽 가장자리가 맞는 줄은 오른쪽 정렬로 판별합니다.
- 스타일 지정: `fontStyle`/`fontWeight`를 사용해 기울임꼴/굵게를 보존하고, `fontSize` 구간별로 CSS 클래스를 달리 적용해 제목과 본문을 구분해 표현합니다.
- 링크: 실행 영역에 링크 메타데이터(예: `positionId`)가 포함된 경우 앵커와 내부 href를 생성합니다.

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>SVG의 스크래핑 방지 경로 트릭 완화

- `fill-rule: nonzero`를 사용하는 채워진 경로와 적절한 렌더러(CairoSVG, resvg)를 사용하세요. 경로 토큰 정규화에 의존하지 마세요.<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- 획 렌더링은 피하고 채워진 단색 도형에 집중해 미세한 상대 이동으로 발생하는 가는 선 아티팩트를 피하세요.
- 배치마다 동일한 도형이 일관되게 래스터화되도록 렌더링마다 안정적인 viewBox를 유지하세요.

## <span class="translation-source-anchor" id="performance-notes"></span>성능 참고 사항

- 실제로 책에서 고유한 글리프는 수백 개 정도로 수렴합니다(예: 합자를 포함해 약 361개). 지각 해시를 기준으로 SSIM 결과를 캐시하세요.<sup>[[1]](#references)</sup>
- 초기 탐색 후에는 이후 배치에서 이미 알려진 해시를 주로 재사용하므로 디코딩은 I/O 병목 상태가 됩니다.
- 인용된 보고서에서 관찰된 평균 SSIM은 약 0.95였습니다. 점수가 낮은 매칭은 수동 검토 대상으로 표시하세요.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>다른 뷰어로 일반화하기

Kindle 워크플로를 보면 다음과 같은 유사한 뷰어에도 동일한 정규화 방식을 적용할 수 있습니다:<sup>[[1]](#references)</sup>
- 요청 범위의 숫자 ID가 포함된 위치 지정 글리프 실행 영역을 반환하는 경우
- 요청별 벡터 글리프(SVG 경로 또는 서브셋 글꼴)를 제공하는 경우
- 요청당 페이지 제한

…같은 정규화 방식으로 처리할 수 있습니다.
- 요청별 도형 래스터화 → 지각 해시 → 도형 ID
- 글꼴 변형별 후보 글리프/합자 아틀라스
- 문자 할당에 SSIM(또는 유사한 지각 지표) 사용
- 실행 사각형/스타일을 바탕으로 레이아웃 재구성

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>최소 획득 예시(개요)

브라우저 DevTools를 사용해 리더가 `/renderer/render`를 요청할 때 사용하는 정확한 헤더, 쿠키, 토큰을 캡처하세요. 그런 다음 스크립트나 curl로 이를 재현합니다.<sup>[[1]](#references)</sup> 예시 개요:

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

매개변수(도서 ASIN, 페이지 범위, 뷰포트)를 조정해 리더의 요청과 일치시키세요. 요청당 5페이지로 제한될 것으로 예상됩니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>달성 가능한 결과

- 무작위화된 100개 이상의 알파벳을 지각 해싱으로 단일 글리프 공간에 통합합니다.<sup>[[1]](#references)</sup>
- 인용된 920페이지 테스트에서는 평균 SSIM 0.9527로 고유 글리프 361개를 모두(100%) 매칭했습니다.<sup>[[1]](#references)</sup>
- 출처 보고서는 재구성된 EPUB이 원본과 거의 구별되지 않는다고 설명합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Amazon Kindle 웹 난독화를 역공학한 이유: 앱이 엉망이었기 때문(Pixelmelt)](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG – SVG를 PNG로 렌더링하는 도구](https://cairosvg.org/)
- [3] [imagehash – 지각 이미지 해싱(pHash)](https://pypi.org/project/ImageHash/)
- [4] [scikit-image – 구조적 유사도 지수(SSIM)](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 – 채우기 속성](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg – SVG 렌더링 라이브러리](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
