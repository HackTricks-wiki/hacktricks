# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>SVG／フォントグリフ解析とWeb DRMの難読化解除（ラスターハッシュ＋SSIM）

{{#include ../../../banners/hacktricks-training.md}}

このページでは、位置指定されたグリフ列とリクエストごとのベクターグリフ定義（SVGパス）を配信し、スクレイピング防止のためにリクエストごとにグリフIDをランダム化するWebリーダーから、テキストを復元する実践的な手法を解説します。基本的な考え方は、リクエストごとに変わる数値のグリフIDを無視し、ラスターハッシュで見た目の形状を識別してから、参照フォントのアトラスとSSIMで照合し、形状を文字に対応付けることです。同様の保護機能を備えたビューアにも、この手法を応用できる可能性があります。<sup>[[1]](#references)</sup>

警告：これらの手法は、正当に所有するコンテンツのバックアップを作成する目的に限り、適用される法律および利用規約を遵守して使用してください。

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>データの取得（例：Kindle Cloud Reader）

確認されたエンドポイント：<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

セッションごとに必要なもの：<sup>[[1]](#references)</sup>
- ブラウザーのセッションCookie（通常のAmazonログイン）
- startReading API呼び出しで取得するレンダリングトークン
- レンダラーが使用する追加のADPセッショントークン

動作：<sup>[[1]](#references)</sup>
- ブラウザーと同等のヘッダーおよびCookieを付けてリクエストを送信すると、毎回最大5ページ分のTARアーカイブが返されます。
- 長い書籍では多数のバッチが必要です。バッチごとに、グリフIDと形状の対応付けが異なるランダムなものになります。

TARの一般的な内容：<sup>[[1]](#references)</sup>
- page_data_0_4.json — グリフID（Unicodeではない）の列として表現された、位置指定付きテキスト列
- glyphs.json — グリフおよびfontFamilyごとの、リクエスト単位のSVGパス定義
- toc.json — 目次
- metadata.json — 書籍のメタデータ
- location_map.json — 論理位置と表示位置の対応付け

ページ内の列の構造例：<sup>[[1]](#references)</sup>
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

glyphs.jsonのエントリー例：<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

スクレイピング対策のパス処理に関する注意点：<sup>[[1]](#references)</sup>
- パスには、細かな相対移動（例：`m3,1 m1,6 m-4,-7`）が含まれる場合があります。こうした移動は、多くのベクターパーサーや単純なパスサンプリングを混乱させます。
- 塗りつぶされた完全なパスは、コマンドや座標の差分を取るのではなく、堅牢なSVGエンジン（例：CairoSVG）で常にレンダリングします。

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>素朴なデコードが失敗する理由

- リクエストごとにランダム化されるグリフ置換：グリフID→文字の対応関係はバッチごとに変わり、IDは全体を通して意味を持ちません。<sup>[[1]](#references)</sup>
- SVG座標の直接比較は不安定です。同一の形状でも、リクエストごとに数値座標やコマンドのエンコードが異なる場合があります。<sup>[[1]](#references)</sup>
- 孤立したグリフへのOCRは精度が低く（約50%）、句読点やよく似たグリフを混同し、合字も考慮しません。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>実用的なパイプライン：リクエストに依存しないグリフの正規化とマッピング

1) リクエストごとのSVGグリフをラスタライズする
- 提供された`path`を使ってグリフごとに最小限のSVG文書を作成し、扱いにくいパスシーケンスにも対応するCairoSVGまたは同等のエンジンで、固定サイズのキャンバス（例：512×512）にレンダリングします。<sup>[[1]](#references)[[2]](#references)</sup>
- 黒で塗りつぶして白地にレンダリングします。レンダラーやアンチエイリアスに依存するアーティファクトをなくすため、ストロークは避けます。

2) リクエストをまたいだ同一性の判定に知覚ハッシュを使う
- 各グリフ画像の知覚ハッシュ（例：`imagehash.phash`によるpHash）を計算します。<sup>[[3]](#references)</sup>
- ハッシュを安定したIDとして扱います。リクエスト間で同じ視覚形状は同じ知覚ハッシュにまとめられ、ランダム化されたIDの問題を解消できます。

3) 参照フォントアトラスの生成
- 対象のTTF/OTFフォント（例：Bookerlyの標準、イタリック、太字、太字イタリック）をダウンロードします。<sup>[[1]](#references)</sup>
- A–Z、a–z、0–9、句読点、特殊記号（全角／半角ダッシュ、引用符）、および明示的な合字`ff`、`fi`、`fl`、`ffi`、`ffl`の候補をレンダリングします。
- フォントのバリエーション（標準／イタリック／太字／太字イタリック）ごとに、アトラスを分けて保持します。
- 合字のグリフ単位の忠実度が必要なら、適切なテキストシェーパー（HarfBuzz）を使います。合字の文字列を直接レンダリングし、シェーピングエンジンが解決する場合は、PillowのImageFontによる単純なラスタライズでも十分です。

4) SSIMによる視覚的類似度マッチング
- 未知の各グリフ画像について、すべてのフォントバリエーションのアトラスにある候補画像すべてと比較して、SSIM（構造的類似度指標）を計算します。<sup>[[4]](#references)</sup>
- 最も高いスコアの一致候補に対応する文字列を割り当てます。SSIMは、ピクセル単位の完全一致比較よりも、わずかなアンチエイリアス、拡大縮小、座標の違いを吸収します。<sup>[[1]](#references)[[4]](#references)</sup>

5) 境界の処理と再構成
- グリフが合字（複数文字）に対応する場合は、デコード時に展開します。<sup>[[1]](#references)</sup>
- 行の矩形（上／左／右／下）を使って、段落区切り（Y方向の差分）、配置（X方向のパターン）、スタイル、サイズを推定します。<sup>[[1]](#references)</sup>
- `fontStyle`、`fontWeight`、`fontSize`、および内部リンクを保持してHTML/EPUBにシリアライズします。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>実装のヒント

- ハッシュ化とSSIMの計算を行う前に、すべての画像を同じサイズのグレースケールに正規化します。
- バッチ間で同じ字形のSSIMを再計算しないよう、知覚ハッシュをキーにしてキャッシュします。
- 識別精度を高めるため、高品質なラスタ画像サイズ（例：256～512 px）を使用します。高速化のため、必要に応じてSSIMの計算前に縮小してください。
- PillowでTTFの候補を描画する場合は、キャンバスサイズを統一して字形を中央に配置します。上部や下部が切れないよう、余白を追加してください。

<details>
<summary>Python：字形の正規化と照合をエンドツーエンドで行う（ラスターハッシュ＋SSIM）</summary>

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

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>レイアウト／EPUB再構築のヒューリスティクス

元のレポートでは、再構築したドキュメントの書式を維持するために、ランのジオメトリ、スタイルフィールド、リンクメタデータが使われていました。<sup>[[1]](#references)</sup>

- 段落区切り：次のランの上端のY座標が、前の行のベースラインを（フォントサイズに対するしきい値分）上回る場合、新しい段落を開始します。<sup>[[1]](#references)</sup>
- 配置：左揃えの段落は左端のX座標が近いものをグループ化します。左右の余白が対称なら中央揃え、右端が揃っていれば右揃えと判定します。
- スタイル：`fontStyle`／`fontWeight`を使ってイタリック体／太字を維持します。見出しと本文を近似できるよう、`fontSize`の範囲ごとにCSSクラスを変えます。
- リンク：ランにリンクメタデータ（例：`positionId`）が含まれている場合は、アンカーと内部hrefを出力します。

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>SVGのスクレイピング対策用パスのトリックへの対処

- `fill-rule: nonzero`を指定した塗りつぶしパスと、適切なレンダラー（CairoSVG、resvg）を使用します。パストークンの正規化には頼らないでください。<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- ストローク描画は避け、微小な相対移動による極細線のアーティファクトを回避するため、塗りつぶされた領域に注目します。
- バッチ間で同一形状が一貫してラスタライズされるよう、レンダリングごとにviewBoxを一定に保ちます。

## <span class="translation-source-anchor" id="performance-notes"></span>パフォーマンスに関する注意点

- 実際には、書籍で使われる字形は数百種類に収束します（合字を含めて約361種類など）。SSIMの結果は知覚ハッシュをキーにしてキャッシュします。<sup>[[1]](#references)</sup>
- 最初の検出後は、以降のバッチで既知のハッシュが主に再利用されるため、デコードはI/Oがボトルネックになります。
- 引用されたレポートでは、SSIMの平均値は約0.95でした。スコアの低い照合結果にはフラグを付け、手動で確認してください。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>他のビューアへの一般化

Kindleのワークフローから、次の条件を満たす同様のビューアにも、同じ正規化を適用できる可能性が示唆されます。<sup>[[1]](#references)</sup>
- リクエストごとの数値IDを持つ、位置情報付きの字形ランを返す
- リクエストごとのベクター字形（SVGパスまたはサブセットフォント）を送信する
- 1リクエストあたりのページ上限

…同じ正規化処理で対応できます。
- リクエストごとの図形をラスタライズ → 知覚ハッシュ → 図形ID
- フォントのバリエーションごとに候補となるグリフ／合字のアトラスを作成
- SSIM（または同様の知覚指標）を使って文字を割り当てる
- 行の矩形とスタイルからレイアウトを再構築する

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>最小限の取得例（概要）

ブラウザーのDevToolsを使い、リーダーが`/renderer/render`をリクエストする際に使用するヘッダー、Cookie、トークンを正確に取得します。その後、スクリプトまたはcurlでそれらを再現します。<sup>[[1]](#references)</sup> 概要例：

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

リーダーのリクエストに合わせて、パラメーター（書籍のASIN、ページ範囲、ビューポート）を調整します。1リクエストあたりの上限は5ページです。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>得られる結果

- 知覚ハッシュを使って、100種類以上のランダム化されたアルファベットを単一のグリフ空間に統合できます。<sup>[[1]](#references)</sup>
- 引用された920ページのテストでは、361個の固有グリフを平均SSIM 0.9527で照合できました（100%）。<sup>[[1]](#references)</sup>
- 元のレポートによると、再構築されたEPUBは原本とほとんど見分けがつきません。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Amazon Kindleのウェブ難読化をリバースエンジニアリングした理由：アプリがひどかったから（Pixelmelt）](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG – SVGからPNGへのレンダラー](https://cairosvg.org/)
- [3] [imagehash – 知覚画像ハッシュ（pHash）](https://pypi.org/project/ImageHash/)
- [4] [scikit-image – 構造的類似度指標（SSIM）](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 – 塗りつぶしプロパティ](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg – SVGレンダリングライブラリ](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
