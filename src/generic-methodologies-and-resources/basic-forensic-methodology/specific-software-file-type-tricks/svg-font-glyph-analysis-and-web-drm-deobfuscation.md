# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>Análise de glifos SVG/fontes e desofuscação de DRM da Web (hashing raster + SSIM)

{{#include ../../../banners/hacktricks-training.md}}

Esta página documenta técnicas práticas para recuperar texto de leitores da Web que fornecem sequências de glifos posicionados junto com definições vetoriais de glifos por solicitação (caminhos SVG) e que randomizam os IDs dos glifos a cada solicitação para impedir a extração automatizada. A ideia central é ignorar os IDs numéricos de glifos específicos de cada solicitação e identificar as formas visuais por meio de hashing raster; em seguida, associar as formas aos caracteres usando SSIM em comparação com um atlas de fontes de referência. A mesma abordagem pode se aplicar a visualizadores com proteções semelhantes.<sup>[[1]](#references)</sup>

Aviso: use estas técnicas apenas para fazer cópias de segurança de conteúdo que você possui legitimamente e em conformidade com as leis e os termos aplicáveis.

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>Aquisição (exemplo: Kindle Cloud Reader)

Endpoint observado:<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

Materiais necessários por sessão:<sup>[[1]](#references)</sup>
- Cookies da sessão do navegador (login normal da Amazon)
- Token de renderização obtido em uma chamada à API startReading
- Token adicional de sessão ADP usado pelo renderizador

Comportamento:<sup>[[1]](#references)</sup>
- Cada solicitação, quando enviada com cabeçalhos e cookies equivalentes aos do navegador, retorna um arquivo TAR limitado a 5 páginas.
- Para um livro longo, você precisará de muitos lotes; cada lote usa um mapeamento aleatório diferente de IDs de glifos.

Conteúdo típico do TAR:<sup>[[1]](#references)</sup>
- page_data_0_4.json — sequências de texto posicionado representadas como sequências de IDs de glifos (não Unicode)
- glyphs.json — definições de caminhos SVG por solicitação para cada glifo e fontFamily
- toc.json — índice
- metadata.json — metadados do livro
- location_map.json — mapeamentos de posições lógicas para visuais

Exemplo da estrutura de uma sequência de página:<sup>[[1]](#references)</sup>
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

Exemplo de entrada em glyphs.json:<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

Observações sobre truques com caminhos antipirataria:<sup>[[1]](#references)</sup>
- Os caminhos podem incluir pequenos movimentos relativos (por exemplo, `m3,1 m1,6 m-4,-7`) que confundem muitos analisadores vetoriais e métodos ingênuos de amostragem de caminhos.
- Sempre renderize caminhos completos preenchidos com um mecanismo SVG robusto (por exemplo, CairoSVG), em vez de comparar comandos/coordenadas.

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>Por que a decodificação ingênua falha

- Substituição aleatória de glifos por solicitação: o mapeamento de ID de glifo→caractere muda a cada lote; os IDs não têm significado global.<sup>[[1]](#references)</sup>
- A comparação direta de coordenadas SVG é frágil: formas idênticas podem diferir nas coordenadas numéricas ou na codificação dos comandos em cada solicitação.<sup>[[1]](#references)</sup>
- O OCR em glifos isolados tem baixo desempenho (≈50%), confunde pontuação e glifos semelhantes e ignora ligaduras.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>Pipeline funcional: normalização e mapeamento de glifos independentes da solicitação

1) Rasterizar glifos SVG por solicitação
- Crie um documento SVG mínimo para cada glifo com o `path` fornecido e renderize-o em uma tela de tamanho fixo (por exemplo, 512×512) usando CairoSVG ou um mecanismo equivalente que lide com sequências de caminhos complexas.<sup>[[1]](#references)[[2]](#references)</sup>
- Renderize em preto preenchido sobre fundo branco; evite traços para eliminar artefatos dependentes do mecanismo de renderização e do antisserrilhamento.

2) Hash perceptual para identidade entre solicitações
- Calcule um hash perceptual (por exemplo, pHash via `imagehash.phash`) para cada imagem de glifo.<sup>[[3]](#references)</sup>
- Trate o hash como um ID estável: a mesma forma visual em diferentes solicitações resulta no mesmo hash perceptual, neutralizando os IDs aleatórios.

3) Geração de atlas de fontes de referência
- Baixe as fontes TTF/OTF de destino (por exemplo, Bookerly normal/itálico/negrito/negrito itálico).<sup>[[1]](#references)</sup>
- Renderize candidatos para A–Z, a–z, 0–9, pontuação, sinais especiais (travessões curtos/longos, aspas) e ligaduras explícitas: `ff`, `fi`, `fl`, `ffi`, `ffl`.
- Mantenha atlas separados para cada variante da fonte (normal/itálico/negrito/negrito itálico).
- Use um modelador de texto adequado (HarfBuzz) se quiser fidelidade ao nível do glifo para ligaduras; a rasterização simples via Pillow ImageFont pode ser suficiente se você renderizar diretamente as sequências de ligaduras e o mecanismo de modelagem as resolver.

4) Correspondência por similaridade visual com SSIM
- Para cada imagem de glifo desconhecido, calcule o SSIM (Índice de Similaridade Estrutural) em relação a todas as imagens candidatas de todos os atlas de variantes de fonte.<sup>[[4]](#references)</sup>
- Atribua a sequência de caracteres da correspondência com a melhor pontuação. O SSIM absorve pequenas diferenças de antisserrilhamento, escala e coordenadas melhor do que comparações exatas pixel a pixel.<sup>[[1]](#references)[[4]](#references)</sup>

5) Tratamento de bordas e reconstrução
- Quando um glifo corresponder a uma ligadura (vários caracteres), expanda-a durante a decodificação.<sup>[[1]](#references)</sup>
- Use os retângulos dos trechos (superior/esquerda/direita/inferior) para inferir quebras de parágrafo (diferenças em Y), alinhamento (padrões em X), estilo e tamanhos.<sup>[[1]](#references)</sup>
- Serialize para HTML/EPUB preservando `fontStyle`, `fontWeight`, `fontSize` e links internos.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>Dicas de implementação

- Normalize todas as imagens para o mesmo tamanho e escala de cinza antes de calcular o hash e o SSIM.
- Armazene em cache pelo hash perceptual para evitar recalcular o SSIM para glifos repetidos entre lotes.
- Use um tamanho de rasterização de alta qualidade (por exemplo, 256–512 px) para melhor distinção; reduza a escala conforme necessário antes de calcular o SSIM para acelerar o processo.
- Se usar o Pillow para renderizar candidatos TTF, defina o mesmo tamanho de tela e centralize o glifo; adicione margens para evitar cortar ascendentes e descendentes.

<details>
<summary>Python: normalização e correspondência de glifos de ponta a ponta (hash de rasterização + SSIM)</summary>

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

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>Heurísticas de reconstrução de layout/EPUB

O relatório original usou a geometria dos trechos, campos de estilo e metadados de links para preservar a formatação do documento reconstruído.<sup>[[1]](#references)</sup>

- Quebras de parágrafo: se a coordenada Y superior do próximo trecho ultrapassar a linha de base da linha anterior por um limite (relativo ao tamanho da fonte), inicie um novo parágrafo.<sup>[[1]](#references)</sup>
- Alinhamento: agrupe por coordenadas X esquerdas semelhantes para parágrafos alinhados à esquerda; detecte linhas centralizadas pelas margens simétricas; detecte alinhamento à direita pelas bordas direitas.
- Estilo: preserve itálico/negrito por meio de `fontStyle`/`fontWeight`; varie as classes CSS por faixas de `fontSize` para aproximar títulos do texto corrido.
- Links: se os trechos incluírem metadados de links (por exemplo, `positionId`), gere âncoras e hrefs internos.

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>Como atenuar truques anti-raspagem de caminhos SVG

- Use caminhos preenchidos com `fill-rule: nonzero` e um renderizador adequado (CairoSVG, resvg). Não dependa da normalização de tokens de caminho.<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- Evite renderizar traços; concentre-se em formas preenchidas para contornar artefatos de linhas finas causados por pequenos movimentos relativos.
- Mantenha um viewBox estável por renderização para que formas idênticas sejam rasterizadas de maneira consistente entre lotes.

## <span class="translation-source-anchor" id="performance-notes"></span>Observações sobre desempenho

- Na prática, os livros convergem para algumas centenas de glifos únicos (por exemplo, ~361, incluindo ligaduras). Armazene os resultados do SSIM em cache pelo hash perceptual.<sup>[[1]](#references)</sup>
- Após a descoberta inicial, os lotes futuros reutilizam predominantemente hashes conhecidos; a decodificação passa a ser limitada pela E/S.
- O relatório citado observou um SSIM médio de cerca de 0,95; sinalize correspondências com pontuações baixas para revisão manual.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>Generalização para outros visualizadores

O fluxo de trabalho do Kindle sugere que visualizadores semelhantes podem permitir a mesma normalização quando:<sup>[[1]](#references)</sup>
- retornam trechos de glifos posicionados com IDs numéricos específicos da solicitação
- fornecem glifos vetoriais por solicitação (caminhos SVG ou fontes subset)
- limite de páginas por solicitação

…pode ser processado com a mesma normalização:
- Rasterizar formas por solicitação → hash perceptual → ID da forma
- Atlas de glifos/ligaduras candidatos por variante de fonte
- SSIM (ou métrica perceptual semelhante) para atribuir caracteres
- Reconstruir o layout a partir dos retângulos/estilos dos trechos

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>Exemplo mínimo de aquisição (esboço)

Use as Ferramentas do desenvolvedor do navegador para capturar exatamente os cabeçalhos, cookies e tokens usados pelo leitor ao solicitar `/renderer/render`. Em seguida, replique-os em um script ou com curl.<sup>[[1]](#references)</sup> Exemplo de estrutura:

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

Ajuste os parâmetros (ASIN do livro, intervalo de páginas, área de visualização) para corresponder às solicitações do leitor. Espere um limite de 5 páginas por solicitação.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>Resultados possíveis

- Reduzir mais de 100 alfabetos aleatorizados a um único espaço de glifos por meio de hash perceptual.<sup>[[1]](#references)</sup>
- No teste citado de 920 páginas, 361 glifos exclusivos foram correspondidos (100%), com SSIM médio de 0,9527.<sup>[[1]](#references)</sup>
- O relatório citado descreve o EPUB reconstruído como praticamente indistinguível do original.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Como reverti a ofuscação do Kindle Web da Amazon porque o aplicativo deles era péssimo (Pixelmelt)](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG – renderizador de SVG para PNG](https://cairosvg.org/)
- [3] [imagehash – Hash perceptual de imagens (pHash)](https://pypi.org/project/ImageHash/)
- [4] [scikit-image – Índice de Similaridade Estrutural (SSIM)](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 – Propriedades de preenchimento](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg – Biblioteca de renderização de SVG](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
