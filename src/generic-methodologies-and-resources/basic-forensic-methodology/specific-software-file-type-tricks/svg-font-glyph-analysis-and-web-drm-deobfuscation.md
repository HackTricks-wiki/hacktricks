# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>Análisis de glifos SVG/fuentes y desofuscación de DRM web (hashing de ráster + SSIM)

{{#include ../../../banners/hacktricks-training.md}}

Esta página documenta técnicas prácticas para recuperar texto de lectores web que envían secuencias de glifos posicionados junto con definiciones vectoriales de glifos (trazados SVG) específicas de cada solicitud, y que aleatorizan los identificadores de glifos en cada solicitud para impedir el scraping. La idea central es ignorar los identificadores numéricos de glifos específicos de cada solicitud y obtener huellas de las formas visuales mediante hashing de ráster; después, asignar caracteres a las formas comparándolas con un atlas de fuentes de referencia mediante SSIM. El mismo enfoque podría generalizarse a visores con protecciones similares.<sup>[[1]](#references)</sup>

Advertencia: Utiliza estas técnicas únicamente para hacer copias de seguridad de contenido que te pertenezca legítimamente y de conformidad con las leyes y condiciones aplicables.

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>Adquisición (ejemplo: Kindle Cloud Reader)

Endpoint observado:<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

Materiales necesarios por sesión:<sup>[[1]](#references)</sup>
- Cookies de sesión del navegador (inicio de sesión normal de Amazon)
- Token de renderizado de una llamada a la API startReading
- Token de sesión ADP adicional utilizado por el renderizador

Funcionamiento:<sup>[[1]](#references)</sup>
- Cada solicitud, si se envía con encabezados y cookies equivalentes a los del navegador, devuelve un archivo TAR limitado a 5 páginas.
- Para un libro extenso, necesitarás muchos lotes; cada lote utiliza una asignación aleatoria distinta de identificadores de glifos.

Contenido habitual de un TAR:<sup>[[1]](#references)</sup>
- page_data_0_4.json — secuencias de texto posicionado expresadas como secuencias de identificadores de glifos (no Unicode)
- glyphs.json — definiciones de trazados SVG específicas de cada solicitud para cada glifo y fontFamily
- toc.json — tabla de contenido
- metadata.json — metadatos del libro
- location_map.json — asignaciones entre posiciones lógicas y visuales

Estructura de ejemplo de una secuencia de página:<sup>[[1]](#references)</sup>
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

Entrada de ejemplo de glyphs.json:<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

Notas sobre los trucos con trazados para impedir el scraping:<sup>[[1]](#references)</sup>
- Los trazados pueden incluir pequeños movimientos relativos (por ejemplo, `m3,1 m1,6 m-4,-7`) que confunden a muchos analizadores de vectores y métodos ingenuos de muestreo de trazados.
- Renderiza siempre las rutas completas rellenas con un motor SVG robusto (p. ej., CairoSVG) en lugar de comparar comandos o coordenadas.

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>Por qué falla la decodificación ingenua

- Sustitución aleatoria de glifos por solicitud: la correspondencia entre el ID del glifo y el carácter cambia en cada lote; los ID no tienen significado global.<sup>[[1]](#references)</sup>
- La comparación directa de coordenadas SVG es frágil: las mismas formas pueden diferir en las coordenadas numéricas o en la codificación de comandos en cada solicitud.<sup>[[1]](#references)</sup>
- El OCR de glifos aislados da malos resultados (≈50 %), confunde la puntuación y los glifos parecidos, y no tiene en cuenta las ligaduras.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>Flujo de trabajo eficaz: normalización y correspondencia de glifos independientes de la solicitud

1) Rasterizar los glifos SVG de cada solicitud
- Crea un documento SVG mínimo para cada glifo con la `path` proporcionada y represéntalo en un lienzo de tamaño fijo (p. ej., 512×512) con CairoSVG o un motor equivalente que admita secuencias de rutas complejas.<sup>[[1]](#references)[[2]](#references)</sup>
- Renderiza en negro sobre blanco; evita los trazos para eliminar los artefactos que dependen del motor de renderizado y del antialiasing.

2) Hash perceptual para identificar elementos entre solicitudes
- Calcula un hash perceptual (p. ej., pHash mediante `imagehash.phash`) para cada imagen de glifo.<sup>[[3]](#references)</sup>
- Usa el hash como ID estable: la misma forma visual en distintas solicitudes genera el mismo hash perceptual, lo que neutraliza los ID aleatorios.

3) Generación de un atlas de fuentes de referencia
- Descarga las fuentes TTF/OTF de destino (p. ej., Bookerly normal, cursiva, negrita y negrita cursiva).<sup>[[1]](#references)</sup>
- Renderiza candidatos para A–Z, a–z, 0–9, signos de puntuación, marcas especiales (guiones largos y cortos, comillas) y ligaduras explícitas: `ff`, `fi`, `fl`, `ffi`, `ffl`.
- Mantén atlas separados para cada variante de fuente (normal, cursiva, negrita y negrita cursiva).
- Usa un modelador de texto adecuado (HarfBuzz) si necesitas fidelidad a nivel de glifo para las ligaduras; la rasterización simple con Pillow ImageFont puede bastar si renderizas directamente las cadenas de ligaduras y el motor de modelado las resuelve.

4) Comparación de similitud visual con SSIM
- Para cada imagen de glifo desconocido, calcula el SSIM (índice de similitud estructural) frente a todas las imágenes candidatas de todos los atlas de variantes de fuente.<sup>[[4]](#references)</sup>
- Asigna la cadena de caracteres de la coincidencia con la puntuación más alta. SSIM tolera mejor las pequeñas diferencias de antialiasing, escala y coordenadas que las comparaciones exactas de píxeles.<sup>[[1]](#references)[[4]](#references)</sup>

5) Gestión de bordes y reconstrucción
- Cuando un glifo corresponda a una ligadura (varios caracteres), expándela durante la decodificación.<sup>[[1]](#references)</sup>
- Usa los rectángulos de los bloques de texto (arriba/izquierda/derecha/abajo) para inferir los saltos de párrafo (diferencias en Y), la alineación (patrones de X), el estilo y los tamaños.<sup>[[1]](#references)</sup>
- Serializa a HTML/EPUB conservando `fontStyle`, `fontWeight`, `fontSize` y los enlaces internos.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>Consejos de implementación

- Normaliza todas las imágenes al mismo tamaño y a escala de grises antes de calcular el hash y el SSIM.
- Usa el hash perceptual como clave de caché para evitar recalcular el SSIM de glifos repetidos en distintos lotes.
- Usa un tamaño de rasterización de alta calidad (p. ej., 256–512 px) para mejorar la discriminación; reduce el tamaño según sea necesario antes de calcular el SSIM para acelerar el proceso.
- Si usas Pillow para renderizar candidatos TTF, establece el mismo tamaño de lienzo y centra el glifo; añade márgenes para evitar recortar ascendentes y descendentes.

<details>
<summary>Python: normalización y correspondencia de glifos de extremo a extremo (hash de rasterización + SSIM)</summary>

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

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>Heurísticas de reconstrucción de diseño y EPUB

El informe de origen usó la geometría de los fragmentos, los campos de estilo y los metadatos de los enlaces para conservar el formato del documento reconstruido.<sup>[[1]](#references)</sup>

- Saltos de párrafo: Si la coordenada Y superior del siguiente fragmento supera la línea de base de la línea anterior por un umbral (relativo al tamaño de fuente), inicia un párrafo nuevo.<sup>[[1]](#references)</sup>
- Alineación: Agrupa por coordenadas X izquierdas similares los párrafos alineados a la izquierda; detecta las líneas centradas por sus márgenes simétricos y las alineadas a la derecha por sus bordes derechos.
- Estilos: Conserva la cursiva y la negrita mediante `fontStyle`/`fontWeight`; varía las clases CSS según los rangos de `fontSize` para aproximar los encabezados y el cuerpo del texto.
- Enlaces: Si los fragmentos incluyen metadatos de enlace (p. ej., `positionId`), genera anclas y href internos.

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>Cómo mitigar los trucos de los SVG para dificultar el scraping

- Usa trazados rellenos con `fill-rule: nonzero` y un renderizador adecuado (CairoSVG, resvg). No dependas de la normalización de los tokens de los trazados.<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- Evita renderizar trazos; céntrate en formas sólidas rellenas para eludir los artefactos de líneas finas causados por pequeños desplazamientos relativos.
- Mantén un viewBox estable en cada renderizado para que las formas idénticas se rastericen de manera uniforme en distintos lotes.

## <span class="translation-source-anchor" id="performance-notes"></span>Notas sobre el rendimiento

- En la práctica, los libros convergen en unos pocos cientos de glifos únicos (p. ej., ~361, incluidas las ligaduras). Guarda en caché los resultados del SSIM según el hash perceptual.<sup>[[1]](#references)</sup>
- Tras la detección inicial, los lotes posteriores reutilizan principalmente hashes ya conocidos; la decodificación pasa a estar limitada por la E/S.
- El informe citado observó un SSIM medio de aproximadamente 0,95; marca las coincidencias con puntuaciones bajas para revisarlas manualmente.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>Generalización a otros visores

El flujo de trabajo de Kindle sugiere que otros visores similares podrían admitir la misma normalización si:<sup>[[1]](#references)</sup>
- devuelven fragmentos de glifos posicionados con ID numéricos específicos de cada solicitud
- incluyen glifos vectoriales por solicitud (trazados SVG o fuentes de subconjunto)
- páginas máximas por solicitud

…se puede gestionar con la misma normalización:
- Rasterizar las formas por solicitud → hash perceptual → ID de forma
- Atlas de glifos/ligaduras candidatos por variante de fuente
- SSIM (u otra métrica perceptual similar) para asignar caracteres
- Reconstruir el diseño a partir de los rectángulos y estilos de los segmentos

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>Ejemplo mínimo de adquisición (esquema)

Usa las herramientas para desarrolladores de tu navegador para capturar los encabezados, las cookies y los tokens exactos que usa el lector al solicitar `/renderer/render`. Luego reprodúcelos desde un script o con curl.<sup>[[1]](#references)</sup> Esquema de ejemplo:

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

Ajusta los parámetros (ASIN del libro, intervalo de páginas, ventana gráfica) para que coincidan con las solicitudes del lector. El límite esperado es de 5 páginas por solicitud.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>Resultados posibles

- Reduce más de 100 alfabetos aleatorizados a un único espacio de glifos mediante hashes perceptuales.<sup>[[1]](#references)</sup>
- En la prueba citada de 920 páginas, se identificaron 361 glifos únicos (100 %) con un SSIM medio de 0,9527.<sup>[[1]](#references)</sup>
- El informe citado describe el EPUB reconstruido como prácticamente indistinguible del original.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Cómo apliqué ingeniería inversa a la ofuscación web de Kindle de Amazon porque su aplicación era una porquería (Pixelmelt)](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG – Renderizador de SVG a PNG](https://cairosvg.org/)
- [3] [imagehash – Hash perceptual de imágenes (pHash)](https://pypi.org/project/ImageHash/)
- [4] [scikit-image – Índice de similitud estructural (SSIM)](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 – Propiedades de relleno](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg – Biblioteca de renderizado de SVG](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
