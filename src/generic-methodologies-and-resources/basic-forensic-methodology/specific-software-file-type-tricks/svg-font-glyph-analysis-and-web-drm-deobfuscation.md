# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>Analyse des glyphes SVG/polices et désobfuscation des DRM Web (hachage raster + SSIM)

{{#include ../../../banners/hacktricks-training.md}}

Cette page présente des techniques pratiques pour récupérer du texte à partir de lecteurs Web qui fournissent des séquences de glyphes positionnés ainsi que des définitions vectorielles des glyphes propres à chaque requête (tracés SVG), et qui randomisent les identifiants des glyphes à chaque requête pour empêcher le scraping. L’idée fondamentale consiste à ignorer les identifiants numériques des glyphes propres à chaque requête et à identifier les formes visuelles par hachage raster, puis à associer ces formes à des caractères au moyen de la SSIM, en les comparant à un atlas de référence de la police. La même approche peut s’appliquer à des lecteurs dotés de protections similaires.<sup>[[1]](#references)</sup>

Avertissement : n’utilisez ces techniques que pour sauvegarder du contenu que vous possédez légitimement, dans le respect des lois applicables et des conditions d’utilisation.

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>Acquisition (exemple : Kindle Cloud Reader)

Point de terminaison observé :<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

Éléments requis pour chaque session :<sup>[[1]](#references)</sup>
- Cookies de session du navigateur (connexion Amazon normale)
- Jeton de rendu issu d’un appel à l’API startReading
- Jeton de session ADP supplémentaire utilisé par le moteur de rendu

Comportement :<sup>[[1]](#references)</sup>
- Chaque requête, envoyée avec des en-têtes et des cookies équivalents à ceux du navigateur, renvoie une archive TAR limitée à 5 pages.
- Pour un livre long, vous aurez besoin de nombreux lots ; chaque lot utilise une correspondance différente et randomisée des identifiants de glyphes.

Contenu typique d’une archive TAR :<sup>[[1]](#references)</sup>
- page_data_0_4.json — séquences de texte positionnées représentées par des séquences d’identifiants de glyphes (et non de caractères Unicode)
- glyphs.json — définitions des tracés SVG propres à chaque requête, pour chaque glyphe et chaque famille de polices
- toc.json — table des matières
- metadata.json — métadonnées du livre
- location_map.json — correspondances entre positions logiques et visuelles

Structure d’exemple d’une séquence de page :<sup>[[1]](#references)</sup>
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

Exemple d’entrée dans glyphs.json :<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

Remarques sur les astuces anti-scraping liées aux tracés :<sup>[[1]](#references)</sup>
- Les tracés peuvent inclure de minuscules déplacements relatifs (par exemple, `m3,1 m1,6 m-4,-7`), qui perturbent de nombreux analyseurs vectoriels et les méthodes naïves d’échantillonnage des tracés.
- Toujours effectuer le rendu des tracés complets remplis avec un moteur SVG robuste (p. ex., CairoSVG), plutôt que de comparer les commandes ou les coordonnées.

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>Pourquoi le décodage naïf échoue

- Substitution de glyphes aléatoire à chaque requête : la correspondance entre les identifiants de glyphes et les caractères change à chaque lot ; les identifiants n’ont aucune signification globale.<sup>[[1]](#references)</sup>
- La comparaison directe des coordonnées SVG est fragile : des formes identiques peuvent différer par leurs coordonnées numériques ou leur encodage des commandes d’une requête à l’autre.<sup>[[1]](#references)</sup>
- La reconnaissance optique de caractères sur des glyphes isolés donne de mauvais résultats (≈ 50 %), confond la ponctuation et les glyphes ressemblants, et ne tient pas compte des ligatures.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>Pipeline opérationnel : normalisation et mise en correspondance des glyphes indépendantes des requêtes

1) Rasteriser les glyphes SVG propres à chaque requête
- Créer un document SVG minimal pour chaque glyphe à l’aide du `path` fourni et effectuer le rendu sur une zone de taille fixe (p. ex., 512 × 512) avec CairoSVG ou un moteur équivalent capable de gérer les séquences de tracés complexes.<sup>[[1]](#references)[[2]](#references)</sup>
- Effectuer le rendu en noir sur fond blanc ; éviter les contours pour éliminer les artefacts dépendant du moteur de rendu et de l’anticrénelage.

2) Hachage perceptuel pour établir une identité entre les requêtes
- Calculer un hachage perceptuel (p. ex., pHash avec `imagehash.phash`) pour chaque image de glyphe.<sup>[[3]](#references)</sup>
- Utiliser le hachage comme identifiant stable : une même forme visuelle dans différentes requêtes produit le même hachage perceptuel, ce qui neutralise les identifiants aléatoires.

3) Génération d’un atlas de polices de référence
- Télécharger les polices TTF/OTF cibles (p. ex., Bookerly en romain, italique, gras et gras italique).<sup>[[1]](#references)</sup>
- Effectuer le rendu des caractères candidats : A–Z, a–z, 0–9, ponctuation, signes spéciaux (tirets cadratins et demi-cadratins, guillemets) et ligatures explicites : `ff`, `fi`, `fl`, `ffi`, `ffl`.
- Conserver des atlas distincts pour chaque variante de police (romain, italique, gras et gras italique).
- Utiliser un véritable moteur de composition du texte (HarfBuzz) pour obtenir une fidélité au niveau du glyphe pour les ligatures ; la rasterisation simple avec ImageFont de Pillow peut suffire si les chaînes de ligatures sont rendues directement et que le moteur de composition les traite correctement.

4) Correspondance par similarité visuelle avec SSIM
- Pour chaque image de glyphe inconnue, calculer le SSIM (indice de similarité structurelle) par rapport à toutes les images candidates de tous les atlas de variantes de police.<sup>[[4]](#references)</sup>
- Attribuer la chaîne de caractères de la meilleure correspondance. Le SSIM tolère mieux les légères différences d’anticrénelage, d’échelle et de coordonnées que les comparaisons pixel par pixel.<sup>[[1]](#references)[[4]](#references)</sup>

5) Gestion des limites et reconstruction
- Lorsqu’un glyphe correspond à une ligature (plusieurs caractères), la développer lors du décodage.<sup>[[1]](#references)</sup>
- Utiliser les rectangles des séquences (haut/gauche/droite/bas) pour déduire les sauts de paragraphe (écarts Y), l’alignement (disposition X), le style et la taille.<sup>[[1]](#references)</sup>
- Sérialiser en HTML/EPUB en préservant `fontStyle`, `fontWeight`, `fontSize` et les liens internes.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>Conseils de mise en œuvre

- Normalisez toutes les images à la même taille et en niveaux de gris avant de calculer le hachage et le SSIM.
- Mettez en cache par hachage perceptuel afin d’éviter de recalculer le SSIM pour les glyphes répétés d’un lot à l’autre.
- Utilisez une taille de rastérisation de haute qualité (p. ex. 256–512 px) pour une meilleure discrimination ; réduisez la taille au besoin avant le calcul du SSIM pour l’accélérer.
- Si vous utilisez Pillow pour rasteriser des candidats TTF, définissez la même taille de canevas et centrez le glyphe ; ajoutez des marges pour éviter de couper les ascendantes et les descendantes.

<details>
<summary>Python : normalisation et mise en correspondance des glyphes de bout en bout (hachage raster + SSIM)</summary>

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

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>Heuristiques de mise en page et de reconstruction d’EPUB

Le rapport source s’appuyait sur la géométrie des segments, les champs de style et les métadonnées de liens pour préserver la mise en forme du document reconstitué.<sup>[[1]](#references)</sup>

- Sauts de paragraphe : si la coordonnée Y du haut du segment suivant dépasse la ligne de base de la ligne précédente au-delà d’un seuil (relatif à la taille de police), commencez un nouveau paragraphe.<sup>[[1]](#references)</sup>
- Alignement : regroupez les paragraphes alignés à gauche selon des coordonnées X gauches similaires ; repérez les lignes centrées grâce à leurs marges symétriques ; détectez les alignements à droite à partir des bords droits.
- Style : préservez l’italique et le gras avec `fontStyle`/`fontWeight` ; faites varier les classes CSS selon les plages de `fontSize` pour distinguer approximativement les titres du corps du texte.
- Liens : si les segments contiennent des métadonnées de lien (p. ex. `positionId`), générez des ancres et des href internes.

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>Atténuer les astuces d’obfuscation SVG par tracés

- Utilisez des tracés remplis avec `fill-rule: nonzero` et un moteur de rendu adapté (CairoSVG, resvg). Ne vous fiez pas à la normalisation des jetons de tracé.<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- Évitez le rendu des contours ; privilégiez les formes pleines afin d’éviter les artefacts de lignes fines causés par de minuscules déplacements relatifs.
- Conservez une viewBox stable pour chaque rendu afin que les formes identiques soient rastérisées de manière cohérente d’un lot à l’autre.

## <span class="translation-source-anchor" id="performance-notes"></span>Remarques sur les performances

- En pratique, les livres se ramènent à quelques centaines de glyphes uniques (p. ex. ~361, ligatures comprises). Mettez en cache les résultats SSIM par hachage perceptuel.<sup>[[1]](#references)</sup>
- Après la découverte initiale, les lots suivants réutilisent principalement des hachages connus ; le décodage devient limité par les entrées-sorties.
- Le rapport cité a relevé un SSIM moyen d’environ 0,95 ; signalez les correspondances obtenant un score faible pour qu’elles soient vérifiées manuellement.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>Généralisation à d’autres lecteurs

Le flux de travail Kindle laisse penser que des lecteurs similaires pourraient se prêter à la même normalisation lorsqu’ils :<sup>[[1]](#references)</sup>
- renvoient des segments de glyphes positionnés avec des identifiants numériques propres à la requête
- fournissent des glyphes vectoriels par requête (tracés SVG ou polices en sous-ensemble)
- pages maximum par requête

…peuvent être traitées avec la même normalisation :
- Rasteriser les formes par requête → hachage perceptuel → ID de forme
- Atlas des glyphes/ligatures candidates pour chaque variante de police
- SSIM (ou métrique perceptuelle similaire) pour attribuer les caractères
- Reconstituer la mise en page à partir des rectangles et styles des séquences

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>Exemple minimal d’acquisition (schéma)

Utilisez les outils de développement de votre navigateur pour capturer les en-têtes, cookies et jetons exacts utilisés par le lecteur lors de la requête `/renderer/render`. Reproduisez-les ensuite à l’aide d’un script ou de curl.<sup>[[1]](#references)</sup> Exemple de principe :

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

Ajustez les paramètres (ASIN du livre, plage de pages, fenêtre d’affichage) pour qu’ils correspondent aux requêtes du lecteur. Prévoyez une limite de 5 pages par requête.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>Résultats obtenus

- Ramener plus de 100 alphabets aléatoires à un espace de glyphes unique grâce au hachage perceptuel.<sup>[[1]](#references)</sup>
- Dans le test cité de 920 pages, 361 glyphes uniques ont été identifiés (100 %), avec un SSIM moyen de 0,9527.<sup>[[1]](#references)</sup>
- Le rapport source décrit l’EPUB reconstitué comme presque indiscernable de l’original.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Comment j’ai rétro-ingénié l’obfuscation Web de Kindle d’Amazon parce que leur application était nulle (Pixelmelt)](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG – moteur de rendu SVG vers PNG](https://cairosvg.org/)
- [3] [imagehash – Hachage d’image perceptuel (pHash)](https://pypi.org/project/ImageHash/)
- [4] [scikit-image – Indice de similarité structurelle (SSIM)](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 – Propriétés de remplissage](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg – Bibliothèque de rendu SVG](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
