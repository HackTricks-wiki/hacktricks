# <span class="translation-source-anchor" id="svgfont-glyph-analysis--web-drm-deobfuscation-raster-hashing--ssim"></span>Ανάλυση γλυφών SVG/γραμματοσειρών και αποσυσκότιση DRM ιστού (κατακερματισμός ράστερ + SSIM)

{{#include ../../../banners/hacktricks-training.md}}

Αυτή η σελίδα περιγράφει πρακτικές τεχνικές ανάκτησης κειμένου από διαδικτυακά προγράμματα ανάγνωσης που παρέχουν τοποθετημένες σειρές γλυφών μαζί με ορισμούς διανυσματικών γλυφών ανά αίτημα (διαδρομές SVG) και τυχαιοποιούν τα αναγνωριστικά γλυφών σε κάθε αίτημα, ώστε να αποτρέπουν την αυτοματοποιημένη συλλογή δεδομένων. Η βασική ιδέα είναι να αγνοούμε τα αριθμητικά αναγνωριστικά γλυφών που ισχύουν μόνο για κάθε αίτημα και να αποτυπώνουμε τα οπτικά σχήματα μέσω κατακερματισμού ράστερ, αντιστοιχίζοντάς τα στη συνέχεια με χαρακτήρες μέσω SSIM, σε σύγκριση με έναν άτλαντα γραμματοσειράς αναφοράς. Η ίδια προσέγγιση μπορεί να γενικευτεί σε προγράμματα προβολής με παρόμοιες προστασίες.<sup>[[1]](#references)</sup>

Προειδοποίηση: Χρησιμοποιείτε αυτές τις τεχνικές μόνο για τη δημιουργία αντιγράφων ασφαλείας περιεχομένου που σας ανήκει νόμιμα και σύμφωνα με τους ισχύοντες νόμους και όρους.

## <span class="translation-source-anchor" id="acquisition-example-kindle-cloud-reader"></span>Απόκτηση (παράδειγμα: Kindle Cloud Reader)

Παρατηρημένο τελικό σημείο:<sup>[[1]](#references)</sup>
- [https://read.amazon.com/renderer/render](https://read.amazon.com/renderer/render)

Απαιτούμενα υλικά ανά συνεδρία:<sup>[[1]](#references)</sup>
- Cookies συνεδρίας του προγράμματος περιήγησης (κανονική σύνδεση στο Amazon)
- Διακριτικό απόδοσης από κλήση API startReading
- Πρόσθετο διακριτικό συνεδρίας ADP που χρησιμοποιείται από το πρόγραμμα απόδοσης

Συμπεριφορά:<sup>[[1]](#references)</sup>
- Κάθε αίτημα, όταν αποστέλλεται με κεφαλίδες και cookies ισοδύναμα με εκείνα του προγράμματος περιήγησης, επιστρέφει ένα αρχείο TAR που περιορίζεται σε 5 σελίδες.
- Για ένα μεγάλο βιβλίο θα χρειαστείτε πολλές δέσμες· κάθε δέσμη χρησιμοποιεί διαφορετική τυχαιοποιημένη αντιστοίχιση αναγνωριστικών γλυφών.

Τυπικά περιεχόμενα TAR:<sup>[[1]](#references)</sup>
- page_data_0_4.json — τοποθετημένες σειρές κειμένου ως ακολουθίες αναγνωριστικών γλυφών (όχι Unicode)
- glyphs.json — ορισμοί διαδρομών SVG ανά αίτημα για κάθε γλυφή και fontFamily
- toc.json — πίνακας περιεχομένων
- metadata.json — μεταδεδομένα βιβλίου
- location_map.json — αντιστοιχίσεις λογικών→οπτικών θέσεων

Παράδειγμα δομής σειράς σελίδας:<sup>[[1]](#references)</sup>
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

Παράδειγμα καταχώρισης στο glyphs.json:<sup>[[1]](#references)</sup>
```json
{
  "24": {"path": "M 450 1480 L 820 1480 L 820 0 L 1050 0 L 1050 1480 ...", "fontFamily": "bookerly_normal"}
}
```

Σημειώσεις για τεχνάσματα διαδρομών κατά της αυτοματοποιημένης συλλογής:<sup>[[1]](#references)</sup>
- Οι διαδρομές μπορεί να περιλαμβάνουν μικροσκοπικές σχετικές μετακινήσεις (π.χ. `m3,1 m1,6 m-4,-7`) που μπερδεύουν πολλούς αναλυτές διανυσματικών γραφικών και αφελείς μεθόδους δειγματοληψίας διαδρομών.
- Αποδίδετε πάντα τα πλήρη γεμισμένα μονοπάτια με μια αξιόπιστη μηχανή SVG (π.χ. CairoSVG), αντί να συγκρίνετε εντολές ή συντεταγμένες.

## <span class="translation-source-anchor" id="why-naïve-decoding-fails"></span>Γιατί αποτυγχάνει η αφελής αποκωδικοποίηση

- Τυχαιοποιημένη αντικατάσταση γλυφών ανά αίτημα: η αντιστοίχιση αναγνωριστικού γλυφής→χαρακτήρα αλλάζει σε κάθε δέσμη· τα αναγνωριστικά δεν έχουν καθολική σημασία.<sup>[[1]](#references)</sup>
- Η άμεση σύγκριση συντεταγμένων SVG είναι εύθραυστη: πανομοιότυπα σχήματα μπορεί να διαφέρουν στις αριθμητικές συντεταγμένες ή στην κωδικοποίηση εντολών ανά αίτημα.<sup>[[1]](#references)</sup>
- Η OCR σε μεμονωμένα γλυφά έχει χαμηλή απόδοση (≈50%), συγχέει σημεία στίξης και παρόμοια γλυφά και αγνοεί τις συμπλέξεις.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="working-pipeline-request-agnostic-glyph-normalization-and-mapping"></span>Λειτουργική διοχέτευση: κανονικοποίηση και αντιστοίχιση γλυφών ανεξάρτητες από το αίτημα

1) Ραστεροποίηση γλυφών SVG ανά αίτημα
- Δημιουργήστε ένα ελάχιστο έγγραφο SVG για κάθε γλυφό με το παρεχόμενο `path` και αποδώστε το σε σταθερό καμβά (π.χ. 512×512) χρησιμοποιώντας το CairoSVG ή αντίστοιχη μηχανή που χειρίζεται δύσκολες ακολουθίες μονοπατιών.<sup>[[1]](#references)[[2]](#references)</sup>
- Αποδώστε με μαύρο γέμισμα σε λευκό φόντο· αποφύγετε τις γραμμές περιγράμματος, ώστε να εξαλείψετε τα τεχνουργήματα που εξαρτώνται από τη μηχανή απόδοσης και την εξομάλυνση.

2) Αντιληπτικό αποτύπωμα για ταυτοποίηση μεταξύ αιτημάτων
- Υπολογίστε ένα αντιληπτικό αποτύπωμα (π.χ. pHash μέσω `imagehash.phash`) για την εικόνα κάθε γλυφού.<sup>[[3]](#references)</sup>
- Χρησιμοποιήστε το αποτύπωμα ως σταθερό αναγνωριστικό: το ίδιο οπτικό σχήμα σε διαφορετικά αιτήματα αντιστοιχίζεται στο ίδιο αντιληπτικό αποτύπωμα, παρακάμπτοντας τα τυχαιοποιημένα αναγνωριστικά.

3) Δημιουργία άτλαντα γραμματοσειράς αναφοράς
- Κατεβάστε τις γραμματοσειρές TTF/OTF-στόχους (π.χ. Bookerly σε κανονική, πλάγια, έντονη και έντονη πλάγια γραφή).<sup>[[1]](#references)</sup>
- Αποδώστε υποψήφιους χαρακτήρες για A–Z, a–z, 0–9, σημεία στίξης, ειδικά σημεία (παύλες en/em, εισαγωγικά) και ρητές συμπλέξεις: `ff`, `fi`, `fl`, `ffi`, `ffl`.
- Διατηρήστε ξεχωριστούς άτλαντες για κάθε παραλλαγή γραμματοσειράς (κανονική/πλάγια/έντονη/έντονη πλάγια).
- Χρησιμοποιήστε έναν κατάλληλο μηχανισμό διαμόρφωσης κειμένου (HarfBuzz), αν θέλετε πιστότητα σε επίπεδο γλυφού για τις συμπλέξεις· η απλή ραστεροποίηση μέσω Pillow ImageFont μπορεί να αρκεί, εφόσον αποδώσετε απευθείας τις συμβολοσειρές των συμπλέξεων και ο μηχανισμός διαμόρφωσης τις επιλύσει.

4) Αντιστοίχιση οπτικής ομοιότητας με SSIM
- Για κάθε άγνωστη εικόνα γλυφού, υπολογίστε το SSIM (Δείκτης Δομικής Ομοιότητας) σε σύγκριση με όλες τις υποψήφιες εικόνες σε όλους τους άτλαντες παραλλαγών γραμματοσειράς.<sup>[[4]](#references)</sup>
- Αντιστοιχίστε τη συμβολοσειρά χαρακτήρων της καλύτερης αντιστοίχισης. Το SSIM απορροφά καλύτερα τις μικρές διαφορές στην εξομάλυνση, την κλίμακα και τις συντεταγμένες από ό,τι οι συγκρίσεις ακριβούς αντιστοιχίας εικονοστοιχείων.<sup>[[1]](#references)[[4]](#references)</sup>

5) Χειρισμός ορίων και ανακατασκευή
- Όταν ένα γλυφό αντιστοιχεί σε σύμπλεξη (πολλούς χαρακτήρες), αναπτύξτε την κατά την αποκωδικοποίηση.<sup>[[1]](#references)</sup>
- Χρησιμοποιήστε τα ορθογώνια των τμημάτων κειμένου (πάνω/αριστερά/δεξιά/κάτω) για να συναγάγετε αλλαγές παραγράφου (διαφορές Y), στοίχιση (μοτίβα X), στυλ και μεγέθη.<sup>[[1]](#references)</sup>
- Σειριοποιήστε σε HTML/EPUB διατηρώντας τα `fontStyle`, `fontWeight`, `fontSize` και τους εσωτερικούς συνδέσμους.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-tips"></span>Συμβουλές υλοποίησης

- Κανονικοποιήστε όλες τις εικόνες στο ίδιο μέγεθος και σε κλίμακα του γκρι πριν από τον υπολογισμό του κατακερματισμού και του SSIM.
- Αποθηκεύστε στην προσωρινή μνήμη τα αποτελέσματα με βάση τον αντιληπτικό κατακερματισμό, ώστε να αποφεύγετε τον επανυπολογισμό του SSIM για επαναλαμβανόμενα γλυφά σε διαφορετικές δέσμες.
- Χρησιμοποιήστε υψηλή ανάλυση raster (π.χ. 256–512 px) για καλύτερη διάκριση· υποβαθμίστε την ανάλυση πριν από το SSIM, όπου χρειάζεται, για ταχύτερη επεξεργασία.
- Αν χρησιμοποιείτε το Pillow για την απόδοση υποψήφιων γραμματοσειρών TTF, ορίστε το ίδιο μέγεθος καμβά και κεντράρετε το γλυφό· προσθέστε περιθώριο για να μην αποκόπτονται τα ανιόντα και τα κατιόντα.

<details>
<summary>Python: ολοκληρωμένη κανονικοποίηση και αντιστοίχιση γλυφών (κατακερματισμός raster + SSIM)</summary>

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

## <span class="translation-source-anchor" id="layoutepub-reconstruction-heuristics"></span>Ευρετικές για ανακατασκευή διάταξης/EPUB

Η αναφορά χρησιμοποίησε τη γεωμετρία των τμημάτων κειμένου, τα πεδία μορφοποίησης και τα μεταδεδομένα συνδέσμων, για να διατηρήσει τη μορφοποίηση του ανακατασκευασμένου εγγράφου.<sup>[[1]](#references)</sup>

- Αλλαγές παραγράφου: Αν η συντεταγμένη Y της κορυφής του επόμενου τμήματος κειμένου υπερβαίνει τη γραμμή βάσης της προηγούμενης γραμμής κατά ένα όριο σχετικό με το μέγεθος της γραμματοσειράς, ξεκινήστε νέα παράγραφο.<sup>[[1]](#references)</sup>
- Στοίχιση: Ομαδοποιήστε τις παραγράφους με παρόμοια αριστερή συντεταγμένη X για αριστερή στοίχιση· εντοπίστε τις κεντραρισμένες γραμμές από τα συμμετρικά περιθώρια και τις δεξιά στοιχισμένες από τα δεξιά άκρα.
- Μορφοποίηση: Διατηρήστε την πλάγια/έντονη γραφή μέσω των `fontStyle`/`fontWeight`· διαφοροποιήστε τις κλάσεις CSS ανά ομάδες τιμών `fontSize`, ώστε να προσεγγίσετε τη μορφοποίηση επικεφαλίδων και κυρίως κειμένου.
- Σύνδεσμοι: Αν τα τμήματα κειμένου περιλαμβάνουν μεταδεδομένα συνδέσμων (π.χ. `positionId`), δημιουργήστε άγκυρες και εσωτερικά href.

## <span class="translation-source-anchor" id="mitigating-svg-anti-scraping-path-tricks"></span>Αντιμετώπιση τεχνασμάτων διαδρομών SVG κατά της απόξεσης δεδομένων

- Χρησιμοποιήστε γεμισμένες διαδρομές με `fill-rule: nonzero` και κατάλληλο renderer (CairoSVG, resvg). Μην βασίζεστε στην κανονικοποίηση των διακριτών στοιχείων διαδρομής.<sup>[[1]](#references)[[2]](#references)[[5]](#references)[[6]](#references)</sup>
- Αποφύγετε την απόδοση περιγραμμάτων· εστιάστε σε συμπαγή γεμίσματα, για να παρακάμψετε τα τεχνουργήματα λεπτών γραμμών που προκαλούνται από μικροσκοπικές σχετικές μετακινήσεις.
- Διατηρήστε σταθερό το viewBox σε κάθε απόδοση, ώστε τα ίδια σχήματα να μετατρέπονται με συνέπεια σε raster σε όλες τις δέσμες.

## <span class="translation-source-anchor" id="performance-notes"></span>Σημειώσεις απόδοσης

- Στην πράξη, τα βιβλία καταλήγουν να περιέχουν μερικές εκατοντάδες μοναδικά γλυφά (π.χ. ~361 μαζί με τις συμπλέξεις). Αποθηκεύστε τα αποτελέσματα SSIM στην προσωρινή μνήμη με βάση τον αντιληπτικό κατακερματισμό.<sup>[[1]](#references)</sup>
- Μετά την αρχική ανίχνευση, οι επόμενες δέσμες επαναχρησιμοποιούν κυρίως γνωστούς κατακερματισμούς· η αποκωδικοποίηση περιορίζεται πλέον από την ταχύτητα εισόδου/εξόδου.
- Η αναφερόμενη μελέτη παρατήρησε μέσο SSIM περίπου 0,95· επισημάνετε για μη αυτόματο έλεγχο τις αντιστοιχίσεις με χαμηλή βαθμολογία.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="generalization-to-other-viewers"></span>Γενίκευση σε άλλα προγράμματα προβολής

Η ροή εργασιών του Kindle υποδηλώνει ότι παρόμοια προγράμματα προβολής μπορούν να υποβληθούν σε ανάλογη κανονικοποίηση, όταν:<sup>[[1]](#references)</sup>
- επιστρέφουν τοποθετημένα τμήματα κειμένου γλυφών με αριθμητικά αναγνωριστικά που ισχύουν για κάθε αίτημα
- παρέχουν διανυσματικά γλυφά ανά αίτημα (διαδρομές SVG ή υποσύνολα γραμματοσειρών)
- όριο σελίδων ανά αίτημα

…μπορούν να υποβληθούν σε επεξεργασία με την ίδια κανονικοποίηση:
- Rasterize τα σχήματα ανά αίτημα → αντιληπτικό hash → αναγνωριστικό σχήματος
- Άτλας υποψήφιων γλυφών/συνδέσμων ανά παραλλαγή γραμματοσειράς
- SSIM (ή παρόμοια αντιληπτική μετρική) για την αντιστοίχιση χαρακτήρων
- Ανακατασκευή της διάταξης από τα ορθογώνια των σειρών και τα στυλ

## <span class="translation-source-anchor" id="minimal-acquisition-example-sketch"></span>Ελάχιστο παράδειγμα λήψης δεδομένων (σχεδιάγραμμα)

Χρησιμοποιήστε τα DevTools του προγράμματος περιήγησής σας για να καταγράψετε τις ακριβείς κεφαλίδες, τα cookie και τα διακριτικά που χρησιμοποιεί ο αναγνώστης κατά την αίτηση στο `/renderer/render`. Έπειτα, αναπαραγάγετέ τα από ένα script ή με curl.<sup>[[1]](#references)</sup> Ενδεικτικό περίγραμμα:

```bash
curl 'https://read.amazon.com/renderer/render' \
  -H 'Cookie: session-id=...; at-main=...; sess-at-main=...' \
  -H 'x-adp-session: <ADP_SESSION_TOKEN>' \
  -H 'authorization: Bearer <RENDERING_TOKEN_FROM_startReading>' \
  -H 'User-Agent: <copy from browser>' \
  -H 'Accept: application/x-tar' \
  --compressed --output batch_000.tar
```

Προσαρμόστε τις παραμέτρους (ASIN βιβλίου, εύρος σελίδων, περιοχή προβολής) ώστε να αντιστοιχούν στα αιτήματα του αναγνώστη. Αναμένεται όριο 5 σελίδων ανά αίτημα.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="results-achievable"></span>Εφικτά αποτελέσματα

- Συγχωνεύστε 100+ τυχαιοποιημένα αλφάβητα σε έναν ενιαίο χώρο γλυφών μέσω αντιληπτικού κατακερματισμού.<sup>[[1]](#references)</sup>
- Στη δοκιμή 920 σελίδων που αναφέρεται, αντιστοιχίστηκαν 361 μοναδικές γλυφές (100%) με μέσο SSIM 0,9527.<sup>[[1]](#references)</sup>
- Η αρχική αναφορά περιγράφει το ανακατασκευασμένο EPUB ως σχεδόν μη διακρίσιμο από το πρωτότυπο.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Πώς ανέστρεψα την απόκρυψη του Kindle Web της Amazon επειδή η εφαρμογή τους ήταν χάλια (Pixelmelt)](https://blog.pixelmelt.dev/kindle-web-drm/)
- [2] [CairoSVG – Αποδοσέας SVG σε PNG](https://cairosvg.org/)
- [3] [imagehash – Αντιληπτικός κατακερματισμός εικόνας (pHash)](https://pypi.org/project/ImageHash/)
- [4] [scikit-image – Δείκτης δομικής ομοιότητας (SSIM)](https://scikit-image.org/docs/stable/api/skimage.metrics.html#skimage.metrics.structural_similarity)
- [5] [SVG 1.1 – Ιδιότητες γεμίσματος](https://www.w3.org/TR/SVG11/painting.html#FillRuleProperty)
- [6] [resvg – Βιβλιοθήκη απόδοσης SVG](https://github.com/linebender/resvg)

{{#include ../../../banners/hacktricks-training.md}}
