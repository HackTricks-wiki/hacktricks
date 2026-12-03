# <span class="translation-source-anchor" id="image-steganography"></span>Steganografia ya Picha

{{#include ../../banners/hacktricks-training.md}}

Stego nyingi za picha za CTF huangukia katika mojawapo ya makundi haya:

- LSB/ndege za biti (PNG/BMP)
- Mizigo ya metadata/maoni
- Hitilafu za vipande vya PNG / urekebishaji wa uharibifu
- Zana za kikoa cha DCT cha JPEG (OutGuess, n.k.)
- Zinazotegemea fremu (GIF/APNG)

## <span class="translation-source-anchor" id="quick-triage"></span>Tathmini ya haraka

Tanguliza ushahidi wa kiwango cha kontena kabla ya uchanganuzi wa kina wa maudhui. Tazama [mchakato wa jumla wa stego](../workflow/) kwa utambuzi na uchimbaji wa faili kabla ya majaribio mahususi ya picha.

- Thibitisha faili na kagua muundo: `file`, `magick identify -verbose`, vithibitishaji vya fomati (k.m., `pngcheck`).
- Toa metadata na mifuatano inayoonekana: `exiftool -a -u -g1`, `strings`.
- Angalia maudhui yaliyopachikwa/yaliyoongezwa: `binwalk` na ukaguzi wa mwisho wa faili (`tail | xxd`).
- Chagua njia kulingana na kontena:
  - PNG/BMP: ndege za biti/LSB na hitilafu za kiwango cha vipande.
  - JPEG: metadata + zana za kikoa cha DCT (familia za aina ya OutGuess/F5).
  - GIF/APNG: utoaji wa fremu, ulinganishaji wa tofauti za fremu, hila za paleti.

## <span class="translation-source-anchor" id="bit-planes--lsb"></span>Ndege za biti / LSB

### <span class="translation-source-anchor" id="technique"></span>Mbinu

PNG/BMP ni maarufu katika CTF kwa sababu huhifadhi pikseli kwa namna inayorahisisha **udanganyifu wa kiwango cha biti** . Mbinu ya kawaida ya kuficha/kutoa ni:

- Kila chaneli ya pikseli (R/G/B/A) ina biti nyingi.
- **Biti yenye thamani ndogo zaidi** (LSB) ya kila chaneli hubadilisha picha kwa kiwango kidogo sana.
- Wavamizi huficha data katika biti hizo za thamani ya chini, wakati mwingine kwa kutumia hatua maalum, mpangilio wa ubadilishaji au chaguo la chaneli kwa kila chaneli.

Mambo ya kutarajia katika changamoto:

- Mzigo upo katika chaneli moja pekee (k.m., LSB ya `R`).
- Data iliyobebwa iko katika chaneli ya alfa.
- Data iliyobebwa hubanwa/kusimbwa baada ya kutolewa.
- Ujumbe husambazwa kwenye plane au kufichwa kupitia XOR kati ya plane.

Familia za ziada unazoweza kukutana nazo (kulingana na utekelezaji):

- **Ulinganishaji wa LSB** (si kugeuza biti tu, bali marekebisho ya +/-1 ili ilingane na biti lengwa)
- **Ufichaji unaotegemea paleti/indeksi** (PNG/GIF zenye indeks: data iliyobebwa iko kwenye indeksi za rangi badala ya RGB ghafi)
- **Data iliyobebwa katika alfa pekee** (haionekani kabisa katika mwonekano wa RGB)

### <span class="translation-source-anchor" id="indexed-color-palette-indices"></span>Indeksi za paleti ya rangi zenye indeks

PNG au GIF yenye indeks huhifadhi **indeksi** ya paleti kwa kila pikseli, si thamani tatu za RGB. Indeksi mbili zinaweza kuhusishwa na rangi ileile inayoonekana, kwa hiyo kubadilisha kuwa RGB kabla ya uchanganuzi kunaweza kufuta tofauti iliyofichwa. Kagua maingizo ya paleti yaliyorudiwa au yanayofanana sana, kisha tengeneza kinyago cha biti za pikseli zinazotumia kila indeks inayotia shaka. Hii imefichua maandishi yaliyofichwa na mabadiliko ya misimbo ya QR katika changamoto za hivi majuzi za GIF.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>

Kwa PNG yenye indeks ya fremu moja (au **fremu ya kwanza** ya GIF), hifadhi hali ya Pillow ya `P` na ubadilishe `target` iwe indeks ya kuvutia iliyoripotiwa na hati-tumizi. Kagua uwazi (`tRNS` au indeks ya uwazi ya GIF) pamoja na RGB unapochagua indeksi.<sup>[[3]](#references)[[5]](#references)</sup>

```python
from PIL import Image
im = Image.open("suspect.png")
assert im.mode == "P", "requires indexed pixels; do not convert to RGB"
used = sorted(set(im.getdata()))
palette = im.getpalette()
for i in used:
    same = [j for j in used if j != i and palette[3*i:3*i+3] == palette[3*j:3*j+3]]
    if same:
        print(i, "shares RGB with", same)
target = 1  # replace with an index to isolate
mask = bytes(255 if i == target else 0 for i in im.getdata())
Image.frombytes("L", im.size, mask).save("index-mask.png")
```

Kwa GIF zilizohuishwa, kagua fremu kando. Kwa kawaida Pillow hubadilisha fremu za baadaye kuwa RGB/RGBA wakati wa kuunganisha; `GifImagePlugin.LOADING_STRATEGY = GifImagePlugin.LoadingStrategy.RGB_AFTER_DIFFERENT_PALETTE_ONLY` huhifadhi hali ya `P` tu ikiwa paleti haibadiliki. Ikiwa fremu ina paleti ya ndani au tayari imeunganishwa, kagua data asili ya fremu yenye indeks badala ya kuchukulia pikseli zilizobadilishwa kuwa RGB kama indeksi.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="tooling"></span>Zana

#### zsteg

`zsteg` huhesabu mifumo mingi ya utoaji wa LSB/plane za biti kwa PNG/BMP:

```bash
zsteg -a file.png
```

Hifadhi: https://github.com/zed-0xff/zsteg

#### StegoVeritas / Stegsolve

- `stegoVeritas`: hutekeleza mfululizo wa mabadiliko (metadata, mabadiliko ya picha, na kujaribu kwa nguvu tofauti za LSB).
- `stegsolve`: vichujio vya kuona vya kutumia mwenyewe (kutenga chaneli, kukagua plane, XOR, n.k.).

Pakua Stegsolve: https://github.com/eugenekolo/sec-tools/tree/master/stego/stegsolve/stegsolve

#### <span class="translation-source-anchor" id="fft-based-visibility-tricks"></span>Mbinu za kuonekana zinazotegemea FFT

FFT si uchimbaji wa LSB; hutumika pale ambapo maudhui yamefichwa kimakusudi katika masafa ya frequency au katika ruwaza fiche.

- Onyesho la EPFL: http://bigwww.epfl.ch/demo/ip/demos/FFT/
- Fourifier: https://www.ejectamenta.com/Fourifier-fullscreen/
- FFTStegPic: https://github.com/0xcomposure/FFTStegPic

Uchunguzi wa awali unaotegemea wavuti hutumiwa mara nyingi katika CTF:

- Aperi’Solve: https://aperisolve.com/
- StegOnline: https://stegonline.georgeom.net/

## <span class="translation-source-anchor" id="png-internals-chunks-corruption-and-hidden-data"></span>Muundo wa ndani wa PNG: vipande, uharibifu na data iliyofichwa

### <span class="translation-source-anchor" id="technique-1"></span>Mbinu

PNG ni fomati yenye vipande. Katika changamoto nyingi, data inayobeba taarifa huhifadhiwa kwenye kiwango cha kontena/kipande badala ya thamani za pikseli:

- **Baiti za ziada baada ya `IEND`** (programu nyingi za kutazama picha hupuuza baiti za mwisho)
- **Vipande saidizi visivyo vya kawaida** vinavyobeba data; tazama [mchakato wa kukagua vipande vya PNG na kuchonga data](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/png-tricks.md#extract-ancillary-chunk-payloads).
- **Vichwa vilivyoharibika** vinavyoficha vipimo au kuvuruga vichanganuzi hadi vitengenezwe

Maeneo ya vipande yenye uwezekano mkubwa wa kuwa na taarifa ya kuchunguza:

- `tEXt` / `iTXt` / `zTXt` (metadata ya maandishi, wakati mwingine iliyobanwa)
- `iCCP` (wasifu wa ICC) na vipande vingine saidizi vinavyotumika kubeba data
- `eXIf` (data ya EXIF katika PNG)

### <span class="translation-source-anchor" id="png-scanline-filter-bytes-as-a-carrier"></span>Baiti za kichujio za mistari ya uchanganuzi ya PNG kama kibebaji

PNG huhifadhi baiti moja ya aina ya kichujio (0–4) kabla ya kila mstari wa uchanganuzi katika mtiririko wa `IDAT` uliotenguliwa. Baiti hizi si thamani za pikseli; pikseli za RGB zilizofasiriwa hazihifadhi chaguo asilia za vichujio, na usimbaji upya unaweza kuzibadilisha. Kisimbaji kinaweza kubadilisha vichujio kihalali, lakini ruwaza za kimakusudi zinaweza kusimba ujumbe mfupi; changamoto ya hivi karibuni ilitumia thamani za kichujio 1–4 kama alama za biti mbili. Kagua **faili asilia** na uunganishe data yote ya `IDAT` kabla ya kuitengua. Kwa hali ifuatayo isiyoingiliana, ya RGB/RGBA ya biti 8, stride ni upana ukizidishwa na idadi ya chaneli; picha za Adam7 zinahitaji upana maalumu wa mistari ya uchanganuzi kwa kila pasi.<sup>[[3]](#references)[[7]](#references)</sup>

<details>
<summary>Orodhesha baiti za kichujio za mistari ya uchanganuzi ya PNG bila kusimba upya</summary>

```python
from pathlib import Path
import struct, sys, zlib
b = Path(sys.argv[1]).read_bytes()
assert b[:8] == b"\x89PNG\r\n\x1a\n"
w, h, depth, color, comp, method, interlace = struct.unpack(">IIBBBBB", b[16:29])
assert (depth, color, comp, method, interlace) in ((8, 2, 0, 0, 0), (8, 6, 0, 0, 0))
stride = w * (3 if color == 2 else 4)
off, parts = 8, []
while off + 12 <= len(b):
    n = int.from_bytes(b[off:off+4], "big")
    kind = b[off+4:off+8]
    assert off + n + 12 <= len(b)
    if kind == b"IDAT":
        parts.append(b[off+8:off+8+n])
    off += n + 12
    if kind == b"IEND":
        break
raw = zlib.decompress(b"".join(parts))
assert len(raw) == h * (stride + 1)
filters = raw[::stride+1]
assert all(f <= 4 for f in filters)
print(filters.hex(" "))
```

</details>

Iendeshe kama `python3 filters.py suspect.png`. Angalia ikiwa mfuatano wa vichujio, badala ya pikseli zilizofasiriwa, unafuata mpangilio unaoeleweka wa alama. Chaguo la mpangilio hutegemea changamoto; tofauti pekee si uthibitisho wa steganografia.<sup>[[3]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="triage-commands"></span>Amri za uchunguzi wa awali

```bash
magick identify -verbose file.png
pngcheck -v file.png
```

Mambo ya kuangalia:

- Mchanganyiko usio wa kawaida wa upana/urefu/idadi ya biti/aina ya rangi
- Hitilafu za CRC/vipande (kwa kawaida pngcheck huonyesha mahali hususa pa hitilafu)
- Maonyo kuhusu data ya ziada baada ya `IEND`

Ikiwa unahitaji mwonekano wa kina zaidi wa vipande:

```bash
pngcheck -vp file.png
exiftool -a -u -g1 file.png
```

Marejeleo muhimu:

- Vipimo vya PNG (muundo, vipande): https://www.w3.org/TR/PNG/
- Mbinu za hila za fomati za faili (hali za pembezoni za PNG/JPEG/GIF): https://github.com/corkami/docs

## <span class="translation-source-anchor" id="jpeg-metadata-dct-domain-tools-and-ela-limitations"></span>JPEG: metadata, zana za kikoa cha DCT na vikwazo vya ELA

### <span class="translation-source-anchor" id="technique-2"></span>Mbinu

JPEG haihifadhiwi kama pikseli ghafi; hubanwa katika kikoa cha DCT. Ndiyo maana zana za steganografia za JPEG hutofautiana na zana za LSB za PNG:

- Mizigo ya metadata/maoni iko katika kiwango cha faili (huashiria sana na hukaguliwa haraka)
- Zana za steganografia za kikoa cha DCT hupachika biti katika vigawo vya masafa

Kwa matumizi ya vitendo, ichukulie JPEG kama:

- Kontena la sehemu za metadata (huashiria sana na hukaguliwa haraka)
- Kikoa cha mawimbi yaliyobanwa (vigawo vya DCT) ambamo zana maalum za steganografia hufanya kazi

### <span class="translation-source-anchor" id="quick-checks"></span>Ukaguzi wa haraka

```bash
exiftool file.jpg
strings -n 6 file.jpg | head
binwalk file.jpg
```

Sehemu zinazoashiria sana:

- Metadata ya EXIF/XMP/IPTC
- Sehemu ya maoni ya JPEG (`COM`)
- Sehemu za programu (`APP1` kwa EXIF, `APPn` kwa data ya mtengenezaji)

### <span class="translation-source-anchor" id="common-tools"></span>Zana za kawaida

- OutGuess: https://github.com/resurrecting-open-source-projects/outguess
- OpenStego: https://www.openstego.com/

Ikiwa unakutana hasa na payload za steghide ndani ya JPEG, fikiria kutumia `stegseek` (hulazimisha manenosiri kwa kasi zaidi kuliko hati za zamani):

- [https://github.com/RickdeJager/stegseek](https://github.com/RickdeJager/stegseek)

### <span class="translation-source-anchor" id="error-level-analysis"></span>Uchanganuzi wa Viwango vya Hitilafu

ELA huangazia vizalia tofauti vya ukandamizaji upya; inaweza kukuonyesha maeneo yaliyohaririwa, lakini yenyewe si kitambua stego:

- [https://29a.ch/sandbox/2012/imageerrorlevelanalysis/](https://29a.ch/sandbox/2012/imageerrorlevelanalysis/)

## <span class="translation-source-anchor" id="animated-images"></span>Picha zilizohuishwa

### <span class="translation-source-anchor" id="technique-3"></span>Mbinu

Kwa picha zilizohuishwa, chukulia kwamba ujumbe uko:

- Katika fremu moja (rahisi), au
- Umesambazwa katika fremu kadhaa (mpangilio ni muhimu), au
- Unaoonekana tu unapolinganisha fremu zinazofuatana

### <span class="translation-source-anchor" id="extract-frames"></span>Kutoa fremu

```bash
ffmpeg -i anim.gif frame_%04d.png
```

Kisha zichukulie fremu kama PNG za kawaida: `zsteg`, `pngcheck`, kutenganisha chaneli.

Zana mbadala:

- `gifsicle --explode anim.gif` (utoaji wa haraka wa fremu)
- `imagemagick`/`magick` kwa mabadiliko ya kila fremu

Ulinganishaji wa tofauti kati ya fremu mara nyingi ndio huamua:

```bash
magick frame_0001.png frame_0002.png -compose difference -composite diff.png
```

### <span class="translation-source-anchor" id="apng-pixel-count-encoding"></span>Usimbaji wa idadi ya pikseli kwenye APNG

- Tambua kontena za APNG: `exiftool -a -G1 file.png | grep -i animation` au `file`.
- Toa fremu bila kubadilisha muda wake: `ffmpeg -i file.png -vsync 0 frames/frame_%03d.png`.
- Rejesha payload zilizosimbwa kama idadi ya pikseli kwa kila fremu:

```python
from PIL import Image
import glob
out = []
for f in sorted(glob.glob('frames/frame_*.png')):
    counts = Image.open(f).getcolors()
    target = dict(counts).get((255, 0, 255, 255))  # adjust the target color
    out.append(target or 0)
print(bytes(out).decode('latin1'))
```

Changamoto za picha zilizohuishwa zinaweza kusimba kila baiti kama idadi ya rangi mahususi katika kila fremu; kuunganisha idadi hizo hurejesha ujumbe.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="password-protected-embedding"></span>Ufiche uliohifadhiwa kwa nenosiri

Ikiwa unashuku ufiche unaolindwa na kaulisiri badala ya mabadiliko ya kiwango cha pikseli, kwa kawaida hii ndiyo njia ya haraka zaidi.

### steghide

Inasaidia `JPEG, BMP, WAV, AU` na inaweza kupachika/kutoa data fiche zilizosimbwa kwa njia fiche.

```bash
steghide info file
steghide extract -sf file --passphrase 'password'
```

Hifadhi: https://github.com/StefanoDeVuono/steghide

### StegCracker

```bash
stegcracker file.jpg wordlist.txt
```

Hifadhi: https://github.com/Paradoxis/StegCracker

### stegpy

Inasaidia PNG/BMP/GIF/WebP/WAV.

Hifadhi: https://github.com/dhsdshdhk/stegpy





## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Flagvent 2025 (Wastani) — pink, Orodha ya matamanio ya Santa, Metadata ya Krismasi, Kelele Iliyorekodiwa](https://0xdf.gitlab.io/flagvent2025/medium)
- [2] [Maelezo ya HackVent 2024 — Rangi Zilizopindishwa](https://www.bigigloo.de/download/Write-Up_HackVent_2024.pdf)
- [3] [Vipimo vya Portable Network Graphics (PNG), Toleo la Tatu](https://www.w3.org/TR/png-3/)
- [4] [XESXOR — Ndani kabisa, kuna kitu majini](https://www.xesxor.com/writeups/custom-other-deep-down-there-s-something-in-the-water)
- [5] [Miundo ya faili za picha ya Pillow — GIF](https://pillow.readthedocs.io/en/stable/handbook/image-file-formats.html)
- [6] [Vipimo vya GIF89a](https://giflib.sourceforge.net/gifstandard/GIF89a.html)
- [7] [Itifaki ya Afterimage — Maelezo ya CTF](https://github.com/Team-Cyfer-Trace/Crest-CTF-2.0-Writeup-by-Cyfer-Trace/blob/main/stegno/Afterimage-Protocol/writeup.md)
{{#include ../../banners/hacktricks-training.md}}
