# <span class="translation-source-anchor" id="stego-workflow"></span>Mtiririko wa kazi wa Stego

{{#include ../../banners/hacktricks-training.md}}

Matatizo mengi ya stego hutatuliwa haraka zaidi kwa uchunguzi wa kimfumo kuliko kwa kujaribu zana bila mpangilio.

## <span class="translation-source-anchor" id="core-flow"></span>Mtiririko mkuu

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>Orodha ya haraka ya ukaguzi wa awali

Lengo ni kujibu maswali mawili kwa ufanisi:

1. Kontena/umbizo halisi ni lipi?
2. Payload iko kwenye metadata, baiti zilizoongezwa, faili zilizopachikwa, au stego ya kiwango cha maudhui?

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) Tambua kontena

```bash
file target
ls -lah target
```

Ikiwa `file` na kiendelezi havilingani, chunguza sahihi badala ya kutegemea kiambishi tamati. `file` pia hutumia utambuzi wa kihisia na inaweza kuchanganywa na ingizo lenye hitilafu au la polyglot. Zichukulie fomati za kawaida kama makontena inapofaa (kwa mfano, hati za OOXML ni vifurushi vya ZIP).<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) Tafuta metadata na mifuatano ya maandishi iliyo wazi

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

Jaribu usimbaji kadhaa:

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) Kagua data iliyoongezwa / faili zilizopachikwa

```bash
binwalk target
binwalk -e target
```

Ikiwa uchimbaji hautafaulu lakini sahihi zimeripotiwa, kata mwenyewe maeneo ya baiti ukitumia `dd` na utekeleze tena `file` kwenye eneo lililokatwa.

Ikiwa mahali pa kuanzia ni picha ya diski badala ya faili iliyorejeshwa, tumia kwanza [zana za uchunguzi wa kitaalamu za kukata na kurejesha faili](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md) ili kurejesha faili zinazoweza kufaa; kisha endelea na mtiririko huu wa kazi kwa kila faili.

#### <span class="translation-source-anchor" id="4-if-image"></span>4) Ikiwa ni picha

- Kagua hitilafu zisizo za kawaida: `magick identify -verbose file`
- Ikiwa ni PNG/BMP, orodhesha bit-plane/LSB: `zsteg -a file.png`
- Thibitisha muundo wa PNG: `pngcheck -v file.png`
- Tumia vichujio vya kuona (Stegsolve / StegoVeritas) pale maudhui yanaweza kufichuliwa na mabadiliko ya chaneli/plane

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) Ikiwa ni sauti

- Anza na spektrogramu (Sonic Visualiser)
- Simbua/kagua mitiririko: `ffmpeg -v info -i file -f null -`
- Ikiwa sauti inafanana na toni zilizopangwa, jaribu usimbuaji wa DTMF

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>Zana za msingi

Hizi hutambua visa vya mara kwa mara katika kiwango cha kontena: data za metadata, baiti zilizoongezwa, na faili zilizopachikwa zilizofichwa kwa kutumia kiendelezi.<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

Hazina: https://github.com/ReFirmLabs/binwalk

#### Foremost

```bash
foremost -i file
```

Hazina ya mradi: `korczis/foremost`.<sup>[[4]](#references)</sup>

#### Exiftool / Exiv2

```bash
exiftool file
exiv2 file
```

#### file / strings

```bash
file file
strings -n 6 file
```

#### cmp

```bash
cmp original.jpg stego.jpg -b -l
```

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>Kontena, data zilizoongezwa, na mbinu za polyglot

Changamoto nyingi za steganografia huhusisha baiti za ziada baada ya faili halali, au hifadhi zilizopachikwa zilizofichwa kwa kutumia kiendelezi.

#### <span class="translation-source-anchor" id="appended-payloads"></span>Mizigo ya data iliyoongezwa

Miundo mingi hupuuza baiti za mwisho. Faili ya ZIP/PDF/skripti inaweza kuongezwa kwenye kontena la picha/sauti.

Ukaguzi wa haraka:

```bash
binwalk file
tail -c 200 file | xxd
```

Ikiwa unajua nafasi ya kuanzia, kata data kwa kutumia `dd`:

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>Baiti za alama ya faili

Wakati `file` inachanganyikiwa, tafuta baiti za alama ya faili kwa `xxd` na uzilinganishe na saini zinazojulikana:

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>ZIP iliyojificha

Jaribu `7z` na `unzip` hata kama kiendelezi hakionyeshi kuwa ni ZIP:

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>Mambo yasiyo ya kawaida yanayohusiana na stego

Viungo vya haraka vya mifumo inayoonekana mara kwa mara karibu na stego (QR kutoka kwa data ya mfumo wa jozi, nukta nundu, n.k.).

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>Misimbo ya QR kutoka kwa data ya mfumo wa jozi

Ikiwa urefu wa blob ni mraba kamili, huenda ikawa pikseli ghafi za picha/msimbo wa QR.

```python
import math
math.isqrt(2500)  # 50
```

Kifaa saidizi cha kubadilisha data ya mfumo wa jozi kuwa picha:

- dCode, zana la picha za mfumo wa jozi.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="braille"></span>Breli

- Kitafsiri cha Breli cha Branah.<sup>[[6]](#references)</sup>

Kwa makusanyo mapana zaidi ya zana za steganografia na rasilimali mahususi za mbinu, angalia kifurushi cha zana za stego na orodha iliyokusanywa na 0xRick.<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [DominicBreuker/stego-toolkit - Picha ya Docker iliyo na zana maarufu zaidi za steganografia zikiwa zimeunganishwa](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston na wenzake — Mikataba ya Ufungashaji Wazi ya ECMA-376](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — Picha ya Mfumo wa Jozi](https://www.dcode.fr/binary-image)
- [6] [Branah — Kitafsiri cha Breli](https://www.branah.com/braille-translator)
- [7] [0xRick - Rasilimali za Steganografia](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
