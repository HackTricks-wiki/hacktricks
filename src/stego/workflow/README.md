# <span class="translation-source-anchor" id="stego-workflow"></span>Stego radni tok

{{#include ../../banners/hacktricks-training.md}}

Većina stego zadataka rešava se brže sistematskom trijažom nego isprobavanjem nasumičnih alata.

## <span class="translation-source-anchor" id="core-flow"></span>Osnovni tok

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>Кратка контролна листа за почетну процену

Cilj je efikasno odgovoriti na dva pitanja:

1. Koji je stvarni kontejner/format?
2. Da li se sadržaj nalazi u metapodacima, dodatim bajtovima, ugrađenim datotekama ili steganografiji na nivou sadržaja?

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) Identifikujte kontejner

```bash
file target
ls -lah target
```

Ako se `file` i ekstenzija ne slažu, proverite potpis umesto da verujete sufiksu. `file` se takođe oslanja na heuristiku i može ga zbuniti neispravan ili poliglotski ulaz. Kada je primereno, tretirajte uobičajene formate kao kontejnere (na primer, OOXML dokumenti su ZIP paketi).<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) Potražite metapodatke i očigledne nizove znakova

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

Isprobajte više kodiranja:

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) Proverite da li postoje dodati podaci / ugrađene datoteke

```bash
binwalk target
binwalk -e target
```

Ako izdvajanje ne uspe, ali su prijavljeni potpisi, ručno izdvojite podatke sa odgovarajućih pomeraja pomoću `dd`, a zatim ponovo pokrenite `file` nad izdvojenim regionom.

Ako je polazna tačka slika diska, a ne oporavljena datoteka, najpre upotrebite [forenzičke alate za izdvajanje i oporavak datoteka](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md) da biste oporavili moguće datoteke; zatim nastavite ovaj postupak za svaku datoteku.

#### <span class="translation-source-anchor" id="4-if-image"></span>4) Ako je u pitanju slika

- Pregledajte anomalije: `magick identify -verbose file`
- Ako je u pitanju PNG/BMP, ispitajte bit-ravni/LSB: `zsteg -a file.png`
- Proverite strukturu PNG-a: `pngcheck -v file.png`
- Koristite vizuelne filtere (Stegsolve / StegoVeritas) kada sadržaj može da se otkrije transformacijama kanala/ravni

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) Ako je u pitanju audio

- Najpre pregledajte spektrogram (Sonic Visualiser)
- Dekodirajte/pregledajte tokove: `ffmpeg -v info -i file -f null -`
- Ako audio podseća na strukturisane tonove, isprobajte DTMF dekodiranje

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>Osnovni alati

Oni otkrivaju česte slučajeve na nivou kontejnera: metapodatke, dodatne bajtove i ugrađene datoteke skrivene nastavkom.<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

Repozitorijum: https://github.com/ReFirmLabs/binwalk

#### Foremost

```bash
foremost -i file
```

Repozitorijum projekta: `korczis/foremost`.<sup>[[4]](#references)</sup>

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

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>Kontejneri, dodati podaci i trikovi s poliglotima

Mnogi steganografski izazovi kriju dodatne bajtove posle ispravne datoteke ili ugrađene arhive skrivene nastavkom.

#### <span class="translation-source-anchor" id="appended-payloads"></span>Dodati sadržaji

Mnogi formati zanemaruju završne bajtove. ZIP/PDF/skripta mogu se dodati na kraj kontejnera slike/zvuka.

Brze provere:

```bash
binwalk file
tail -c 200 file | xxd
```

Ako znate pomeraj, izdvojite podatke pomoću `dd`:

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>Magični bajtovi

Kada se `file` zbuni, potražite magične bajtove pomoću `xxd` i uporedite ih sa poznatim potpisima:

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>Prikriveni ZIP

Isprobajte `7z` i `unzip`, čak i ako nastavak ne ukazuje na ZIP:

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>Neobičnosti povezane sa steganografijom

Brze poveznice ka obrascima koji se redovno pojavljuju uz steganografiju (QR kod iz binarnih podataka, Brajevo pismo itd.).

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>QR kodovi iz binarnih podataka

Ako je dužina binarnog niza savršen kvadrat, možda se radi o sirovim pikselima slike/QR koda.

```python
import math
math.isqrt(2500)  # 50
```

Alat za pretvaranje binarnih podataka u sliku:

- dCode помоћни алат за бинарне слике.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="braille"></span>Брајево писмо

- Branah преводилац за Брајево писмо.<sup>[[6]](#references)</sup>

За шири избор стеганографских алата и ресурса за појединачне технике погледајте приложени stego-toolkit и уређену листу 0xRick-а.<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [DominicBreuker/stego-toolkit — Docker слика са обједињеним најпопуларнијим стеганографским алатима](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston и др. — ECMA-376 конвенције за отворено паковање](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — бинарна слика](https://www.dcode.fr/binary-image)
- [6] [Branah — преводилац за Брајево писмо](https://www.branah.com/braille-translator)
- [7] [0xRick — стеганографски ресурси](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
