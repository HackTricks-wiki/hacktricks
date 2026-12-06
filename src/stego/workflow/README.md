# <span class="translation-source-anchor" id="stego-workflow"></span>Przepływ pracy ze steganografią

{{#include ../../banners/hacktricks-training.md}}

Większość zadań ze steganografii rozwiązuje się szybciej dzięki systematycznej analizie niż przez losowe wypróbowywanie narzędzi.

## <span class="translation-source-anchor" id="core-flow"></span>Podstawowy przebieg

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>Lista kontrolna szybkiej wstępnej oceny

Celem jest sprawne uzyskanie odpowiedzi na dwa pytania:

1. Jaki jest rzeczywisty kontener/format?
2. Czy ładunek znajduje się w metadanych, dopisanych bajtach, osadzonych plikach czy w steganografii na poziomie treści?

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) Zidentyfikuj kontener

```bash
file target
ls -lah target
```

Jeśli `file` i rozszerzenie pliku się nie zgadzają, zbadaj sygnaturę zamiast ufać rozszerzeniu. `file` również opiera się na heurystykach i może dać się zmylić niepoprawnym lub poliglotycznym wejściem. W stosownych przypadkach traktuj popularne formaty jako kontenery (na przykład dokumenty OOXML są pakietami ZIP).<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) Sprawdź metadane i oczywiste ciągi znaków

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

Wypróbuj kilka kodowań:

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) Sprawdź, czy dopisano dane lub osadzono pliki

```bash
binwalk target
binwalk -e target
```

Jeśli ekstrakcja się nie powiedzie, ale zostaną zgłoszone sygnatury, ręcznie wyodrębnij fragmenty od wskazanych przesunięć za pomocą `dd`, a następnie ponownie uruchom `file` dla wyodrębnionego fragmentu.

Jeśli punktem wyjścia jest obraz dysku, a nie odzyskany plik, najpierw użyj [narzędzi do analizy kryminalistycznej, wycinania i odzyskiwania plików](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md), aby odzyskać pliki-kandydatów; następnie kontynuuj ten proces dla każdego pliku.

#### <span class="translation-source-anchor" id="4-if-image"></span>4) W przypadku obrazu

- Sprawdź anomalie: `magick identify -verbose file`
- W przypadku PNG/BMP wyodrębnij płaszczyzny bitowe/LSB: `zsteg -a file.png`
- Zweryfikuj strukturę PNG: `pngcheck -v file.png`
- Użyj filtrów wizualnych (Stegsolve / StegoVeritas), jeśli treść może ujawnić się po przekształceniu kanałów lub płaszczyzn

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) W przypadku dźwięku

- Najpierw spektrogram (Sonic Visualiser)
- Dekoduj/analizuj strumienie: `ffmpeg -v info -i file -f null -`
- Jeśli dźwięk przypomina uporządkowane tony, sprawdź dekodowanie DTMF

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>Podstawowe narzędzia

Pozwalają wykryć częste przypadki na poziomie kontenera: ładunki w metadanych, dopisane bajty i osadzone pliki ukryte pod innym rozszerzeniem.<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

Repozytorium: https://github.com/ReFirmLabs/binwalk

#### Foremost

```bash
foremost -i file
```

Repozytorium projektu: `korczis/foremost`.<sup>[[4]](#references)</sup>

#### Exiftool / Exiv2

```bash
exiftool file
exiv2 file
```

#### <span class="translation-source-anchor" id="file--strings"></span>plik / ciągi znaków

```bash
file file
strings -n 6 file
```

#### cmp

```bash
cmp original.jpg stego.jpg -b -l
```

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>Kontenery, dołączone dane i sztuczki poliglotyczne

Wiele zadań ze steganografii zawiera dodatkowe bajty po prawidłowym pliku lub osadzone archiwa ukryte pod innym rozszerzeniem.

#### <span class="translation-source-anchor" id="appended-payloads"></span>Dołączone ładunki danych

Wiele formatów ignoruje końcowe bajty. Plik ZIP/PDF/skrypt można dołączyć do kontenera obrazu lub dźwięku.

Szybkie sprawdzenia:

```bash
binwalk file
tail -c 200 file | xxd
```

Jeśli znasz przesunięcie, wyodrębnij dane za pomocą `dd`:

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>Bajty sygnatury

Gdy `file` ma problem z rozpoznaniem pliku, poszukaj bajtów sygnatury za pomocą `xxd` i porównaj je ze znanymi sygnaturami:

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>ZIP w przebraniu

Wypróbuj `7z` i `unzip`, nawet jeśli rozszerzenie nie wskazuje na ZIP:

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>Nietypowe przypadki powiązane ze steganografią

Przydatne odnośniki dotyczące wzorców często pojawiających się w pobliżu steganografii (QR z danych binarnych, alfabet Braille’a itp.).

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>Kody QR z danych binarnych

Jeśli długość bloku danych jest kwadratem liczby całkowitej, mogą to być surowe piksele obrazu lub kodu QR.

```python
import math
math.isqrt(2500)  # 50
```

Narzędzie do konwersji danych binarnych na obraz:

- Narzędzie dCode do konwersji danych binarnych na obraz.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="braille"></span>Brajl

- Tłumacz alfabetu Braille’a Branah.<sup>[[6]](#references)</sup>

Więcej zbiorów narzędzi do steganografii i zasobów poświęconych konkretnym technikom znajdziesz w pakiecie stego-toolkit oraz w wyselekcjonowanym zestawieniu 0xRick.<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [DominicBreuker/stego-toolkit — obraz Dockera z zestawem najpopularniejszych narzędzi do steganografii](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston i in. — konwencje pakowania Open Packaging Conventions ECMA-376](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — obraz binarny](https://www.dcode.fr/binary-image)
- [6] [Branah — tłumacz alfabetu Braille’a](https://www.branah.com/braille-translator)
- [7] [0xRick — zasoby dotyczące steganografii](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
