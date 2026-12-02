# <span class="translation-source-anchor" id="sztuczki-z-zip-ami"></span><span class="translation-source-anchor" id="zips-tricks"></span>Sztuczki z plikami ZIP

{{#include ../../../banners/hacktricks-training.md}}

**Narzędzia wiersza poleceń** do zarządzania **plikami ZIP** są niezbędne do diagnozowania, naprawiania i łamania zabezpieczeń plików ZIP. Oto kilka kluczowych narzędzi:<sup>[[1]](#references)</sup>

- **`unzip`**: Ujawnia, dlaczego plik ZIP może się nie rozpakowywać.
- **`zipdetails -v`**: Oferuje szczegółową analizę pól formatu plików ZIP.<sup>[[3]](#references)</sup>
- **`zipinfo`**: Wyświetla zawartość pliku ZIP bez jej rozpakowywania.
- **`zip -F input.zip --out output.zip`** i **`zip -FF input.zip --out output.zip`**: Podejmują próbę naprawy uszkodzonych plików ZIP.
- **[fcrackzip](https://github.com/hyc/fcrackzip)**: Narzędzie do ataków słownikowych i brute-force na hasła do plików ZIP; wykonalność zależy od przestrzeni poszukiwań hasła.<sup>[[15]](#references)</sup>

[Specyfikacja formatu plików ZIP](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) zawiera wyczerpujące informacje o strukturze i standardach plików ZIP.<sup>[[4]](#references)</sup>

Tradycyjne pliki ZIP chronione hasłem zazwyczaj ujawniają nazwy plików i ich rozmiary, w przeciwieństwie do trybów szyfrowania nagłówków obsługiwanych przez RAR i 7z. Atak ze znanym tekstem na ZipCrypto odzyskuje **wewnętrzne klucze szyfrowania**, niekoniecznie oryginalne hasło; klucze te wystarczą do odszyfrowania wpisów zaszyfrowanych tym samym hasłem.<sup>[[13]](#references)</sup> Atak wymaga znajomości bajtów strumienia **sprzed szyfrowania**: w przypadku przechowywanego elementu są to oryginalne bajty pliku, natomiast w przypadku elementu DEFLATE są to bajty skompresowane, co może wymagać odtworzenia dokładnie tego samego wyniku kompresji.<sup>[[13]](#references)[[14]](#references)</sup> Zobacz [Atak na ZIP ze znanym tekstem](../../../generic-hacking/brute-force.md#known-plaintext-zip-attack), aby poznać praktyczny przebieg postępowania. Informacje o kryptoanalizie znajdziesz w [artykule](https://math.ucr.edu/~mike/zipattacks.pdf) i [przewodniku](https://www.hackthissite.org/articles/read/793).<sup>[[11]](#references)[[12]](#references)</sup> Ten atak na ZipCrypto nie działa na wpisy ZIP szyfrowane algorytmem AES.<sup>[[13]](#references)</sup>

---

## <span class="translation-source-anchor" id="sztuczki-utrudniające-inżynierię-wsteczną-w-apk-ach-z-użyciem-zmanipulowanych-nagłówków-zip"></span><span class="translation-source-anchor" id="anti-reversing-tricks-in-apks-using-manipulated-zip-headers"></span>Sztuczki utrudniające inżynierię wsteczną w APK-ach za pomocą zmodyfikowanych nagłówków ZIP

Współczesne droppery złośliwego oprogramowania na Androida wykorzystują nieprawidłowe metadane ZIP, aby zakłócać działanie narzędzi do analizy statycznej (jadx/apktool/unzip), a jednocześnie zachować możliwość instalacji APK na urządzeniu. Najczęstsze sztuczki to:<sup>[[2]](#references)</sup>

- Fałszywe szyfrowanie przez ustawienie bitu 0 flagi ogólnego przeznaczenia ZIP (GPBF)
- Nadużywanie dużych lub niestandardowych pól Extra w celu zmylenia parserów
- Kolizje nazw plików i katalogów służące ukrywaniu prawdziwych artefaktów (np. katalog o nazwie `classes.dex/` obok rzeczywistego pliku `classes.dex`)

### <span class="translation-source-anchor" id="1-pozorowanie-szyfrowania-ustawiony-bit-0-gpbf-bez-rzeczywistego-szyfrowania"></span><span class="translation-source-anchor" id="1-fake-encryption-gpbf-bit-0-set-without-real-crypto"></span>1) Fałszywe szyfrowanie (ustawiony bit 0 GPBF) bez rzeczywistej kryptografii

Objawy:
- `jadx-gui` kończy działanie błędami takimi jak:
  
  ```
  java.util.zip.ZipException: invalid CEN header (encrypted entry)
  ```
- `unzip` prosi o hasło do kluczowych plików APK, mimo że prawidłowy APK nie może zawierać zaszyfrowanych plików `classes*.dex`, `resources.arsc` ani `AndroidManifest.xml`:
  
  ```bash
  unzip sample.apk
  [sample.apk] classes3.dex password:
    skipping: classes3.dex                          incorrect password
    skipping: AndroidManifest.xml/res/vhpng-xhdpi/mxirm.png  incorrect password
    skipping: resources.arsc/res/domeo/eqmvo.xml            incorrect password
    skipping: classes2.dex                          incorrect password
  ```

Wykrywanie za pomocą zipdetails:

```bash
zipdetails -v sample.apk | less
```

Spójrz na flagę bitową ogólnego przeznaczenia w nagłówkach lokalnych i centralnych. Charakterystyczną wartością jest ustawiony bit 0 (Szyfrowanie), nawet w przypadku podstawowych wpisów:

```
Extract Zip Spec      2D '4.5'
General Purpose Flag  0A09
  [Bit 0]   1 'Encryption'
  [Bits 1-2] 1 'Maximum Compression'
  [Bit 3]   1 'Streamed'
  [Bit 11]  1 'Language Encoding'
```

Heurystyka: Jeśli APK instaluje się i działa na urządzeniu, ale podstawowe wpisy są dla narzędzi „zaszyfrowane”, oznacza to, że zmodyfikowano GPBF.

Naprawa polega na wyzerowaniu bitu 0 GPBF zarówno we wpisach Local File Headers (LFH), jak i Central Directory (CD). Minimalny patcher bajtów:

<details>
<summary>Minimalny patcher zerujący bit GPBF</summary>

```python
# gpbf_clear.py – clear encryption bit (bit 0) in ZIP local+central headers
import struct, sys

SIG_LFH = b"\x50\x4b\x03\x04"  # Local File Header
SIG_CDH = b"\x50\x4b\x01\x02"  # Central Directory Header

def patch_flags(buf: bytes, sig: bytes, flag_off: int):
    out = bytearray(buf)
    i = 0
    patched = 0
    while True:
        i = out.find(sig, i)
        if i == -1:
            break
        flags, = struct.unpack_from('<H', out, i + flag_off)
        if flags & 1:  # encryption bit set
            struct.pack_into('<H', out, i + flag_off, flags & 0xFFFE)
            patched += 1
        i += 4  # move past signature to continue search
    return bytes(out), patched

if __name__ == '__main__':
    inp, outp = sys.argv[1], sys.argv[2]
    data = open(inp, 'rb').read()
    data, p_lfh = patch_flags(data, SIG_LFH, 6)  # LFH flag at +6
    data, p_cdh = patch_flags(data, SIG_CDH, 8)  # CDH flag at +8
    open(outp, 'wb').write(data)
    print(f'Patched: LFH={p_lfh}, CDH={p_cdh}')
```

</details>

Użycie:

```bash
python3 gpbf_clear.py obfuscated.apk normalized.apk
zipdetails -v normalized.apk | grep -A2 "General Purpose Flag"
```

Zmienić powinien się tylko bit 0: na przykład `0A09` zmienia się w `0A08`, a nie `0000`. Ten minimalny patcher wyszukuje sygnatury nagłówków w surowych bajtach, więc bajty przypominające sygnatury w danych pliku mogą powodować fałszywe dopasowania; pracuj na kopii i przed użyciem wyniku potwierdź listę wpisów oraz nagłówki.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-dużeniestandardowe-pola-extra-które-zakłócają-działanie-parserów"></span><span class="translation-source-anchor" id="2-largecustom-extra-fields-to-break-parsers"></span>2) Duże/niestandardowe pola Extra do łamania parserów

Atakujący umieszczają w nagłówkach nadmiernie duże pola Extra i nietypowe identyfikatory, aby wyprowadzić dekompilatory w pole. W praktyce można tam znaleźć osadzone niestandardowe znaczniki (np. ciągi takie jak `JADXBLOCK`).

Inspekcja:

```bash
zipdetails -v sample.apk | sed -n '/Extra ID/,+4p' | head -n 50
```

Zaobserwowane przykłady: nieznane identyfikatory, takie jak `0xCAFE` („Plik wykonywalny Java”) lub `0x414A` („JA:”), zawierające duże ładunki danych.<sup>[[2]](#references)</sup>

Heurystyki DFIR:
- Zgłaszaj alert, gdy pola Extra są nietypowo duże w kluczowych wpisach (`classes*.dex`, `AndroidManifest.xml`, `resources.arsc`).
- Traktuj nieznane identyfikatory Extra w tych wpisach jako podejrzane.

Praktyczne działanie zaradcze: przebudowanie archiwum (np. ponowne spakowanie wyodrębnionych plików) usuwa złośliwe pola Extra. Jeśli narzędzia odmawiają wyodrębnienia plików z powodu fałszywego szyfrowania, najpierw wyczyść bit 0 GPBF, jak opisano powyżej, a następnie przepakuj archiwum:

```bash
mkdir /tmp/apk
unzip -qq normalized.apk -d /tmp/apk
(cd /tmp/apk && zip -qr ../clean.apk .)
```

### <span class="translation-source-anchor" id="3-kolizje-nazw-plikówkatalogów-ukrywanie-rzeczywistych-artefaktów"></span><span class="translation-source-anchor" id="3-filedirectory-name-collisions-hiding-real-artifacts"></span>3) Kolizje nazw plików/katalogów (ukrywanie prawdziwych artefaktów)

Archiwum ZIP może zawierać zarówno plik `X`, jak i katalog `X/`. Niektóre programy do rozpakowywania i dekompilatory mogą się pogubić i nałożyć katalog na prawdziwy plik albo go ukryć. Zaobserwowano to w przypadku wpisów kolidujących z podstawowymi nazwami APK, takimi jak `classes.dex`.

Wstępna analiza i bezpieczne rozpakowywanie:

```bash
# List potential collisions (names that differ only by trailing slash)
zipinfo -1 sample.apk | awk '{n=$0; sub(/\/$/,"",n); print n}' | sort | uniq -d

# Extract while preserving the real files by renaming on conflict
unzip normalized.apk -d outdir
# When prompted:
# replace outdir/classes.dex? [y]es/[n]o/[A]ll/[N]one/[r]ename: r
# new name: unk_classes.dex
```

Wykrywanie programowe po poprawce:

```python
from zipfile import ZipFile
from collections import defaultdict

with ZipFile('normalized.apk') as z:
    names = z.namelist()

collisions = defaultdict(list)
for n in names:
    base = n[:-1] if n.endswith('/') else n
    collisions[base].append(n)

for base, variants in collisions.items():
    if len(variants) > 1:
        print('COLLISION', base, '->', variants)
```

Pomysły na wykrywanie po stronie blue teamu:
- Oznaczaj pliki APK, których nagłówki lokalne wskazują na szyfrowanie (GPBF bit 0 = 1), a mimo to można je zainstalować/uruchomić.
- Oznaczaj duże/nieznane pola Extra w kluczowych wpisach (szukaj znaczników takich jak `JADXBLOCK`).
- Oznaczaj kolizje ścieżek (`X` i `X/`) dotyczące konkretnie `AndroidManifest.xml`, `resources.arsc`, `classes*.dex`.

---

## <span class="translation-source-anchor" id="inne-złośliwe-sztuczki-zip-20242026"></span><span class="translation-source-anchor" id="other-malicious-zip-tricks-20242026"></span>Inne złośliwe sztuczki z ZIP (2024–2026)

### <span class="translation-source-anchor" id="concatenated-central-directories-multi-eocd-evasion"></span>Połączone katalogi centralne (obejście przez wiele EOCD)

W kampanii phishingowej z 2024 r. atakujący dostarczali pojedynczy blob, który w rzeczywistości był **dwoma połączonymi plikami ZIP**. Każdy z nich miał własny rekord End of Central Directory (EOCD) i katalog centralny. Różne narzędzia do rozpakowywania odczytywały różne katalogi (7-Zip odczytywał pierwszy, a WinRAR ostatni), dzięki czemu atakujący mogli ukrywać ładunki widoczne tylko w niektórych narzędziach; skanery sprawdzające tylko jeden katalog mogą przeoczyć drugie archiwum.<sup>[[5]](#references)[[6]](#references)</sup>

**Polecenia do wstępnej analizy**

```bash
# Count EOCD signatures
binwalk -R "PK\x05\x06" suspect.zip
# Show EOCD records and their central-directory offsets
zipdetails --scan -v suspect.zip | grep -ni -A2 "end central"
```

Jeśli pojawi się więcej niż jeden EOCD lub wystąpią ostrzeżenia „dane po payloadzie”, podziel blob i sprawdź każdą część:

```bash
# Recover the second archive from its first local-file-header offset.
binwalk -R "PK\x03\x04" suspect.zip
# Adjust OFF to the second archive's local-header offset from that output.
OFF=123456
dd if=suspect.zip bs=1 skip="$OFF" of=tail.zip
7z l tail.zip   # list hidden content
```

### <span class="translation-source-anchor" id="quoted-overlap--overlapping-entry-bombs-non-recursive"></span>Bomby z cytowanym nakładaniem się / nakładającymi się wpisami (nierekursywne)

Bomby ZIP z cytowanym nakładaniem się budują małe **jądro** (silnie skompresowany blok DEFLATE) i wykorzystują je ponownie w nakładających się wpisach. Warianty z pełnym nakładaniem wskazują z wielu wpisów katalogu centralnego na jeden nagłówek lokalny, natomiast warianty z cytowanym nakładaniem umieszczają nagłówki lokalne wewnątrz strumieni DEFLATE; opisana konstrukcja osiąga współczynnik ponad 28M:1 bez zagnieżdżonych archiwów.<sup>[[7]](#references)</sup>

**Szybkie wykrywanie (zduplikowane przesunięcia LFH)**

```python
# detect full-overlap variants by identical relative offsets
import struct, sys
buf=open(sys.argv[1],'rb').read()
off=0; seen=set()
while True:
    i = buf.find(b'PK\x01\x02', off)
    if i<0: break
    rel = struct.unpack_from('<I', buf, i+42)[0]
    if rel in seen:
        print('OVERLAP at offset', rel)
        break
    seen.add(rel); off = i+4
```

**Obsługa**
- Wykonaj próbny przebieg: `zipdetails -v file.zip | grep -n "Local Header Offset"` i porównaj wskazane przesunięcia nagłówków lokalnych oraz zakresy skompresowanych danych; powtarzające się przesunięcia wskazują warianty z pełnym nakładaniem się.<sup>[[7]](#references)[[8]](#references)</sup>
- Przed rozpakowaniem ogranicz za pomocą parsera łączny akceptowany rozmiar nieskompresowanych danych i liczbę wpisów; `zipinfo -t file.zip` podaje sumy, ale nie wymusza limitu bezpieczeństwa.<sup>[[8]](#references)</sup>
- Jeśli musisz rozpakować archiwum, zrób to w cgroup/VM z limitami procesora i miejsca na dysku (unikaj awarii spowodowanych nieograniczonym rozpakowywaniem).<sup>[[8]](#references)</sup>

---

### <span class="translation-source-anchor" id="local-header-vs-central-directory-parser-confusion"></span>Niezgodność parserów nagłówka lokalnego i katalogu centralnego

Najnowsze badania nad różnicami między parserami wykazały, że niejednoznaczności ZIP nadal można wykorzystywać we współczesnych łańcuchach narzędzi. Główna idea jest prosta: niektóre programy ufają **Local File Header (LFH)**, podczas gdy inne ufają **Central Directory (CD)**, dlatego jedno archiwum może prezentować różne nazwy plików, ścieżki, komentarze, przesunięcia lub zbiory wpisów różnym narzędziom.<sup>[[9]](#references)</sup>

Praktyczne zastosowania ofensywne:
- Spraw, by filtr przesyłanych plików, wstępne skanowanie przez AV lub walidator pakietów widział nieszkodliwy plik w CD, podczas gdy program rozpakowujący uwzględnia inną nazwę/ścieżkę z LFH.
- Wykorzystaj zduplikowane nazwy, wpisy obecne tylko w jednej strukturze lub niejednoznaczne metadane ścieżek Unicode (na przykład Info-ZIP Unicode Path Extra Field `0x7075`), aby różne parsery odtworzyły różne struktury katalogów.
- Połącz to z przechodzeniem przez ścieżki, aby zamienić „nieszkodliwy” widok archiwum w możliwość zapisu podczas rozpakowywania. Informacje o stronie rozpakowywania znajdziesz w sekcji [Przechodzenie przez ścieżki podczas rozpakowywania archiwów](../../../generic-hacking/archive-extraction-path-traversal.md).

Wstępna analiza DFIR:

```python
# compare Central Directory names against the referenced Local File Header names
import struct, sys
b = open(sys.argv[1], 'rb').read()
lfh = {}
i = 0
while (i := b.find(b'PK\x03\x04', i)) != -1:
    n, e = struct.unpack_from('<HH', b, i + 26)
    lfh[i] = b[i + 30:i + 30 + n].decode('utf-8', 'replace')
    i += 4
i = 0
while (i := b.find(b'PK\x01\x02', i)) != -1:
    n = struct.unpack_from('<H', b, i + 28)[0]
    off = struct.unpack_from('<I', b, i + 42)[0]
    cd = b[i + 46:i + 46 + n].decode('utf-8', 'replace')
    if off in lfh and cd != lfh[off]:
        print(f'NAME_MISMATCH off={off} cd={cd!r} lfh={lfh[off]!r}')
    i += 4
```

Uzupełnij to o:

```bash
zipdetails -v suspect.zip | less
zipinfo -v suspect.zip | grep -E "file name|offset|comment"
```

Heurystyki:
- W przypadku pozyskiwania danych wrażliwych z punktu widzenia bezpieczeństwa odrzucaj archiwa lub izoluj je, jeśli nazwy plików w LFH i CD są niezgodne, nazwy plików się powtarzają, występuje wiele rekordów EOCD lub po końcowym EOCD znajdują się dodatkowe bajty.<sup>[[9]](#references)[[10]](#references)</sup>
- Traktuj pliki ZIP używające nietypowych dodatkowych pól ścieżek Unicode lub niespójnych komentarzy jako podejrzane, jeśli różne narzędzia nie zgadzają się co do wyodrębnionego drzewa plików.<sup>[[4]](#references)[[9]](#references)</sup>
- Jeśli analiza jest ważniejsza niż zachowanie oryginalnych bajtów, po wyodrębnieniu w piaskownicy ponownie spakuj archiwum za pomocą ścisłego parsera i porównaj uzyskaną listę plików z oryginalnymi metadanymi.

Ma to znaczenie nie tylko w przypadku ekosystemów pakietów: ta sama klasa niejednoznaczności może ukrywać ładunki przed bramkami pocztowymi, skanerami statycznymi i niestandardowymi potokami pozyskiwania danych, które „zaglądają” do zawartości plików ZIP, zanim archiwum obsłuży inny program rozpakowujący.<sup>[[9]](#references)</sup>

---





## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Przewodnik terenowy po informatyce śledczej CTF (blog Mike’a, kategoria CTF)](https://michael-myers.github.io/blog/categories/ctf/)
- [2] [GodFather – część 1 – wieloetapowy dropper (utrudnianie inżynierii wstecznej APK ZIP)](https://shindan.io/blog/godfather-part-1-a-multistage-dropper)
- [3] [zipdetails (skrypt IO::Compress)](https://metacpan.org/dist/IO-Compress/view/bin/zipdetails)
- [4] [Specyfikacja formatu pliku ZIP (PKWARE APPNOTE.TXT)](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- [5] [Elastyczna struktura archiwów ZIP wykorzystywana do ukrywania złośliwego oprogramowania bez wykrycia (Perception Point)](https://perception-point.io/news/flexible-structure-of-zip-archives-exploited-to-hide-malware-undetected/)
- [6] [Hakerzy ukrywają złośliwe oprogramowanie w nowym ataku z użyciem plików ZIP — połączone katalogi centralne ZIP](https://www.tomshardware.com/tech-industry/cyber-security/hackers-bury-malware-in-new-zip-file-attack-combining-multiple-zips-into-one-bypasses-antivirus-protections)
- [7] [Lepsza bomba ZIP (David Fifield, USENIX WOOT 2019)](https://www.usenix.org/system/files/woot19-paper_fifield_0.pdf)
- [8] [Zrozumienie bomb ZIP: konstrukcja jądra z nakładaniem/przytoczonym nakładaniem](https://ubos.tech/news/understanding-zip-bombs-construction-risks-and-mitigation-2/)
- [9] [Mój ZIP to nie twój ZIP: identyfikowanie i wykorzystywanie różnic semantycznych między parserami ZIP (USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
- [10] [Zapobieganie atakom wykorzystującym pomyłki parserów ZIP na instalatory pakietów Python](https://blog.pypi.org/posts/2025-08-07-wheel-archive-confusion-attacks/)
- [11] [Ataki na ZIP z ograniczonym tekstem jawnym (Michael Stay, AccessData Corporation)](https://math.ucr.edu/~mike/zipattacks.pdf)
- [12] [Hack This Site: realistyczna misja internetowa, poziom 15 (atak na ZIP z użyciem znanego tekstu jawnego)](https://www.hackthissite.org/articles/read/793)
- [13] [Użycie bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [14] [Samouczek bkcrack dotyczący znanego tekstu jawnego](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [15] [Repozytorium fcrackzip](https://github.com/hyc/fcrackzip)
{{#include ../../../banners/hacktricks-training.md}}
