# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>Ataki phishingowe z wykorzystaniem homografów i homoglifów

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Omówienie

Atak homograficzny (zwany też atakiem z użyciem homoglifów) wykorzystuje fakt, że wiele **punktów kodowych Unicode z pism innych niż łacińskie wygląda identycznie lub bardzo podobnie do znaków ASCII**. Zastępując jedną lub więcej liter łacińskich ich podobnie wyglądającymi odpowiednikami, atakujący może przygotować:

* Nazwy wyświetlane, tematy lub treść wiadomości, które dla człowieka wyglądają wiarygodnie, ale omijają wykrywanie oparte na słowach kluczowych.
* Domeny, subdomeny lub ścieżki URL, które wprowadzają ofiary w błąd i sprawiają, że sądzą, iż odwiedzają zaufaną witrynę.<sup>[[1]](#references)</sup>

Ponieważ każdy glif jest wewnętrznie identyfikowany przez swój **punkt kodowy Unicode**, wystarczy podmienić jeden znak, aby zmylić naiwne porównywanie ciągów znaków (np. `"Παypal.com"` i `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>Typowy przebieg ataku phishingowego

1. **Przygotowanie treści wiadomości** – Zastąpienie wybranych liter łacińskich w nazwie podszywającej się marki lub słowie kluczowym znakami z innego pisma (greckiego, cyrylicy, ormiańskiego, czirokeskiego itp.), które wyglądają identycznie.
2. **Rejestracja infrastruktury pomocniczej** – Opcjonalna rejestracja domeny z homoglifami i uzyskanie certyfikatu TLS (większość urzędów certyfikacji nie sprawdza wizualnego podobieństwa).
3. **Wysłanie wiadomości e-mail lub SMS-a** – Wiadomość zawiera homoglify w jednym lub kilku z następujących miejsc:
   * Nazwa wyświetlana nadawcy (np. `Ηеlрdеѕk`)
   * Temat wiadomości (`Urgеnt Аctіon Rеquіrеd`)
   * Tekst hiperłącza lub pełna nazwa domeny
4. **Łańcuch przekierowań** – Ofiara jest przekierowywana przez pozornie nieszkodliwe witryny lub skracacze adresów URL, zanim trafi na złośliwy serwer, który wykrada dane logowania lub dostarcza złośliwe oprogramowanie.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="separator-lookalike-hostnames"></span>Nazwy hostów przypominające separatory

Wizualny separator może sprawić, że należąca do atakującego **subdomena** będzie wyglądać jak zaufany host, po którym następuje ścieżka. W niektórych krojach pisma hiragana `ん` (U+3093) przypomina `/n` lub `/~`. W przeciwieństwie do `/` pozostaje częścią etykiety DNS. Może to sprawić, że lewa część nazwy hosta będzie wyglądać jak ścieżka w zaufanej domenie, podczas gdy właściwa domena rejestrowalna znajduje się po prawej stronie.<sup>[[7]](#references)</sup>

W autoryzowanym teście phishingowym umieść zaufaną nazwę hosta i pozorną ścieżkę **przed** domeną, którą kontrolujesz. Przykład `https://login.example.comんverify.attacker.invalid/` może wyglądać jak ścieżka w domenie `login.example.com`, ale `attacker.invalid` to symbol zastępczy domeny rejestrowalnej. Skonfiguruj DNS i TLS dla pełnej nazwy hosta, a następnie przetestuj link w docelowym kliencie poczty i przeglądarce: reguły wyświetlania IDN mogą pokazywać zakodowaną etykietę `xn--` zamiast znaków Unicode.<sup>[[7]](#references)[[8]](#references)</sup>

```python
from urllib.parse import urlsplit
import idna

url = "https://login.example.comんverify.attacker.invalid/"
parts = urlsplit(url)
print(parts.hostname)                 # login.example.comんverify.attacker.invalid
print(idna.encode(parts.hostname).decode())  # login.example.xn--comverify-nq4h.attacker.invalid
print(parts.path)                     # /
```

Pozorny segment `verify` **nie** znajduje się w `parts.path`; jest częścią nazwy hosta. Więcej informacji o konfiguracji kampanii znajdziesz w sekcji [Metodyka phishingu](./), a o monitorowaniu podobnie wyglądających domen — w sekcji [Wykrywanie phishingu](detecting-phising.md).

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>Często nadużywane zakresy Unicode

Poniższe przykłady to bloki Unicode zawierające znaki często używane do tworzenia podobnie wyglądających znaków z różnych pism.<sup>[[2]](#references)[[3]](#references)</sup>

| Skrypt | Zakres | Przykładowy glif | Wygląda jak |
|--------|-------|---------------|------------|
| Grecki  | U+0370-03FF | `Η` (U+0397) | Łacińskie `H` |
| Grecki  | U+0370-03FF | `ρ` (U+03C1) | Łacińskie `p` |
| Cyrylica | U+0400-04FF | `а` (U+0430) | Łacińskie `a` |
| Cyrylica | U+0400-04FF | `е` (U+0435) | Łacińskie `e` |
| Ormiański | U+0530-058F | `օ` (U+0585) | Łacińskie `o` |
| Czirokeski | U+13A0-13FF | `Ꭲ` (U+13A2) | Łacińskie `T` |

> Wskazówka: użyj tabel kodów Unicode, aby wyszukać bloki i punkty kodowe.

## <span class="translation-source-anchor" id="detection-techniques"></span>Techniki wykrywania

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. Analiza mieszanych systemów pisma

Wiadomości phishingowe skierowane do anglojęzycznej organizacji rzadko powinny łączyć znaki z wielu systemów pisma. Prosta, ale skuteczna heurystyka polega na tym, aby:

1. Iteruj po każdym znaku analizowanego ciągu.
2. Przypisz punktowi kodowemu nazwę skryptu lub bloku Unicode.
3. Zgłoś alert, jeśli występuje więcej niż jeden skrypt **lub** jeśli skrypty inne niż łaciński pojawiają się tam, gdzie nie są oczekiwane (nazwa wyświetlana, domena, temat, URL itp.).<sup>[[3]](#references)</sup>

Przykład weryfikacji koncepcji w Pythonie:

```python
import unicodedata as ud
from collections import defaultdict

SUSPECT_FIELDS = {
    "display_name": "Ηоmоgraph Illusion",     # example data
    "subject": "Finаnꮯiаl Տtatеmеnt",
    "url": "https://xn--messageconnecton-2kb.blob.core.windows.net"  # punycode
}

for field, value in SUSPECT_FIELDS.items():
    blocks = defaultdict(int)
    for ch in value:
        if ch.isascii():
            blocks['Latin'] += 1
        else:
            name = ud.name(ch, 'UNKNOWN')
            block = name.split(' ')[0]     # e.g., 'CYRILLIC'
            blocks[block] += 1
    if len(blocks) > 1:
        print(f"[!] Mixed scripts in {field}: {dict(blocks)} -> {value}")
```

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Normalizacja Punycode (domeny)

Międzynarodowe nazwy domen (IDN) mają postać Unicode oraz zgodną z ASCII postać **Punycode** poprzedzoną prefiksem `xn--`. Przed umieszczeniem nazw hostów na liście dozwolonych lub ich porównaniem przekształć je do postaci IDNA/Punycode, zachowując postać Unicode do wyświetlania.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. Słowniki / algorytmy homoglifów

Narzędzia takie jak **dnstwist** (`--fuzzers homoglyph`) lub **urlcrazy** mogą wyliczać wizualnie podobne warianty domen i są przydatne do proaktywnego zgłaszania do usunięcia oraz monitorowania.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>Zapobieganie i ograniczanie skutków

* Wprowadź rygorystyczne zasady DMARC/DKIM/SPF – zapobiegają podszywaniu się z nieautoryzowanych domen.
* Wdróż opisaną powyżej logikę wykrywania w **bezpiecznych bramach pocztowych** i playbookach **SIEM/XSOAR** .
* Oznaczaj lub poddawaj kwarantannie wiadomości, w których domena nazwy wyświetlanej ≠ domena nadawcy.
* Edukuj użytkowników: wklejaj podejrzany tekst do inspektora Unicode, najeżdżaj kursorem na linki i nigdy nie ufaj skracaczom URL.

## <span class="translation-source-anchor" id="real-world-examples"></span>Przykłady z życia

* Nazwa wyświetlana: `Сonfidеntiаl Ꭲiꮯkеt` (cyrylica: `С`, `е`, `а`; czirokeski: `Ꭲ`; mała kapitalika łacińska: `ꮯ`).
* Łańcuch domen: `bestseoservices.com` ➜ katalog `/templates` na stronie urzędu miejskiego ➜ `kig.skyvaulyt.ru` ➜ fałszywa strona logowania Microsoft pod adresem `mlcorsftpsswddprotcct.approaches.it.com`, chroniona niestandardowym testem CAPTCHA z kodem OTP.
* Podszywanie się pod Spotify: nadawca `Sρօtifս` z linkiem ukrytym za `redirects.ca`.

Te przykłady pochodzą z badań Unit 42 (lipiec 2025 r.) i pokazują, jak nadużywanie homografów łączy się z przekierowywaniem adresów URL i omijaniem CAPTCHA, aby uniknąć automatycznej analizy.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Iluzja homografu: nie wszystko jest takie, jak się wydaje](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Tabele kodów znaków Unicode](https://www.unicode.org/charts/)
- [3] [Standard techniczny Unicode nr 39: mechanizmy bezpieczeństwa Unicode](https://unicode.org/reports/tr39/)
- [4] [dnstwist – narzędzie do generowania wariantów domen](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – generator literówek i wariantów domen](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: Międzynarodowe nazwy domen dla aplikacji (IDNA): definicje i struktura dokumentu](https://www.rfc-editor.org/rfc/rfc5890)
- [7] [W głąb hiragany: odkrywanie nowej fali podobnych domen](https://www.netcraft.com/blog/down-the-hiragana-hole-uncovering-a-new-wave-of-lookalike-domains)
- [8] [Międzynarodowe nazwy domen (IDN) w Google Chrome](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/idn.md)
{{#include ../../banners/hacktricks-training.md}}
