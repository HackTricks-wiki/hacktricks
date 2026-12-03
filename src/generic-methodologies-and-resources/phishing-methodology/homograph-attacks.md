# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>Homograaf-/homogliefaanvalle in uitvissing

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Oorsig

’n Homograaf- (ook bekend as homoglief-) aanval misbruik die feit dat baie **Unicode-kodepunte uit nie-Latynse skrifstelsels visueel identies aan of uiters soortgelyk aan ASCII-karakters is**. Deur een of meer Latynse karakters met hul soortgelyke eweknieë te vervang, kan ’n aanvaller die volgende skep:

* Vertoonname, onderwerpe of boodskapliggame wat vir die menslike oog wettig lyk, maar sleutelwoordgebaseerde opsporing omseil.
* Domeine, subdomeine of URL-paaie wat slagoffers laat glo dat hulle ’n vertroude webwerf besoek.<sup>[[1]](#references)</sup>

Omdat elke glief intern aan die hand van sy **Unicode-kodepunt** geïdentifiseer word, is ’n enkele vervangde karakter genoeg om naïewe stringvergelykings te omseil (bv. `"Παypal.com"` teenoor `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>Tipiese uitvissingwerkvloei

1. **Stel boodskapinhoud saam** – Vervang spesifieke Latynse letters in die handelsmerk/sleutelwoord wat nageboots word met visueel ononderskeibare karakters uit ’n ander skrifstelsel (Grieks, Cyrillies, Armeens, Cherokee, ens.).
2. **Registreer ondersteunende infrastruktuur** – Registreer opsioneel ’n homoglief-domein en verkry ’n TLS-sertifikaat (die meeste sertifikaatowerhede doen nie visuele ooreenkomskontroles nie).
3. **Stuur e-pos/SMS** – Die boodskap bevat homogliewe op een of meer van die volgende plekke:
   * Vertoonnaam van die sender (bv. `Ηеlрdеѕk`)
   * Onderwerpreël (`Urgеnt Аctіon Rеquіrеd`)
   * Hiperskakelteks of volledig gekwalifiseerde domeinnaam
4. **Aanstuuropeenvolging** – Die slagoffer word deur skynbaar onskadelike webwerwe of URL-verkorters herlei voordat hy/sy by die kwaadwillige gasheer beland, wat aanmeldbesonderhede insamel/wanware aflewer.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>Unicode-reekse wat algemeen misbruik word

Die volgende voorbeelde is Unicode-blokke wat karakters bevat wat algemeen gebruik word om ooreenstemmende karakters uit verskillende skrifstelsels te skep.<sup>[[2]](#references)[[3]](#references)</sup>

| Skrifstelsel | Reeks | Voorbeeldglief | Lyk soos |
|--------|-------|---------------|------------|
| Grieks  | U+0370-03FF | `Η` (U+0397) | Latynse `H` |
| Grieks  | U+0370-03FF | `ρ` (U+03C1) | Latyn `p` |
| Cyrillies | U+0400-04FF | `а` (U+0430) | Latyn `a` |
| Cyrillies | U+0400-04FF | `е` (U+0435) | Latyn `e` |
| Armeens | U+0530-058F | `օ` (U+0585) | Latyn `o` |
| Cherokee | U+13A0-13FF | `Ꭲ` (U+13A2) | Latyn `T` |

> Wenk: Gebruik die Unicode-kodetabelle om blokke en kodepunte op te soek.

## <span class="translation-source-anchor" id="detection-techniques"></span>Opsporingstegnieke

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. Gemengde-skrif-inspeksie

Uitvissing-e-posse wat op ’n Engelssprekende organisasie gemik is, behoort selde karakters uit verskeie skrifte te meng. ’n Eenvoudige maar doeltreffende heuristiek is om:

1. Herhaal oor elke karakter van die string wat ondersoek word.
2. Koppel die kodepunt aan die naam van die skrifstelsel of Unicode-blok.
3. Gee ’n waarskuwing indien meer as een skrifstelsel teenwoordig is **of** indien nie-Latynse skrifstelsels voorkom waar dit nie verwag word nie (vertoonnaam, domein, onderwerp, URL, ens.).<sup>[[3]](#references)</sup>

Python-bewys-van-konsep:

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

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Punycode-normalisering (domeine)

Geïnternasionaliseerde domeinname (IDN’e) het ’n Unicode-vorm en ’n ASCII-versoenbare **Punycode** -vorm met die voorvoegsel `xn--`. Skakel gasheername na die IDNA/Punycode-vorm om voordat jy dit toelaat of daarmee vergelyk, maar behou die Unicode-vorm vir vertoon.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. Homogliefwoordeboeke/-algoritmes

Gereedskap soos **dnstwist** (`--fuzzers homoglyph`) of **urlcrazy** kan domeinvariante wat visueel soortgelyk lyk, lys en is nuttig vir proaktiewe verwydering/monitering.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>Voorkoming en versagting

* Pas streng DMARC/DKIM/SPF-beleide toe – voorkom nabootsing vanaf ongemagtigde domeine.
* Implementeer die bogenoemde opsporingslogika in **veilige e-pospoorthekke** en **SIEM/XSOAR** -speelboeke.
* Merk of plaas boodskappe in kwarantyn indien die domein van die vertoonnaam ≠ die sender se domein.
* Leer gebruikers: kopieer en plak verdagte teks in ’n Unicode-inspekteerder, beweeg oor skakels en vertrou nooit URL-verkorters nie.

## <span class="translation-source-anchor" id="real-world-examples"></span>Werklike voorbeelde

* Vertoonnaam: `Сonfidеntiаl Ꭲiꮯkеt` (Cyrilliese `С`, `е`, `а`; Cherokee `Ꭲ`; Latynse klein hoofletter `ꮯ`).
* Domeinketting: `bestseoservices.com` ➜ munisipale `/templates`-gids ➜ `kig.skyvaulyt.ru` ➜ vals Microsoft-aanmelding by `mlcorsftpsswddprotcct.approaches.it.com`, beskerm deur ’n pasgemaakte OTP-CAPTCHA.
* Spotify-nabootsing: sender `Sρօtifս` met skakel versteek agter `redirects.ca`.

Hierdie voorbeelde kom uit Unit 42 se navorsing (Julie 2025) en wys hoe homograafmisbruik gekombineer word met URL-herleiding en CAPTCHA-ontduiking om outomatiese ontleding te omseil.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Die homograaf-illusie: nie alles is soos dit lyk nie](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Unicode-karakterkodetabelle](https://www.unicode.org/charts/)
- [3] [Unicode-tegniese standaard #39: Unicode-sekuriteitsmeganismes](https://unicode.org/reports/tr39/)
- [4] [dnstwist – enjin vir domeinpermutasies](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – generator vir domeintikfoute en -variasies](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: Geïnternasionaliseerde domeinname vir toepassings (IDNA): definisies en dokumentraamwerk](https://www.rfc-editor.org/rfc/rfc5890)

{{#include ../../banners/hacktricks-training.md}}
