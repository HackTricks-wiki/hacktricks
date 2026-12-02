# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>Mashambulizi ya Homografia / Homoglifu katika Ulaghai wa Hadaa

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Muhtasari

Shambulio la homografia (pia huitwa shambulio la homoglifu) hutumia ukweli kwamba **alama nyingi za msimbo za Unicode kutoka hati zisizo za Kilatini zinafanana kabisa au zinafanana sana kwa mwonekano na herufi za ASCII**. Kwa kubadilisha herufi moja au zaidi za Kilatini na herufi zinazofanana nazo kutoka hati nyingine, mshambuliaji anaweza kuunda:

* Majina ya kuonyesha, mada au maudhui ya ujumbe yanayoonekana kuwa halali kwa jicho la binadamu lakini yanakwepa mifumo ya utambuzi inayotegemea maneno muhimu.
* Vikoa, vikoa vidogo au njia za URL zinazowadanganya waathiriwa waamini kwamba wanatembelea tovuti inayoaminika.<sup>[[1]](#references)</sup>

Kwa kuwa kila glyph hutambuliwa ndani ya mfumo kwa **alama yake ya msimbo ya Unicode**, kubadilisha herufi moja tu kunatosha kushinda ulinganishaji wa mfuatano wa herufi usio wa kisasa (kwa mfano, `"Παypal.com"` dhidi ya `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="mtiririko-wa-kawaida-wa-phishing"></span><span class="translation-source-anchor" id="typical-phishing-workflow"></span>Mtiririko wa Kawaida wa Ulaghai wa Hadaa

1. **Tunga maudhui ya ujumbe** – Badilisha herufi maalum za Kilatini katika chapa / neno muhimu linaloigizwa kwa kutumia herufi zinazofanana kabisa kwa mwonekano kutoka hati nyingine (Kigiriki, Kisirilia, Kiarmenia, Kicherokee, n.k.).
2. **Sajili miundombinu saidizi** – Kwa hiari, sajili kikoa cha homoglifu na upate cheti cha TLS (CA nyingi hazikagui kufanana kwa mwonekano).
3. **Tuma barua pepe / SMS** – Ujumbe una homoglifu katika sehemu moja au zaidi kati ya zifuatazo:
   * Jina la kuonyesha la mtumaji (kwa mfano, `Ηеlрdеѕk`)
   * Mstari wa mada (`Urgеnt Аctіon Rеquіrеd`)
   * Maandishi ya kiungo au jina la kikoa lililohitimu kikamilifu
4. **Mlolongo wa uelekezaji upya** – Mwathiriwa hupelekwa kupitia tovuti zinazoonekana zisizo na madhara au vifupishaji vya URL kabla ya kufika kwenye seva pangishi hasidi inayokusanya vitambulisho / kusambaza programu hasidi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="unicode-ranges-zinazotumiwa-vibaya-mara-nyingi"></span><span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>Masafa ya Unicode Yanayotumiwa Vibaya Mara kwa Mara

Mifano ifuatayo ni vizuizi vya Unicode vyenye herufi zinazotumiwa mara kwa mara kuunda herufi zinazofanana kwa mwonekano kutoka hati tofauti.<sup>[[2]](#references)[[3]](#references)</sup>

| Hati | Masafa | Mfano wa glyph | Inafanana na |
|--------|-------|---------------|------------|
| Kigiriki  | U+0370-03FF | `Η` (U+0397) | Kilatini `H` |
| Kigiriki  | U+0370-03FF | `ρ` (U+03C1) | Kilatini `p` |
| Kisirilia | U+0400-04FF | `а` (U+0430) | Kilatini `a` |
| Kisirilia | U+0400-04FF | `е` (U+0435) | Kilatini `e` |
| Kiarmenia | U+0530-058F | `օ` (U+0585) | Kilatini `o` |
| Kicherokee | U+13A0-13FF | `Ꭲ` (U+13A2) | Kilatini `T` |

> Kidokezo: Tumia chati za misimbo za Unicode kutafuta vizuizi na alama za misimbo.

## <span class="translation-source-anchor" id="mbinu-za-detection"></span><span class="translation-source-anchor" id="detection-techniques"></span>Mbinu za Utambuzi

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. Ukaguzi wa Hati Mchanganyiko

Barua pepe za ulaghai wa hadaa zinazolenga shirika linalozungumza Kiingereza hazipaswi mara nyingi kuchanganya herufi kutoka hati nyingi.  Mbinu rahisi lakini yenye ufanisi ni:

1. Pitia kila herufi katika mfuatano unaokaguliwa.
2. Bainisha jina la hati au kizuizi cha Unicode kinachohusiana na alama hiyo ya msimbo.
3. Toa tahadhari ikiwa kuna zaidi ya hati moja **au** ikiwa hati zisizo za Kilatini zinatumiwa mahali ambapo hazitarajiwi (jina la kuonyesha, kikoa, mada, URL, n.k.).<sup>[[3]](#references)</sup>

Uthibitisho wa dhana wa Python:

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

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Urekebishaji wa Punycode (Vikoa)

Majina ya Vikoa ya Kimataifa (IDN) yana umbo la Unicode na umbo la **Punycode** linalooana na ASCII, ambalo huanza na `xn--`. Badilisha majina ya wapangishi kuwa umbo la IDNA/Punycode kabla ya kuyaweka kwenye orodha ya kuruhusiwa au kuyalinganisha, huku ukihifadhi umbo la Unicode kwa ajili ya kuonyeshwa.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. Kamusi za Homoglifu / Algoriti

Zana kama **dnstwist** (`--fuzzers homoglyph`) au **urlcrazy** zinaweza kuorodhesha vibadala vya vikoa vinavyofanana kwa mwonekano, na zinafaa kwa ufuatiliaji au kuondoa tovuti hasidi kabla hazijaleta madhara.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>Kinga na Upunguzaji wa Madhara

* Tekeleza sera kali za DMARC/DKIM/SPF – zuia ughushi kutoka kwa vikoa visivyoidhinishwa.
* Tekeleza mantiki ya ugunduzi iliyo hapo juu katika **Secure Email Gateways** na playbook za **SIEM/XSOAR**.
* Weka alama au weka karantini ujumbe ambao kikoa cha jina linaloonyeshwa ≠ kikoa cha mtumaji.
* Waelimishe watumiaji: nakili na ubandike maandishi yanayotiliwa shaka kwenye kichanganuzi cha Unicode, elekeza kishale juu ya viungo, na usiamini kamwe vifupisho vya URL.

## <span class="translation-source-anchor" id="real-world-examples"></span>Mifano ya Ulimwengu Halisi

* Jina linaloonyeshwa: `Сonfidеntiаl Ꭲiꮯkеt` (`С`, `е`, `а` za Kicyrillic; `Ꭲ` ya Kicherokee; `ꮯ` herufi ndogo kubwa ya Kilatini).
* Mnyororo wa vikoa: `bestseoservices.com` ➜ saraka ya manispaa ya `/templates` ➜ `kig.skyvaulyt.ru` ➜ ukurasa bandia wa kuingia wa Microsoft katika `mlcorsftpsswddprotcct.approaches.it.com` unaolindwa na CAPTCHA maalum ya OTP.
* Kujifanya Spotify: mtumaji wa `Sρօtifս` aliye na kiungo kilichofichwa nyuma ya `redirects.ca`.

Sampuli hizi zimetokana na utafiti wa Unit 42 (Julai 2025) na zinaonyesha jinsi matumizi mabaya ya homoglifu yanavyounganishwa na uelekezaji upya wa URL na ukwepaji wa CAPTCHA ili kupita uchanganuzi wa kiotomatiki.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Udanganyifu wa Homoglifu: Si Kila Kitu Kilivyo Kama Kinavyoonekana](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Chati za Misimbo ya Herufi za Unicode](https://www.unicode.org/charts/)
- [3] [Kiwango cha Kiufundi cha Unicode #39: Mbinu za Usalama za Unicode](https://unicode.org/reports/tr39/)
- [4] [dnstwist – injini ya vibadala vya vikoa](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – jenereta ya makosa ya uandishi na vibadala vya vikoa](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: Majina ya Vikoa vya Kimataifa kwa Programu (IDNA): Ufafanuzi na Mfumo wa Hati](https://www.rfc-editor.org/rfc/rfc5890)

{{#include ../../banners/hacktricks-training.md}}
