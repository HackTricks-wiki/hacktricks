# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>Mashambulizi ya Homografia / Homoglyph katika Hadaa

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Muhtasari

Shambulizi la homografia (pia huitwa homoglyph) hutumia ukweli kwamba **alama nyingi za Unicode kutoka hati zisizo za Kilatini zinafanana kabisa au karibu sana kwa mwonekano na herufi za ASCII**. Kwa kubadilisha herufi moja au zaidi za Kilatini na zinazofanana nazo, mshambuliaji anaweza kuunda:

* Majina ya kuonyesha, mada au sehemu za ujumbe zinazoonekana kuwa halali kwa mtu lakini kukwepa ugunduzi unaotegemea maneno muhimu.
* Vikoa, vikoa vidogo au njia za URL zinazowahadaa wahasiriwa waamini kuwa wanatembelea tovuti inayoaminika.<sup>[[1]](#references)</sup>

Kwa kuwa kila glyph hutambuliwa ndani ya mfumo kwa **alama yake ya msimbo ya Unicode**, herufi moja iliyobadilishwa inatosha kushinda ulinganishaji rahisi wa mifuatano (kwa mfano, `"Παypal.com"` dhidi ya `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>Mtiririko wa Kawaida wa Hadaa

1. **Tengeneza maudhui ya ujumbe** – Badilisha herufi mahususi za Kilatini katika chapa / neno muhimu linaloigwa na herufi zinazofanana kabisa kwa mwonekano kutoka hati nyingine (Kigiriki, Kisirili, Kiarmenia, Kicherokee, n.k.).
2. **Sajili miundombinu saidizi** – Kwa hiari, sajili kikoa cha homoglyph na upate cheti cha TLS (mamlaka nyingi za vyeti hazifanyi ukaguzi wa kufanana kwa mwonekano).
3. **Tuma barua pepe / SMS** – Ujumbe una homoglyph katika mojawapo au zaidi ya maeneo yafuatayo:
   * Jina la mtumaji linaloonyeshwa (kwa mfano, `Ηеlрdеѕk`)
   * Mstari wa mada (`Urgеnt Аctіon Rеquіrеd`)
   * Maandishi ya kiungo au jina la kikoa lililohitimu kikamilifu
4. **Mlolongo wa uelekezaji upya** – Mhasiriwa hupitishwa kwenye tovuti zinazoonekana kuwa zisizo na madhara au vifupisho vya URL kabla ya kutua kwenye seva pangishi hasidi inayokusanya vitambulisho / kusambaza programu hasidi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="separator-lookalike-hostnames"></span>Majina ya seva pangishi yanayofanana na vitenganishi

Kitegenganishi cha mwonekano kinaweza kufanya **kikoa kidogo** kinachomilikiwa na mshambuliaji kionekane kama seva pangishi inayoaminika ikifuatiwa na njia. Katika baadhi ya fonti, Hiragana `ん` (U+3093) hufanana na `/n` au `/~`. Tofauti na `/`, hubaki kuwa sehemu ya lebo ya DNS. Hii inaweza kufanya upande wa kushoto wa jina la seva pangishi uonekane kama njia iliyo chini ya kikoa kinachoaminika, ilhali kikoa halisi kinachoweza kusajiliwa kiko upande wa kulia.<sup>[[7]](#references)</sup>

Kwa jaribio la hadaa lililoidhinishwa, weka jina la seva pangishi linaloaminika na njia inayoonekana kuwa ya kawaida **kabla ya** kikoa unachodhibiti. Mfano `https://login.example.comんverify.attacker.invalid/` unaweza kuonekana kama njia iliyo chini ya `login.example.com`, lakini `attacker.invalid` ni kishikilia nafasi cha kikoa kinachoweza kusajiliwa. Sanidi DNS na TLS kwa jina kamili la seva pangishi, kisha jaribu kiungo katika programu ya barua na kivinjari kinacholengwa: kanuni za uonyeshaji wa IDN zinaweza kuonyesha lebo iliyosimbwa ya `xn--` badala ya Unicode.<sup>[[7]](#references)[[8]](#references)</sup>

```python
from urllib.parse import urlsplit
import idna

url = "https://login.example.comんverify.attacker.invalid/"
parts = urlsplit(url)
print(parts.hostname)                 # login.example.comんverify.attacker.invalid
print(idna.encode(parts.hostname).decode())  # login.example.xn--comverify-nq4h.attacker.invalid
print(parts.path)                     # /
```

Sehemu inayoonekana ya `verify` **siyo** katika `parts.path`; iko ndani ya jina la seva pangishi. Kwa maelezo zaidi kuhusu usanidi wa kampeni, angalia [Mbinu za Hadaa](./), na kwa ufuatiliaji wa vikoa vinavyofanana, angalia [Kugundua Hadaa](detecting-phising.md).

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>Masafa ya Unicode Yanayotumiwa Vibaya Mara kwa Mara

Mifano ifuatayo ni vizuizi vya Unicode vyenye herufi zinazotumiwa mara kwa mara kuunda herufi zinazofanana kati ya hati tofauti.<sup>[[2]](#references)[[3]](#references)</sup>

| Hati | Masafa | Mchoro wa mfano | Inaonekana kama |
|--------|-------|---------------|------------|
| Kigiriki  | U+0370-03FF | `Η` (U+0397) | Kilatini `H` |
| Kigiriki  | U+0370-03FF | `ρ` (U+03C1) | Kilatini `p` |
| Kiriliki | U+0400-04FF | `а` (U+0430) | Kilatini `a` |
| Kiriliki | U+0400-04FF | `е` (U+0435) | Kilatini `e` |
| Kiarmenia | U+0530-058F | `օ` (U+0585) | Kilatini `o` |
| Kicherokee | U+13A0-13FF | `Ꭲ` (U+13A2) | Kilatini `T` |

> Kidokezo: Tumia chati za misimbo ya Unicode kutafuta vitalu na nukta za misimbo.

## <span class="translation-source-anchor" id="detection-techniques"></span>Mbinu za Ugunduzi

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. Ukaguzi wa Mchanganyiko wa Mifumo ya Uandishi

Barua pepe za ulaghai zinazolenga shirika linalozungumza Kiingereza hazipaswi kuchanganya herufi kutoka mifumo mingi ya uandishi mara chache. Heuristiki rahisi lakini yenye manufaa ni:

1. Pitisha kila herufi katika mfuatano unaokaguliwa.
2. Tambua jina la mfumo wa uandishi au kizuizi cha Unicode kwa kila nukta ya msimbo.
3. Toa tahadhari ikiwa kuna zaidi ya mfumo mmoja wa uandishi **au** ikiwa mifumo isiyo ya Kilatini inaonekana mahali ambapo haitarajiwi (jina la kuonyesha, kikoa, mada, URL, n.k.).<sup>[[3]](#references)</sup>

Mfano wa uthibitisho wa dhana kwa Python:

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

Majina ya Vikoa vya Kimataifa (IDN) yana umbo la Unicode na umbo linalooana na ASCII la **Punycode** , lililo na kiambishi awali `xn--`. Badilisha majina ya wapangishaji kuwa umbo la IDNA/Punycode kabla ya kuyaongeza kwenye orodha ya kuruhusiwa au kuyalinganisha, huku ukihifadhi umbo la Unicode kwa ajili ya kuonyesha.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. Kamusi/Algoriti za Herufi Zinazofanana

Zana kama **dnstwist** (`--fuzzers homoglyph`) au **urlcrazy** zinaweza kuorodhesha mabadiliko ya vikoa yanayofanana kwa mwonekano na ni muhimu kwa hatua za kuondoa mapema / ufuatiliaji.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>Kuzuia na Kupunguza Athari

* Tekeleza sera kali za DMARC/DKIM/SPF – zuia ughushi kutoka kwa vikoa visivyoidhinishwa.
* Tekeleza mantiki ya ugunduzi iliyo hapo juu katika vitovu vya **Secure Email Gateways** na vitabu vya michezo vya **SIEM/XSOAR** .
* Weka alama au tenga karantini ujumbe ambao kikoa cha jina la kuonyesha ≠ kikoa cha mtumaji.
* Waelimishe watumiaji: nakili na ubandike maandishi yanayotiliwa shaka kwenye kikagua Unicode, elekeza kishale kwenye viungo, usiamini kamwe vifupisho vya URL.

## <span class="translation-source-anchor" id="real-world-examples"></span>Mifano Halisi

* Jina la kuonyesha: `Сonfidеntiаl Ꭲiꮯkеt` (Kiriliki `С`, `е`, `а`; Kicherokee `Ꭲ`; herufi ndogo kubwa ya Kilatini `ꮯ`).
* Mnyororo wa kikoa: `bestseoservices.com` ➜ saraka ya manispaa ya `/templates` ➜ `kig.skyvaulyt.ru` ➜ ukurasa bandia wa kuingia wa Microsoft kwenye `mlcorsftpsswddprotcct.approaches.it.com` unaolindwa na CAPTCHA maalum ya OTP.
* Uigaji wa Spotify: mtumaji wa `Sρօtifս` aliye na kiungo kilichofichwa nyuma ya `redirects.ca`.

Mifano hii imetokana na utafiti wa Unit 42 (Julai 2025) na inaonyesha jinsi matumizi mabaya ya homografia yanavyochanganywa na uelekezaji upya wa URL na kukwepa CAPTCHA ili kupita uchanganuzi wa kiotomatiki.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Udanganyifu wa Homografia: Si Kila Kitu Kilivyo Kinavyoonekana](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Chati za Misimbo ya Herufi za Unicode](https://www.unicode.org/charts/)
- [3] [Kiwango cha Kiufundi cha Unicode #39: Mbinu za Usalama za Unicode](https://unicode.org/reports/tr39/)
- [4] [dnstwist – injini ya ubadilishaji wa vikoa](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – zana ya kutengeneza makosa ya tahajia na vibadala vya vikoa](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: Majina ya Vikoa vya Kimataifa kwa Programu (IDNA): Ufafanuzi na Mfumo wa Hati](https://www.rfc-editor.org/rfc/rfc5890)
- [7] [Ndani ya Shimo la Hiragana: Kufichua Wimbi Jipya la Vikoa Vinavyofanana](https://www.netcraft.com/blog/down-the-hiragana-hole-uncovering-a-new-wave-of-lookalike-domains)
- [8] [Majina ya Vikoa vya Kimataifa (IDN) katika Google Chrome](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/idn.md)
{{#include ../../banners/hacktricks-training.md}}
