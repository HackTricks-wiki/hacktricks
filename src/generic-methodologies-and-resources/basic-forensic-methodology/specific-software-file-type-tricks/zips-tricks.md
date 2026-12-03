# <span class="translation-source-anchor" id="zips-tricks"></span>Mbinu za ZIP

{{#include ../../../banners/hacktricks-training.md}}

**Vifaa vya mstari wa amri** vya kudhibiti **faili za zip** ni muhimu kwa kutambua matatizo, kurekebisha na kufungua faili za zip zilizolindwa. Hapa kuna baadhi ya zana muhimu:<sup>[[1]](#references)</sup>

- **`unzip`**: Huonyesha kwa nini faili ya zip huenda isiweze kufunguliwa.
- **`zipdetails -v`**: Hutoa uchanganuzi wa kina wa sehemu za umbizo la faili ya zip.<sup>[[3]](#references)</sup>
- **`zipinfo`**: Huorodhesha yaliyomo kwenye faili ya zip bila kuyatoa.
- **`zip -F input.zip --out output.zip`** na **`zip -FF input.zip --out output.zip`**: Hujaribu kurekebisha faili za zip zilizoharibika.
- **[fcrackzip](https://github.com/hyc/fcrackzip)**: Zana ya mashambulizi ya kamusi na ya kujaribu uwezekano wote dhidi ya nywila za ZIP; uwezekano wa kufanikiwa hutegemea ukubwa wa nafasi ya nywila zinazowezekana.<sup>[[15]](#references)</sup>

[Ufafanuzi wa umbizo la faili la Zip](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) hutoa maelezo ya kina kuhusu muundo na viwango vya faili za zip.<sup>[[4]](#references)</sup>

Kwa kawaida, faili za ZIP za jadi zinazolindwa kwa nywila huacha majina na ukubwa wa faili zionekane, tofauti na hali za usimbaji fiche wa kichwa zinazotumika na RAR na 7z. Shambulio la maandishi wazi yanayojulikana la ZipCrypto hurejesha **funguo za ndani za usimbaji fiche**, si lazima nywila ya awali; funguo hizo zinatosha kusimbua maingizo yaliyosimbwa kwa nywila hiyo hiyo.<sup>[[13]](#references)</sup> Shambulio hili linahitaji kujua baiti za mtiririko **kabla ya usimbaji fiche**: kwa kipengee kilichohifadhiwa bila kubanwa, hizi ni baiti za faili asili, lakini kwa kipengee cha DEFLATE, ni baiti zilizobanwa, jambo ambalo linaweza kuhitaji kuunda upya matokeo halisi ya ubano.<sup>[[13]](#references)[[14]](#references)</sup> Tazama [Shambulio la ZIP la maandishi wazi yanayojulikana](../../../generic-hacking/brute-force.md#known-plaintext-zip-attack) kwa utaratibu wa vitendo. Kwa maelezo ya msingi kuhusu uchanganuzi wa misimbo fiche, tazama [makala](https://math.ucr.edu/~mike/zipattacks.pdf) na [mwongozo wa hatua kwa hatua](https://www.hackthissite.org/articles/read/793).<sup>[[11]](#references)[[12]](#references)</sup> Shambulio hili la ZipCrypto halitumiki kwa maingizo ya ZIP yaliyosimbwa kwa AES.<sup>[[13]](#references)</sup>

---

## <span class="translation-source-anchor" id="anti-reversing-tricks-in-apks-using-manipulated-zip-headers"></span>Mbinu za kuzuia uhandisi wa kurudufu kwenye APK kwa kutumia vichwa vya ZIP vilivyochezewa

Programu hasidi za kisasa za Android zinazosakinisha programu nyingine hutumia metadata ya ZIP yenye hitilafu kuvuruga zana tuli (jadx/apktool/unzip), huku APK ikiendelea kusakinishika kwenye kifaa. Mbinu zinazotumiwa zaidi ni:<sup>[[2]](#references)</sup>

- Kujifanya kuwa na usimbaji fiche kwa kuweka biti ya 0 ya Bendera ya Matumizi ya Jumla ya ZIP (GPBF)
- Kutumia vibaya sehemu za ziada kubwa au maalum ili kuchanganya vichanganuzi
- Migongano ya majina ya faili/saraka ya kuficha vizalia halisi (kwa mfano, saraka inayoitwa `classes.dex/` karibu na `classes.dex` halisi)

### <span class="translation-source-anchor" id="1-fake-encryption-gpbf-bit-0-set-without-real-crypto"></span>1) Usimbaji fiche wa kujifanya (biti ya 0 ya GPBF imewekwa) bila usimbaji fiche halisi

Symptoms:
- `jadx-gui` hushindwa na kuonyesha hitilafu kama hizi:
  
  ```
  java.util.zip.ZipException: invalid CEN header (encrypted entry)
  ```
- `unzip` huomba nywila kwa faili muhimu za APK, ingawa APK halali haiwezi kuwa na `classes*.dex`, `resources.arsc`, au `AndroidManifest.xml` zilizosimbwa kwa njia fiche:
  
  ```bash
  unzip sample.apk
  [sample.apk] classes3.dex password:
    skipping: classes3.dex                          incorrect password
    skipping: AndroidManifest.xml/res/vhpng-xhdpi/mxirm.png  incorrect password
    skipping: resources.arsc/res/domeo/eqmvo.xml            incorrect password
    skipping: classes2.dex                          incorrect password
  ```

Utambuzi kwa kutumia zipdetails:

```bash
zipdetails -v sample.apk | less
```

Kagua Bendera ya Matumizi ya Jumla katika vichwa vya ndani na vya kati. Thamani inayotia shaka ni biti ya 0 kuwekwa (Usimbaji fiche), hata kwa maingizo muhimu:

```
Extract Zip Spec      2D '4.5'
General Purpose Flag  0A09
  [Bit 0]   1 'Encryption'
  [Bits 1-2] 1 'Maximum Compression'
  [Bit 3]   1 'Streamed'
  [Bit 11]  1 'Language Encoding'
```

Kanuni ya kukisia: Ikiwa APK inasakinishwa na kufanya kazi kwenye kifaa lakini zana zinaonyesha maingizo muhimu kuwa “yamesimbwa kwa njia fiche”, basi GPBF imechezewa.

Rekebisha kwa kufuta biti ya 0 ya GPBF katika Vichwa vya Faili za Karibu (LFH) na maingizo ya Saraka Kuu (CD). Kirekebishaji kidogo cha baiti:

<details>
<summary>Kirekebishaji kidogo cha kufuta biti ya GPBF</summary>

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

Usage:

```bash
python3 gpbf_clear.py obfuscated.apk normalized.apk
zipdetails -v normalized.apk | grep -A2 "General Purpose Flag"
```

Biti ya 0 pekee ndiyo inayopaswa kubadilika: kwa mfano, `0A09` inakuwa `0A08`, si `0000`. Kirekebishaji hiki kidogo hutafuta sahihi za vichwa katika baiti ghafi, kwa hiyo baiti zinazofanana na sahihi ndani ya data ya faili zinaweza kusababisha matokeo chanya yasiyo sahihi; fanyia kazi nakala na uthibitishe orodha ya maingizo na vichwa vinavyotokana kabla ya kutumia matokeo.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-largecustom-extra-fields-to-break-parsers"></span>2) Sehemu za Ziada kubwa/maalum zinazovuruga vichanganuzi

Washambuliaji hujaza vichwa kwa sehemu za Ziada zilizozidi ukubwa na vitambulisho visivyo vya kawaida ili kuvuruga zana za kutenganisha msimbo. Katika hali halisi, unaweza kuona alama maalum (kwa mfano, mifuatano kama `JADXBLOCK`) zikiwa zimepachikwa humo.

Inspection:

```bash
zipdetails -v sample.apk | sed -n '/Extra ID/,+4p' | head -n 50
```

Mifano iliyobainika: vitambulisho visivyojulikana kama `0xCAFE` (“Java Executable”) au `0x414A` (“JA:”) vyenye data kubwa ya ziada.<sup>[[2]](#references)</sup>

Vigezo vya uchunguzi wa kidijitali na mwitikio wa matukio (DFIR):
- Toa tahadhari sehemu za Ziada zinapokuwa kubwa isivyo kawaida katika maingizo muhimu (`classes*.dex`, `AndroidManifest.xml`, `resources.arsc`).
- Chukulia vitambulisho visivyojulikana vya Ziada katika maingizo hayo kuwa vya kutiliwa shaka.

Hatua ya vitendo ya kupunguza hatari: kujenga upya kumbukumbu (kwa mfano, kubana tena faili zilizotolewa) huondoa sehemu za Ziada hasidi. Ikiwa zana zinakataa kutoa faili kwa sababu ya usimbaji fiche wa bandia, kwanza futa biti ya 0 ya GPBF kama ilivyoelezwa hapo juu, kisha pakia upya:

```bash
mkdir /tmp/apk
unzip -qq normalized.apk -d /tmp/apk
(cd /tmp/apk && zip -qr ../clean.apk .)
```

### <span class="translation-source-anchor" id="3-filedirectory-name-collisions-hiding-real-artifacts"></span>3) Migongano ya majina ya faili/saraka (kuficha vizalia halisi)

ZIP inaweza kuwa na faili `X` na saraka `X/` kwa pamoja. Baadhi ya zana za kutoa faili na kutenganisha msimbo huchanganyikiwa na zinaweza kufunika au kuficha faili halisi kwa kutumia ingizo la saraka. Hili limeonekana katika migongano ya maingizo yenye majina muhimu ya APK kama `classes.dex`.

Uchunguzi wa awali na utoaji salama wa faili:

```bash
# List potential collisions (names that differ only by trailing slash)
zipinfo -1 sample.apk | awk '{n=$0; sub(/\/$/,"",n); print n}' | sort | uniq -d

# Extract while preserving the real files by renaming on conflict
unzip normalized.apk -d outdir
# When prompted:
# replace outdir/classes.dex? [y]es/[n]o/[A]ll/[N]one/[r]ename: r
# new name: unk_classes.dex
```

Utambuzi wa kiprogramu baada ya marekebisho:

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

Mawazo ya utambuzi kwa timu ya ulinzi:
- Weka alama kwa APK ambazo vichwa vyao vya karibu vinaonyesha usimbaji fiche (biti ya 0 ya GPBF = 1) lakini zinasakinishwa/kufanya kazi.
- Weka alama kwa sehemu kubwa/isiyojulikana za Ziada katika maingizo muhimu (tafuta alama kama `JADXBLOCK`).
- Weka alama kwa migongano ya njia (`X` na `X/`), hasa kwa `AndroidManifest.xml`, `resources.arsc`, `classes*.dex`.

---

## <span class="translation-source-anchor" id="other-malicious-zip-tricks-20242026"></span>Mbinu nyingine hasidi za ZIP (2024–2026)

### <span class="translation-source-anchor" id="concatenated-central-directories-multi-eocd-evasion"></span>Saraka kuu zilizounganishwa (ukwepaji wa EOCD nyingi)

Katika kampeni ya hadaa ya mwaka 2024, washambuliaji walituma kifurushi kimoja ambacho kwa hakika kilikuwa **faili mbili za ZIP zilizounganishwa**. Kila moja lilikuwa na rekodi yake ya Mwisho wa Saraka Kuu (EOCD) na saraka kuu. Vichimbaji tofauti vilichanganua saraka tofauti (7-Zip ilisoma ya kwanza, huku WinRAR ikisoma ya mwisho), na hivyo kuwawezesha washambuliaji kuficha mizigo inayoweza kuonekana kwa baadhi ya zana pekee; vichanganuzi vinavyokagua saraka moja tu vinaweza kukosa kumbukumbu nyingine.<sup>[[5]](#references)[[6]](#references)</sup>

**Amri za uchunguzi wa awali**

```bash
# Count EOCD signatures
binwalk -R "PK\x05\x06" suspect.zip
# Show EOCD records and their central-directory offsets
zipdetails --scan -v suspect.zip | grep -ni -A2 "end central"
```

Ikiwa kuna zaidi ya EOCD moja au maonyo ya “data after payload”, gawanya blob na ukague kila sehemu:

```bash
# Recover the second archive from its first local-file-header offset.
binwalk -R "PK\x03\x04" suspect.zip
# Adjust OFF to the second archive's local-header offset from that output.
OFF=123456
dd if=suspect.zip bs=1 skip="$OFF" of=tail.zip
7z l tail.zip   # list hidden content
```

### <span class="translation-source-anchor" id="quoted-overlap--overlapping-entry-bombs-non-recursive"></span>Mabomu ya mwingiliano uliotajwa / maingizo yanayopishana (yasiyo ya kujirudia)

Mabomu ya ZIP ya mwingiliano uliotajwa huunda **kiini** kidogo (kizuizi cha DEFLATE kilichobanwa sana) na kukitumia tena katika maingizo yanayopishana. Aina za mwingiliano kamili huelekeza maingizo mengi ya saraka kuu kwenye kichwa kimoja cha faili ya ndani, huku aina za mwingiliano uliotajwa zikijumuisha vichwa vya faili za ndani ndani ya mitiririko ya DEFLATE; muundo uliochapishwa hufikia uwiano wa zaidi ya 28M:1 bila kumbukumbu zilizowekwa ndani ya nyingine.<sup>[[7]](#references)</sup>

**Ugunduzi wa haraka (nakala za mipangilio ya LFH)**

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

**Udhibiti**
- Fanya ukaguzi wa majaribio: `zipdetails -v file.zip | grep -n "Local Header Offset"` kisha linganisha mipangilio ya vichwa vya faili za ndani inayorejelewa na safu za data zilizobanwa; mipangilio inayojirudia huashiria aina za mwingiliano kamili.<sup>[[7]](#references)[[8]](#references)</sup>
- Weka kikomo cha jumla ya ukubwa wa data isiyobanwa na idadi ya maingizo yanayokubaliwa kabla ya kutoa faili, ukitumia kichanganuzi; `zipinfo -t file.zip` huripoti jumla lakini hakiweki kikomo cha usalama.<sup>[[8]](#references)</sup>
- Unapolazimika kutoa faili, fanya hivyo ndani ya cgroup/VM yenye vikomo vya CPU na diski (epuka kuanguka kwa mfumo kutokana na upanuzi usiodhibitiwa).<sup>[[8]](#references)</sup>

---

### <span class="translation-source-anchor" id="local-header-vs-central-directory-parser-confusion"></span>Mkanganyiko wa kichanganuzi kati ya kichwa cha faili ya ndani na saraka kuu

Utafiti wa hivi majuzi wa vichanganuzi tofauti ulionyesha kuwa utata wa ZIP bado unaweza kutumiwa vibaya katika mifumo ya kisasa ya zana. Wazo kuu ni rahisi: baadhi ya programu huamini **Kichwa cha Faili ya Ndani (LFH)** , huku nyingine zikiamini **Saraka Kuu (CD)**, kwa hivyo kumbukumbu moja inaweza kuwasilisha majina ya faili, njia, maoni, mipangilio au seti za maingizo tofauti kwa zana tofauti.<sup>[[9]](#references)</sup>

Matumizi ya kawaida ya mashambulizi:
- Fanya kichujio cha upakiaji, uchunguzi wa awali wa antivirus, au kihakiki cha kifurushi kione faili isiyo na madhara katika CD, huku kichimbaji kikifuata jina/njia tofauti ya LFH.
- Tumia vibaya majina yanayojirudia, maingizo yaliyopo katika muundo mmoja pekee, au metadata tata ya njia ya Unicode (kwa mfano, Info-ZIP Unicode Path Extra Field `0x7075`) ili vichanganuzi tofauti vijenge miundo tofauti ya saraka.
- Unganisha hili na upitishaji wa njia ili kubadilisha mwonekano wa kumbukumbu “isiyo na madhara” kuwa uwezo wa kuandika faili wakati wa uchimbaji. Kwa upande wa uchimbaji, angalia [Upitishaji wa Njia Wakati wa Kutoa Kumbukumbu](../../../generic-hacking/archive-extraction-path-traversal.md).

Uchunguzi wa awali wa DFIR:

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

Liunge mkono kwa:

```bash
zipdetails -v suspect.zip | less
zipinfo -v suspect.zip | grep -E "file name|offset|comment"
```

Heuristics:
- Kwa uchakataji wa data nyeti kiusalama, kataa au tenga kumbukumbu zenye majina ya LFH/CD yasiyolingana, majina ya faili yanayojirudia, rekodi nyingi za EOCD, au baiti za ziada baada ya EOCD ya mwisho.<sup>[[9]](#references)[[10]](#references)</sup>
- Chukulia ZIP zinazotumia sehemu za ziada zisizo za kawaida za njia ya Unicode au maoni yasiyolingana kuwa za kutiliwa shaka iwapo zana tofauti hazikubaliani kuhusu muundo wa saraka iliyotolewa.<sup>[[4]](#references)[[9]](#references)</sup>
- Ikiwa uchanganuzi ni muhimu zaidi kuliko kuhifadhi baiti asilia, fungasha upya kumbukumbu kwa kutumia kichanganuzi kikali baada ya kutoa faili ndani ya sandbox, kisha linganisha orodha ya faili zilizopatikana na metadata asilia.

Hili ni muhimu zaidi ya mifumo ya vifurushi: utata huohuo unaweza kuficha mizigo dhidi ya lango za barua pepe, vichanganuzi tuli na mifumo maalum ya uchakataji inayochungulia yaliyomo kwenye ZIP kabla kichimbaji tofauti hakijashughulikia kumbukumbu hiyo.<sup>[[9]](#references)</sup>

---





## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Mwongozo wa uchunguzi wa kidijitali wa CTF (Blogu ya Mike, kategoria ya CTF)](https://michael-myers.github.io/blog/categories/ctf/)
- [2] [GodFather – Sehemu ya 1 – Kisambazaji cha hatua nyingi (APK ZIP inayozuia uchanganuzi wa nyuma)](https://shindan.io/blog/godfather-part-1-a-multistage-dropper)
- [3] [zipdetails (hati ya IO::Compress)](https://metacpan.org/dist/IO-Compress/view/bin/zipdetails)
- [4] [Maelezo ya muundo wa faili za ZIP (PKWARE APPNOTE.TXT)](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- [5] [Muundo unaonyumbulika wa kumbukumbu za ZIP unaotumiwa kuficha programu hasidi bila kutambuliwa (Perception Point)](https://perception-point.io/news/flexible-structure-of-zip-archives-exploited-to-hide-malware-undetected/)
- [6] [Wadukuzi waficha programu hasidi ndani ya shambulio jipya la faili za ZIP — saraka za kati za ZIP zilizounganishwa](https://www.tomshardware.com/tech-industry/cyber-security/hackers-bury-malware-in-new-zip-file-attack-combining-multiple-zips-into-one-bypasses-antivirus-protections)
- [7] [Bomu bora zaidi la zipu (David Fifield, USENIX WOOT 2019)](https://www.usenix.org/system/files/woot19-paper_fifield_0.pdf)
- [8] [Kuelewa mabomu ya ZIP: ujenzi wa kernel unaopishana/unaonukuu mwingiliano](https://ubos.tech/news/understanding-zip-bombs-construction-risks-and-mitigation-2/)
- [9] [ZIP yangu si ZIP yako: Kutambua na kutumia mapengo ya kisemantiki kati ya vichanganuzi vya ZIP (USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
- [10] [Kuzuia mashambulizi ya kuchanganya vichanganuzi vya ZIP kwa visakinishi vya vifurushi vya Python](https://blog.pypi.org/posts/2025-08-07-wheel-archive-confusion-attacks/)
- [11] [Shambulio la ZIP kwa kutumia maandishi tambarare yanayojulikana kwa kiwango kidogo (Michael Stay, AccessData Corporation)](https://math.ucr.edu/~mike/zipattacks.pdf)
- [12] [Hack This Site: Misheni halisi ya wavuti, Kiwango cha 15 (shambulio la ZIP linalotumia maandishi tambarare yanayojulikana)](https://www.hackthissite.org/articles/read/793)
- [13] [Matumizi ya bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [14] [Mafunzo ya bkcrack kuhusu maandishi tambarare yanayojulikana](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [15] [Hifadhi ya fcrackzip](https://github.com/hyc/fcrackzip)
{{#include ../../../banners/hacktricks-training.md}}
