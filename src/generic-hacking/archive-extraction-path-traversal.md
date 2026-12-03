# <span class="translation-source-anchor" id="archive-extraction-path-traversal-zip-slip"></span>Upitishaji wa Njia Wakati wa Kutoa Kumbukumbu ("Zip-Slip")

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Muhtasari

Miundo mingi ya kumbukumbu (ZIP, RAR, TAR, 7-ZIP, n.k.) huruhusu kila ingizo kuwa na **njia yake ya ndani**. Huduma ya kutoa kumbukumbu inapofuata njia hiyo bila kuichunguza, jina la faili lililotengenezwa kwa hila lenye `..` au **njia kamili** (kwa mfano, `C:\Windows\System32\`) litaandikwa nje ya saraka iliyochaguliwa na mtumiaji.  
Aina hii ya udhaifu inajulikana sana kama *Zip-Slip* au **upitishaji wa njia wakati wa kutoa kumbukumbu**.<sup>[[6]](#references)</sup>

Madhara yake huanzia kufuta faili zozote hadi kufanikisha moja kwa moja **utekelezaji wa msimbo wa mbali (RCE)** kwa kuweka programu hasidi katika eneo la **kujiendesha** kama vile folda ya *Startup* ya Windows.

## <span class="translation-source-anchor" id="root-cause"></span>Chanzo cha Tatizo

1. Mshambulizi huunda kumbukumbu ambayo vichwa vya faili moja au zaidi vina:
   * Mfuatano wa upitishaji wa njia za kulinganisha (`..\..\..\Users\\victim\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\payload.exe`)
   * Njia kamili (`C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\payload.exe`)
   * Au **viungo vya ishara** vilivyoundwa kwa hila vinavyoelekeza nje ya saraka lengwa (jambo la kawaida katika ZIP/TAR kwenye *nix*). 
2. Mhasiriwa hutoa kumbukumbu kwa kutumia zana iliyo hatarini inayoamini njia iliyopachikwa (au kufuata viungo vya ishara) badala ya kuisafisha au kulazimisha utoaji ufanyike ndani ya saraka iliyochaguliwa.
3. Faili huandikwa katika eneo linalodhibitiwa na mshambulizi na kutekelezwa/kupakiwa mfumo au mtumiaji anapotumia njia hiyo tena.

### <span class="translation-source-anchor" id="net-pathcombine--ziparchive-traversal"></span>Upitishaji wa njia wa .NET `Path.Combine` + `ZipArchive`

Tabia ya kawaida isiyo salama katika .NET ni kuchanganya lengwa lililokusudiwa na `ZipArchiveEntry.FullName` **inayodhibitiwa na mtumiaji** na kutoa bila kusawazisha njia:<sup>[[4]](#references)[[8]](#references)</sup>

```csharp
using (var zip = ZipFile.OpenRead(zipPath))
{
    foreach (var entry in zip.Entries)
    {
        var dest = Path.Combine(@"C:\samples\queue\", entry.FullName); // drops base if FullName is absolute
        entry.ExtractToFile(dest);
    }
}
```

- Ikiwa `entry.FullName` inaanza na `..\\`, hupitisha njia; ikiwa ni **njia kamili** , sehemu ya kushoto hutupiliwa mbali kabisa, na hivyo kusababisha **uandikaji wa faili yoyote** kwa kutumia utambulisho wa mchakato wa kutoa.
- Kumbukumbu ya uthibitisho wa dhana ya kuandika katika saraka jirani ya `app` inayofuatiliwa na kichanganuzi kilichoratibiwa:

```python
import zipfile
with zipfile.ZipFile("slip.zip", "w") as z:
    z.writestr("../app/0xdf.txt", "ABCD")
```

Kuweka ZIP hiyo katika kikasha pokezi kinachofuatiliwa husababisha `C:\samples\app\0xdf.txt`, kuthibitisha upitishaji nje ya `C:\samples\queue\` na kuwezesha mbinu za ziada (kwa mfano, utekaji wa DLL).

### <span class="translation-source-anchor" id="user-controlled-extraction-root"></span>Mzizi wa utoaji unaodhibitiwa na mtumiaji

Pia jaribu **saraka inayopitishwa kwa kichimbuzi**, si majina ya vipengee vya kumbukumbu pekee. Programu inaweza kupata saraka hiyo kutoka kwa kichwa, jina la mradi au sehemu nyingine ya ombi. Thamani kama vile `../../../../app/module` inaweza kuhamisha mzizi wa utoaji nje ya eneo la upakiaji kabla kichimbuzi hakijachakata vipengee vyovyote. Katika hali hiyo, hata kumbukumbu iliyo na jina la msingi salama pekee, `api.py`, inaweza kufuta msimbo wa programu.<sup>[[14]](#references)[[15]](#references)</sup>

```python
# Vulnerable pattern: the ZIP entries themselves need no ../ components.
extract_root = os.path.join(site_root, "public", "files", user_title)
archive.extractall(extract_root)
```

Hii ni mpaka tofauti wa udhibiti wa eneo na Zip-Slip ya kawaida. Thibitisha mzizi wa utoaji uliotatuliwa na kila njia ya kipengee iliyotatuliwa. Ukaguzi wa mzizi unaweza kutumia vipengele vya njia badala ya kiambishi awali cha mfuatano:<sup>[[14]](#references)</sup>

```python
base = Path(site_root, "public", "files").resolve()
dest = (base / user_title).resolve()
if not dest.is_relative_to(base):
    raise ValueError("extraction root escapes its base")
```

Kwa jaribio salama, pakia jalada halali lenye faili moja ya canary na uweke mfuatano wa traversal katika kila sehemu inayoweza kuchagua saraka ya kutoa faili. Fuatilia saraka iliyokusudiwa na njia ya nje ya majaribio inayoweza kutupwa. Ikiwa lengwa linaweza kufikia moduli iliyoingizwa, kuibadilisha kunaweza kusababisha utekelezaji wa msimbo wafanyakazi wanapopakia upya; Hitilafu ya HTTP 500 au kukatika kwa muunganisho wakati wa upakiaji huo upya hakuthibitishi kuwa uandishi umeshindwa.<sup>[[14]](#references)[[15]](#references)</sup> Tazama pia [mbinu pana ya upakiaji wa faili](../pentesting-web/file-upload/).

## <span class="translation-source-anchor" id="advanced-archive-breakout-primitives"></span>Mbinu za Kina za Kuvunja Mipaka ya Jalada

Chukulia utoaji wa faili kama mfululizo wa mabadiliko ya mfumo wa faili, si kama ukaguzi huru wa majina ya faili. Ingizo ambalo ni salama linapochanganuliwa linaweza kuwa hatari baada ya kipengee kilichotangulia kuunda au kubadilisha kiungo; tatizo hilo hilo hujitokeza kichimbuaji kinapohifadhi saraka kuwa salama kwenye akiba na baadaye kubadilisha aina yake.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="link-pivots-and-entry-collisions"></span>Mikengeuko ya viungo na migongano ya vipengee

* **Uandishi kupitia kiungo cha ishara**: unda `pivot -> /tmp`, kisha toa kipengee cha kawaida kama `pivot/PWNED.txt`. Ikiwa kichimbuaji kinafuata kipengee cha kwanza kinapounda cha pili, uandishi hutoka nje ya eneo bila `..` katika jina la pili.
* **Mgongano wa akiba ya saraka/TOCTOU**: toa saraka `d/sub/`, badilisha `d/sub` iwe kiungo cha ishara kinachoelekeza `/tmp`, kisha toa `d/sub/PWNED.txt`. Hii hulenga vichimbuaji vinavyothibitisha au kuweka saraka kwenye akiba mara moja na kutoikagua tena kabla ya uandishi wa mwisho.
* **Kusoma/kuandika kwa kubatilisha kupitia kiungo kigumu**: TAR na RAR zinaweza kuwakilisha viungo vigumu. Kiungo kigumu kinachoelekeza kwenye faili iliyopo kwenye seva pangishi kinaweza kufichua yaliyomo ikiwa kipengele cha baadaye kitaonyesha jina lililotolewa; ingizo la kawaida linalogongana nalo linaweza badala yake kubatilisha inode iliyounganishwa. Hili huzuiwa na masharti ya mfumo uleule wa faili na ruhusa za mfumo wa uendeshaji za kuunda viungo vigumu.
* **Mkengeuko wa awali au kati ya majalada**: jaribu tena ukitumia lengwa lisilo tupu. Jalada moja linaweza kupanda kiungo na utoaji wa baadaye ukaandika kupitia kiungo hicho, hata kama kila jalada linapita ukaguzi wa jina la kichwa usiohifadhi hali.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="filesystem-equivalence-collisions"></span>Migongano ya usawa wa mfumo wa faili

Linganisha majina kwa kutumia semantiki za mfumo wa faili utakaopokea faili hizo. Mifano muhimu ya kulinganisha tofauti ni `LINK` dhidi ya `link` kwenye mifumo ya faili isiyotofautisha herufi kubwa na ndogo, tahajia za Unicode za NFC dhidi ya NFD, majina yenye ulinganifu wa uoanifu kama `ﬁle` dhidi ya `file`, na vipengee rudufu vinavyobadilisha njia kutoka saraka kuwa kiungo cha ishara, pamoja na vishazi vya kurudi nyuma vinavyotafsiriwa kama vitenganishi kwenye Windows pekee. Pia jaribu majina yenye ADS kwenye NTFS. Hali hizi zinaweza kufanya kithibitishaji kione njia mbili ilhali mfumo wa faili hutatua moja tu.<sup>[[5]](#references)[[11]](#references)</sup>

Kwa hiyo, mkusanyiko mfupi wa majaribio unapaswa kujaribu michanganyiko iliyopangwa ya **saraka → kiungo cha ishara → kipengee cha ndani**, **kiungo cha ishara → faili ya kawaida inayogongana**, **kiungo kigumu → faili ya kawaida inayogongana**, michanganyiko ya `/` na `\`, majina kamili/yenye mizizi, na vifungashio vilivyobanwa kama `.tar.gz`. Iendeshe tu katika VM/kontena ya majaribio inayoweza kutupwa na ufuatilie lengwa pamoja na njia ya canary ya nje iliyokusudiwa.<sup>[[11]](#references)</sup>

Utata wa kimuundo mahususi kwa ZIP unaweza kusababisha uchanganuzi wa awali na kichimbuaji halisi kuona majina au miundo tofauti ya vipengee. Tazama [Mkanganyiko wa kichanganuzi kati ya kichwa cha ndani na saraka kuu](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md#local-header-vs-central-directory-parser-confusion) badala ya kutegemea matokeo ya maktaba moja tu ya ZIP.

## <span class="translation-source-anchor" id="real-world-example--winrar--712-cve-2025-8088"></span>Mfano Halisi – WinRAR ≤ 7.12 (CVE-2025-8088)

WinRAR ya Windows na vipengee vyake vya Windows vya RAR/UnRAR vilishindwa kuthibitisha majina ya faili wakati wa kutoa faili. Kasoro hiyo ilitumia mitiririko mbadala ya data ya NTFS (ADS) kukwepa njia iliyochaguliwa ya kutoa faili na kuandika faili katika maeneo yasiyokusudiwa.<sup>[[5]](#references)</sup>
Jalada hasidi la RAR lenye ingizo kama:

```text
..\..\..\Users\victim\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\payload.lnk
```

ingeishia **nje ya** saraka ya matokeo iliyochaguliwa na ndani ya folda ya *Kuanzisha* ya mtumiaji. ESET ilibaini faili hasidi za LNK zikifunguliwa humo na kutekelezwa mtumiaji anapoingia, zikidumisha uwepo na kutoa njia ya RCE.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="crafting-a-poc-archive-linuxmac"></span>Kutengeneza Kumbukumbu ya PoC (Linux/Mac)

Kwa kuwa CVE-2025-8088 hutumia njia ya kuvuka saraka katika jina la ADS, tumia jenereta iliyoundwa mahususi kuunda RAR, kisha ujaribu uondoaji wake kwenye maabara iliyotengwa pekee, ukitumia toleo la WinRAR lenye udhaifu.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="observed-exploitation-in-the-wild"></span>Unyonyaji Uliobainika Hadharani

ESET iliripoti kampeni za ulaghai lengwa za RomCom (Storm-0978/UNC2596) zilizotumia kumbukumbu za RAR kama viambatisho, zikinyonya CVE-2025-8088 ili kusambaza milango ya nyuma iliyobinafsishwa na kuwezesha shughuli za programu ya ukombozi.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="newer-cases-20242026"></span>Matukio Mapya Zaidi (2024–2026)

### <span class="translation-source-anchor" id="7-zip-zip-symlink-traversal--rce-cve-2025-11001--zdi-25-949"></span>Kuvuka kwa viungo vya mfano kwenye ZIP za 7-Zip → RCE (CVE-2025-11001 / ZDI-25-949)
* **Hitilafu**: Maingizo ya ZIP ambayo ni **viungo vya mfano** yalifuatwa wakati wa uondoaji, na hivyo kuruhusu washambuliaji kutoka nje ya saraka lengwa na kubatilisha njia zozote. Mwingiliano wa mtumiaji unahitaji tu *kufungua/kutoa* kumbukumbu.<sup>[[1]](#references)</sup>
* **Zilizoathiriwa**: Matoleo ya 7-Zip ya kabla ya **25.00**. Hitilafu ya uchakataji wa viungo vya mfano ilirekebishwa katika **25.00** (Julai 2025) na matoleo ya baadaye.<sup>[[1]](#references)[[10]](#references)</sup>
* **Njia ya athari**: Batilisha `Start Menu/Programs/Startup` au maeneo yanayoendeshwa na huduma → msimbo huendeshwa wakati wa kuingia kunakofuata au huduma inapowashwa upya.
* **Jaribio la haraka la ushughulikiaji wa viungo vya mfano (Linux)**:
  ```bash
  mkdir -p /tmp/archive-slip-test /tmp/archive-slip-outside
  ln -s /tmp/archive-slip-outside /tmp/archive-slip-test/evil
  cd /tmp/archive-slip-test
  zip -y exploit.zip evil   # -y preserves symlinks
  7z x exploit.zip -o/tmp/archive-slip-target
  ```
  Kumbukumbu hii ina ingizo la kiungo cha mfano kinachoelekeza nje ya saraka ya uondoaji; tumia lengwa linaloweza kutupwa na uthibitishe kuwa programu ya kutoa faili haikifuati. Jaribio la kuandika kupitia kiungo pia linahitaji ingizo la faili ya kawaida chini ya kiungo hicho.

### <span class="translation-source-anchor" id="go-mholtarchiver-unarchive-symlink-collision-cve-2025-3445"></span>Mgongano wa kiungo cha mfano katika Go mholt/archiver `Unarchive()` (CVE-2025-3445)
* **Hitilafu**: `archiver.Unarchive()` inaweza kutoa kiungo cha mfano cha ZIP kisha kukifuata wakati mshiriki wa kawaida wa baadaye ana jina hilohilo, na kugeuza uandishi unaoonekana kuwa ndani ya mzizi kuwa uandishi nje ya mzizi.<sup>[[2]](#references)</sup>
* **Zilizoathiriwa**: `github.com/mholt/archiver` ≤ 3.5.1 (mradi sasa umesitishwa).<sup>[[2]](#references)</sup>
* **Suluhisho**: Hamia kwenye `mholt/archives` ≥ 0.1.0 au kataa viungo na tathmini upya kila lengwa mara moja kabla ya kulifungua.<sup>[[2]](#references)</sup>
* **Jenereta ndogo ya mgongano** (kisha ita `archiver.Unarchive("exploit.zip", "/tmp/safe")`):<sup>[[2]](#references)</sup>
  ```python
  import zipfile

  with zipfile.ZipFile("exploit.zip", "w") as z:
      link = zipfile.ZipInfo("./x")
      link.create_system = 3
      link.external_attr = 0o120777 << 16
      z.writestr(link, "../../../tmp/PWNED")
      z.writestr("./x", b"owned\n")
  ```

### <span class="translation-source-anchor" id="cpython-filtered-tar-extraction-bypass-cve-2026-11940"></span>Kukwepa kichujio cha uondoaji wa TAR katika CPython (CVE-2026-11940)

Hata `tarfile.extractall(filter="data")` na `filter="tar"` zimewahi kuwa na njia za kukwepa kupitia mpangilio wa viungo. Katika kisa hiki, kiungo kigumu kilirejelea kiungo cha mfano kilichowekwa kwenye kumbukumbu katika njia ya ndani zaidi; uondoaji mbadala ulithibitisha kiungo cha mfano cha jamaa katika eneo hilo la ndani, lakini ukakiunda upya katika eneo la juu zaidi la kiungo kigumu, ambapo lengo lilelile la jamaa lilitoka nje. Hili ni jaribio la jumla lenye manufaa: fanya uthibitishaji na uundaji halisi visitofautiane kuhusu saraka msingi au aina ya mwisho ya mshiriki.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="node-tar-hardlink-target-escape-through-a-symlink-chain-ghsa-83g3-92jg-28cx"></span>Kutoroka kwa lengwa la kiungo kigumu cha Node `tar` kupitia mnyororo wa viungo vya mfano (GHSA-83g3-92jg-28cx)

Kifurushi cha Node.js `tar` kilikubali `tar.extract()` kiungo kigumu ambacho kilionekana kuwa ndani ya mzizi kwa kuangalia njia pekee, lakini kilitatuliwa kuwa nje ya mzizi wa uondoaji kupitia viungo viwili vya mfano vilivyotangulia. Shambulio hili hufanya kazi kwa chaguo-msingi za uondoaji: ukaguzi wa saraka mama ya lengwa ulihusisha jina la kiungo kigumu lililo ndani ya mzizi, ilhali lengwa la kiungo kigumu lilipitishwa kwenye mfumo wa faili bila kutatua mnyororo mzima ili kuthibitisha kuwa liko ndani. `tar` ≤ 7.5.7 imeathiriwa; 7.5.8 hurekebisha tatizo.<sup>[[13]](#references)</sup>

Kipengele muhimu cha majaribio ni **uhusiano wa mpangilio** kati ya washiriki, si majina haya halisi:<sup>[[13]](#references)</sup>

```text
a/b/c/up     -> ../..                          (symlink)
a/b/escape   -> c/up/../..                     (symlink)
exfil        => a/b/escape/<path-from-parent>  (hardlink)
```

Ikiwa uchimbuaji utafanikiwa, `exfil` itaonekana wazi ndani ya mti wa matokeo lakini itashiriki inode na faili iliyochaguliwa iliyo nje ya eneo hilo; kuisoma hufichua faili hiyo na kuiandikia hubadilisha faili asili. Njia hii ya kukwepa ulinzi inaonyesha kwa nini kuangalia tu jina la mwisho la njia, kuondoa viambishi awali vya njia kamili, au kuzuia `..` kwenye kichwa cha hardlink hakutoshi: hakiki malengo ya viungo baada ya kutumia hali yote ya mfumo wa faili iliyotokana na uchimbuaji wa awali.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="detection-tips"></span>Vidokezo vya Ugunduzi

* **Ukaguzi tuli** – Orodhesha majina ya washiriki na malengo ya viungo. Weka alama kwa `../`, `..\\`, njia kamili/njia zinazoanzia kwenye mzizi, viungo vya mfano, hardlink, faili maalum, majina rudufu, mabadiliko ya aina, na majina yanayogongana kwa sababu ya herufi kubwa/ndogo au Unicode. Hifadhi mpangilio wa maingizo wakati wa ukaguzi kwa sababu matumizi mabaya yanaweza kutegemea washiriki waliotangulia.<sup>[[11]](#references)</sup>

  ```bash
  bsdtar -tvf suspect.tar       # ordered TAR members, types and link targets
  7z l -slt suspect.7z          # technical metadata, one field per line
  zipinfo -v suspect.zip        # ZIP central-directory metadata and offsets
  ```

* **Uhalalishaji wa njia** – Hakikisha kuwa mzazi uliotatuliwa pamoja na jina la mwisho la msingi vinabaki ndani ya lengwa lililotatuliwa (linganisha vipengele vya njia, si kiambishi awali cha mfuatano ghafi). Kagua tena baada ya kila mshiriki wa awali; jaribio la mara moja la `realpath(join(dest, name))` linaweza kuathiriwa na ubadilishaji wa kiungo na huenda likashindwa ikiwa kipengele cha mwisho bado hakijaundwa.<sup>[[3]](#references)[[11]](#references)</sup>
* **Uchimbuaji katika sandbox** – Fungua katika saraka mpya inayoweza kutupwa kwa kutumia kichimbuaji chenye ukaguzi wa njia/viungo vya mfano (kwa mfano, ukaguzi salama wa chaguomsingi wa bsdtar au 7-Zip ≥ 25.00), kisha thibitisha kuwa mti uliotokana na uchimbuaji hauna viungo vinavyoelekea nje. Utengaji lazima uzuie njia ya kutoroka ambayo tayari imeanzishwa kufikia njia za mfumo wa mwenyeji.<sup>[[1]](#references)[[9]](#references)</sup>
* **Usomaji wa baadaye ni muhimu** – Kiungo cha mfano au hardlink kinachosalia kinaweza kuwa njia ya kusoma faili yoyote kiholela wakati programu ya kuhakiki, CDN, kivinjari cha faili au mchakato wa kifurushi baadaye inapofungua au kutoa jina lililochimbuliwa, hata ikiwa uchimbuaji wenyewe haukuunda faili nje ya eneo lengwa.<sup>[[11]](#references)</sup>
* **Ufuatiliaji wa vituo** – Toa tahadhari kuhusu programu mpya zinazotekelezeka zilizoandikwa kwenye maeneo ya `Startup`/`Run`/`cron` muda mfupi baada ya jalada kufunguliwa na WinRAR/7-Zip/n.k.

## <span class="translation-source-anchor" id="mitigation--hardening"></span>Kupunguza Hatari na Kuimarisha Usalama

1. **Sasisha kichimbuaji** – WinRAR 7.13+, 7-Zip 25.00+ na Node `tar` 7.5.8+ zina marekebisho ya matatizo yaliyotajwa ya njia/viungo vya mfano/targeti za viungo.<sup>[[1]](#references)[[5]](#references)[[13]](#references)</sup>
2. Chimbua majalada kwa kutumia “**Usichimbue njia**” / “**Puuza njia**” inapowezekana. Kwa data isiyoaminika, kataa viungo vya mfano, hardlink, vifaa na FIFO isipokuwa programu inavihitaji waziwazi.<sup>[[9]](#references)[[11]](#references)</sup>
3. Chimbua kwenye **saraka mpya tupu**. Usiunganishe washiriki wasioaminika kwenye mti ulio na njia ambazo mshambulizi anaweza kubadilisha, wala kutumia tena saraka iliyopandikizwa na jalada la awali.<sup>[[11]](#references)</sup>
4. Kwenye Unix, punguza ruhusa na tenga lengwa kwenye **chroot/namespace ya mount**; kwenye Windows, tumia **AppContainer** au sandbox. Ukaguzi wa baada ya uchimbuaji pekee hautoshi kwa sababu uandishi wa nje hutokea kabla ya ukaguzi.<sup>[[11]](#references)</sup>
5. Katika msimbo maalum, tumia kanuni za mfumo lengwa za vitenganishi, herufi kubwa/ndogo na Unicode, na uhakiki mshiriki pamoja na lengo la kiungo. Tatua na ufungue lengwa bila kufuata viungo; usitenganishe ukaguzi wa kuwa ndani ya eneo linaloruhusiwa na operesheni ya baadaye ya kuunda/kubadilisha. Kithibitishaji lazima kitumie msingi na semantiki zilezile za kuiga viungo kama njia ya uandishi.<sup>[[11]](#references)[[12]](#references)</sup>

## <span class="translation-source-anchor" id="additional-affected--historical-cases"></span>Matukio Mengine Yaliyoathiriwa / ya Kihistoria

* 2018 – Ushauri mkubwa wa *Zip-Slip* kutoka Snyk ulioathiri maktaba nyingi za Java/Go/JS.<sup>[[6]](#references)</sup>
* 2025 – Uchimbuaji wa TAR unaovuka mipaka kwenye slugs katika HashiCorp `go-slug` (CVE-2025-0377) (ulirekebishwa katika v0.16.3).<sup>[[7]](#references)</sup>
* Mantiki yoyote maalum ya uchimbuaji inayothibitisha mifuatano ya vichwa lakini si lengwa za viungo na njia ya mwisho ya mfumo wa faili inayotumiwa kwa kila uandishi.<sup>[[11]](#references)[[12]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Trend Micro ZDI-25-949 – Upitishaji wa ZIP wa 7-Zip kupitia kiungo cha ishara (CVE-2025-11001)](https://www.zerodayinitiative.com/advisories/ZDI-25-949/)
- [2] [Utafiti wa JFrog – Zip-Slip ya mholt/archiver (CVE-2025-3445)](https://research.jfrog.com/vulnerabilities/archiver-zip-slip/)
- [3] [Meziantou – Kuzuia Zip Slip katika .NET](https://www.meziantou.net/prevent-zip-slip-in-dotnet.htm)
- [4] [0xdf – Mlolongo wa HTB Bruno ZipSlip → utekaji wa DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [5] [Utafiti wa ESET – Sasisha zana za WinRAR sasa: RomCom na wengine wanatumia udhaifu wa siku sifuri (CVE-2025-8088)](https://www.welivesecurity.com/en/eset-research/update-winrar-tools-now-romcom-and-others-exploiting-zero-day-vulnerability/)
- [6] [Snyk – Ufichuaji wa Hadharani wa Udhaifu Muhimu wa Kubatilisha Faili Zisizobainishwa: Zip Slip](https://snyk.io/blog/zip-slip-vulnerability/)
- [7] [HashiCorp – HCSEC-2025-01: go-slug Inaathiriwa na Shambulio la Zip Slip (CVE-2025-0377)](https://discuss.hashicorp.com/t/hcsec-2025-01-hashicorp-go-slug-vulnerable-to-zip-slip-attack/72719)
- [8] [Microsoft Learn – Mbinu ya Path.Combine](https://learn.microsoft.com/en-us/dotnet/api/system.io.path.combine?view=net-7.0)
- [9] [libarchive – Alama za uchimbuaji salama za bsdtar](https://github.com/libarchive/libarchive/blob/master/tar/bsdtar.c)
- [10] [Digital ya NHS England – Unyonyaji wa Uthibitisho wa Dhana Umeripotiwa kwa CVE-2025-11001 katika 7-Zip](https://digital.nhs.uk/cyber-alerts/2025/cc-4719)
- [11] [Joshua Rogers – Burudani ya udukuzi kwa kutumia zip-slip, tar-slip, viungo vya ishara, viungo vigumu, migongano na mengineyo](https://joshua.hu/tarslip-zipslip-symlink-hardlink-generator)
- [12] [Tangazo la Usalama la Python – Kukwepa kichujio cha uchimbuaji wa tarfile kwa CVE-2026-11940](https://mail.python.org/archives/list/security-announce@python.org/thread/LD6QIISNQFQYOIEPJNEUIPV7S3V76FZH/)
- [13] [Ilani ya Usalama ya GitHub – Kutoroka kwa lengwa la hardlink la node-tar kupitia mnyororo wa viungo vya ishara](https://github.com/isaacs/node-tar/security/advisories/GHSA-83g3-92jg-28cx)
- [14] [PoC ya CVE ya Rhino Security Labs – Saraka kuu ya uchimbuaji ya SCORM inayodhibitiwa na mtumiaji](https://raw.githubusercontent.com/RhinoSecurityLabs/CVEs/master/CVE-2026-39405/README.md)
- [15] [Rhino Security Labs – Udhaifu Mbalimbali katika Frappe LMS Unaosababisha Utekelezaji wa Msimbo wa Mbali](https://rhinosecuritylabs.com/research/multiple-vulnerabilities-in-frappe-lms-leading-to-remote-code-execution/)
{{#include ../banners/hacktricks-training.md}}
