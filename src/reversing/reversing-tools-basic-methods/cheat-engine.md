# Cheat Engine

{{#include ../../banners/hacktricks-training.md}}

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) ni programu muhimu ya kutafuta mahali thamani muhimu zimehifadhiwa kwenye kumbukumbu ya mchezo unaoendeshwa na kuzibadilisha.\
Unapoipakua na kuiendesha, **utaonyeshwa** **mafunzo** ya jinsi ya kutumia zana hii. Ikiwa unataka kujifunza jinsi ya kuitumia, unapendekezwa sana kukamilisha mafunzo hayo.

## <span class="translation-source-anchor" id="what-are-you-searching"></span>Unatafuta nini?

![Cheat Engine - Unatafuta nini?: Unatafuta nini?](<../../images/image (762).png>)

Zana hii ni muhimu sana kutafuta **mahali thamani fulani** (kwa kawaida namba) **imehifadhiwa kwenye kumbukumbu** ya programu.\
**Kwa kawaida namba** huhifadhiwa katika muundo wa **4bytes**, lakini unaweza pia kuzikuta katika miundo ya **double** au **float**, au unaweza kutaka kutafuta kitu **tofauti na namba**. Kwa sababu hiyo, unahitaji kuhakikisha **unachagua** unachotaka **kutafuta**:

![Cheat Engine - Unatafuta nini?: Kwa kawaida namba huhifadhiwa katika muundo wa 4bytes, lakini unaweza pia kuzikuta katika miundo ya double au float, au unaweza kutaka kutafuta kitu tofauti na namba...](<../../images/image (324).png>)

Unaweza pia kubainisha aina **tofauti** za **utafutaji**:

![Cheat Engine - Unatafuta nini?: Unaweza pia kubainisha aina tofauti za utafutaji](<../../images/image (311).png>)

Unaweza pia kuweka tiki kwenye kisanduku ili **kusimamisha mchezo wakati wa kuchanganua kumbukumbu**:

![Cheat Engine - Unatafuta nini?: Unaweza pia kuweka tiki kwenye kisanduku ili kusimamisha mchezo wakati wa kuchanganua kumbukumbu](<../../images/image (1052).png>)

### Hotkeys

Katika _**Edit --> Settings --> Hotkeys**_ unaweza kuweka **hotkeys** tofauti kwa madhumuni tofauti, kama vile **kusimamisha** **mchezo** (jambo ambalo ni muhimu sana ikiwa wakati fulani unataka kuchanganua kumbukumbu). Chaguo nyingine zinapatikana:

![Unatafuta nini? - Hotkeys: Katika Edit -- Settings -- Hotkeys unaweza kuweka hotkeys tofauti kwa madhumuni tofauti, kama vile kusimamisha mchezo (jambo ambalo ni muhimu sana ikiwa wakati fulani unataka...](<../../images/image (864).png>)

## <span class="translation-source-anchor" id="modifying-the-value"></span>Kubadilisha thamani

Baada ya **kupata** mahali ilipo **thamani** **unayotafuta** (maelezo zaidi kuhusu hili yako katika hatua zinazofuata), unaweza **kuibadilisha** kwa kuibofya mara mbili, kisha kubofya thamani yake mara mbili:

![Hotkeys - Kubadilisha thamani: Baada ya kupata mahali ilipo thamani unayotafuta (maelezo zaidi kuhusu hili yako katika hatua zinazofuata), unaweza kuibadilisha kwa kuibofya mara mbili, kisha kubofya...](<../../images/image (563).png>)

Na hatimaye **kuweka alama ya tiki** ili mabadiliko yafanywe kwenye kumbukumbu:

![Hotkeys - Kubadilisha thamani: Na hatimaye kuweka alama ya tiki ili mabadiliko yafanywe kwenye kumbukumbu](<../../images/image (385).png>)

**Badiliko** kwenye **kumbukumbu** **litatumika** mara moja (kumbuka kwamba hadi mchezo utumie thamani hii tena, thamani **haitasasishwa kwenye mchezo**).

## <span class="translation-source-anchor" id="searching-the-value"></span>Kutafuta thamani

Kwa hiyo, tuchukulie kwamba kuna thamani muhimu (kama vile uhai wa mtumiaji wako) unayotaka kuongeza, na unaitafuta thamani hii kwenye kumbukumbu)

### <span class="translation-source-anchor" id="through-a-known-change"></span>Kupitia badiliko linalojulikana

Tukichukulia unatafuta thamani 100, **unafanya uchanganuzi** kuitafuta thamani hiyo na unapata matokeo mengi yanayolingana:

![Kutafuta thamani - Kupitia badiliko linalojulikana: Tukichukulia unatafuta thamani 100, unafanya uchanganuzi kuitafuta thamani hiyo na unapata matokeo mengi yanayolingana](<../../images/image (108).png>)

Kisha, unafanya jambo fulani ili **thamani ibadilike**, na **unasimamisha** mchezo na **kufanya** **uchanganuzi unaofuata**:

![Kutafuta thamani - Kupitia badiliko linalojulikana: Kisha, unafanya jambo fulani ili thamani ibadilike, na unasimamisha mchezo na kufanya uchanganuzi unaofuata](<../../images/image (684).png>)

Cheat Engine itatafuta **thamani** **zilizobadilika kutoka 100 hadi thamani mpya**. Hongera, **umepata** **anwani** ya thamani uliyokuwa unatafuta; sasa unaweza kuibadilisha.\
_Ikiwa bado una thamani kadhaa, fanya jambo la kubadilisha thamani hiyo tena, kisha ufanye "next scan" nyingine ili kuchuja anwani._

### <span class="translation-source-anchor" id="unknown-value-known-change"></span>Thamani isiyojulikana, badiliko linalojulikana

Katika hali ambapo **hujui thamani** lakini unajua **jinsi ya kuibadilisha** (na hata kiasi cha badiliko), unaweza kuitafuta namba yako.

Kwa hiyo, anza kwa kufanya uchanganuzi wa aina ya "**Unknown initial value**":

![Kupitia badiliko linalojulikana - Thamani isiyojulikana, badiliko linalojulikana: Kwa hiyo, anza kwa kufanya uchanganuzi wa aina ya " Unknown initial value "](<../../images/image (890).png>)

Kisha, badilisha thamani, bainisha **jinsi** **thamani** **ilivyobadilika** (kwa upande wangu ilipungua kwa 1) na ufanye **uchanganuzi unaofuata**:

![Kupitia badiliko linalojulikana - Thamani isiyojulikana, badiliko linalojulikana: Kisha, badilisha thamani, bainisha jinsi thamani ilivyobadilika (kwa upande wangu ilipungua kwa 1) na ufanye uchanganuzi unaofuata](<../../images/image (371).png>)

Utaonyeshwa **thamani zote zilizobadilishwa kwa namna uliyochagua**:

![Kupitia badiliko linalojulikana - Thamani isiyojulikana, badiliko linalojulikana: Utaonyeshwa thamani zote zilizobadilishwa kwa namna uliyochagua](<../../images/image (569).png>)

Baada ya kupata thamani yako, unaweza kuibadilisha.

Kumbuka kwamba kuna **mabadiliko mengi yanayowezekana** na unaweza kufanya **hatua hizi mara nyingi upendavyo** ili kuchuja matokeo:

![Kupitia badiliko linalojulikana - Thamani isiyojulikana, badiliko linalojulikana: Kumbuka kwamba kuna mabadiliko mengi yanayowezekana na unaweza kufanya hatua hizi mara nyingi upendavyo ili kuchuja matokeo](<../../images/image (574).png>)

### <span class="translation-source-anchor" id="random-memory-address---finding-the-code"></span>Anwani ya kumbukumbu isiyotabirika - Kutafuta msimbo

Hadi sasa tumejifunza jinsi ya kupata anwani inayohifadhi thamani, lakini kuna uwezekano mkubwa kwamba katika **utekelezaji tofauti wa mchezo, anwani hiyo iko sehemu tofauti za kumbukumbu**. Kwa hiyo, hebu tujue jinsi ya kupata anwani hiyo kila wakati.

Kwa kutumia baadhi ya mbinu zilizotajwa, tafuta anwani ambayo mchezo wako wa sasa unahifadhi thamani muhimu. Kisha (ukisimamisha mchezo ukitaka), **bofya kulia** kwenye **anwani** uliyoipata na uchague "**Find out what accesses this address**" au "**Find out what writes to this address**":

![Thamani isiyojulikana, badiliko linalojulikana - Anwani ya kumbukumbu isiyotabirika - Kutafuta msimbo: Kwa kutumia baadhi ya mbinu zilizotajwa, tafuta anwani ambayo mchezo wako wa sasa unahifadhi thamani muhimu. Kisha...](<../../images/image (1067).png>)

**Chaguo la kwanza** linafaa kujua ni **sehemu** zipi za **msimbo** **zinazotumia** **anwani** hii (jambo ambalo linafaa pia kwa mambo mengine, kama **kujua mahali unapoweza kubadilisha msimbo** wa mchezo).\
**Chaguo la pili** ni **mahususi** zaidi, na litasaidia zaidi katika hali hii kwa sababu tunataka kujua **thamani hii inaandikwa kutoka wapi**.

Baada ya kuchagua mojawapo ya chaguo hizo, **debugger** **itaambatishwa** kwenye programu na **dirisha tupu** jipya litaonekana. Sasa, **cheza** **mchezo** na **ubadilishe** **thamani** hiyo (bila kuanzisha mchezo upya). **Dirisha** linapaswa **kujaa** **anwani** ambazo **zinabadilisha** **thamani** hiyo:

![Thamani isiyojulikana, badiliko linalojulikana - Anwani ya kumbukumbu isiyotabirika - Kutafuta msimbo: Baada ya kuchagua mojawapo ya chaguo hizo, debugger itaambatishwa kwenye programu na dirisha tupu jipya...](<../../images/image (91).png>)

Sasa kwa kuwa umepata anwani inayobadilisha thamani, unaweza **kubadilisha msimbo upendavyo** (Cheat Engine hukuwezesha kuubadilisha haraka kuwa NOPs):

![Thamani isiyojulikana, badiliko linalojulikana - Anwani ya kumbukumbu isiyotabirika - Kutafuta msimbo: Sasa kwa kuwa umepata anwani inayobadilisha thamani, unaweza kubadilisha msimbo upendavyo (Cheat Engine...](<../../images/image (1057).png>)

Kwa hiyo, sasa unaweza kuubadilisha ili msimbo usiathiri namba yako, au uiathiri kwa namna chanya kila wakati.

### <span class="translation-source-anchor" id="random-memory-address---finding-the-pointer"></span>Anwani ya kumbukumbu isiyotabirika - Kutafuta pointer

Kwa kufuata hatua zilizotangulia, tafuta mahali ilipo thamani unayoipenda. Kisha, kwa kutumia "**Find out what writes to this address**", tafuta ni anwani gani inayoandika thamani hii na uibofye mara mbili ili kupata mwonekano wa disassembly:

![Anwani ya kumbukumbu isiyotabirika - Kutafuta msimbo - Anwani ya kumbukumbu isiyotabirika - Kutafuta pointer: Kwa kufuata hatua zilizotangulia, tafuta mahali ilipo thamani unayoipenda. Kisha, kwa kutumia " Find out...](<../../images/image (1039).png>)

Kisha, fanya uchanganuzi mpya **ukitafuta thamani ya hex iliyo kati ya "\[]"** (thamani ya $edx katika hali hii):

![Anwani ya kumbukumbu isiyotabirika - Kutafuta msimbo - Anwani ya kumbukumbu isiyotabirika - Kutafuta pointer: Kisha, fanya uchanganuzi mpya ukitafuta thamani ya hex iliyo kati ya " ()" (thamani ya $edx katika hali hii)](<../../images/image (994).png>)

(_Ikiwa kadhaa zitaonekana, kwa kawaida unahitaji ile yenye anwani ndogo zaidi_)\
Sasa, tumep**ata pointer itakayokuwa ikibadilisha thamani tunayopenda**.

Bofya "**Add Address Manually**":

![Anwani ya kumbukumbu isiyotabirika - Kutafuta msimbo - Anwani ya kumbukumbu isiyotabirika - Kutafuta pointer: Bofya " Add Address Manually "](<../../images/image (990).png>)

Sasa, bofya kisanduku cha tiki cha "Pointer" na uongeze anwani uliyopata kwenye kisanduku cha maandishi (katika hali hii, anwani iliyopatikana kwenye picha iliyotangulia ilikuwa "Tutorial-i386.exe"+2426B0):

![Anwani ya kumbukumbu isiyotabirika - Kutafuta msimbo - Anwani ya kumbukumbu isiyotabirika - Kutafuta pointer: Sasa, bofya kisanduku cha tiki cha "Pointer" na uongeze anwani uliyopata kwenye kisanduku cha maandishi (katika hali hii,...](<../../images/image (392).png>)

(Kumbuka jinsi sehemu ya kwanza ya "Address" inavyojazwa kiotomatiki kutoka kwenye anwani ya pointer unayoingiza)

Bofya OK na pointer mpya itaundwa:

![Anwani ya kumbukumbu isiyotabirika - Kutafuta msimbo - Anwani ya kumbukumbu isiyotabirika - Kutafuta pointer: Bofya OK na pointer mpya itaundwa](<../../images/image (308).png>)

Sasa, kila unapobadilisha thamani hiyo, **unabadilisha thamani muhimu hata kama anwani ya kumbukumbu ambako thamani hiyo ipo ni tofauti.**

### Code Injection

Code injection ni mbinu ambayo unaingiza kipande cha msimbo katika mchakato lengwa, kisha unaelekeza upya utekelezaji wa msimbo ili upitie kwenye msimbo ulioandika mwenyewe (kwa mfano, kukupa pointi badala ya kuzipunguza).

Kwa hiyo, fikiria umepata anwani inayopunguza uhai wa mchezaji wako kwa 1:

![Anwani ya kumbukumbu isiyotabirika - Kutafuta pointer - Code Injection: Kwa hiyo, fikiria umepata anwani inayopunguza uhai wa mchezaji wako kwa 1](<../../images/image (203).png>)

Bofya Show disassembler ili kupata **msimbo wa disassembly**.\
Kisha, bonyeza **CTRL+a** ili kufungua dirisha la Auto assemble na uchague _**Template --> Code Injection**_

![Anwani ya kumbukumbu isiyotabirika - Kutafuta pointer - Code Injection: Kisha, bonyeza CTRL+a ili kufungua dirisha la Auto assemble na uchague Template -- Code Injection](<../../images/image (902).png>)

Jaza **anwani ya instruction unayotaka kubadilisha** (kwa kawaida hii hujazwa kiotomatiki):

![Anwani ya kumbukumbu isiyotabirika - Kutafuta pointer - Code Injection: Jaza anwani ya instruction unayotaka kubadilisha (kwa kawaida hii hujazwa kiotomatiki)](<../../images/image (744).png>)

Kiolezo kitaundwa:

![Anwani ya kumbukumbu isiyotabirika - Kutafuta pointer - Code Injection: Kiolezo kitaundwa](<../../images/image (944).png>)

Kwa hiyo, ingiza msimbo wako mpya wa assembly katika sehemu ya "**newmem**" na uondoe msimbo wa awali katika sehemu ya "**originalcode**" ikiwa hutaki utekelezwe. Katika mfano huu, msimbo ulioingizwa utaongeza pointi 2 badala ya kupunguza 1:

![Anwani ya kumbukumbu isiyotabirika - Kutafuta pointer - Code Injection: Kwa hiyo, ingiza msimbo wako mpya wa assembly katika sehemu ya " newmem " na uondoe msimbo wa awali katika sehemu ya " originalcode " ikiwa...](<../../images/image (521).png>)

**Bofya execute na uendelee na hatua zinazofuata; msimbo wako unapaswa kuingizwa kwenye programu na kubadilisha tabia ya utendaji huo!**

## <span class="translation-source-anchor" id="relocation-safe-code-injection-with-aob-signatures"></span>Code injection inayostahimili uhamishaji kwa kutumia saini za AOB

Script inayounganishwa na `game.exe+123456` inaweza kuacha kufanya kazi baada ya ASLR au sasisho la programu. **Saini ya Array of Bytes (AOB)** hutafuta instruction kwa kutumia machine code inayoizunguka badala yake. Tumia `aobscanmodule` ili kuzuia utafutaji ufanyike ndani ya module moja. Fanya saini iwe ndefu vya kutosha kutoa matokeo moja yanayolingana. Tumia wildcard kwa byte za uhamishaji, anwani na byte nyingine zinazoweza kubadilika. Usitumie wildcard kwa instruction nzima ambayo unahitaji kuirejesha.<sup>[[4]](#references)</sup>

Katika Memory View, chagua instruction kisha utumie **Tools → Auto Assemble → Template → AOB Injection**. Block ya `[DISABLE]` inayoundwa ni muhimu. Ni lazima irejeshe kila byte iliyoandikwa upya na kuachia allocation.<sup>[[4]](#references)</sup>

<details>
<summary>Muundo wa msingi wa x64 AOB injection</summary>

```asm
[ENABLE]
aobscanmodule(INJECT,game.exe,F3 0F 11 83 A0 00 00 00 48 8B)
alloc(newmem,1024,INJECT)
label(return)
registersymbol(INJECT)
newmem:
  movss [rbx+000000A0],xmm0
  jmp return
INJECT:
  jmp newmem
  nop
  nop
  nop
return:
[DISABLE]
INJECT:
  db F3 0F 11 83 A0 00 00 00
unregistersymbol(INJECT)
dealloc(newmem)
```

</details>

Kabla ya kuwezesha script, hakiki mambo haya:

1. AOB irudishe anwani **moja**. Ongeza maagizo thabiti pande zote mbili ikiwa inarudisha zaidi ya moja.
2. Jump ichukue nafasi ya maagizo kamili. Usigawanye agizo kamwe.
3. Nafasi iliyotengwa kwa ajili ya cave iweze kufikiwa na jump iliyozalishwa. Kwenye x64, nafasi iliyotengwa iliyo mbali inaweza kuhitaji jump ya baiti 14.
4. Code iliyodungwa ihifadhi registers, flags na mpangilio wa stack unaotarajiwa na function ya awali.
5. Sehemu ya kuzima irejeshe baiti halisi za awali. Jaribu kuwezesha na kuzima mara kadhaa kabla ya kuhifadhi table.

## <span class="translation-source-anchor" id="reliable-pointer-workflow"></span>Utaratibu wa kutafuta pointer unaotegemeka

Pointer iliyopatikana katika uendeshaji mmoja ni kitu cha kuzingatiwa tu. Tengeneza pointer maps katika uendeshaji kadhaa unaoanza upya, kisha fanya rescan ukizilinganisha na zote. Anzisha upya target kati ya kila mara unapokusanya taarifa ili ASLR na mgao wa kumbukumbu kwenye heap vibadilike. Pendelea paths ambazo base yake ni module au symbol nyingine thabiti. Kataa paths zinazofanya kazi kwa save moja, level moja au instance moja tu ya object.

Kichujio cha **pointer must end with specific offsets** na chaguo lake la deviation vinaweza kuhifadhi paths zenye manufaa wakati field iliyo karibu inapohama kati ya builds. Toleo la 7.5 pia liliongeza udhibiti huu wa deviation. Hiki ni kichujio, si uthibitisho kwamba pointer chain ni thabiti.<sup>[[1]](#references)</sup>

Wakati structure inahama mara nyingi mno kiasi kwamba pointer scanning haiwezi kuitafuta kwa uhakika, weka hook kwenye agizo linaloifikia. Nasa pointer ya object inayotumika wakati huo kutoka kwenye register na kuihifadhi kwenye symbol iliyotengewa nafasi. Mara nyingi njia hii hutegemeka zaidi kwa entity lists na managed objects.

## <span class="translation-source-anchor" id="tracing-code-instead-of-scanning-values"></span>Kufuatilia code badala ya kuchanganua values

Tumia **Find out what writes to this address** wakati value inabadilishwa moja kwa moja. Tumia **Find out what accesses this address** unapohitaji object inayomiliki anwani hiyo au wakati uandishi unafanyika kupitia data iliyonakiliwa. Tekeleza kitendo kimoja tu kwenye target. Kisha linganisha idadi ya mara kilipotokea na hali ya registers.

**Ultimap 2** hutumia Intel Processor Trace kwenye Intel CPUs zinazoiunga mkono. Hurekodi mtiririko wa utekelezaji wa code bila kukatiza mara nyingi kama kufuata kila agizo hatua kwa hatua. Chuja code iliyotekelezwa wakati kitendo unachokichunguza kilipotokea, na uondoe code iliyotekelezwa pia wakati wa kukusanya taarifa bila kitendo hicho. Intel PT si kipengele cha kuficha shughuli. Target bado inaweza kugundua tracing, mabadiliko ya muda wa utekelezaji au Cheat Engine yenyewe.<sup>[[1]](#references)</sup>

Cheat Engine 7.5 pia iliongeza kiolesura cha Intel PT kinachotolewa na Windows. Mode ya zamani ya Ultimap inayotegemea DBVM na mode ya Intel PT zina mahitaji tofauti ya hardware na OS. Usidhani kwamba CPU inayoweza kutumia DBVM inaunga mkono Intel PT.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="debugger-and-breakpoint-selection"></span>Kuchagua debugger na breakpoint

Chagua debugger isiyoingilia sana inayofanya kazi:

- **Windows debugger** ni rahisi lakini huzalisha debug events za kawaida. Ukaguzi wa anti-debugging unaweza kuigundua.
- **VEH debugger** hushughulikia breakpoints kupitia vectored exception handler. Huepuka baadhi ya ukaguzi wa msingi wa debugger, lakini haifichiki kabisa.
- **Hardware breakpoints** hazibadilishi baiti za maagizo, lakini x86/x64 hutoa idadi ndogo tu ya nafasi za debug-register.
- **Software breakpoints** hubadilisha baiti moja na `INT3`. Ni rahisi kugunduliwa na zinaweza kukinzana na ukaguzi wa integrity.
- **DBVM debugger** huhamisha baadhi ya shughuli chini ya guest OS. Ina mamlaka makubwa zaidi na inaweza kusababisha host kuanguka ikiwa imesanidiwa vibaya.

Cheat Engine 7.5 inaweza kutumia jump ya baiti moja inayotegemea exception handler na `INT3` wakati hakuna nafasi ya kutosha kwa jump ya kawaida ya relative. Ichukulie kama software breakpoint. Hakiki mtiririko wa exception na usidhani kwamba inapita ukaguzi wa anti-tamper.<sup>[[1]](#references)</sup>

DBVM ni hypervisor, si njia ya jumla ya kufanya shughuli zisionekane. Itumie tu katika mazingira ya majaribio yanayoweza kufutwa. Usiweke kiolesura chake cha udhibiti wazi kwa code isiyoaminika. Bidhaa za kernel anti-cheat na endpoint bado zinaweza kugundua driver, hali ya hypervisor au kumbukumbu iliyobadilishwa.

## <span class="translation-source-anchor" id="managed-runtimes-and-recent-7677-features"></span>Managed runtimes na vipengele vya hivi karibuni vya 7.6/7.7

Kwa targets za Mono, IL2CPP, .NET na Java, pendelea metadata ya runtime badala ya uchanganuzi usio na mwongozo inapopatikana. Fungua **Mono → Activate mono features** au dirisha la taarifa za runtime linalolingana nayo. Tafuta kwanza class, field au method. Kisha tumia native disassembly wakati managed method imekusanywa na JIT.

Matoleo ya 7.6 yaliongeza `AOBSCANEX` kwa signatures za executable memory pekee, kiolesura cha debugger cha `gdbserver`, ukaguzi wa Java metadata, enumeration ya IL2CPP iliyo na kasi zaidi na chaguo la pointer-scan linalopuuza baiti ya juu ya pointer inayotumiwa na ARM memory tagging. Matoleo ya 7.7 yaliongeza native Linux builds, `HOOK`/`UNHOOK`, `aobscanfunction`, utambuzi bora wa generic Mono method, usaidizi ulioboreshwa wa PDB structure na uchunguzi wa msingi wa muundo wa Unreal Engine.<sup>[[3]](#references)</sup>

Nyongeza hizi zinawezesha utaratibu huu wenye manufaa:

1. Tambua managed method au static field kwa kutumia metadata.
2. Fuatilia au fanya disassembly ya native code iliyozalishwa kwa ajili ya method hiyo.
3. Tumia `AOBSCANEX` au `aobscanfunction` kutafuta executable signature thabiti.
4. Tengeneza hook inayoweza kuondolewa na kurudisha hali ya awali. Hifadhi maagizo ya awali na hakiki njia ya kuzima.
5. Kagua tena signature baada ya kila sasisho la target. Kupatikana kwa inayolingana hakuhakikishi kwamba mantiki inayoizunguka bado ina maana ileile.

## <span class="translation-source-anchor" id="remote-targets-with-ceserver"></span>Targets za mbali kwa kutumia `ceserver`

`ceserver` hufanya uorodheshaji wa processes, ufikiaji wa kumbukumbu na debugging vipatikane kwa Cheat Engine GUI. Builds rasmi zinapatikana kwa Linux na Android. Endesha toleo linalolingana na usanifu wa target, kisha unganisha kupitia kichupo cha **Network**. Kwenye Android, kuelekeza port ya chaguo-msingi huepusha kuiweka wazi kwenye mtandao:<sup>[[3]](#references)</sup>

```bash
adb push ceserver_arm64 /data/local/tmp/ceserver
adb shell 'su -c "chmod 700 /data/local/tmp/ceserver && /data/local/tmp/ceserver"'
adb forward tcp:52736 tcp:52736
```

Daraja la `frida-ceserver` la mhusika mwingine linaweza kutoa kiolesura kinachoendana na Cheat Engine kwa mifumo inayolengwa ya iOS. Si `ceserver` rasmi, na shughuli zinazotumika zinaweza kutofautiana.<sup>[[2]](#references)</sup>

Chukulia kuwa itifaki hiyo inatoa ufikiaji wa kiwango cha kitatuzi. Ifunge kwenye loopback au uiweke nyuma ya handaki la SSH/ADB. Usiwahi kufichua TCP 52736 kwa mtandao usioaminika. Simamisha seva kipindi cha kazi kinapoisha.

## <span class="translation-source-anchor" id="operational-safety"></span>Usalama wakati wa uendeshaji

Unganisha tu na programu unazomiliki au ulizoidhinishwa kuzijaribu. Usiendeshe Cheat Engine pamoja na mchezo wa mtandaoni au endpoint ya uzalishaji. Kuandika kwenye kumbukumbu, msimbo uliodungwa, viendeshaji na DBVM vinaweza kusababisha mfumo unaolengwa kuacha kufanya kazi au kuharibika.<sup>[[3]](#references)</sup>

Pakua matoleo kutoka tovuti rasmi au kompilisha msimbo chanzo uliochapishwa. Bidhaa za usalama mara nyingi huainisha vihariri vya kumbukumbu, vitatuzi na viendeshaji vyake kama zana za udukuzi. Usizime ulinzi wa mashine mwenyeji kwa mfumo mzima. Tumia VM maalumu au mashine ya maabara na uthibitishe faili husika kabla ya kuiendesha.<sup>[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Maelezo ya toleo la Cheat Engine 7.5](https://github.com/cheat-engine/cheat-engine/releases/tag/7.5)
- [2] [Daraja la frida-ceserver kwa mifumo inayolengwa ya mbali](https://github.com/gmh5225/frida-ceserver)
- [3] [Habari rasmi za matoleo ya Cheat Engine](https://www.cheatengine.org/)
- [4] [Wiki ya Cheat Engine: AOB za Auto Assembler](https://wiki.cheatengine.org/index.php?title=Tutorials:AOBs)
{{#include ../../banners/hacktricks-training.md}}
