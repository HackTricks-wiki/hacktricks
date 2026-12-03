# <span class="translation-source-anchor" id="fuzzing-methodology"></span>Mbinu ya Fuzzing

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mutational-grammar-fuzzing-coverage-vs-semantics"></span>Fuzzing ya Sarufi kwa Mabadiliko: Ufunikaji dhidi ya Semantiki

Katika **fuzzing ya sarufi kwa mabadiliko**, ingizo hubadilishwa huku yakibaki **halali kisarufi**. Katika hali inayoongozwa na ufunikaji, sampuli zinazosababisha tu **ufunikaji mpya** ndizo huhifadhiwa kama mbegu za korpasi. Kwa **vilengwa vya lugha** (vichanganuzi, wakalimani, injini), hili linaweza kukosa hitilafu zinazohitaji **michakato ya kisemantiki/mtiririko wa data** ambapo matokeo ya muundo mmoja huwa ingizo la mwingine.<sup>[[1]](#references)</sup>

**Hali ya kushindwa:** kifuzzer hupata mbegu zinazotekeleza kila moja kivyake `document()` na `generate-id()` (au vielelezo vinavyofanana), lakini **huhifadhi mtiririko wa data uliounganishwa**, kwa hiyo sampuli “iliyo karibu zaidi na hitilafu” hutupwa kwa sababu haiongezi ufunikaji. Kwa **hatua 3 au zaidi zinazotegemeana**, kuchanganya upya kwa nasibu huwa ghali na mrejesho wa ufunikaji hauongozi utafutaji.<sup>[[1]](#references)</sup>

**Dokezo:** kwa sarufi zenye utegemezi mwingi, fikiria **kuchanganya awamu za mabadiliko na uzalishaji** au kuelekeza uzalishaji zaidi kwenye mifumo ya **kuunganisha chaguo za kukokotoa** (si ufunikaji pekee).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="corpus-diversity-pitfalls"></span>Mitego ya Tofauti za Korpasi

Mabadiliko yanayoongozwa na ufunikaji ni **ya pupa**: sampuli yenye ufunikaji mpya huhifadhiwa mara moja, na mara nyingi huhifadhi sehemu kubwa ambazo hazijabadilika. Baada ya muda, korpasi huwa **nakala zinazokaribiana sana** zenye tofauti ndogo za kimuundo. Upunguzaji mkali unaweza kuondoa muktadha muhimu, kwa hiyo suluhu ya vitendo ni **upunguzaji unaozingatia sarufi** ambao **husimama baada ya kufikia kiwango cha chini cha tokeni** (kupunguza kelele huku ukihifadhi muundo wa kutosha unaozunguka ili kurahisisha mabadiliko).<sup>[[1]](#references)</sup>

Kanuni ya vitendo ya korpasi kwa fuzzing ya mabadiliko ni: **pendelea seti ndogo ya mbegu zenye tofauti za kimuundo zinazoongeza ufunikaji** badala ya rundo kubwa la nakala zinazokaribiana sana. Kwa vitendo, hii kwa kawaida humaanisha yafuatayo.<sup>[[1]](#references)[[3]](#references)</sup>

- Anza na **sampuli za ulimwengu halisi** (korpasi za umma, ukusanyaji kwa kutambaa, trafiki iliyonaswa, seti za faili kutoka kwenye mfumo ikolojia wa lengwa).
- Zichuje kwa kutumia **upunguzaji wa korpasi unaotegemea ufunikaji** badala ya kuhifadhi kila sampuli halali.
- Hifadhi mbegu **ndogo vya kutosha** ili mabadiliko yaguse sehemu zenye maana badala ya kutumia mizunguko mingi kwenye baiti zisizo muhimu.
- Rudia upunguzaji wa korpasi baada ya mabadiliko makubwa ya harness au uwekaji wa ala, kwa sababu korpasi “bora zaidi” hubadilika uwezo wa kufikiwa unapobadilika.

## <span class="translation-source-anchor" id="large-generated-programs-and-timeout-bias"></span>Programu Kubwa Zinazozalishwa na Upendeleo wa Muda wa Kuisha

Katika fuzzing ya vikompaila na wakalimani, ingizo linaweza kuhitaji kuvuka **kizingiti cha ukubwa wa msimbo unaozalishwa** badala ya kufikia tawi jipya la kichanganuzi. Katika [mfano wa offset ya kishughulikiaji cha vighairi katika V8](../binary-exploitation/chrome-exploiting.md#exception-handler-offsets-narrower-than-maximum-bytecode-size), kesi halali ya majaribio ilihitaji zaidi ya MiB 256 za bytecode kabla ya offset ya kishughulikiaji iliyokatwa kuwa na umuhimu. Miundo inayojirudia ya `yield*` ingeweza kufikia mpaka huo, lakini kukompaila kesi ya majaribio kulichukua sekunde kadhaa katika toleo la utatuzi. Upendeleo wa ingizo dogo na muda mfupi wa kuisha kwa utekelezaji unaweza kuipa darasa hili hasara hata ufunikaji wa sarufi ukiwa mkubwa. Unapokagua offset zilizofungashwa au metadata nyingine inayotegemea urefu, zingatia kizingiti cha ukubwa na sera ya muda wa kuisha kando; ushauri huu wa kampeni ni hitimisho linalotokana na hali ya kushindwa iliyoripotiwa.<sup>[[29]](#references)</sup>

## <span class="translation-source-anchor" id="comparison-aware-mutation-for-magic-values"></span>Mabadiliko Yanayozingatia Ulinganisho kwa Thamani za Kichawi

Sababu ya kawaida ya fuzzer kufikia kikomo si sintaksia bali ni **ulinganishaji mgumu**: baiti maalum, ukaguzi wa urefu, mifuatano ya enum, checksum, au thamani za uelekezaji wa parser zinazolindwa na `memcmp`, jedwali la switch, au ulinganishaji mfululizo. Mabadiliko ya nasibu pekee hupoteza mizunguko kwa kujaribu kubashiri thamani hizi baiti moja baada ya nyingine.

Kwa malengo haya, tumia **ufuatiliaji wa ulinganishaji** (kwa mfano, mtiririko wa kazi wa mtindo wa AFL++ `CMPLOG` / Redqueen) ili fuzzer iweze kuona operandi kutoka kwa ulinganishaji ulioshindwa na kuelekeza mabadiliko kwenye thamani zinazotimiza masharti hayo.<sup>[[3]](#references)</sup>

```bash
./configure --cc=afl-clang-fast
make
cp ./target ./target.afl

make clean
AFL_LLVM_CMPLOG=1 ./configure --cc=afl-clang-fast
make
cp ./target ./target.cmplog

afl-fuzz -i in -o out -c ./target.cmplog -- ./target.afl @@
```

**Dokezo za kiutendaji:**

- Hii ni muhimu hasa pale ambapo lengo huzuia mantiki ya kina nyuma ya **saini za faili**, **vitenzi vya itifaki**, **lebo za aina**, au **biti za vipengele vinavyotegemea toleo**.
- Iunganishe na **kamusi** zilizotolewa kutoka kwa sampuli halisi, vipimo vya itifaki, au kumbukumbu za utatuzi. Kamusi ndogo yenye tokeni za sarufi, majina ya vipande, vitenzi na vitenganishi mara nyingi huwa na thamani zaidi kuliko orodha kubwa ya maneno ya jumla.
- Ikiwa lengo hufanya ukaguzi mwingi mfululizo, tatua kwanza ulinganishaji wa mwanzo kabisa wa “magic”, kisha punguza tena mkusanyiko wa korpasi unaotokana ili hatua zinazofuata zianzie na viambishi awali ambavyo tayari ni halali.

## <span class="translation-source-anchor" id="fuzzing-file-apis-that-hide-a-filename-language"></span>Kufuzz API za Faili Zinazoficha Lugha ya Majina ya Faili

Kigezo kinachoitwa `filename`, `path`, au `URL` kinaweza kuwa sehemu ya kuingilia ya mkalimani badala ya utafutaji halisi wa faili. Kwa mfano, Sintaksia ya Jina la Faili Lililopanuliwa (EFS) ya CFITSIO hutathmini viteuzi vilivyowekwa kwenye mabano ya mraba, misemo ya safu/pikseli, safu wima zilizokokotolewa, histogramu na mabadiliko kabla ya kurejesha kitu kilichofunguliwa; baadhi ya miundo pia huunda nakala za muda. Wakati wa kuchora ramani ya eneo la mashambulizi, ainisha kila API ya kufungua/kuingiza kama **njia-halisi** au **njia-inayotafsiriwa**, kisha fuzz sehemu ya kuingilia ya uzalishaji ambayo programu hutumia kwa kweli.<sup>[[20]](#references)[[22]](#references)</sup>

Kwa vichochezi vya SSRF, kunakili faili na vidhibiti itifaki vinavyotokana—na API salama zaidi za njia halisi—angalia [Lugha ndogo za majina ya faili kama vichochezi vya SSRF/faili](../pentesting-web/ssrf-server-side-request-forgery/index.html#filename-mini-languages-as-ssrffile-primitives-cfitsio-efs).<sup>[[20]](#references)</sup>

### <span class="translation-source-anchor" id="keep-the-backing-object-separate-from-the-fuzzed-program"></span>Tenganisha kitu cha msingi na programu inayofanyiwa fuzz

Sarufi inapokuwa kwenye kiambishi tamati cha jina la faili, kubadilisha baiti za faili inayorejelewa pekee hakutafikia parser. Badala yake, harness ndogo inaweza kusoma testcase moja kama mfuatano na kuipitisha kwa API ya kufungua inayotafsiri; kampeni ya CFITSIO ilifikia parser na vitathmini vingi vya EFS kwa kuita `fits_open_file()` katika hali ya kusoma pekee. Weka faili halali za msingi kando ili mabadiliko yaelekezwe kwenye lugha ya viteuzi/misemo badala ya kuendelea kuvunja njia ya msingi.<sup>[[22]](#references)</sup>

Tumia mbegu ambazo kila moja hufikia familia tofauti ya sarufi, kisha tengeneza kamusi fupi kutoka kwa vipimo na msimbo wa lexer/parser. Ikiwa ufunikaji wa msimbo umefikia kikomo huku ingizo zikishindwa mara kwa mara katika njia ileile ya hitilafu ya sintaksia, hifadhi viambishi awali halali na uongeze vitenganishi, opereta, maneno muhimu, majina ya vitendaji na majina wakilishi ya sehemu badala ya kuongeza tu muda wa mabadiliko ya nasibu.<sup>[[22]](#references)</sup>

Endesha harness pamoja na kamusi ya sarufi, kwa mfano:<sup>[[3]](#references)[[22]](#references)</sup>

```bash
afl-fuzz -i filename-seeds -o out -x filename-language.dict -- ./filename-harness @@
```

### <span class="translation-source-anchor" id="contain-read-only-harness-side-effects"></span>Dhibiti athari za pembeni za harness ya “kusoma pekee”

Bendera ya maktaba ya kusoma pekee haihakikishi testcase isiyo na athari za pembeni: lugha ya majina ya faili inaweza kuandika upya ingizo, kuunda faili za matokeo, au kuunda vitu vya muda. Kampeni ya CFITSIO hapo awali iliharibu faili za mbegu na kuacha faili zisizotarajiwa kwenye mfumo wa faili, kwa hiyo usafishaji na utengaji vilihitajika.<sup>[[22]](#references)</sup>

- Mpe kila worker saraka yake ya muda ya kazi na saraka binafsi ya faili za muda.
- Toa nakala za faili za msingi za kikanoni; usiruhusu kamwe lengo kubadilisha nakala pekee ya korpasi.
- Zima ufikiaji wa mtandao isipokuwa mifumo ya mbali ndiyo inayolengwa, na zuia njia zinazoweza kuandikika kwa kutumia kontena, nafasi ya majina ya miunganisho, au sandbox inayolingana.
- Weka upya saraka baada ya kila utekelezaji au kundi la kazi, na uchukulie mabadiliko yoyote yasiyotarajiwa ya mfumo wa faili kama matokeo ya ziada.

### <span class="translation-source-anchor" id="crash-to-patch-to-fuzz-loop"></span>Mzunguko wa kuanzia kuanguka hadi kiraka hadi fuzzing

Panga kuanguka katika makundi kabla ya kufanya marekebisho, ili maelfu ya faili za matokeo yasigeuke kuwa maelfu ya kazi za kuweka viraka. Katika tathmini ya CFITSIO, AFLTriage ilipunguza seti ya awali ya kuanguka hadi sababu chache za msingi; ushauri uliotokana na tathmini hiyo unaonyesha hitilafu tofauti, zikiwemo ukaguzi usio sahihi wa ukubwa wa lengwa, viashiria vilivyopitwa na wakati baada ya `realloc()`, hitilafu za hesabu, na njia zisizo salama za kusafisha kichanganuzi.<sup>[[21]](#references)[[22]](#references)</sup>

1. Punguza ingizo wakilishi kwa kila kundi na ulizalishe tena chini ya AddressSanitizer.
2. Rekodi ufikiaji halisi ulioshindwa, eneo la msimbo wa chanzo, historia ya ugawaji/kufunguliwa kwa kumbukumbu, na hali ya kichanganuzi iliyofanya kanuni isitimie.
3. Tumia kiraka kimoja kinachohusu wigo finyu na ujenge upya kwa kutumia ufunikaji na uwekaji ala wa sanitizer vilevile.
4. Cheza tena kirejeshi cha awali **na kila ingizo katika kundi lake**; pia washa utambuzi wa uvujaji kwa sababu marekebisho ya usalama wa kumbukumbu yanaweza kuvuruga umiliki kwenye njia ya hitilafu.
5. Endesha majaribio ya utendaji kwa kutumia faili halisi, kisha endelea kutoka kwenye foleni iliyokusanywa (au leta tena foleni hiyo ikiwa injini inahitaji saraka mpya ya matokeo baada ya kubadilika kwa jozi ya programu).
6. Rudia: kuondoa kuanguka kwa kwanza kwa juu juu mara nyingi huruhusu mbegu zilizopo kufikia hali ya ndani zaidi ya kichanganuzi.

LLM inaweza kuharakisha hatua ya 2 na kuandaa rasimu ya hatua ya 3 inapopewa ingizo linalosababisha kuanguka, ripoti ya sanitizer, harness na msimbo wa chanzo husika, lakini kiraka chake bado hakiwezi kuaminiwa. Majaribio ya sanitizer na ukaguzi wa urejeshaji—si maelezo ya modeli—ndiyo huamua kama marekebisho yatakubaliwa.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="richer-feedback-when-edge-coverage-collapses-different-paths"></span>Maoni Tajiri Zaidi Wakati Ufunikaji wa Kingo Huficha Tofauti za Njia

Ufunikaji wa kawaida wa kingo hauwezi kutofautisha utekelezaji miwili inayopitia kiratibu kisaidizi kilekile kupitia wapigaji tofauti au kuchukua mchanganyiko tofauti wa matawi ndani ya chaguo za kukokotoa. Hili ni muhimu katika visimbuaji vya pamoja, visambazaji vya itifaki na vitendaji saidizi vya mkalimani, ambako **njia** ya kufikia ukingo huamua hali inayotumika. Kufuatilia kila muktadha wa upigaji kwa njia ya moja kwa moja pia ni hatari: ramani ya ufunikaji na foleni vinaweza kukua kupita kiasi. Kwa hiyo, utafiti wa fuzzing unaozingatia muktadha unapendekeza kuboresha miktadha yenye matumaini pekee, badala ya kuchukulia grafu nzima ya miito kuwa inayozingatia muktadha.<sup>[[14]](#references)</sup>

Miundo ya hivi karibuni ya AFL++ hutoa **ufunikaji wa njia za kila chaguo la kukokotoa wa Ball-Larus** pamoja na ufunikaji wa kawaida wa kingo. Huweka kipengele kwa kila njia isiyo na mzunguko kupitia chaguo la kukokotoa; kingo za kurudi nyuma za mizunguko huondolewa, kwa hivyo maoni haya hutofautisha mchanganyiko wa matawi lakini **si idadi ya marudio ya mizunguko**. Anza na kiwango legevu `1`, kisha weka hali kali zaidi kwenye msimbo unaotia shaka wa kichanganuzi/mashine ya hali, kwa sababu idadi ya njia inaweza kukua kwa kasi ya kieleksiponenti.<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-fast
export CXX=afl-clang-fast++
export AFL_LLVM_PATH=1                 # 1=relaxed, 2=restricted, 3=strict
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

Kwa kiratibu kisaidizi kinachoitwa kutoka sehemu nyingi zinazohusika na usalama, hali ya LTO inaweza kuunganisha kila njia ya chaguo la kukokotoa na sehemu yake ya karibu ya upigaji:<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-lto
export CXX=afl-clang-lto++
export AFL_LLVM_LTO_CALLER=1
export AFL_LLVM_LTO_PATH=1
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

**Mwongozo wa kampeni:** tumia maoni tajiri zaidi kwa tahadhari na ufuatilie gharama yake kwa ramani ya ufunikaji/foleni.<sup>[[13]](#references)[[14]](#references)</sup>

- Endesha sambamba instansi ya kawaida ya ufunikaji wa kingo; maoni tajiri zaidi yanafaa tu ikiwa gharama ya ziada ya foleni/ramani haiharibu idadi ya utekelezaji kwa sekunde.
- Tumia `AFL_LLVM_ALLOWLIST` kuweka mipaka ya uwekaji ala wa njia/wapigaji wakati maktaba kubwa zenye violezo vingi au msimbo wa matumizi ya jumla vinatawala ramani.
- AFL++ inaweza kuruka vitendaji vilivyo na njia nyingi za mzunguko usiojirudia; maonyo wakati wa uundaji wa programu yanaashiria kuwa lengwa linahitaji kuwekwa kwenye orodha ya ruhusa au kutumia kiwango kisicho kali sana.
- Ufikiaji wa mpigaji + njia unaauni kina kimoja tu cha mpigaji. Usiuchanganye na rafu za muktadha zenye kina zaidi.
- Vitambulisho vya njia vinaweza kubadilika kati ya matoleo makuu ya LLVM. Tumia mnyororo uleule wa zana katika kipindi chote cha kampeni, na usisawazishe korpasi zinazotegemea PATH kana kwamba vitambulisho vyake vya vipengele ni thabiti kati ya miundo tofauti.
- Mrejesho huu unakamilisha `CMPLOG`: ufuatiliaji wa ulinganishaji hutatua **thamani gani hupita kizuizi**, ilhali mrejesho wa njia/mpigaji huhifadhi **njia na mchanganyiko wa matawi ulioifikisha hapo**.

## <span class="translation-source-anchor" id="stateful-fuzzing-sequences-are-seeds"></span>Ufuzzishaji wenye hali: mfuatano ndio mbegu

Kwa **itifaki**, **mtiririko wa kazi unaohitaji uthibitishaji**, na **vichanganuzi vya hatua nyingi**, kipengele cha kuvutia mara nyingi si blob moja bali ni **mfuatano wa ujumbe**. Kuunganisha nakala nzima ya mawasiliano kwenye faili moja na kuibadilisha bila mpango kwa kawaida hakufai, kwa sababu kifuzaji hubadilisha kila hatua kwa kiwango sawa, hata pale ambapo ni ujumbe wa baadaye pekee unaofikia hali tete.<sup>[[4]](#references)</sup>

Mbinu yenye ufanisi zaidi ni kuchukulia **mfuatano wenyewe kama mbegu** na kutumia **hali inayoonekana** (misimbo ya majibu, hali za itifaki, awamu za kichanganuzi, aina za vitu vilivyorejeshwa) kama mrejesho wa ziada.<sup>[[4]](#references)</sup>

- Weka **ujumbe halali wa mwanzo** bila kubadilika, na lenga mabadiliko kwenye ujumbe **unaoendesha mpito** .
- Hifadhi vitambulisho vya akiba na thamani zinazozalishwa na seva kutoka kwa majibu yaliyotangulia ikiwa hatua inayofuata inazitegemea.
- Pendelea kubadilisha/kupachika ujumbe mmoja mmoja badala ya kubadilisha nakala nzima ya mawasiliano iliyosimbwa kana kwamba ni blob isiyoeleweka.
- Ikiwa itifaki hutoa misimbo ya majibu yenye maana, itumie kama **kiashiria cha hali cha gharama nafuu** ili kuzipa kipaumbele mifuatanisho inayosonga mbele zaidi.

Hii ndiyo sababu hiyo hiyo ya kwa nini hitilafu za uthibitishaji, mipito iliyofichwa, au hitilafu za kichanganuzi zinazotokea “baada tu ya mawasiliano ya awali” mara nyingi hukosekana katika ufuzzishaji wa kawaida wa mtindo wa faili: kifuzaji lazima kihifadhi **mpangilio, hali na vitegemezi**, si muundo pekee.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="android-binder-multi-client-driver-fuzzing"></span>Android Binder: ufuzzishaji wa kiendeshi wa wateja wengi

Ufikiaji mkubwa wa kingo bado unaweza kukosa hitilafu za viendeshi vya IPC, kwa sababu ufikiaji hauonyeshi **umiliki wa vitu, idadi ya marejeleo, ujumbe unaosubiri, mpangilio wa usafishaji, au mwingiliano wa nyuzi za utekelezaji**. Ukurasa wa [mambo ya ndani ya Android Binder IPC](../binary-exploitation/linux-kernel-exploitation/android-binder-ipc-internals-kernel-vulnerability-research.md) unaeleza muundo wa vitu vya kiendeshi; mfano huu unaangazia mfumo wa kifuzaji. Android Binder ni mfano mzuri: kufikia njia za ugawaji na ufungaji wa kumbukumbu zote mbili hakutoshi ikiwa kifuzaji hakiwezi kufanya michakato mingi itumie kitu kilekile cha kernel kwa mpangilio unaohitajika.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="model-the-protocol-not-isolated-ioctl-buffers"></span>Unda modeli ya itifaki, si bafa za `ioctl` zilizotengwa

Wakilisha kisa cha jaribio kama sarufi yenye mpangilio ya **utambulisho wa mteja + operesheni + hoja zenye muundo**. Kifuzaji cha Binder LKL hutumia protobuf na `libprotobuf-mutator`, kikiwa na mteja mmoja endelevu wa kidhibiti-muktadha na wateja wawili wa kawaida. Kisha mfumo wa kisemantiki huhifadhi mahusiano ambayo mabadiliko ya vipande bila mpango yangeharibu.<sup>[[15]](#references)</sup>

- Hifadhi thamani zinazorejeshwa na operesheni zilizotangulia. Kwa mfano, `BC_FREE_BUFFER` lazima itumie tena kielekezi cha bafa ya muamala kilichorejeshwa na `ioctl` ya awali.
- Tengeneza majibu chaguomsingi halali ili miamala ya kusawazisha ikamilike na operesheni za baadaye ziweze kufikiwa.
- Kataa mipito isiyowezekana kama vile miamala kwa nafsi yenyewe au miamala mingi inayosubiri kwa mlengwa yuleyule.
- Weka hali ya singleton ya bootstrap nje ya uwekaji upya wa kila ingizo. Binder huruhusu usajili mmoja tu wa `BINDER_SET_CONTEXT_MGR` kwa kila kuwasha, kwa hiyo kuharibu na kuunda upya mteja huyo mara kwa mara kungefanya ingizo zinazofuata zisiwe halali.

Kiolezo muhimu cha mbio za muda wa uhai ni kumfanya mteja mmoja ahamishe kitu, aanzishe usafishaji wa nyuzi au mchakato, na wakati huohuo kumfanya mteja anayepokea aachilie bafa ya muamala. Katika mfano wa CVE-2020-0423, uhamishaji wa `BINDER_TYPE_WEAK_BINDER` ukifuatiwa na `BINDER_THREAD_EXIT` kushindana na `BC_FREE_BUFFER` ungeweza kuachilia `binder_work` iliyopachikwa huku njia ya usafishaji ya nyuzi inayotoka ikiendelea kuitumia.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="reintroduce-controlled-interleavings-in-a-userspace-kernel"></span>Rejesha upangaji wa mwingiliano unaodhibitiwa ndani ya kernel ya userspace

[Linux Kernel Library (LKL)](https://github.com/lkl/linux) huunganisha msimbo halisi wa kernel kwenye harness ya userspace na kufichua kiolesura chake cha syscall kupitia `lkl_syscall`. Hii hurahisisha kuratibu hali ya protobuf, coverage na KASAN katika mchakato mmoja. Hata hivyo, kwa kawaida LKL huendesha syscall bila nyuzi nyingine ya kernel kuikatiza. Kwa kampeni za mbio, weka sehemu za `schedule()` karibu na mipaka iliyochaguliwa ya kufunga/kufungua kufuli na muda wa uhai, kisha uruhusu harness ichague mteja anayefuata kwa nasibu katika kila hatua ya kusubiri. Lenga sehemu hizi kwa makini kwa sababu kila moja huongeza wigo wa utafutaji wa upangaji wa ratiba. Kiratibu cha nasibu kilichoelezwa na watafiti **sio** sehemu ya fuzzer ya Binder ya upstream.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="build-and-replay-serialized-regression-seeds"></span>Unda na urudie mbegu za regression zilizosanifishwa

Harness ya upstream hufunga toleo linalooana la `libprotobuf-mutator`, huwasha uwekaji ala wa fuzzing wa LKL na KASAN kwa kutumia `LKL_FUZZING=1`, na huwasha `CONFIG_MMU` kwa Binder kwa kutumia `MMU=1`.<sup>[[16]](#references)</sup>

```bash
PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  tools/lkl/scripts/libprotobuf-mutator-build.sh

make -C tools/lkl LKL_FUZZING=1 MMU=1 \
  PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  clean-conf fuzzers -j"$(nproc)"
```

Baada ya kupata toleo lenye udhaifu lililochaguliwa kimakusudi au kutumia viraka vya kurejesha vilivyoandikwa kwenye upstream, mbegu iliyosanifishwa inaweza kuiga mpito mzima wa hali ya wateja wengi bila kuujenga upya katika uthibitisho wa dhana wa C uliotengenezwa kwa dharura:<sup>[[16]](#references)</sup>

```bash
tools/lkl/fuzzers/binder/binder-fuzzer \
  tools/lkl/fuzzers/binder/seeds/CVE-2023-20938
```

Chukulia hitilafu ya KASAN ya kutumia baada ya kuachiliwa inayotokana na jaribio kuwa uthibitisho kwamba mbegu ilifikia njia hatarishi ya muda wa uhai. Hii **haithibitishi** primitive za baadaye zinazohitajika kutekeleza msimbo wa kernel au kuongeza mapendeleo.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="single-machine-diversity-trick-jackalope-style"></span>Mbinu ya Utofauti wa Mashine Moja (Mtindo wa Jackalope)

Njia ya vitendo ya kuchanganya **ubunifu wa kizalishi** na **utumiaji upya wa coverage** ni **kuanzisha upya wafanyakazi wa muda mfupi** huku seva ikiendelea kufanya kazi. Kila mfanyakazi huanza na corpus tupu, husawazisha baada ya sekunde `T`, huendesha kwa sekunde nyingine `T` akitumia corpus iliyounganishwa, husawazisha tena, kisha hutoka. Hii hutoa **miundo mipya katika kila kizazi** huku ikiendelea kutumia coverage iliyokusanywa.<sup>[[1]](#references)[[2]](#references)</sup>

**Seva:**

```bash
/path/to/fuzzer -start_server 127.0.0.1:8337 -out serverout
```

**Wafanyakazi wanaoendeshwa kwa mfululizo (mfano wa kitanzi):**

<details>
<summary>Kitanzi cha kuanzisha upya mfanyakazi wa Jackalope</summary>

```python
import subprocess
import time

T = 3600

while True:
  subprocess.run(["rm", "-rf", "workerout"])
  p = subprocess.Popen([
      "/path/to/fuzzer",
      "-grammar", "grammar.txt",
      "-instrumentation", "sancov",
      "-in", "empty",
      "-out", "workerout",
      "-t", "1000",
      "-delivery", "shmem",
      "-iterations", "10000",
      "-mute_child",
      "-nthreads", "6",
      "-server", "127.0.0.1:8337",
      "-server_update_interval", str(T),
      "--", "./harness", "-m", "@@",
  ])
  time.sleep(T * 2)
  p.kill()
```

</details>

**Maelezo:**

- `-in empty` hulazimisha **corpus mpya** katika kila kizazi.
- `-server_update_interval T` hukaribia **usawazishaji uliocheleweshwa** (ubunifu kwanza, utumiaji upya baadaye).
- Katika hali ya grammar fuzzing, **usawazishaji wa awali na seva hurukwa kwa chaguomsingi** (hakuna haja ya `-skip_initial_server_sync`).
- `T` bora zaidi **hutegemea lengwa**; kubadilisha baada ya worker kupata sehemu kubwa ya coverage “rahisi” kwa kawaida hufanya kazi vizuri zaidi.

## <span class="translation-source-anchor" id="snapshot-fuzzing-for-hard-to-harness-targets"></span>Fuzzing ya Snapshot kwa Malengo Magumu Kuandaa

Wakati msimbo unaotaka kujaribu unafikiwa tu **baada ya gharama kubwa ya usanidi** (kuwasha VM, kukamilisha kuingia, kupokea pakiti, kuchanganua kontena, kuanzisha huduma), njia mbadala yenye manufaa ni **fuzzing ya snapshot**: nasa hali ya mchakato au VM iliyo tayari, ingiza kila kisa cha jaribio kwenye njia ya ingizo ya lengwa, tekeleza hadi ajali/muda kuisha, kisha urejeshe snapshot. Hii huepusha kurudia uanzishaji au viambishi awali vya itifaki na ni muhimu kwa **huduma za mtandao**, **firmware**, **sehemu za mashambulizi baada ya uthibitishaji**, na **malengo ya mfumo wa jozi pekee**.<sup>[[9]](#references)[[10]](#references)</sup>

1. Endesha lengwa hadi hali inayovutia iwe tayari.
2. Nasa **kumbukumbu + rejista** wakati huo.
3. Kwa kila kisa cha jaribio, andika ingizo lililobadilishwa moja kwa moja kwenye bafa husika ya mgeni/mchakato.
4. Tekeleza hadi ajali/muda kuisha/kuweka upya.
5. Rejesha snapshot; kwa malengo ya VM, rejesha tu **kurasa zilizobadilika** inapoungwa mkono, kisha rudia.

Weka snapshot karibu iwezekanavyo na hatua ya kwanza ya gharama kubwa ya kuchanganua/kusambaza, kama vile baada ya sehemu ya `recv`/`read` au sehemu ya kuondoa usanifu wa pakiti, na rekodi bafa ya ingizo inayotumiwa na lengwa. Hii hufuata kanuni ya uwekaji unaobadilika ya kuisogeza snapshot ndani zaidi ya uchakataji wa ingizo ili kuepuka kurudia kazi.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="incremental-snapshots-for-protocol-states"></span>Snapshots za nyongeza kwa hali za itifaki

Snapshot isiyobadilika huepusha gharama ya usanidi lakini yenyewe haigundui mabadiliko yanayohitaji ujumbe kadhaa halali. Harness ya LibAFL-Qemu inaweza kufuatilia maandishi kwenye sehemu ya hali ya itifaki na kuhifadhi snapshot mpya hali inapobadilika. Katika [harness ya TCP ya libslirp](https://github.com/quarkslab/slirp_snapshots_stateful), hufuatilia `tcpcb.t_state`, huhesabu heshi ya hali na alama za majibu ili kuondoa snapshots zinazojirudia, na huhifadhi kurasa zilizobadilika zikilinganishwa na mzazi. Kabla ya kubadilisha ujumbe unaofuata wenye muundo, hurejesha snapshot iliyochaguliwa kupitia mnyororo wake wa wazazi. Kisa cha jaribio huhifadhi `SnapshotId` na baiti za ingizo zilizozalishwa (`gen_bytes`); msimamizi wa snapshot hufuatilia uhusiano wa mzazi unaohitajika kwa uchezaji upya.<sup>[[27]](#references)[[28]](#references)</sup>

`SnapshotModule` ya hali ya mtumiaji ya LibAFL-Qemu huhifadhi ramani na kumbukumbu ya lengwa lakini si rejista za CPU; zihifadhi kando inapohitajika. Msimamizi aliyefafanuliwa huauni mti mmoja wa snapshot wa msingi na hawezi kushiriki vitambulisho vya snapshot kati ya workers. Hali yake ya snapshots nyingi pia haiwezi kutumia tena hali ya kivuli ya QASAN moja kwa moja. Kwa uchunguzi wa nje ya mtandao, jenga upya mnyororo wa ingizo katika mchakato tofauti wenye instrumenti. Unapotumia `AsanHostModule` na `DrCovModule`, `fuzzer.evaluate_input` huendesha callbacks zinazohitajika za `pre_exec`/`post_exec`; `qemu.run` pekee haifanyi hivyo.<sup>[[27]](#references)[[28]](#references)</sup>

### <span class="translation-source-anchor" id="catch-logical-ring-buffer-overreads"></span>Tambua usomaji unaovuka mipaka ya kimantiki ya bafa ya mviringo

Usomaji unaozidi *idadi ya data halali* ya bafa unaweza kubaki ndani ya mgao wake wa kumbukumbu na kukwepa ASAN ya kawaida. [Mfano wa data ya dharura wa libslirp](../binary-exploitation/qemu-kvm-vm-escape-chains.md#tcp-urgent-pointer-vs-valid-ring-buffer-bytes) pia hupunguza thamani ya hesabu ya baiti isiyo na alama. Msimbo wa chanzo ukiwa unapatikana, uwekaji ala wa ukaguzi wa kufurika kwa namba kamili zenye na zisizo na alama unaweza kugundua athari hiyo ya pembeni; tofautisha mzunguko wa kimakusudi wa namba za mfuatano za TCP kabla ya kuzima ripoti. Oracle imara zaidi inayopendekezwa ni kuweka alama ya sumu kwenye mgao maalum wa bafa ya mviringo, kuondoa alama ya sumu kwenye safu halali pekee kadiri kigaaji chake cha ndani kinavyosonga mbele, na kuweka tena alama ya sumu kwenye safu zilizoachiliwa. LibAFL-Qemu hutoa API ya kuweka alama ya sumu ya ASAN kwa malengo ambayo uwekaji ala wa msimbo wa chanzo hauwezekani.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="linux-kernel-race-exploration-with-maccconc"></span>Kuchunguza Mashindano ya Kwenye Kernel ya Linux kwa MAccConc

[MAccConc](https://github.com/googleprojectzero/MAccConc) hubadilisha mashindano ya kernel ya Linux yanayotegemea muda kuwa ratiba za ufikiaji wa kumbukumbu zinazoweza kurudiwa. Inaweza kuorodhesha kiotomatiki utekelezaji wa **A-B-A** wa miktadha miwili au kumruhusu mchambuzi kuweka vizuizi vya mpangilio kwenye kiolesura cha terminal/GUI. Hiki ni zana ya majaribio ya utafiti badala ya kifuzzer kamili ya upatanifu: kwa sasa inahitaji LLVM 23+ na kernel ya mradi iliyorekebishwa, zana za mstari wa amri zinaauni nyuzi mbili za majaribio, na safu ya fuzzing ya nafasi ya mtumiaji inayopendekezwa bado haijatekelezwa.<sup>[[17]](#references)[[18]](#references)</sup>

### <span class="translation-source-anchor" id="collect-cross-context-communication-points"></span>Kusanya sehemu za mawasiliano kati ya miktadha

Jenga kernel iliyowekewa ala kwa kutumia callback za muhtasari za KASAN na usaidizi uliorekebishwa wa KCOV wa kurekodi kumbukumbu. README ya mradi pia inapendekeza kuzima uboreshaji wa sibling-call ili mfuatano wa miito ubaki na manufaa.<sup>[[17]](#references)[[18]](#references)</sup>

```text
CONFIG_KASAN=y
CONFIG_KASAN_OUTLINE=y
CONFIG_KCOV=y
CONFIG_KCOV_EXT_RECORDS=y
CONFIG_KCOV_MEMORY=y
CONFIG_KALLSYMS_ALL=y
CONFIG_DEBUG_INFO_DWARF5=y
CONFIG_PREEMPT=y
CONFIG_RANDOMIZE_BASE=n
```

```bash
export KCFLAGS="-fno-optimize-sibling-calls -mllvm -sanitizer-coverage-prune-blocks=false"
```

Hali ya muhtasari ya KASAN (`asan-instrumentation-with-call-threshold=0`) hubadilisha ufikiaji uliowekewa ala kuwa miito ya visaidizi. Marekebisho ya kernel ya MAccConc huzima `asan-opt-same-temp` ili ufikiaji unaofuatana usiunganishwe; zima pia uboreshaji wa `asan-opt-globals` pale mashindano ya vigeu vya kimataifa yanapohitaji kuonekana. KCOV hupeleka rekodi zinazotokana na hili hadi nafasi ya mtumiaji. Linganisha ufikiaji kutoka miktadha tofauti ya utekelezaji na uhifadhi jozi ambazo safu za baiti zake zinapishana na angalau upande mmoja unaandika; chukulia `kfree()` kama uandishi ili mabadiliko ya muda wa uhai pia yawe watahiniwa.<sup>[[17]](#references)</sup>

Kwa kazi zinazoendelea nje ya jukumu lililoianzisha, kama vile uchakataji wa paketi au callback za RCU, mfumo mdogo lazima ueneze kishikio cha ufuatiliaji wa mbali cha KCOV. KCOV ya mbali ya upstream ni ya hiari na haipatikani kiotomatiki kwa kazi yoyote ya chinichini, kwa hiyo kutokuwepo kwa uenezaji kunaweza kufanya mwingiliano halisi usionekane.<sup>[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="identify-the-same-dynamic-access-on-every-run"></span>Tambua ufikiaji uleule unaobadilika katika kila utekelezaji

Usirudie utekelezaji kwa kutumia anwani halisi ya lundo, ambayo inaweza kubadilika baada ya kila mgao, wala kwa kutumia anwani ya agizo pekee, ambayo haibainishi wazi ufikiaji ndani ya visaidizi kama vile `memcpy()` na `spin_lock()`. MAccConc hutumia **mfuatano wa fremu za steki ulioongezewa hesabu**: kila fremu hutambua kipengele kinachoitwa pamoja na idadi ya miito yake ndani ya kiitaaji chake, na kipengele cha mwisho hutambua agizo la ufikiaji wa kumbukumbu. Rekodi za kuingia/kutoka kwa vitendaji za SanitizerCoverage huruhusu nafasi ya mtumiaji kujenga upya kitambulisho hiki kinachobadilika, ambacho hubaki thabiti anwani zinapobadilika na kukiwa na kelele isiyohusiana ya mtiririko wa udhibiti.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="convert-candidate-pairs-into-forced-schedules"></span>Badilisha jozi za watahiniwa kuwa ratiba za lazima

IOCTL ya `KCOV_SET_DI` iliyorekebishwa huhusisha kitambulishi cha ufikiaji kilichoongezewa hesabu na kitendo cha bendera inayoshirikiwa.<sup>[[17]](#references)</sup>

| Kitendo | Semantiki |
| --- | --- |
| `DI_STACK_WAKE_PRE` | Weka bendera *N* mara moja kabla ya ufikiaji uliochaguliwa. |
| `DI_STACK_WAIT` | Kabla ya ufikiaji uliochaguliwa, subiri kwa mzunguko hadi bendera *N* iwekwe au muda uliowekwa uishe. |
| `DI_STACK_WAKE_POST` | Weka bendera *N* mara moja baada ya ufikiaji uliochaguliwa. |

Kwa kizuizi cha sehemu cha **A-happens-before-B** , ambatisha `DI_STACK_WAKE_POST` kwa A na `DI_STACK_WAIT` kwa B ukitumia bendera ileile. Kwa ratiba ya miktadha miwili iliyobainishwa kikamilifu, anzisha B ikiwa imezuiwa, kisha fanya A iimarishe B na isubiri katika sehemu ya kwanza ya uhamisho; B hufanya operesheni iliyo kinyume katika uhamisho unaofuata. Njia ya pili hutenda kama ubadilishaji wa miktadha unaoamuliwa kwa uhakika, na ndiyo inayotumiwa na kichunguzi otomatiki cha A-B-A.<sup>[[17]](#references)</sup>

Jaribio dogo la awali ni kukusanya kesi ya majaribio yenye vihooki vinne (`test_setup`, vitendaji viwili vya nyuzi, na `test_end`) kama maktaba inayoshirikiwa, kukusanya ufuatiliaji usio na vizuizi, kisha kuorodhesha wagombea wa A-B-A au kuongeza vizuizi vya mikono kuzunguka ufikiaji unaotiliwa shaka.<sup>[[18]](#references)</sup>

```bash
cc -shared -fPIC -o testcase.so testcase.c
./kcov-autorace ./testcase.so
# or interactively:
./kcov-terminal ./testcase.so
```

Changanua muda kuisha kando na upangaji upya uliofaulu: mpangilio ulioombwa huenda usiwezekane kwa sababu kufuli au utegemezi wa uanzishaji/uchapishaji huzuia muktadha wa pili kufikia sehemu yake ya udungaji. Pia zingatia maeneo ambayo KASAN haiwezi kuchunguza: ufikiaji wa moja kwa moja wa steki kwa kawaida hauwekewi vihooki isipokuwa huenda ukavuka mipaka, vigeu vya kimataifa huachwa nje kwa uboreshaji chaguomsingi, na vikompaila vya sasa haviwezi kutoa vihooki vya ASAN na TSAN kwa wakati mmoja. Hatimaye, mfano wa awali hupoteza bafa yake ya KCOV mgeni anapopatwa na panic, kwa hivyo hifadhi dashibodi/hakikishi huru ya hitilafu.<sup>[[17]](#references)</sup>

Kwa fuzzing ya wakati mmoja inayoongozwa na ufuatiliaji wa siku zijazo, hifadhi muhtasari wa ufikiaji wa kumbukumbu kwa kila ingizo au kila mwito wa mfumo, oanisha operesheni ambazo zingeunda sehemu za mawasiliano kati ya miktadha, kisha chunguza michanganyiko hiyo pekee. Picha za VM huimarisha hali ya kimataifa na anwani; bila picha hizo, metadata ya mahali pa mgao inaweza kutoa ufupisho wa vitu katika utekelezaji tofauti. Hili ni pendekezo la upanuzi, si kipengele cha zana za sasa za MAccConc za userspace.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="harness-introspection-find-shallow-fuzzers-early"></span>Ukaguzi wa Ndani wa Harness: Tambua Fuzzers za Kijuujuu Mapema

Kampeni inapokwama, tatizo mara nyingi si kibadilishaji bali ni **harness**. Tumia **ukaguzi wa ufikikaji/ufunikaji** ili kupata vitendaji vinavyofikika kitakwimu kutoka kwenye lengo lako la fuzzing lakini ambavyo havifunikwi mara nyingi au havifunikwi kabisa wakati wa utekelezaji. Vitendaji hivyo kwa kawaida huashiria mojawapo ya matatizo matatu.<sup>[[12]](#references)</sup>

- Harness huingia kwenye lengo ikiwa imechelewa sana au mapema sana.
- Korpasi ya mbegu haina familia nzima ya vipengele.
- Lengo kwa kweli linahitaji **harness ya pili** badala ya harness moja kubwa ya “kufanya kila kitu”.

Ikiwa unatumia mitiririko ya kazi ya mtindo wa OSS-Fuzz / ClusterFuzz, Fuzz Introspector inaweza kulinganisha ufikikaji tuli na ufunikaji wa wakati wa utekelezaji na kutoa ripoti kutokana na utekelezaji wenye muda maalum au korpasi ya umma.<sup>[[12]](#references)</sup>

```bash
python3 infra/helper.py introspector libdwarf --seconds=30
python3 infra/helper.py introspector libdwarf --public-corpora
```

Tumia ripoti kuamua kama uongeze harness mpya kwa njia ya parser ambayo haijajaribiwa, upanue mkusanyiko wa data kwa kipengele maalum, au ugawanye harness moja kubwa katika sehemu ndogo za kuanzia.

## <span class="translation-source-anchor" id="graph-first-fuzz-target-selection-and-mutation-triage"></span>Uteuzi wa Malengo ya Fuzzing kwa Kutanguliza Grafu na Upangaji wa Mabadiliko

Ikiwa tayari una **matokeo ya uchanganuzi tuli**, **mabadiliko yaliyosalia baada ya majaribio**, na **ripoti za ufunikaji**, usiyapange kama orodha zinazojitegemea. Kwanza unda **grafu ya miito** , fafanua nodi kwa **utata wa cyclomatic**, **ufikikaji kutoka sehemu za kuanzia/ingizo lisiloaminika**, na matokeo yoyote ya nje, kisha uliza maswali kuhusu grafu.<sup>[[5]](#references)[[6]](#references)</sup>

- Ni vitendaji vipi vyenye utata mkubwa vinafikika kutoka kwenye ingizo lisiloaminika?
- Ni mabadiliko gani yaliyosalia yaliyo kwenye njia kutoka kwa vichanganuzi/vishughulikiaji hadi kwenye msimbo muhimu kwa usalama?
- Ni vitendaji vipi vilivyo vizingiti muhimu vya usanifu, vyenye **wigo mkubwa wa athari** usio wa kawaida?

Kwa kawaida, njia hii hubainisha malengo bora zaidi ya fuzzing kuliko kuangalia "ufunikaji wa chini zaidi" pekee. Kichanganuzi/kisimbuaji chenye **utata mkubwa** na **ufikikaji wa nje uliothibitishwa** ni chaguo bora zaidi la kuwekewa harness kuliko kisaidizi cha ndani kilichojitenga chenye ufunikaji hafifu lakini kisicho na njia inayodhibitiwa na mshambulizi.

### <span class="translation-source-anchor" id="practical-triage-workflow"></span>Mtiririko wa vitendo wa upangaji

1. Unda **grafu ya msimbo** kutoka kwenye msingi wa msimbo na utoe vipimo vya utata/tawi kwa kila kitendaji.
2. Orodhesha **sehemu za kuanzia** zinazopokea ingizo linalodhibitiwa na mshambulizi: vishughulikiaji vya maombi, visimbuaji, waagizaji, vichanganuzi vya itifaki, visomaji vya CLI/faili.
3. Tekeleza **maswali ya njia** kutoka sehemu hizo za kuanzia hadi kwenye vitendaji vinavyoweza kuwa malengo ili kutofautisha sehemu ya mashambulizi inayofikika na msimbo usiotumika/wa ndani pekee.
4. Zipe kipaumbele nodi zinazochanganya:
   - **utata mkubwa wa cyclomatic**
   - **ufikikaji uliothibitishwa kutoka kwenye ingizo lisiloaminika**
   - **wigo mkubwa wa athari** au vitegemezi vingi vya chini yake
   - ushahidi wa kuunga mkono kama vile matokeo ya **SARIF** , dokezo za ukaguzi, au mabadiliko yaliyosalia
5. Andika harness maalum kwa nodi zilizo na alama za juu zaidi kwanza, hasa **vichanganuzi/visimbuaji** kama vile visimbuaji vya hex/Base64/IP/ujumbe.

### <span class="translation-source-anchor" id="mutation-survivors-equivalent-vs-actionable"></span>Mabadiliko yaliyosalia: sawa au yanayoweza kuchukuliwa hatua

Majaribio ya mabadiliko mara nyingi hutoa orodha yenye kelele ya mabadiliko yaliyosalia. Kabla ya kuchukulia kila mabadiliko lililosalia kuwa pengo la usalama, tumia grafu kuuliza:

- Je, kitendaji kilichobadilishwa kinafikika kutoka kwenye sehemu ya kuanzia inayodhibitiwa na mshambulizi?
- Je, njia zote za miito zinawekewa mipaka na kanuni zisizobadilika zilizo thabiti zaidi kuliko ukaguzi uliobadilishwa?
- Je, nodi iko kwenye msimbo usiotumika, mantiki ya uumbizaji pekee, au njia ya hesabu/kichanganuzi yenye athari kubwa?

Mabadiliko yaliyosalia ambayo bado hayafikiki au yamewekewa mipaka kimuundo mara nyingi ni **mabadiliko sawia**. Survivors wanaobaki **wanaoweza kufikiwa** na kugusa **masharti ya mipaka**, **njia za kufurika/kubeba**, au **hesabu/uchanganuzi muhimu kwa usalama** wanapaswa kuendelezwa kuwa:

- harnessi mpya za fuzzing
- majaribio ya moja kwa moja ya sifa/invarianti
- vekta lengwa za hali za kingo

### <span class="translation-source-anchor" id="correlate-external-findings-onto-the-graph"></span>Linganisha matokeo ya uchanganuzi wa nje na grafu

Ikiwa mfumo wako wa SAST unasafirisha **SARIF**, weka matokeo kwenye nodi za grafu kwa kutumia **faili + masafa ya mistari** na utumie grafu kupanua tathmini ya athari.<sup>[[6]](#references)</sup>

- kokotoa **wigo wa athari** wa chaguo za kukokotoa zilizoripotiwa
- angalia kama matokeo yako kwenye njia yoyote kutoka kwa sehemu ya kuingilia
- panga matokeo ya karibu katika makundi yanayoishia kwenye sehemu ileile ya kizuizi

Hii ni muhimu unapoamua kama utatumia muda wa fuzzing kwenye chaguo mahususi la kukokotoa: nodi ambayo **inaweza kufikiwa**, **changamano**, na tayari ina **matokeo ya SAST** mara nyingi huwa shabaha bora kuliko nodi changamano tu isiyo na njia ya mshambuliaji.

Mfano wa mtiririko wa kazi kwa kutumia Trailmark.<sup>[[6]](#references)</sup>

```bash
uv pip install trailmark
trailmark analyze --complexity 10 path/to/project
```

```python
from trailmark.query.api import QueryEngine

engine = QueryEngine.from_directory("path/to/project", language="c")
engine.preanalysis()
engine.complexity_hotspots(10)
engine.paths_between("handle_request", "parse_ipv6")
```

Mbinu muhimu ni makutano haya: **utata x ufichuaji x athari**. Tumia grafu kuchagua shabaha za fuzzing zenye thamani kubwa zaidi ya usalama inayotarajiwa, kisha tumia manusura wa mabadiliko kuamua ni mipaka na invarianti zipi ambazo harnessi yako inapaswa kusisitiza.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="differential-fuzzing-of-cryptographic-key-encodings"></span>Fuzzing tofauti ya usimbaji wa funguo za kriptografia

Anza na funguo halali zilizoserialishwa au vekta za kawaida za majaribio. Badilisha sehemu zilizosimbwa bila kuharibu urefu na muundo unaohitajika ili kufikia njia za uingizaji na utendakazi, kisha tuma baiti zilezile kwa utekelezaji huru. Linganisha kukubaliwa na hitilafu. Saini na maandishi yaliyosimbwa kwa njia fiche yaliyobahatishwa yanahitaji oracle za usahihi, si ulinganisho wa baiti kwa baiti: thibitisha saini au linganisha siri za pamoja kutoka kwa mzunguko wa usimbaji/ufumbuzi wa usimbaji. Vekta za majaribio huweka bayana utiifu kwa hali zinazojulikana; mabadiliko tofauti huchunguza usimbaji mbovu ulio nje ya hali hizo.<sup>[[23]](#references)[[26]](#references)</sup>

Kwa miundo hii ya funguo, tumia oracle mahususi kwa kila muundo:<sup>[[24]](#references)[[25]](#references)[[26]](#references)</sup>

- **Funguo za kusaini zilizopanuliwa za ML-DSA:** badilisha koefishienti zilizofungashwa za `s1` au `s2` ziwe nje ya `[-η, η]` huku ukihakikisha ufunguo bado unaweza kuchanganuliwa. Angalia kama uingizaji au usaini unaukataa, na kama saini yoyote inayotokana nayo inaweza kuthibitishwa. Tofauti za kukubaliwa pekee si ukiukaji wa viwango, kwa sababu FIPS 204 hailazimishi ukaguzi wa ziada wa funguo za faragha. Tazama [utaratibu wa uvujaji wa masharti](../crypto/public-key/#malformed-ml-dsa-signing-keys-and-rejection-sampling-leakage).
- **Jozi za funguo za ML-KEM:** tenga ukaguzi unaohitajika wa ufunguo wa usimbaji na ingizo la ufumbuzi wa usimbaji na ukaguzi wa hiari wa uthabiti wa jozi (PCT) kwenye jozi iliyoingizwa. Fanya usimbaji kwa kutumia ufunguo wake wa umma, fumbua usimbaji kwa kutumia ufunguo wake wa faragha, kisha linganisha siri za pamoja; kutolingana kunaweza kuvuruga mawasiliano yaliyosimbwa hata kama funguo za kila moja zinapita ukaguzi wa ingizo. Angalia kama API inathibitisha ingizo ndani ya utendakazi au kupitia mwito tofauti; libcrux hutoa `validate_public_key(pk)` na `validate_private_key(sk, ct)`, ambazo hazichukui nafasi ya PCT.
- **XMSS/XMSSMT funguo ghafi:** jaribu mizunguko ya kusimba na kusimbua **funguo za kusaini na kuthibitisha** zilizosanifishwa katika seti mbalimbali za vigezo, si utendakazi wa funguo zilizo kwenye kumbukumbu pekee. XMSS na XMSSMT zina nafasi tofauti za OID za baiti nne, kwa hiyo kichanganuzi kinachotumia OID pekee na kujaribu XMSS kwanza kinaweza kutambua kimakosa ufunguo wa XMSSMT wenye OID inayogongana na kukataa uingizaji. Kichanganuzi cha RustCrypto kilichoripotiwa kinaonyesha hitilafu ya ushirikiano/upatikanaji, si kughushi sahihi ya kidijitali.

## <span class="translation-source-anchor" id="go-fuzzing-with-gosentry-stronger-engine-typed-inputs-and-differential-checks"></span>Uwekaji wa fuzzing kwenye Go kwa kutumia gosentry: injini imara zaidi, ingizo zenye aina maalum na ukaguzi tofauti

Ikiwa lengwa la Go tayari lina harness asilia ya `testing.F`, njia ya vitendo ya kuliboresha ni kuendesha harness hiyo hiyo kwa kutumia [gosentry](https://github.com/trailofbits/gosentry), toolchain ya Go iliyoforkiwa inayohifadhi `go test -fuzz` lakini kubadilisha backend kuwa **LibAFL**.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --focus-on-new-code=false --catch-races=true --catch-leaks=true
```

Hii inafaa wakati fuzzer asilia ya Go inakwama kwenye **ulinganishaji mgumu**, **ingizo zenye aina maalum**, au **miundo inayotegemea sana vichanganuzi**. Mbinu hiyo hubaki ileile:

- Endelea kutumia `f.Add(...)` kwa mbegu na `f.Fuzz(...)` kwa callback.
- Tumia tena harness ileile, lakini iendeshe kwa kutumia faili ya jozi ya `go` ya gosentry badala ya toolchain ya kawaida.
- Chukulia kampeni inayotokana nayo kama uendeshaji wa kawaida unaoongozwa na ufunikaji wa msimbo, lakini ikiwa na upangaji/mabadiliko ya LibAFL na vitambua hitilafu vya ziada.

### <span class="translation-source-anchor" id="turn-silent-failures-into-fuzz-findings"></span>Geuza hitilafu zisizoonekana kuwa matokeo ya fuzzing

Tatizo linalojirudia katika tathmini za Go ni kwamba tabia hatari mara nyingi **haisababishi** hitilafu ya programu kwa chaguomsingi. Kwa kutumia gosentry, unaweza kubadilisha aina kadhaa za hali “mbaya lakini zisizoonekana” ziwe matokeo ya fuzzing.<sup>[[7]](#references)[[8]](#references)</sup>

- `--panic-on=pkg.Func,...` ili kufanya njia mahususi za kuweka kumbukumbu/hitilafu zifanye kazi kama hitilafu za programu (ni muhimu kwa njia za msimbo za aina ya `log.Fatal`, ambazo vinginevyo huandika tu kumbukumbu na kuendelea).
- `--catch-races=true` ili kuendesha tena vipengee vipya vilivyogunduliwa kwenye foleni kwa kutumia kitambua mashindano cha Go.
- `--catch-leaks=true` ili kuendesha tena vipengee vipya vya foleni kwa kutumia `goleak` na kusitisha panapokuwa na uvujaji wa goroutine.
- Ushughulikiaji wa kukwama wa LibAFL ili **mizunguko isiyo na kikomo / ingizo za polepole sana** zihifadhiwe kama matokeo ya fuzzing badala ya kutoweka kama kuisha kwa muda.
- Ukaguzi wa kufurika kwa hesabu uliojengewa ndani na kuwashwa kwa chaguomsingi, pamoja na ukaguzi wa hiari wa kukatwa kwa thamani kupitia uwekaji ala wa aina ya go-panikint.

Hili ni muhimu hasa kwa malengo ambayo athari ya kiusalama ni **hitilafu ya kichanganuzi isiyosababisha panic**, **hitilafu ya ulinganifu wa michakato**, au **kukwama kunakosababisha DoS pekee** , badala ya kuharibika kwa kumbukumbu.

### <span class="translation-source-anchor" id="struct-aware-fuzzing-for-typed-go-apis"></span>Fuzzing inayotambua muundo kwa API za Go zenye aina maalum

Fuzzing asilia ya Go hulenga zaidi thamani za msingi kama vile `[]byte`, `string` na nambari. Ikiwa msimbo unaojaribiwa hutumia vipengee vyenye aina maalum, gosentry inaweza kufuzz moja kwa moja **thamani changamano** (struct, slice, array na pointer) huku ikiendelea kubadilisha baiti za msingi.<sup>[[7]](#references)[[8]](#references)</sup>

```go
type Input struct {
    Data []byte
    S    string
    N    int
}

func FuzzStructInput(f *testing.F) {
    f.Add(Input{Data: []byte("hello"), S: "world", N: 42})
    f.Fuzz(func(t *testing.T, in Input) {
        Process(in)
    })
}
```

Tumia njia hii pale ambapo kutengeneza muundo bandia wa waya kwa ajili ya fuzzing pekee kungezuia kugundua hitilafu za mantiki kwa kuzificha nyuma ya msimbo wa uchanganuzi uliopo kwenye harness pekee. Kwa kampeni za ulinganishaji tofauti au zinazotegemea sarufi, weka ingizo la harness kuwa `[]byte` au `string` moja na uchanganue ndani ya callback badala yake.

### <span class="translation-source-anchor" id="grammar-based-fuzzing-for-parsers-and-protocol-inputs"></span>Fuzzing inayotegemea sarufi kwa vichanganuzi na ingizo za itifaki

Kwa vichanganuzi, miundo ya data na lugha za ingizo, gosentry inaweza kuendesha **fuzzing ya sarufi ya Nautilus** juu ya LibAFL. Sarufi ni safu ya JSON yenye kanuni za uzalishaji, na kwa kawaida harness inapaswa kupokea hoja moja ya `[]byte` au `string`.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzGrammarJSON --use-grammar --grammar=./testdata/JSON.json --focus-on-new-code=false
```

Vidokezo kuhusu mbinu:

- Tumia hali ya sarufi wakati mabadiliko ya kiwango cha baiti yanakwama mara nyingi kwenye ukaguzi wa awali wa sintaksia.
- Lenga sarufi kwenye **kikundi kidogo kinachohusiana na usalama** cha lugha/itifaki badala ya kuiga vipimo vyote.
- Tumia thamani kubwa za mipaka kwenye vituo/vitu visivyo vituo ili kupima kwa ukali mipaka ya nambari kamili, urefu na mashine za hali.
- Hali ya sarufi huhakikisha ingizo linafuata sarufi, lakini lengwa bado hupokea **baiti/mifuatano**, kwa hivyo uchanganuzi na ukaguzi wa kisemantiki hubaki ndani ya msimbo unaojaribiwa.

### <span class="translation-source-anchor" id="differential-fuzzing-compare-implementations-not-just-crashes"></span>Uchanganuzi wa tofauti kwa fuzzing: linganisha utekelezaji, si kuanguka pekee

Mbinu madhubuti kwa mifumo ikolojia ya Go ni **uchanganuzi wa tofauti kwa fuzzing unaotegemea sarufi**: tengeneza ingizo halali lenye muundo na ulilishe kwa vichanganuzi, wateja au injini za mabadiliko ya hali mbili.<sup>[[7]](#references)[[8]](#references)</sup>

```go
f.Fuzz(func(t *testing.T, data []byte) {
    gotA, errA := ParseA(data)
    gotB, errB := ParseB(data)
    if (errA == nil) != (errB == nil) {
        t.Fatalf("parser disagreement: A=%v B=%v", errA, errB)
    }
    _ = gotA
    _ = gotB
})
```

Chukulia yafuatayo kuwa matokeo:

- utekelezaji mmoja hupata hitilafu ya panic huku mwingine ukilikataa ingizo kwa usafi
- kutolingana kwa ingizo kukubaliwa/kukataliwa
- miti tofauti ya uchanganuzi au vitu vilivyofumbuliwa
- mabadiliko ya hali, nonces, salio au mizizi ya hali yanayotofautiana

Hii ni njia ya vitendo ya kupata **kutolingana kwa makubaliano**, **utata wa kichanganuzi** na **mkengeuko kati ya vipimo na utekelezaji** ambao uchanganuzi wa kuanguka pekee mara nyingi hukosa.

{{#ref}}
proof-assistant-formal-verification-security.md
{{#endref}}

### <span class="translation-source-anchor" id="reuse-the-campaign-corpus-for-coverage-reporting"></span>Tumia tena korpasi ya kampeni kwa ajili ya kuripoti ufunikaji

Baada ya kampeni, rudia korpasi ya foleni iliyohifadhiwa ili kutengeneza ripoti ya ufunikaji wa Go bila kuhamisha korpasi tofauti wewe mwenyewe.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --generate-coverage .
```

Tekeleza amri kutoka kwenye **kifurushi kilekile** na kwa **lengwa lilelile la `-fuzz`** ili gosentry itafute hali sahihi ya kampeni iliyohifadhiwa kwenye akiba.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Uchanganuzi wa fuzzing wa sarufi unaobadilishwa](https://projectzero.google/2026/03/mutational-grammar-fuzzing.html)
- [2] [Jackalope](https://github.com/googleprojectzero/Jackalope)
- [3] [Uchanganuzi wa AFL++ kwa Kina](https://aflplus.plus/docs/fuzzing_in_depth/)
- [4] [AFLNet Miaka Mitano Baadaye: Kuhusu Uchanganuzi wa Itifaki kwa Mwongozo wa Ufunikaji](https://arxiv.org/abs/2412.20324)
- [5] [Trailmark hubadilisha msimbo kuwa grafu](https://blog.trailofbits.com/2026/04/23/trailmark-turns-code-into-graphs/)
- [6] [trailofbits/trailmark](https://github.com/trailofbits/trailmark)
- [7] [Go ilikosa nusu ya zana za fuzzing. Tuliforiki mnyororo wa zana ili kurekebisha hili.](https://blog.trailofbits.com/2026/05/12/go-fuzzing-was-missing-half-the-toolkit.-we-forked-the-toolchain-to-fix-it./)
- [8] [trailofbits/gosentry](https://github.com/trailofbits/gosentry)
- [9] [SNPSFuzzer: Kichanganuzi cha Greybox cha Haraka kwa Itifaki za Mtandao zenye Hali kwa Kutumia Picha za Hali](https://arxiv.org/abs/2202.03643)
- [10] [Hakuna Sarufi, Hakuna Tatizo: Kuelekea Kuchanganua Kernel ya Linux bila Maelezo ya Simu za Mfumo](https://seclab.bu.edu/papers/FuzzNG-ndss2023.pdf)
- [11] [Snappy: Utafutaji Hitilafu kwa Ufanisi kwa kutumia Picha za Hali Zinazobadilika na Kurekebishika](https://project-theseus.nl/publication/2022/snappy/)
- [12] [Fuzz Introspector](https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/)
- [13] [Uwekaji ala wa AFL++ LLVM: ufunikaji wa njia na mpigaji](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.llvm.md)
- [14] [Utafutaji Hitilafu wa Muktadha wa Kutabiri](https://www.ndss-symposium.org/ndss-paper/predictive-context-sensitive-fuzzing/)
- [15] [Blogu ya Usalama wa Kukera ya Android - Utafutaji Hitilafu wa Binder](https://androidoffsec.withgoogle.com/posts/binder-fuzzing/)
- [16] [Kichunguzi hitilafu cha LKL Android Binder - nyaraka za ujenzi na mbegu za urejeshaji wa hitilafu](https://github.com/lkl/linux/blob/master/tools/lkl/fuzzers/binder/README.md)
- [17] [MAccConc: Kuchunguza Hali za Mbio katika Kiini cha Linux kwa Miingiliano Inayodhibitiwa ya Ufikiaji wa Kumbukumbu](https://projectzero.google/2026/09/maccconc-race-condition.html)
- [18] [googleprojectzero/MAccConc](https://github.com/googleprojectzero/MAccConc)
- [19] [KCOV: ufunikaji wa msimbo kwa ajili ya utafutaji hitilafu](https://docs.kernel.org/dev-tools/kcov.html)
- [20] [Sintaksia ya Jina la Faili Lililopanuliwa ya CFITSIO](https://heasarc.gsfc.nasa.gov/docs/software/fitsio/filters.html)
- [21] [Taarifa ya Ushauri ya Doyensec: CFITSIO Q4 2025](https://www.doyensec.com/resources/Doyensec_Advisory_CFITSIO_Q42025.pdf)
- [22] [Utafutaji Hitilafu wa Sintaksia ya Jina la Faili Lililopanuliwa ya CFITSIO: Udhaifu 16 wa Usalama wa Kumbukumbu na Uchujaji wa Usaidizi wa Codex](https://blog.doyensec.com/2026/04/20/cfitsio-fuzzing.html)
- [23] [Utafutaji hitilafu tofauti kwa kriptografia](https://blog.quarkslab.com/differential-fuzzing-for-cryptography.html)
- [24] [NIST FIPS 203: Kiwango cha Utaratibu wa Kufungasha Ufunguo Unaotegemea Moduli-Latisi](https://doi.org/10.6028/NIST.FIPS.203)
- [25] [Hitilafu ya uchanganuzi wa OID ya XMSSMT - suala #1442 la RustCrypto](https://github.com/RustCrypto/signatures/issues/1442)
- [26] [Hali ya Utekelezaji wa Kriptografia ya Baada ya Kvantamu](http://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html)
- [27] [Kufikia CVE-2026-9539 kwa kutumia Snapshot](http://blog.quarkslab.com/snapshotting-our-way-to-cve-2026-9539.html)
- [28] [Quarkslab picha_za_hali_za_slirp](https://github.com/quarkslab/slirp_snapshots_stateful)
- [29] [Project Zero - Vichunguzi hitilafu dhidi ya AI: Kulinganisha Fuzzilli na BigSleep kwenye Injini za JavaScript](https://projectzero.google/2026/10/fuzzing-v-AI.html)

{{#include ../banners/hacktricks-training.md}}
