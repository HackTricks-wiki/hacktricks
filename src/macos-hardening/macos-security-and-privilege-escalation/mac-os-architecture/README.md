# <span class="translation-source-anchor" id="macos-kernel-na-system-extensions"></span><span class="translation-source-anchor" id="macos-kernel--system-extensions"></span>Kernel na viendelezi vya mfumo wa macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xnu-kernel"></span>Kernel ya XNU

**XNU ndiyo kernel ya macOS**. Jina linatokana na “X is Not Unix”. Ni kernel mseto inayounganisha Mach, vipengele vya BSD na mfumo wa viendeshi wa I/O Kit ulioandikwa kwa C++. Apple huchapisha mti wa msimbo chanzo wa XNU, ukiwemo mifumo midogo ya `osfmk`, `bsd` na `iokit`. <sup>[[1]](#references)</sup><sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>

Kwa mtafiti wa usalama au msanidi programu wa Unix, **macOS** inaweza kuonekana **sawa kwa kiasi kikubwa** na mfumo wa **FreeBSD** wenye kiolesura kizuri cha michoro na programu nyingi maalumu. Programu nyingi zilizotengenezwa kwa ajili ya BSD zinaweza kujengwa na kuendeshwa kwenye macOS bila kubadilishwa, kwa kuwa macOS ina zana za mstari wa amri ambazo watumiaji wa Unix wamezoea. Hata hivyo, kwa kuwa XNU inajumuisha Mach, macOS inatofautiana kwa njia muhimu na mifumo ya jadi inayofanana na Unix. Tofauti hizo zinaweza kuleta matatizo au kutoa manufaa ya kipekee.

Matoleo ya XNU yenye msimbo wazi yanapatikana katika hazina rasmi ya usambazaji ya Apple. <sup>[[1]](#references)</sup>

### Mach

Mach ni **microkernel** iliyoundwa ili **ipatane na UNIX**. Mojawapo ya kanuni zake kuu za usanifu ilikuwa **kupunguza** kiasi cha **msimbo** unaoendeshwa katika nafasi ya **kernel** na kuruhusu kazi za kawaida za kernel, kama mifumo ya faili, mitandao na I/O, **ziendeshwe kama kazi katika nafasi ya mtumiaji**.

Katika XNU, Mach **hushughulikia shughuli nyingi muhimu za kiwango cha chini** ambazo kwa kawaida hufanywa na kernel, kama kupanga matumizi ya prosesa, kuendesha kazi nyingi na kudhibiti kumbukumbu pepe.

### BSD

**Kernel** ya XNU pia **inajumuisha** kiasi kikubwa cha msimbo kutoka mradi wa **FreeBSD**. Msimbo huu **huendeshwa pamoja na Mach kama sehemu ya kernel** katika nafasi ileile ya anwani. Msimbo wa FreeBSD ndani ya XNU unaweza kutofautiana sana na wa awali kwa sababu ulirekebishwa ili ufanye kazi na Mach. FreeBSD huchangia kazi nyingi za kernel:

- Usimamizi wa michakato
- Ushughulikiaji wa ishara
- Mbinu za msingi za usalama, ikiwemo usimamizi wa watumiaji na vikundi
- Miundombinu ya miito ya mfumo
- Rafu ya TCP/IP na soketi
- Firewall na uchujaji wa pakiti

Ni vigumu kuelewa mawasiliano kati ya BSD na Mach kwa sababu zinatumia miundo tofauti. BSD hutumia michakato kama vitengo vya msingi vya utekelezaji, ilhali Mach hutegemea nyuzi za utekelezaji. XNU huunganisha miundo hiyo kwa **kuhusisha kila mchakato wa BSD na task ya Mach** ambayo ina uzi mmoja tu wa Mach. Mwito wa mfumo wa BSD wa fork() unapotumiwa, msimbo wa BSD ndani ya kernel huita vitendaji vya Mach ili kuunda task na muundo wa uzi.

Pia, **Mach na BSD hutumia miundo tofauti ya usalama**. Muundo wa Mach unategemea haki za milango, ilhali ule wa BSD huzingatia vitambulisho vya mchakato na umiliki wake. Tofauti kwenye mpaka wa miundo hiyo zimesababisha fursa za kuinua ruhusa ndani ya mfumo. Nafasi ya mtumiaji huwasiliana na tabaka hizo kupitia trap za Mach na miito ya mfumo ya BSD. Vipengele hivyo vinaunda usanifu mseto wa kernel ya macOS.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="io-kit---drivers"></span>I/O Kit na viendeshi

I/O Kit ni mfumo wa XNU wenye msimbo wazi na unaoelekezwa kwa objekti kwa ajili ya viendeshi vya vifaa. Kwa kawaida, viendelezi vya kernel viliutumia kupakia msimbo wa kiendeshi wa moduli moja kwa moja kwenye kernel wakati mfumo unaendeshwa. Katika macOS za kisasa, viendeshi vinavyotumika vinazidi kuhamishiwa kwenye viendelezi vya DriverKit katika nafasi ya mtumiaji. I/O Kit pia hutoa violesura vya wateja wa nafasi ya mtumiaji ambavyo michakato hutumia kuwasiliana na viendeshi. Ukurasa maalumu unaeleza rejesta, mfumo wa kulinganisha, wateja wa nafasi ya mtumiaji na maeneo yanayoweza kushambuliwa.<sup>[[1]](#references)</sup><sup>[[3]](#references)</sup>


{{#ref}}
macos-iokit.md
{{#endref}}

### <span class="translation-source-anchor" id="coprocessors-in-macos-architecture"></span><span class="translation-source-anchor" id="coprocessors-and-dedicated-security-hardware"></span>Prosesa saidizi na maunzi maalumu ya usalama

Mac zenye Apple silicon au chipu ya T2 zina **Secure Enclave** yenye ROM yake ya kuwasha na injini yake ya AES. Inasaidia kutengeneza na kuhifadhi funguo kwa usalama, kuchakata biometriki na kusimamia mpangilio wa funguo unaotumiwa kulinda data. Mifumo ya Apple pia hutumia prosesa nyingine saidizi ili kuhamisha kazi zinazohitaji muda mfupi wa mwitikio kutoka kwenye core kuu za CPU na kutenga kazi muhimu za usalama. Majukumu na violesura hutofautiana kwa modeli na toleo la mfumo wa uendeshaji. Thibitisha maelezo ya kiwango cha chini ya firmware na njia za ujumbe kwenye kifaa husika. <sup>[[2]](#references)</sup>

Wakati wa ukaguzi wa usalama, zingatia kuwa maeneo yanayoweza kushambuliwa katika macOS yanaenda zaidi ya michakato ya kawaida ya mtumiaji na kernel ya XNU. Viendeshi, vichanganuzi vya firmware, violesura vya kumbukumbu ya pamoja na wateja wa I/O Kit au DriverKit katika nafasi ya mtumiaji vinaweza kudhibiti ufikiaji wa maunzi maalumu. Thibitisha kipengele, kizazi cha maunzi na mpaka wa uaminifu kabla ya kutathmini athari za matumizi ya udhaifu.

Jedwali linakusanya mambo ya kiwango cha chini ya kukagua, ambayo hutegemea modeli ya Mac. Apple inaeleza Secure Enclave na mpaka wake wa usalama wa maunzi. Asahi Linux na `m1n1` hutoa marejeleo ya uhandisi wa kurudisha nyuma kuhusu vifaa vya Apple silicon na mawasiliano na prosesa zake saidizi. <sup>[[2]](#references)</sup><sup>[[7]](#references)</sup><sup>[[8]](#references)</sup>

| Kipengele | Usanifu na maeneo yanayoweza kushambuliwa ya kuthibitisha kwenye kifaa | Athari zinazoweza kutokea usalama ukivunjwa |
| --- | --- | --- |
| **Secure Enclave Processor (SEP)** | Prosesa maalumu ya ARM yenye microkernel, ROM ya kuwasha na mnyororo wake wa kuwasha kwa usalama. Kwa kawaida huelezwa kuwa inafanya kazi katika mazingira salama yaliyotengwa. Viwango maalumu vya exception hutegemea SoC. Kagua masasisho ya firmware ya SEP, viendeshi vya macOS vinavyowasiliana kupitia njia za ujumbe na wapatanishi wa nafasi ya mtumiaji kama `seputil` na `securityd`. | Kufichuka kwa nyenzo za funguo za muda mrefu, kupitwa kwa sera ya biometriki au kudhoofika kwa ulinzi wa FileVault na Apple Pay. |
| **System Management Controller (SMC)** | Firmware ya umiliki binafsi kwenye kidhibiti kilicho nje ya muundo wa kawaida wa viwango vya exception vya ARM wa prosesa ya programu. macOS hufikia huduma zake kupitia viendeshi vya jukwaa na I/O Kit. Kagua ingizo la umeme la USB-C, usimamizi wa feni na betri, violesura vya vitambuzi na njia za kusasisha firmware. | Kupitwa kwa mipaka ya joto, kubadilishwa kwa nguvu za umeme, data bandia za vitambuzi, kunyimwa huduma au kupata ufikiaji wa kudumu katika firmware au NVRAM. |
| **Chipu za usalama za T1/T2** | SoC tofauti za Apple zinazoendesha bridgeOS na zenye mazingira yao ya utekelezaji ya ARM na mfumo wao wa kuwasha kwa usalama. Huwasiliana na macOS kupitia chaneli za vifaa zinazoelezwa kwa kawaida kuwa sawa na PCIe au USB, kwa usaidizi wa viendeshi vya I/O Kit. Kagua njia za DFU na urejeshaji, IPC inayohusiana na `tccd`, njia za uchakataji wa media zinazopitia daraja na huduma za ingizo. | Kudhoofika kwa kuwasha kwa usalama, kufichuka kwa funguo za SSD, matumizi mabaya ya vidhibiti vya ufikiaji wa kamera au maikrofoni, au kuiga ingizo la HID. |
| **Display Coprocessor (DCP)** | Uchambuzi wa uhandisi wa kurudisha nyuma unaeleza firmware ya onyesho inayoendeshwa katika mazingira yaliyotengwa yenye bafa za maelezo ya pamoja, violesura vya huduma vya DCP na ulinzi wa DART IOMMU. Tafuta violesura vinavyohusiana na `DCPAVService` na vichanganuzi vya picha za firmware. Thibitisha SoC kabla ya kudhani kiwango fulani cha exception. | Kuingiza fremu zilizochaguliwa, kufichua bafa ya fremu au kunyima huduma katika uchakataji wa onyesho. |
| **Apple Neural Engine (ANE)** | Kundi maalumu la uchakataji kwa ajili ya ujifunzaji wa mashine, tofauti na core ya kawaida ya ARM. macOS huilifikia kupitia Core ML, huduma za kukompaili kama `ANECompilerService`, modeli za `.ane` zilizokompailiwa, violesura vya I/O Kit na vipakiaji vya firmware. | Kufichuka kwa modeli au data ya sauti na picha iliyochakatwa, kubadilishwa kwa matokeo ya inference au kuinuliwa kwa ruhusa kupitia hitilafu ya kichanganuzi au kiendeshi. |
| **GPU ya AGX** | Firmware huendeshwa kwenye core maalumu za GPU zenye kipangaji chao cha kazi. Programu katika EL0 huwasilisha amri za Metal na bafa za pamoja kupitia violesura vinavyothibitishwa na kernel, ikiwemo vipengele vya kiendeshi na firmware ya AGX kama `com.apple.AGXFirmware`. | Kufichuka kwa kumbukumbu inayoweza kufikiwa kupitia DMA, kutoka kwenye sandbox kupitia kiendeshi cha GPU au kuvunjwa kwa usalama wa firmware kwa muda mrefu. |
| **Apple Video Encoder na injini za media** | Uchambuzi wa uhandisi wa kurudisha nyuma unaonyesha kuwa firmware ya media iko katika mazingira yaliyotengwa yanayofanana na EL1. Mitiririko ya biti ya kodeki, seti za vigezo, bafa zinazodhibitiwa na mtumiaji, VideoToolbox na familia za viendeshi kama `AppleAVE2` ni maeneo muhimu ya kukagua vichanganuzi. | Kufichuka kwa fremu zisizobanwa, kupitwa kwa DRM au utekelezaji wa msimbo wenye ufikiaji wa injini za DMA. |
| **Image Signal Processor (ISP)** | Firmware salama ya kuchakata picha za kamera inahusishwa na kundi la injini za media, huku viendeshi vya kamera vya macOS vikiendeshwa kwenye prosesa ya programu. Kagua HAL za kamera, maelezo ya fremu ghafi, foleni za usanidi za ISP, violesura vya I/O Kit na masasisho ya firmware. | Kunasa picha ghafi bila kutambuliwa, kupita viashiria vya faragha, kughushi picha au kuvunja usalama wa kiendeshi au firmware. |
| **Vitengo vya matriki vya AMX** | Vitengo hivi vinavyofanana na prosesa saidizi hufikiwa kwa maagizo maalumu ya usanifu yanayoweza kutumiwa na msimbo uliotengenezwa wa mtumiaji au kernel. Kagua jinsi kernel inavyoiga hali ya AMX, inavyobadili muktadha, pamoja na `thread_set_state` na utengenezaji wa msimbo katika nafasi ya mtumiaji. | Kuvuja kwa maudhui ya rejista za matriki kati ya michakato, kutambua mizigo ya kazi au kuinua ruhusa kwa kuharibu usimamizi wa hali ya kernel. |

Prosesa hizi saidizi ni sehemu ya mnyororo wa uaminifu wa jukwaa. Apple inaeleza taratibu tofauti za kuwasha kwa usalama kwa chipu ya T2 na Secure Enclave, uidhinishaji wa masasisho ya programu yaliyosainiwa na Apple na ulinzi wa uadilifu wa firmware ya prosesa saidizi. Vipengele vilivyochunguzwa kwa uhandisi wa kurudisha nyuma vinaweza pia kutumia itifaki za uthibitishaji katika njia za ujumbe au viendeshi. Thibitisha utaratibu wowote unaodaiwa wa changamoto na jibu kwenye maunzi na firmware husika, kwa kuwa utekelezaji unaweza kutofautiana. <sup>[[2]](#references)</sup><sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="ipc---inter-process-communication"></span>IPC na mawasiliano kati ya michakato

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/
{{#endref}}

## <span class="translation-source-anchor" id="macos-kernel-extensions"></span>Viendelezi vya kernel ya macOS

macOS **inaweka vikwazo vikali vya kupakia viendelezi vya kernel** (.kext), kwa sababu msimbo huo huendeshwa kwa ruhusa za juu. Kwa mipangilio ya kawaida, kupakia viendelezi hivyo ni jambo lisilowezekana kwa vitendo vikwazo hivyo vikiendelea kutumika.

Ukurasa ufuatao pia unaeleza jinsi ya kutoa faili za `.kext` ambazo macOS hupakia kwenye **akiba ya kernel**:

{{#ref}}
macos-kernel-extensions.md
{{#endref}}

### <span class="translation-source-anchor" id="macos-system-extensions"></span>Viendelezi vya mfumo wa macOS

macOS hutoa viendelezi vya mfumo na DriverKit ili vipengele vingi vya usalama na mtandao pamoja na viendeshi viendeshwe katika nafasi ya mtumiaji badala ya kernel. Apple inapendekeza mbinu hizo zinapotoa utendaji unaohitajika. <sup>[[3]](#references)</sup>

{{#ref}}
macos-system-extensions.md
{{#endref}}


### <span class="translation-source-anchor" id="rapid-security-response-rsr"></span><span class="translation-source-anchor" id="cryptexes--rsr-rapid-security-response"></span><span class="translation-source-anchor" id="cryptexes-and-rapid-security-responses"></span>Cryptex na majibu ya haraka ya usalama

**Cryptex** (kiendelezi kilichofungwa kwa kriptografia) ni picha ya diski iliyofungwa. Inawezesha Apple kusambaza na kupachika vipengele teule vya mfumo wa uendeshaji kando na volume iliyofungwa ya mfumo. Majibu ya haraka ya usalama (Rapid Security Responses, RSR) yalitumia mbinu hii kusambaza marekebisho muhimu kati ya masasisho kamili kwenye matoleo yanayotumika. Mpangilio wa cryptex, uunganishaji wake na uanzishaji wa mfumo na upatikanaji wa RSR hutegemea toleo. Yathibitishe kwenye mfumo husika kabla ya kutegemea mpangilio wa zamani. <sup>[[4]](#references)</sup><sup>[[9]](#references)</sup>

Maelezo ya utekelezaji yaliyoandikwa kwa mifumo ya uendeshaji ya Apple inayotumia RSR ni pamoja na yafuatayo:

- Mifumo ya programu, maktaba za pamoja na programu zilizostahiki RSR zilihamishwa kwenye picha za diski zilizoboreshwa na kufungwa kwa kriptografia kwenye volume ya Preboot.
- RSR inaweza kurekebisha picha ya msingi ya cryptex bila kufunga tena volume nzima ya mfumo.
- Maudhui ya cryptex huanzishwa baada ya kernel. Mihuri ya mfumo wa faili, vipimo na akiba za uaminifu huwakilishwa kwenye tiketi tofauti ya Image4.
- Wakati mfumo unaendeshwa, maudhui ya cryptex yaliyothibitishwa hupachikwa au kuunganishwa katika nafasi ya majina ya mfumo wa uendeshaji ili programu zipate matoleo yanayotolewa na cryptex. Nyaraka za kiufundi kuhusu uanzishaji pia hueleza jinsi manifest na hash ya mzizi vinavyothibitishwa kabla ya huduma zote za mfumo kupatikana.
- Wakati wa kusakinisha RSR, kifaa huomba manifest ya Cryptex1 Image4 inayohusishwa na kifaa hicho kutoka kwa huduma ya kusaini ya Apple. Tiketi iliyopo ya kuwasha prosesa ya programu huhifadhiwa.
- Kwenye macOS, vipengele vilivyorekebishwa vya programu kama Safari vinaweza kuanza kutumika baada ya kufungua tena programu, bila kuwasha upya kompyuta nzima.
- Apple inaweza kuondoa jibu lenye tatizo. Mtumiaji anaweza pia kuondoa RSR kwenye mfumo unaoitumia na kuisakinisha tena baadaye.
- Maelezo ya kiufundi ya matoleo ya awali ya RSR huita kipengele cha kurejesha hali ya awali **antipatch**. Hurejesha maudhui ya cryptex katika hali ya toleo la msingi la mfumo wa uendeshaji.
- Pakiti za RSR kwa kawaida ni ndogo kuliko masasisho kamili ya mfumo. Hapo awali masharti ya usakinishaji yalikuwa mepesi zaidi, kama kiwango cha chini cha chaji ya betri. Masharti hayo yanaweza kubadilika.


## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Apple Open Source - XNU](https://github.com/apple-oss-distributions/xnu)
- [2] [Apple Platform Security - Hardware security overview](https://support.apple.com/guide/security/hardware-security-overview-secf020d1074/web)
- [3] [Apple Developer - System Extensions](https://developer.apple.com/documentation/systemextensions)
- [4] [Apple Support - Rapid Security Responses](https://support.apple.com/en-us/102657)
- [5] [The Mac Hacker's Handbook](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/)
- [6] [The Art of Mac Malware, Vol. 1 - Analysis](https://taomm.org/)
- [7] [Asahi Linux - Apple-silicon platform documentation](https://asahilinux.org/docs/)
- [8] [Asahi Linux - `m1n1` Apple-silicon experimentation tools](https://github.com/AsahiLinux/m1n1)
- [9] [Apple Platform Security - Rapid Security Responses in Apple operating systems](https://support.apple.com/guide/security/sec87fc038c2/web)
- [10] [Apple Platform Security - Secure software updates](https://support.apple.com/guide/security/secure-software-updates-secf683e0b36/web)
- [11] [Apple Platform Security - Operating system integrity](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
