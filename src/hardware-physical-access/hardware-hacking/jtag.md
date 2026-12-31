# <span class="translation-source-anchor" id="jtag-and-swd"></span>JTAG na SWD

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="jtag-and-boundary-scan"></span>JTAG na uchanganuzi wa mipaka

JTAG (IEEE 1149.1) hutumia seli zilizowekwa kuzunguka pini za I/O za kifaa kufanya majaribio ya uchanganuzi wa mipaka. Vichakataji vingi pia hutoa utendaji wa utatuzi unaotegemea muuzaji kupitia Test Access Port (TAP) hiyo hiyo; uchanganuzi wa mipaka na utatuzi wa CPU ni matumizi yanayohusiana ya JTAG, si visawe.<sup>[[7]](#references)</sup>

Kiwango cha JTAG kinafafanua **amri mahususi za kufanya uchanganuzi wa mipaka**, zikiwemo hizi:

- **BYPASS** huchagua rejista ya kupitisha ya biti moja ili vifaa vingine katika mnyororo wa uchanganuzi vifikiwe kwa gharama ndogo zaidi.
- **SAMPLE/PRELOAD** hunasa thamani za pini wakati wa utendaji wa kawaida na inaweza kupakia mapema rejista ya uchanganuzi wa mipaka kabla ya amri nyingine.
- **EXTEST** huweka na kusoma hali za pini.

Pia inaweza kutumia amri nyingine kama vile:

- **IDCODE** ya kutambua kifaa
- **INTEST** ya kupima kifaa ndani

Unaweza kukutana na maagizo haya unapotumia zana kama JTAGulator.

### <span class="translation-source-anchor" id="the-test-access-port"></span>Test Access Port

**Test Access Port (TAP)** hutoa ufikiaji wa mantiki ya majaribio ya JTAG ya kijenzi. Ishara nne zinahitajika, na `TRST` ni ya hiari:<sup>[[7]](#references)</sup>

- Ingizo la saa ya majaribio (**TCK**) TCK ni **saa** inayobainisha mara ngapi kidhibiti cha TAP kitachukua hatua moja (yaani, kuruka hadi hali inayofuata katika mashine ya hali).
- Ingizo la uteuzi wa hali ya majaribio (**TMS**) TMS hudhibiti **mashine ya hali zenye idadi finiti**. Katika kila mpigo wa saa, kidhibiti cha JTAG TAP cha kifaa hukagua volteji kwenye pini ya TMS. Ikiwa volteji iko chini ya kizingiti fulani, ishara hiyo huchukuliwa kuwa ya chini na kufasiriwa kama 0; ikiwa volteji iko juu ya kizingiti fulani, ishara hiyo huchukuliwa kuwa ya juu na kufasiriwa kama 1.
- Ingizo la data ya majaribio (**TDI**) husogeza maagizo ya mfululizo au data ya majaribio kuingia kwenye rejista iliyochaguliwa ya TAP. IEEE 1149.1 hufafanua tabia ya uhamishaji wa TAP, ilhali wauzaji hufafanua maagizo ya hiari na rejista za utatuzi.
- Toleo la data ya majaribio (**TDO**) TDO ni pini inayotuma **data kutoka kwenye chipu**.
- Ingizo la kuweka upya majaribio (**TRST**) TRST ya hiari huweka upya mashine ya hali zenye idadi finiti **kwenye hali nzuri inayojulikana**. Vinginevyo, TMS ikishikiliwa kwenye 1 kwa mizunguko mitano ya saa mfululizo, husababisha uwekaji upya, kama vile pini ya TRST ingefanya; ndiyo sababu TRST ni ya hiari.

Wakati mwingine utaweza kupata pini hizo zikiwa zimewekewa alama kwenye PCB. Nyakati nyingine huenda ukahitaji **kuzitafuta**.

## <span class="translation-source-anchor" id="serial-wire-debug-swd"></span>Utatuzi wa Serial Wire (SWD)

SWD ni kiolesura cha utatuzi cha Arm chenye pini mbili na kinachotumia pakiti.<sup>[[10]](#references)</sup>

Kiolesura hiki hutumia **SWDIO** ya pande mbili kwa data na **SWCLK** kwa saa. Vifaa vingi hutumia **Serial Wire/JTAG Debug Port (SWJ-DP)** inayoruhusu kuchagua kati ya SWD na JTAG kwenye pini zinazotumiwa kwa pamoja.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="safer-pin-hunting-and-hardware-setup"></span>Kutafuta pini kwa usalama zaidi na usanidi wa maunzi

- Tambua Vtref na GND kwanza kwa kutumia multima. Adapta nyingi zinahitaji Vtref ili kuweka volti ya I/O.
- Kubadilisha viwango vya volti: pendelea vibadilishaji vya viwango vya volti vya pande mbili vilivyoundwa kwa ajili ya mawimbi ya push‑pull (laini za JTAG si open-drain). Epuka vibadilishaji vya I2C vya mwelekeo otomatiki kwa JTAG.
- Adapta muhimu: bodi za FT2232H/FT232H (k.m., Tigard), CMSIS‑DAP, J‑Link, ST‑LINK (maalum kwa muuzaji), ESP‑USB‑JTAG (kwenye ESP32‑Sx). Unganisha angalau TCK, TMS, TDI, TDO, GND na Vtref; kwa hiari, TRST na SRST.

Kwa kichwa cha pini kisicho na nyaraka, tambua GND kwa kupima muunganisho wa umeme kwenye eneo la ardhi linalojulikana **wakati kifaa lengwa hakina umeme**. Baada ya kubadili kwenye hali ya kupima volti na kuwasha kifaa, usiainishe kila pini yenye volti ya juu kuwa Vtref: ingizo za dijitali zenye volti ya juu zinaweza kuonekana sawa kwenye mita. Fuatilia njia za reli zinazowezekana hadi kwenye kapasiteta za karibu za kuondoa kelele, kisha linganisha mawimbi yake wakati wa kuwasha na kuzima kwa kutumia osiloskopu. Kupanda au kushuka kwa volti polepole, kwa umbo linalofanana na la kapasiteta, ni ushahidi wa mtandao wa usambazaji/rejeleo, lakini thibitisha volti na nyaya kabla ya kuunganisha kichunguzi chenye ubadilishaji wa kiwango cha volti. Kwenye PiFex, rejeleo la nje la volti ya chini kwa kifaa lengwa linaweza kuchaguliwa kupitia `VCCA_IN` badala ya mpangilio wake chaguomsingi wa volti 3.3.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="identifying-jtag-pins"></span>Kutambua pini za JTAG

Chaguo la haraka na lililoundwa mahsusi—lakini lenye gharama kubwa kiasi—la kugundua milango ya JTAG ni **JTAGulator**, ambayo pia inaweza kutambua mpangilio wa pini za UART.<sup>[[8]](#references)</sup>

Ina **chaneli 24** zinazoweza kuunganishwa kwenye sehemu za majaribio za bodi. Huchanganua mchanganyiko wa pini unaowezekana kwa kutumia uchanganuzi wa **IDCODE** na **BYPASS** , kisha huripoti chaneli zinazolingana na mawimbi ya JTAG iliyotambua.

Njia ya bei nafuu zaidi lakini ya polepole zaidi ya kutambua mpangilio wa pini za JTAG ni kutumia [**JTAGenum**](https://github.com/cyphunk/JTAGenum/) iliyopakiwa kwenye kidhibiti kidogo kinachooana na Arduino.

Ukitumia **JTAGenum**, kwanza bainisha pini za kidhibiti kidogo cha uchunguzi zitakazotumiwa kuorodhesha mchanganyiko. Angalia mpangilio wake wa pini, kisha unganisha pini hizo kwenye sehemu za majaribio zinazowezekana kwenye bodi lengwa.<sup>[[9]](#references)</sup>

**Njia ya tatu** ya kutambua pini za JTAG ni **kukagua PCB** ili kutafuta alama ya muundo unaojulikana. Baadhi ya bodi zina alama ya muunganisho ya **Tag-Connect** , ingawa Tag-Connect ni mfumo wa viunganishi unaoweza kubeba JTAG, SWD, UART au kiolesura kingine—peke yake si uthibitisho kwamba pini hizo ni za JTAG. Kisha hati za vipengele na vipimo vya muunganisho wa umeme vinaweza kutumika kutambua mawimbi halisi.<sup>[[11]](#references)</sup>

### JTAGenum

**JTAGenum** ni zana unayoweza kupakia kwenye MCU inayoendana na Arduino au, kwa majaribio, Raspberry Pi, ili kutafuta kwa nguvu mpangilio wa pini za JTAG usiojulikana na kuorodhesha rejista za maagizo.<sup>[[3]](#references)</sup>

- Arduino: unganisha pini za dijitali D2–D11 kwenye hadi pedi/sehemu 10 zinazoshukiwa kuwa za JTAG, na GND ya Arduino kwenye GND ya kifaa lengwa. Washa kifaa lengwa kando isipokuwa kama unajua reli hiyo ni salama. Pendelea mantiki ya volti 3.3 (k.m., Arduino Due) au tumia kibadilishaji cha kiwango cha volti/vid抵istor vya mfululizo unapochunguza vifaa lengwa vya volti 1.8–3.3.
- Raspberry Pi: muundo wa Pi una GPIO chache zinazoweza kutumika (kwa hiyo uchanganuzi ni wa polepole zaidi); angalia hazina ya msimbo ili kupata ramani ya sasa ya pini na vizuizi.

Baada ya kupakia programu dhibiti, fungua kifuatiliaji cha mfululizo kwa baud 115200 na utume `h` ili kupata msaada. Mtiririko wa kawaida:

- `l` tafuta miunganisho ya kurudisha mawimbi ili kuepuka matokeo chanya ya uongo
- `r` geuza hali ya vivuta-juu vya ndani ikiwa inahitajika
- `s` changanua kwa TCK/TMS/TDI/TDO (na wakati mwingine TRST/SRST)
- `y` jaribu IR kwa nguvu ili kugundua misimbo ya opkodi isiyoandikwa kwenye nyaraka
- `x` picha ya hali za pini kupitia boundary-scan

![JTAG - JTAGenum: x picha ya hali za pini kupitia boundary-scan](<../../images/image (939).png>)

![JTAG - JTAGenum: x picha ya hali za pini kupitia boundary-scan](<../../images/image (578).png>)

![JTAG - JTAGenum: x picha ya hali za pini kupitia boundary-scan](<../../images/image (774).png>)



TAP halali ikipatikana, utaona mistari inayoanza na `FOUND!` inayoonyesha pini zilizogunduliwa.

#### <span class="translation-source-anchor" id="jtagenum-safety-tips"></span>Vidokezo vya usalama vya JTAGenum

- Unganisha ardhi kila wakati, na usiwahi kuendesha pini zisizojulikana juu ya Vtref ya lengwa. Ukiwa na shaka, ongeza vipinga vya mfululizo vya 100–470 Ω kwenye pini zinazochunguzwa.
- Ikiwa kifaa kinatumia SWD/SWJ badala ya JTAG ya nyaya 4, huenda JTAGenum isikigundue; jaribu zana za SWD au adapta inayotumia SWJ-DP.

### <span class="translation-source-anchor" id="gpio-pin-discovery-with-go-jtagenum"></span>Ugunduzi wa pini za GPIO kwa go-jtagenum

Kwenye lengwa lililowashwa lenye muunganisho wa pamoja wa ardhi uliothibitishwa na volti ya I/O inayooana, `go-jtagenum` inaweza kuorodhesha mawimbi ya JTAG yanayowezekana kutoka kwa GPIO za Raspberry Pi. JSON ya `-pins` huweka lebo kwenye **nambari za GPIO**, si nafasi za pini kwenye kichwa halisi.<sup>[[5]](#references)</sup> Katika mfano wa SSD, uchanganuzi wa kwanza wa IDCODE pia uliripoti msururu mrefu usiowezekana wa thamani zilizokuwa zikibadilika: mstari wa TDO unaowezekana kubadilika pekee si uthibitisho wa TAP halali. Thibitisha tena matokeo yanayoonekana kuwa ya kuaminika kwa uchanganuzi wa BYPASS, ambao husogeza muundo wa biti unaojulikana kutoka TDI kupitia rejista ya bypass ya biti moja hadi TDO.<sup>[[4]](#references)</sup>

```bash
PINS='{ "pin2": 2, "pin3": 3, "pin9": 9, "pin10": 10, "pin14": 14, "pin15": 15 }'
go-jtagenum -pins "$PINS" -command scan_idcode -delay-tck 50
go-jtagenum -pins "$PINS" -command scan_bypass -delay-tck 50
```

Kwa ubao huo, BYPASS ilithibitisha `TCK=10`, `TMS=14`, `TDI=9`, na `TDO=15`; pini za ziada zilikuwa tu wagombea **wanaowezekana** wa nTRST. Ikiwa pini inayochunguzwa itarudisha sufuri zote au muundo usio thabiti, angalia mguso, umeme wa lengwa, vipinga vya kuvuta juu, na ucheleweshaji wa saa/kuweka upya kabla ya kuipangia ishara.<sup>[[4]](#references)[[5]](#references)</sup> Zana pia inakubali `-known-pins` pamoja na `test_bypass` ili kujaribu tena upangaji wa pini uliorejeshwa.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="characterize-an-undocumented-tap-with-urjtag"></span>Tambua sifa za TAP isiyoandikwa kwenye nyaraka kwa UrJTAG

Mpangilio wa pini uliogunduliwa hauonyeshi misimbo ya opkodi ya rejista ya maagizo (IR) au upana wa rejista ya data (DR) unaohitajika kwa utatuzi. Ukitumia toleo la UrJTAG linalotumia kebo ya GPIO ya Raspberry Pi, weka upangaji uliorejeshwa kisha endesha `idcode`, `detect`, halafu `discover`. Mfano wa SSD ulirudisha TAP moja, IR ya biti nne, na upana tofauti wa DR kwa thamani tofauti za IR. Urefu wa DR wa `-1` au “TDO imekwama kwenye 0” si ufafanuzi wa rejista unaoweza kutumika; kagua muda, nyaya na maagizo yaliyochaguliwa badala ya kuipa upana.<sup>[[4]](#references)</sup>

```text
jtag> cable gpio tck=10 tdi=9 tms=14 tdo=15
jtag> idcode
jtag> detect
jtag> discover
```

Huu ni uchunguzi wa awali wa TAP, si utambuzi wa CPU kiotomatiki: linganisha IDCODE iliyopatikana na nyaraka za kifaa pamoja na malengo ya OpenOCD yanayotumika. Hifadhidata ya watengenezaji ya UrJTAG ya ndani inaweza kuonyesha ID halali kana kwamba haijulikani.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="first-contact-with-openocd-scan-and-idcode"></span>Mawasiliano ya kwanza na OpenOCD (uchanganuzi na IDCODE)

OpenOCD ndiyo OSS inayotumika kwa vitendo kwa JTAG/SWD. Ukiwa na adapta inayotumika, unaweza kuchanganua mnyororo na kusoma IDCODE:<sup>[[1]](#references)</sup>

- Mfano wa jumla ukitumia J‑Link:
```
openocd -f interface/jlink.cfg -c "transport select jtag; adapter speed 1000" \
  -c "init; scan_chain; shutdown"
```
- USB‑JTAG iliyojengewa ndani ya ESP32‑S3 (hakuna kifaa cha nje cha uchunguzi kinachohitajika):<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg -c "init; scan_chain; shutdown"
```
### <span class="translation-source-anchor" id="notes"></span>Vidokezo

- Ukipata IDCODE ya "zote moja/sifuri", kagua nyaya, umeme, Vtref, na uhakikishe kuwa mlango haujafungwa na fuse/byte za chaguo.
- Tazama `irscan`/`drscan` za kiwango cha chini za OpenOCD kwa mwingiliano wa TAP wa mikono unapowasha minyororo isiyojulikana.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bring-an-undocumented-target-into-openocd"></span>Kuongeza lengwa lisilo na nyaraka kwenye OpenOCD

Baada ya kujua ID ya TAP na urefu wa IR, kagua hati za OpenOCD za `cpu/`, `target/`, na `board/` ili kupata **usanifu wa CPU unaolingana**, kisha tengeneza usanidi tofauti wa adapta na lengwa.<sup>[[4]](#references)[[6]](#references)</sup> Ramani ifuatayo ya GPIO za Pi na lengwa la ARCv2 ni mfano wa SSD uliojaribiwa, si usanidi wa JTAG wa matumizi yote. Chaguo la lengwa la ARC na mipangilio ya utatuzi zilikuwa dhana zilizofanya kazi kwa kifaa hiki; kwenye ubao mwingine, badilisha kwa ID, urefu wa IR, usanifu na nambari za GPIO za lengwa zilizopimwa.<sup>[[4]](#references)</sup>

```tcl
# raspberrypi-io.cfg
source [find interface/raspberrypi-native.cfg]
transport select jtag
adapter gpio tck -chip 0 10
adapter gpio tms -chip 0 14
adapter gpio tdi -chip 0 9
adapter gpio tdo -chip 0 15
adapter speed 100
```

```tcl
# target.cfg: ARCv2 example only
source [find cpu/arc/hs.tcl]
set _CHIPNAME arc-em
set _TARGETNAME $_CHIPNAME.cpu
jtag newtap $_CHIPNAME cpu -irlen 4 -ircapture 0x1 -expected-id 0x100434b1
target create $_TARGETNAME arcv2 -chain-position $_TARGETNAME
$_TARGETNAME configure -coreid 0
$_TARGETNAME configure -dbgbase 0
$_TARGETNAME configure -event reset-assert "arc_hs_reset $_TARGETNAME"
arc_hs_init_regs
$_TARGETNAME arc cache l2 auto 1
```

Endesha `openocd -f raspberrypi-io.cfg -f target.cfg` na uthibitishe kuwa uchunguzi wa TAP umefanikiwa kabla ya kusoma kumbukumbu. Mfano ulifungua Telnet kwenye mlango `4444` na seva ya GDB kwenye `3333`; IDCODE inayotambuliwa pekee haithibitishi kuwa lengwa la CPU lililochaguliwa linaweza kuchunguzwa au kutatuliwa.<sup>[[4]](#references)</sup> GPIO za Raspberry Pi si lazima ziwe pini zilizoandikwa JTAG kwenye ubao wa kuunganisha vipengele wakati adapta inaruhusu upangaji upya wa `adapter gpio`.<sup>[[4]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="halting-the-cpu-and-dumping-memoryflash"></span>Kusimamisha CPU na kutupa maudhui ya kumbukumbu/flash

Baada ya TAP kutambuliwa na hati ya lengwa kuchaguliwa, unaweza kusimamisha kiini na kutupa maudhui ya maeneo ya kumbukumbu au flash ya ndani. Mifano (rekebisha lengwa, anwani za mwanzo na ukubwa):<sup>[[1]](#references)</sup>

- Lengwa la jumla baada ya kuanzisha:
```
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
  -c "init; reset halt; mdw 0x08000000 4; dump_image flash.bin 0x08000000 0x00100000; shutdown"
```
- SoC ya RISC‑V (pendelea SBA inapopatikana):
```
openocd -f interface/ftdi/ft232h.cfg -f target/riscv.cfg \
  -c "init; riscv set_prefer_sba on; halt; dump_image sram.bin 0x80000000 0x20000; shutdown"
```
- ESP32‑S3, andika au soma kupitia kisaidizi cha OpenOCD:<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg \
  -c "program_esp app.bin 0x10000 verify exit"
```

### <span class="translation-source-anchor" id="memory-dumping-tips"></span>Vidokezo vya Kutupa Maudhui ya Kumbukumbu

- Tumia `mdw/mdh/mdb` kukagua kumbukumbu kabla ya kuitupa kwa muda mrefu.
- Kwa minyororo yenye vifaa vingi, weka BYPASS kwa vifaa visivyolengwa au tumia faili ya ubao inayofafanua TAP zote.

Kwa ramani ya kumbukumbu isiyo na nyaraka, utafiti wa SSD ulikagua utupaji wa MiB 1 kutafuta mifuatano ya kidhibiti inayotambulika, kisha ukatumia GDB yenye uwezo wa usanifu kupitia OpenOCD kuchunguza `$pc`, msimbo uliovunjwa katika maagizo, na rejista. Anwani hizo za moja kwa moja ziliongoza utupaji wa eneo la pili, ambao ulikaguliwa kwa kulinganisha na maagizo yanayolingana katika toleo la Ghidra lenye uwezo wa ARC. Mifuatano pekee ni ukaguzi wa uwezekano tu, si uthibitisho kwamba taswira imekamilika au imepangwa kwa usahihi.<sup>[[4]](#references)</sup> Tazama [uchanganuzi wa firmware](../firmware-analysis/) kwa hatua pana zaidi za uchanganuzi tuli.

## <span class="translation-source-anchor" id="boundaryscan-tricks-extestsample"></span>Mbinu za boundary-scan (EXTEST/SAMPLE)

Hata ufikiaji wa utatuzi wa CPU ukiwa umefungwa, boundary-scan huenda bado ikapatikana. Ukiwa na UrJTAG/OpenOCD unaweza:<sup>[[1]](#references)</sup>
- Kutumia SAMPLE kunasa hali za pini mfumo unapofanya kazi (kutafuta shughuli za basi, kuthibitisha mpangilio wa pini).
- Kutumia EXTEST kuendesha pini (kwa mfano, kutumia MCU kutuma biti kupitia laini za SPI ya nje ili kuisoma ikiwa nje ya mtandao, iwapo muunganisho wa nyaya za bodi unaruhusu).

Mtiririko mdogo wa UrJTAG wenye adapta ya FT2232x:
```
jtag> cable ft2232 vid=0x0403 pid=0x6010 interface=1
jtag> frequency 100000
jtag> detect
jtag> bsdl path /path/to/bsdl/files
jtag> instruction EXTEST
jtag> shift ir
jtag> dr  <bit pattern for boundary register>
```
Unahitaji BSDL ya kifaa ili kujua mpangilio wa biti za rejista ya boundary. Tahadhari: baadhi ya watengenezaji hufunga seli za boundary-scan wakati wa uzalishaji.

## <span class="translation-source-anchor" id="modern-targets-and-notes"></span>Vifaa lengwa vya kisasa na maelezo

- ESP32-S3/C3 zina daraja asilia la USB-JTAG; OpenOCD inaweza kuwasiliana moja kwa moja kupitia USB bila kifaa cha nje cha uchunguzi. Ni rahisi sana kwa uchunguzi wa awali na kutoa nakala za data.<sup>[[2]](#references)</sup>
- Utatuzi wa RISC-V (v0.13+) unaungwa mkono kwa upana na OpenOCD; pendelea SBA kwa ufikiaji wa kumbukumbu wakati kiini hakiwezi kusimamishwa kwa usalama.
- MCU nyingi hutekeleza uthibitishaji wa utatuzi na hali za mzunguko wa maisha. Ikiwa JTAG haifanyi kazi lakini nishati iko sawa, huenda kifaa kimewekewa fuse katika hali iliyofungwa au kinahitaji kifaa cha uchunguzi kilichothibitishwa.

## <span class="translation-source-anchor" id="defenses-and-hardening-what-to-expect-on-real-devices"></span>Ulinzi na uimarishaji (nini cha kutarajia kwenye vifaa halisi)

- Zima au funga JTAG/SWD kabisa wakati wa uzalishaji (kwa mfano, STM32 RDP kiwango cha 2, fuse za kielektroniki za ESP zinazozima PAD JTAG, NXP/Nordic APPROTECT/DPAP).
- Hitaji utatuzi uliothibitishwa (ARMv8.2-A ADIv6 Debug Authentication, uthibitishaji wa changamoto na jibu unaodhibitiwa na OEM) huku ufikiaji wa utengenezaji ukiendelea kuwepo.
- Usielekeze pedi za majaribio zilizo rahisi kufikiwa; fichua vias za majaribio, ondoa/weka vipingamizi ili kutenga TAP, tumia viunganishi vyenye mwongozo wa mwelekeo au vifaa vya mawasiliano vya pogo-pin.
- Kufunga utatuzi wakati wa kuwasha: weka TAP nyuma ya ROM ya mapema inayotekeleza uanzishaji salama.

Kwa violesura vingine vya bodi na kazi za uchanganuzi wa mawimbi, tumia [muhtasari wa Udukuzi wa Vifaa](README.md).

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Mwongozo wa Mtumiaji wa OpenOCD – Amri za JTAG na usanidi](https://openocd.org/doc-release/html/JTAG-Commands.html)
- [2] [Utatuzi wa JTAG kwenye Espressif ESP32-S3 (USB-JTAG, matumizi ya OpenOCD)](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/jtag-debugging/)
- [3] [JTAGenum – Kichanganuzi cha mpangilio wa pini za JTAG kinachotumia Arduino](https://github.com/cyphunk/JTAGenum)
- [4] [VoidStar Security — Udukuzi wa JTAG kwa kutumia Raspberry Pi](https://voidstarsec.com/blog/jtag-pifex)
- [5] [gremwell/go-jtagenum — Uorodheshaji wa JTAG kupitia GPIO](https://github.com/gremwell/go-jtagenum)
- [6] [Mwongozo wa Mtumiaji wa OpenOCD — Usanidi wa Adapta ya Utatuzi](https://openocd.org/doc-release/html/Debug-Adapter-Configuration.html)
- [7] [Kikundi kazi cha IEEE 1149.1 — JTAG na boundary scan](https://sagroups.ieee.org/1149/1/)
- [8] [Hati za JTAGulator](https://github.com/grandideastudio/jtagulator/wiki)
- [9] [JTAGenum — Uainishaji wa pini za JTAG za Arduino](https://github.com/cyphunk/JTAGenum/)
- [10] [Arm — Kiolesura cha utatuzi chenye idadi ndogo ya pini kwa mifumo ya vifaa vingi](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [11] [Tag-Connect — Miundo ya nyayo za kebo za utatuzi na upangaji](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
