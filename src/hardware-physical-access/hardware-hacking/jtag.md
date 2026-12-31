# <span class="translation-source-anchor" id="jtag-and-swd"></span>JTAG en SWD

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="jtag-and-boundary-scan"></span>JTAG en grensskandering

JTAG (IEEE 1149.1) ondersteun grensskanderingstoetsing deur selle wat rondom ’n toestel se I/O-penne geplaas is. Baie verwerkers stel ook vervaardigerspesifieke ontfoutingsfunksies via dieselfde Test Access Port (TAP) beskikbaar; grensskandering en SVE-ontfouting is verwante gebruike van JTAG, nie sinonieme nie.<sup>[[7]](#references)</sup>

Die JTAG-standaard definieer **spesifieke opdragte vir die uitvoer van grensskanderings**, waaronder die volgende:

- **BYPASS** kies ’n eenbis-omleidingregister sodat ander toestelle in ’n skanderingketting met minimale oorhoofse koste bereik kan word.
- **SAMPLE/PRELOAD** vang penwaardes tydens normale werking vas en kan die grensskanderingregister vooraf laai voordat ’n ander instruksie uitgevoer word.
- **EXTEST** stel penstatusse in en lees dit.

Dit kan ook ander opdragte ondersteun, soos:

- **IDCODE** om ’n toestel te identifiseer
- **INTEST** vir die interne toetsing van die toestel

Jy kan hierdie instruksies teëkom wanneer jy ’n hulpmiddel soos die JTAGulator gebruik.

### <span class="translation-source-anchor" id="the-test-access-port"></span>Die Test Access Port

Die **Test Access Port (TAP)** bied toegang tot ’n komponent se JTAG-toetslogika. Vier seine word vereis, en `TRST` is opsioneel:<sup>[[7]](#references)</sup>

- Toetsklokinvoer (**TCK**) TCK is die **klok** wat bepaal hoe dikwels die TAP-beheerder ’n enkele handeling uitvoer (met ander woorde, na die volgende toestand in die toestandsmasjien spring).
- Toetsmodusseleksie-invoer (**TMS**) TMS beheer die **eindige toestandsmasjien**. Met elke klokpuls kontroleer die toestel se JTAG-TAP-beheerder die spanning op die TMS-pen. As die spanning onder ’n sekere drempel is, word die sein as laag beskou en as 0 geïnterpreteer; as die spanning bo ’n sekere drempel is, word die sein as hoog beskou en as 1 geïnterpreteer.
- Toetsdatainvoer (**TDI**) skuif seriële instruksies of toetsdata na die gekose TAP-register. IEEE 1149.1 definieer die TAP-oordraggedrag, terwyl vervaardigers opsionele instruksies en ontfoutingsregisters definieer.
- Toetsdata-uitvoer (**TDO**) TDO is die pen wat **data uit die skyfie stuur**.
- Toetsterugstelling-invoer (**TRST**) Die opsionele TRST stel die eindige toestandsmasjien **terug na ’n bekende, geldige toestand**. As TMS daarenteen vir vyf opeenvolgende kloksiklusse op 1 gehou word, veroorsaak dit ’n terugstelling, net soos die TRST-pen sou doen. Daarom is TRST opsioneel.

Soms sal jy hierdie penne gemerk op die PCB aantref. Ander kere sal jy hulle dalk moet **opspoor**.

## <span class="translation-source-anchor" id="serial-wire-debug-swd"></span>Seriële draadontfouting (SWD)

SWD is Arm se tweepen-, pakkiegebaseerde ontfoutingskoppelvlak.<sup>[[10]](#references)</sup>

Die koppelvlak gebruik die tweerigtingsein **SWDIO** vir data en **SWCLK** vir die klok. Baie toestelle implementeer ’n **Serial Wire/JTAG Debug Port (SWJ-DP)** wat keuse tussen SWD en JTAG op gedeelde penne moontlik maak.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="safer-pin-hunting-and-hardware-setup"></span>Veiliger penjag en hardeware-opstelling

- Identifiseer eers Vtref en GND met ’n multimeter. Baie adapters het Vtref nodig om die I/O-spanning in te stel.
- Vlakverskuiwing: verkies tweerigting-vlakverskuiwings wat vir stoot-trek-seine ontwerp is (JTAG-lyne is nie oop-drein nie). Vermy outomatiese rigting-I2C-vlakverskuiwings vir JTAG.
- Nuttige adapters: FT2232H/FT232H-borde (bv. Tigard), CMSIS-DAP, J-Link, ST-LINK (verskafferspesifiek), ESP-USB-JTAG (op ESP32-Sx). Verbind minstens TCK, TMS, TDI, TDO, GND en Vtref; opsioneel TRST en SRST.

Identifiseer vir ’n ongedokumenteerde kopstuk GND deur kontinuïteit met ’n bekende grondvlak te toets **terwyl die teiken afgeskakel is**. Nadat jy na spanningsmodus oorgeskakel en dit aangeskakel het, moet jy nie elke hoë pen as Vtref klassifiseer nie: hoë digitale insette kan op ’n meter soortgelyk lyk. Volg potensiële toevoerlyne na nabygeleë ontkoppelkapasitors en vergelyk hul aanskakel-/afskakel-golfvorms op ’n ossilloskoop. ’n Stadiger, kapasitorvormige styging of daling dui op ’n toevoer-/verwysingsnet, maar verifieer die spanning en bedrading voordat jy ’n vlakverskuifde sonde koppel. Op PiFex kan ’n eksterne teikenverwysingspanning wat laer is, via `VCCA_IN` gekies word in plaas van die verstekinstelling van 3.3 V.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="identifying-jtag-pins"></span>Identifisering van JTAG-penne

’n Vinnige, doelgemaakte—maar relatief duur—opsie om JTAG-poorte op te spoor, is die **JTAGulator**, wat ook UART-penuitlegte kan identifiseer.<sup>[[8]](#references)</sup>

Dit het **24 kanale** wat aan toetskontakte op ’n stroombaanbord gekoppel kan word. Dit lys kandidaatpenkombinasies deur **IDCODE** - en **BYPASS** -skanderings te gebruik, en rapporteer die kanale wat met die bespeurde JTAG-seine ooreenstem.

’n Goedkoper, maar baie stadiger manier om JTAG-penuitlegte te identifiseer, is om [**JTAGenum**](https://github.com/cyphunk/JTAGenum/) te gebruik wat op ’n Arduino-versoenbare mikrobeheerder gelaai is.

Met **JTAGenum** definieer jy eers die penne van die mikrobeheerder wat vir die ondersoek gebruik word. Raadpleeg die penuitleg en koppel dan dié penne aan kandidaat-toetskontakte op die teikenstroombaanbord.<sup>[[9]](#references)</sup>

’n **Derde manier** om JTAG-penne te identifiseer, is om die PCB vir ’n bekende voetspoor **te inspekteer** . Sommige stroombaanborde het ’n **Tag-Connect** -voetspoor, hoewel Tag-Connect ’n koppelstelsel is wat JTAG, SWD, UART of ’n ander koppelvlak kan dra—dit bewys op sigself nie dat die penne JTAG is nie. Komponentdatablaaie en kontinuïteitsmetings kan dan die werklike seine identifiseer.<sup>[[11]](#references)</sup>

### JTAGenum

**JTAGenum** is ’n hulpmiddel wat jy op ’n Arduino-versoenbare MCU of, eksperimenteel, ’n Raspberry Pi kan laai om onbekende JTAG-penuitlegte met brute force te toets en instruksieregisters op te som.<sup>[[3]](#references)</sup>

- Arduino: koppel digitale penne D2–D11 aan tot 10 vermeende JTAG-kontakblokkies/toetspunte, en Arduino GND aan teiken-GND. Voorsien die teiken afsonderlik van krag, tensy jy weet die toevoerlyn is veilig. Verkies 3.3 V-logika (bv. Arduino Due), of gebruik ’n vlakverskuiwer/reeksweerstande wanneer jy 1.8–3.3 V-teikens toets.
- Raspberry Pi: die Pi-bouweergawe stel minder bruikbare GPIO’s beskikbaar (dus is skanderings stadiger); raadpleeg die bewaarplek vir die huidige penkaart en beperkings.

Sodra dit geflits is, maak die seriële monitor teen 115200 baud oop en stuur `h` vir hulp. Tipiese werksvloei:

- `l` vind lusverbindings om vals positiewe te vermy
- `r` wissel interne optrekweerstande indien nodig
- `s` skandeer vir TCK/TMS/TDI/TDO (en soms TRST/SRST)
- `y` gebruik brute force op IR om ongedokumenteerde opkodes te ontdek
- `x` grensskandering-kiekie van penstatusse

![JTAG - JTAGenum: x grensskandering-kiekie van penstatusse](<../../images/image (939).png>)

![JTAG - JTAGenum: x grensskandering-kiekie van penstatusse](<../../images/image (578).png>)

![JTAG - JTAGenum: x grensskandering-kiekie van penstatusse](<../../images/image (774).png>)



As ’n geldige TAP gevind word, sal jy reëls sien wat met `FOUND!` begin en die ontdekte penne aandui.

#### <span class="translation-source-anchor" id="jtagenum-safety-tips"></span>Veiligheidswenke vir JTAGenum

- Verbind altyd die aardings en moenie onbekende penne ooit bo die teiken se Vtref dryf nie. Voeg by twyfel 100–470 Ω-serieweerstande by kandidaatpenne in.
- As die toestel SWD/SWJ in plaas van 4-draads-JTAG gebruik, sal JTAGenum dit moontlik nie opspoor nie; probeer SWD-nutsgoed of ’n adapter wat SWJ‑DP ondersteun.

### <span class="translation-source-anchor" id="gpio-pin-discovery-with-go-jtagenum"></span>GPIO-penopsporing met go-jtagenum

Op ’n aangedrewe teiken met ’n geverifieerde gemeenskaplike aardverbinding en versoenbare I/O-spanning kan `go-jtagenum` kandidaat-JTAG-seine vanaf Raspberry Pi-GPIO’s opspoor. Die `-pins`-JSON koppel etikette aan **GPIO-nommers**, nie aan fisiese penposisies nie.<sup>[[5]](#references)</sup> In die SSD-voorbeeld het die eerste IDCODE-skandering ook ’n onwaarskynlik lang ketting van veranderende waardes opgelewer: ’n kandidaat-TDO-lyn wat verander, is op sigself nie bewys van ’n geldige TAP nie. Kontroleer ’n geloofwaardige resultaat weer met ’n BYPASS-skandering, wat ’n bekende bispatroon vanaf TDI deur die eenbis-omleidingsregister na TDO verskuif.<sup>[[4]](#references)</sup>

```bash
PINS='{ "pin2": 2, "pin3": 3, "pin9": 9, "pin10": 10, "pin14": 14, "pin15": 15 }'
go-jtagenum -pins "$PINS" -command scan_idcode -delay-tck 50
go-jtagenum -pins "$PINS" -command scan_bypass -delay-tck 50
```

Vir daardie bord het BYPASS `TCK=10`, `TMS=14`, `TDI=9` en `TDO=15` bevestig; die ekstra penne was slegs **moontlike** nTRST-kandidate. As ’n kandidaat slegs nulle of ’n inkonsekwente patroon oplewer, kontroleer die kontak, teikenkrag, optrekweerstande, en klok-/terugstelvertragings voordat jy ’n sein daaraan toeken.<sup>[[4]](#references)[[5]](#references)</sup> Die nutsding aanvaar ook `-known-pins` saam met `test_bypass` om ’n herwinde kartering weer te toets.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="characterize-an-undocumented-tap-with-urjtag"></span>Karakteriseer ’n ongedokumenteerde TAP met UrJTAG

’n Gevonde penuitleg identifiseer nie die instruksieregister- (IR-)opkodes of dataregister- (DR-)wydtes wat vir ontfouting nodig is nie. Met ’n UrJTAG-bouweergawe wat die Raspberry Pi-GPIO-kabel ondersteun, stel die herwinde kartering in en voer `idcode`, `detect` en dan `discover` uit. Die SSD-voorbeeld het een TAP, ’n vierbis-IR en verskillende DR-wydtes vir verskillende IR-waardes opgelewer. ’n DR-lengte van `-1` of “TDO vas op 0” is nie ’n bruikbare registerdefinisie nie; ondersoek die tydsberekening, bedrading en die gekose instruksie eerder as om ’n wydte daaraan toe te ken.<sup>[[4]](#references)</sup>

```text
jtag> cable gpio tck=10 tdi=9 tms=14 tdo=15
jtag> idcode
jtag> detect
jtag> discover
```

Dit is TAP-verkenning, nie outomatiese SVE-identifikasie nie: vergelyk die resulterende IDCODE met die toestel se dokumentasie en ondersteunde OpenOCD-teikens. UrJTAG se plaaslike vervaardigerdatabasis kan ’n andersins geldige ID as onbekend merk.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="first-contact-with-openocd-scan-and-idcode"></span>Eerste kontak met OpenOCD (skandering en IDCODE)

OpenOCD is die de facto OSS vir JTAG/SWD. Met ’n ondersteunde adapter kan jy die ketting skandeer en IDCODE’s lees:<sup>[[1]](#references)</sup>

- Algemene voorbeeld met ’n J‑Link:
```
openocd -f interface/jlink.cfg -c "transport select jtag; adapter speed 1000" \
  -c "init; scan_chain; shutdown"
```
- ESP32‑S3 se ingeboude USB-JTAG (geen eksterne toetsinstrument nodig nie):<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg -c "init; scan_chain; shutdown"
```
### <span class="translation-source-anchor" id="notes"></span>Notas

- As jy ’n IDCODE van “alle ene/nulle” kry, kontroleer die bedrading, krag, Vtref en of die poort deur smeltveilighede/opsiegrepe gesluit is.
- Sien OpenOCD se laevlak-`irscan`/`drscan` vir handmatige TAP-interaksie wanneer onbekende kettings in gebruik geneem word.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bring-an-undocumented-target-into-openocd"></span>Bring ’n ongedokumenteerde teiken in OpenOCD in werking

Sodra die TAP-ID en IR-lengte bekend is, ondersoek OpenOCD se `cpu/`-, `target/`- en `board/`-skrifte vir ’n **ooreenstemmende SVE-argitektuur**, en maak dan afsonderlike adapter- en teikenkonfigurasies.<sup>[[4]](#references)[[6]](#references)</sup> Die volgende Pi-GPIO-toewysing en ARCv2-teiken is die SSD-voorbeeld wat getoets is, nie ’n universele JTAG-konfigurasie nie. Die keuse van die ARC-teiken en die ontfoutingsinstellings was aannames wat vir hierdie toestel gewerk het; gebruik die teiken se gemete ID, IR-lengte, argitektuur en GPIO-nommers op ’n ander bord.<sup>[[4]](#references)</sup>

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

Voer `openocd -f raspberrypi-io.cfg -f target.cfg` uit en bevestig dat TAP-ondersoek slaag voordat jy geheue lees. Die voorbeeld het Telnet op poort `4444` en ’n GDB-bediener op `3333` oopgemaak; ’n Herkende IDCODE alleen bewys nie dat die gekose SVE-teiken ondersoek of ontfout kan word nie.<sup>[[4]](#references)</sup> Raspberry Pi-GPIO’s hoef nie die penne te wees wat op ’n uitbreekbord as JTAG gemerk is nie, wanneer die adapter hertoewysing met `adapter gpio` moontlik maak.<sup>[[4]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="halting-the-cpu-and-dumping-memoryflash"></span>Die SVE stop en geheue/flitsgeheue uitlees

Sodra die TAP herken is en ’n teikenskrip gekies is, kan jy die kern stop en geheuestreke of interne flitsgeheue uitlees. Voorbeelde (pas teiken, basisadresse en groottes aan):<sup>[[1]](#references)</sup>

- Generiese teiken ná inisialisering:
```
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
  -c "init; reset halt; mdw 0x08000000 4; dump_image flash.bin 0x08000000 0x00100000; shutdown"
```
- RISC‑V-SoC (verkies SBA indien beskikbaar):
```
openocd -f interface/ftdi/ft232h.cfg -f target/riscv.cfg \
  -c "init; riscv set_prefer_sba on; halt; dump_image sram.bin 0x80000000 0x20000; shutdown"
```
- ESP32‑S3, programmeer of lees met die OpenOCD-helper:<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg \
  -c "program_esp app.bin 0x10000 verify exit"
```

### <span class="translation-source-anchor" id="memory-dumping-tips"></span>Wenke vir die uitlees van geheue

- Gebruik `mdw/mdh/mdb` om geheue te kontroleer voordat jy lang uitleesaksies uitvoer.
- Stel BYPASS op nie-teikens in kettings met verskeie toestelle, of gebruik ’n bordlêer wat alle TAP’s definieer.

Vir ’n ongedokumenteerde geheuekaart het die SSD-navorsing ’n uitlees van 1 MiB nagegaan vir herkenbare beheerderstringe, en daarna ’n GDB met argitektuurondersteuning via OpenOCD gebruik om `$pc`, disassemblasie en registers te ondersoek. Daardie lewendige adresse het ’n tweede geheuestreek-uitlees gelei, wat nagegaan is teen ooreenstemmende instruksies in ’n ARC-versoenbare Ghidra-bouweergawe. Stringe alleen is slegs ’n waarskynlikheidstoets, nie bewys dat die beeld volledig of korrek gekarteer is nie.<sup>[[4]](#references)</sup> Sien [firmware-analise](../firmware-analysis/) vir breër statiese-analise-stappe.

## <span class="translation-source-anchor" id="boundaryscan-tricks-extestsample"></span>Grensskanderingstruuks (EXTEST/SAMPLE)

Selfs wanneer SVE-ontfoutingstoegang gesluit is, kan grensskandering steeds beskikbaar wees. Met UrJTAG/OpenOCD kan jy:<sup>[[1]](#references)</sup>
- SAMPLE gebruik om penstatusse vas te lê terwyl die stelsel loop (vind busaktiwiteit, bevestig pen-toewysing).
- EXTEST gebruik om penne aan te dryf (bv. bit-bang eksterne SPI-flitsgeheue-lyne via die MCU om dit vanlyn te lees, as die bordbedrading dit toelaat).

Minimale UrJTAG-werkvloei met ’n FT2232x-adapter:
```
jtag> cable ft2232 vid=0x0403 pid=0x6010 interface=1
jtag> frequency 100000
jtag> detect
jtag> bsdl path /path/to/bsdl/files
jtag> instruction EXTEST
jtag> shift ir
jtag> dr  <bit pattern for boundary register>
```
Jy benodig die toestel se BSDL om die bitvolgorde van die grensregister te ken. Let daarop dat sommige vervaardigers grensskanderingselle tydens produksie sluit.

## <span class="translation-source-anchor" id="modern-targets-and-notes"></span>Moderne teikens en notas

- ESP32‑S3/C3 bevat ’n ingeboude USB‑JTAG-brug; OpenOCD kan direk via USB kommunikeer sonder ’n eksterne probe. Baie gerieflik vir triage en geheuestortings.<sup>[[2]](#references)</sup>
- RISC‑V-ontfouting (v0.13+) word wyd deur OpenOCD ondersteun; verkies SBA vir geheuetoegang wanneer die kern nie veilig gestop kan word nie.
- Baie MCU’s implementeer ontfoutingsverifikasie en lewensiklustoestande. As JTAG dood lyk maar die kragtoevoer reg is, is die toestel dalk met sekuriteitsversmeltings in ’n geslote toestand geplaas, of vereis dit ’n geverifieerde probe.

## <span class="translation-source-anchor" id="defenses-and-hardening-what-to-expect-on-real-devices"></span>Verdedigingsmaatreëls en verharding (wat om op regte toestelle te verwag)

- Deaktiveer of sluit JTAG/SWD permanent in produksie (bv. STM32 RDP-vlak 2, ESP-eFuses wat PAD JTAG deaktiveer, NXP/Nordic APPROTECT/DPAP).
- Vereis geverifieerde ontfouting (ARMv8.2‑A ADIv6-ontfoutingsverifikasie, OEM-bestuurde uitdaging-en-respons), terwyl vervaardigingstoegang behoue bly.
- Moenie maklik bereikbare toetspads aanlê nie; versteek toetsvia’s, verwyder of plaas weerstande om die TAP te isoleer, en gebruik verbindings met ’n sleutelgleuf of pogo-pen-toebehore.
- Ontfoutingslot tydens aanskakeling: plaas die TAP agter vroeë ROM wat veilige selflaai afdwing.

Vir ander bordkoppelvlakke en seinontledingstake, gebruik die [Hardware Hacking-oorsig](README.md).

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [OpenOCD-gebruikersgids – JTAG-opdragte en -konfigurasie](https://openocd.org/doc-release/html/JTAG-Commands.html)
- [2] [Espressif ESP32‑S3 JTAG-ontfouting (USB‑JTAG, OpenOCD-gebruik)](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/jtag-debugging/)
- [3] [JTAGenum – JTAG-penuitlegskandeerder gebaseer op Arduino](https://github.com/cyphunk/JTAGenum)
- [4] [VoidStar Security — JTAG-inbraak met ’n Raspberry Pi](https://voidstarsec.com/blog/jtag-pifex)
- [5] [gremwell/go-jtagenum — GPIO JTAG-opsporing](https://github.com/gremwell/go-jtagenum)
- [6] [OpenOCD-gebruikersgids — Konfigurasie van ontfoutingsadapter](https://openocd.org/doc-release/html/Debug-Adapter-Configuration.html)
- [7] [IEEE 1149.1-werkgroep — JTAG en grensskandering](https://sagroups.ieee.org/1149/1/)
- [8] [JTAGulator-dokumentasie](https://github.com/grandideastudio/jtagulator/wiki)
- [9] [JTAGenum — Arduino JTAG-penne-enumerasie](https://github.com/cyphunk/JTAGenum/)
- [10] [Arm — Ontfoutkoppelvlakke met min penne vir stelsels met veelvuldige toestelle](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [11] [Tag-Connect — Voetspore vir ontfoutings- en programmeringskabels](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
