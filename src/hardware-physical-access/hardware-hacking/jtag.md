# <span class="translation-source-anchor" id="jtag-and-swd"></span>JTAG i SWD

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="jtag-and-boundary-scan"></span>JTAG i skeniranje granica

JTAG (IEEE 1149.1) podržava testiranje skeniranjem granica pomoću ćelija postavljenih oko I/O pinova uređaja. Mnogi procesori takođe omogućavaju pristup funkcijama za otklanjanje grešaka specifičnim za proizvođača putem istog Test Access Port-a (TAP); skeniranje granica i otklanjanje grešaka u CPU-u povezane su primene JTAG-a, ali nisu sinonimi.<sup>[[7]](#references)</sup>

JTAG standard definiše **određene komande za sprovođenje skeniranja granica**, uključujući sledeće:

- **BYPASS** bira jednobitni registar za zaobilaženje, kako bi se drugim uređajima u lancu za skeniranje moglo pristupiti uz minimalno dodatno opterećenje.
- **SAMPLE/PRELOAD** beleži vrednosti pinova tokom normalnog rada i može unapred da učita registar za skeniranje granica pre druge instrukcije.
- **EXTEST** postavlja i očitava stanja pinova.

Može da podrži i druge komande, kao što su:

- **IDCODE** za identifikaciju uređaja
- **INTEST** za interno testiranje uređaja

Na ove instrukcije možete naići pri korišćenju alata kao što je JTAGulator.

### <span class="translation-source-anchor" id="the-test-access-port"></span>Test Access Port

**Test Access Port (TAP)** omogućava pristup JTAG logici za testiranje komponente. Potrebna su četiri signala, a `TRST` je opcionalan:<sup>[[7]](#references)</sup>

- Ulaz za takt testiranja (**TCK**) TCK je **takt** koji određuje koliko često će TAP kontroler izvršiti jednu radnju (drugim rečima, preći u sledeće stanje automata stanja).
- Ulaz za izbor režima testiranja (**TMS**) TMS upravlja **konačnim automatom stanja**. Pri svakom taktu, JTAG TAP kontroler uređaja proverava napon na pinu TMS. Ako je napon ispod određenog praga, signal se smatra niskim i tumači kao 0; ako je iznad određenog praga, smatra se visokim i tumači kao 1.
- Ulaz za testne podatke (**TDI**) serijski unosi instrukciju ili testne podatke u izabrani TAP registar. IEEE 1149.1 definiše ponašanje TAP-a pri prenosu, dok proizvođači definišu opcionalne instrukcije i registre za otklanjanje grešaka.
- Izlaz za testne podatke (**TDO**) TDO je pin koji šalje **podatke iz čipa**.
- Ulaz za resetovanje testa (**TRST**) Opcionalni TRST resetuje konačni automat stanja **u poznato ispravno stanje**. Umesto toga, ako se TMS drži na 1 tokom pet uzastopnih taktova, dolazi do resetovanja, baš kao da se koristi pin TRST, zbog čega je TRST opcionalan.

Ponekad ćete moći da pronađete te pinove označene na PCB-u. U drugim slučajevima ćete možda morati da ih **pronađete**.

## <span class="translation-source-anchor" id="serial-wire-debug-swd"></span>Serijsko otklanjanje grešaka putem žice (SWD)

SWD je Arm-ov dvopinski interfejs za otklanjanje grešaka zasnovan na paketima.<sup>[[10]](#references)</sup>

Interfejs koristi dvosmerni **SWDIO** za podatke i **SWCLK** za takt. Mnogi uređaji implementiraju **Serijski port za otklanjanje grešaka putem žice/JTAG (SWJ-DP)** , koji omogućava izbor između SWD-a i JTAG-a na zajedničkim pinovima.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="safer-pin-hunting-and-hardware-setup"></span>Bezbednije pronalaženje pinova i podešavanje hardvera

- Najpre multimetrom pronađite Vtref i GND. Mnogi adapteri zahtevaju Vtref za podešavanje I/O napona.
- Konverzija nivoa: prednost dajte dvosmernim konvertorima nivoa namenjenim za push-pull signale (JTAG linije nisu open-drain). Izbegavajte I2C konvertore sa automatskim određivanjem smera za JTAG.
- Korisni adapteri: FT2232H/FT232H pločice (npr. Tigard), CMSIS-DAP, J-Link, ST-LINK (specifičan za proizvođača), ESP-USB-JTAG (na ESP32-Sx). Povežite najmanje TCK, TMS, TDI, TDO, GND i Vtref; po želji i TRST i SRST.

Kod nedokumentovanog konektora, pronađite GND proverom kontinuiteta do poznate uzemljene površine **dok je ciljna ploča bez napajanja**. Nakon prebacivanja multimetra u režim merenja napona i uključivanja napajanja, nemojte svaki pin na visokom nivou smatrati Vtref: visoki nivoi na digitalnim ulazima mogu na multimetru izgledati slično. Pratite vodove potencijalnog napajanja do obližnjih kondenzatora za razdvajanje i uporedite njihove talasne oblike pri uključivanju i isključivanju napajanja na osciloskopu. Sporiji porast ili pad napona u obliku karakterističnom za kondenzator ukazuje na vod napajanja/referentnog napona, ali pre povezivanja sonde sa konverzijom nivoa proverite napon i ožičenje. Na PiFex-u se spoljna referenca nižeg napona za ciljnu ploču može izabrati preko `VCCA_IN`, umesto podrazumevanog podešavanja od 3,3 V.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="identifying-jtag-pins"></span>Prepoznavanje JTAG pinova

Brza, namenski napravljena, ali relativno skupa opcija za otkrivanje JTAG portova je **JTAGulator**, koji može da prepozna i raspored UART pinova.<sup>[[8]](#references)</sup>

Ima **24 kanala** koja se mogu povezati sa ispitnim tačkama na ploči. Ispituje moguće kombinacije pinova pomoću **IDCODE** i **BYPASS** skeniranja i prikazuje kanale koji odgovaraju otkrivenim JTAG signalima.

Jeftiniji, ali znatno sporiji način za prepoznavanje rasporeda JTAG pinova jeste korišćenje programa [**JTAGenum**](https://github.com/cyphunk/JTAGenum/) učitanog na mikrokontroler kompatibilan sa Arduinom.

Uz **JTAGenum**, najpre odredite pinove mikrokontrolera za ispitivanje koji će se koristiti za enumeraciju. Pogledajte raspored pinova, pa ih povežite sa mogućim ispitnim tačkama na ciljnoj ploči.<sup>[[9]](#references)</sup>

**Treći način** za prepoznavanje JTAG pinova jeste **pregledanje PCB-a** radi pronalaženja poznatog otiska. Neke ploče imaju otisak **Tag-Connect** , mada je Tag-Connect sistem konektora koji može da prenosi JTAG, SWD, UART ili neki drugi interfejs — sam po sebi ne dokazuje da su pinovi JTAG. Zatim se pomoću tehničkih listova komponenti i merenja kontinuiteta mogu prepoznati stvarni signali.<sup>[[11]](#references)</sup>

### JTAGenum

**JTAGenum** je alat koji možete učitati na MCU kompatibilan sa Arduinom ili, eksperimentalno, na Raspberry Pi, kako biste metodom grube sile otkrili nepoznate rasporede JTAG pinova i izvršili enumeraciju registara instrukcija.<sup>[[3]](#references)</sup>

- Arduino: povežite digitalne pinove D2–D11 sa najviše 10 sumnjivih JTAG podložaka/ispitnih tačaka, a GND na Arduinu sa GND-om ciljne ploče. Napajajte ciljnu ploču zasebno, osim ako znate da je naponska linija bezbedna. Prednost dajte logici od 3,3 V (npr. Arduino Due) ili koristite konvertor nivoa/serijske otpornike pri ispitivanju ciljnih ploča od 1,8–3,3 V.
- Raspberry Pi: verzija za Pi izlaže manje upotrebljivih GPIO pinova (zato skeniranje traje duže); proverite repozitorijum za aktuelni raspored pinova i ograničenja.

Kada se program upiše, otvorite serijski monitor na 115200 bauda i pošaljite `h` za pomoć. Uobičajeni postupak:

- `l` pronađite povratne petlje da biste izbegli lažno pozitivne rezultate
- `r` po potrebi uključite ili isključite interne pull-up otpornike
- `s` skeniranje TCK/TMS/TDI/TDO (a ponekad i TRST/SRST)
- `y` gruba pretraga IR-a radi otkrivanja nedokumentovanih opkoda
- `x` snimak stanja pinova pomoću graničnog skeniranja

![JTAG - JTAGenum: x snimak stanja pinova pomoću graničnog skeniranja](<../../images/image (939).png>)

![JTAG - JTAGenum: x snimak stanja pinova pomoću graničnog skeniranja](<../../images/image (578).png>)

![JTAG - JTAGenum: x snimak stanja pinova pomoću graničnog skeniranja](<../../images/image (774).png>)



Ako se pronađe važeći TAP, videćete redove koji počinju sa `FOUND!` i označavaju otkrivene pinove.

#### <span class="translation-source-anchor" id="jtagenum-safety-tips"></span>Bezbednosni saveti za JTAGenum

- Uvek povežite zajedničko uzemljenje i nikada ne dovodite nepoznate pinove iznad Vtref ciljnog uređaja. Ako niste sigurni, dodajte serijske otpornike od 100–470 Ω na pinove koji se proveravaju.
- Ako uređaj koristi SWD/SWJ umesto četvorožičnog JTAG-a, JTAGenum ga možda neće detektovati; isprobajte SWD alate ili adapter koji podržava SWJ-DP.

### <span class="translation-source-anchor" id="gpio-pin-discovery-with-go-jtagenum"></span>Otkrivanje GPIO pinova pomoću go-jtagenum

Na napajanom ciljnom uređaju sa proverenim zajedničkim uzemljenjem i kompatibilnim I/O naponom, `go-jtagenum` može da pronađe moguće JTAG signale na GPIO pinovima Raspberry Pi-ja. JSON objekat `-pins` povezuje oznake sa **GPIO brojevima**, a ne sa fizičkim položajima na konektoru.<sup>[[5]](#references)</sup> U primeru SSD-a, prvo IDCODE skeniranje prijavilo je i neverovatno dugačak niz promenljivih vrednosti: promenljiva linija koja bi mogla biti TDO sama po sebi nije dokaz važećeg TAP-a. Ponovo proverite uverljiv rezultat pomoću BYPASS skeniranja, koje pomera poznati niz bitova od TDI-ja kroz jednobitni bajpas-registar do TDO-ja.<sup>[[4]](#references)</sup>

```bash
PINS='{ "pin2": 2, "pin3": 3, "pin9": 9, "pin10": 10, "pin14": 14, "pin15": 15 }'
go-jtagenum -pins "$PINS" -command scan_idcode -delay-tck 50
go-jtagenum -pins "$PINS" -command scan_bypass -delay-tck 50
```

Na toj ploči BYPASS je potvrdio `TCK=10`, `TMS=14`, `TDI=9` i `TDO=15`; dodatni pinovi bili su samo **mogući** kandidati za nTRST. Ako kandidat vraća samo nule ili nedosledan obrazac, proverite kontakt, napajanje ciljnog uređaja, pull-up otpornike, i kašnjenja takta/resetovanja pre nego što mu dodelite signal.<sup>[[4]](#references)[[5]](#references)</sup> Alat prihvata i `-known-pins` sa `test_bypass` za ponovno testiranje oporavljenog mapiranja.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="characterize-an-undocumented-tap-with-urjtag"></span>Karakterizacija nedokumentovanog TAP-a pomoću UrJTAG-a

Otkriveni raspored pinova ne otkriva opkode registra instrukcija (IR) ni širine registara podataka (DR) potrebne za otklanjanje grešaka. Uz verziju UrJTAG-a koja podržava Raspberry Pi GPIO kabl, postavite oporavljeno mapiranje i pokrenite `idcode`, `detect`, a zatim `discover`. Primer SSD-a vratio je jedan TAP, četvorobitni IR i različite širine DR-a za različite vrednosti IR-a. Dužina DR-a `-1` ili poruka „TDO zaglavljen na 0” nije upotrebljiva definicija registra; proverite tajming, ožičenje i izabranu instrukciju umesto da mu dodelite širinu.<sup>[[4]](#references)</sup>

```text
jtag> cable gpio tck=10 tdi=9 tms=14 tdo=15
jtag> idcode
jtag> detect
jtag> discover
```

Ovo je izviđanje TAP-a, a ne automatska identifikacija CPU-a: uporedite dobijeni IDCODE sa dokumentacijom uređaja i podržanim OpenOCD ciljnim uređajima. UrJTAG-ova lokalna baza proizvođača može da označi nepoznatim ID koji je inače važeći.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="first-contact-with-openocd-scan-and-idcode"></span>Prvi kontakt sa OpenOCD-om (skeniranje i IDCODE)

OpenOCD je de fakto OSS za JTAG/SWD. Uz podržani adapter možete skenirati lanac i pročitati IDCODE vrednosti:<sup>[[1]](#references)</sup>

- Generički primer sa J-Linkom:
```
openocd -f interface/jlink.cfg -c "transport select jtag; adapter speed 1000" \
  -c "init; scan_chain; shutdown"
```
- Ugrađeni USB-JTAG na ESP32-S3 (nije potrebna spoljašnja sonda):<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg -c "init; scan_chain; shutdown"
```
### <span class="translation-source-anchor" id="notes"></span>Napomene

- Ako dobijate IDCODE „sve jedinice/nule“, proverite ožičenje, napajanje, Vtref i da li su osigurači/option bytes zaključali port.
- Pogledajte OpenOCD komande niskog nivoa `irscan`/`drscan` za ručnu interakciju sa TAP-om pri povezivanju nepoznatih lanaca.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bring-an-undocumented-target-into-openocd"></span>Dodavanje nedokumentovanog ciljnog uređaja u OpenOCD

Kada su poznati TAP ID i dužina IR-a, pregledajte OpenOCD skripte `cpu/`, `target/` i `board/` da biste pronašli **odgovarajuću arhitekturu CPU-a**, a zatim napravite zasebne konfiguracije adaptera i cilja.<sup>[[4]](#references)[[6]](#references)</sup> Sledeće mapiranje GPIO-a na Pi-ju i cilj ARCv2 predstavljaju provereni SSD primer, a ne univerzalnu JTAG konfiguraciju. Izbor cilja ARC i postavke za otklanjanje grešaka bili su pretpostavke koje su uspele na ovom uređaju; na drugoj ploči zamenite ih izmerenim ID-om i dužinom IR-a ciljnog uređaja, njegovom arhitekturom i brojevima GPIO pinova.<sup>[[4]](#references)</sup>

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

Pokrenite `openocd -f raspberrypi-io.cfg -f target.cfg` i potvrdite da je ispitivanje TAP-a uspešno pre čitanja memorije. Primer je otvorio Telnet na portu `4444` i GDB server na portu `3333`; samo prepoznavanje IDCODE-a ne dokazuje da izabrani cilj CPU-a može da se ispituje ili da mu se otklanjaju greške.<sup>[[4]](#references)</sup> GPIO pinovi Raspberry Pi-ja ne moraju biti pinovi označeni kao JTAG na razvojnoj ploči kada adapter podržava preslikavanje pomoću `adapter gpio`.<sup>[[4]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="halting-the-cpu-and-dumping-memoryflash"></span>Zaustavljanje CPU-a i pravljenje ispisa memorije/flash memorije

Kada se TAP prepozna i izabere skripta ciljnog uređaja, možete zaustaviti jezgro i napraviti ispis regiona memorije ili interne flash memorije. Primeri (prilagodite cilj, početne adrese i veličine):<sup>[[1]](#references)</sup>

- Generički cilj nakon inicijalizacije:
```
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
  -c "init; reset halt; mdw 0x08000000 4; dump_image flash.bin 0x08000000 0x00100000; shutdown"
```
- RISC-V SoC (prednost dajte SBA-u kada je dostupan):
```
openocd -f interface/ftdi/ft232h.cfg -f target/riscv.cfg \
  -c "init; riscv set_prefer_sba on; halt; dump_image sram.bin 0x80000000 0x20000; shutdown"
```
- ESP32-S3, programiranje ili čitanje pomoću OpenOCD pomoćne komande:<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg \
  -c "program_esp app.bin 0x10000 verify exit"
```

### <span class="translation-source-anchor" id="memory-dumping-tips"></span>Saveti za pravljenje ispisa memorije

- Koristite `mdw/mdh/mdb` da proverite ispravnost memorije pre dugih ispisa.
- Za lance sa više uređaja postavite BYPASS na uređajima koji nisu ciljni ili upotrebite datoteku ploče koja definiše sve TAP-ove.

Za nedokumentovanu mapu memorije, istraživanje SSD-a proverilo je ispis od 1 MiB tražeći prepoznatljive stringove kontrolera, a zatim je pomoću GDB-a koji podržava tu arhitekturu, preko OpenOCD-a, pregledalo `$pc`, asemblerski kod i registre. Te adrese dobijene tokom rada usmerile su pravljenje ispisa drugog regiona, koji je proveren u odnosu na odgovarajuće instrukcije u verziji Ghidre sa podrškom za ARC. Sami stringovi su samo provera verovatnosti, a ne dokaz da je slika potpuna ili ispravno mapirana.<sup>[[4]](#references)</sup> Pogledajte [analizu firmvera](../firmware-analysis/) za šire korake statičke analize.

## <span class="translation-source-anchor" id="boundaryscan-tricks-extestsample"></span>Trikovi sa boundary scan-om (EXTEST/SAMPLE)

Čak i kada je pristup CPU-u za otklanjanje grešaka zaključan, boundary scan i dalje može biti dostupan. Pomoću UrJTAG/OpenOCD možete:<sup>[[1]](#references)</sup>
- SAMPLE za snimanje stanja pinova dok sistem radi (otkrivanje aktivnosti magistrale, potvrda mapiranja pinova).
- EXTEST za upravljanje pinovima (npr. bit-bang upravljanje linijama spoljne SPI fleš memorije preko MCU-a radi njenog čitanja van mreže, ako ožičenje ploče to omogućava).

Minimalni UrJTAG postupak sa FT2232x adapterom:
```
jtag> cable ft2232 vid=0x0403 pid=0x6010 interface=1
jtag> frequency 100000
jtag> detect
jtag> bsdl path /path/to/bsdl/files
jtag> instruction EXTEST
jtag> shift ir
jtag> dr  <bit pattern for boundary register>
```
Potreban vam je BSDL uređaja da biste znali redosled bitova boundary registra. Imajte u vidu da neki proizvođači zaključavaju boundary-scan ćelije u proizvodnji.

## <span class="translation-source-anchor" id="modern-targets-and-notes"></span>Savremeni ciljni uređaji i napomene

- ESP32‑S3/C3 imaju ugrađen USB‑JTAG most; OpenOCD može da komunicira direktno preko USB-a bez spoljne sonde. Veoma zgodno za trijažu i pravljenje ispisa.<sup>[[2]](#references)</sup>
- OpenOCD široko podržava RISC‑V otklanjanje grešaka (v0.13+); dajte prednost SBA pristupu memoriji kada jezgro ne može bezbedno da se zaustavi.
- Mnogi MCU-i imaju autentifikaciju za otklanjanje grešaka i stanja životnog ciklusa. Ako JTAG ne reaguje, a napajanje je ispravno, uređaj je možda fuzionisan u zatvoreno stanje ili je potrebna autentifikovana sonda.

## <span class="translation-source-anchor" id="defenses-and-hardening-what-to-expect-on-real-devices"></span>Odbrane i ojačavanje bezbednosti (šta očekivati na stvarnim uređajima)

- Trajno onemogućite ili zaključajte JTAG/SWD u proizvodnji (npr. STM32 RDP nivo 2, ESP eFuse-ovi koji onemogućavaju PAD JTAG, NXP/Nordic APPROTECT/DPAP).
- Zahtevajte autentifikovano otklanjanje grešaka (ARMv8.2‑A ADIv6 Debug Authentication, OEM-om upravljana provera izazov-odgovor), uz očuvanje pristupa za proizvodnju.
- Nemojte postavljati lako dostupne testne padove; sakrijte testne via-otvore, uklonite/ugradite otpornike da biste izolovali TAP i koristite konektore sa mehaničkim ključem ili testne naprave sa opružnim iglicama.
- Zaključavanje otklanjanja grešaka pri uključivanju: blokirajte TAP pomoću ranog ROM-a koji sprovodi bezbedno pokretanje.

Za druge interfejse na ploči i zadatke analize signala koristite [pregled hardverskog hakovanja](README.md).

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [OpenOCD korisnički vodič – JTAG komande i konfiguracija](https://openocd.org/doc-release/html/JTAG-Commands.html)
- [2] [JTAG otklanjanje grešaka na Espressif ESP32‑S3 (USB‑JTAG, korišćenje OpenOCD-a)](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/jtag-debugging/)
- [3] [JTAGenum – skener rasporeda JTAG pinova zasnovan na Arduinu](https://github.com/cyphunk/JTAGenum)
- [4] [VoidStar Security — JTAG hakovanje pomoću Raspberry Pi-ja](https://voidstarsec.com/blog/jtag-pifex)
- [5] [gremwell/go-jtagenum — enumeracija JTAG-a preko GPIO-a](https://github.com/gremwell/go-jtagenum)
- [6] [OpenOCD korisnički vodič — konfiguracija adaptera za otklanjanje grešaka](https://openocd.org/doc-release/html/Debug-Adapter-Configuration.html)
- [7] [Radna grupa IEEE 1149.1 — JTAG i boundary scan](https://sagroups.ieee.org/1149/1/)
- [8] [JTAGulator dokumentacija](https://github.com/grandideastudio/jtagulator/wiki)
- [9] [JTAGenum — određivanje JTAG pinova pomoću Arduina](https://github.com/cyphunk/JTAGenum/)
- [10] [Arm — interfejsi za otklanjanje grešaka sa malim brojem pinova za sisteme sa više uređaja](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [11] [Tag-Connect — otisci kablova za otklanjanje grešaka i programiranje](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
