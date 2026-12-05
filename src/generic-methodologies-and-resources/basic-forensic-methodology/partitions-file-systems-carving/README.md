# <span class="translation-source-anchor" id="partitionsfile-systemscarving"></span>Partisies/Lêerstelsels/Carving

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="partitions"></span>Partisies

’n Skyf kan verskeie **partisies** bevat: logiese reekse blokke, nie fisies afsonderlike berging nie. Partisiebeginsels en -lengtes word in **logiese sektore** gemeet; moenie aanneem dat elke beeld 512-greepsektore gebruik nie, want 4096-greepsektore bestaan ook.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="mbr-master-boot-record"></span>MBR (meesterlaairekord)

Die MBR beslaan die eerste logiese sektor (LBA 0); sy vier 16-greep-partisie-inskrywings begin by greep 446. Die voorafgaande gebied bevat selflaaikode en kan ’n skyfhandtekening insluit.<sup>[[4]](#references)</sup>\
Dit laat tot **4 partisies** toe (hoogstens **slegs 1** kan aktief/**selflaaibaar** wees). As jy egter meer partisies benodig, kan jy **uitgebreide partisies** gebruik. Die laaste **twee grepe** van die 512-greep-MBR is die selflaaihandtekening **0x55 0xAA**. Slegs een partisie kan as aktief gemerk word.\
Met 512-greep-logiese sektore beperk MBR se 32-bis-sektorvelde adresseerbaarheid tot ongeveer **2 TiB** (2,2 TB).<sup>[[4]](#references)</sup>

![Partisies - MBR (meesterlaairekord): MBR laat hoogstens 2,2 TB toe](<../../../images/image (350).png>)

![Partisies - MBR (meesterlaairekord): MBR laat hoogstens 2,2 TB toe](<../../../images/image (304).png>)

Van **grepe 440 tot 443** van die MBR kan jy die **Windows-skyfhandtekening** vind (indien Windows gebruik word). Die logiese skyfletter van die hardeskyf hang af van die Windows-skyfhandtekening. As jy hierdie handtekening verander, kan dit voorkom dat Windows selflaai (nutsmiddel: [**Active Disk Editor**](https://www.disk-editor.org/index.html)).

![Partisies - MBR (meesterlaairekord): Van grepe 440 tot 443 van die MBR kan jy die Windows-skyfhandtekening vind (indien Windows gebruik word). Die logiese skyfletter van die hardeskyf...](<../../../images/image (310).png>)

**Formaat**

| Afwyking      | Lengte     | Item                |
| ----------- | ---------- | ------------------- |
| 0 (0x00)    | 446(0x1BE) | Selflaaikode           |
| 446 (0x1BE) | 16 (0x10)  | Eerste partisie     |
| 462 (0x1CE) | 16 (0x10)  | Tweede partisie    |
| 478 (0x1DE) | 16 (0x10)  | Derde partisie     |
| 494 (0x1EE) | 16 (0x10)  | Vierde partisie    |
| 510 (0x1FE) | 2 (0x2)    | Handtekening 0x55 0xAA |

**Partisierekordformaat**

| Verskuiwing    | Lengte   | Item                                                   |
| --------- | -------- | ------------------------------------------------------ |
| 0 (0x00)  | 1 (0x01) | Aktiewe vlag (0x80 = selflaaibaar)                          |
| 1 (0x01)  | 1 (0x01) | Beginkop                                             |
| 2 (0x02)  | 1 (0x01) | Beg sektor (bisse 0-5); boonste bisse van silinder (6-7) |
| 3 (0x03)  | 1 (0x01) | Laagste 8 bisse van beginsilinder                           |
| 4 (0x04)  | 1 (0x01) | Partisietipekode (0x83 = Linux)                     |
| 5 (0x05)  | 1 (0x01) | Eindkop                                               |
| 6 (0x06)  | 1 (0x01) | Eindsektor (bisse 0-5); boonste bisse van silinder (6-7)   |
| 7 (0x07)  | 1 (0x01) | Laagste 8 bisse van eindsilinder                             |
| 8 (0x08)  | 4 (0x04) | Sektore vóór die partisie (little endian)            |
| 12 (0x0C) | 4 (0x04) | Sektore in die partisie                                   |

Om ’n partisie in ’n MBR-beeld van ’n hele skyf te inspekteer, bepaal eers die begin-LBA en logiese sektorgrootte. `mount` neem ’n **greepverskuiwing**, nie ’n LBA nie; die voorbeeld hieronder is slegs geldig vir ’n beeld met 512-greep-sektore waarvan die partisie by LBA 63 begin. Vir onbetroubare beelde of joernaallêerstelsels, gebruik eerder die geïsoleerde, leesalleen-werkvloei in [Beeldverkryging en montering](../image-acquisition-and-mount.md).<sup>[[5]](#references)[[11]](#references)</sup>

![Partisies - MBR (Master Boot Record): Om ’n MBR in Linux te monteer, moet jy eers die beginverskuiwing bepaal (jy kan fdisk en die p-opdrag gebruik)](<../../../images/image (413) (3) (3) (3) (2) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1).png>)

```bash
mmls -b 512 /path/to/image.dd  # Confirm the start LBA from this image
sudo mount -o ro,loop,offset=$((63 * 512)),noatime /path/to/image.dd /media/part/
```

**LBA (logiese blokadressering)**

**Logiese blokadressering** (**LBA**) is ’n algemene skema wat gebruik word om die **ligging van blokke** data op rekenaarbergingstoestelle aan te dui, gewoonlik sekondêre bergingstelsels soos hardeskywe. LBA is ’n besonder eenvoudige lineêre adresseringskema; **blokke word met ’n heelgetalindeks geïdentifiseer**, waar die eerste blok LBA 0 is, die tweede LBA 1, ensovoorts.

### <span class="translation-source-anchor" id="gpt-guid-partition-table"></span>GPT (GUID-partisietabel)

Die GUID-partisietabel (GPT) stoor ’n unieke GUID vir elke partisie en gebruik primêre en rugsteunmetadata. Die uitleg daarvan verskil soos volg van MBR:<sup>[[4]](#references)</sup>

- **Ligging en grootte**: LBA 0 bevat ’n **beskermende MBR**. Die primêre GPT-opskrif is by LBA 1; die partisietabelinskrywingskikking volg daarop, en ’n rugsteunkikking en -opskrif is aan die einde van die skyf. GPT gebruik 64-bis-LBA-velde, terwyl MBR-partisie-inskrywings 32-bis-LBA-velde gebruik.
- **Partisiebeperkings**: ’n Algemene inskrywingskikking van 16 KiB bevat **128 inskrywings van 128 grepe**, maar die aantal inskrywings word in die opskrif aangeteken en is nie deur GPT vasgestel nie. Die adresseerbare grootte hang ook van die logiese sektorgrootte af (ongeveer **9,4 ZB** met 512-grepe-sektore).<sup>[[4]](#references)</sup>
- **Partisiename**: Bied die moontlikheid om partisies met tot 36 Unicode-karakters te benoem.

**Dataweerbaarheid en herstel**:

- **Redundansie**: Anders as MBR, beperk GPT partisie- en selflaaidata nie tot een plek nie. Dit dupliseer hierdie data oor die skyf, wat data-integriteit en -weerbaarheid verbeter.
- **Sikliese oortolligheidstoets (CRC)**: Die opskrif en partisietabelinskrywingskikking het elk ’n CRC32. ’n CRC bespeur teenstrydighede; dit monitor nie die skyf deurlopend nie en herstel dit ook nie self nie. As die primêre kopie ongeldig is, valideer die rugsteun by die laaste LBA voordat jy enige herstel op ’n werkkopie uitvoer.<sup>[[4]](#references)</sup>

**Beskermende MBR (LBA0)**:

- GPT handhaaf terugwaartse versoenbaarheid deur middel van ’n beskermende MBR. Hierdie kenmerk is in die ouer MBR-ruimte, maar is ontwerp om te voorkom dat ouer MBR-gebaseerde nutsprogramme GPT-skywe per ongeluk oorskryf, en beskerm sodoende die data-integriteit op GPT-geformateerde skywe.

![GPT-skyfuitleg met ’n beskermende MBR, die primêre partisietabel en die rugsteuntabel aan die einde van die skyf](<../../../images/image (1062).png>)

Kbolino / Scorpiuss · [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:GUID_Partition_Table_Scheme.svg) · [CC BY-SA 2.5](https://creativecommons.org/licenses/by-sa/2.5/) · PNG, 240 × 330.

**Hibriede MBR (LBA 0 + GPT)**

[Uit Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

In bedryfstelsels wat **GPT-gebaseerde selflaai deur BIOS** -dienste eerder as EFI ondersteun, kan die eerste sektor steeds gebruik word om die eerste fase van die **selflaaiprogram** -kode te stoor, maar dit word **aangepas** om **GPT** -**partisies** te herken. Die selflaaiprogram in die MBR moenie ’n sektorgrootte van 512 grepe aanneem nie.

**Partisietabelopskrif (LBA 1)**

[Uit Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

Die partisietabelkop definieer die bruikbare blokke op die skyf. Dit definieer ook die aantal en grootte van die partisiesinskrywings waaruit die partisietabel bestaan (offsette 80 en 84 in die tabel).

| Verskuiwing    | Lengte   | Inhoud                                                                                                                                                                     |
| --------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0 (0x00)  | 8 grepe  | Handtekening ("EFI PART", 45h 46h 49h 20h 50h 41h 52h 54h of 0x5452415020494645ULL[ ](https://en.wikipedia.org/wiki/GUID_Partition_Table#cite_note-8)op little-endian-masjiene) |
| 8 (0x08)  | 4 grepe  | Hersiening 1.0 (00h 00h 01h 00h) vir UEFI 2.8                                                                                                                                  |
| 12 (0x0C) | 4 grepe  | Kopgrootte in little-endian (in grepe, gewoonlik 5Ch 00h 00h 00h of 92 grepe)                                                                                                 |
| 16 (0x10) | 4 grepe  | [CRC32](https://en.wikipedia.org/wiki/CRC32) van die kop (offset +0 tot by kopgrootte) in little-endian, met hierdie veld op nul gestel tydens berekening                             |
| 20 (0x14) | 4 grepe  | Gereserveer; moet nul wees                                                                                                                                                       |
| 24 (0x18) | 8 grepe  | Huidige LBA (ligging van hierdie kopkopie)                                                                                                                                   |
| 32 (0x20) | 8 grepe  | Rugsteun-LBA (ligging van die ander kopie van die kopskrif)                                                                                                                               |
| 40 (0x28) | 8 grepe  | Eerste bruikbare LBA vir partisies (laaste LBA van primêre partisietabel + 1)                                                                                                       |
| 48 (0x30) | 8 grepe  | Laaste bruikbare LBA (eerste LBA van sekondêre partisietabel − 1)                                                                                                                    |
| 56 (0x38) | 16 grepe | Skyf-GUID in gemengde endian-formaat                                                                                                                                                    |
| 72 (0x48) | 8 grepe  | Begin-LBA van ’n skikking met partisiesinskrywings (altyd 2 in die primêre kopie)                                                                                                     |
| 80 (0x50) | 4 grepe  | Aantal partisiesinskrywings in die skikking                                                                                                                                         |
| 84 (0x54) | 4 grepe  | Grootte van ’n enkele partisiesinskrywing (gewoonlik 80h of 128)                                                                                                                        |
| 88 (0x58) | 4 grepe  | CRC32 van partisiesinskrywingskikking in little-endian-formaat                                                                                                                            |
| 92 (0x5C) | \*       | Gereserveer; moet nul wees vir die res van die blok (420 grepe vir ’n sektorgrootte van 512 grepe; maar kan meer wees met groter sektorgroottes)                                      |

**Partisie-inskrywings (LBA 2–33)**

| GUID-partisie-inskrywingsformaat |          |                                                                                                               |
| --------------------------- | -------- | ------------------------------------------------------------------------------------------------------------- |
| Verskuiwing                      | Lengte   | Inhoud                                                                                                      |
| 0 (0x00)                    | 16 grepe | [Partisietipe-GUID](https://en.wikipedia.org/wiki/GUID_Partition_Table#Partition_type_GUIDs) (gemengde endianness) |
| 16 (0x10)                   | 16 grepe | Unieke partisie-GUID (gemengde endianness)                                                                          |
| 32 (0x20)                   | 8 grepe  | Eerste LBA ([little-endian](https://en.wikipedia.org/wiki/Little_endian))                                      |
| 40 (0x28)                   | 8 grepe  | Laaste LBA (inklusief, gewoonlik onewe)                                                                             |
| 48 (0x30)                   | 8 grepe  | Kenmerkvlae (bv. bit 60 dui leesalleen aan)                                                               |
| 56 (0x38)                   | 72 grepe | Partisienaam (36 [UTF-16](https://en.wikipedia.org/wiki/UTF-16)LE-kode-eenhede)                               |

**Partisietipes**

![MBR (Master Boot Record) - GPT (GUID Partition Table): 56 (0x38) | 72 grepe | Partisienaam (36 UTF-16LE-kode-eenhede)](<../../../images/image (83).png>)

Meer partisietipes in [https://en.wikipedia.org/wiki/GUID_Partition_Table](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="inspecting"></span>Inspeksie

Nadat jy die forensiese beeld met [**ArsenalImageMounter**](https://arsenalrecon.com/downloads/) gemonteer het, kan jy die eerste sektor met die Windows-program [**Active Disk Editor**](https://www.disk-editor.org/index.html) inspekteer. In die volgende beeld is ’n **MBR** op **sektor 0** opgespoor en geïnterpreteer:

![GPT (GUID Partition Table) - Inspeksie: Nadat jy die forensiese beeld met ArsenalImageMounter gemonteer het, kan jy die eerste sektor met die Windows-program Active Disk Editor inspekteer. In die...](<../../../images/image (354).png>)

Vir GPT, soek die _EFI PART_ -handtekening in die primêre kopskrif by **LBA 1**; LBA 0 bevat steeds die beskermende MBR.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="finding-data-outside-listed-partitions"></span>Vind data buite gelyste partisies

’n Geskrapte partisie-inskrywing of ’n doelbewus ongebruikte gaping kan ’n lêerstelsel buite die huidige partisiekaart laat. Op ’n **geverifieerde rou werkskopie**, lys ongeallokeerde reekse en toets dan ’n moontlike begin-LBA as ’n lêerstelsel. `mmls` en `fsstat` gebruik **sektorverskuiwings**; gee albei die werklike logiese sektorgrootte. Moenie GPT-metadata-sektore vir ’n versteekte volume aansien nie.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
mmls -b 512 -A disk.img                # Unallocated ranges: Start and Length
fsstat -b 512 -o 2048 disk.img       # Replace 2048 with a candidate Start LBA
```

As `fsstat` nie ’n lêerstelsel by die begin van die gaping kan identifiseer nie, gebruik TestDisk **Analyse → Quick Search**, en daarna **Deeper Search** indien nodig. Druk `P` op ’n moontlike kandidaat om lêers te inspekteer; moenie **Write** op bewysmateriaal kies nie. Op GPT-beelde kontroleer `sgdisk --verify disk.img` CRC’s en die ooreenstemming tussen die hoof- en rugsteunkopskrif, maar ’n rugsteunkopskrif kan ná herpartitionering verouderd wees, dus moet jy kandidaatgrense met lêerstelselstrukture bevestig voordat jy herstel.<sup>[[9]](#references)[[10]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="file-systems"></span>Lêerstelsels

### <span class="translation-source-anchor" id="windows-file-systems-list"></span>Lys van Windows-lêerstelsels

- **FAT12/16**: MSDOS, WIN95/98/NT/200
- **FAT32**: 95/2000/XP/2003/VISTA/7/8/10
- **ExFAT**: 2008/2012/2016/VISTA/7/8/10
- **NTFS**: XP/2003/2008/2012/VISTA/7/8/10
- **ReFS**: 2012/2016

### FAT

Die **FAT (File Allocation Table)** -lêerstelsel is ontwerp rondom sy kernkomponent, die lêertoewysingstabel, wat aan die begin van die volume geleë is. ’n Volume het gewoonlik **twee FAT-kopieë**, hoewel die BPB een toelaat. FAT12/16 plaas die wortelgids in ’n vaste gebied; FAT32 stoor sy wortelgids in die data-area by die tros wat deur `BPB_RootClus` benoem word.<sup>[[7]](#references)</sup>

Die toewysingseenheid is ’n **tros**: `BPB_BytsPerSec × BPB_SecPerClus`, nie noodwendig 512 grepe nie. Die FAT-tipe word bepaal deur die aantal datatrosse, nie deur ’n weergawestring in die selflaaisektor nie. Die grense vir trosgetalle is:<sup>[[7]](#references)</sup>

- **FAT12**: minder as 4 085 datatrosse.
- **FAT16**: 4 085 tot 65 524 datatrosse.
- **FAT32**: minstens 65 525 datatrosse; slegs 28 bisse van elke 32-bis-FAT-inskrywing word vir die trosnommer gebruik.

Die 32-bis-lêergrootteveld beperk ’n gewone lêer tot **2³²−1 grepe** (net minder as 4 GiB).<sup>[[7]](#references)</sup>

Belangrike komponente van die wortelgids, veral vir FAT12 en FAT16, sluit in:

- **Lêer-/vouernaam** (tot 8 karakters)
- **Eienskappe**
- **Skep-, wysigings- en laaste-toegangsdatums**
- **FAT-tabeladres** (wat die begin­tros van die lêer aandui)
- **Lêergrootte**

### EXT

**Ext2** is die algemeenste lêerstelsel vir **nie-joernaalhoudende** partisies (**partisies wat nie veel verander nie**), soos die selflaaipartisie. **Ext3/4** is **joernaalhoudend** en word gewoonlik vir die **oorblywende partisies** gebruik.

## **Metadata**

Sommige lêers bevat metadata. Hierdie inligting handel oor die inhoud van die lêer en kan soms vir ’n ontleder interessant wees, aangesien dit, afhangend van die lêertipe, inligting soos die volgende kan bevat:

- Titel
- Gebruikte MS Office-weergawe
- Outeur
- Datums van skepping en laaste wysiging
- Kameramodel
- GPS-koördinate
- Beeldinligting

Jy kan nutsmiddels soos [**exiftool**](https://exiftool.org) en [**Metadiver**](https://www.easymetadata.com/metadiver-2/) gebruik om die metadata van ’n lêer te kry.

## <span class="translation-source-anchor" id="deleted-files-recovery"></span>**Herstel van geskrapte lêers**

### <span class="translation-source-anchor" id="logged-deleted-files"></span>Geskrapte lêers wat aangeteken is

Soos voorheen gesien is, is daar verskeie plekke waar die lêer steeds gestoor word nadat dit “geskrap” is. Dit is omdat die verwydering van ’n lêer uit ’n lêerstelsel dit gewoonlik net as geskrap merk, maar die data onaangeraak laat. Dan is dit moontlik om die lêerregisters (soos die MFT) te ondersoek en die geskrapte lêers te vind.<sup>[[2]](#references)</sup>

Die bedryfstelsel stoor gewoonlik ook baie inligting oor veranderinge aan die lêerstelsel en rugsteunkopieë, dus is dit moontlik om dit te probeer gebruik om die lêer of soveel moontlik inligting te herstel.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="file-carving"></span>**Lêerkarving**

**Lêerkarving** is ’n tegniek wat probeer om **lêers in die grootmaat data te vind**. Daar is 3 hoofmaniere waarop sulke nutsmiddels werk: **gebaseer op lêertipe-opskrifte en -voettekste**, gebaseer op lêertipes se **strukture** , en gebaseer op die **inhoud** self.

Eenvoudige karving op grond van opskrifte en voettekste neem aan dat blokke aaneenlopend is, en kan slegs ’n fragment teruggee wanneer ’n lêer opgebreek is. Dit is nie ’n absolute beperking nie: PhotoRec het ’n SVE-intensiewe **Paranoid → bruteforce** -opsie vir sommige gefragmenteerde JPEG’s, terwyl fragmentherstel met formaatbewustheid ander ondersteunde tipes kan herstel. Sien [lêerkarving- en herstelhulpmiddels](file-data-carving-recovery-tools.md#scalpel3-fragmented-carving) vir ’n huidige werkvloei vir fragmentherstel.<sup>[[8]](#references)</sup>

Daar is verskeie nutsmiddels wat jy vir lêerkarving kan gebruik deur die lêertipes aan te dui waarna jy wil soek


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="data-stream-carving"></span>Datastroom **C**arving

Datastroomkarving is soortgelyk aan lêerkarving, maar **in plaas daarvan om na volledige lêers te soek, soek dit na interessante fragmente** van inligting.\
Byvoorbeeld, in plaas daarvan om na ’n volledige lêer te soek wat aangetekende URL’s bevat, sal hierdie tegniek na URL’s soek.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="secure-deletion"></span>Veilige skrapping

Dit is natuurlik moontlik om lêers en dele van die logboeke daaroor **“veilig” te verwyder**. Byvoorbeeld, dit is moontlik om die **inhoud te oorskryf** met gemorsdata, en dan die **logboeke** oor die lêer uit die **$MFT** en **$LOGFILE** te **verwyder** , en die **Volume Shadow Copies te verwyder**.<sup>[[3]](#references)</sup>\
Jy sal dalk opmerk dat daar selfs ná hierdie handeling **ander dele kan wees waar die bestaan van die lêer steeds aangeteken is**, en dit is waar; dit is deel van die forensiese deskundige se werk om hulle te vind.



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [GUID-partisietabel - Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table)
- [2] [Hoe om NTFS $I30 (gids)-inskrywings te skandeer vir bewyse van geskrapte lêers](https://www.osforensics.com/faqs-and-tutorials/how-to-scan-ntfs-i30-entries-deleted-files.html)
- [3] [Diens vir volumeskadu-kopieë (VSS)](https://docs.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [4] [UEFI-spesifikasie: GPT-skyfuitleg](https://uefi.org/specs/UEFI/2.9_A/05_GUID_Partition_Table_Format.html)
- [5] [Die Sleuth Kit mmls-handleiding](https://sleuthkit.org/sleuthkit/man/mmls.html)
- [6] [Die Sleuth Kit fsstat-handleiding](https://www.sleuthkit.org/sleuthkit/man/fsstat.html)
- [7] [Microsoft FAT-spesifikasie](https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf)
- [8] [PhotoRec-herstelopsies](https://www.cgsecurity.org/testdisk_doc/photorec.html)
- [9] [Herstel van geskrapte partisies met TestDisk](https://www.cgsecurity.org/testdisk_doc/partition_recovery.html)
- [10] [sgdisk-handleiding](https://manpages.debian.org/trixie/gdisk/sgdisk.8.en.html)
- [11] [mount(8)-handleiding](https://man7.org/linux/man-pages/man8/mount.8.html)
{{#include ../../../banners/hacktricks-training.md}}
