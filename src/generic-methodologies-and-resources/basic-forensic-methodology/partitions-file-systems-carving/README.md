# <span class="translation-source-anchor" id="partitionsfile-systemscarving"></span>Partisheni/Mifumo ya Faili/Uchongaji

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="partitions"></span>Partisheni

Diski inaweza kuwa na **partisheni** nyingi: safu za kimantiki za vizuizi, si hifadhi zilizotenganishwa kimwili. Mwanzo na urefu wa partisheni hupimwa kwa **sekta za kimantiki**; usidhani kwamba kila picha hutumia sekta za baiti 512, kwa sababu sekta za kimantiki za baiti 4096 pia zipo.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="mbr-master-boot-record"></span>MBR (Rekodi Kuu ya Uanzishaji)

MBR inachukua sekta ya kwanza ya kimantiki (LBA 0); maingizo yake manne ya partisheni, yenye baiti 16 kila moja, huanza kwenye baiti ya 446. Eneo lililotangulia linajumuisha msimbo wa uanzishaji na huenda likajumuisha sahihi ya diski.<sup>[[4]](#references)</sup>\
Inaruhusu hadi **partisheni 4** (zisizozidi **1 tu** zinaweza kuwa amilifu/**za kuanzisha**). Hata hivyo, ikiwa unahitaji partisheni zaidi, unaweza kutumia **partisheni zilizopanuliwa**. **Baiti mbili** za mwisho za MBR ya baiti 512 ndizo sahihi ya uanzishaji **0x55 0xAA**. Partisheni moja tu inaweza kuwekewa alama kuwa amilifu.\
Kwa sekta za kimantiki za baiti 512, sehemu za sekta za MBR zenye biti 32 huweka kikomo cha anwani hadi takriban **TiB 2** (TB 2.2).<sup>[[4]](#references)</sup>

![Partisheni - MBR (Rekodi Kuu ya Uanzishaji): MBR huruhusu hadi TB 2.2](<../../../images/image (350).png>)

![Partisheni - MBR (Rekodi Kuu ya Uanzishaji): MBR huruhusu hadi TB 2.2](<../../../images/image (304).png>)

Kutoka kwenye **baiti ya 440 hadi ya 443** ya MBR unaweza kupata **Sahihi ya Diski ya Windows** (ikiwa Windows inatumika). Herufi ya kiendeshi cha kimantiki ya diski kuu hutegemea Sahihi ya Diski ya Windows. Kubadilisha sahihi hii kunaweza kuzuia Windows kuwaka (zana: [**Active Disk Editor**](https://www.disk-editor.org/index.html)).

![Partisheni - MBR (Rekodi Kuu ya Uanzishaji): Kutoka kwenye baiti ya 440 hadi ya 443 ya MBR unaweza kupata Sahihi ya Diski ya Windows (ikiwa Windows inatumika). Herufi ya kiendeshi cha kimantiki ya diski kuu...](<../../../images/image (310).png>)

**Umbizo**

| Nafasi ya kuanzia      | Urefu     | Kipengee                |
| ----------- | ---------- | ------------------- |
| 0 (0x00)    | 446(0x1BE) | Msimbo wa uanzishaji           |
| 446 (0x1BE) | 16 (0x10)  | Sehemu ya kwanza     |
| 462 (0x1CE) | 16 (0x10)  | Sehemu ya pili    |
| 478 (0x1DE) | 16 (0x10)  | Sehemu ya tatu     |
| 494 (0x1EE) | 16 (0x10)  | Sehemu ya nne    |
| 510 (0x1FE) | 2 (0x2)    | Sahihi 0x55 0xAA |

**Muundo wa Rekodi ya Sehemu**

| Uhamisho    | Urefu   | Kipengee                                                   |
| --------- | -------- | ------------------------------------------------------ |
| 0 (0x00)  | 1 (0x01) | Alama ya kuwezesha (0x80 = inaweza kuwashwa)                          |
| 1 (0x01)  | 1 (0x01) | Kichwa cha kuanzia                                             |
| 2 (0x02)  | 1 (0x01) | Sekta ya mwanzo (biti 0-5); biti za juu za silinda (6-7) |
| 3 (0x03)  | 1 (0x01) | Biti 8 za chini za silinda ya mwanzo                           |
| 4 (0x04)  | 1 (0x01) | Msimbo wa aina ya kizigeu (0x83 = Linux)                     |
| 5 (0x05)  | 1 (0x01) | Kichwa cha mwisho                                               |
| 6 (0x06)  | 1 (0x01) | Sekta ya mwisho (biti 0-5); biti za juu za silinda (6-7)   |
| 7 (0x07)  | 1 (0x01) | Biti 8 za chini za silinda ya mwisho                             |
| 8 (0x08)  | 4 (0x04) | Sekta zilizotangulia kizigeu (mpangilio mdogo wa baiti)            |
| 12 (0x0C) | 4 (0x04) | Sekta katika kizigeu                                   |

Ili kukagua kizigeu katika picha ya MBR ya diski nzima, pata kwanza LBA ya mwanzo na ukubwa wa sekta ya kimantiki. `mount` hupokea **offseti ya baiti**, si LBA; mfano ulio hapa chini ni sahihi tu kwa picha yenye sekta za baiti 512 ambayo kizigeu chake huanza kwenye LBA 63. Kwa picha zisizoaminika au mifumo ya faili yenye jarida, tumia utaratibu uliotengwa wa kusoma tu katika [Upataji na Uwekaji wa Picha](../image-acquisition-and-mount.md) badala yake.<sup>[[5]](#references)[[11]](#references)</sup>

![Vigeu - MBR (Rekodi Kuu ya Kuwasha): Ili kuweka MBR kwenye Linux, kwanza unahitaji kupata offseti ya mwanzo (unaweza kutumia fdisk na amri ya p)](<../../../images/image (413) (3) (3) (3) (2) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1).png>)

```bash
mmls -b 512 /path/to/image.dd  # Confirm the start LBA from this image
sudo mount -o ro,loop,offset=$((63 * 512)),noatime /path/to/image.dd /media/part/
```

**Uwekaji Anwani wa Kizuizi cha Kimantiki (LBA)**

**Uwekaji anwani wa kizuizi cha kimantiki** (**LBA**) ni mpangilio wa kawaida unaotumika **kubainisha mahali pa vizuizi** vya data vilivyohifadhiwa kwenye vifaa vya hifadhi ya kompyuta, kwa kawaida mifumo ya hifadhi saidizi kama vile diski kuu. LBA ni mpangilio rahisi hasa wa uwekaji anwani wa mstari; **vizuizi hutambuliwa kwa kutumia faharasa kamili**, huku kizuizi cha kwanza kikiwa LBA 0, cha pili LBA 1, na kuendelea.

### <span class="translation-source-anchor" id="gpt-guid-partition-table"></span>GPT (Jedwali la Vigeu la GUID)

Jedwali la Vigeu la GUID (GPT) huhifadhi GUID ya kipekee kwa kila kizigeu na hutumia metadata ya msingi na chelezo. Mpangilio wake unatofautiana na MBR kama ifuatavyo:<sup>[[4]](#references)</sup>

- **Mahali na Ukubwa**: LBA 0 ina **MBR ya ulinzi**. Kichwa cha msingi cha GPT kiko kwenye LBA 1; safu ya maingizo ya vigeu hufuata, na safu ya chelezo pamoja na kichwa chake viko mwisho wa diski. GPT hutumia sehemu za LBA za biti 64, ilhali maingizo ya vigeu ya MBR hutumia sehemu za LBA za biti 32.
- **Vikomo vya Vigeu**: Safu ya kawaida ya maingizo ya KiB 16 huhifadhi **maingizo 128 ya baiti 128**, lakini idadi ya maingizo huwekwa kwenye kichwa badala ya kubainishwa moja kwa moja na GPT. Ukubwa unaoweza kufikiwa pia hutegemea ukubwa wa sekta ya kimantiki (takriban **9.4 ZB** kwa sekta za baiti 512).<sup>[[4]](#references)</sup>
- **Majina ya Vigeu**: Hutoa uwezo wa kuzipa vigeu majina yenye hadi vibambo 36 vya Unicode.

**Ustahimilivu na Urejeshaji wa Data**:

- **Uwekaji Nakala Ziada**: Tofauti na MBR, GPT haiweki data ya vigeu na ya kuwasha mahali pamoja pekee. Huiga data hii sehemu mbalimbali za diski, na hivyo kuimarisha uadilifu na ustahimilivu wa data.
- **Ukaguzi wa Ujirudiaji wa Mzunguko (CRC)**: Kichwa na safu ya maingizo ya vigeu kila kimoja kina CRC32. CRC hutambua kutolingana; haifuatilii diski kila mara wala haiirekebishi yenyewe. Nakala ya msingi ikiwa batili, thibitisha nakala ya chelezo kwenye LBA ya mwisho kabla ya kujaribu urejeshaji wowote kwenye nakala inayofanyiwa kazi.<sup>[[4]](#references)</sup>

**MBR ya Ulinzi (LBA0)**:

- GPT hudumisha uoanifu wa kurudi nyuma kupitia MBR ya ulinzi. Kipengele hiki kiko katika eneo la MBR ya zamani, lakini kimeundwa kuzuia zana za zamani zinazotumia MBR kufuta kimakosa diski za GPT, hivyo kulinda uadilifu wa data kwenye diski zilizoumbizwa kwa GPT.

![Mpangilio wa diski ya GPT yenye MBR ya ulinzi, jedwali la msingi la vigeu na jedwali la chelezo mwisho wa diski](<../../../images/image (1062).png>)

Kbolino / Scorpiuss · [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:GUID_Partition_Table_Scheme.svg) · [CC BY-SA 2.5](https://creativecommons.org/licenses/by-sa/2.5/) · PNG, 240 × 330.

**MBR Mseto (LBA 0 + GPT)**

[Kutoka Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

Katika mifumo ya uendeshaji inayotumia **uwashaji unaotegemea GPT kupitia huduma za BIOS** badala ya EFI, sekta ya kwanza bado inaweza kutumika kuhifadhi hatua ya kwanza ya msimbo wa **kipakiaji cha kuwasha** , lakini **ikabadilishwa** ili kutambua **vigeu** vya **GPT**. Kipakiaji cha kuwasha katika MBR hakipaswi kudhani kuwa ukubwa wa sekta ni baiti 512.

**Kichwa cha jedwali la vigeu (LBA 1)**

[Kutoka Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

Kichwa cha jedwali la kizigeu kinafafanua vizuizi vinavyoweza kutumika kwenye diski. Pia kinafafanua idadi na ukubwa wa maingizo ya kizigeu yanayounda jedwali la kizigeu (nafasi za kuanzia 80 na 84 katika jedwali).

| Nafasi ya kuanzia    | Urefu   | Yaliyomo                                                                                                                                                                     |
| --------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0 (0x00)  | baiti 8  | Sahihi ("EFI PART", 45h 46h 49h 20h 50h 41h 52h au 0x5452415020494645ULL[ ](https://en.wikipedia.org/wiki/GUID_Partition_Table#cite_note-8)kwenye mashine zinazotumia mpangilio wa baiti mdogo kwanza) |
| 8 (0x08)  | baiti 4  | Toleo la 1.0 (00h 00h 01h 00h) kwa UEFI 2.8                                                                                                                                  |
| 12 (0x0C) | baiti 4  | Ukubwa wa kichwa katika mpangilio wa baiti ndogo kwanza (kwa baiti, kwa kawaida 5Ch 00h 00h 00h au baiti 92)                                                                                                 |
| 16 (0x10) | baiti 4  | [CRC32](https://en.wikipedia.org/wiki/CRC32) ya kichwa (nafasi ya kuanzia +0 hadi ukubwa wa kichwa) katika mpangilio wa baiti ndogo kwanza; sehemu hii huwekwa kuwa sifuri wakati wa kukokotoa                             |
| 20 (0x14) | baiti 4  | Imehifadhiwa; lazima iwe sifuri                                                                                                                                                       |
| 24 (0x18) | baiti 8  | LBA ya sasa (mahali pa nakala hii ya kichwa)                                                                                                                                   |
| 32 (0x20) | baiti 8  | LBA ya chelezo (mahali pa nakala nyingine ya kichwa)                                                                                                                               |
| 40 (0x28) | baiti 8  | LBA ya kwanza inayoweza kutumika kwa sehemu za diski (LBA ya mwisho ya jedwali la msingi la sehemu za diski + 1)                                                                                                       |
| 48 (0x30) | baiti 8  | LBA ya mwisho inayoweza kutumika (LBA ya kwanza ya jedwali la pili la sehemu za diski − 1)                                                                                                                    |
| 56 (0x38) | baiti 16 | GUID ya diski katika mpangilio mchanganyiko wa endian                                                                                                                                                    |
| 72 (0x48) | baiti 8  | LBA ya kuanzia ya safu ya maingizo ya sehemu za diski (daima ni 2 katika nakala ya msingi)                                                                                                     |
| 80 (0x50) | baiti 4  | Idadi ya maingizo ya sehemu za diski katika safu                                                                                                                                         |
| 84 (0x54) | baiti 4  | Ukubwa wa ingizo moja la sehemu ya diski (kwa kawaida 80h au 128)                                                                                                                        |
| 88 (0x58) | baiti 4  | CRC32 ya safu ya maingizo ya sehemu za diski katika mpangilio wa little endian                                                                                                                            |
| 92 (0x5C) | \*       | Imehifadhiwa; lazima ijazwe sufuri katika sehemu iliyobaki ya bloku (baiti 420 kwa ukubwa wa sekta wa baiti 512; lakini inaweza kuwa zaidi kwa ukubwa mkubwa wa sekta)                                      |

**Maingizo ya sehemu (LBA 2–33)**

| Muundo wa ingizo la sehemu la GUID |          |                                                                                                               |
| --------------------------- | -------- | ------------------------------------------------------------------------------------------------------------- |
| Mkao                      | Urefu   | Yaliyomo                                                                                                      |
| 0 (0x00)                    | baiti 16 | [GUID ya aina ya sehemu](https://en.wikipedia.org/wiki/GUID_Partition_Table#Partition_type_GUIDs) (mpangilio mchanganyiko wa endian) |
| 16 (0x10)                   | baiti 16 | GUID ya kipekee ya sehemu (mpangilio mchanganyiko wa endian)                                                                          |
| 32 (0x20)                   | baiti 8  | LBA ya kwanza ([endian ndogo](https://en.wikipedia.org/wiki/Little_endian))                                      |
| 40 (0x28)                   | baiti 8  | LBA ya mwisho (ikijumuishwa, kwa kawaida isiyo shufwa)                                                                             |
| 48 (0x30)                   | baiti 8  | Bendera za sifa (k.m. biti 60 huashiria ya kusomeka pekee)                                                               |
| 56 (0x38)                   | baiti 72 | Jina la sehemu (vipashio 36 vya msimbo vya [UTF-16](https://en.wikipedia.org/wiki/UTF-16)LE)                               |

**Aina za Sehemu**

![MBR (Master Boot Record) - GPT (Jedwali la Vigawanyo la GUID): 56 (0x38) | baiti 72 | Jina la kigawanyo (vitengo 36 vya msimbo wa UTF-16LE)](<../../../images/image (83).png>)

Aina zaidi za vigawanyo katika [https://en.wikipedia.org/wiki/GUID_Partition_Table](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="inspecting"></span>Ukaguzi

Baada ya kuweka picha ya uchunguzi wa kidijitali kwenye mfumo kwa kutumia [**ArsenalImageMounter**](https://arsenalrecon.com/downloads/), unaweza kukagua sekta ya kwanza kwa kutumia zana ya Windows [**Active Disk Editor**](https://www.disk-editor.org/index.html). Katika picha ifuatayo, **MBR** iligunduliwa kwenye **sekta ya 0** na kufasiriwa:

![GPT (Jedwali la Vigawanyo la GUID) - Ukaguzi: Baada ya kuweka picha ya uchunguzi wa kidijitali kwenye mfumo kwa kutumia ArsenalImageMounter, unaweza kukagua sekta ya kwanza kwa kutumia zana ya Windows Active Disk Editor. Katika...](<../../../images/image (354).png>)

Kwa GPT, tafuta sahihi ya _EFI PART_ katika kichwa msingi kwenye **LBA 1**; LBA 0 bado ina MBR ya ulinzi.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="finding-data-outside-listed-partitions"></span>Kutafuta data nje ya vigawanyo vilivyoorodheshwa

Ingizo la kigawanyo lililofutwa au nafasi iliyoachwa bila kutumika kimakusudi inaweza kuacha mfumo wa faili nje ya ramani ya sasa ya vigawanyo. Kwenye **nakala ghafi ya kufanya kazi iliyothibitishwa**, orodhesha maeneo yasiyotengwa, kisha jaribu LBA ya mwanzo inayowezekana kama mfumo wa faili. `mmls` na `fsstat` hutumia **mifarakano ya sekta**; ipe zote ukubwa halisi wa sekta ya kimantiki. Usikosee sekta za metadata za GPT kuwa ujazo uliofichwa.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
mmls -b 512 -A disk.img                # Unallocated ranges: Start and Length
fsstat -b 512 -o 2048 disk.img       # Replace 2048 with a candidate Start LBA
```

Ikiwa `fsstat` haiwezi kutambua mfumo wa faili mwanzoni mwa nafasi hiyo, tumia TestDisk **Analyse → Quick Search**, kisha **Deeper Search** ikihitajika. Bonyeza `P` kwenye chaguo linalowezekana ili kukagua faili; usichague **Write** kwenye ushahidi. Kwenye picha za GPT, `sgdisk --verify disk.img` hukagua CRC na ulinganifu wa kichwa kikuu na cha hifadhi, lakini kichwa cha hifadhi kinaweza kuwa kimepitwa na wakati baada ya kugawa upya, kwa hiyo thibitisha mipaka inayowezekana kwa kutumia miundo ya mfumo wa faili kabla ya urejeshaji.<sup>[[9]](#references)[[10]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="file-systems"></span>Mifumo ya Faili

### <span class="translation-source-anchor" id="windows-file-systems-list"></span>Orodha ya mifumo ya faili ya Windows

- **FAT12/16**: MSDOS, WIN95/98/NT/200
- **FAT32**: 95/2000/XP/2003/VISTA/7/8/10
- **ExFAT**: 2008/2012/2016/VISTA/7/8/10
- **NTFS**: XP/2003/2008/2012/VISTA/7/8/10
- **ReFS**: 2012/2016

### FAT

Mfumo wa faili wa **FAT (Jedwali la Ugawaji wa Faili)** umeundwa kuzunguka sehemu yake kuu, jedwali la ugawaji wa faili, lililowekwa mwanzoni mwa ujazo. Kwa kawaida, ujazo huwa na **nakala mbili za FAT**, ingawa BPB inaruhusu nakala moja. FAT12/16 huweka saraka ya msingi katika eneo lisilobadilika; FAT32 huhifadhi saraka yake ya msingi katika eneo la data, kwenye klasta iliyotajwa na `BPB_RootClus`.<sup>[[7]](#references)</sup>

Kipimo cha ugawaji ni **klasta**: `BPB_BytsPerSec × BPB_SecPerClus`, ambacho si lazima kiwe baiti 512. Aina ya FAT hubainishwa na idadi ya klasta za data, si kwa mfuatano wa toleo katika sekta ya kuwasha. Mipaka ya idadi ya klasta ni:<sup>[[7]](#references)</sup>

- **FAT12**: chini ya klasta 4,085 za data.
- **FAT16**: klasta 4,085 hadi 65,524 za data.
- **FAT32**: klasta 65,525 za data au zaidi; biti 28 pekee za kila ingizo la FAT la biti 32 hutumika kwa nambari ya klasta.

Sehemu ya ukubwa wa faili ya biti 32 huweka kikomo cha faili ya kawaida kuwa **baiti 2³²−1** (chini kidogo ya GiB 4).<sup>[[7]](#references)</sup>

Vipengele muhimu vya saraka ya msingi, hasa kwa FAT12 na FAT16, ni pamoja na:

- **Jina la Faili/ Folda** (hadi vibambo 8)
- **Sifa**
- **Tarehe za Kuundwa, Kurekebishwa na Kufikiwa Mara ya Mwisho**
- **Anwani ya Jedwali la FAT** (inayoonyesha klasta ya mwanzo ya faili)
- **Ukubwa wa Faili**

### EXT

**Ext2** ndiyo mfumo wa faili unaotumika sana kwa sehemu za diski **zisizo na uandishi wa kumbukumbu** (**sehemu ambazo hazibadiliki sana**) kama vile sehemu ya kuwasha. **Ext3/4** zina **uandishi wa kumbukumbu** na kwa kawaida hutumika kwa **sehemu nyingine**.

## **Metadata**

Baadhi ya faili huwa na metadata. Taarifa hizi zinahusu maudhui ya faili na wakati mwingine zinaweza kumvutia mchambuzi; kulingana na aina ya faili, zinaweza kuwa na taarifa kama vile:

- Kichwa
- Toleo la MS Office lililotumika
- Mwandishi
- Tarehe za kuundwa na kurekebishwa mara ya mwisho
- Muundo wa kamera
- Kuratibu za GPS
- Taarifa za picha

Unaweza kutumia zana kama [**exiftool**](https://exiftool.org) na [**Metadiver**](https://www.easymetadata.com/metadiver-2/) kupata metadata ya faili.

## <span class="translation-source-anchor" id="deleted-files-recovery"></span>**Kurejesha Faili Zilizofutwa**

### <span class="translation-source-anchor" id="logged-deleted-files"></span>Faili Zilizofutwa Zilizorekodiwa

Kama ilivyoonekana awali, kuna sehemu kadhaa ambapo faili bado huhifadhiwa baada ya "kufutwa". Hii ni kwa sababu kwa kawaida kufuta faili kutoka kwenye mfumo wa faili huiwekea tu alama kuwa imefutwa, lakini data haiguswi. Kisha, inawezekana kukagua rejista za faili (kama vile MFT) na kupata faili zilizofutwa.<sup>[[2]](#references)</sup>

Pia, kwa kawaida mfumo wa uendeshaji huhifadhi taarifa nyingi kuhusu mabadiliko ya mfumo wa faili na nakala rudufu, kwa hiyo inawezekana kujaribu kuzitumia kurejesha faili au taarifa nyingi iwezekanavyo.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="file-carving"></span>**Kuchonga Faili**

**Kuchonga faili** ni mbinu inayojaribu **kutafuta faili ndani ya mkusanyiko mkubwa wa data**. Kuna njia kuu 3 ambazo zana za aina hii hutumia: **Kulingana na vichwa na vijachini vya aina za faili**, kulingana na **miundo** ya aina za faili na kulingana na **maudhui** yenyewe.

Uchongaji rahisi wa kichwa/kijachini hudhani kuwa vitalu viko mfululizo na unaweza kurejesha kipande tu faili inapogawanyika. Hii si kikomo kamili: PhotoRec ina chaguo la **Paranoid → bruteforce** linalotumia CPU nyingi kwa baadhi ya JPEG zilizogawanyika, huku uunganishaji upya wa vipande unaozingatia umbizo ukiweza kurejesha aina nyingine zinazotumika. Tazama [zana za kuchonga na kurejesha faili](file-data-carving-recovery-tools.md#scalpel3-fragmented-carving) kwa utaratibu wa sasa wa kuunganisha upya vipande.<sup>[[8]](#references)</sup>

Kuna zana kadhaa unazoweza kutumia kuchonga faili kwa kubainisha aina za faili unazotaka kutafuta


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="data-stream-carving"></span>Kuchonga **M**tiririko wa Data

Kuchonga Mtiririko wa Data ni sawa na Kuchonga Faili, lakini **badala ya kutafuta faili kamili, hutafuta vipande vya taarifa vinavyovutia** .\
Kwa mfano, badala ya kutafuta faili kamili yenye URL zilizorekodiwa, mbinu hii itatafuta URL.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="secure-deletion"></span>Ufutaji Salama

Ni wazi, kuna njia za **kufuta faili na sehemu za kumbukumbu zake kwa "usalama"**. Kwa mfano, inawezekana **kubatilisha maudhui** ya faili kwa data taka mara kadhaa, kisha **kuondoa** **kumbukumbu** kutoka kwenye **$MFT** na **$LOGFILE** zinazohusu faili hiyo, na **kuondoa Nakala za Kivuli za Kiasi**.<sup>[[3]](#references)</sup>\
Unaweza kugundua kuwa hata baada ya kutekeleza hatua hiyo, kunaweza kuwa na **sehemu nyingine ambako uwepo wa faili bado umerekodiwa**, na hilo ni kweli; sehemu ya kazi ya mtaalamu wa uchunguzi wa kidijitali ni kuzitafuta.



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Jedwali la Sehemu za GUID - Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table)
- [2] [Jinsi ya kuchanganua maingizo ya NTFS $I30 (saraka) ili kupata ushahidi wa faili zilizofutwa](https://www.osforensics.com/faqs-and-tutorials/how-to-scan-ntfs-i30-entries-deleted-files.html)
- [3] [Huduma ya Nakala ya Kivuli cha Kiasi (VSS)](https://docs.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [4] [Uainisho wa UEFI: mpangilio wa diski wa GPT](https://uefi.org/specs/UEFI/2.9_A/05_GUID_Partition_Table_Format.html)
- [5] [Mwongozo wa mmls wa The Sleuth Kit](https://sleuthkit.org/sleuthkit/man/mmls.html)
- [6] [Mwongozo wa fsstat wa The Sleuth Kit](https://www.sleuthkit.org/sleuthkit/man/fsstat.html)
- [7] [Uainisho wa Microsoft FAT](https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf)
- [8] [Chaguo za urejeshaji wa PhotoRec](https://www.cgsecurity.org/testdisk_doc/photorec.html)
- [9] [Urejeshaji wa sehemu zilizofutwa kwa TestDisk](https://www.cgsecurity.org/testdisk_doc/partition_recovery.html)
- [10] [Mwongozo wa sgdisk](https://manpages.debian.org/trixie/gdisk/sgdisk.8.en.html)
- [11] [Mwongozo wa mount(8)](https://man7.org/linux/man-pages/man8/mount.8.html)
{{#include ../../../banners/hacktricks-training.md}}
