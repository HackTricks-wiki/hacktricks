# <span class="translation-source-anchor" id="partitionsfile-systemscarving"></span>Партиције/Фајл системи/Реконструкција података

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="partitions"></span>Партиције

Диск може да садржи више **партиција**: логичких опсега блокова, а не физички одвојених складишта. Почетак и дужина партиција мере се у **логичким секторима**; немојте претпостављати да свака слика диска користи секторе од 512 бајтова, јер постоје и логички сектори од 4096 бајтова.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="mbr-master-boot-record"></span>MBR (главни запис за покретање)

MBR заузима први логички сектор (LBA 0); његова четири уноса партиција од по 16 бајтова почињу на бајту 446. Претходна област садржи код за покретање и може да садржи потпис диска.<sup>[[4]](#references)</sup>\
Омогућава до **4 партиције** (највише **само 1** може бити активна/**покретачка**). Међутим, ако вам је потребно више партиција, можете да користите **проширене партиције**. Последња **два бајта** 512-бајтног MBR-а чине потпис за покретање **0x55 0xAA**. Само једна партиција може бити означена као активна.\
Код логичких сектора од 512 бајтова, 32-битна поља сектора у MBR-у ограничавају адресирање на око **2 TiB** (2,2 TB).<sup>[[4]](#references)</sup>

![Партиције - MBR (главни запис за покретање): MBR дозвољава највише 2,2 TB](<../../../images/image (350).png>)

![Партиције - MBR (главни запис за покретање): MBR дозвољава највише 2,2 TB](<../../../images/image (304).png>)

У **бајтовима од 440 до 443** MBR-а можете пронаћи **Windows потпис диска** (ако се користи Windows). Логичко слово диска зависи од Windows потписа диска. Промена овог потписа може спречити покретање оперативног система Windows (алатка: [**Active Disk Editor**](https://www.disk-editor.org/index.html)).

![Партиције - MBR (главни запис за покретање): У бајтовима од 440 до 443 MBR-а можете пронаћи Windows потпис диска (ако се користи Windows). Логичко слово хард диска...](<../../../images/image (310).png>)

**Формат**

| Померај      | Дужина     | Ставка                |
| ----------- | ---------- | ------------------- |
| 0 (0x00)    | 446(0x1BE) | Код за покретање           |
| 446 (0x1BE) | 16 (0x10)  | Прва партиција     |
| 462 (0x1CE) | 16 (0x10)  | Друга партиција    |
| 478 (0x1DE) | 16 (0x10)  | Трећа партиција     |
| 494 (0x1EE) | 16 (0x10)  | Четврта партиција    |
| 510 (0x1FE) | 2 (0x2)    | Потпис 0x55 0xAA |

**Формат записа партиције**

| Померај    | Дужина   | Ставка                                                   |
| --------- | -------- | ------------------------------------------------------ |
| 0 (0x00)  | 1 (0x01) | Ознака активности (0x80 = покретачки)                          |
| 1 (0x01)  | 1 (0x01) | Почетна глава                                             |
| 2 (0x02)  | 1 (0x01) | Почетни сектор (битови 0–5); виши битови цилиндра (6–7) |
| 3 (0x03)  | 1 (0x01) | Најнижих 8 битова почетног цилиндра                           |
| 4 (0x04)  | 1 (0x01) | Код типа партиције (0x83 = Linux)                     |
| 5 (0x05)  | 1 (0x01) | Завршна глава                                               |
| 6 (0x06)  | 1 (0x01) | Завршни сектор (битови 0–5); виши битови цилиндра (6–7)   |
| 7 (0x07)  | 1 (0x01) | Најнижих 8 битова завршног цилиндра                             |
| 8 (0x08)  | 4 (0x04) | Сектори пре партиције (little endian)            |
| 12 (0x0C) | 4 (0x04) | Број сектора у партицији                                   |

Da biste pregledali particiju u MBR slici celog diska, prvo utvrdite njen početni LBA i veličinu logičkog sektora. `mount` prima **pomak u bajtovima**, a ne LBA; primer ispod važi samo za sliku sa sektorima od 512 bajtova čija particija počinje na LBA 63. Za nepouzdane slike ili sisteme datoteka sa dnevnikom, umesto toga koristite izolovani postupak samo za čitanje opisan u odeljku [Pribavljanje slike i montiranje](../image-acquisition-and-mount.md).<sup>[[5]](#references)[[11]](#references)</sup>

![Particije – MBR (glavni zapis za pokretanje): Da biste montirali MBR u Linuxu, prvo morate da odredite početni pomak (možete koristiti fdisk i komandu p)](<../../../images/image (413) (3) (3) (3) (2) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1).png>)

```bash
mmls -b 512 /path/to/image.dd  # Confirm the start LBA from this image
sudo mount -o ro,loop,offset=$((63 * 512)),noatime /path/to/image.dd /media/part/
```

**LBA (adresiranje logičkih blokova)**

**Adresiranje logičkih blokova** (**LBA**) je uobičajena šema koja se koristi za **određivanje lokacije blokova** podataka uskladištenih na računarskim uređajima za skladištenje, uglavnom na sekundarnim uređajima za skladištenje kao što su čvrsti diskovi. LBA je naročito jednostavna linearna šema adresiranja; **blokovi se određuju celobrojnim indeksom**, pri čemu je prvi blok LBA 0, drugi LBA 1 i tako redom.

### <span class="translation-source-anchor" id="gpt-guid-partition-table"></span>GPT (tabela particija GUID)

Tabela particija GUID (GPT) čuva jedinstveni GUID za svaku particiju i koristi primarne i rezervne metapodatke. Njen raspored se razlikuje od MBR-a na sledeći način:<sup>[[4]](#references)</sup>

- **Lokacija i veličina**: LBA 0 sadrži **zaštitni MBR**. Zaglavlje primarne GPT tabele nalazi se na LBA 1; iza njega sledi niz unosa particija, dok su rezervni niz i zaglavlje na kraju diska. GPT koristi 64-bitna LBA polja, dok unosi particija u MBR-u koriste 32-bitna LBA polja.
- **Ograničenja particija**: Uobičajeni niz unosa veličine 16 KiB sadrži **128 unosa od po 128 bajtova**, ali broj unosa beleži se u zaglavlju i nije fiksiran GPT-om. Dostupna veličina zavisi i od veličine logičkog sektora (oko **9,4 ZB** sa sektorima od 512 bajtova).<sup>[[4]](#references)</sup>
- **Nazivi particija**: Omogućava imenovanje particija pomoću najviše 36 Unicode znakova.

**Otpornost podataka i oporavak**:

- **Redundantnost**: Za razliku od MBR-a, GPT ne ograničava podatke o particijama i pokretanju sistema na jedno mesto. Umnožava te podatke na disku, čime se povećavaju integritet i otpornost podataka.
- **Provera ciklične redundanse (CRC)**: Zaglavlje i niz unosa particija imaju po jedan CRC32. CRC otkriva nedoslednosti; ne nadzire disk neprekidno niti ga sam popravlja. Ako primarna kopija nije ispravna, proverite rezervnu kopiju na poslednjem LBA pre bilo kakvog oporavka na radnoj kopiji.<sup>[[4]](#references)</sup>

**Zaštitni MBR (LBA0)**:

- GPT održava kompatibilnost unazad pomoću zaštitnog MBR-a. Ova funkcija nalazi se u prostoru zastarelog MBR-a, ali je osmišljena da spreči starije uslužne programe zasnovane na MBR-u da greškom prepišu GPT diskove, čime se štiti integritet podataka na diskovima formatiranim kao GPT.

![Raspored GPT diska sa zaštitnim MBR-om, primarnom tabelom particija i rezervnom tabelom na kraju diska](<../../../images/image (1062).png>)

Kbolino / Scorpiuss · [Викимедијина остава](https://commons.wikimedia.org/wiki/File:GUID_Partition_Table_Scheme.svg) · [CC BY-SA 2.5](https://creativecommons.org/licenses/by-sa/2.5/) · PNG, 240 × 330.

**Hibridni MBR (LBA 0 + GPT)**

[Sa Vikipedije](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

U operativnim sistemima koji podržavaju **pokretanje zasnovano na GPT-u preko usluga BIOS-a** , umesto EFI-ja, prvi sektor i dalje može da se koristi za skladištenje prve faze koda **učitavača sistema** , ali je **izmenjen** tako da prepoznaje **GPT** **particije**. Učitavač sistema u MBR-u ne sme da pretpostavi da je veličina sektora 512 bajtova.

**Zaglavlje tabele particija (LBA 1)**

[Sa Vikipedije](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

Заглавље табеле партиција дефинише употребљиве блокове на диску. Такође дефинише број и величину уноса партиција који чине табелу партиција (помераји 80 и 84 у табели).

| Померај    | Дужина   | Садржај                                                                                                                                                                     |
| --------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0 (0x00)  | 8 бајтова  | Потпис („EFI PART“, 45h 46h 49h 20h 50h 41h 52h 54h или 0x5452415020494645ULL[ ](https://en.wikipedia.org/wiki/GUID_Partition_Table#cite_note-8)на машинама са малим редоследом бајтова) |
| 8 (0x08)  | 4 бајта  | Ревизија 1.0 (00h 00h 01h 00h) за UEFI 2.8                                                                                                                                  |
| 12 (0x0C) | 4 бајта  | Величина заглавља у малом редоследу бајтова (у бајтовима, обично 5Ch 00h 00h 00h или 92 бајта)                                                                                                 |
| 16 (0x10) | 4 бајта  | [CRC32](https://en.wikipedia.org/wiki/CRC32) заглавља (од помераја +0 до величине заглавља) у малом редоследу бајтова, при чему је ово поље постављено на нулу током израчунавања                             |
| 20 (0x14) | 4 бајта  | Резервисано; мора бити нула                                                                                                                                                       |
| 24 (0x18) | 8 бајтова  | Тренутни LBA (локација ове копије заглавља)                                                                                                                                   |
| 32 (0x20) | 8 бајтова  | Rezervni LBA (lokacija druge kopije zaglavlja)                                                                                                                               |
| 40 (0x28) | 8 bajtova  | Prvi upotrebljivi LBA za particije (poslednji LBA primarne tabele particija + 1)                                                                                                       |
| 48 (0x30) | 8 bajtova  | Poslednji upotrebljivi LBA (prvi LBA sekundarne tabele particija − 1)                                                                                                                    |
| 56 (0x38) | 16 bajtova | GUID diska u mešovitom endijanskom redosledu                                                                                                                                                    |
| 72 (0x48) | 8 bajtova  | Početni LBA niza unosa particija (uvek 2 u primarnoj kopiji)                                                                                                     |
| 80 (0x50) | 4 bajta  | Broj unosa particija u nizu                                                                                                                                         |
| 84 (0x54) | 4 bajta  | Veličina pojedinačnog unosa particije (obično 80h ili 128)                                                                                                                        |
| 88 (0x58) | 4 bajta  | CRC32 niza unosa particija u little-endian redosledu                                                                                                                            |
| 92 (0x5C) | \*       | Rezervisano; ostatak bloka mora sadržati nule (420 bajtova za veličinu sektora od 512 bajtova, ali može biti i više za veće veličine sektora)                                      |

**Unosi particija (LBA 2–33)**

| Format unosa GUID particije |          |                                                                                                               |
| --------------------------- | -------- | ------------------------------------------------------------------------------------------------------------- |
| Pomeraj                      | Dužina   | Sadržaj                                                                                                      |
| 0 (0x00)                    | 16 bajtova | [GUID tipa particije](https://en.wikipedia.org/wiki/GUID_Partition_Table#Partition_type_GUIDs) (mešani redosled bajtova) |
| 16 (0x10)                   | 16 bajtova | Jedinstveni GUID particije (mešani redosled bajtova)                                                                          |
| 32 (0x20)                   | 8 bajtova  | Prvi LBA ([mali redosled bajtova](https://en.wikipedia.org/wiki/Little_endian))                                      |
| 40 (0x28)                   | 8 bajtova  | Poslednji LBA (uključivo, obično neparan)                                                                             |
| 48 (0x30)                   | 8 bajtova  | Zastavice atributa (npr. bit 60 označava samo za čitanje)                                                               |
| 56 (0x38)                   | 72 bajta | Naziv particije (36 [UTF-16](https://en.wikipedia.org/wiki/UTF-16)LE kodnih jedinica)                               |

**Tipovi particija**

![MBR (главни запис за покретање) - GPT (табела партиција са глобално јединственим идентификаторима): 56 (0x38) | 72 бајта | Назив партиције (36 UTF-16LE кодних јединица)](<../../../images/image (83).png>)

Више типова партиција у [https://en.wikipedia.org/wiki/GUID_Partition_Table](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="inspecting"></span>Преглед

Након монтирања форензичке слике помоћу [**ArsenalImageMounter**](https://arsenalrecon.com/downloads/), први сектор можете прегледати помоћу Виндоуз алатке [**Active Disk Editor**](https://www.disk-editor.org/index.html). На следећој слици откривен је **MBR** у **сектору 0** и протумачен:

![GPT (табела партиција са глобално јединственим идентификаторима) - Преглед: Након монтирања форензичке слике помоћу ArsenalImageMounter-а, први сектор можете прегледати помоћу Виндоуз алатке Active Disk Editor. У...](<../../../images/image (354).png>)

За GPT потражите потпис _EFI PART_ у примарном заглављу на **LBA 1**; LBA 0 и даље садржи заштитни MBR.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="finding-data-outside-listed-partitions"></span>Проналажење података изван наведених партиција

Избрисани унос партиције или намерно остављен неискоришћени простор може оставити систем датотека изван тренутне мапе партиција. На **верификованој радној копији у сировом формату** наведите недодељене опсеге, а затим испробајте могући почетни LBA као почетак система датотека. `mmls` и `fsstat` користе **помераје у секторима**; наведите стварну величину логичког сектора за оба алата. Немојте заменити GPT секторе метаподатака за скривени волумен.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
mmls -b 512 -A disk.img                # Unallocated ranges: Start and Length
fsstat -b 512 -o 2048 disk.img       # Replace 2048 with a candidate Start LBA
```

Ако `fsstat` не може да идентификује систем датотека на почетку празнине, користите TestDisk **Analyse → Quick Search**, а затим **Deeper Search** ако је потребно. Притисните `P` на могућој партицији да бисте прегледали датотеке; немојте изабрати **Write** на доказном материјалу. На GPT сликама, `sgdisk --verify disk.img` проверава CRC-ове и сагласност примарне и резервне копије, али резервно заглавље може бити застарело након поновног партиционисања, зато пре опоравка потврдите границе могуће партиције структурама система датотека.<sup>[[9]](#references)[[10]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="file-systems"></span>Системи датотека

### <span class="translation-source-anchor" id="windows-file-systems-list"></span>Листа система датотека у Виндоузу

- **FAT12/16**: MSDOS, WIN95/98/NT/200
- **FAT32**: 95/2000/XP/2003/VISTA/7/8/10
- **ExFAT**: 2008/2012/2016/VISTA/7/8/10
- **NTFS**: XP/2003/2008/2012/VISTA/7/8/10
- **ReFS**: 2012/2016

### FAT

Систем датотека **FAT (табела доделе датотека)** заснован је на својој основној компоненти, табели доделе датотека, која се налази на почетку волумена. Јединица обично има **две копије FAT-а**, мада BPB дозвољава једну. FAT12/16 смештају основни директоријум у фиксни регион; FAT32 чува основни директоријум у области података, у кластеру наведеном у пољу `BPB_RootClus`.<sup>[[7]](#references)</sup>

Јединица алокације је **кластер**: `BPB_BytsPerSec × BPB_SecPerClus`, што не мора бити 512 бајтова. Тип FAT-а одређује се бројем кластера података, а не низом верзије у сектору за покретање. Границе броја кластера су:<sup>[[7]](#references)</sup>

- **FAT12**: мање од 4.085 кластера података.
- **FAT16**: од 4.085 до 65.524 кластера података.
- **FAT32**: најмање 65.525 кластера података; за број кластера користи се само 28 бита сваког 32-битног FAT уноса.

32-битно поље величине датотеке ограничава обичну датотеку на **2³²−1 бајтова** (нешто мање од 4 GiB).<sup>[[7]](#references)</sup>

Кључне компоненте основног директоријума, нарочито код FAT12 и FAT16, обухватају:

- **Назив датотеке/директоријума** (до 8 знакова)
- **Атрибути**
- **Датуми креирања, измене и последњег приступа**
- **Адреса FAT табеле** (означава почетни кластер датотеке)
- **Величина датотеке**

### EXT

**Ext2** је најчешћи систем датотека за **партиције без журналисања** (**партиције које се не мењају много**), као што је партиција за покретање. **Ext3/4** подржавају **журналисање** и обично се користе за **остале партиције**.

## <span class="translation-source-anchor" id="metadata"></span>**Метаподаци**

Неке датотеке садрже метаподатке. То су информације о садржају датотеке које понекад могу бити занимљиве аналитичару јер, у зависности од типа датотеке, могу да садрже, на пример:

- Наслов
- Коришћена верзија MS Office-а
- Аутор
- Датуми креирања и последње измене
- Модел камере
- GPS координате
- Informacije o slici

Možete da koristite alate kao što su [**exiftool**](https://exiftool.org) i [**Metadiver**](https://www.easymetadata.com/metadiver-2/) da biste dobili metapodatke o datoteci.

## <span class="translation-source-anchor" id="deleted-files-recovery"></span>**Oporavak obrisanih datoteka**

### <span class="translation-source-anchor" id="logged-deleted-files"></span>Zabeležene obrisane datoteke

Kao što smo ranije videli, postoji nekoliko mesta na kojima se datoteka i dalje čuva nakon što je „obrisana“. To je zato što se brisanjem datoteke iz sistema datoteka obično samo označava da je obrisana, dok se podaci ne diraju. Zatim je moguće pregledati zapise o datotekama (kao što je MFT) i pronaći obrisane datoteke.<sup>[[2]](#references)</sup>

Pored toga, operativni sistem obično čuva mnogo informacija o promenama u sistemu datoteka i rezervnim kopijama, pa je moguće pokušati da se one iskoriste za oporavak datoteke ili što više informacija.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="file-carving"></span>**Rekonstrukcija datoteka**

**Rekonstrukcija datoteka** je tehnika kojom se pokušavaju **pronaći datoteke u velikoj količini podataka**. Postoje 3 glavna načina na koje ovakvi alati rade: **na osnovu zaglavlja i završetaka tipova datoteka**, na osnovu **strukture** tipova datoteka i na osnovu samog **sadržaja** .

Jednostavna rekonstrukcija na osnovu zaglavlja i završetaka pretpostavlja da su blokovi susedni i može da vrati samo deo datoteke ako je ona podeljena. To nije apsolutno ograničenje: PhotoRec ima opciju **Paranoid → bruteforce** koja intenzivno koristi procesor za neke fragmentisane JPEG datoteke, dok rekonstrukcija fragmenata prilagođena formatu može da oporavi i druge podržane tipove. Pogledajte [alate za rekonstrukciju i oporavak datoteka](file-data-carving-recovery-tools.md#scalpel3-fragmented-carving) za aktuelni postupak rekonstrukcije fragmenata.<sup>[[8]](#references)</sup>

Postoji nekoliko alata za rekonstrukciju datoteka koji omogućavaju da navedete tipove datoteka koje želite da tražite.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="data-stream-carving"></span>Rekonstrukcija **tokova** podataka

Rekonstrukcija tokova podataka je slična rekonstrukciji datoteka, ali **umesto da traži cele datoteke, traži zanimljive fragmente** informacija.\
Na primer, umesto da traži celu datoteku koja sadrži zabeležene URL adrese, ova tehnika će tražiti URL adrese.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="secure-deletion"></span>Bezbedno brisanje

Naravno, postoje načini da se **datoteke i deo zapisa o njima „bezbedno“ izbrišu**. Na primer, moguće je da se **sadržaj prepiše** beskorisnim podacima nekoliko puta, a zatim da se **uklone** **zapisi** o datoteci iz **$MFT** i **$LOGFILE** , i da se **uklone senčene kopije volumena**.<sup>[[3]](#references)</sup>\
Možda ćete primetiti da čak i nakon te radnje **postoji mogućnost da je postojanje datoteke zabeleženo na drugim mestima**, i to je tačno; deo posla forenzičkog stručnjaka jeste da ih pronađe.



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Tabela particija GUID - Vikipedija](https://en.wikipedia.org/wiki/GUID_Partition_Table)
- [2] [Kako pretražiti unose direktorijuma NTFS $I30 u potrazi za dokazima o obrisanim datotekama](https://www.osforensics.com/faqs-and-tutorials/how-to-scan-ntfs-i30-entries-deleted-files.html)
- [3] [Услуга копирања у сенци тома (VSS)](https://docs.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [4] [Спецификација UEFI-ја: распоред GPT диска](https://uefi.org/specs/UEFI/2.9_A/05_GUID_Partition_Table_Format.html)
- [5] [Приручник mmls из пакета The Sleuth Kit](https://sleuthkit.org/sleuthkit/man/mmls.html)
- [6] [Приручник fsstat из пакета The Sleuth Kit](https://www.sleuthkit.org/sleuthkit/man/fsstat.html)
- [7] [Microsoft спецификација FAT-а](https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf)
- [8] [Опције опоравка у програму PhotoRec](https://www.cgsecurity.org/testdisk_doc/photorec.html)
- [9] [Опоравак избрисаних партиција у програму TestDisk](https://www.cgsecurity.org/testdisk_doc/partition_recovery.html)
- [10] [Приручник за sgdisk](https://manpages.debian.org/trixie/gdisk/sgdisk.8.en.html)
- [11] [Приручник за mount(8)](https://man7.org/linux/man-pages/man8/mount.8.html)
{{#include ../../../banners/hacktricks-training.md}}
