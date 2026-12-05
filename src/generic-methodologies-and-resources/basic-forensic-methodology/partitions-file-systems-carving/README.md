# <span class="translation-source-anchor" id="partitionsfile-systemscarving"></span>Partitionen/Dateisysteme/Carving

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="partitions"></span>Partitionen

Ein Datenträger kann mehrere **Partitionen** enthalten: logische Blockbereiche, die keinen physisch getrennten Speicher darstellen. Anfang und Länge von Partitionen werden in **logischen Sektoren** angegeben; nehmen Sie nicht an, dass jedes Image 512-Byte-Sektoren verwendet, denn es gibt auch logische Sektoren mit 4096 Byte.<sup>[[4]](#references)</sup>

### MBR (Master Boot Record)

Der MBR belegt den ersten logischen Sektor (LBA 0); seine vier 16-Byte-Partitionseinträge beginnen bei Byte 446. Der vorangehende Bereich enthält Bootcode und möglicherweise eine Datenträgersignatur.<sup>[[4]](#references)</sup>\
Er ermöglicht bis zu **4 Partitionen** (höchstens **nur 1** kann aktiv/**bootfähig** sein). Wenn Sie jedoch mehr Partitionen benötigen, können Sie **erweiterte Partitionen** verwenden. Die **letzten zwei Bytes** des 512-Byte-MBR sind die Bootsignatur **0x55 0xAA**. Nur eine Partition kann als aktiv markiert werden.\
Bei logischen Sektoren mit 512 Byte begrenzen die 32-Bit-Sektorfelder des MBR die Adressierbarkeit auf etwa **2 TiB** (2,2 TB).<sup>[[4]](#references)</sup>

![Partitionen – MBR (Master Boot Record): Der MBR unterstützt maximal 2,2 TB](<../../../images/image (350).png>)

![Partitionen – MBR (Master Boot Record): Der MBR unterstützt maximal 2,2 TB](<../../../images/image (304).png>)

Bei den **Bytes 440 bis 443** des MBR finden Sie die **Windows-Datenträgersignatur** (wenn Windows verwendet wird). Der logische Laufwerksbuchstabe der Festplatte hängt von der Windows-Datenträgersignatur ab. Eine Änderung dieser Signatur könnte den Start von Windows verhindern (Tool: [**Active Disk Editor**](https://www.disk-editor.org/index.html)).

![Partitionen – MBR (Master Boot Record): Bei den Bytes 440 bis 443 des MBR finden Sie die Windows-Datenträgersignatur (wenn Windows verwendet wird). Der logische Laufwerksbuchstabe der Festplatte...](<../../../images/image (310).png>)

**Format**

| Versatz      | Länge     | Element                |
| ----------- | ---------- | ------------------- |
| 0 (0x00)    | 446(0x1BE) | Bootcode           |
| 446 (0x1BE) | 16 (0x10)  | Erste Partition     |
| 462 (0x1CE) | 16 (0x10)  | Zweite Partition    |
| 478 (0x1DE) | 16 (0x10)  | Dritte Partition     |
| 494 (0x1EE) | 16 (0x10)  | Vierte Partition    |
| 510 (0x1FE) | 2 (0x2)    | Signatur 0x55 0xAA |

**Partitionsdatensatzformat**

| Versatz    | Länge   | Element                                                   |
| --------- | -------- | ------------------------------------------------------ |
| 0 (0x00)  | 1 (0x01) | Aktiv-Flag (0x80 = bootfähig)                          |
| 1 (0x01)  | 1 (0x01) | Startkopf                                             |
| 2 (0x02)  | 1 (0x01) | Startsektor (Bits 0–5); obere Zylinderbits (6–7) |
| 3 (0x03)  | 1 (0x01) | Niederwertigste 8 Bits des Startzylinders                           |
| 4 (0x04)  | 1 (0x01) | Partitions-Typcode (0x83 = Linux)                     |
| 5 (0x05)  | 1 (0x01) | Endkopf                                               |
| 6 (0x06)  | 1 (0x01) | Endsektor (Bits 0–5); obere Zylinderbits (6–7)   |
| 7 (0x07)  | 1 (0x01) | Niederwertigste 8 Bits des Endzylinders                             |
| 8 (0x08)  | 4 (0x04) | Sektoren vor der Partition (Little-Endian)            |
| 12 (0x0C) | 4 (0x04) | Sektoren in der Partition                                   |

Um eine Partition in einem MBR-Abbild eines ganzen Datenträgers zu untersuchen, ermitteln Sie zuerst ihre Start-LBA und die logische Sektorgröße. `mount` erwartet einen **Byte-Offset**, keine LBA; das folgende Beispiel gilt nur für ein Abbild mit 512-Byte-Sektoren, dessen Partition bei LBA 63 beginnt. Verwenden Sie bei nicht vertrauenswürdigen Abbildern oder Journaling-Dateisystemen stattdessen den isolierten, schreibgeschützten Ablauf unter [Abbildbeschaffung und Einbindung](../image-acquisition-and-mount.md).<sup>[[5]](#references)[[11]](#references)</sup>

![Partitionen – MBR (Master Boot Record): Um einen MBR unter Linux einzubinden, müssen Sie zunächst den Start-Offset ermitteln (dazu können Sie fdisk und den Befehl p verwenden).](<../../../images/image (413) (3) (3) (3) (2) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1).png>)

```bash
mmls -b 512 /path/to/image.dd  # Confirm the start LBA from this image
sudo mount -o ro,loop,offset=$((63 * 512)),noatime /path/to/image.dd /media/part/
```

**LBA (Logical Block Addressing)**

**Logical Block Addressing** (**LBA**) ist ein verbreitetes Schema zur **Angabe des Speicherorts von Datenblöcken** auf Computerspeichergeräten, üblicherweise auf sekundären Speichermedien wie Festplatten. LBA ist ein besonders einfaches lineares Adressierungsschema: **Blöcke werden durch einen ganzzahligen Index adressiert**, wobei der erste Block LBA 0, der zweite LBA 1 usw. ist.

### <span class="translation-source-anchor" id="gpt-guid-partition-table"></span>GPT (GUID-Partitionstabelle)

Die GUID-Partitionstabelle (GPT) speichert für jede Partition eine eindeutige GUID und verwendet primäre und Sicherungsmetadaten. Ihr Aufbau unterscheidet sich wie folgt von MBR:<sup>[[4]](#references)</sup>

- **Position und Größe**: LBA 0 enthält einen **schützenden MBR**. Der primäre GPT-Header befindet sich bei LBA 1; darauf folgt das Array der Partitionseinträge. Am Ende des Datenträgers befinden sich ein Sicherungsarray und ein Sicherungsheader. GPT verwendet 64-Bit-LBA-Felder, während MBR-Partitionseinträge 32-Bit-LBA-Felder verwenden.
- **Partitionsbeschränkungen**: Ein gängiges Eintragsarray mit 16 KiB fasst **128 Einträge zu je 128 Byte**, die Anzahl der Einträge wird jedoch im Header festgehalten und ist nicht durch GPT vorgegeben. Die adressierbare Größe hängt außerdem von der logischen Sektorgröße ab (etwa **9,4 ZB** bei 512-Byte-Sektoren).<sup>[[4]](#references)</sup>
- **Partitionsnamen**: Ermöglicht die Benennung von Partitionen mit bis zu 36 Unicode-Zeichen.

**Datenresilienz und Wiederherstellung**:

- **Redundanz**: Anders als MBR beschränkt GPT Partitions- und Startdaten nicht auf einen einzigen Ort. Es repliziert diese Daten über den Datenträger hinweg und verbessert damit Datenintegrität und Ausfallsicherheit.
- **Prüfsumme (CRC)**: Der Header und das Array der Partitionseinträge verfügen jeweils über eine CRC32-Prüfsumme. Eine CRC erkennt Inkonsistenzen; sie überwacht den Datenträger nicht kontinuierlich und repariert ihn auch nicht selbst. Ist die primäre Kopie ungültig, überprüfen Sie die Sicherungskopie bei der letzten LBA, bevor Sie eine Wiederherstellung an einer Arbeitskopie durchführen.<sup>[[4]](#references)</sup>

**Schützender MBR (LBA 0)**:

- GPT gewährleistet die Abwärtskompatibilität durch einen schützenden MBR. Diese Funktion befindet sich im Bereich des herkömmlichen MBR, soll aber verhindern, dass ältere MBR-basierte Dienstprogramme GPT-Datenträger versehentlich überschreiben, und damit die Datenintegrität auf GPT-formatierten Datenträgern schützen.

![GPT-Datenträgerlayout mit einem schützenden MBR, der primären Partitionstabelle und der Sicherungstabelle am Ende des Datenträgers](<../../../images/image (1062).png>)

Kbolino / Scorpiuss · [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:GUID_Partition_Table_Scheme.svg) · [CC BY-SA 2.5](https://creativecommons.org/licenses/by-sa/2.5/) · PNG, 240 × 330.

**Hybrid-MBR (LBA 0 + GPT)**

[Aus Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

Bei Betriebssystemen, die **GPT-basiertes Booten über BIOS** -Dienste statt EFI unterstützen, kann der erste Sektor weiterhin zum Speichern der ersten Stufe des **Bootloaders** verwendet werden, muss jedoch so **angepasst** werden, dass er **GPT** -**Partitionen** erkennt. Der Bootloader im MBR darf keine Sektorgröße von 512 Byte voraussetzen.

**Header der Partitionstabelle (LBA 1)**

[Aus Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

Der Header der Partitionstabelle definiert die verwendbaren Blöcke auf dem Datenträger. Außerdem definiert er die Anzahl und Größe der Partitionseinträge, aus denen die Partitionstabelle besteht (Offsets 80 und 84 in der Tabelle).

| Versatz    | Länge   | Inhalt                                                                                                                                                                     |
| --------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 0 (0x00)  | 8 Byte  | Signatur ("EFI PART", 45h 46h 49h 20h 50h 41h 52h 54h oder 0x5452415020494645ULL[ ](https://en.wikipedia.org/wiki/GUID_Partition_Table#cite_note-8)auf Little-Endian-Systemen) |
| 8 (0x08)  | 4 Byte  | Revision 1.0 (00h 00h 01h 00h) für UEFI 2.8                                                                                                                                  |
| 12 (0x0C) | 4 Byte  | Headergröße im Little-Endian-Format (in Byte, gewöhnlich 5Ch 00h 00h 00h oder 92 Byte)                                                                                                 |
| 16 (0x10) | 4 Byte  | [CRC32](https://en.wikipedia.org/wiki/CRC32) des Headers (Offset +0 bis zur Headergröße) im Little-Endian-Format; dieses Feld ist während der Berechnung auf null gesetzt                             |
| 20 (0x14) | 4 Byte  | Reserviert; muss null sein                                                                                                                                                       |
| 24 (0x18) | 8 Byte  | Aktuelle LBA (Speicherort dieser Headerkopie)                                                                                                                                   |
| 32 (0x20) | 8 Byte  | Backup-LBA (Position der anderen Header-Kopie)                                                                                                                               |
| 40 (0x28) | 8 Byte  | Erste nutzbare LBA für Partitionen (letzte LBA der primären Partitionstabelle + 1)                                                                                                       |
| 48 (0x30) | 8 Byte  | Letzte nutzbare LBA (erste LBA der sekundären Partitionstabelle − 1)                                                                                                                    |
| 56 (0x38) | 16 Byte | Festplatten-GUID in gemischter Endian-Darstellung                                                                                                                                                    |
| 72 (0x48) | 8 Byte  | Start-LBA eines Arrays mit Partitionseinträgen (in der primären Kopie immer 2)                                                                                                     |
| 80 (0x50) | 4 Byte  | Anzahl der Partitionseinträge im Array                                                                                                                                         |
| 84 (0x54) | 4 Byte  | Größe eines einzelnen Partitionseintrags (üblicherweise 80h oder 128)                                                                                                                        |
| 88 (0x58) | 4 Byte  | CRC32 des Arrays mit Partitionseinträgen in Little-Endian-Reihenfolge                                                                                                                            |
| 92 (0x5C) | \*       | Reserviert; muss für den Rest des Blocks null sein (420 Byte bei einer Sektorgröße von 512 Byte; bei größeren Sektorgrößen kann der Wert jedoch höher sein)                                      |

**Partitionseinträge (LBA 2–33)**

| Format eines GUID-Partitionseintrags |          |                                                                                                               |
| --------------------------- | -------- | ------------------------------------------------------------------------------------------------------------- |
| Versatz                      | Länge   | Inhalt                                                                                                      |
| 0 (0x00)                    | 16 Byte | [Partitions-Typ-GUID](https://en.wikipedia.org/wiki/GUID_Partition_Table#Partition_type_GUIDs) (gemischte Endianness) |
| 16 (0x10)                   | 16 Byte | Eindeutige Partitions-GUID (gemischte Endianness)                                                                          |
| 32 (0x20)                   | 8 Byte  | Erste LBA ([Little-Endian](https://en.wikipedia.org/wiki/Little_endian))                                      |
| 40 (0x28)                   | 8 Byte  | Letzte LBA (einschließlich, normalerweise ungerade)                                                                             |
| 48 (0x30)                   | 8 Byte  | Attributflags (z. B. kennzeichnet Bit 60 den Nur-Lese-Modus)                                                               |
| 56 (0x38)                   | 72 Byte | Partitionsname (36 [UTF-16](https://en.wikipedia.org/wiki/UTF-16)LE-Codeeinheiten)                               |

**Partitionstypen**

![MBR (Master Boot Record) – GPT (GUID Partition Table): 56 (0x38) | 72 Byte | Partitionsname (36 UTF-16LE-Codeeinheiten)](<../../../images/image (83).png>)

Weitere Partitionstypen unter [https://en.wikipedia.org/wiki/GUID_Partition_Table](https://en.wikipedia.org/wiki/GUID_Partition_Table).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="inspecting"></span>Untersuchen

Nachdem Sie das Forensik-Image mit [**ArsenalImageMounter**](https://arsenalrecon.com/downloads/) eingebunden haben, können Sie den ersten Sektor mit dem Windows-Tool [**Active Disk Editor**](https://www.disk-editor.org/index.html) untersuchen. Im folgenden Image wurde ein **MBR** auf **Sektor 0** erkannt und interpretiert:

![GPT (GUID Partition Table) – Untersuchen: Nachdem Sie das Forensik-Image mit ArsenalImageMounter eingebunden haben, können Sie den ersten Sektor mit dem Windows-Tool Active Disk Editor untersuchen. In der...](<../../../images/image (354).png>)

Suchen Sie bei GPT in der primären Kopfzeile bei **LBA 1** nach der Signatur _EFI PART_ ; LBA 0 enthält weiterhin den schützenden MBR.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="finding-data-outside-listed-partitions"></span>Daten außerhalb der aufgeführten Partitionen finden

Ein gelöschter Partitionseintrag oder eine absichtlich nicht genutzte Lücke kann dazu führen, dass sich ein Dateisystem außerhalb der aktuellen Partitionszuordnung befindet. Listen Sie auf einer **verifizierten, unveränderten Arbeitskopie** die nicht zugeordneten Bereiche auf und prüfen Sie dann, ob ein möglicher Start-LBA zu einem Dateisystem gehört. `mmls` und `fsstat` verwenden **Sektor-Offsets**; geben Sie beiden die tatsächliche logische Sektorgröße an. Verwechseln Sie GPT-Metadatensektoren nicht mit einem versteckten Volume.<sup>[[5]](#references)[[6]](#references)</sup>

```bash
mmls -b 512 -A disk.img                # Unallocated ranges: Start and Length
fsstat -b 512 -o 2048 disk.img       # Replace 2048 with a candidate Start LBA
```

Kann `fsstat` am Anfang der Lücke kein Dateisystem identifizieren, verwenden Sie in TestDisk **Analyse → Quick Search** und bei Bedarf anschließend **Deeper Search** . Drücken Sie bei einem möglichen Treffer `P`, um Dateien zu untersuchen; wählen Sie auf Beweismaterial nicht **Write** aus. Bei GPT-Images prüft `sgdisk --verify disk.img` die CRCs und die Übereinstimmung von primärer und Sicherungskopie. Nach einer erneuten Partitionierung kann ein Sicherungskopf jedoch veraltet sein, prüfen Sie daher vor der Wiederherstellung mögliche Partitionsgrenzen anhand der Dateisystemstrukturen.<sup>[[9]](#references)[[10]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="file-systems"></span>Dateisysteme

### <span class="translation-source-anchor" id="windows-file-systems-list"></span>Liste der Windows-Dateisysteme

- **FAT12/16**: MSDOS, WIN95/98/NT/200
- **FAT32**: 95/2000/XP/2003/VISTA/7/8/10
- **ExFAT**: 2008/2012/2016/VISTA/7/8/10
- **NTFS**: XP/2003/2008/2012/VISTA/7/8/10
- **ReFS**: 2012/2016

### FAT

Das Dateisystem **FAT (File Allocation Table)** ist um seine zentrale Komponente herum aufgebaut: die Dateizuordnungstabelle, die sich am Anfang des Volumes befindet. Ein Volume hat üblicherweise **zwei FAT-Kopien**, obwohl das BPB auch eine Kopie zulässt. Bei FAT12/16 befindet sich das Stammverzeichnis in einem festgelegten Bereich; FAT32 speichert es im Datenbereich am Cluster, der durch `BPB_RootClus` angegeben wird.<sup>[[7]](#references)</sup>

Die Zuordnungseinheit ist ein **Cluster**: `BPB_BytsPerSec × BPB_SecPerClus`, also nicht notwendigerweise 512 Byte. Der FAT-Typ wird durch die Anzahl der Datencluster bestimmt, nicht durch eine Versionszeichenfolge im Bootsektor. Die Grenzen der Clusteranzahl sind:<sup>[[7]](#references)</sup>

- **FAT12**: weniger als 4.085 Datencluster.
- **FAT16**: 4.085 bis 65.524 Datencluster.
- **FAT32**: mindestens 65.525 Datencluster; für die Clusternummer werden nur 28 Bit jedes 32-Bit-FAT-Eintrags verwendet.

Das 32-Bit-Feld für die Dateigröße begrenzt eine reguläre Datei auf **2³²−1 Byte** (knapp unter 4 GiB).<sup>[[7]](#references)</sup>

Zu den wichtigen Bestandteilen des Stammverzeichnisses, insbesondere bei FAT12 und FAT16, gehören:

- **Datei-/Ordnername** (bis zu 8 Zeichen)
- **Attribute**
- **Erstellungs-, Änderungs- und letzter Zugriffszeitpunkt**
- **Adresse in der FAT-Tabelle** (gibt den Startcluster der Datei an)
- **Dateigröße**

### EXT

**Ext2** ist das am häufigsten verwendete Dateisystem für **nicht journalingfähige** Partitionen (**Partitionen, die sich nicht häufig ändern**), etwa die Bootpartition. **Ext3/4** unterstützen **Journaling** und werden üblicherweise für die **übrigen Partitionen** verwendet.

## <span class="translation-source-anchor" id="metadata"></span>**Metadaten**

Einige Dateien enthalten Metadaten. Diese Informationen beziehen sich auf den Inhalt der Datei und können für eine analysierende Person mitunter interessant sein. Je nach Dateityp können sie beispielsweise Folgendes enthalten:

- Titel
- Verwendete MS-Office-Version
- Autor
- Erstellungs- und letzte Änderungsdaten
- Kameramodell
- GPS-Koordinaten
- Bildinformationen

Mit Tools wie [**exiftool**](https://exiftool.org) und [**Metadiver**](https://www.easymetadata.com/metadiver-2/) können Sie die Metadaten einer Datei abrufen.

## <span class="translation-source-anchor" id="deleted-files-recovery"></span>**Wiederherstellung gelöschter Dateien**

### <span class="translation-source-anchor" id="logged-deleted-files"></span>Protokollierte gelöschte Dateien

Wie bereits gesehen, gibt es mehrere Stellen, an denen die Datei nach dem „Löschen“ noch gespeichert ist. Das liegt daran, dass beim Löschen einer Datei aus einem Dateisystem meist nur markiert wird, dass sie gelöscht wurde; die Daten selbst werden jedoch nicht verändert. Anschließend kann man die Dateieinträge (wie die MFT) untersuchen und die gelöschten Dateien finden.<sup>[[2]](#references)</sup>

Außerdem speichert das Betriebssystem in der Regel viele Informationen über Änderungen am Dateisystem und Sicherungen. Daher kann man versuchen, diese zur Wiederherstellung der Datei oder möglichst vieler Informationen zu verwenden.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="file-carving"></span>**Dateischnitzeln**

**Dateischnitzeln** ist eine Technik, bei der versucht wird, **Dateien in großen Datenmengen zu finden**. Es gibt drei Hauptmethoden, mit denen solche Tools arbeiten: **anhand von Datei-Headern und -Footern**, anhand von Dateityp-**Strukturen** und anhand des **Inhalts** selbst.

Einfaches Schnitzeln anhand von Headern und Footern setzt zusammenhängende Blöcke voraus und kann nur ein Fragment zurückgeben, wenn eine Datei aufgeteilt ist. Dies ist keine absolute Einschränkung: PhotoRec bietet für einige fragmentierte JPEGs die CPU-intensive Option **Paranoid → bruteforce** , während eine formatbewusste Fragmentzusammensetzung auch andere unterstützte Dateitypen wiederherstellen kann. Unter [Tools zum Dateischnitzeln und zur Wiederherstellung](file-data-carving-recovery-tools.md#scalpel3-fragmented-carving) finden Sie einen aktuellen Arbeitsablauf zur Fragmentzusammensetzung.<sup>[[8]](#references)</sup>

Es gibt mehrere Tools zum Dateischnitzeln, bei denen Sie die zu suchenden Dateitypen angeben können.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="data-stream-carving"></span>Datenstrom-**S**chnitzeln

Datenstrom-Schnitzeln ähnelt dem Dateischnitzeln, aber **anstatt nach vollständigen Dateien zu suchen, werden interessante Informationsfragmente** gesucht.\
Anstatt beispielsweise nach einer vollständigen Datei mit protokollierten URLs zu suchen, sucht diese Technik nach URLs.


{{#ref}}
file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="secure-deletion"></span>Sicheres Löschen

Offensichtlich gibt es Möglichkeiten, Dateien und Teile der zugehörigen Protokolle **„sicher“ zu löschen**. Zum Beispiel kann man den **Inhalt überschreiben** einer Datei mehrmals mit Datenmüll und anschließend die **Protokolle** in der **$MFT** und der **$LOGFILE** zur Datei **entfernen** , und die **Volume Shadow Copies entfernen**.<sup>[[3]](#references)</sup>\
Man sollte beachten, dass selbst nach dieser Aktion **an anderen Stellen möglicherweise noch protokolliert ist, dass die Datei existiert**. Das stimmt, und zu den Aufgaben von Forensikern gehört es, diese Stellen zu finden.



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [GUID-Partitionstabelle – Wikipedia](https://en.wikipedia.org/wiki/GUID_Partition_Table)
- [2] [So durchsuchen Sie NTFS-$I30-Verzeichniseinträge nach Beweisen für gelöschte Dateien](https://www.osforensics.com/faqs-and-tutorials/how-to-scan-ntfs-i30-entries-deleted-files.html)
- [3] [Volumeschattenkopie-Dienst (VSS)](https://docs.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [4] [UEFI-Spezifikation: GPT-Festplattenlayout](https://uefi.org/specs/UEFI/2.9_A/05_GUID_Partition_Table_Format.html)
- [5] [Handbuch zu mmls von The Sleuth Kit](https://sleuthkit.org/sleuthkit/man/mmls.html)
- [6] [Handbuch zu fsstat von The Sleuth Kit](https://www.sleuthkit.org/sleuthkit/man/fsstat.html)
- [7] [Microsoft-FAT-Spezifikation](https://academy.cba.mit.edu/classes/networking_communications/SD/FAT.pdf)
- [8] [PhotoRec-Wiederherstellungsoptionen](https://www.cgsecurity.org/testdisk_doc/photorec.html)
- [9] [Wiederherstellung gelöschter Partitionen mit TestDisk](https://www.cgsecurity.org/testdisk_doc/partition_recovery.html)
- [10] [sgdisk-Handbuch](https://manpages.debian.org/trixie/gdisk/sgdisk.8.en.html)
- [11] [mount(8)-Handbuch](https://man7.org/linux/man-pages/man8/mount.8.html)
{{#include ../../../banners/hacktricks-training.md}}
