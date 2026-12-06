# <span class="translation-source-anchor" id="filedata-carving--recovery-tools"></span>Datei-/Daten-Carving- und Wiederherstellungstools

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="carving--recovery-tools"></span>Carving- und Wiederherstellungstools

Carve immer eine **verifizierte Kopie**, nicht das Originalgerät. Unter [Abbilderstellung und Einbindung](../image-acquisition-and-mount.md) findest du schreibgeschützte Erfassungs- und Hashing-Workflows.

Weitere Tools unter [https://github.com/Claudio-C/awesome-datarecovery](https://github.com/Claudio-C/awesome-datarecovery)

### <span class="translation-source-anchor" id="autopsy"></span>Autopsie

Das am häufigsten in der Forensik verwendete Tool zum Extrahieren von Dateien aus Abbildern ist [**Autopsy**](https://www.autopsy.com/download/). Lade es herunter, installiere es und lasse die Datei einlesen, um „versteckte“ Dateien zu finden. Beachte, dass Autopsy für die Unterstützung von Festplattenabbildern und anderen Arten von Abbildern entwickelt wurde, nicht aber für einfache Dateien.

### Binwalk <a href="#binwalk" id="binwalk"></a>

**Binwalk** ist ein Tool zur Analyse von Binärdateien, mit dem eingebettete Inhalte gefunden werden können. **Binwalk v3** ist eine Neufassung in Rust mit automatischer Extraktion (`-e`), Raw-Carving bekannter und unbekannter Objekte (`-c`), rekursiver Matroschka-Analyse (`-M`) und konfigurierbaren Worker-Threads. Das Projekt empfiehlt seinen Docker-Build, wenn alle externen Extraktoren benötigt werden; `cargo install binwalk` installiert die Rust-CLI, aber nicht diese externen Abhängigkeiten.<sup>[[11]](#references)</sup>

**Nützliche v3-Befehle**:

```bash
cargo install binwalk                 # CLI only; install extractors separately
binwalk firmware.bin                  # Identify embedded content
binwalk -e firmware.bin               # Extract recognised objects
binwalk -c -d carved firmware.bin     # Carve known and unknown objects
binwalk -Me -d extracted firmware.bin # Extract and recursively scan results
binwalk -e -l results.json firmware.bin
```

Das ältere v2-Rezept `--dd='.*'` ist **kein** v3-Äquivalent zu `-c`; prüfe beim Ausführen älterer CTF-/Write-up-Befehle zuerst `binwalk --version`.<sup>[[11]](#references)</sup>

⚠️  **Sicherheitshinweis** – Die Versionen **2.1.2b bis 2.3.3** sind von einer **Path-Traversal** -Schwachstelle betroffen (CVE-2022-4510); laut Advisory gibt es keine gepatchte pip-Version. Extrahiere mit betroffenen Versionen keine nicht vertrauenswürdigen Samples oder schotte das Tool mit einem Container/einer nicht privilegierten UID ab.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="foremost"></span>Vor allem

Ein weiteres häufig verwendetes Tool zum Auffinden versteckter Dateien ist **foremost**. Die Konfigurationsdatei von foremost findest du unter `/etc/foremost.conf`. Wenn du nur nach bestimmten Dateien suchen möchtest, kommentiere deren Einträge aus. Wenn du nichts auskommentierst, sucht foremost nach den standardmäßig konfigurierten Dateitypen.

```bash
sudo apt-get install foremost
foremost -v -i file.img -o output
# Discovered files will appear inside the folder "output"
```

### <span class="translation-source-anchor" id="scalpel"></span>**Skalpell**

**Scalpel** ist ein weiteres Tool, mit dem sich **in einer Datei eingebettete Dateien** finden und extrahieren lassen. In diesem Fall musst du in der Konfigurationsdatei (_/etc/scalpel/scalpel.conf_) die Dateitypen auskommentieren, die extrahiert werden sollen.

```bash
sudo apt-get install scalpel
scalpel file.img -o output
```

### <span class="translation-source-anchor" id="scalpel3-fragmented-carving"></span>Fragmentiertes Carving mit Scalpel3

Wenn eine Metadaten-basierte Wiederherstellung und zusammenhängendes Carving unvollständige, aufgeteilte Dateien hinterlassen, kann **Scalpel3** unterstützte Formate mithilfe von Datei-/Block-Validatoren wieder zusammensetzen. Es basiert auf einer anderen Codebasis als der oben genannte ältere Befehl `scalpel`. Erstelle zunächst die erforderliche Blockmap mit derselben **Blockgröße** , die beim Carving verwendet wird. Verwende, sofern bekannt, die Clustergröße des Dateisystems aus `fsstat` oder ermittle vor dem Durchsuchen eines Partitionsabbilds einen begründbaren Wert. Führe den Vorgang nur mit einer verifizierten Kopie aus und speichere die Ausgabe auf einem separaten Datenträger.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

```bash
git clone https://github.com/nolaforensix/scalpel3-release.git
cd scalpel3-release && ./init_scalpel3.sh && cd src
./crblockmap -q 4096 /evidence/partition.img /analysis/partition.blockmap
./scalpel3 -Y cpu -q 4096 -w -b -o /analysis/scalpel3 \
  /evidence/partition.img /analysis/partition.blockmap
```

Ersetze `4096` durch die gewählte Blockgröße. `-w` behält **PROMISING** -Kandidaten ebenso wie validierte Kandidaten bei, und `-b` schreibt Blockvektoren, die bei der Prüfung rekonstruierter Layouts helfen. Eine Datei in PROMISING oder mit einer vertraut wirkenden Erweiterung ist kein Beleg für eine vollständige Wiederherstellung; überprüfe den Inhalt vor der Verwendung.<sup>[[13]](#references)[[14]](#references)</sup> Um gelöschte Partitionen oder Lücken vor dem Carving zu finden, siehe [Daten außerhalb aufgelisteter Partitionen finden](./#finding-data-outside-listed-partitions).

### Bulk Extractor 2.x   

Dieses Tool ist in Kali enthalten, aber du findest es hier: <https://github.com/simsong/bulk_extractor>

Bulk Extractor kann ein Abbild eines Beweismittels durchsuchen und **pcap-Fragmente**, **Netzwerk-Artefakte (URLs, Domains, IPs, MACs, E-Mail-Adressen)** sowie viele andere Objekte **parallel mit mehreren Scannern** extrahieren.

Die Version 2.1.1 dokumentiert einen Autotools-Build und die Einstellung `-S jpeg_carve_mode=2`, um alle zusammenhängenden JPEGs zu extrahieren.<sup>[[2]](#references)</sup>

```bash
# Build from source – v2.1.1 (April 2024) requires C++17
git clone --branch v2.1.1 --recurse-submodules https://github.com/simsong/bulk_extractor.git
cd bulk_extractor
./bootstrap.sh
./configure
make -j"$(nproc)"
sudo make install

# Scan an image and carve contiguous JPEGs
bulk_extractor -o out_folder -S jpeg_carve_mode=2 /evidence/disk.img
```

Das mitgelieferte `bulk_diff.py` vergleicht zwei Bulk-Extractor-Durchläufe, während `bulk_extractor_reader.py` die Berichts- und Feature-Dateien ausliest.<sup>[[3]](#references)</sup>

### PhotoRec

Du findest es unter <https://www.cgsecurity.org/wiki/TestDisk_Download>

Es gibt eine GUI- und eine CLI-Version. Du kannst die **Dateitypen** auswählen, nach denen PhotoRec suchen soll.

![Alle Scanner ausführen, JPEGs aggressiv extrahieren und eine Bodyfile erstellen – PhotoRec: Es gibt eine GUI- und eine CLI-Version. Du kannst die Dateitypen auswählen, nach denen PhotoRec suchen soll](<../../../images/image (242).png>)

### <span class="translation-source-anchor" id="the-sleuth-kit-tsk_recover-metadata-first"></span>The Sleuth Kit `tsk_recover` (metadatenbasiert)

Versuche vor dem Extrahieren anhand von Rohsignaturen eine dateisystembewusste Wiederherstellung, wenn die Volume-Metadaten noch analysiert werden können. `tsk_recover` exportiert standardmäßig nur nicht zugewiesene Dateien; `-a` wählt zugewiesene Dateien aus und `-e` exportiert beide. Bei einem Abbild der gesamten Festplatte übergib den **Startsektor** der Partition aus `mmls` an `-o` (wandle ihn nicht in Bytes um). Wenn die Eingabe bereits ein Partitionsabbild ist, lass `-o` weg.<sup>[[12]](#references)</sup>

```bash
sudo apt install sleuthkit
mmls disk.img                         # Note the partition start sector, e.g. 2048
mkdir recovered-deleted recovered-all
tsk_recover -o 2048 disk.img recovered-deleted/
tsk_recover -e -o 2048 disk.img recovered-all/
```

Dieser Durchlauf kann dateisystembasierte Namen und Pfade erhalten, die sich mit einer Extraktion anhand von Headern/Fußzeilen nicht wiederherstellen lassen. Führe anschließend Foremost, Scalpel oder PhotoRec für Einträge aus, deren Metadaten fehlen oder unbrauchbar sind.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="ddrescue--ddrescueview-imaging-failing-drives"></span>ddrescue + ddrescueview (Abbilder von defekten Laufwerken erstellen)

Wenn ein physisches Laufwerk instabil ist, empfiehlt es sich, **zuerst ein Abbild davon zu erstellen** und die Extraktionstools nur auf das Abbild anzuwenden. `ddrescue` (GNU-Projekt) konzentriert sich darauf, beschädigte Datenträger zuverlässig zu kopieren und dabei ein Protokoll der unlesbaren Sektoren zu führen.

```bash
sudo apt install gddrescue ddrescueview   # On Debian-based systems
# First pass – try to get as much data as possible without retries
sudo ddrescue -f -n /dev/sdX suspect.img suspect.log
# Second pass – aggressive, 3 retries on the remaining bad areas
sudo ddrescue -d -r3 /dev/sdX suspect.img suspect.log

# Visualise the status map (green=good, red=bad)
 ddrescueview suspect.log
```

Die Option **`--cluster-size`** legt fest, wie viele Sektoren gleichzeitig kopiert werden; kleinere Werte können bei langsamen Laufwerken hilfreich sein.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="extundelete--ext4magic-ext-34-undelete"></span>Extundelete / Ext4magic (Wiederherstellung gelöschter EXT-3/4-Dateien)

Wenn das Quelldateisystem auf Linux EXT basiert, kannst du möglicherweise kürzlich gelöschte Dateien **ohne vollständige Extraktion** wiederherstellen. Diese journalbasierten Tools funktionieren mit einem nicht eingebundenen Dateisystem oder einem schreibgeschützten Abbild.<sup>[[8]](#references)[[9]](#references)</sup>

```bash
# Attempt journal-based undelete (metadata must still be present)
extundelete disk.img --restore-all

# Multi-stage recovery from an ext4 image
ext4magic disk.img -M -d ./recovered
```

> **Hinweis zur Kompatibilität** – ext4magic wird nicht mehr weiterentwickelt; auf der Projektseite wird darauf hingewiesen, dass aktuelle Dateisysteme nicht mehr damit kompatibel sind.<sup>[[10]](#references)</sup>

> 🛈 Wenn das Dateisystem nach dem Löschen eingebunden wurde, wurden die Datenblöcke möglicherweise bereits wiederverwendet – in diesem Fall ist eine ordnungsgemäße Extraktion (Foremost/Scalpel) weiterhin erforderlich.

### binvis

Sieh dir den [Quellcode](https://code.google.com/archive/p/binvis/) und das [Webseitentool](https://binvis.io/#/) an.

#### <span class="translation-source-anchor" id="features-of-binvis"></span>Funktionen von BinVis

- Visueller und interaktiver **Struktur-Viewer**
- Mehrere Diagramme für unterschiedliche Fokusbereiche
- Fokussierung auf Teile einer Probe
- **Erkennen von Zeichenfolgen und Ressourcen**, z. B. in PE- oder ELF-Dateien
- **Muster** für die Kryptoanalyse von Dateien finden
- **Erkennen** von Packer- oder Encoder-Algorithmen
- Steganografie anhand von Mustern **identifizieren**
- **Visueller** Binärvergleich

BinVis ist ein großartiger **Einstieg, um sich in einem Black-Box-Szenario mit einem unbekannten Ziel vertraut zu machen** .

Folgen Sie nach der Wiederherstellung einer verdächtigen Datei dem [Steganografie-Triage-Workflow](../../../stego/workflow/README.md#quick-triage-checklist), um eingebettete Dateien oder angehängte Bytes von einer Verbergung auf Inhaltsebene zu unterscheiden.

## <span class="translation-source-anchor" id="specific-data-carving-tools"></span>Spezielle Tools zur Datenrettung

### FindAES

Sucht nach AES-Schlüsseln, indem die zugehörigen Schlüsselpläne durchsucht werden. Kann 128-, 192- und 256-Bit-Schlüssel finden, wie sie beispielsweise von TrueCrypt und BitLocker verwendet werden.

Hier herunterladen: [hier](https://sourceforge.net/projects/findaes/).

### <span class="translation-source-anchor" id="yara-x-triaging-carved-artefacts"></span>YARA-X (Triage geborgener Artefakte)

[YARA-X](https://github.com/VirusTotal/yara-x) ist eine 2024 eingeführte Neuimplementierung von YARA in Rust; VirusTotal berichtet, dass einige Regeln mit regulären Ausdrücken und komplexen Schleifen deutlich schneller ausgeführt werden können.<sup>[[5]](#references)</sup> Die CLI heißt `yr`, und der Befehl `scan` unterstützt rekursive Scans, die Angabe einer Thread-Anzahl und die Ausgabe von Metadaten.<sup>[[6]](#references)</sup>

```bash
# Scan every carved object produced by bulk_extractor
yr scan --recursive --threads 8 --print-meta rules/index.yar out_folder/
```

## <span class="translation-source-anchor" id="complementary-tools"></span>Ergänzende Tools

Mit [**viu** ](https://github.com/atanunq/viu)können Sie Bilder im Terminal ansehen.  \
Mit dem Linux-Kommandozeilenprogramm **pdftotext** können Sie ein PDF in Text umwandeln und lesen.







## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Versionshinweise zu Autopsy 4.21](https://github.com/sleuthkit/autopsy/releases/tag/autopsy-4.21.0)
- [2] [README zu bulk_extractor v2.1.1](https://github.com/simsong/bulk_extractor/blob/v2.1.1/README.md)
- [3] [README zu den Python-Tools von bulk_extractor](https://raw.githubusercontent.com/simsong/bulk_extractor/v2.1.1/python/README.txt)
- [4] [Path traversal in binwalk (CVE-2022-4510) – GitHub Advisory Database](https://github.com/advisories/GHSA-3cm8-v4mc-gppg)
- [5] [YARA ist tot, lang lebe YARA-X – VirusTotal-Blog](https://blog.virustotal.com/2024/05/yara-is-dead-long-live-yara-x.html)
- [6] [YARA-X-CLI-Befehle](https://virustotal.github.io/yara-x/docs/cli/commands/)
- [7] [GNU-ddrescue-Handbuch](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html)
- [8] [extundelete](https://extundelete.sourceforge.net/)
- [9] [ext4magic-Handbuch](https://ext4magic.sourceforge.net/manpage_en.html)
- [10] [Projektstatus von ext4magic](https://sourceforge.net/projects/ext4magic/)
- [11] [Binwalk v3 README](https://github.com/ReFirmLabs/binwalk/blob/master/README.md)
- [12] [The Sleuth Kit: Handbuch zu tsk_recover](https://sleuthkit.org/sleuthkit/man/tsk_recover.html)
- [13] [Scalpel3-README](https://github.com/nolaforensix/scalpel3-release/blob/main/README.md)
- [14] [Scalpel3-Handbuch](https://github.com/nolaforensix/scalpel3-release/blob/main/man/scalpel3.1)
- [15] [Scalpel3-Testablauf](https://github.com/nolaforensix/scalpel3-release/blob/main/src/TESTS/cmdline.test)
{{#include ../../../banners/hacktricks-training.md}}
