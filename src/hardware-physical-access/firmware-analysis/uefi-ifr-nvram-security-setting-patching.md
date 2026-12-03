# <span class="translation-source-anchor" id="uefi-ifr-and-nvram-security-setting-patching"></span>UEFI-IFR- und NVRAM-Sicherheitskonfigurationen patchen

{{#include ../../banners/hacktricks-training.md}}

Ein Setup-Kennwort schützt die Firmware-Benutzeroberfläche, authentifiziert aber nicht unbedingt die in SPI-Flash gespeicherten Konfigurationsbytes. Bei physischem Schreibzugriff kann eine prüfende Person eine verborgene oder gesperrte UEFI-Einstellung von ihrer **Human Interface Infrastructure (HII) Internal Forms Representation (IFR)** der zugrunde liegenden NVRAM-Variable zuordnen, diesen Wert offline patchen und die Firmware erneut flashen. Auf einem betroffenen Dell-System änderte dies den IOMMU-Zustand vor dem Start, während das grafische Setup weiterhin anzeigte, dass der DMA-Schutz aktiviert sei.<sup>[[3]](#references)</sup>

> [!CAUTION]
> Firmware-Schreibvorgänge können das Zielgerät dauerhaft unbrauchbar machen. Arbeiten Sie mit einem autorisierten, wiederherstellbaren Testgerät, bewahren Sie das Originalabbild auf und erstellen Sie vor jeder Änderung mindestens drei unabhängige Auslesungen, deren kryptografische Hashwerte übereinstimmen.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="acquire-the-firmware-image"></span>Firmware-Abbild erfassen

Lesen Sie nur den BIOS-Bereich aus, wenn der Intel-Flash-Descriptor den Hostzugriff zulässt, oder verwenden Sie einen externen Programmer mit passender Spannung und eine In-Circuit-Klemme. Für die Wiederherstellung eines nicht mehr startfähigen Geräts ist normalerweise ein externer Programmer erforderlich.<sup>[[3]](#references)[[9]](#references)</sup>

```bash
flashrom -p internal -r dump.bin --ifd -i bios
sha256sum dump*.bin
```

Gehen Sie nicht davon aus, dass eine Update-Kapsel des Herstellers dem Inhalt des Chips entspricht: Sie lässt möglicherweise NVRAM aus, enthält Kapselungen oder ist verschlüsselt. [UEFITool](https://github.com/LongSoft/UEFITool) kann ein rohes UEFI-Abbild in Firmware-Volumes, Dateien und Abschnitte zerlegen.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="map-an-ifr-question-to-nvram"></span>IFR-Frage NVRAM zuordnen

[IFRExtractor-RS](https://github.com/LongSoft/IFRExtractor-RS) konvertiert HII-Formularpakete in Text und macht Einstellungen sichtbar, die eine Hersteller-GUI verbirgt, umbenennt oder unterdrückt. Die Ausgabe kann die Frage, den Variablenspeicher, den Byte-Offset, die Speicherbreite, gültige Werte und die bedingte Sichtbarkeit angeben.<sup>[[8]](#references)</sup>

1. Öffnen Sie den Dump in UEFITool, suchen Sie nach der Firmware-Datei namens `Setup`, erweitern Sie sie bis zum PE32-Image-Abschnitt und wählen Sie **Extract body**.
2. Führen Sie IFRExtractor-RS für den extrahierten EFI-/PE32-Body aus und durchsuchen Sie anschließend den generierten Text nach Steuerelementen wie `DMA`, `IOMMU`, `VT-d`, `Secure Boot` oder der vom Hersteller verwendeten Bezeichnung.
3. Notieren Sie `VarStoreId`, `VarOffset`, `Size`, gültige Optionen und die Frage-ID. Leiten Sie die Bedeutung eines Werts nicht allein aus `Flags` ab.
4. Suchen Sie die passende Deklaration `VarStore`/`VarStoreEfi` und ordnen Sie die numerische Speicher-ID dem **Namen und der GUID** ihrer Variable zu.
5. Suchen Sie diese GUID in UEFITool, bis Sie das entsprechende NVRAM-Objekt finden. Öffnen Sie die **Body hex view** und navigieren Sie zu `VarOffset` relativ zum Variablen-Body – nicht zum gesamten Flash-Abbild.<sup>[[3]](#references)</sup>

```bash
./ifrextractor Section_PE32_image_Setup_body.efi
rg -i 'dma|iommu|vt-d|secure boot' *.ifr.txt
```

In einem Dell-Abbild wurde die betreffende Frage beispielsweise als `Control Iommu Pre-boot Behavior` beschrieben, mit `VarStoreId: 0x1`, `VarOffset: 0x975` und einem 8-Bit-Feld. Der Speicher `0x1` wurde der Variable `Setup` und der GUID `EC87D643-EBA4-4BB5-A1E5-3F3E36B20DA9` zugeordnet; Vergleichs-Dumps bestätigten für diese Firmware `01` als aktiviert und `00` als deaktiviert.<sup>[[3]](#references)</sup>

> [!WARNING]
> GUIDs, Offsets, Strukturlayouts, doppelte Variableninstanzen und Wertkodierungen können sich je nach Modell und Firmwareversion unterscheiden. Verwenden Sie den Beispiel-Offset niemals als universellen Dell-Wert.

## <span class="translation-source-anchor" id="validate-with-differential-dumps"></span>Mit Vergleichs-Dumps überprüfen

Wenn die Setup-Oberfläche auf einem gleichwertigen Testgerät verfügbar ist, erstellen Sie einen Dump mit aktivierter und einen weiteren mit deaktivierter Option. Vergleichen Sie den anhand des IFR ermittelten Variablen-Body und bestätigen Sie, dass sich nur das erwartete Feld ändert. So lässt sich die tatsächliche Kodierung bestimmen und eine aktive Variable von veralteten, Standard- oder Wiederherstellungskopien unterscheiden. Patchen Sie eine Kopie des verifizierten Originalabbilds, öffnen Sie sie erneut in UEFITool und bestätigen Sie vor dem erneuten Flashen, dass die Änderung außerhalb authentifizierter oder gemessener Codebereiche liegt.<sup>[[3]](#references)[[4]](#references)</sup>

Eine gezielte Änderung kann weniger Nebenwirkungen haben als das Löschen eines Firmware-Passworts, wodurch möglicherweise ein Werkszustand hergestellt, die erneute Eingabe gerätespezifischer Daten erforderlich oder die TPM-PCR-Messwerte verändert werden. Eine gezielte Offline-Änderung kann jedoch auch zu einer gefährlichen **Abweichung zwischen angezeigtem und wirksamem Zustand** führen: Die Benutzeroberfläche und die Verwaltungstools zeigen möglicherweise den alten Wert an, während die frühe Firmware das gepatchte Byte verwendet. Die demonstrierte Änderung löste keine BitLocker-Wiederherstellung aus und überstand ein BIOS-Update des Herstellers, da das Update den veränderten NVRAM-Zustand beibehielt.<sup>[[3]](#references)</sup>

Der [Dell UEFI Patcher](https://github.com/craigsblackie/Dell_UEFI_Patcher) des Autors veranschaulicht einen modellspezifischen Patcher, der Bereiche des Intel Boot Guard Initial Boot Block erkennt und normale Schreibvorgänge darin verweigert. Verwenden Sie den Analysemodus, bevor Sie `--apply` ausführen, prüfen Sie jeden möglichen Treffer und betrachten Sie die Standardeinstellungen als Beispiele, nicht als übertragbare Offsets.<sup>[[4]](#references)</sup>

```bash
python3 dell_bios_patcher.py bios_dump.bin
python3 dell_bios_patcher.py bios_dump.bin patched.bin --apply
```

## <span class="translation-source-anchor" id="automate-the-mapping-with-nvramap"></span>Die Zuordnung mit NVRAMap automatisieren

[NVRAMap](https://github.com/PN-Tester/NVRAMap) automatisiert die IFR-Extraktion, ordnet die `VarStoreId` einer Frage der NVRAM-GUID bzw. dem NVRAM-Namen zu, zeigt aktuelle Optionswerte an und kann das ausgewählte Feld bearbeiten. Es kann mit einem vollständigen Firmware-Dump oder separat extrahierten EFI- und NVRAM-Blobs arbeiten.<sup>[[5]](#references)</sup>

```bash
# EFI question -> backing NVRAM value
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --dump-ifr ifr.txt

# Interactive editor after reviewing the mapping
python3 NVRAMap.py -mode 1 -firmware dump.bin -terms DMA,IOMMU --modify
```

Automatisierung macht passende Dumps, Wiederherstellungshardware, Prüfungen der Bereichsintegrität oder eine Validierung nach dem Flashen nicht überflüssig.

## <span class="translation-source-anchor" id="chaining-a-pre-boot-iommu-downgrade-into-windows-dma-access"></span>Eine prä-bootseitige IOMMU-Herabstufung mit Windows-DMA-Zugriff verketten

Wenn der gepatchte Wert PCIe-DMA vor ExitBootServices zulässt, kann [DMAReaper](https://github.com/PN-Tester/DMAReaper) von der EFI-Systemtabelle aus die ACPI-Stammtabellen durchlaufen, die `DMAR`-Tabelle finden und überschreiben, bevor Windows sie einliest. Ohne verwendbare DMAR-Daten kann Windows möglicherweise den IOMMU-gestützten Kernel-DMA-Schutz nicht initialisieren. DMAReaper deaktiviert VBS/HVCI **nicht** eigenständig.<sup>[[1]](#references)</sup>

In der demonstrierten Angriffskette wurde das Ziel anschließend im abgesicherten Modus gestartet, um die verbleibende VBS-Barriere zu beseitigen. Danach patchte [PCILeech](https://github.com/ufrisk/pcileech) den physischen Speicher anhand einer Sticky-Keys-Signatur:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
sudo ./pcileech patch -sig stickykeys_cmd_win
```

Nach einem erfolgreichen, mit dem Build kompatiblen Patch öffnete das Aufrufen der Einrastfunktion am Windows-Anmeldebildschirm eine Eingabeaufforderung als `NT AUTHORITY\SYSTEM`. Signaturen und erreichbare Speicherbereiche hängen vom Ziel, Build und der Hardware ab; ein gemeldeter Treffer belegt nicht, dass jede Windows-Version ausnutzbar ist.<sup>[[2]](#references)[[3]](#references)</sup>

Verlassen Sie sich bei der Validierung nicht auf das Firmwaremenü. Prüfen Sie **Systeminformationen (`msinfo32.exe`) → Kernel-DMA-Schutz**, überprüfen Sie VBS separat, kontrollieren Sie, ob das Betriebssystem eine gültige DMAR-Tabelle erhalten hat, und testen Sie die tatsächliche DMA-Erreichbarkeit. Windows meldet den Kernel-DMA-Schutz nur, wenn die Plattform und die Firmware die erforderliche IOMMU-Konfiguration unterstützen.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [DMAReaper – Kernel-DMA-Schutz durch prä-bootseitiges Überschreiben der DMAR-Tabelle deaktivieren](https://github.com/PN-Tester/DMAReaper)
- [2] [PCILeech – Software für Direct-Memory-Access-Angriffe](https://github.com/ufrisk/pcileech)
- [3] [MDSec – Sicherheitsfunktionen in einem gesperrten BIOS deaktivieren](https://mdsec.co.uk/2026/03/disabling-security-features-in-a-locked-bios)
- [4] [Dell UEFI Patcher – IBB-bewusstes NVRAM-Patching](https://github.com/craigsblackie/Dell_UEFI_Patcher)
- [5] [NVRAMap – EFI-Einstellungen NVRAM-Werten zuordnen](https://github.com/PN-Tester/NVRAMap)
- [6] [Microsoft Learn – Kernel-DMA-Schutz](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt)
- [7] [UEFITool – UEFI-Firmware-Image-Viewer und Parser](https://github.com/LongSoft/UEFITool)
- [8] [IFRExtractor-RS – UEFI-IFR in menschenlesbaren Text extrahieren](https://github.com/LongSoft/IFRExtractor-RS)
- [9] [flashrom-Handbuch – Programmer sowie Lese- und Schreibvorgänge](https://flashrom.org/classic_cli_manpage.html)

{{#include ../../banners/hacktricks-training.md}}
