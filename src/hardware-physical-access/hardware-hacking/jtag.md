# <span class="translation-source-anchor" id="jtag-and-swd"></span>JTAG und SWD

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="jtag-and-boundary-scan"></span>JTAG und Boundary-Scan

JTAG (IEEE 1149.1) unterstützt Boundary-Scan-Tests mithilfe von Zellen, die um die I/O-Pins eines Geräts angeordnet sind. Viele Prozessoren stellen über denselben Test Access Port (TAP) außerdem herstellerspezifische Debug-Funktionen bereit. Boundary-Scan und CPU-Debugging sind verwandte Einsatzgebiete von JTAG, aber keine Synonyme.<sup>[[7]](#references)</sup>

Der JTAG-Standard definiert **spezielle Befehle für Boundary-Scans**, darunter:

- **BYPASS** wählt ein ein Bit breites Bypass-Register aus, sodass andere Geräte in einer Scan-Kette mit minimalem Aufwand erreicht werden können.
- **SAMPLE/PRELOAD** erfasst Pin-Werte während des normalen Betriebs und kann das Boundary-Scan-Register vor einem anderen Befehl vorladen.
- **EXTEST** setzt und liest Pin-Zustände aus.

Es können auch weitere Befehle unterstützt werden, zum Beispiel:

- **IDCODE** zur Identifizierung eines Geräts
- **INTEST** zum internen Testen des Geräts

Diese Anweisungen können Ihnen begegnen, wenn Sie ein Werkzeug wie den JTAGulator verwenden.

### <span class="translation-source-anchor" id="the-test-access-port"></span>Der Testzugangsport

Der **Test Access Port (TAP)** ermöglicht den Zugriff auf die JTAG-Testlogik einer Komponente. Vier Signale sind erforderlich; `TRST` ist optional:<sup>[[7]](#references)</sup>

- Testeingang für den Takt (**TCK**) TCK ist der **Takt** , der festlegt, wie oft der TAP-Controller eine einzelne Aktion ausführt (also zum nächsten Zustand in der Zustandsmaschine wechselt).
- Eingang für die Testmodusauswahl (**TMS**) TMS steuert die **endliche Zustandsmaschine**. Bei jedem Taktschlag prüft der JTAG-TAP-Controller des Geräts die Spannung am TMS-Pin. Liegt die Spannung unter einem bestimmten Schwellenwert, gilt das Signal als niedrig und wird als 0 interpretiert; liegt sie über einem bestimmten Schwellenwert, gilt es als hoch und wird als 1 interpretiert.
- Der Testdateneingang (**TDI**) schiebt serielle Anweisungen oder Testdaten in das ausgewählte TAP-Register. IEEE 1149.1 legt das Übertragungsverhalten des TAP fest, während die Hersteller optionale Anweisungen und Debug-Register definieren.
- Der Testdatenausgang (**TDO**) ist der Pin, über den **Daten aus dem Chip ausgegeben werden**.
- Der Test-Reset-Eingang (**TRST**) setzt die endliche Zustandsmaschine mit dem optionalen TRST **in einen definierten Ausgangszustand** zurück. Wird TMS alternativ fünf aufeinanderfolgende Taktzyklen lang auf 1 gehalten, löst dies ebenfalls einen Reset aus, genau wie über den TRST-Pin. Deshalb ist TRST optional.

Manchmal sind diese Pins auf der Leiterplatte markiert. In anderen Fällen musst du sie möglicherweise **finden**.

## <span class="translation-source-anchor" id="serial-wire-debug-swd"></span>Serielle Drahtdebugschnittstelle (SWD)

SWD ist Arms Debug-Schnittstelle mit zwei Pins und paketbasierter Übertragung.<sup>[[10]](#references)</sup>

Die Schnittstelle verwendet **SWDIO** bidirektional für Daten und **SWCLK** für den Takt. Viele Geräte implementieren einen **Serial Wire/JTAG Debug Port (SWJ-DP)** , über den zwischen SWD und JTAG auf gemeinsam genutzten Pins gewählt werden kann.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="safer-pin-hunting-and-hardware-setup"></span>Sicherere Pin-Suche und Hardwareeinrichtung

- Ermitteln Sie zuerst Vtref und GND mit einem Multimeter. Viele Adapter benötigen Vtref, um die E/A-Spannung einzustellen.
- Pegelwandlung: Bevorzugen Sie bidirektionale Pegelwandler, die für Push-Pull-Signale ausgelegt sind (JTAG-Leitungen sind keine Open-Drain-Leitungen). Verwenden Sie für JTAG keine I2C-Pegelwandler mit automatischer Richtungsumschaltung.
- Nützliche Adapter: FT2232H/FT232H-Platinen (z. B. Tigard), CMSIS-DAP, J-Link, ST-LINK (herstellerspezifisch), ESP-USB-JTAG (bei ESP32-Sx). Schließen Sie mindestens TCK, TMS, TDI, TDO, GND und Vtref an; optional auch TRST und SRST.

Bei einem undokumentierten Header lässt sich GND durch Durchgangsmessung zu einer bekannten Massefläche ermitteln **, solange das Zielgerät nicht mit Strom versorgt wird**. Schalten Sie nach dem Wechsel in den Spannungsmessmodus das Gerät ein. Klassifizieren Sie nicht jeden Pin mit hoher Spannung als Vtref: Hohe digitale Eingänge können auf dem Messgerät ähnlich aussehen. Verfolgen Sie mögliche Versorgungsschienen bis zu nahegelegenen Entkopplungskondensatoren und vergleichen Sie deren Einschalt- und Ausschaltverläufe mit einem Oszilloskop. Ein langsamer, kondensatorähnlicher Anstieg oder Abfall ist ein Hinweis auf ein Versorgungs- oder Referenznetz, aber überprüfen Sie Spannung und Verdrahtung, bevor Sie eine pegelgewandelte Sonde anschließen. Bei PiFex kann eine externe Referenzspannung für ein Zielgerät mit niedrigerer Spannung über `VCCA_IN` statt über die standardmäßige Einstellung von 3,3 V gewählt werden.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="identifying-jtag-pins"></span>JTAG-Pins identifizieren

Eine schnelle, speziell für diesen Zweck entwickelte, aber vergleichsweise teure Option zum Erkennen von JTAG-Ports ist der **JTAGulator**, der auch UART-Pinbelegungen ermitteln kann.<sup>[[8]](#references)</sup>

Er verfügt über **24 Kanäle** , die mit Testpunkten auf der Platine verbunden werden können. Mithilfe von **IDCODE** - und **BYPASS** -Scans ermittelt er mögliche Pin-Kombinationen und gibt die Kanäle aus, die den erkannten JTAG-Signalen entsprechen.

Eine kostengünstigere, aber deutlich langsamere Möglichkeit, JTAG-Pinbelegungen zu ermitteln, besteht darin, [**JTAGenum**](https://github.com/cyphunk/JTAGenum/) auf einem Arduino-kompatiblen Mikrocontroller auszuführen.

Legen Sie bei **JTAGenum** zunächst die Pins des Mikrocontrollers fest, die für die Enumeration verwendet werden. Sehen Sie sich dessen Pinbelegung an und verbinden Sie diese Pins dann mit möglichen Testpunkten auf der Zielplatine.<sup>[[9]](#references)</sup>

Eine **dritte Möglichkeit** , JTAG-Pins zu identifizieren, besteht darin, die Leiterplatte auf einen bekannten **Footprint zu untersuchen** . Einige Platinen verfügen über einen **Tag-Connect** -Footprint. Tag-Connect ist jedoch ein Steckverbindersystem, das JTAG, SWD, UART oder eine andere Schnittstelle übertragen kann – der Footprint allein beweist also nicht, dass es sich bei den Pins um JTAG handelt. Datenblätter der Komponenten und Durchgangsmessungen können anschließend die tatsächlichen Signale ermitteln.<sup>[[11]](#references)</sup>

### JTAGenum

**JTAGenum** ist ein Tool, das Sie auf einen Arduino-kompatiblen Mikrocontroller oder versuchsweise auf einen Raspberry Pi laden können, um unbekannte JTAG-Pinbelegungen per Brute-Force zu ermitteln und Instruktionsregister aufzulisten.<sup>[[3]](#references)</sup>

- Arduino: Verbinden Sie die digitalen Pins D2–D11 mit bis zu 10 vermuteten JTAG-Pads/Testpunkten und Arduino-GND mit der GND des Zielgeräts. Versorgen Sie das Zielgerät separat mit Strom, es sei denn, Sie wissen, dass die Versorgungsschiene sicher ist. Bevorzugen Sie 3,3-V-Logik (z. B. Arduino Due) oder verwenden Sie beim Prüfen von 1,8–3,3-V-Zielgeräten einen Pegelwandler bzw. Reihenwiderstände.
- Raspberry Pi: Die Pi-Version stellt weniger nutzbare GPIOs bereit (daher sind Scans langsamer); prüfen Sie im Repository die aktuelle Pinbelegung und die Einschränkungen.

Öffnen Sie nach dem Flashen den seriellen Monitor mit 115200 Baud und senden Sie `h`, um Hilfe aufzurufen. Typischer Ablauf:

- `l` Schleifenverbindungen finden, um falsch-positive Ergebnisse zu vermeiden
- `r` interne Pull-ups bei Bedarf umschalten
- `s` nach TCK/TMS/TDI/TDO (und manchmal TRST/SRST) suchen
- `y` IR per Brute-Force durchsuchen, um undokumentierte Opcodes zu finden
- `x` Boundary-Scan-Schnappschuss der Pinzustände

![JTAG – JTAGenum: x Boundary-Scan-Schnappschuss der Pinzustände](<../../images/image (939).png>)

![JTAG – JTAGenum: x Boundary-Scan-Schnappschuss der Pinzustände](<../../images/image (578).png>)

![JTAG – JTAGenum: x Boundary-Scan-Schnappschuss der Pinzustände](<../../images/image (774).png>)



Wird ein gültiger TAP gefunden, werden Zeilen mit `FOUND!` angezeigt, die auf die gefundenen Pins hinweisen.

#### <span class="translation-source-anchor" id="jtagenum-safety-tips"></span>Sicherheitshinweise zu JTAGenum

- Verbinde immer die Masseleitungen miteinander und lege unbekannte Pins niemals mit einer Spannung über der Ziel-Vtref an. Im Zweifelsfall solltest du an potenzielle Pins Reihenwiderstände von 100–470 Ω anschließen.
- Verwendet das Gerät SWD/SWJ statt 4-Draht-JTAG, erkennt JTAGenum es möglicherweise nicht. Probiere SWD-Tools oder einen Adapter mit SWJ-DP-Unterstützung aus.

### <span class="translation-source-anchor" id="gpio-pin-discovery-with-go-jtagenum"></span>GPIO-Pins mit go-jtagenum finden

Bei einem eingeschalteten Zielgerät mit überprüfter gemeinsamer Masse und kompatibler I/O-Spannung kann `go-jtagenum` mögliche JTAG-Signale an den GPIOs eines Raspberry Pi ermitteln. Die JSON-Datei `-pins` ordnet Bezeichnungen **GPIO-Nummern** zu, nicht den Positionen auf dem physischen Header.<sup>[[5]](#references)</sup> Im SSD-Beispiel meldete der erste IDCODE-Scan außerdem eine unrealistisch lange Kette wechselnder Werte: Eine wechselnde TDO-Kandidatenleitung allein ist kein Beweis für einen gültigen TAP. Überprüfe ein plausibles Ergebnis mit einem BYPASS-Scan, bei dem ein bekanntes Bitmuster von TDI durch das ein Bit breite Bypass-Register zu TDO geschoben wird.<sup>[[4]](#references)</sup>

```bash
PINS='{ "pin2": 2, "pin3": 3, "pin9": 9, "pin10": 10, "pin14": 14, "pin15": 15 }'
go-jtagenum -pins "$PINS" -command scan_idcode -delay-tck 50
go-jtagenum -pins "$PINS" -command scan_bypass -delay-tck 50
```

Für diese Platine bestätigte BYPASS `TCK=10`, `TMS=14`, `TDI=9` und `TDO=15`; die zusätzlichen Pins kamen lediglich als **mögliche** nTRST-Kandidaten infrage. Liefert ein Kandidat ausschließlich Nullen oder ein inkonsistentes Muster, überprüfe den Kontakt, die Stromversorgung des Zielgeräts, die Pull-ups, sowie Takt-/Reset-Verzögerungen, bevor du ihm ein Signal zuweist.<sup>[[4]](#references)[[5]](#references)</sup> Das Tool akzeptiert außerdem `-known-pins` zusammen mit `test_bypass`, um eine wiederhergestellte Zuordnung erneut zu testen.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="characterize-an-undocumented-tap-with-urjtag"></span>Einen undokumentierten TAP mit UrJTAG charakterisieren

Ein ermitteltes Pinout verrät weder die Opcodes des Instruktionsregisters (IR) noch die Breite der Datenregister (DR), die für das Debugging benötigt werden. Mit einem UrJTAG-Build, der das Raspberry-Pi-GPIO-Kabel unterstützt, kannst du die wiederhergestellte Zuordnung festlegen und anschließend `idcode`, `detect` und dann `discover` ausführen. Das SSD-Beispiel ergab einen TAP, ein vier Bit breites IR und unterschiedliche DR-Breiten für verschiedene IR-Werte. Eine DR-Länge von `-1` oder „TDO stuck at 0“ ist keine brauchbare Registerdefinition. Überprüfe Timing, Verkabelung und die ausgewählte Instruktion, statt dem Register eine Breite zuzuweisen.<sup>[[4]](#references)</sup>

```text
jtag> cable gpio tck=10 tdi=9 tms=14 tdo=15
jtag> idcode
jtag> detect
jtag> discover
```

Dies ist eine TAP-Erkundung, keine automatische CPU-Identifizierung: Vergleiche den ermittelten IDCODE mit der Gerätedokumentation und den unterstützten OpenOCD-Zielen. Die lokale Herstellerdatenbank von UrJTAG kann eine ansonsten gültige ID als unbekannt einstufen.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="first-contact-with-openocd-scan-and-idcode"></span>Erster Kontakt mit OpenOCD (Scan und IDCODE)

OpenOCD ist die De-facto-OSS-Lösung für JTAG/SWD. Mit einem unterstützten Adapter kannst du die Kette scannen und IDCODEs auslesen:<sup>[[1]](#references)</sup>

- Allgemeines Beispiel mit einem J-Link:
```
openocd -f interface/jlink.cfg -c "transport select jtag; adapter speed 1000" \
  -c "init; scan_chain; shutdown"
```
- Integriertes USB-JTAG des ESP32-S3 (keine externe Probe erforderlich):<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg -c "init; scan_chain; shutdown"
```
### <span class="translation-source-anchor" id="notes"></span>Hinweise

- Wenn du als IDCODE „nur Einsen/Nullen“ erhältst, überprüfe die Verdrahtung, die Stromversorgung, Vtref und ob der Port durch Fuses/Option Bytes gesperrt ist.
- Siehe OpenOCDs Low-Level-Befehle `irscan`/`drscan` für die manuelle TAP-Interaktion beim Einrichten unbekannter Ketten.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bring-an-undocumented-target-into-openocd"></span>Ein undokumentiertes Target in OpenOCD einbinden

Sobald TAP-ID und IR-Länge bekannt sind, prüfe OpenOCDs Skripte in `cpu/`, `target/` und `board/` auf eine **passende CPU-Architektur**, und erstelle dann separate Adapter- und Target-Konfigurationen.<sup>[[4]](#references)[[6]](#references)</sup> Die folgende Pi-GPIO-Belegung und das ARCv2-Target sind das getestete SSD-Beispiel, keine universelle JTAG-Konfiguration. Die Wahl des ARC-Targets und die Debug-Einstellungen waren Annahmen, die bei diesem Gerät funktioniert haben; verwende auf einem anderen Board stattdessen die gemessene ID, IR-Länge und Architektur des Targets sowie die GPIO-Nummern.<sup>[[4]](#references)</sup>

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

Führe `openocd -f raspberrypi-io.cfg -f target.cfg` aus und bestätige, dass die TAP-Prüfung erfolgreich ist, bevor du den Speicher ausliest. Das Beispiel öffnete Telnet auf Port `4444` und einen GDB-Server auf `3333`; ein erkannter IDCODE allein beweist nicht, dass das ausgewählte CPU-Target untersucht oder debuggt werden kann.<sup>[[4]](#references)</sup> Die GPIOs des Raspberry Pi müssen nicht den mit JTAG beschrifteten Pins auf einer Breakout-Platine entsprechen, wenn der Adapter eine Neubelegung mit `adapter gpio` unterstützt.<sup>[[4]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="halting-the-cpu-and-dumping-memoryflash"></span>CPU anhalten und Speicher/Flash auslesen

Sobald das TAP erkannt und ein Target-Skript ausgewählt ist, kannst du den Kern anhalten und Speicherbereiche oder den internen Flash auslesen. Beispiele (Target, Basisadressen und Größen anpassen):<sup>[[1]](#references)</sup>

- Allgemeines Target nach der Initialisierung:
```
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
  -c "init; reset halt; mdw 0x08000000 4; dump_image flash.bin 0x08000000 0x00100000; shutdown"
```
- RISC-V-SoC (wenn verfügbar, SBA bevorzugen):
```
openocd -f interface/ftdi/ft232h.cfg -f target/riscv.cfg \
  -c "init; riscv set_prefer_sba on; halt; dump_image sram.bin 0x80000000 0x20000; shutdown"
```
- ESP32-S3, Programmierung oder Auslesen über einen OpenOCD-Helfer:<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg \
  -c "program_esp app.bin 0x10000 verify exit"
```

### <span class="translation-source-anchor" id="memory-dumping-tips"></span>Tipps zum Auslesen des Speichers

- Verwende `mdw/mdh/mdb`, um den Speicher vor langen Auslesevorgängen auf Plausibilität zu prüfen.
- Lege bei Ketten mit mehreren Geräten BYPASS für nicht ausgewählte Targets fest oder verwende eine Board-Datei, die alle TAPs definiert.

Bei einer undokumentierten Speicherkarte prüfte die SSD-Recherche einen 1-MiB-Dump auf erkennbare Controller-Zeichenfolgen und verwendete dann GDB mit passender Architekturerkennung über OpenOCD, um `$pc`, Disassemblierung und Register zu untersuchen. Diese Laufzeitadressen leiteten einen zweiten Bereichsdump an, der mit passenden Anweisungen in einem ARC-fähigen Ghidra-Build abgeglichen wurde. Strings allein sind nur eine Plausibilitätsprüfung, kein Beweis dafür, dass das Image vollständig oder korrekt zugeordnet ist.<sup>[[4]](#references)</sup> Siehe [Firmware-Analyse](../firmware-analysis/) für umfassendere Schritte der statischen Analyse.

## <span class="translation-source-anchor" id="boundaryscan-tricks-extestsample"></span>Boundary-Scan-Tricks (EXTEST/SAMPLE)

Auch wenn der CPU-Debug-Zugriff gesperrt ist, kann Boundary-Scan weiterhin verfügbar sein. Mit UrJTAG/OpenOCD kannst du:<sup>[[1]](#references)</sup>
- Mit SAMPLE die Pin-Zustände während des Systembetriebs erfassen (Busaktivität finden, Pinbelegung bestätigen).
- Mit EXTEST Pins ansteuern (z. B. externe SPI-Flash-Leitungen über den MCU per Bit-Banging ansteuern, um den Speicher offline auszulesen, sofern die Verdrahtung der Platine dies zulässt).

Minimaler UrJTAG-Ablauf mit einem FT2232x-Adapter:
```
jtag> cable ft2232 vid=0x0403 pid=0x6010 interface=1
jtag> frequency 100000
jtag> detect
jtag> bsdl path /path/to/bsdl/files
jtag> instruction EXTEST
jtag> shift ir
jtag> dr  <bit pattern for boundary register>
```
Du benötigst die BSDL-Datei des Geräts, um die Bitreihenfolge des Boundary-Registers zu kennen. Beachte, dass manche Hersteller Boundary-Scan-Zellen in der Produktion sperren.

## <span class="translation-source-anchor" id="modern-targets-and-notes"></span>Moderne Targets und Hinweise

- ESP32-S3/C3 verfügen über eine native USB-JTAG-Bridge; OpenOCD kann ohne externen Probe direkt über USB kommunizieren. Sehr praktisch für eine erste Diagnose und Dumps.<sup>[[2]](#references)</sup>
- RISC-V-Debug (v0.13+) wird von OpenOCD umfassend unterstützt. Verwende für den Speicherzugriff vorzugsweise SBA, wenn der Kern nicht sicher angehalten werden kann.
- Viele MCUs implementieren Debug-Authentifizierung und Lifecycle-Zustände. Wenn JTAG nicht zu reagieren scheint, obwohl die Stromversorgung korrekt ist, ist das Gerät möglicherweise per Fuse in einen geschlossenen Zustand versetzt worden oder erfordert einen authentifizierten Probe.

## <span class="translation-source-anchor" id="defenses-and-hardening-what-to-expect-on-real-devices"></span>Schutzmaßnahmen und Härtung (was bei echten Geräten zu erwarten ist)

- JTAG/SWD in der Produktion dauerhaft deaktivieren oder sperren (z. B. STM32 RDP Level 2, ESP-eFuses zum Deaktivieren von PAD-JTAG, NXP/Nordic APPROTECT/DPAP).
- Authentifizierten Debug-Zugriff verlangen (ARMv8.2-A ADIv6 Debug Authentication, vom OEM verwaltete Challenge-Response), während der Fertigungszugriff erhalten bleibt.
- Keine leicht zugänglichen Testpads vorsehen; Test-Vias verdecken, Widerstände entfernen/bestücken, um den TAP zu isolieren, und kodierte Steckverbinder oder Pogo-Pin-Prüfvorrichtungen verwenden.
- Debug-Sperre beim Einschalten: Den TAP hinter einer frühen ROM-Phase abschirmen, die Secure Boot durchsetzt.

Für andere Platinen-Schnittstellen und Aufgaben der Signalanalyse verwende die [Übersicht zum Hardware-Hacking](README.md).

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [OpenOCD-Benutzerhandbuch – JTAG-Befehle und Konfiguration](https://openocd.org/doc-release/html/JTAG-Commands.html)
- [2] [Espressif ESP32-S3-JTAG-Debugging (USB-JTAG, Verwendung von OpenOCD)](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/jtag-debugging/)
- [3] [JTAGenum – Arduino-basierter JTAG-Pinout-Scanner](https://github.com/cyphunk/JTAGenum)
- [4] [VoidStar Security — JTAG-Hacking mit einem Raspberry Pi](https://voidstarsec.com/blog/jtag-pifex)
- [5] [gremwell/go-jtagenum — GPIO-JTAG-Erkennung](https://github.com/gremwell/go-jtagenum)
- [6] [OpenOCD-Benutzerhandbuch — Konfiguration des Debug-Adapters](https://openocd.org/doc-release/html/Debug-Adapter-Configuration.html)
- [7] [IEEE 1149.1-Arbeitsgruppe — JTAG und Boundary Scan](https://sagroups.ieee.org/1149/1/)
- [8] [JTAGulator-Dokumentation](https://github.com/grandideastudio/jtagulator/wiki)
- [9] [JTAGenum — JTAG-Pinbelegung mit Arduino ermitteln](https://github.com/cyphunk/JTAGenum/)
- [10] [Arm — Debug-Schnittstellen mit geringer Pinanzahl für Systeme mit mehreren Geräten](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [11] [Tag-Connect — Footprints für Debug- und Programmierkabel](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
