# Hardware-Hacking

{{#include ../../banners/hacktricks-training.md}}

Bei einem Gerät, auf das Sie physischen Zugriff haben, beginnen Sie mit den Schnittstellen, die über die Platine oder Signale zugänglich sind: [serielle UART-Konsolen](uart.md), [JTAG/SWD-Debugzugriff](jtag.md), [CoreSight-Instruktions-Trace](arm-coresight-instruction-tracing.md), [I²C](i2c.md)- und [SPI-Flash](spi.md)-Busse. [Seitenkanalanalyse](side_channel_analysis.md) und [Fault Injection](fault_injection_attacks.md) dienen anderen Mess- und Glitching-Aufgaben; die [Analyse von Funksignalen](radio.md) behandelt einen Einstiegspunkt über Funk. Verwenden Sie für zielgerätespezifische Verfahren zu RFID/NFC, Sub-GHz, Infrarot, BLE, LoRaWAN und iButton den Bereich [Funk-Hacking und Nahbereichsschnittstellen](../radio-hacking/README.md). Prüfen Sie die elektrischen Pegel und die Einschränkungen im jeweiligen Kapitel, bevor Sie Werkzeuge anschließen.

## JTAG

JTAG (IEEE 1149.1) ermöglicht Boundary-Scan-Tests mithilfe von Zellen, die um die I/O-Pins eines Geräts angeordnet sind. Viele Prozessoren stellen über denselben Testzugangsport (TAP) auch herstellerspezifische Debugfunktionen bereit; Boundary-Scan und CPU-Debugging sind verwandte Einsatzmöglichkeiten von JTAG, aber keine Synonyme.<sup>[[1]](#references)</sup>

Der JTAG-Standard definiert **spezielle Befehle für Boundary-Scans**, darunter:

- **BYPASS** wählt ein ein Bit breites Bypass-Register aus, sodass andere Geräte in einer Scan-Kette mit minimalem Aufwand erreicht werden können.
- **SAMPLE/PRELOAD** erfasst Pin-Werte während des normalen Betriebs und kann das Boundary-Scan-Register vor einem anderen Befehl vorladen.
- **EXTEST** setzt und liest Pin-Zustände aus.

Es können auch weitere Befehle unterstützt werden, zum Beispiel:

- **IDCODE** zur Identifizierung eines Geräts
- **INTEST** zum internen Testen des Geräts

Diese Anweisungen können Ihnen begegnen, wenn Sie ein Werkzeug wie den JTAGulator verwenden.

### <span class="translation-source-anchor" id="the-test-access-port"></span>Der Testzugangsport

Der **Testzugangsport (TAP)** ermöglicht den Zugriff auf die JTAG-Testlogik einer Komponente. Vier Signale sind erforderlich; `TRST` ist optional:<sup>[[1]](#references)</sup>

- Testeingang für den Takt (**TCK**) TCK ist der **Takt** , der festlegt, wie oft der TAP-Controller eine einzelne Aktion ausführt (also zum nächsten Zustand in der Zustandsmaschine wechselt).
- Eingang für die Testmodusauswahl (**TMS**) TMS steuert die **endliche Zustandsmaschine**. Bei jedem Taktschlag prüft der JTAG-TAP-Controller des Geräts die Spannung am TMS-Pin. Liegt die Spannung unter einem bestimmten Schwellenwert, gilt das Signal als niedrig und wird als 0 interpretiert; liegt sie über einem bestimmten Schwellenwert, gilt es als hoch und wird als 1 interpretiert.
- Der Testdateneingang (**TDI**) schiebt serielle Anweisungen oder Testdaten in das ausgewählte TAP-Register. IEEE 1149.1 legt das Übertragungsverhalten des TAP fest, während die Hersteller optionale Anweisungen und Debug-Register definieren.
- Der Testdatenausgang (**TDO**) ist der Pin, über den **Daten aus dem Chip ausgegeben werden**.
- Der Test-Reset-Eingang (**TRST**) setzt die endliche Zustandsmaschine mit dem optionalen TRST **in einen definierten Ausgangszustand** zurück. Wird TMS alternativ fünf aufeinanderfolgende Taktzyklen lang auf 1 gehalten, löst dies ebenfalls einen Reset aus, genau wie über den TRST-Pin. Deshalb ist TRST optional.

Manchmal sind diese Pins auf der Leiterplatte markiert. In anderen Fällen musst du sie möglicherweise **finden**.

### <span class="translation-source-anchor" id="identifying-jtag-pins"></span>JTAG-Pins identifizieren

Eine schnelle, speziell dafür entwickelte, aber vergleichsweise teure Möglichkeit, JTAG-Ports zu erkennen, ist der **JTAGulator**, der auch UART-Pinbelegungen identifizieren kann.<sup>[[2]](#references)</sup>

Er verfügt über **24 Kanäle** , die mit Testpunkten auf der Platine verbunden werden können. Mithilfe von **IDCODE** - und **BYPASS** -Scans ermittelt er mögliche Pin-Kombinationen und gibt die Kanäle aus, die den erkannten JTAG-Signalen entsprechen.

Eine kostengünstigere, aber deutlich langsamere Möglichkeit, JTAG-Pinbelegungen zu ermitteln, besteht darin, [**JTAGenum**](https://github.com/cyphunk/JTAGenum/) auf einem Arduino-kompatiblen Mikrocontroller auszuführen.

Lege bei **JTAGenum** zunächst fest, welche Pins des abfragenden Mikrocontrollers für die Ermittlung verwendet werden sollen. Sieh dir dessen Pinbelegung an und verbinde diese Pins anschließend mit möglichen Testpunkten auf der Zielplatine.<sup>[[3]](#references)</sup>

Eine **dritte Möglichkeit** , JTAG-Pins zu identifizieren, besteht darin, die Leiterplatte auf einen bekannten **Footprint zu untersuchen** . Einige Platinen verfügen über einen **Tag-Connect** -Footprint. Tag-Connect ist jedoch ein Steckverbindersystem, das JTAG, SWD, UART oder eine andere Schnittstelle übertragen kann – der Footprint allein beweist also nicht, dass es sich bei den Pins um JTAG handelt. Anhand der Datenblätter der Komponenten und Durchgangsmessungen lassen sich anschließend die tatsächlichen Signale bestimmen.<sup>[[5]](#references)</sup>

## SDW

SWD ist eine paketbasierte Debug-Schnittstelle von Arm mit zwei Pins.<sup>[[4]](#references)</sup>

Die Schnittstelle verwendet das bidirektionale Signal **SWDIO** für Daten und **SWCLK** für den Takt. Viele Geräte implementieren einen **Serial Wire/JTAG Debug Port (SWJ-DP)** , über den zwischen SWD und JTAG auf gemeinsam genutzten Pins umgeschaltet werden kann.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [IEEE 1149.1-Arbeitsgruppe – JTAG und Boundary Scan](https://sagroups.ieee.org/1149/1/)
- [2] [Dokumentation zu JTAGulator](https://github.com/grandideastudio/jtagulator/wiki)
- [3] [JTAGenum – Ermittlung der JTAG-Pins mit Arduino](https://github.com/cyphunk/JTAGenum/)
- [4] [Arm – Debug-Schnittstellen mit wenigen Pins für Systeme mit mehreren Geräten](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [5] [Tag-Connect – Footprints für Debug- und Programmierkabel](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
