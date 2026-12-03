# <span class="translation-source-anchor" id="sub-ghz-rf"></span>Sub-GHz-Funk

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="garage-doors"></span>Garagentore

Fernbedienungen für Garagentore nutzen verschiedene regionale und produktspezifische Sub-GHz-Frequenzbereiche. Frequenzen wie 300, 310, 315, 390 und 433,92 MHz kommen vor, aber es gibt kein universelles Garagentorband von „300–190 MHz“. Ermitteln Sie vor der Übertragung das Etikett des Ziels, die Region und das beobachtete Signal.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="car-doors"></span>Autotüren

Viele Autoschlüssel-Fernbedienungen verwenden **315 MHz oder 433,92 MHz**; die Wahl hängt von regionalen Vorschriften und der Fahrzeugkonstruktion ab. Die Frequenz allein bedeutet nicht, dass 433 MHz eine größere Reichweite als 315 MHz hat: Sendeleistung, Antenneneffizienz, Modulation, Empfängerempfindlichkeit, Ausbreitung und lokale Vorschriften spielen alle eine Rolle. In Europa sind 433,92 MHz üblich, während 315 MHz in Nordamerika und Japan verbreitet sind.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="brute-force-attack"></span>**Brute-Force-Angriff**

<figure><img src="../../images/image (1084).png" alt=""><figcaption></figcaption></figure>

Im demonstrierten Festcodesystem verkürzt das einmalige statt fünfmalige Senden jedes Codes die geschätzte Zeit auf sechs Minuten:

<figure><img src="../../images/image (622).png" alt=""><figcaption></figcaption></figure>

Wenn die Wartezeit von 2 ms zwischen den Signalen entfällt, dauert die Demonstration ungefähr drei Minuten.

Durch die Verwendung einer De-Bruijn-Sequenz, die Kandidaten-Bitfolgen überlagert, verkürzt sich der demonstrierte Angriff auf ungefähr acht Sekunden, sofern der Empfänger die fortlaufende Sequenz ohne erforderliche Präambel oder Zurücksetzen des Frames akzeptiert.<sup>[[3]](#references)</sup>

<figure><img src="../../images/image (583).png" alt=""><figcaption></figcaption></figure>

OpenSesame implementiert diesen Angriff gegen kompatible Festcodesysteme.<sup>[[5]](#references)</sup>

Eine erforderliche **Präambel verhindert die De-Bruijn-Sequenz** -Optimierung, und **Rolling Codes verhindern diesen Angriff** (vorausgesetzt, der Code ist lang genug, um nicht per Brute Force geknackt werden zu können).

## <span class="translation-source-anchor" id="sub-ghz-attack"></span>Sub-GHz-Angriff

Um diese Signale mit Flipper Zero anzugreifen, prüfen Sie:


{{#ref}}
flipper-zero/fz-sub-ghz.md
{{#endref}}

## <span class="translation-source-anchor" id="rolling-codes-protection"></span>Schutz durch Rolling Codes

Automatische Garagentoröffner verwenden in der Regel eine drahtlose Fernbedienung, um das Garagentor zu öffnen und zu schließen. Die Fernbedienung **sendet ein Hochfrequenzsignal (RF)** an den Garagentoröffner, der den Motor zum Öffnen oder Schließen des Tors aktiviert.

Jemand könnte ein als Code-Grabber bekanntes Gerät verwenden, um das RF-Signal abzufangen und für eine spätere Verwendung aufzuzeichnen. Dies wird als **Replay-Angriff** bezeichnet. Um diese Art von Angriff zu verhindern, verwenden viele moderne Garagentoröffner ein sichereres Verschlüsselungsverfahren, das als **Rolling-Code-System** bekannt ist.

Das **RF-Signal wird in der Regel mit einem Rolling Code übertragen**, das heißt, der Code ändert sich bei jeder Verwendung. Dadurch wird es **schwierig** , das Signal **abzufangen** und **zu verwenden** , um sich **unbefugt** Zugang zur Garage zu verschaffen.

Bei einem Rolling-Code-System verwenden die Fernbedienung und der Garagentoröffner einen **gemeinsamen Algorithmus** , der jedes Mal, wenn die Fernbedienung benutzt wird, einen **neuen Code erzeugt** . Der Garagentoröffner reagiert nur auf den **korrekten Code**. Dadurch wird es für jemanden wesentlich schwieriger, sich allein durch das Aufzeichnen eines Codes unbefugt Zugang zur Garage zu verschaffen.

### <span class="translation-source-anchor" id="missing-link-attack"></span>**Missing-Link-Angriff**

Im Grunde lauscht man auf das Signal der Taste und **zeichnet das Signal auf, während sich die Fernbedienung außerhalb der Reichweite** des Geräts befindet (etwa des Autos oder der Garage). Dann begibt man sich zum Gerät und **verwendet den aufgezeichneten Code, um es zu öffnen**.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="full-link-jamming-attack"></span>Angriff durch vollständiges Stören der Verbindung

> [!CAUTION]
> Absichtliche Funkstörungen sind in vielen Ländern rechtswidrig und können sicherheitsrelevante Systeme beeinträchtigen. Störtests dürfen nur in einem abgeschirmten, dafür zugelassenen Labor und unter Einhaltung der geltenden Funkvorschriften durchgeführt werden.<sup>[[6]](#references)</sup>

Ein Angreifer könnte **das Signal in der Nähe des Fahrzeugs oder Empfängers stören** , sodass der Empfänger den Code nicht dekodieren kann, die blockierte Übertragung separat aufzeichnen, die Störung beenden und dann den aufgezeichneten Code erneut senden.<sup>[[2]](#references)</sup>

Das Opfer wird irgendwann die **Schlüssel verwenden, um das Auto abzuschließen**, aber bis dahin hat der Angreifer **genügend „Schließen“-Codes aufgezeichnet** , die hoffentlich erneut gesendet werden können, um die Tür zu öffnen (möglicherweise ist eine **Frequenzänderung erforderlich** da es Autos gibt, die dieselben Codes zum Öffnen und Schließen verwenden, aber auf unterschiedlichen Frequenzen auf beide Befehle warten).

> [!WARNING]
> **Die Störung funktioniert**, ist aber auffällig: Wenn die **Person, die das Auto abschließt, einfach die Türen überprüft** , um sicherzustellen, dass sie verriegelt sind, würde sie bemerken, dass das Auto nicht abgeschlossen ist. Wenn die Person außerdem von solchen Angriffen wüsste, könnte sie sogar darauf achten, dass beim Drücken der Taste „Abschließen“ weder ein **Geräusch** der Türverriegelung ertönt noch die **Beleuchtung** des Autos blinkt.

### <span class="translation-source-anchor" id="code-grabbing-attack--aka-rolljam-"></span>**Angriff durch Abgreifen des Codes (auch „RollJam“ genannt)**

Dies ist eine **unauffälligere Störtechnik**. Der Angreifer stört das Signal, sodass die Tür nicht verriegelt wird, wenn das Opfer versucht, sie abzuschließen, zeichnet diesen Code aber **auf**. Dann **versucht das Opfer erneut, das Auto abzuschließen** , indem es die Taste drückt, und das Auto **zeichnet diesen zweiten Code auf**.<sup>[[2]](#references)</sup><sup>[[4]](#references)</sup>\
Unmittelbar danach kann der **Angreifer den ersten Code senden** , und das **Auto wird verriegelt** (das Opfer glaubt, dass der zweite Tastendruck das Auto abgeschlossen hat). Anschließend kann der Angreifer den **zweiten gestohlenen Code senden, um das Auto zu öffnen** (vorausgesetzt, ein **„Auto schließen“-Code kann auch zum Öffnen verwendet werden**). Möglicherweise ist eine Frequenzänderung erforderlich (da es Autos gibt, die dieselben Codes zum Öffnen und Schließen verwenden, aber auf unterschiedlichen Frequenzen auf beide Befehle warten).

Eine RollJam-Implementierung nutzt die Empfängerbandbreite aus: Der Störsender sendet nahe genug an der Trägerfrequenz der Fernbedienung, um den breitbandigeren Empfänger des Fahrzeugs unempfindlich zu machen, während der schmalbandigere Empfänger des Angreifers weiterhin auf die Fernbedienung abgestimmt ist und das Signal aufzeichnen kann. Die genaue Frequenzabweichung und Bandbreite hängen von der Zielhardware ab.<sup>[[2]](#references)</sup>

> [!WARNING]
> Andere in Spezifikationen beschriebene Implementierungen zeigen, dass der **Rolling Code einen Teil** des insgesamt gesendeten Codes ausmacht. Das heißt, der gesendete Code ist ein **24-Bit-Schlüssel** , dessen erste **12 Bit den Rolling Code bilden**, dessen **nächste 8 Bit den Befehl darstellen** (z. B. Verriegeln oder Entriegeln) und dessen letzte 4 Bit die **Prüfsumme** sind. Fahrzeuge dieses Typs sind ebenfalls naturgemäß anfällig, da der Angreifer lediglich den Rolling-Code-Abschnitt ersetzen muss, um **einen beliebigen Rolling Code auf beiden Frequenzen verwenden zu können**.

> [!CAUTION]
> Beachten Sie, dass der erste und zweite Code ungültig werden, wenn das Opfer einen dritten Code sendet, während der Angreifer den ersten sendet.

### <span class="translation-source-anchor" id="alarm-sounding-jamming-attack"></span>Angriff durch Störung mit Alarmauslösung

Bei Tests mit einem nachgerüsteten Rolling-Code-System in einem Auto **löste das unmittelbare zweimalige Senden desselben Codes** **den Alarm aus** und legte die Wegfahrsperre still – eine besondere Möglichkeit für einen **Denial-of-Service-Angriff** . Ironischerweise ließ sich der Alarm **deaktivieren** und die Wegfahrsperre durch **Drücken** der **Fernbedienung** ausschalten, wodurch ein Angreifer **wiederholt DoS-Angriffe ausführen** konnte. Oder diese Attacke mit der **vorherigen kombinieren, um mehr Codes zu erhalten** , da das Opfer die Attacke möglichst schnell beenden möchte.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Flipper-Zero-Dokumentation – regionale Sub-GHz-Frequenzen](https://docs.flipper.net/zero/sub-ghz/frequencies)
- [2] [Rolling-Code-Systeme umgehen – Andrew Mohawk](https://www.andrewmohawk.com/2016/02/05/bypassing-rolling-code-systems/)
- [3] [Samy Kamkar – DEF CON 23: Fahr, als hättest du es gehackt (OpenSesame)](https://samy.pl/defcon2015/)
- [4] [Wie man ein Auto hackt – RollJam-Nachbau mit YARD Stick One / RTL-SDR](https://hackaday.io/project/164566-how-to-hack-a-car/details)
- [5] [OpenSesame-Quellcode](https://github.com/samyk/opensesame)
- [6] [FCC-Durchsetzungsmitteilung – Durchsetzung des Jammer-Verbots](https://www.fcc.gov/document/jammer-enforcement)

{{#include ../../banners/hacktricks-training.md}}
