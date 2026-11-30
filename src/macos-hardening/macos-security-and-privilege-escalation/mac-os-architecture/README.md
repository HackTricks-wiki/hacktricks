# macOS-Kernel & System Extensions

{{#include ../../../banners/hacktricks-training.md}}

## XNU-Kernel

Der **Kern von macOS ist XNU**, kurz für „X is Not Unix“. Der Hybridkernel verbindet Mach, BSD-Komponenten und das C++-Treiberframework I/O Kit. Apple veröffentlicht den XNU-Quellcode einschließlich der Subsysteme `osfmk`, `bsd` und `iokit`. <sup>[[1]](#references)</sup><sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>

Aus Sicht von Sicherheitsforschern oder Unix-Entwicklern wirkt **macOS** einem **FreeBSD**-System recht **ähnlich**, bietet aber eine elegante grafische Oberfläche und zahlreiche eigene Anwendungen. Die meisten BSD-Anwendungen lassen sich unverändert unter macOS kompilieren und ausführen, da das System die vertrauten Unix-Kommandozeilenwerkzeuge mitbringt. Durch den Mach-Anteil im XNU-Kernel unterscheidet sich macOS jedoch in wichtigen Punkten von herkömmlichen Unix-ähnlichen Systemen. Diese Unterschiede können Probleme verursachen oder besondere Vorteile bieten.

Die Open-Source-Versionen von XNU sind im offiziellen Repository von Apple verfügbar. <sup>[[1]](#references)</sup>

### Mach

Mach ist ein **Mikrokernel**, der **UNIX-kompatibel** sein sollte. Ein wichtiges Entwurfsprinzip bestand darin, die Menge an **Code** im **Kernel**-Adressraum zu **minimieren** und typische Kernelaufgaben wie Dateisysteme, Netzwerk und Ein- und Ausgabe **als Tasks im Benutzerraum auszuführen**.

In XNU übernimmt Mach **viele kritische Aufgaben auf niedriger Ebene**, die üblicherweise ein Kernel erledigt, darunter Prozessor-Scheduling, Multitasking und die Verwaltung des virtuellen Speichers.

### BSD

Der XNU-**Kernel** **enthält** außerdem einen erheblichen Anteil an Code aus dem **FreeBSD**-Projekt. Der Code **läuft zusammen mit Mach als Teil des Kernels** im selben Adressraum. Der FreeBSD-Code in XNU kann sich deutlich vom Original unterscheiden, weil Anpassungen für die Zusammenarbeit mit Mach nötig waren. FreeBSD trägt zu zahlreichen Kernelaufgaben bei:

- Prozessverwaltung
- Signalverarbeitung
- Grundlegende Sicherheitsmechanismen, einschließlich der Verwaltung von Benutzern und Gruppen
- Infrastruktur für Systemaufrufe
- TCP/IP-Stack und Sockets
- Firewall und Paketfilterung

Das Zusammenspiel von BSD und Mach ist aufgrund ihrer unterschiedlichen Modelle komplex. BSD nutzt Prozesse als grundlegende Ausführungseinheit, während Mach auf Threads beruht. XNU verbindet beide Modelle, indem es **jedem BSD-Prozess einen Mach-Task zuordnet**, der genau einen Mach-Thread enthält. Beim BSD-Systemaufruf fork() nutzt der BSD-Code im Kernel Mach-Funktionen, um einen Task und eine Thread-Struktur zu erstellen.

Außerdem **verwenden Mach und BSD unterschiedliche Sicherheitsmodelle**. Das Mach-Modell beruht auf Port-Rechten. Im BSD-Modell zählen unter anderem Prozess-Credentials und Prozessbesitz. Unterschiede an der Schnittstelle beider Modelle haben in der Vergangenheit lokale Privilegieneskalation ermöglicht. Der Benutzerraum greift über Mach-Traps und BSD-Systemaufrufe auf diese Schichten zu. Zusammen bilden sie die Hybridarchitektur des macOS-Kernels.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="io-kit---drivers"></span>I/O Kit - Treiber

I/O Kit ist das quelloffene, objektorientierte Gerätetreiber-Framework von XNU. Kernel-Erweiterungen nutzten es traditionell, um modularen Treibercode dynamisch in den Kernel zu laden. Moderne macOS-Versionen verlagern immer mehr unterstützte Treiber in DriverKit-Erweiterungen im Benutzerraum. I/O Kit stellt auch User-Client-Schnittstellen bereit, über die Prozesse mit Treibern kommunizieren. Die zugehörige Seite erläutert die Registry, das Matching-Modell, die User-Clients und die Angriffsfläche.<sup>[[1]](#references)</sup><sup>[[3]](#references)</sup>


{{#ref}}
macos-iokit.md
{{#endref}}

### <span class="translation-source-anchor" id="coprocessors-and-dedicated-security-hardware"></span><span class="translation-source-anchor" id="coprozessoren-in-der-macos-architektur"></span>Coprozessoren und dedizierte Sicherheitshardware

Macs mit Apple Silicon oder einem T2-Chip verfügen über eine **Secure Enclave** mit eigenem Boot-ROM und eigener AES-Einheit. Sie unterstützt die sichere Erzeugung und Speicherung von Schlüsseln, biometrische Verarbeitung und die von Datenschutzfunktionen verwendete Schlüsselhierarchie. Apple-Plattformen nutzen zudem weitere Coprozessoren, um latenzkritische Aufgaben von den Hauptprozessorkernen auszulagern und sicherheitskritische Funktionen zu isolieren. Zuständigkeiten und Schnittstellen variieren nach Modell und Betriebssystemversion. Prüfe hardwarenahe Firmware- und Mailbox-Details daher am konkreten Gerät. <sup>[[2]](#references)</sup>

Bei einer Sicherheitsprüfung reicht die Angriffsfläche von macOS über gewöhnliche Benutzerprozesse und den XNU-Kernel hinaus. Treiber, Firmware-Parser, Shared-Memory-Schnittstellen und User-Clients von I/O Kit oder DriverKit können den Zugriff auf dedizierte Hardware vermitteln. Prüfe die Komponente, Hardwaregeneration und Vertrauensgrenze, bevor du die möglichen Folgen einer Ausnutzung bewertest.

Die folgende Tabelle nennt hardwarenahe Prüfpunkte, deren Relevanz je nach Mac-Modell variiert. Apple dokumentiert die Secure Enclave und ihre Hardware-Vertrauensgrenze. Asahi Linux und `m1n1` liefern Referenzen zur Analyse von Apple-Silicon-Geräten und zur Kommunikation mit deren Coprozessoren. <sup>[[2]](#references)</sup><sup>[[7]](#references)</sup><sup>[[8]](#references)</sup>

| Komponente | Architektur und am Gerät zu prüfende Teile der Angriffsfläche | Mögliche Folgen einer Kompromittierung |
| --- | --- | --- |
| **Secure Enclave Processor (SEP)** | Dedizierter ARM-Prozessor mit eigenem Mikrokernel, Boot-ROM und eigener Secure-Boot-Kette. Er wird häufig als Prozessor mit abgegrenzter sicherer Ausführungsumgebung beschrieben. Welche Exception Levels er nutzt, hängt vom SoC ab. Prüfe SEP-Firmware-Updates, die mit Mailboxen kommunizierenden macOS-Treiber und Vermittler im Benutzerraum wie `seputil` und `securityd`. | Offenlegung langlebiger Schlüssel, Umgehung biometrischer Richtlinien oder Schwächung der Schutzmechanismen von FileVault und Apple Pay. |
| **System Management Controller (SMC)** | Proprietäre Firmware auf einem Controller außerhalb des normalen ARM-Exception-Level-Modells des Anwendungsprozessors. macOS greift über Plattform- und I/O-Kit-Treiber auf seine Dienste zu. Prüfe die Stromversorgung über USB-C, Lüfter- und Batterieverwaltung, Sensorschnittstellen und Firmware-Updatepfade. | Umgehung von Temperaturgrenzen, Manipulation der Stromversorgung, falsche Sensordaten, Denial of Service oder Persistenz in Firmware oder NVRAM. |
| **T1/T2-Sicherheitschips** | Separate Apple-SoCs mit bridgeOS und eigenen ARM-Ausführungsumgebungen samt Secure-Boot-Pfad. Sie kommunizieren mit macOS über häufig als PCIe- oder USB-ähnlich beschriebene Gerätekanäle, die I/O-Kit-Treiber vermitteln. Prüfe DFU- und Wiederherstellungspfade, IPC im Umfeld von `tccd`, über die Bridge laufende Medienverarbeitung und Eingabedienste. | Schwächung von Secure Boot, Offenlegung von SSD-Schlüsseln, Missbrauch der Kamera- oder Mikrofonzugriffskontrollen oder emulierte HID-Eingaben. |
| **Display Coprocessor (DCP)** | Reverse-Engineering-Analysen beschreiben Display-Firmware in einer isolierten Umgebung mit gemeinsam genutzten Deskriptorpuffern, DCP-Dienstschnittstellen und DART-IOMMU-Schutz. Achte auf Schnittstellen rund um `DCPAVService` und Parser für Firmware-Images. Prüfe den SoC, bevor du ein konkretes Exception Level annimmst. | Einschleusen beliebiger Einzelbilder, Offenlegung des Framebuffers oder Denial of Service in der Display-Verarbeitung. |
| **Apple Neural Engine (ANE)** | Dedizierter ML-Cluster anstelle eines allgemeinen ARM-Kerns. macOS greift über Core ML, Compiler-Dienste wie `ANECompilerService`, kompilierte `.ane`-Modelle, I/O-Kit-Schnittstellen und Firmware-Lader darauf zu. | Offenlegung von Modellen oder verarbeiteten Audio- und Bilddaten, Manipulation von Inferenzen oder Privilegieneskalation durch einen Parser- oder Treiberfehler. |
| **AGX-GPU** | Die Firmware läuft auf angepassten GPU-Kernen mit eigenem Scheduler. Anwendungen in EL0 übermitteln Metal-Befehle und gemeinsame Puffer über Schnittstellen, die der Kernel prüft. Dazu gehören AGX-Treiber und Firmware-Komponenten wie `com.apple.AGXFirmware`. | Offenlegung von per DMA zugänglichem Speicher, Sandbox-Ausbruch über einen GPU-Treiber oder dauerhafte Firmware-Kompromittierung. |
| **Apple Video Encoder und Medien-Engines** | Reverse-Engineering-Analysen verorten Medien-Firmware in einer isolierten, EL1-ähnlichen Umgebung. Codec-Bitströme, Parametersätze, benutzergesteuerte Puffer, VideoToolbox und Treiberfamilien wie `AppleAVE2` sind wichtige Parser-Angriffsflächen. | Offenlegung unkomprimierter Einzelbilder, DRM-Umgehung oder Codeausführung mit Zugriff auf DMA-Engines. |
| **Image Signal Processor (ISP)** | Die Firmware für sichere Kameraverarbeitung gehört zum Cluster der Medien-Engines. macOS-Kameratreiber laufen auf dem Anwendungsprozessor. Relevante Bereiche sind Kamera-HALs, Rohbild-Deskriptoren, ISP-Konfigurationswarteschlangen, I/O-Kit-Schnittstellen und Firmware-Updates. | Unauffälliges Erfassen von Rohbildern, Umgehung von Datenschutzanzeigen, gefälschte Bilder oder Kompromittierung von Treiber oder Firmware. |
| **AMX-Matrixeinheiten** | Diese koprozessorähnlichen Einheiten sind über architekturspezifische Befehle zugänglich, die generierter Benutzer- oder Kernelcode nutzen kann. Prüfe die Virtualisierung des AMX-Zustands durch den Kernel, Kontextwechsel, `thread_set_state` und Codegenerierung im Benutzerraum. | Prozessübergreifendes Auslesen von Matrixregistern, Fingerprinting von Workloads oder Privilegieneskalation durch Fehler in der Zustandsverwaltung des Kernels. |

Diese Coprozessoren gehören zur Vertrauenskette der Plattform. Apple dokumentiert separate Secure-Boot-Abläufe für den T2-Chip und die Secure Enclave, die Autorisierung von Apple-signierten Softwareupdates und den Integritätsschutz der Coprozessor-Firmware. Per Reverse Engineering untersuchte Komponenten können außerdem authentifizierte Mailbox- oder Treiberprotokolle nutzen. Prüfe etwaige Challenge-Response-Verfahren auf der konkreten Hardware und Firmware, da die Mechanismen variieren. <sup>[[2]](#references)</sup><sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>

### IPC - Inter Process Communication

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/
{{#endref}}

## macOS-Kernel-Extensions

macOS ist **beim Laden von Kernel-Erweiterungen sehr restriktiv** (.kext), da der Code dabei mit hohen Rechten ausgeführt wird. In der Standardeinstellung ist das praktisch unmöglich, solange diese Beschränkungen greifen.

Die folgende Seite erklärt auch, wie sich die von macOS geladenen `.kext`-Dateien aus dem **Kernelcache** wiederherstellen lassen:

{{#ref}}
macos-kernel-extensions.md
{{#endref}}

### macOS System Extensions

macOS bietet System Extensions und DriverKit, damit viele Sicherheits- und Netzwerkkomponenten sowie Treiber im Benutzerraum statt im Kernel laufen können. Apple empfiehlt diese Mechanismen, sofern sie die benötigten Funktionen abdecken. <sup>[[3]](#references)</sup>

{{#ref}}
macos-system-extensions.md
{{#endref}}


### <span class="translation-source-anchor" id="cryptexes-and-rapid-security-responses"></span><span class="translation-source-anchor" id="rapid-security-response-rsr"></span>Cryptexes & RSR (Rapid Security Response)

Ein **Cryptex** (kryptografisch versiegelte Erweiterung) ist ein versiegeltes Datenträger-Image. Damit kann Apple ausgewählte Betriebssystemkomponenten getrennt vom versiegelten Systemvolume ausliefern und einbinden. Rapid Security Responses nutzten diesen Mechanismus, um auf unterstützten Versionen wichtige Korrekturen zwischen vollständigen Softwareupdates bereitzustellen. Cryptex-Layout, Boot-Integration und Verfügbarkeit der Antworten hängen von der Version ab. Prüfe sie auf dem konkreten System, bevor du ein historisches Layout zugrunde legst. <sup>[[4]](#references)</sup><sup>[[9]](#references)</sup>

Für RSR-fähige Apple-Betriebssysteme sind unter anderem folgende Implementierungsdetails dokumentiert:

- Frameworks, gemeinsam genutzte Bibliotheken und Anwendungen, die Rapid Security Responses erhalten konnten, wurden in optimierte, kryptografisch versiegelte Datenträger-Images auf dem Preboot-Volume verschoben.
- Eine RSR kann das zugrunde liegende Cryptex-Image patchen, ohne das gesamte Systemvolume erneut zu versiegeln.
- Der Cryptex-Inhalt wird nach dem Kernel initialisiert. Dateisystemversiegelungen, Messwerte und Trust Caches sind in einem separaten Image4-Ticket abgebildet.
- Zur Laufzeit wird der geprüfte Cryptex-Inhalt im Namensraum des Betriebssystems eingebunden, damit Anwendungen die darin enthaltenen Versionen finden. Technische Beschreibungen des Bootvorgangs dokumentieren außerdem die Prüfung von Manifest und Root-Hash, bevor alle Systemdienste verfügbar sind.
- Bei der RSR-Installation fordert das Gerät vom Apple-Signaturdienst ein gerätegebundenes Cryptex1-Image4-Manifest an. Das vorhandene Boot-Ticket des Anwendungsprozessors bleibt erhalten.
- Unter macOS können manche korrigierten Anwendungsbestandteile, etwa Safari-Komponenten, nach einem Neustart der Anwendung aktiv werden, ohne das Gerät neu zu starten.
- Apple kann eine problematische RSR entfernen. Nutzer können eine RSR auf unterstützten Systemen entfernen und später erneut anwenden.
- Technische Beschreibungen früher RSR-Versionen nennen die Rücksetzkomponente **Antipatch**. Sie stellt den Cryptex-Inhalt in der Form der Betriebssystem-Basisversion wieder her.
- RSR-Downloads sind meist kleiner als vollständige Betriebssystemupdates. Historisch waren ihre Installationsvoraussetzungen weniger restriktiv, etwa beim Mindestladestand des Akkus. Solche Vorgaben können sich ändern.


## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Apple Open Source - XNU](https://github.com/apple-oss-distributions/xnu)
- [2] [Apple Platform Security - Übersicht zur Hardwaresicherheit](https://support.apple.com/guide/security/hardware-security-overview-secf020d1074/web)
- [3] [Apple Developer - System Extensions](https://developer.apple.com/documentation/systemextensions)
- [4] [Apple Support - Rapid Security Responses](https://support.apple.com/en-us/102657)
- [5] [The Mac Hacker's Handbook](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/)
- [6] [The Art of Mac Malware, Vol. 1 - Analysis](https://taomm.org/)
- [7] [Asahi Linux - Plattformdokumentation zu Apple Silicon](https://asahilinux.org/docs/)
- [8] [Asahi Linux - `m1n1`-Werkzeuge für Experimente mit Apple Silicon](https://github.com/AsahiLinux/m1n1)
- [9] [Apple Platform Security - Rapid Security Responses in Apple-Betriebssystemen](https://support.apple.com/guide/security/sec87fc038c2/web)
- [10] [Apple Platform Security - Sichere Softwareupdates](https://support.apple.com/guide/security/secure-software-updates-secf683e0b36/web)
- [11] [Apple Platform Security - Integrität des Betriebssystems](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
