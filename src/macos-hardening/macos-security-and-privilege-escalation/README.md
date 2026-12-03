# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>macOS-Sicherheit und Rechteausweitung

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>macOS-Grundlagen

Wenn Sie mit macOS nicht vertraut sind, beginnen Sie mit den Grundlagen sowie den unten aufgeführten Referenzen zu Incident Response, Malware-Analyse und Befehlen.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- Spezielle macOS-**Dateien und Berechtigungen:**


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- Häufige macOS-**Benutzer**


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- Die **Architektur** des **Kernels**


{{#ref}}
mac-os-architecture/
{{#endref}}

- Häufige macOS-**Netzwerkdienste und -protokolle**


{{#ref}}
macos-protocols.md
{{#endref}}

- **Open-Source-** macOS: [https://opensource.apple.com/](https://opensource.apple.com/)
  - Um eine `tar.gz`-Datei herunterzuladen, ändern Sie eine URL wie [https://opensource.apple.com/**source**/dyld/](https://opensource.apple.com/source/dyld/) zu [https://opensource.apple.com/**tarballs**/dyld/**dyld-852.2.tar.gz**](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

### macOS-MDM

In Unternehmensumgebungen werden macOS-Systeme häufig mit Mobile Device Management (MDM) verwaltet. Aus der Perspektive eines Angreifers ist es daher sinnvoll zu verstehen, wie MDM funktioniert:


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS – Untersuchen, Debuggen und Fuzzing


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>macOS-Sicherheitsschutzmaßnahmen


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>Angriffsfläche

### <span class="translation-source-anchor" id="file-permissions"></span>Dateiberechtigungen

Wenn ein **als Root ausgeführter Prozess eine Datei schreibt** , die von einem Benutzer kontrolliert werden kann, könnte der Benutzer dies zur **Rechteausweitung** missbrauchen.\
Dies könnte in den folgenden Situationen vorkommen:

- Die verwendete Datei wurde bereits von einem Benutzer erstellt (sie gehört dem Benutzer).
- Die verwendete Datei ist für den Benutzer aufgrund einer Gruppenzugehörigkeit beschreibbar.
- Die verwendete Datei befindet sich in einem Verzeichnis, das dem Benutzer gehört (der Benutzer könnte die Datei erstellen).
- Die verwendete Datei befindet sich in einem Root gehörenden Verzeichnis, auf das der Benutzer jedoch aufgrund einer Gruppenzugehörigkeit Schreibzugriff hat (der Benutzer könnte die Datei erstellen).

Eine **Datei erstellen** zu können, die **von Root verwendet wird**, ermöglicht es einem Benutzer, sich **ihren Inhalt zunutze zu machen** oder sogar **symbolische Links/Hardlinks** zu erstellen, die auf einen anderen Ort verweisen.

Bei dieser Art von Sicherheitslücken sollten Sie nicht vergessen, **anfällige `.pkg`-Installationsprogramme zu überprüfen**:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>Dateierweiterungen und URL-Schema-App-Handler

Unerwartete Anwendungen, die für Dateierweiterungen oder URL-Schemata registriert sind, können nützliche Angriffsflächen oder Möglichkeiten zur Übernahme von Handlern eröffnen.


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>macOS-TCC-/SIP-Privilegienausweitung

Unter macOS können **Anwendungen und Binärdateien über Berechtigungen verfügen** , die ihnen Zugriff auf Ordner oder Einstellungen gewähren und sie dadurch privilegierter machen als andere.

Ein Angreifer, der einen macOS-Rechner erfolgreich kompromittieren will, muss daher seine **TCC-Privilegien ausweiten** (oder je nach Bedarf sogar **SIP umgehen**).

Diese Privilegien werden üblicherweise über **Berechtigungen** für die Codesignierung oder durch vom Benutzer genehmigten Zugriff gewährt, der in den **TCC-Datenbanken** erfasst wird. Je nach Schutz- und Ausführungskette können manche Privilegien auch von einem übergeordneten Prozess übernommen werden.<sup>[[5]](#references)</sup>

Unter diesen Links finden Sie Möglichkeiten, [**TCC-Privilegien auszuweiten**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses), [**TCC zu umgehen**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html), und erfahren, wie [**SIP in der Vergangenheit umgangen wurde**](macos-security-protections/macos-sip.md#sip-bypasses).

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>Herkömmliche Privilegienausweitung unter macOS

Aus Red-Team-Sicht ist die Ausweitung der Rechte bis zum Root-Zugriff ein weiteres wichtiges Ziel. Auf der folgenden Seite werden gängige Vorgehensweisen behandelt:


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## macOS-Compliance

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Incident Response unter OS X: Skripting und Analyse](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Die Kunst der Mac-Malware, Band 1 – Analyse](https://taomm.org/)
- [3] [NicolasGrimonpont/Spickzettel – Befehle und Sicherheitstools für macOS/Linux/Windows](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne – Sicherheitsressource für macOS](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 – lokale macOS-Sicherheit: Ausbrechen aus der Sandbox und Umgehen von TCC (YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)

{{#include ../../banners/hacktricks-training.md}}
