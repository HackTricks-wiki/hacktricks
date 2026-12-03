# <span class="translation-source-anchor" id="writable-system-path--dll-hijacking-privilege-escalation"></span>Beschreibbarer System-PATH + DLL-Hijacking zur Rechteausweitung

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>Einführung

Wenn Sie **in ein Verzeichnis im systemweiten `PATH` schreiben können** (nicht nur in Ihren Benutzer-`PATH`), können Sie möglicherweise **Ihre Berechtigungen auf dem System erhöhen** .

Dies kann durch **DLL-Hijacking** ausgenutzt werden, wenn ein Dienst oder Prozess mit höheren Berechtigungen versucht, eine DLL zu laden, die an den vorherigen Suchorten nicht vorhanden ist, und schließlich das beschreibbare Verzeichnis im System-`PATH` durchsucht.

Ein beschreibbarer Machine-`PATH`-Eintrag ist lediglich eine **Voraussetzung**, kein Beweis für die Ausführung von Code. Bei einer nicht paketierten Anwendung, die die standardmäßige Suchreihenfolge verwendet, wird `PATH` erst nach Umleitung, API-Sets, SxS, der Liste geladener Module, KnownDLLs, den Anwendungs- und Windows-Verzeichnissen sowie dem aktuellen Verzeichnis berücksichtigt. Ein vollständiger Pfad oder eine Richtlinie mit `LOAD_LIBRARY_SEARCH_*` / `SetDefaultDllDirectories` kann `PATH` vollständig ausschließen.<sup>[[4]](#references)</sup>

Weitere Informationen zu **DLL-Hijacking** finden Sie hier:

{{#ref}}
./
{{#endref}}

## <span class="translation-source-anchor" id="privesc-with-dll-hijacking"></span>Rechteausweitung durch DLL-Hijacking

### <span class="translation-source-anchor" id="finding-a-missing-dll"></span>Eine fehlende DLL finden

Identifizieren Sie zunächst **einen Prozess** , der mit **höheren Berechtigungen** ausgeführt wird und versucht, **eine DLL aus einem beschreibbaren System-`PATH`-Verzeichnis zu laden**.

Beachten Sie, dass diese Technik einen Eintrag im **Machine-/System-PATH** voraussetzt, nicht nur im **User-PATH**. Daher empfiehlt es sich, vor dem Einsatz von Procmon die Einträge im **Machine-PATH** aufzulisten und zu prüfen, welche davon beschreibbar sind:<sup>[[1]](#references)</sup>

```powershell
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ }
$machinePath | ForEach-Object {
    $path = $_.Trim()
    if ($path) {
        Write-Host "`n[*] $path"
        icacls $path 2>$null
    }
}
```

ACL-Angaben können irreführend sein, da sich Gruppenmitgliedschaften, verweigernde ACEs und geerbte Berechtigungen auf das Ergebnis auswirken. Bei einem autorisierten Test prüft ein Test zum Erstellen und Löschen den **effektiven Zugriff des aktuellen Tokens** (er greift ins System ein und kann Warnmeldungen auslösen):<sup>[[1]](#references)</sup>

```powershell
$dirs = [Environment]::GetEnvironmentVariable('Path','Machine') -split ';' |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')) } |
    Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $dirs) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    $probe = Join-Path $dir ('.ht-write-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try { [IO.File]::WriteAllBytes($probe, [byte[]]@()); Remove-Item -LiteralPath $probe -Force; "[WRITABLE] $dir" }
    catch { }
}
```

### <span class="translation-source-anchor" id="confirm-the-targets-effective-path"></span>Den effektiven `PATH` des Ziels bestätigen

Der aus der Registrierung ausgelesene Machine-`PATH` ist ein Konfigurationswert; der Loader verwendet den Umgebungsblock des **Zielprozesses**. Jeder Prozess besitzt einen Umgebungsblock, und ein untergeordneter Prozess übernimmt normalerweise eine Kopie der Umgebung seines übergeordneten Prozesses. Daher kann ein lange laufender Dienst einen älteren Wert beibehalten, und die Umgebung eines mit einer benutzerdefinierten Umgebung gestarteten Dienstes kann von dem in Ihrer Shell angezeigten Wert abweichen. Betrachten Sie eine von Procmon beobachtete Abfrage des exakt betroffenen Verzeichnisses durch die Ziel-PID als maßgeblich. Nachdem Sie `PATH` in einer Laborumgebung geändert haben, starten Sie den betreffenden Prozessbaum neu oder führen Sie einen Neustart durch, bevor Sie zu dem Schluss kommen, dass die Suche nicht stattfindet.<sup>[[5]](#references)</sup>

Das Problem in diesen Fällen ist, dass diese Prozesse wahrscheinlich bereits ausgeführt werden. Um festzustellen, welche DLLs Dienste zu laden versuchen und dabei scheitern, starten Sie Procmon so früh wie möglich (bevor die Prozesse gestartet werden) und gehen Sie dann wie folgt vor:

> [!WARNING]
> Das Hinzufügen eines benutzerbeschreibbaren Verzeichnisses zum Machine-`PATH` **schafft die verwundbare Bedingung**. Tun Sie dies nur in einer isolierten Forschungs-VM, um herauszufinden, welche privilegierten Prozesse den `PATH` durchsuchen. Auf einem untersuchten Host sollten Sie den vorhandenen beschreibbaren Eintrag überwachen, ohne die Systemkonfiguration zu ändern.<sup>[[1]](#references)</sup>

- **Erstellen** Sie den Ordner `C:\privesc_hijacking` und fügen Sie den Pfad `C:\privesc_hijacking` zur **Systemumgebungsvariable Path** hinzu. Dies können Sie **manuell** oder mit **PS** erledigen:

```bash
# Set the folder path to create and check events for
$folderPath = "C:\privesc_hijacking"

# Create the folder if it does not exist
if (!(Test-Path $folderPath -PathType Container)) {
    New-Item -ItemType Directory -Path $folderPath | Out-Null
}

# Set the folder path in the System environment variable PATH
$envPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
if ($envPath -notlike "*$folderPath*") {
    $newPath = "$envPath;$folderPath"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "Machine")
}
```

- Starten Sie **`procmon`** und gehen Sie zu **`Options`** --> **`Enable boot logging`** . Klicken Sie in der Eingabeaufforderung auf **`OK`** .
- Starten Sie dann den Computer **neu**. Nach dem Neustart beginnt **`procmon`** so schnell wie möglich mit der **Aufzeichnung** von Ereignissen.
- Sobald **Windows** **gestartet ist, führe erneut `procmon` aus** . Das Programm teilt dir mit, dass es bereits ausgeführt wurde, und **fragt dich, ob du die Ereignisse speichern möchtest** in einer Datei. Antworte mit **Ja** und **speichere die Ereignisse in einer Datei**.
- **Nachdem** die **Datei** **erstellt wurde**, **schließe** das geöffnete Fenster von **`procmon`** und **öffne die Ereignisdatei**.
- Füge diese **Filter** hinzu, um alle DLLs zu finden, die ein **Prozess aus dem beschreibbaren Systempfadordner zu laden versucht hat** :

<figure><img src="../../../images/image (945).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> **Die Startprotokollierung ist nur für Dienste erforderlich, die zu früh starten** , um sie anderweitig zu beobachten. Wenn du **den Zieldienst bzw. das Zielprogramm bei Bedarf auslösen kannst** (zum Beispiel durch Interaktion mit dessen COM-Schnittstelle, einen Neustart des Dienstes oder einen erneuten Start einer geplanten Aufgabe), ist es normalerweise schneller, eine normale Procmon-Aufzeichnung mit Filtern wie **`Path contains .dll`**, **`Result is NAME NOT FOUND`** und **`Path begins with <writable_machine_path>`** zu erstellen.

### <span class="translation-source-anchor" id="missed-dlls"></span>Übersehene DLLs

Bei der Ausführung in einer kostenlosen **virtuellen Windows-11-Maschine (VMware)** erhielt ich folgende Ergebnisse:

<figure><img src="../../../images/image (607).png" alt=""><figcaption></figcaption></figure>

Ignoriere in diesem Fall die Ergebnisse zu `.exe`. Die fehlenden DLLs betreffenden Suchversuche stammten von:

| Dienst                         | DLL                | CMD-Zeile                                                             |
| ------------------------------- | ------------------ | -------------------------------------------------------------------- |
| Aufgabenplanung (Schedule)       | WptsExtensions.dll | `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`          |
| Diagnoserichtliniendienst (DPS) | Unknown.DLL        | `C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS` |
| ???                             | SharedRes.dll      | `C:\Windows\system32\svchost.exe -k UnistackSvcGroup`                |

Das folgende Beispiel verwendet die in diesem Artikel beschriebene Technik zum [**Missbrauch von `WptsExtensions.dll` zur Rechteausweitung**](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="other-candidates-worth-triaging"></span>Weitere Kandidaten, die untersucht werden sollten

`WptsExtensions.dll` ist ein gutes Beispiel, aber nicht die einzige wiederkehrende **Phantom-DLL** , die bei Diensten mit hohen Berechtigungen auftaucht. Moderne Suchregeln und öffentliche Hijack-Kataloge führen weiterhin Namen wie diese auf:<sup>[[2]](#references)</sup>

| Dienst / Szenario | Fehlende DLL | Hinweise |
| --- | --- | --- |
| Aufgabenplanung (`Schedule`) | `WptsExtensions.dll` | Ein klassischer **SYSTEM** -Kandidat auf Client-Systemen. Eignet sich gut, wenn sich das beschreibbare Verzeichnis im **Computer-PATH** befindet und der Dienst beim Start nach der DLL sucht. |
| NetMan unter Windows Server | `wlanhlp.dll` / `wlanapi.dll` | Interessant bei **Server-Editionen** , da der Dienst als **SYSTEM** läuft und in manchen Builds von einem **normalen Benutzer bei Bedarf ausgelöst werden kann** – damit ist dieser Fall besser als solche, die nur nach einem Neustart funktionieren. |
| Dienst der Plattform für verbundene Geräte (`CDPSvc`) | `cdpsgshims.dll` | Liefert zunächst meist **`NT AUTHORITY\LOCAL SERVICE`** . Das reicht oft dennoch aus, da das Token über **`SeImpersonatePrivilege`** verfügt. Daher kann man die Methode mit [RoguePotato / PrintSpoofer](../roguepotato-and-printspoofer.md) verketten. |

Betrachte diese Namen als **Hinweise für die Triage**, nicht als garantierte Erfolge: Sie sind **von SKU und Build abhängig**, und Microsoft kann das Verhalten zwischen Releases ändern. Wichtig ist, nach **fehlenden DLLs in privilegierten Diensten zu suchen, die den Machine-PATH durchlaufen** – insbesondere, wenn sich der Dienst **ohne Neustart erneut auslösen** lässt.

### <span class="translation-source-anchor" id="validate-a-candidate-before-weaponizing-it"></span>Einen Kandidaten validieren, bevor man ihn für einen Angriff nutzt

Ein `NAME NOT FOUND`-Ereignis allein reicht nicht aus. Überprüfe vor dem Ablegen einer Payload die gesamte Kette:<sup>[[1]](#references)[[4]](#references)</sup>

1. Das Ereignis gehört zur erwarteten **PID, Befehlszeile, Dienstkonto und Integritätsstufe**, und der fehlende Pfad ist genau das beschreibbare Machine-`PATH`-Verzeichnis.
2. Für denselben DLL-Basisnamen liefert kein früheres Verzeichnis `SUCCESS`, und das Modul wird weder über die Liste der geladenen Module, KnownDLLs, Umleitung noch ein SxS-Manifest bereitgestellt.
3. Die Abfrage wiederholt sich, wenn ein Benutzer mit niedrigen Rechten den vorgesehenen Auslöser betätigt. Eine Suche, die nur beim Systemstart stattfindet, ist zwar nutzbar, aber betrieblich deutlich ungünstiger als eine bei Bedarf.
4. Die Architektur der Payload stimmt mit der des Prozesses überein. Wenn die Anwendung später Exporte auflöst, stelle die legitime DLL als Proxy bereit oder exportiere die erwarteten Symbole; siehe [DLLs erstellen und kompilieren](README.md#creating-and-compiling-dlls).
5. Verwende zunächst eine harmlose Canary-DLL, die PID, Identität und Zeitstempel protokolliert. Verlange in Procmon ein erfolgreiches **`Load Image`** aus dem platzierten Pfad, statt anzunehmen, dass eine vorangegangene Dateiabfrage die Ausführung ausgelöst hat.

### <span class="translation-source-anchor" id="exploitation"></span>Ausnutzung

Um **Rechte zu erweitern**, kapere **`WptsExtensions.dll`**. Sobald **Pfad** und **Name** bekannt sind, erstelle die schädliche DLL.

Du kannst [**versuchen, eines dieser Beispiele zu verwenden**](README.md#creating-and-compiling-dlls). Du könntest Payloads ausführen, zum Beispiel eine Reverse Shell öffnen, einen Benutzer hinzufügen oder einen Beacon ausführen …

> [!WARNING]
> Beachte, dass **nicht alle Dienste** als **`NT AUTHORITY\SYSTEM`** ausgeführt werden. Einige laufen als **`NT AUTHORITY\LOCAL SERVICE`**, das **weniger Rechte** hat. Daher kannst du durch den Missbrauch eines solchen Dienstes möglicherweise keinen neuen Benutzer anlegen.\
> Dieses Konto verfügt jedoch über das Benutzerrecht **`SeImpersonatePrivilege`** . Daher kannst du die [**Potato-Suite zur Rechteausweitung verwenden**](../roguepotato-and-printspoofer.md). In diesem Fall ist eine Reverse Shell die bessere Option, als zu versuchen, einen Benutzer anzulegen.

Der Dienst **Task Scheduler** wird normalerweise als **`NT AUTHORITY\SYSTEM`** ausgeführt. Überprüfe jedoch die tatsächliche Bereitstellung und leite die Ausführungsidentität nicht allein vom Dienstnamen ab:<sup>[[3]](#references)</sup>

```powershell
Get-CimInstance Win32_Service -Filter "Name='Schedule'" | Select-Object Name, StartName, State, PathName
```

Nachdem du **die schädliche DLL erstellt hast** (_in meinem Fall habe ich eine x64-Reverse-Shell verwendet und bekam eine Shell zurück, aber Defender hat sie beendet, weil sie von msfvenom stammte_), speichere sie unter dem Namen **WptsExtensions.dll** im beschreibbaren Systempfad und **starte** den Computer neu (oder starte den Dienst neu oder unternimm, was nötig ist, um den betroffenen Dienst bzw. das Programm erneut auszuführen).

Wenn der Dienst neu gestartet wird, sollte die **DLL geladen und ausgeführt werden** (du kannst den **Procmon** -Trick **wiederverwenden** , um zu prüfen, ob die **Bibliothek wie erwartet geladen wurde**).

> [!NOTE]
> Planen Sie die Bereinigung, bevor Sie den Vorgang auslösen. Ein Dienst kann die DLL weiterhin eingebunden halten und die Datei sperren, bis er beendet wird; bei `WptsExtensions.dll` erfordert das Beenden der Aufgabenplanung erhöhte Berechtigungen. Nachdem Sie den vorgesehenen Kontext erlangt haben, beenden Sie das Ziel sicher, entfernen Sie die Nutzlast und setzen Sie alle ausschließlich für das Labor vorgenommenen Änderungen an `PATH` zurück.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="remediation--detection"></span>Behebung / Erkennung

Entfernen Sie unsichere Schreibberechtigungen aus allen Verzeichnissen in `PATH` auf Computerebene und löschen Sie veraltete Einträge. Entwickler sollten vertrauenswürdige Bibliotheken über ihren vollständigen Pfad laden oder die Suche mithilfe der Suchflags von `SetDefaultDllDirectories` / `LoadLibraryEx` einschränken. Verteidiger können Änderungen an `PATH` auf Computerebene mit dem Laden von DLLs durch privilegierte Prozesse aus nicht systemeigenen, für Benutzer beschreibbaren Verzeichnissen in Zusammenhang bringen.<sup>[[2]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [DLL-Hijacking unter Windows (hoffentlich) verständlich erklärt](https://itm4n.github.io/windows-dll-hijacking-clarified/)
- [2] [Verdächtige DLL für Persistenz oder Rechteausweitung geladen](https://www.elastic.co/guide/en/security/current/suspicious-dll-loaded-for-persistence-or-privilege-escalation.html)
- [3] [DLL-Hijacking – Rechteausweitung unter Windows](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)
- [4] [Suchreihenfolge für dynamisch gelinkte Bibliotheken](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [5] [Umgebungsvariablen](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)
{{#include ../../../banners/hacktricks-training.md}}
