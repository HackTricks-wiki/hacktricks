# <span class="translation-source-anchor" id="admin-protection-bypasses-via-uiaccess"></span>Umgehungen des Admin-Schutzes über UIAccess

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Überblick
- Windows AppInfo stellt den internen Pfad `RAiLaunchAdminProcess` bereit, über den UIAccess-Anwendungen für Barrierefreiheitsfunktionen gestartet werden. UIAccess ermöglicht ausgewählte Interaktionen über Grenzen der Benutzeroberflächenisolation (UIPI) hinweg; es umgeht nicht allgemein jede Prozesssicherheitsgrenze.<sup>[[1]](#references)[[3]](#references)</sup>
- UIAccess direkt zu aktivieren erfordert `NtSetInformationToken(TokenUIAccess)` mit **SeTcbPrivilege**, daher greifen Aufrufer mit geringen Berechtigungen auf den Dienst zurück. Der Dienst prüft die Zielbinärdatei vor dem Setzen von UIAccess auf drei Kriterien:
  - Das eingebettete Manifest enthält `uiAccess="true"`.
  - Mit einem beliebigen Zertifikat signiert, dem der Stammspeicher des lokalen Computers vertraut (keine EKU-/Microsoft-Anforderung).
  - Befindet sich an einem ausschließlich für Administratoren zugänglichen Pfad auf dem Systemlaufwerk (z. B. `C:\Windows`, `C:\Windows\System32`, `C:\Program Files`; bestimmte beschreibbare Unterpfade sind ausgenommen).
- `RAiLaunchAdminProcess` zeigt beim Start von UIAccess-Anwendungen keine Zustimmungsaufforderung an (andernfalls könnten Barrierefreiheitstools die Aufforderung nicht bedienen).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="token-shaping-and-integrity-levels"></span>Token-Anpassung und Integritätsstufen
- Wenn die Prüfungen erfolgreich sind, **kopiert AppInfo das Token des Aufrufers**, aktiviert UIAccess und erhöht die Integritätsstufe (IL):
  - Eingeschränkter Administratorbenutzer (Benutzer ist Mitglied der Administratoren, läuft jedoch mit gefiltertem Token) ➜ **Hohe IL**.
  - Benutzer ohne Administratorrechte ➜ IL wird um **+16 Stufen** erhöht, höchstens bis **Hoch** (System-IL wird nie zugewiesen).
  - Wenn das Token des Aufrufers bereits UIAccess besitzt, bleibt die IL unverändert.
- „Ratschen“-Trick: Ein UIAccess-Prozess kann UIAccess für sich selbst deaktivieren, über `RAiLaunchAdminProcess` neu gestartet werden und eine weitere IL-Erhöhung um +16 erhalten. Von Mittel➜Hoch sind 255 Neustarts erforderlich (auffällig, funktioniert aber).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-uiaccess-enables-an-admin-protection-escape"></span>Warum UIAccess eine Umgehung des Admin-Schutzes ermöglicht
- UIAccess ermöglicht einem Prozess mit niedrigerer IL, Fensternachrichten an Fenster mit höherer IL zu senden (unter Umgehung der UIPI-Filter). Bei **gleicher IL** ermöglichen klassische UI-Mechanismen wie `SetWindowsHookEx` **Code-Injektion und das Laden von DLLs** in jeden Prozess, der ein Fenster besitzt (einschließlich der für COM verwendeten **Nachrichtenfenster** ). 
- Der Admin-Schutz startet den UIAccess-Prozess unbemerkt mit der **Identität des eingeschränkten Benutzers** , aber mit **hoher IL**. Sobald beliebiger Code innerhalb dieses UIAccess-Prozesses mit hoher IL ausgeführt wird, kann der Angreifer in andere Prozesse mit hoher IL auf dem Desktop injizieren (auch wenn sie anderen Benutzern gehören) und so die beabsichtigte Trennung aufheben.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hwnd-to-process-handle-primitive-getprocesshandlefromhwnd--ntusergetwindowprocesshandle"></span>Primitive zum Abrufen eines Prozesshandles über ein HWND (`GetProcessHandleFromHwnd` / `NtUserGetWindowProcessHandle`)
- Unter Windows 10 ab Version 1803 wurde die API nach Win32k verlagert (`NtUserGetWindowProcessHandle`) und kann mithilfe eines vom Aufrufer angegebenen `DesiredAccess` ein Prozesshandle öffnen. Der Kernelpfad verwendet `ObOpenObjectByPointer(..., KernelMode, ...)` und umgeht damit die normalen Zugriffskontrollen im Benutzermodus.<sup>[[2]](#references)</sup>
- Praktische Voraussetzungen: Das Zielfenster muss sich auf demselben Desktop befinden und die UIPI-Prüfungen müssen bestanden werden. In der Vergangenheit konnte ein Aufrufer mit UIAccess eine fehlgeschlagene UIPI-Prüfung umgehen und dennoch ein Handle im Kernelmodus erhalten (behoben mit CVE-2023-41772).
- Historische Auswirkungen: Ein Fensterhandle wurde zu einer **Capability** für Prozesszugriffe wie `PROCESS_DUP_HANDLE`, `PROCESS_VM_READ`, `PROCESS_VM_WRITE` oder `PROCESS_VM_OPERATION`, die der Aufrufer normalerweise nicht erhalten könnte. Vor den dokumentierten Korrekturen konnte dies Sandbox- und Schutzprozessgrenzen überschreiten, wenn ein Ziel ein Fenster bereitstellte, einschließlich eines Nachrichtenfensters.<sup>[[2]](#references)</sup>
- Praktischer Missbrauchsablauf: HWNDs aufzählen oder ermitteln (z. B. `EnumWindows`/`FindWindowEx`), die PID des zugehörigen Prozesses auflösen (`GetWindowThreadProcessId`), `GetProcessHandleFromHwnd` aufrufen und dann das zurückgegebene Handle für Speicher-Lese-/Schreibzugriffe oder Code-Hijacking-Primitiven verwenden.
- Verhalten nach dem Fix: UIAccess gewährt bei einem UIPI-Fehler keine Kernelmodus-Zugriffe mehr, und die zulässigen Zugriffsrechte sind auf den älteren Hook-Satz beschränkt; Windows 11 24H2 ergänzt Prozessschutzprüfungen und sicherere, per Feature-Flag aktivierte Pfade. Das systemweite Deaktivieren von UIPI (`EnforceUIPI=0`) schwächt diese Schutzmaßnahmen.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="secure-directory-validation-weaknesses-appinfo-aichecksecureapplicationdirectory"></span>Schwachstellen bei der Validierung sicherer Verzeichnisse (AppInfo `AiCheckSecureApplicationDirectory`)
AppInfo löst den angegebenen Pfad über `GetFinalPathNameByHandle` auf und führt anschließend **zeichenfolgenbasierte Zulassungs-/Ablehnungsprüfungen** anhand fest codierter Stammverzeichnisse und Ausschlüsse durch. Aus dieser vereinfachten Validierung ergeben sich mehrere Umgehungsmöglichkeiten:
- **Benannte Datenströme von Verzeichnissen**: Ausgeschlossene, beschreibbare Verzeichnisse (z. B. `C:\Windows\tracing`) lassen sich über einen benannten Datenstrom direkt am Verzeichnis umgehen, etwa mit `C:\Windows\tracing:file.exe`. Die Zeichenfolgenprüfungen erkennen `C:\Windows\` und übersehen den ausgeschlossenen Unterpfad.
- **Beschreibbare Datei/Verzeichnis innerhalb eines zugelassenen Stammverzeichnisses**: `CreateProcessAsUser` **erfordert keine Erweiterung `.exe`**. Jede beschreibbare Datei unter einem zugelassenen Stammverzeichnis lässt sich mit einer ausführbaren Payload überschreiben. Alternativ kann eine signierte EXE mit `uiAccess="true"` in ein beliebiges beschreibbares Unterverzeichnis kopiert werden (z. B. in zurückgebliebene Update-Dateien wie `Tasks_Migrated`, falls vorhanden), damit sie die Prüfung des sicheren Pfads besteht.
- **MSIX in `C:\Program Files\WindowsApps` (behoben)**: Nicht-Administratoren konnten signierte MSIX-Pakete installieren, die in `WindowsApps` abgelegt wurden, das nicht ausgeschlossen war. Wurde eine UIAccess-Binärdatei in das MSIX-Paket aufgenommen und anschließend über `RAiLaunchAdminProcess` gestartet, ergab sich ein **UIAccess-Prozess mit hoher IL ohne Rückfrage**. Microsoft hat dies durch den Ausschluss dieses Pfads entschärft; die eingeschränkte MSIX-Funktion `uiAccess` erfordert ohnehin bereits eine Installation durch einen Administrator.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attack-workflow-high-il-without-a-prompt"></span>Angriffsablauf (hohe IL ohne Rückfrage)
1. Eine **signierte UIAccess-Binärdatei** beschaffen oder erstellen (Manifest `uiAccess="true"`). Für eine realistische Bewertung mit Vertrauensmaterial und Pfaden testen, die ausdrücklich für das Labor zugelassen sind; kein Angreiferzertifikat in den Stammzertifikatsspeicher „Lokaler Computer“ eines Produktionsrechners aufnehmen.
2. Die Datei an einem von AppInfos Zulassungsliste akzeptierten Ort ablegen (oder wie oben beschrieben eine Schwachstelle bei der Pfadvalidierung bzw. ein beschreibbares Artefakt ausnutzen).
3. `RAiLaunchAdminProcess` aufrufen, um die Datei **unbemerkt** mit UIAccess und erhöhter IL zu starten.
4. Von diesem Zugriffspunkt mit hoher IL aus einen anderen Prozess mit hoher IL auf dem Desktop angreifen, etwa über **Fenster-Hooks/DLL-Injektion** oder andere Primitiven derselben IL, um den Administratorkontext vollständig zu kompromittieren.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="enumerating-candidate-writable-paths"></span>Mögliche beschreibbare Pfade ermitteln
Das PowerShell-Hilfsskript ausführen, um aus Sicht eines ausgewählten Tokens beschreibbare oder überschreibbare Objekte in scheinbar sicheren Stammverzeichnissen zu ermitteln:<sup>[[1]](#references)</sup>

```powershell
$paths = "C:\\Windows","C:\\Program Files","C:\\Program Files (x86)"
Get-AccessibleFile -Win32Path $paths -Access Execute,WriteData `
  -DirectoryAccess AddFile -Recurse -ProcessId <PID>
```

- Als Administrator ausführen, um mehr zu sehen; `-ProcessId` auf einen Prozess mit geringen Berechtigungen setzen, um die Zugriffsrechte dieses Tokens nachzubilden.
- Vor der Verwendung von Kandidaten mit `RAiLaunchAdminProcess` manuell bekannte, nicht zugelassene Unterverzeichnisse herausfiltern.

## <span class="translation-source-anchor" id="related"></span>Verwandte Themen

LPE durch Weitergabe von Barrierefreiheits-Registry-Einstellungen an den sicheren Desktop (RegPwn):

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Administratorschutz durch Ausnutzen von UI Access umgehen](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [GetProcessHandleFromHwnd (GPHFH) im Detail](https://projectzero.google/2026/02/gphfh-deep-dive.html)
- [3] [Microsoft Learn – UIAccess-Anwendungen](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works#uiaccess-applications)

{{#include ../../banners/hacktricks-training.md}}
