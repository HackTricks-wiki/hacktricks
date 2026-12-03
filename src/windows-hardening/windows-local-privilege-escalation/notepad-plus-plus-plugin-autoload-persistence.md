# <span class="translation-source-anchor" id="notepad-plugin-autoload-persistence--execution"></span>Persistenz und Ausführung beim automatischen Laden von Notepad++-Plugins

{{#include ../../banners/hacktricks-training.md}}

Notepad++ wird beim Start **jede Plugin-DLL automatisch laden, die sich in seinen `plugins`-Unterordnern befindet** . Ein schädliches Plugin in einer beliebigen **beschreibbaren Notepad++-Installation** ermöglicht bei jedem Start des Editors die Codeausführung innerhalb von `notepad++.exe`. Dies kann für **Persistenz**, eine unauffällige **erste Ausführung**, oder als **In-Process-Loader** missbraucht werden, wenn der Editor mit erhöhten Berechtigungen gestartet wird.<sup>[[1]](#references)</sup>

Seit **Notepad++ 7.6+** sieht das erwartete Layout für eine manuelle Installation **einen Unterordner pro Plugin** vor (`plugins\<PluginName>\<PluginName>.dll`). Im **portablen Modus** (wenn sich `doLocalConf.xml` neben `notepad++.exe` befindet) bleibt der gesamte Anwendungsbaum in diesem Verzeichnis. Dadurch werden kopierte Tool-Bundles für Administratoren oft zu einer leicht beschreibbaren Ausführungsfläche für Benutzer.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="writable-plugin-locations"></span>Beschreibbare Plugin-Speicherorte

- Standardinstallation: `C:\Program Files\Notepad++\plugins\<PluginName>\<PluginName>.dll` (zum Schreiben sind normalerweise Administratorrechte erforderlich).<sup>[[1]](#references)</sup>
- Beschreibbare Optionen für Benutzer mit geringen Berechtigungen:<sup>[[1]](#references)</sup>
  - Verwenden Sie die **portable Notepad++-Version** in einem benutzerseitig beschreibbaren Ordner.
  - Kopieren Sie `C:\Program Files\Notepad++` in einen vom Benutzer kontrollierten Pfad (z. B. `%LOCALAPPDATA%\npp\`) und führen Sie `notepad++.exe` von dort aus.
  - Suchen Sie nach **Tool-Bundles für Administratoren**, entpackten ZIP-Kopien oder Helpdesk-Toolkits, die bereits `doLocalConf.xml` enthalten und sich außerhalb von `Program Files` befinden.
- Jedes Plugin erhält einen eigenen Unterordner unter `plugins` und wird beim Start automatisch geladen; Menüeinträge erscheinen unter **Plugins**.<sup>[[2]](#references)</sup>

Schnelle Ersteinschätzung:

```cmd
where /r C:\ notepad++.exe 2>nul
for /d %D in ("%ProgramFiles%\Notepad++" "%ProgramFiles(x86)%\Notepad++" "%LOCALAPPDATA%\*notepad*" "%USERPROFILE%\Desktop\*notepad*") do @if exist "%~fD\plugins" echo [*] %~fD
icacls "C:\Program Files\Notepad++\plugins" 2>nul
```

## <span class="translation-source-anchor" id="plugin-load-points-execution-primitives"></span>Plugin-Ladepunkte (Ausführungsprimitive)
Notepad++ erwartet bestimmte **exportierte Funktionen**. Diese werden alle während der Initialisierung aufgerufen und bieten mehrere Möglichkeiten zur Ausführung:<sup>[[1]](#references)</sup>
- **`DllMain`** — wird unmittelbar beim Laden der DLL ausgeführt (erster Ausführungspunkt).
- **`setInfo(NppData)`** — wird beim Laden einmal aufgerufen, um Notepad++-Handles bereitzustellen; üblicherweise werden hier Menüeinträge registriert.
- **`getName()`** — gibt den im Menü angezeigten Plugin-Namen zurück.
- **`getFuncsArray(int *nbF)`** — gibt Menübefehle zurück; die Funktion wird beim Start auch dann aufgerufen, wenn das Array leer ist.
- **`beNotified(SCNotification*)`** — empfängt Notepad++-/Scintilla-Ereignisse (nützlich, um Payloads bis zu einer Benutzeraktion oder einem Editorereignis zurückzustellen).
- **`messageProc(UINT, WPARAM, LPARAM)`** — Nachrichtenhandler, nützlich für umfangreichere Datenaustausche.
- **`isUnicode()`** — Kompatibilitätskennzeichen, das beim Laden geprüft wird.

Die meisten exportierten Funktionen können als **Stubs** implementiert werden; die Ausführung kann während des automatischen Ladens über `DllMain` oder einen der oben genannten Callbacks erfolgen.

## <span class="translation-source-anchor" id="minimal-malicious-plugin-skeleton"></span>Minimales Gerüst für ein bösartiges Plugin
Kompiliere eine DLL mit den erwarteten Exporten und lege sie unter `plugins\\MyNewPlugin\\MyNewPlugin.dll` in einem beschreibbaren Notepad++-Ordner ab:<sup>[[1]](#references)</sup>

```c
BOOL APIENTRY DllMain(HMODULE h, DWORD r, LPVOID) { if (r == DLL_PROCESS_ATTACH) MessageBox(NULL, TEXT("Hello from Notepad++"), TEXT("MyNewPlugin"), MB_OK); return TRUE; }
extern "C" __declspec(dllexport) void setInfo(NppData) {}
extern "C" __declspec(dllexport) const TCHAR *getName() { return TEXT("MyNewPlugin"); }
extern "C" __declspec(dllexport) FuncItem *getFuncsArray(int *nbF) { *nbF = 0; return NULL; }
extern "C" __declspec(dllexport) void beNotified(SCNotification *) {}
extern "C" __declspec(dllexport) LRESULT messageProc(UINT, WPARAM, LPARAM) { return TRUE; }
extern "C" __declspec(dllexport) BOOL isUnicode() { return TRUE; }
```

1. Erstelle die DLL (Visual Studio/MinGW).
2. Erstelle den Plugin-Unterordner unter `plugins` und lege die DLL darin ab.
3. Starte Notepad++ neu; die DLL wird automatisch geladen und führt `DllMain` sowie nachfolgende Rückrufe aus.

## <span class="translation-source-anchor" id="low-noise-trigger-pattern-via-benotified"></span>Unauffälliges Auslösemuster über `beNotified`
Aus OPSEC-Gründen sollten viele Payloads **nicht** von `DllMain` ausgelöst werden. Unauffälliger ist es, das Plugin ordnungsgemäß laden zu lassen und die Ausführung erst nach einem realistischen Editorereignis zu starten, etwa nach **abgeschlossener Initialisierung**, beim **Aktivieren eines Puffers** oder mit dem **ersten eingegebenen Zeichen**.

```c
static bool fired = false;
extern "C" __declspec(dllexport) void beNotified(SCNotification *n) {
  if (fired) return;
  if (n->nmhdr.code == NPPN_READY ||
      n->nmhdr.code == NPPN_BUFFERACTIVATED ||
      n->nmhdr.code == SCN_CHARADDED) {
    fired = true;
    WinExec("powershell -w hidden -nop -c <payload>", SW_HIDE);
  }
}
```

Das entspricht öffentlich zugänglicher offensiver Forschung besser als ein auffälliger `DllMain`-Beacon: Die DLL wird beim Start weiterhin automatisch geladen, aber die schädliche Aktion wird verzögert, bis Notepad++ tatsächlich benutzt zu werden scheint.

## <span class="translation-source-anchor" id="using-the-plugin-config-directory-as-secondary-storage"></span>Das Plugin-Konfigurationsverzeichnis als sekundären Speicher verwenden
Notepad++ stellt `NPPM_GETPLUGINSCONFIGDIR` bereit, das das **Plugin-Konfigurationsverzeichnis des aktuellen Benutzers** zurückgibt.<sup>[[3]](#references)</sup> Ein bösartiges Plugin kann dies nutzen, um die DLL auf der Festplatte minimal zu halten und verschlüsselte Konfigurationen zu speichern, gestaffelte Payloads oder Aufgaben-Dateien in einem Pfad abzulegen, der sich unauffällig in den normalen Plugin-Zustand einfügt.

```c
wchar_t cfg[MAX_PATH] = {0};
SendMessage(nppData._nppHandle, NPPM_GETPLUGINSCONFIGDIR, MAX_PATH, (LPARAM)cfg);
// Example result: %AppData%\Notepad++\plugins\config
```

Im praktischen Einsatz ist das nützlich, wenn du Folgendes möchtest:
- eine winzige, automatisch geladene Bootstrap-DLL;
- benutzerspezifische Aufgaben, ohne die Haupt-Plugin-Binärdatei erneut anzufassen;
- den **Autoload-Auslöser** von der umfangreicheren zweiten Stufe trennen.

## <span class="translation-source-anchor" id="reflective-loader-plugin-pattern"></span>Muster für ein Plugin mit Reflective Loader
Ein mit Schadfunktionen ausgestattetes Plugin kann Notepad++ in einen **Reflective-DLL-Loader** verwandeln:<sup>[[1]](#references)</sup>
- Einen minimalen UI-Menüeintrag bereitstellen (z. B. „LoadDLL“).
- Einen **Dateipfad** oder eine **URL** zum Abrufen einer Payload-DLL entgegennehmen.
- Die DLL per Reflective Loading in den aktuellen Prozess abbilden und einen exportierten Einstiegspunkt aufrufen (z. B. eine Loader-Funktion in der abgerufenen DLL).
- Vorteil: Ein harmlos wirkender GUI-Prozess wird wiederverwendet, statt einen neuen Loader zu starten; die Payload übernimmt die Integritätsstufe von `notepad++.exe` (einschließlich erhöhter Kontexte).
- Nachteile: Eine **nicht signierte Plugin-DLL** auf der Festplatte abzulegen, ist auffällig; eine praktikable Variante besteht darin, das automatisch geladene Plugin nur als Stub zu verwenden und das eigentliche Implantat verschlüsselt bzw. anderweitig bereitgestellt zu halten.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Hinweise zu Erkennung und Härtung
- Schreibzugriffe auf **Notepad++-Pluginverzeichnisse** blockieren oder überwachen (einschließlich portabler Kopien in Benutzerprofilen); den kontrollierten Ordnerzugriff oder die Anwendungszulassungsliste aktivieren.
- Bei **neuen, unsignierten DLLs** unter `plugins`, Änderungen an portablen Notepad++-Verzeichnisbäumen und ungewöhnlichen **untergeordneten Prozessen/Netzwerkaktivitäten** von `notepad++.exe` Alarm auslösen.
- Legitime Plugins als Baseline erfassen und jede neue DLL untersuchen, die zwar die normale Notepad++-Plugin-Schnittstelle exportiert, aber auch Shells oder PowerShell startet oder Netzwerk-Beacons sendet.
- Die Plugin-Installation ausschließlich über **Plugins Admin** zulassen und die Ausführung portabler Kopien aus nicht vertrauenswürdigen Pfaden einschränken.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [TrustedSec – Notepad++-Plugins: Plug and Payload](https://trustedsec.com/blog/notepad-plugins-plug-and-payload)
- [2] [Notepad++-Benutzerhandbuch – Plugins](https://npp-user-manual.org/docs/plugins/)
- [3] [Notepad++-Benutzerhandbuch – Plugin-Kommunikation](https://npp-user-manual.org/docs/plugin-communication/)

{{#include ../../banners/hacktricks-training.md}}
