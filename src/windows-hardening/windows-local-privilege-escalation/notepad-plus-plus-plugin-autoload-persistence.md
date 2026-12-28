# <span class="translation-source-anchor" id="notepad-plugin-autoload-persistence--execution"></span>Persistenza e esecuzione tramite caricamento automatico dei plugin di Notepad++

{{#include ../../banners/hacktricks-training.md}}

All'avvio, Notepad++ **carica automaticamente ogni DLL di plugin trovata nelle sottocartelle di `plugins`** . Inserire un plugin malevolo in qualsiasi **installazione di Notepad++ scrivibile** consente l'esecuzione di codice all'interno di `notepad++.exe` ogni volta che si avvia l'editor, e può essere sfruttato per ottenere **persistenza**, una **esecuzione iniziale** furtiva, oppure fungere da **caricatore in-process** se l'editor viene avviato con privilegi elevati.<sup>[[1]](#references)</sup>

A partire da **Notepad++ 7.6+** , la struttura prevista per l'installazione manuale prevede **una sottocartella per ogni plugin** (`plugins\<PluginName>\<PluginName>.dll`). In **modalità portatile** (quando `doLocalConf.xml` è presente accanto a `notepad++.exe`), l'intero albero dell'applicazione rimane locale a quella directory, trasformando spesso i pacchetti di strumenti copiati o destinati agli amministratori in una superficie di esecuzione facilmente scrivibile dagli utenti.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="writable-plugin-locations"></span>Percorsi dei plugin scrivibili

- Installazione standard: `C:\Program Files\Notepad++\plugins\<PluginName>\<PluginName>.dll` (di solito è necessario disporre dei privilegi di amministratore per scrivervi).<sup>[[1]](#references)</sup>
- Opzioni scrivibili per operatori con privilegi limitati:<sup>[[1]](#references)</sup>
  - Usare la **versione portatile di Notepad++** in una cartella scrivibile dall'utente.
  - Copiare `C:\Program Files\Notepad++` in un percorso controllato dall'utente (ad es. `%LOCALAPPDATA%\npp\`) ed eseguire `notepad++.exe` da lì.
  - Cercare **pacchetti di strumenti per amministratori**, copie di archivi ZIP estratti o toolkit di assistenza tecnica che contengano già `doLocalConf.xml` e si trovino al di fuori di `Program Files`.
- Ogni plugin ha una propria sottocartella in `plugins` e viene caricato automaticamente all'avvio; le voci del menu compaiono sotto **Plugin**.<sup>[[2]](#references)</sup>

Triage rapido:

```cmd
where /r C:\ notepad++.exe 2>nul
for /d %D in ("%ProgramFiles%\Notepad++" "%ProgramFiles(x86)%\Notepad++" "%LOCALAPPDATA%\*notepad*" "%USERPROFILE%\Desktop\*notepad*") do @if exist "%~fD\plugins" echo [*] %~fD
icacls "C:\Program Files\Notepad++\plugins" 2>nul
```

## <span class="translation-source-anchor" id="plugin-load-points-execution-primitives"></span>Punti di caricamento dei plugin (primitive di esecuzione)
Notepad++ si aspetta specifiche **funzioni esportate**. Vengono tutte chiamate durante l'inizializzazione, offrendo diverse superfici di esecuzione:<sup>[[1]](#references)</sup>
- **`DllMain`** — viene eseguita subito al caricamento della DLL (primo punto di esecuzione).
- **`setInfo(NppData)`** — viene chiamata una volta al caricamento per fornire gli handle di Notepad++; è il punto tipico in cui registrare le voci di menu.
- **`getName()`** — restituisce il nome del plugin visualizzato nel menu.
- **`getFuncsArray(int *nbF)`** — restituisce i comandi del menu; viene chiamata all'avvio anche se non restituisce alcun comando.
- **`beNotified(SCNotification*)`** — riceve gli eventi di Notepad++ / Scintilla (utile per rinviare i payload fino a un'azione dell'utente o a un evento dell'editor).
- **`messageProc(UINT, WPARAM, LPARAM)`** — gestore dei messaggi, utile per scambi di dati più ampi.
- **`isUnicode()`** — flag di compatibilità verificato al caricamento.

La maggior parte delle funzioni esportate può essere implementata come **stub**; l'esecuzione può avvenire da `DllMain` o da una qualsiasi delle callback precedenti durante il caricamento automatico.

## <span class="translation-source-anchor" id="minimal-malicious-plugin-skeleton"></span>Scheletro minimo di un plugin malevolo
Compila una DLL con le esportazioni previste e inseriscila in `plugins\\MyNewPlugin\\MyNewPlugin.dll` in una cartella di Notepad++ scrivibile:<sup>[[1]](#references)</sup>

```c
BOOL APIENTRY DllMain(HMODULE h, DWORD r, LPVOID) { if (r == DLL_PROCESS_ATTACH) MessageBox(NULL, TEXT("Hello from Notepad++"), TEXT("MyNewPlugin"), MB_OK); return TRUE; }
extern "C" __declspec(dllexport) void setInfo(NppData) {}
extern "C" __declspec(dllexport) const TCHAR *getName() { return TEXT("MyNewPlugin"); }
extern "C" __declspec(dllexport) FuncItem *getFuncsArray(int *nbF) { *nbF = 0; return NULL; }
extern "C" __declspec(dllexport) void beNotified(SCNotification *) {}
extern "C" __declspec(dllexport) LRESULT messageProc(UINT, WPARAM, LPARAM) { return TRUE; }
extern "C" __declspec(dllexport) BOOL isUnicode() { return TRUE; }
```

1. Compila la DLL (Visual Studio/MinGW).
2. Crea la sottocartella del plugin sotto `plugins` e inserisci la DLL al suo interno.
3. Riavvia Notepad++; la DLL viene caricata automaticamente, eseguendo `DllMain` e le callback successive.

## <span class="translation-source-anchor" id="low-noise-trigger-pattern-via-benotified"></span>Schema di attivazione discreto tramite `beNotified`
Per motivi di OPSEC, molti payload **non** dovrebbero attivarsi da `DllMain`. Uno schema più discreto consiste nel lasciare che il plugin venga caricato senza problemi, per poi eseguire il codice solo dopo un evento realistico dell'editor, ad esempio il **completamento dell'avvio**, l'**attivazione di un buffer** o il **primo carattere digitato**.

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

Questo rispecchia meglio la ricerca offensiva pubblica rispetto a un beacon rumoroso in `DllMain`: la DLL viene comunque caricata automaticamente all'avvio, ma l'azione malevola viene ritardata finché Notepad++ non sembra effettivamente in uso.

## <span class="translation-source-anchor" id="using-the-plugin-config-directory-as-secondary-storage"></span>Usare la directory di configurazione dei plugin come archivio secondario
Notepad++ espone `NPPM_GETPLUGINSCONFIGDIR`, che restituisce la **directory di configurazione dei plugin dell'utente corrente**.<sup>[[3]](#references)</sup> Un plugin malevolo può usarla per mantenere minima la DLL su disco e archiviare configurazioni crittografate, payload predisposti o file di tasking in un percorso che si confonde con il normale stato dei plugin.

```c
wchar_t cfg[MAX_PATH] = {0};
SendMessage(nppData._nppHandle, NPPM_GETPLUGINSCONFIGDIR, MAX_PATH, (LPARAM)cfg);
// Example result: %AppData%\Notepad++\plugins\config
```

Dal punto di vista operativo, è utile quando si desidera:
- una DLL bootstrap ridotta, caricata automaticamente;
- tasking per utente senza dover modificare nuovamente il binario principale del plugin;
- separare il **trigger di caricamento automatico** dal secondo stadio più pesante.

## <span class="translation-source-anchor" id="reflective-loader-plugin-pattern"></span>Schema di plugin con loader riflessivo
Un plugin militarizzato può trasformare Notepad++ in un **loader riflessivo di DLL**:<sup>[[1]](#references)</sup>
- Mostra un'interfaccia/menu minimale (ad es. «LoadDLL»).
- Accetta un **percorso di file** o un **URL** da cui recuperare una DLL payload.
- Mappa la DLL in modo riflessivo nel processo corrente e richiama un punto di ingresso esportato (ad es. una funzione loader all'interno della DLL recuperata).
- Vantaggio: riutilizza un processo GUI dall'aspetto innocuo invece di avviare un nuovo loader; il payload eredita il livello di integrità di `notepad++.exe` (anche nei contesti con privilegi elevati).
- Compromessi: scrivere su disco una **DLL di plugin non firmata** è rumoroso; una variante pratica consiste nell'usare il plugin caricato automaticamente solo come stub e mantenere l'impianto vero e proprio crittografato o predisposto altrove.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Note sul rilevamento e il rafforzamento della sicurezza
- Blocca o monitora le **scritture nelle directory dei plugin di Notepad++** (incluse le copie portatili nei profili utente); abilita l’accesso controllato alle cartelle o l’inserimento delle applicazioni in una allowlist.
- Genera avvisi per **nuove DLL non firmate** in `plugins`, modifiche agli alberi di directory di Notepad++ portatili e **processi figlio/attività di rete** insoliti da `notepad++.exe`.
- Definisci una baseline dei plugin legittimi e analizza ogni nuova DLL che esporta la normale interfaccia dei plugin di Notepad++ ma avvia anche shell, PowerShell o beacon di rete.
- Imponi l’installazione dei plugin solo tramite **Plugins Admin** e limita l’esecuzione di copie portatili da percorsi non attendibili.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [TrustedSec - Plugin di Notepad++: plug e payload](https://trustedsec.com/blog/notepad-plugins-plug-and-payload)
- [2] [Manuale utente di Notepad++ - Plugin](https://npp-user-manual.org/docs/plugins/)
- [3] [Manuale utente di Notepad++ - Comunicazione tra plugin](https://npp-user-manual.org/docs/plugin-communication/)

{{#include ../../banners/hacktricks-training.md}}
