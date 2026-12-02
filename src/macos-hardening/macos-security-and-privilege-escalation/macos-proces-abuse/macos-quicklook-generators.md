# Quick Look Generators di macOS

{{#include ../../../banners/hacktricks-training.md}}

## Informazioni di base

Quick Look è il **framework di anteprima dei file** di macOS. Quando un utente seleziona un file nel Finder, preme la barra spaziatrice, ci passa sopra il cursore o visualizza una directory con le miniature abilitate, Quick Look **carica automaticamente un plugin generator** per analizzare il file e visualizzare un'anteprima grafica.<sup>[[1]](#references)</sup>

I Quick Look generators sono **bundle** (`.qlgenerator`) che si registrano per specifici **Uniform Type Identifiers (UTIs)**. Quando macOS necessita di un'anteprima per un file corrispondente a quell'UTI, carica il generator in un processo helper sandboxed (`QuickLookSatellite` o `qlmanage`) e richiama la sua funzione generator.

### Perché questo è importante per la sicurezza

> [!WARNING]
> I Quick Look generators vengono attivati **semplicemente selezionando o visualizzando un file** — non è necessaria alcuna azione "Open". Questo li rende un potente **vettore di exploitation passivo**: l'utente deve solo accedere a una directory contenente un file malevolo.

**Superficie di attacco:**
- I generators **analizzano contenuti arbitrari dei file** provenienti dal disco, da download, allegati email o network share
- Un file appositamente creato può sfruttare **vulnerabilità di parsing** (buffer overflow, format string, type confusion) nel codice del generator
- Il rendering dell'anteprima avviene **automaticamente** — è sufficiente visualizzare una cartella Downloads in cui è stato salvato un file malevolo
- Quick Look viene eseguito in un **helper sandboxed**, ma sono stati dimostrati sandbox escape da questo contesto

## Architettura
```
User selects file in Finder
        ↓
Finder → QuickLookSatellite (sandboxed helper)
        ↓
Generator plugin loaded (.qlgenerator bundle)
        ↓
Plugin parses file content → Returns preview image/HTML
        ↓
Preview displayed to user
```
## Enumerazione

### Elencare i generatori installati
```bash
# List all Quick Look generators with their UTI registrations
qlmanage -m plugins 2>&1

# Find generator bundles on the system
find / -name "*.qlgenerator" -type d 2>/dev/null

# Common locations
ls /Library/QuickLook/
ls ~/Library/QuickLook/
ls /System/Library/QuickLook/

# Check a generator's Info.plist for UTI registrations
defaults read /path/to/Generator.qlgenerator/Contents/Info.plist 2>/dev/null
```
### Utilizzo dello Scanner
```bash
sqlite3 /tmp/executables.db "
SELECT e.path, h.handler_type, h.handler_metadata
FROM executables e
JOIN executable_handlers eh ON e.id = eh.executable_id
JOIN handlers h ON eh.handler_id = h.id
WHERE h.handler_type = 'quicklook_generator'
ORDER BY e.path;"
```
## Scenari di attacco

### Sfruttamento basato sui file

Un generatore di Quick Look di terze parti che analizza formati di file complessi (modelli 3D, dati scientifici, formati di archivi) è un obiettivo privilegiato:
```bash
# 1. Identify a third-party generator and its UTI
qlmanage -m plugins 2>&1 | grep -v "com.apple" | head -20

# 2. Find what file types it handles
defaults read /Library/QuickLook/SomeGenerator.qlgenerator/Contents/Info.plist \
  CFBundleDocumentTypes 2>/dev/null

# 3. Craft a malicious file matching that UTI
# (fuzzer output or hand-crafted malformed file)

# 4. Place the file where the user will preview it
cp malicious.xyz ~/Downloads/

# 5. When user opens Downloads in Finder → preview triggers → exploit fires
```
### Drive-By tramite Downloads
```
1. Send crafted file via email/AirDrop/web download
2. File lands in ~/Downloads/
3. User opens Finder → navigates to Downloads
4. Finder requests thumbnail/preview → Quick Look loads generator
5. Generator parses malicious file → code execution in QuickLookSatellite
6. (Optional) Sandbox escape from QuickLookSatellite context
```
### Sostituzione di generatori di terze parti

Se un bundle del generatore Quick Look è installato in una **posizione scrivibile dall'utente** (`~/Library/QuickLook/`), può essere sostituito:
```bash
# Check for user-writable generators
ls -la ~/Library/QuickLook/ 2>/dev/null

# Replace with a malicious generator that:
# 1. Executes payload when any matching file is previewed
# 2. Optionally still generates a valid preview to avoid suspicion
```
### Attivare Quick Look da remoto
```bash
# Force Quick Look preview generation (for testing)
qlmanage -p /path/to/malicious/file

# Generate thumbnail (triggers generator without full preview)
qlmanage -t /path/to/malicious/file

# Force thumbnail regeneration for a directory
qlmanage -r cache
```
## Considerazioni sul Sandbox

I generatori di Quick Look vengono eseguiti all'interno di un processo helper in sandbox. Il profilo sandbox limita:
- L'accesso al file system (principalmente in sola lettura al file visualizzato in anteprima)
- L'accesso alla rete (limitato)
- IPC (mach-lookup limitato)

Tuttavia, la sandbox presenta vettori di escape noti:
```bash
# Check the sandbox profile used by QuickLookSatellite
sandbox-exec -p '(version 1)(allow default)' /usr/bin/true 2>&1
# Compare with QuickLookSatellite's actual profile

# Quick Look processes may have mach-lookup exceptions to system services
# A sandbox escape chain: QLGenerator vuln → QuickLookSatellite → mach-lookup → system daemon
```
## CVE nel mondo reale<sup>[[2]](#references)</sup>

| CVE | Descrizione |
|---|---|
| CVE-2019-8741 | Corruzione della memoria dell'anteprima Quick Look tramite file appositamente creato |
| CVE-2018-4293 | Escape dalla sandbox del generatore Quick Look |
| CVE-2020-9963 | Divulgazione di informazioni durante l'elaborazione dell'anteprima Quick Look |
| CVE-2021-30876 | Corruzione della memoria durante la generazione delle miniature |

## Fuzzing dei generatori Quick Look
```bash
# Basic fuzzing approach for a Quick Look generator:

# 1. Identify the target generator and its file format
qlmanage -m plugins 2>&1 | grep "target-uti"

# 2. Collect seed corpus of valid files
find / -name "*.targetext" -size -1M 2>/dev/null | head -100

# 3. Mutate files and trigger preview
for f in /tmp/fuzz_corpus/*; do
  # Mutate the file (using radamsa, honggfuzz, etc.)
  radamsa "$f" > /tmp/fuzz_input.targetext
  
  # Trigger Quick Look (with timeout to catch hangs)
  timeout 5 qlmanage -t /tmp/fuzz_input.targetext 2>&1
  
  # Check if QuickLookSatellite crashed
  log show --last 5s --predicate 'process == "QuickLookSatellite" AND eventMessage CONTAINS "crash"' 2>/dev/null
done
```
## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Apple Developer — Guida alla programmazione di Quick Look](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/Quicklook_Programming_Guide/Introduction/Introduction.html)
- [2] [Aggiornamenti di sicurezza Apple — CVE di Quick Look](https://support.apple.com/en-us/HT201222)

{{#include ../../../banners/hacktricks-training.md}}
