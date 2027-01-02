# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>Sicurezza di macOS ed escalation dei privilegi

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>Nozioni di base su macOS

Se non conosci macOS, inizia dalle nozioni di base e dai riferimenti sulla risposta agli incidenti, sull’analisi dei malware e sui comandi elencati di seguito.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- **File e autorizzazioni** speciali di macOS:


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- **Utenti** comuni di macOS


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- L’**architettura** del **kernel**


{{#ref}}
mac-os-architecture/
{{#endref}}

- **Servizi di rete e protocolli** comuni di macOS


{{#ref}}
macos-protocols.md
{{#endref}}

- **macOS open source:** [Apple Open Source](https://opensource.apple.com/) collega ai componenti del sistema operativo pubblicati tramite il suo [catalogo delle release](https://opensource.apple.com/releases/). Per consultare il codice sorgente, usa i link GitHub del catalogo invece dei vecchi URL `/source/...`.<sup>[[6]](#references)</sup>
  - Seleziona il tag della release macOS in [distribution-macOS](https://github.com/apple-oss-distributions/distribution-macOS) e segui il sottomodulo bloccato del componente per esaminare il codice sorgente pubblicato per quella release, anziché presumere che il ramo `main` del componente corrisponda a essa.<sup>[[7]](#references)</sup>
  - Per i singoli componenti, come [dyld](https://github.com/apple-oss-distributions/dyld), usa **Tag** per selezionare una versione e scaricare il relativo snapshot **tar.gz** o **zip** (ad esempio, l'[archivio dei sorgenti dyld-852.2](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)).<sup>[[8]](#references)[[9]](#references)</sup> Vedi anche l'[architettura del kernel XNU](mac-os-architecture/).

### <span class="translation-source-anchor" id="macos-mdm"></span>MDM di macOS

Negli ambienti aziendali, i sistemi macOS sono spesso gestiti tramite la gestione dei dispositivi mobili (MDM). Dal punto di vista di un aggressore, è quindi utile capire come funziona l’MDM:


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS - Ispezione, debug e fuzzing


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>Protezione di macOS


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>Superficie di attacco

### <span class="translation-source-anchor" id="file-permissions"></span>Autorizzazioni dei file

Se un **processo eseguito come root scrive** un file controllabile da un utente, quest’ultimo potrebbe sfruttare la situazione per **escalare i privilegi**.\
Ciò potrebbe verificarsi nelle seguenti situazioni:

- Il file utilizzato è già stato creato da un utente (è di proprietà dell’utente)
- L’utente può scrivere nel file utilizzato grazie a un gruppo
- Il file utilizzato si trova in una directory di proprietà dell’utente (che potrebbe creare il file)
- Il file utilizzato si trova in una directory di proprietà di root, ma l’utente può scrivervi grazie a un gruppo (e potrebbe creare il file)

Poter **creare un file** che sarà **utilizzato da root** consente a un utente di **sfruttarne il contenuto** o persino di creare **symlink/hard link** che lo facciano puntare altrove.

Per questo tipo di vulnerabilità, non dimenticare di **controllare i programmi di installazione `.pkg` vulnerabili**:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>Gestori delle estensioni dei file e degli schemi URL delle app

Le applicazioni inaspettate registrate per estensioni di file o schemi URL possono esporre utili superfici di attacco o opportunità di dirottamento dei gestori.


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>Escalation dei privilegi TCC / SIP di macOS

In macOS, **le applicazioni e i file binari possono avere autorizzazioni** per accedere a cartelle o impostazioni che conferiscono loro privilegi superiori rispetto ad altri.

Pertanto, un aggressore che voglia compromettere con successo una macchina macOS dovrà **escalare i propri privilegi TCC** (o persino **aggirare SIP**, a seconda delle sue esigenze).

Questi privilegi vengono solitamente concessi tramite le **entitlement** della firma del codice o tramite l'accesso approvato dall'utente e registrato nei **database TCC**. Alcuni privilegi possono anche essere ereditati da un processo padre, a seconda della catena di protezione ed esecuzione.<sup>[[5]](#references)</sup>

Segui questi link per scoprire come [**escalare i privilegi TCC**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses), [**aggirare TCC**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html), e capire come in passato sia stato possibile [**aggirare SIP**](macos-security-protections/macos-sip.md#sip-bypasses).

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>Escalation tradizionale dei privilegi in macOS

Dal punto di vista di un team red team, l'escalation a root è un altro obiettivo importante. La pagina seguente illustra gli approcci più comuni:


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>Conformità di macOS

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Risposta agli incidenti in OS X: scripting e analisi](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [L'arte del malware per Mac, vol. 1 - Analisi](https://taomm.org/)
- [3] [NicolasGrimonpont/Cheatsheet - Comandi e strumenti di sicurezza per macOS/Linux/Windows](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne - Risorse sulla sicurezza di macOS](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 - Sicurezza locale di macOS: evadere dalla sandbox e aggirare TCC (YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)
- [6] [Apple Open Source - Release](https://opensource.apple.com/releases/)
- [7] [Apple Open Source - distribuzione di macOS](https://github.com/apple-oss-distributions/distribution-macOS)
- [8] [Codice sorgente aperto di Apple - dyld](https://github.com/apple-oss-distributions/dyld)
- [9] [Documentazione GitHub - Download degli archivi del codice sorgente](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)

{{#include ../../banners/hacktricks-training.md}}
