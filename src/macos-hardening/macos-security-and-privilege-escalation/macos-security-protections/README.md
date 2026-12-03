# <span class="translation-source-anchor" id="macos-security-protections"></span>Protezioni di sicurezza di macOS

{{#include ../../../banners/hacktricks-training.md}}

## Gatekeeper

Gatekeeper viene solitamente usato per riferirsi alla combinazione di **Quarantine + Gatekeeper + XProtect**, tre moduli di sicurezza di macOS che cercheranno di **impedire agli utenti di eseguire software potenzialmente dannoso scaricato**.

Ulteriori informazioni in:


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>Processi limitanti

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP - Protezione dell’integrità del sistema


{{#ref}}
macos-sip.md
{{#endref}}

### Sandbox

La sandbox di macOS **limita le applicazioni** eseguite al suo interno alle **azioni consentite specificate nel profilo sandbox** con cui viene eseguita l’app. Ciò contribuisce a garantire che **l’applicazione acceda solo alle risorse previste**.


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC - **Trasparenza, consenso e controllo**

**TCC (Trasparenza, consenso e controllo)** è un framework di sicurezza. È progettato per **gestire le autorizzazioni** delle applicazioni, regolando in particolare il loro accesso alle funzionalità sensibili. Tra queste rientrano **servizi di localizzazione, contatti, foto, microfono, fotocamera, accessibilità e accesso completo al disco**. TCC garantisce che le app possano accedere a queste funzionalità solo dopo aver ottenuto il consenso esplicito dell’utente, rafforzando così la privacy e il controllo sui dati personali.


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>Vincoli di avvio/ambiente e cache di attendibilità

I vincoli di avvio in macOS sono una funzionalità di sicurezza che **regola l’avvio dei processi** definendo **chi può avviare** un processo, **come** e **da dove**. Introdotti in macOS Ventura, classificano i binari di sistema in categorie di vincoli all’interno di una **cache di attendibilità**. Ogni binario eseguibile ha **regole** definite per il suo **avvio**, che includono vincoli **propri**, del **processo padre** e del **processo responsabile** . Estese alle app di terze parti come vincoli di **ambiente** in macOS Sonoma, queste funzionalità contribuiscono a mitigare i potenziali exploit del sistema regolando le condizioni di avvio dei processi.


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT - Strumento di rimozione dei malware

Lo Strumento di rimozione dei malware (MRT) è un’altra componente dell’infrastruttura di sicurezza di macOS. Come suggerisce il nome, la funzione principale di MRT è **rimuovere i malware noti dai sistemi infetti**.

Una volta rilevato un malware su un Mac (da XProtect o con altri mezzi), MRT può essere usato per **rimuovere automaticamente il malware**. MRT opera silenziosamente in background e in genere viene eseguito quando il sistema viene aggiornato o quando viene scaricata una nuova definizione di malware (sembra che le regole usate da MRT per rilevare i malware siano contenute nel binario).

Sebbene XProtect e MRT facciano entrambi parte delle misure di sicurezza di macOS, svolgono funzioni diverse:

- **XProtect** è uno strumento preventivo. **Controlla i file mentre vengono scaricati** (tramite determinate applicazioni) e, se rileva tipi di malware noti, **impedisce l'apertura del file**, impedendo così al malware di infettare il sistema fin dall'inizio.
- **MRT**, invece, è uno **strumento reattivo**. Interviene dopo che è stato rilevato malware nel sistema, con l'obiettivo di rimuovere il software dannoso e ripulire il sistema.

L'app MRT si trova in **`/Library/Apple/System/Library/CoreServices/MRT.app`**

## <span class="translation-source-anchor" id="background-tasks-management"></span>Gestione delle attività in background

**macOS** ora **avvisa** ogni volta che uno strumento usa una **tecnica nota per mantenere l'esecuzione del codice** (ad esempio, elementi di login, daemon...), così l'utente può sapere meglio **quale software mantiene la persistenza**.<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

Questo viene eseguito da un **daemon** che si trova in `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd` e dall'**agent** in `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup>

**`backgroundtaskmanagementd`** rileva che qualcosa è stato installato in una cartella persistente **ricevendo gli eventi FSEvents** e creando alcuni **handler** per tali eventi.<sup>[[1]](#references)</sup>

Inoltre, esiste un file plist contenente **applicazioni note** che mantengono frequentemente la persistenza, gestito da Apple e situato in: `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

```json
[...]
"us.zoom.ZoomDaemon" => {
    "AssociatedBundleIdentifiers" => [
      0 => "us.zoom.xos"
    ]
    "Attribution" => "Zoom"
    "Program" => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    "ProgramArguments" => [
      0 => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    ]
    "TeamIdentifier" => "BJ4HAAB9B3"
  }
[...]
```

### <span class="translation-source-anchor" id="enumeration"></span>Ricognizione

È possibile **elencare tutti** gli elementi in background configurati eseguendo lo strumento CLI di Apple:<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

Inoltre, è possibile elencare queste informazioni con [**DumpBTM**](https://github.com/objective-see/DumpBTM).<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

Queste informazioni vengono memorizzate in **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** e per il Terminale è necessario l'accesso completo al disco (FDA).<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>Intervenire su BTM

Quando viene rilevata una nuova persistenza, viene generato un evento di tipo **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`**. Quindi, qualsiasi modo per **impedire** l'invio di questo **evento** o **all'agent di avvisare** l'utente aiuterà un aggressore a _**eludere**_ BTM.<sup>[[1]](#references)</sup>

- **Reimpostare il database**: eseguendo il comando seguente, il database viene reimpostato (e dovrebbe essere ricreato da zero). Tuttavia, dopo averlo fatto, **non vengono visualizzati nuovi avvisi di persistenza finché il sistema non viene riavviato**.<sup>[[1]](#references)</sup>
  - Sono necessari i privilegi di **root** .

```bash
# Reset the database
sfltool resettbtm
```

- **Arrestare l'agent**: è possibile inviare un segnale di arresto all'agent, così **non avviserà l'utente** quando vengono rilevate nuove minacce.<sup>[[1]](#references)</sup>

```bash
# Get PID
pgrep BackgroundTaskManagementAgent
1011

# Stop it
kill -SIGSTOP 1011

# Check it's stopped (a T means it's stopped)
ps -o state 1011
T
```

- **Bug**: se il **processo che ha creato la persistenza termina subito dopo**, il daemon prova a **ottenere informazioni** su di esso, **ma non ci riesce**, e **non può inviare l'evento** che segnala la persistenza di un nuovo elemento.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [OBTS v6.0: «Svelare (& aggirare) la gestione delle attività in background di macOS» - Patrick Wardle e Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [Nuovo strumento per sviluppatori: «DumpBTM» - Patrick Wardle (Patreon)](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Gestire gli elementi di login e le attività in background sul Mac - Apple Platform Deployment](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
