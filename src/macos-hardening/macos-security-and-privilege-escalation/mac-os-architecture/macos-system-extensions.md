# <span class="translation-source-anchor" id="macos-system-extensions"></span>Estensioni di sistema di macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="system-extensions--endpoint-security-framework"></span>Estensioni di sistema / Endpoint Security Framework

A differenza delle estensioni del kernel, le **estensioni di sistema vengono eseguite nello spazio utente** anziché nello spazio kernel, riducendo il rischio di un arresto anomalo del sistema dovuto a un malfunzionamento dell’estensione.

<figure><img src="../../../images/image (606).png" alt="https://knight.sc/images/system-extension-internals-1.png"><figcaption></figcaption></figure>

Esistono tre tipi di estensioni di sistema: estensioni **DriverKit** , estensioni **Network** ed estensioni **Endpoint Security** .

### <span class="translation-source-anchor" id="driverkit-extensions"></span>**Estensioni DriverKit**

DriverKit è un’alternativa alle estensioni del kernel che **forniscono supporto hardware**. Consente ai driver dei dispositivi (ad esempio, driver USB, seriali, NIC e HID) di essere eseguiti nello spazio utente anziché nello spazio kernel. Il framework DriverKit include **versioni nello spazio utente di alcune classi I/O Kit** e il kernel inoltra i normali eventi I/O Kit allo spazio utente, offrendo a questi driver un ambiente di esecuzione più sicuro.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="network-extensions"></span>**Estensioni di rete**

Le estensioni di rete consentono di personalizzare il comportamento della rete. Esistono diversi tipi di estensioni di rete:

- **App Proxy**: consente di creare un client VPN che implementa un protocollo VPN personalizzato orientato ai flussi. Ciò significa che gestisce il traffico di rete in base alle connessioni (o ai flussi), anziché ai singoli pacchetti.
- **Packet Tunnel**: consente di creare un client VPN che implementa un protocollo VPN personalizzato orientato ai pacchetti. Ciò significa che gestisce il traffico di rete in base ai singoli pacchetti.
- **Filter Data**: consente di filtrare i «flussi» di rete. Può monitorare o modificare i dati di rete a livello di flusso.
- **Filter Packet**: consente di filtrare singoli pacchetti di rete. Può monitorare o modificare i dati di rete a livello di pacchetto.
- **DNS Proxy**: consente di creare un provider DNS personalizzato. Può essere usato per monitorare o modificare le richieste e le risposte DNS.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="endpoint-security-framework"></span>Framework di sicurezza degli endpoint

Endpoint Security è un framework fornito da Apple in macOS che mette a disposizione un insieme di API per la sicurezza del sistema. È pensato per essere usato da **fornitori di soluzioni di sicurezza e sviluppatori, per creare prodotti in grado di monitorare e controllare l’attività del sistema** al fine di individuare le attività dannose e proteggersi da esse.

Questo framework fornisce una **raccolta di API per monitorare e controllare l’attività del sistema**, ad esempio l’esecuzione dei processi, gli eventi del file system, gli eventi di rete e quelli del kernel.

Il nucleo di questo framework è implementato nel kernel, come estensione del kernel (KEXT) situata in **`/System/Library/Extensions/EndpointSecurity.kext`**.<sup>[[2]](#references)</sup> Questa KEXT è composta da diversi componenti chiave:

- **EndpointSecurityDriver**: funge da «punto di ingresso» per l’estensione del kernel. È il principale punto di interazione tra il sistema operativo e il framework Endpoint Security.
- **EndpointSecurityEventManager**: questo componente è responsabile dell’implementazione degli hook del kernel. Gli hook del kernel consentono al framework di monitorare gli eventi di sistema intercettando le chiamate di sistema.
- **EndpointSecurityClientManager**: gestisce la comunicazione con i client nello spazio utente, tenendo traccia dei client connessi che devono ricevere le notifiche degli eventi.
- **EndpointSecurityMessageManager**: invia messaggi e notifiche degli eventi ai client nello spazio utente.

Gli eventi che il framework Endpoint Security può monitorare si suddividono in:

- Eventi dei file
- Eventi dei processi
- Eventi dei socket
- Eventi del kernel (come il caricamento o lo scaricamento di un'estensione del kernel o l'apertura di un dispositivo I/O Kit)

### <span class="translation-source-anchor" id="endpoint-security-framework-architecture"></span>Architettura del framework Endpoint Security

<figure><img src="../../../images/image (1068).png" alt="https://www.youtube.com/watch?v=jaVkpM1UqOs"><figcaption></figcaption></figure>

**La comunicazione nello spazio utente** con il framework Endpoint Security avviene tramite la classe IOUserClient. Vengono utilizzate due sottoclassi diverse, a seconda del tipo di chiamante:

- **EndpointSecurityDriverClient**: richiede l'entitlement `com.apple.private.endpoint-security.manager`, posseduto solo dal processo di sistema `endpointsecurityd`.
- **EndpointSecurityExternalClient**: richiede l'entitlement `com.apple.developer.endpoint-security.client`. In genere viene utilizzato da software di sicurezza di terze parti che deve interagire con il framework Endpoint Security.<sup>[[1]](#references)</sup>

Le estensioni di Endpoint Security: **`libEndpointSecurity.dylib`** è la libreria C che le estensioni di sistema utilizzano per comunicare con il kernel. Questa libreria utilizza I/O Kit (`IOKit`) per comunicare con la KEXT di Endpoint Security.<sup>[[2]](#references)</sup>

**`endpointsecurityd`** è un daemon di sistema chiave, coinvolto nella gestione e nell'avvio delle estensioni di sistema per la sicurezza degli endpoint, in particolare durante la fase iniziale di avvio. **Solo le estensioni di sistema** contrassegnate con **`NSEndpointSecurityEarlyBoot`** nel file `Info.plist` ricevono questo trattamento durante la fase iniziale di avvio.<sup>[[2]](#references)</sup>

Un altro daemon di sistema, **`sysextd`**, **convalida le estensioni di sistema** e le sposta nelle posizioni di sistema appropriate. Quindi chiede al daemon pertinente di caricare l'estensione. Il framework **`SystemExtensions.framework`** è responsabile dell'attivazione e della disattivazione delle estensioni di sistema.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="bypassing-esf"></span>Come aggirare ESF

ESF viene utilizzato dagli strumenti di sicurezza che cercheranno di rilevare un operatore red team; perciò, qualsiasi informazione su come evitarlo sembra interessante.

### CVE-2021-30965

Il fatto è che l'applicazione di sicurezza deve disporre delle **autorizzazioni di accesso completo al disco**. Quindi, se un aggressore riuscisse a rimuoverle, potrebbe impedire al software di funzionare:<sup>[[3]](#references)</sup>

```bash
tccutil reset All
```

Per **ulteriori informazioni** su questa elusione e su quelle correlate, consulta il talk [#OBTS v5.0: "The Achilles Heel of EndpointSecurity" - Fitzl Csaba](https://www.youtube.com/watch?v=lQO7tvNCoTI)<sup>[[3]](#references)</sup>

Alla fine, il problema è stato risolto assegnando la nuova autorizzazione **`kTCCServiceEndpointSecurityClient`** all'app di sicurezza gestita da **`tccd`** , affinché `tccutil` non ne cancelli le autorizzazioni impedendole di funzionare.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [OBTS v3.0: «Sicurezza e insicurezza degli endpoint» - Scott Knight](https://www.youtube.com/watch?v=jaVkpM1UqOs)
- [2] [Knight.sc - Internals delle estensioni di sistema](https://knight.sc/reverse%20engineering/2019/08/24/system-extension-internals.html)
- [3] [#OBTS v5.0: "Il tallone d’Achille di EndpointSecurity" - Fitzl Csaba](https://www.youtube.com/watch?v=lQO7tvNCoTI)

{{#include ../../../banners/hacktricks-training.md}}
