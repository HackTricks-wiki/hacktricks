# <span class="translation-source-anchor" id="container-security"></span>Sicurezza dei container

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-a-container-actually-is"></span>Che cos’è davvero un container

Un modo pratico per definire un container è il seguente: un container è un **normale albero di processi Linux** avviato con una configurazione in stile OCI specifica, in modo che abbia accesso a un filesystem controllato, a un insieme controllato di risorse del kernel e a un modello di privilegi limitato. Il processo può credere di essere il PID 1, può credere di avere un proprio stack di rete, può credere di possedere il proprio hostname e le proprie risorse IPC e può persino essere eseguito come root nel proprio namespace utente. Ma, sotto il cofano, è pur sempre un processo dell’host che il kernel pianifica come qualsiasi altro.

Ecco perché la sicurezza dei container consiste, in realtà, nello studiare come viene costruita questa illusione e come può venire meno. Se il namespace di mount è debole, il processo potrebbe vedere il filesystem dell’host. Se il namespace utente è assente o disabilitato, l’utente root nel container potrebbe corrispondere fin troppo da vicino a root sull’host. Se seccomp non pone restrizioni e l’insieme delle capability è troppo ampio, il processo potrebbe accedere a syscall e funzionalità privilegiate del kernel che dovrebbero restare inaccessibili. Se il socket del runtime è montato nel container, potrebbe non essere necessario evadere dal kernel: il container può semplicemente chiedere al runtime di avviare un container fratello più potente o di montare direttamente il filesystem root dell’host.

## <span class="translation-source-anchor" id="how-containers-differ-from-virtual-machines"></span>In che cosa differiscono i container dalle macchine virtuali

Una VM normalmente include un proprio kernel e un livello di astrazione hardware. Questo significa che il kernel guest può arrestarsi in modo anomalo, andare in panic o essere compromesso senza che ciò comporti automaticamente il controllo diretto del kernel host. Nei container, il carico di lavoro non dispone di un kernel separato. Ottiene invece una vista attentamente filtrata e organizzata in namespace dello stesso kernel usato dall’host. Di conseguenza, i container sono in genere più leggeri, si avviano più rapidamente, consentono una maggiore densità di carichi di lavoro su una macchina e sono più adatti alla distribuzione di applicazioni di breve durata. Il prezzo da pagare è che il confine di isolamento dipende molto più direttamente dalla corretta configurazione dell’host e del runtime.

Questo non significa che i container siano «insicuri» e le VM «sicure». Significa che il modello di sicurezza è diverso. Uno stack di container configurato correttamente, con esecuzione senza privilegi, namespace utente, seccomp predefinito, un insieme rigoroso di capability, nessuna condivisione dei namespace dell’host e solide regole SELinux o AppArmor, può essere molto robusto. Al contrario, un container avviato con `--privileged`, con condivisione dell’host per PID e rete, il socket Docker montato al suo interno e un bind mount scrivibile di `/` offre, di fatto, un accesso molto più simile a quello di root sull’host che a una sandbox applicativa isolata in sicurezza. La differenza dipende dai livelli abilitati o disabilitati.

Esiste anche una via di mezzo che è importante conoscere, perché si incontra sempre più spesso negli ambienti reali. I **runtime di container sandboxed** , come **gVisor** e **Kata Containers** , rafforzano intenzionalmente il confine di isolamento più di un classico container `runc`. gVisor inserisce un livello kernel in spazio utente tra il carico di lavoro e molte interfacce del kernel host, mentre Kata esegue il carico di lavoro all’interno di una macchina virtuale leggera. Si usano comunque tramite gli ecosistemi di container e i flussi di lavoro di orchestrazione, ma le loro proprietà di sicurezza differiscono da quelle dei runtime OCI standard; non vanno quindi assimilati mentalmente ai «normali container Docker», come se si comportassero tutti allo stesso modo.

## <span class="translation-source-anchor" id="the-container-stack-several-layers-not-one"></span>Lo stack dei container: diversi livelli, non uno solo

Quando qualcuno dice «questo container non è sicuro», la domanda utile da fare è: **quale livello lo ha reso insicuro?** Un carico di lavoro containerizzato è di solito il risultato di diversi componenti che collaborano.

In cima, spesso c’è un **livello di compilazione dell’immagine** , come BuildKit, Buildah o Kaniko, che crea l’immagine OCI e i metadati. Al di sopra del runtime di basso livello, può esserci un **motore o gestore** , come Docker Engine, Podman, containerd, CRI-O, Incus o systemd-nspawn. Negli ambienti cluster può esserci anche un **orchestratore** , come Kubernetes, che decide il livello di sicurezza richiesto tramite la configurazione del carico di lavoro. Infine, è il **kernel** a imporre effettivamente namespace, cgroup, seccomp e le policy MAC.

Questo modello a livelli è importante per capire le impostazioni predefinite. Una restrizione può essere richiesta da Kubernetes, tradotta tramite CRI da containerd o CRI-O, convertita in una specifica OCI dal wrapper del runtime e infine applicata al kernel da `runc`, `crun`, `runsc` o un altro runtime. Quando le impostazioni predefinite differiscono da un ambiente all’altro, spesso è perché uno di questi livelli ha modificato la configurazione finale. Lo stesso meccanismo può quindi comparire in Docker o Podman come flag della CLI, in Kubernetes come campo di un Pod o di `securityContext` e negli stack di runtime di basso livello come configurazione OCI generata per il carico di lavoro. Per questo motivo, gli esempi della CLI in questa sezione vanno intesi come **sintassi specifiche del runtime per un concetto generale dei container**, non come flag universali supportati da tutti gli strumenti.

## <span class="translation-source-anchor" id="the-real-container-security-boundary"></span>Il vero confine di sicurezza dei container

In pratica, la sicurezza dei container deriva da **controlli sovrapposti**, non da un unico controllo perfetto. I namespace isolano ciò che è visibile. I cgroup gestiscono e limitano l’uso delle risorse. Le capability riducono ciò che un processo apparentemente privilegiato può effettivamente fare. seccomp blocca le chiamate di sistema pericolose prima che raggiungano il kernel. AppArmor e SELinux aggiungono il controllo degli accessi obbligatorio (MAC) ai normali controlli DAC. `no_new_privs`, i percorsi di procfs mascherati e i percorsi di sistema in sola lettura rendono più difficili le comuni catene di abuso dei privilegi e di proc/sys. Anche il runtime stesso è importante, perché decide come vengono creati i mount, i socket, le etichette e le unioni ai namespace.

Ecco perché molta documentazione sulla sicurezza dei container sembra ripetitiva. La stessa catena di evasione spesso dipende da più meccanismi contemporaneamente. Per esempio, un mount bind scrivibile dell’host è rischioso, ma lo diventa molto di più se il container viene eseguito anche come root effettivo sull’host, dispone di `CAP_SYS_ADMIN`, non è confinato da seccomp e non è soggetto alle restrizioni di SELinux o AppArmor. Allo stesso modo, condividere i PID dell’host comporta una seria esposizione, ma diventa molto più utile per un aggressore se si combina con `CAP_SYS_PTRACE`, protezioni procfs deboli o strumenti per entrare nei namespace come `nsenter`. Il modo corretto di documentare l’argomento, quindi, non è ripetere lo stesso attacco in ogni pagina, ma spiegare il contributo di ciascun livello al confine di sicurezza finale.

## <span class="translation-source-anchor" id="how-to-read-this-section"></span>Come leggere questa sezione

La sezione è organizzata dai concetti più generali a quelli più specifici.

Inizia con una panoramica del runtime e dell’ecosistema:

{{#ref}}
runtimes-and-engines.md
{{#endref}}

Esamina poi i piani di controllo e le superfici della supply chain che spesso determinano se un aggressore abbia davvero bisogno di evadere dal kernel:

{{#ref}}
runtime-api-and-daemon-exposure.md
{{#endref}}

{{#ref}}
authorization-plugins.md
{{#endref}}

{{#ref}}
image-security-and-secrets.md
{{#endref}}

{{#ref}}
assessment-and-hardening.md
{{#endref}}

Passa poi al modello di protezione:

{{#ref}}
protections/
{{#endref}}

Le pagine dedicate ai namespace illustrano singolarmente i meccanismi primitivi di isolamento del kernel:

{{#ref}}
protections/namespaces/
{{#endref}}

Le pagine su cgroups, capabilities, seccomp, AppArmor, SELinux, `no_new_privs`, percorsi mascherati e percorsi di sistema in sola lettura illustrano i meccanismi che di solito vengono sovrapposti ai namespace:

{{#ref}}
protections/cgroups.md
{{#endref}}

{{#ref}}
protections/capabilities.md
{{#endref}}

{{#ref}}
protections/seccomp.md
{{#endref}}

{{#ref}}
protections/apparmor.md
{{#endref}}

{{#ref}}
protections/selinux.md
{{#endref}}

{{#ref}}
protections/no-new-privileges.md
{{#endref}}

{{#ref}}
protections/masked-paths.md
{{#endref}}

{{#ref}}
protections/read-only-paths.md
{{#endref}}

{{#ref}}
distroless.md
{{#endref}}

{{#ref}}
privileged-containers.md
{{#endref}}

{{#ref}}
sensitive-host-mounts.md
{{#endref}}

## <span class="translation-source-anchor" id="a-good-first-enumeration-mindset"></span>Un buon approccio iniziale all’enumerazione

Quando si valuta un obiettivo containerizzato, è molto più utile porsi un piccolo insieme di domande tecniche precise che passare subito alle famose PoC di evasione. Per prima cosa, identifica lo **stack**: Docker, Podman, containerd, CRI-O, Incus/LXC, systemd-nspawn, Apptainer o qualcosa di più specializzato. Poi identifica il **runtime**: `runc`, `crun`, `runsc`, `kata-runtime` o un’altra implementazione compatibile con OCI. Dopodiché, verifica se l’ambiente è **rootful o rootless**, se i **namespace utente** sono attivi, se sono condivisi **namespace dell’host** , quali **capabilities** restano e se **seccomp** è abilitato, se una **policy MAC** è effettivamente in modalità enforcement, se sono presenti **mount o socket pericolosi** e se il processo può interagire con l’API del runtime dei container.

Queste risposte dicono molto di più sull’effettivo livello di sicurezza di quanto potrà mai fare il nome dell’immagine di base. In molte valutazioni, basta comprendere la configurazione finale del container per prevedere il probabile tipo di evasione prima ancora di leggere un solo file dell’applicazione.

## <span class="translation-source-anchor" id="coverage"></span>Copertura

Questa sezione riprende i vecchi contenuti incentrati su Docker, organizzandoli attorno ai container: esposizione del runtime e del daemon, plugin di autorizzazione, attendibilità delle immagini e segreti di build, mount sensibili dell’host, workload distroless, container privilegiati e protezioni del kernel normalmente applicate all’esecuzione dei container.

{{#include ../../../banners/hacktricks-training.md}}
