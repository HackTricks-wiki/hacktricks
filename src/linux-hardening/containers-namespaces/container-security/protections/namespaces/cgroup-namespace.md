# <span class="translation-source-anchor" id="cgroup-namespace"></span>Namespace cgroup

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Panoramica

Il namespace cgroup non sostituisce i cgroup e non applica di per sé limiti alle risorse. Modifica invece **il modo in cui appare la gerarchia dei cgroup** al processo. In altre parole, virtualizza le informazioni visibili sui percorsi dei cgroup, così che il carico di lavoro veda una vista circoscritta al container anziché l'intera gerarchia dell'host.

Si tratta soprattutto di una funzionalità di visibilità e riduzione delle informazioni. Contribuisce a far apparire l'ambiente autonomo e rivela meno dettagli sulla struttura dei cgroup dell'host. Può sembrare un aspetto di poco conto, ma è comunque importante: la visibilità non necessaria della struttura dell'host può agevolare la ricognizione e semplificare catene di exploit dipendenti dall'ambiente.

## <span class="translation-source-anchor" id="operation"></span>Operazione

Senza un namespace cgroup privato, un processo può vedere percorsi cgroup relativi all'host, che espongono una porzione della gerarchia della macchina più ampia del necessario. Con un namespace cgroup privato, `/proc/self/cgroup` e le osservazioni correlate risultano più circoscritti alla vista del container. È particolarmente utile nei moderni stack di runtime che vogliono offrire al carico di lavoro un ambiente più pulito e che riveli meno informazioni sull'host.

La virtualizzazione interessa anche `/proc/<pid>/mountinfo`, non solo `/proc/<pid>/cgroup`. Quando leggi un altro processo da una prospettiva di namespace cgroup diversa, i percorsi esterni alla radice del tuo namespace vengono mostrati con componenti `../` iniziali: un indizio utile del fatto che stai osservando un livello superiore al tuo sottoalbero delegato. Un'importante precisazione per i laboratori e le attività successive alla compromissione: un namespace cgroup appena creato spesso richiede un **remount di cgroupfs dall'interno del namespace** prima che `mountinfo` rifletta correttamente la nuova radice. Altrimenti potresti vedere ancora una radice di mount come `/..`, il che significa che il mount ereditato continua a esporre una vista con radice in un antenato, anche se il namespace stesso è già cambiato.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lab"></span>Laboratorio

Puoi esaminare un namespace cgroup con:

```bash
sudo unshare --cgroup --mount --fork bash
cat /proc/self/cgroup
cat /proc/self/mountinfo | grep cgroup
ls -l /proc/self/ns/cgroup
```

Se vuoi che `mountinfo` mostri più chiaramente la nuova radice del namespace cgroup, rimonta il filesystem cgroup dall'interno del nuovo namespace e confronta di nuovo:

```bash
mount --make-rslave /
umount /sys/fs/cgroup 2>/dev/null
mount -t cgroup2 none /sys/fs/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

E confronta il comportamento del runtime con:

```bash
docker run --rm debian:stable-slim cat /proc/self/cgroup
docker run --rm --cgroupns=host debian:stable-slim cat /proc/self/cgroup
```

La modifica riguarda soprattutto ciò che il processo può vedere, non l'esistenza o meno dell'applicazione delle regole dei cgroup.

## <span class="translation-source-anchor" id="security-impact"></span>Impatto sulla sicurezza

Il namespace cgroup va inteso soprattutto come un **livello di rafforzamento della riservatezza**. Da solo non impedirà un'evasione dal container se questo dispone di mount cgroup scrivibili, capacità estese o un ambiente cgroup v1 pericoloso. Tuttavia, se il namespace cgroup dell'host è condiviso, il processo apprende di più sull'organizzazione del sistema e può riuscire più facilmente a mettere in relazione i percorsi cgroup relativi all'host con altre osservazioni.

Con **cgroup v2**, il namespace assume un'importanza leggermente maggiore, perché le regole di delega sono più rigide. Se la gerarchia è montata con `nsdelegate`, il kernel tratta gli spazi dei nomi cgroup come confini di delega: i file di controllo degli antenati dovrebbero rimanere fuori dalla portata del delegato, e le scritture nella radice dello spazio dei nomi sono limitate ai file sicuri per la delega, come `cgroup.procs`, `cgroup.threads` e `cgroup.subtree_control`.<sup>[[2]](#references)</sup> Questo non trasforma di per sé lo spazio dei nomi in uno strumento di evasione, ma cambia ciò che un carico di lavoro compromesso può ispezionare e dove può creare in sicurezza sottogruppi cgroup.

Quindi, sebbene questo spazio dei nomi non sia solitamente protagonista nei resoconti sulle evasioni dai container, contribuisce comunque all'obiettivo più ampio di ridurre al minimo la fuga di informazioni dall'host e limitare la delega cgroup.

## <span class="translation-source-anchor" id="abuse"></span>Abuso

Il vantaggio immediato per un uso improprio consiste soprattutto nella ricognizione. Se lo spazio dei nomi cgroup dell'host è condiviso, confronta i percorsi visibili e cerca dettagli della gerarchia che rivelino informazioni sull'host:

```bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
cat /proc/1/cgroup 2>/dev/null
cat /proc/self/mountinfo | grep cgroup
```

Se sono esposti anche percorsi cgroup scrivibili, combina questa visibilità con una ricerca delle pericolose interfacce legacy:

```bash
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null -exec ls -l {} \;
find /sys/fs/cgroup -maxdepth 3 -writable 2>/dev/null | head -n 50
```

Lo spazio dei nomi raramente consente un'evasione immediata, ma spesso rende più semplice mappare l'ambiente prima di testare primitive di abuso basate sui cgroup.

Anche un rapido controllo della situazione effettiva del runtime aiuta a stabilire le priorità del percorso di attacco. Docker espone `--cgroupns=host|private`, mentre Podman supporta `host`, `private`, `container:<id>` e `ns:<path>`. In particolare, per Podman l'impostazione predefinita è in genere **`host` con cgroup v1** e **`private` con cgroup v2**; quindi, identificare semplicemente la versione dei cgroup indica già quale configurazione dello spazio dei nomi è più probabile, prima ancora di esaminare l'intera configurazione OCI.

### <span class="translation-source-anchor" id="modern-v2-recon-is-this-a-delegated-subtree"></span>Ricognizione moderna su v2: si tratta di un sottoalbero delegato?

Sugli host moderni, la domanda interessante spesso non riguarda `release_agent`, ma se il processo corrente si trovi all'interno di un sottoalbero **cgroup v2** delegato, con sufficiente visibilità o accesso in scrittura per creare gruppi annidati:

```bash
stat -fc %T /sys/fs/cgroup
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
cat /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null
cat /sys/fs/cgroup/cgroup.events 2>/dev/null
```

Interpretazione utile:

- `cgroup2fs` indica che ti trovi nella gerarchia unificata v2; quindi, le catene classiche `release_agent` riservate a v1 non dovrebbero essere la tua prima ipotesi.
- `cgroup.controllers` mostra quali controller sono disponibili dal genitore e, di conseguenza, a quali controller il sottoalbero corrente potrebbe potenzialmente estendersi nei gruppi figli.
- `cgroup.subtree_control` mostra quali controller sono effettivamente abilitati per i discendenti.
- `cgroup.events` espone `populated=0/1`, utile per verificare se un sottoalbero è diventato vuoto, ma **non** è una primitiva per eseguire codice sull'host come `release_agent` in v1.

Se disponi già di privilegi sufficienti per ispezionare direttamente lo spazio dei nomi di un altro processo, confronta le visualizzazioni con:

```bash
nsenter -t <pid> -C -- bash
readlink /proc/self/ns/cgroup
cat /proc/self/cgroup
```

### <span class="translation-source-anchor" id="inherited-cgroup-v2-migration-descriptors"></span>Descrittori di migrazione cgroup v2 ereditati

Un **descrittore di file `cgroup.procs` scrivibile, aperto da un processo con privilegi maggiori** può conservare la propria autorità di migrazione anche dopo una modifica delle credenziali; la creazione di uno spazio dei nomi cgroup privato non revoca quel descrittore. Verifica questo caso quando un amministratore entra in uno spazio dei nomi controllato da un aggressore con `nsenter --join-cgroup` e vi esegue un programma: a differenza di `nsenter -C`, `--join-cgroup` sposta anche il nuovo processo nel cgroup di destinazione. Nelle versioni non corrette di util-linux, quel descrittore aperto con privilegi elevati può rimanere disponibile anche dopo la riduzione dei privilegi e l'esecuzione del programma di destinazione. Il kernel verifica la migrazione usando le credenziali di chi ha aperto il descrittore, memorizzate insieme a esso, e non semplicemente l'UID attuale di chi scrive.<sup>[[3]](#references)[[4]](#references)</sup>

Dal programma eseguito, cerca prima un descrittore ereditato, quindi prova con un **PID sacrificabile visibile nello spazio dei nomi PID del processo scrivente**. Scrivi nel descrittore esistente; riaprire `/proc/self/fd/N` o il percorso cgroup userebbe le credenziali correnti e potrebbe non riuscire anche se il descrittore ereditato funziona.<sup>[[3]](#references)</sup>

```bash
for fd in /proc/$$/fd/*; do
  case "$(readlink "$fd" 2>/dev/null)" in
    */cgroup.procs) printf '%s -> %s\n' "${fd##*/}" "$(readlink "$fd")" ;;
  esac
done
# Set FD to an inherited writable cgroup.procs descriptor and PID to a test process.
python3 -c 'import os,sys; os.write(int(sys.argv[1]), (sys.argv[2]+"\n").encode())' "$FD" "$PID"
```

Se la destinazione è al di fuori dello spazio dei nomi PID corrente, un processo lato host deve ricevere il descrittore (ad esempio tramite `SCM_RIGHTS`) e fornire un PID visibile dall'host. Una migrazione riuscita può assoggettare un processo host ai controlli delle risorse o del congelamento del cgroup di destinazione; **non** equivale all'esecuzione di codice sull'host né a un'escalation autonoma dei privilegi. È necessario che un operatore privilegiato invochi un helper che esponga il descrittore.<sup>[[3]](#references)</sup>

Con `nsdelegate`, cgroup v2 rifiuta la migrazione oltre il confine dello spazio dei nomi cgroup dall'interno di tale spazio; per ottenere l'effetto dimostrato oltre il confine è necessario un relay lato host.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="full-example-shared-cgroup-namespace--writable-cgroup-v1"></span>Esempio completo: spazio dei nomi cgroup condiviso + cgroup v1 scrivibile

Lo spazio dei nomi cgroup da solo di solito non basta per evadere. L'escalation pratica si verifica quando i percorsi cgroup che rivelano informazioni sull'host sono combinati con interfacce cgroup v1 scrivibili:

```bash
cat /proc/self/cgroup
find /sys/fs/cgroup -maxdepth 3 -name release_agent 2>/dev/null
find /sys/fs/cgroup -maxdepth 3 -name notify_on_release 2>/dev/null | head
```

Se quei file sono accessibili e scrivibili, passa subito al flusso completo di sfruttamento di `release_agent` descritto in [cgroups.md](../cgroups.md). L'impatto è l'esecuzione di codice sull'host dall'interno del container.

Senza interfacce cgroup scrivibili, l'impatto è di solito limitato alla ricognizione.

## <span class="translation-source-anchor" id="checks"></span>Controlli

Lo scopo di questi comandi è verificare se il processo dispone di una vista privata dello spazio dei nomi cgroup o se sta raccogliendo più informazioni sulla gerarchia dell'host di quante gliene servano davvero.

```bash
readlink /proc/self/ns/cgroup       # Namespace identifier for cgroup view
cat /proc/self/cgroup               # Visible cgroup paths from inside the workload
cat /proc/self/mountinfo | grep cgroup
stat -fc %T /sys/fs/cgroup          # cgroup2fs -> v2 unified hierarchy
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null
mount | grep cgroup
```

Cosa è interessante in questo caso:

- Se l'identificatore dello spazio dei nomi corrisponde a quello di un processo host che ti interessa, lo spazio dei nomi cgroup potrebbe essere condiviso.
- I percorsi che rivelano informazioni sull'host in `/proc/self/cgroup` o le voci con radice in un antenato in `mountinfo` sono utili per la ricognizione anche quando non sono direttamente sfruttabili.
- Se è in uso `cgroup2fs`, concentrati sulla delega, sui controller visibili e sui sottoalberi scrivibili, invece di presumere che esistano ancora le vecchie primitive v1.
- Se anche i mount cgroup sono scrivibili, la questione della visibilità diventa molto più importante.

Lo spazio dei nomi cgroup dovrebbe essere considerato un livello di rafforzamento della protezione della visibilità, non un meccanismo primario di prevenzione delle evasioni. Esporre inutilmente la struttura cgroup dell'host fornisce all'attaccante informazioni utili per la ricognizione.



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [cgroup_namespaces(7) — pagina del manuale Linux](https://man7.org/linux/man-pages/man7/cgroup_namespaces.7.html)
- [2] [Control Group v2 — documentazione del kernel Linux](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [3] [nsenter --join-cgroup espone l'autorità di migrazione del cgroup root](https://github.com/util-linux/util-linux/security/advisories/GHSA-55fx-f4gg-cfhj)
- [4] [nsenter: chiudi il descrittore di cgroup.procs dopo l'unione per prevenire la fuga di autorità](https://github.com/util-linux/util-linux/commit/286dd3ff41526b582ef48830de239dffbaa61f90)
{{#include ../../../../../banners/hacktricks-training.md}}
