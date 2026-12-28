# <span class="translation-source-anchor" id="pid-namespace"></span>Namespace PID

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Panoramica

Il namespace PID controlla la numerazione dei processi e quali processi sono visibili. Ecco perché un container può avere un proprio PID 1 pur non essendo una macchina reale. All'interno del namespace, il carico di lavoro vede quello che sembra un albero dei processi locale. All'esterno del namespace, l'host continua a vedere i PID reali dell'host e l'intero insieme dei processi.<sup>[[3]](#references)</sup>

Dal punto di vista della sicurezza, il namespace PID è importante perché la visibilità dei processi è preziosa. Quando un carico di lavoro può vedere i processi dell'host, potrebbe riuscire a osservare i nomi dei servizi, gli argomenti della riga di comando, i segreti passati come argomenti dei processi, lo stato ricavabile dall'ambiente tramite `/proc` e i possibili obiettivi per l'ingresso in un namespace. Se può fare più che limitarsi a vedere quei processi, per esempio inviando segnali o usando ptrace nelle condizioni appropriate, il problema diventa molto più grave.

## <span class="translation-source-anchor" id="operation"></span>Operazione

Un nuovo namespace PID inizia con una propria numerazione interna dei processi. Il primo processo creato al suo interno diventa PID 1 dal punto di vista del namespace; ciò significa anche che ottiene una semantica speciale, simile a quella di init, per i processi figli orfani e la gestione dei segnali. Questo spiega molte peculiarità dei container relative ai processi init, alla raccolta dei processi zombie e al motivo per cui nei container si usano talvolta piccoli wrapper init.<sup>[[3]](#references)</sup>

I namespace PID formano una gerarchia. Un processo in un namespace antenato può indirizzare i discendenti usando il PID assegnato in quell'antenato, ma un discendente non può indirizzare i processi appartenenti solo a un antenato tramite normali chiamate di sistema basate sui PID, né entrare verso l'alto in un namespace PID antenato con `setns()`. Un procfs appartenente a un antenato e deliberatamente esposto al discendente può comunque rivelare la vista dei processi dell'antenato. Inoltre, entrare in un namespace PID con `setns()` cambia il namespace per i **figli futuri**, non per il chiamante; per questo gli strumenti eseguono un fork dopo l'ingresso. Un mount procfs conserva la vista PID del processo che lo ha montato; per questo creare un nuovo procfs dopo `unshare(CLONE_NEWPID)` è rilevante per la sicurezza, non è solo una questione estetica.<sup>[[3]](#references)</sup>

La lezione importante dal punto di vista della sicurezza è che un processo può sembrare isolato perché vede solo il proprio albero dei PID, ma tale isolamento può essere rimosso deliberatamente. Docker lo rende possibile tramite `--pid=host`, mentre Kubernetes lo fa tramite `hostPID: true`. Quando il container entra nel namespace PID dell'host, il carico di lavoro vede direttamente i processi dell'host e molti percorsi di attacco successivi diventano molto più plausibili.

## <span class="translation-source-anchor" id="lab"></span>Laboratorio

Per creare manualmente un namespace PID:

```bash
sudo unshare --pid --fork --mount-proc bash
ps -ef
echo $$
```

Ora la shell vede una vista privata dei processi. Il flag `--mount-proc` è importante perché monta un'istanza procfs che corrisponde al nuovo namespace PID, rendendo coerente l'elenco dei processi dall'interno.<sup>[[3]](#references)</sup>

Per confrontare il comportamento dei container:

```bash
docker run --rm debian:stable-slim ps -ef
docker run --rm --pid=host debian:stable-slim ps -ef | head
```

La differenza è immediata e facile da capire, ed è per questo che si tratta di un buon primo laboratorio per i lettori.

## <span class="translation-source-anchor" id="runtime-usage"></span>Uso dei runtime

I normali container in Docker, Podman, containerd e CRI-O hanno un proprio namespace PID. Normalmente, i container Kubernetes hanno viste PID separate; `shareProcessNamespace: true` crea deliberatamente una vista condivisa a livello di Pod.<sup>[[4]](#references)</sup> Al contrario, `hostPID: true` seleziona il namespace PID del nodo. Gli ambienti LXC/Incus si basano sulla stessa primitiva del kernel, anche se i casi d'uso dei container di sistema possono presentare alberi di processi più complessi e indurre a ricorrere a scorciatoie di debug.

La stessa regola vale ovunque: se il runtime ha scelto di non isolare il namespace PID, si tratta di una riduzione deliberata del perimetro di isolamento del container.

## <span class="translation-source-anchor" id="misconfigurations"></span>Configurazioni errate

La configurazione errata più comune è la condivisione del PID dell'host. Spesso i team la giustificano con esigenze di debug, monitoraggio o gestione dei servizi, ma va sempre considerata un'eccezione significativa sul piano della sicurezza. Anche se il container non dispone di un'immediata capacità di scrittura sui processi dell'host, la sola visibilità può rivelare molte informazioni sul sistema. Una volta aggiunte capacità come `CAP_SYS_PTRACE` o un accesso utile a procfs, il rischio aumenta notevolmente.

Un altro errore consiste nel presumere che, poiché per impostazione predefinita il workload non può terminare i processi dell'host né usare ptrace su di essi, la condivisione del PID dell'host sia innocua. Questa conclusione ignora il valore dell'enumerazione, la disponibilità di destinazioni a cui accedere tramite namespace e il modo in cui la visibilità dei PID si combina con altri controlli indeboliti.

### <span class="translation-source-anchor" id="kubernetes-pod-wide-process-sharing"></span>Condivisione dei processi a livello di Pod in Kubernetes

`shareProcessNamespace: true` è diverso da `hostPID`: espone i processi degli **altri container nello stesso Pod**, non i processi del nodo. Un sidecar compromesso o un container di debug può quindi enumerare le righe di comando e i dati d'ambiente dei container fratelli, nel rispetto dei controlli di accesso di procfs, inviare segnali quando le credenziali lo consentono e attraversare il filesystem di un container fratello tramite `/proc/<pid>/root`. Kubernetes avverte esplicitamente che, in tal caso, i segreti presenti nelle righe di comando o nell'ambiente e i filesystem dei container sono protetti soltanto dalle autorizzazioni Unix applicabili.<sup>[[4]](#references)</sup>

Verifica utile lato cluster:

```bash
kubectl get pods -A -o json | jq -r '
  .items[] |
  select(.spec.hostPID == true or .spec.shareProcessNamespace == true) |
  [.metadata.namespace,.metadata.name,
   (.spec.hostPID // false),(.spec.shareProcessNamespace // false)] | @tsv'
```

Da un container compromesso in un namespace PID condiviso a livello di Pod, verifica innanzitutto l'accesso effettivo invece di presumere che la visibilità implichi la leggibilità:<sup>[[4]](#references)</sup>

```bash
victim=$(ps -eo pid,args | awk '/[n]ginx|[j]ava|[p]ython/{print $1; exit}')
[ -n "$victim" ] || { echo "No candidate process found"; exit 1; }
tr '\0' ' ' < "/proc/$victim/cmdline" 2>/dev/null; echo
tr '\0' '\n' < "/proc/$victim/environ" 2>/dev/null | sed -n '1,20p'
find "/proc/$victim/root/run/secrets" -maxdepth 2 -type f -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="targeted-ephemeral-containers-in-an-existing-kubernetes-pod"></span>Container effimeri mirati in un Pod Kubernetes esistente

Un'identità Kubernetes autorizzata a modificare `pods/ephemeralcontainers` può aggiungere un debugger a un Pod in esecuzione anche quando `shareProcessNamespace` non è impostato. Con `--target`, il debugger entra nel namespace dei processi del container indicato, se il runtime supporta la selezione del namespace. In questo modo si ottiene la vista dei processi di quel container, non del namespace PID host del nodo.<sup>[[5]](#references)</sup>

L'API usa una sotto-risorsa separata: verifica i relativi diritti di `patch`/`update` anziché presumere che siano sufficienti i normali permessi di scrittura sul Pod.<sup>[[6]](#references)</sup>

Per un Pod e un container all'interno di un namespace autorizzato, verifica la vista mirata:<sup>[[5]](#references)[[6]](#references)</sup>

```bash
ns=default; pod=myapp; container=app
kubectl auth can-i get pods -n "$ns"
kubectl auth can-i patch pods/ephemeralcontainers -n "$ns"
kubectl auth can-i update pods/ephemeralcontainers -n "$ns"
kubectl auth can-i create pods/attach -n "$ns"
kubectl -n "$ns" debug -it "pod/$pod" --image=busybox:1.36 --target="$container" -- sh
# In the debug shell: verify the target processes are actually visible.
ps -ef
```

Se il runtime non implementa il targeting, il debugger potrebbe non avviarsi o rimanere in un namespace PID isolato.<sup>[[5]](#references)</sup> Se il targeting funziona, usa i controlli nella sezione [Condivisione dei processi a livello di Pod in Kubernetes](#kubernetes-pod-wide-process-sharing) per verificare l'accesso a `/proc/<pid>`. La visibilità non autorizza a leggere i segreti del processo bersaglio né a inviargli segnali: Le credenziali Unix e i controlli di accesso a procfs continuano ad applicarsi.<sup>[[4]](#references)[[8]](#references)</sup> Anche gli standard Pod Security limitano le impostazioni privilegiate dei container effimeri.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="abuse"></span>Sfruttare

Se lo spazio dei nomi PID dell'host è condiviso, un aggressore può esaminare i processi dell'host, raccogliere gli argomenti dei processi, individuare servizi interessanti e trovare PID candidati per `nsenter`, oppure combinare la visibilità dei processi con privilegi relativi a ptrace per interferire con i carichi di lavoro dell'host o di quelli adiacenti. In alcuni casi, basta vedere il processo persistente giusto per modificare il resto del piano di attacco.

Il primo passo pratico è sempre verificare che i processi dell'host siano davvero visibili:

```bash
readlink /proc/self/ns/pid
ps -ef | head -n 50
ls /proc | grep '^[0-9]' | head -n 20
```

Quando i PID dell'host sono visibili, gli argomenti dei processi e i target per l'ingresso negli spazi dei nomi diventano spesso la fonte di informazioni più utile:

```bash
for p in 1 $(pgrep -n systemd 2>/dev/null) $(pgrep -n dockerd 2>/dev/null); do
  echo "PID=$p"
  tr '\0' ' ' < /proc/$p/cmdline 2>/dev/null; echo
done
```

Se `nsenter` è disponibile e si dispone di privilegi sufficienti, verificare se un processo visibile dell'host può essere usato come ponte verso i suoi spazi dei nomi:

```bash
which nsenter
nsenter -t 1 -m -u -n -i -p sh 2>/dev/null || echo "nsenter blocked"
```

Anche quando l'accesso è bloccato, la condivisione dei PID dell'host è già utile perché rivela la disposizione dei servizi, i componenti del runtime e i processi privilegiati candidati da prendere di mira. La sola visibilità dei PID **non** concede il permesso di inviare segnali, tracciare, leggere voci `/proc/<pid>` sensibili o entrare negli altri spazi dei nomi del processo bersaglio; contano ancora le credenziali, la possibilità di eseguire il dump, le capability nello spazio dei nomi utente proprietario dello spazio dei nomi bersaglio, e le policy Yama/LSM e seccomp.<sup>[[3]](#references)</sup> Vedi [CAP_SYS_PTRACE](../../../../interesting-files-permissions/linux-capabilities.md#cap_sys_ptrace) per esempi di iniezione nei processi.

La visibilità dei PID dell'host rende inoltre più plausibile l'abuso dei descrittori di file. Se un processo privilegiato dell'host o un carico di lavoro adiacente ha aperto un file o un socket sensibile, l'aggressore potrebbe riuscire a esaminare `/proc/<pid>/fd/` e ad accedere all'oggetto sottostante, a seconda dei controlli in stile ptrace, della proprietà, delle opzioni di mount di procfs, del tipo di oggetto e del modello di servizio del processo bersaglio. Vedere un collegamento simbolico FD non significa che sia possibile aprirlo; inoltre, un socket non può essere duplicato semplicemente aprendo il suo collegamento simbolico `/proc/<pid>/fd/N`. Per la distinta primitiva `pidfd_getfd()` e i relativi controlli di autorizzazione, vedi [Furto di FD tramite pidfd nella race di uscita di ptrace di Linux](../../../../main-system-information/kernel-lpe-cves/linux-ptrace-exit-race-pidfd_getfd-fd-theft.md).<sup>[[3]](#references)</sup>

```bash
for fd_dir in /proc/[0-9]*/fd; do
  ls -l "$fd_dir" 2>/dev/null | sed "s|^|$fd_dir -> |"
done
grep " /proc " /proc/mounts
```

Questi comandi sono utili perché permettono di verificare se `hidepid=1` o `hidepid=2` riduce la visibilità tra processi e se sono visibili descrittori palesemente interessanti, come file segreti aperti, log o socket Unix.

### <span class="translation-source-anchor" id="full-example-host-pid--nsenter"></span>Esempio completo: PID dell'host + `nsenter`

La condivisione dei PID dell'host può consentire di evadere dall'host quando il processo dispone delle capability necessarie per entrare negli spazi dei nomi dell'host e adottare la root del processo host. Per quest'ultimo passaggio è necessario `nsenter --root` (`-r`): il solo cambio dello spazio dei nomi di mount non modifica la directory root del chiamante.<sup>[[9]](#references)</sup> L'accesso a `/proc/1/root` è soggetto a un controllo di lettura ptrace, mentre per cambiare la root è necessario `CAP_SYS_CHROOT` nello spazio dei nomi utente del chiamante.<sup>[[8]](#references)[[10]](#references)</sup>

```bash
ps -ef | head -n 50
capsh --print | grep -E 'cap_sys_admin|cap_sys_chroot'
nsenter -t 1 -m -u -n -i -p -r -W / -- /bin/sh
```

Se il comando riesce, la nuova shell usa gli spazi dei nomi mount, UTS, network, IPC e PID dell'host e il filesystem root del PID 1. Verifica l'identità effettiva e i permessi di accesso, invece di supporre che la sola visibilità dei PID abbia concesso privilegi sull'host.<sup>[[9]](#references)</sup>

Anche se `nsenter` non è disponibile, si può ottenere lo stesso risultato tramite il binario dell'host, se il filesystem dell'host è montato:

```bash
/host/usr/bin/nsenter -t 1 -m -u -n -i -p -r -W / -- /bin/sh 2>/dev/null
```

### <span class="translation-source-anchor" id="recent-runtime-notes"></span>Note recenti sul runtime

Alcuni attacchi che coinvolgono i namespace PID non sono le tradizionali configurazioni errate `hostPID: true`, ma bug nell’implementazione del runtime relativi all’applicazione delle protezioni di procfs durante la configurazione del container.

#### <span class="translation-source-anchor" id="maskedpaths-race-to-host-procfs"></span>Race di `maskedPaths` verso il procfs dell’host

Nelle versioni vulnerabili di `runc`, gli aggressori in grado di controllare l’immagine del container o il workload di `runc exec` potevano sfruttare una race nella fase di mascheramento sostituendo il `/dev/null` del container con un collegamento simbolico a un percorso sensibile di procfs, come `/proc/sys/kernel/core_pattern`. Se la race riusciva, il bind mount del percorso mascherato poteva finire sulla destinazione sbagliata ed esporre al nuovo container parametri di procfs globali per l’host.<sup>[[1]](#references)</sup>

Comando utile per la verifica:

```bash
jq '.linux.maskedPaths' config.json 2>/dev/null
```

Questo è importante perché l’impatto finale potrebbe essere lo stesso di un’esposizione diretta di procfs: `core_pattern` o `sysrq-trigger` scrivibili, seguiti dall’esecuzione di codice sull’host o da un denial of service. Le pagine dedicate ai [percorsi mascherati](../masked-paths.md) e ai [mount sensibili dell’host](../../sensitive-host-mounts.md) trattano la superficie di attacco generale di procfs, senza ripeterla qui.

#### <span class="translation-source-anchor" id="namespace-injection-with-insject"></span>Iniezione di namespace con `insject`

Gli strumenti per l’iniezione nei namespace, come `insject`, dimostrano che interagire con un namespace PID non richiede sempre di entrarvi prima della creazione del processo. Un processo ausiliario può collegarsi in seguito, usare `setns()` ed eseguire codice mantenendo la visibilità nello spazio dei PID di destinazione:<sup>[[2]](#references)</sup>

```bash
sudo insject -S -p $(pidof containerd-shim) -- bash -lc 'readlink /proc/self/ns/pid && ps -ef'
```

Questo tipo di tecnica è importante soprattutto per il debugging avanzato, gli strumenti offensivi e i flussi di lavoro post-exploitation in cui è necessario entrare nel contesto del namespace dopo che il runtime ha già inizializzato il workload.

### <span class="translation-source-anchor" id="related-fd-abuse-patterns"></span>Schemi correlati di abuso dei descrittori di file

Vale la pena evidenziare esplicitamente due schemi quando i PID dell’host sono visibili. Primo: un processo privilegiato può mantenere aperto un descrittore di file sensibile attraverso `execve()` se non è stato contrassegnato con `O_CLOEXEC`. Secondo: i servizi possono passare descrittori di file tramite socket Unix usando `SCM_RIGHTS`. In entrambi i casi, l’elemento interessante non è più il percorso, ma il riferimento già aperto che un processo con privilegi inferiori può ereditare o ricevere.

Questo è rilevante nei container perché il riferimento può puntare a `docker.sock`, un log privilegiato, un file segreto dell’host o un altro oggetto di grande valore, anche quando il percorso non è direttamente accessibile dal filesystem del container.

## <span class="translation-source-anchor" id="checks"></span>Verifiche

Lo scopo di questi comandi è determinare se il processo dispone di una vista privata dei PID oppure se può già enumerare un insieme di processi molto più ampio.

```bash
readlink /proc/self/ns/{pid,pid_for_children,user,mnt}
grep -E '^(Name|Pid|PPid|NSpid|Uid|Gid|TracerPid):' /proc/self/status
ps -ef | head
findmnt -no TARGET,FSTYPE,OPTIONS /proc
cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null
capsh --print 2>/dev/null | grep -E 'Current:|Bounding'
```

Aspetti interessanti:<sup>[[3]](#references)</sup>

- Se l’elenco dei processi include servizi dell’host evidenti, è probabile che la condivisione dei PID dell’host sia già attiva.
- Vedere solo un albero ridotto e locale al container è la situazione normale; vedere `systemd`, `dockerd` o daemon non correlati non lo è.
- `NSpid` può mostrare la mappatura dei PID tra namespace annidati. Il valore più a sinistra è relativo al namespace PID associato al mount di procfs; seguono i valori dei namespace annidati in successione.
- `readlink /proc/self/ns/pid` da solo non può dimostrare `hostPID`: anche un container isolato ha un inode valido per il namespace PID. Confrontalo con l’elenco dei processi, il mount di procfs, la configurazione del runtime e, quando disponibile, un inode del namespace sul lato host.
- Quando i PID dell’host sono visibili, anche le informazioni sui processi di sola lettura diventano utili per la ricognizione.

Se scopri che un container condivide i PID dell’host, non considerarlo una differenza puramente estetica. Cambia in modo significativo ciò che il workload può osservare e potenzialmente influenzare.





## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Avviso di sicurezza di runc: evasione dal container tramite abuso di «masked path» dovuto a condizioni di competizione nei mount (CVE-2025-31133)](https://github.com/opencontainers/runc/security/advisories/GHSA-9493-h29p-rfm2)
- [2] [Rilascio dello strumento – insject: un iniettore di namespace Linux](https://www.nccgroup.com/research-blog/tool-release-insject-a-linux-namespace-injector/)
- [3] [Manuale Linux, edizione 6.19](https://www.kernel.org/pub/linux/docs/man-pages/book/man-pages-6.19.pdf)
- [4] [Condividere il namespace dei processi tra container in un pod](https://kubernetes.io/docs/tasks/configure-pod-container/share-process-namespace/)
- [5] [Debug dei pod in esecuzione](https://kubernetes.io/docs/tasks/debug/debug-application/debug-running-pod/)
- [6] [KEP sui container effimeri](https://www.kubernetes.dev/resources/keps/277/)
- [7] [Standard di sicurezza dei pod](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
- [8] [proc_pid_root(5)](https://man7.org/linux/man-pages/man5/proc_pid_root.5.html)
- [9] [nsenter(1)](https://man7.org/linux/man-pages/man1/nsenter.1.html)
- [10] [chroot(2)](https://man7.org/linux/man-pages/man2/chroot.2.html)
{{#include ../../../../../banners/hacktricks-training.md}}
