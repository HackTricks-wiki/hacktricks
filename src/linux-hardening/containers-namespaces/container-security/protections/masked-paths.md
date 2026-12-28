# <span class="translation-source-anchor" id="masked-paths"></span>Percorsi mascherati

{{#include ../../../../banners/hacktricks-training.md}}

I percorsi mascherati sono protezioni applicate a runtime che nascondono al container posizioni del filesystem particolarmente sensibili e accessibili al kernel, montandovi sopra altri filesystem tramite bind mount o rendendole altrimenti inaccessibili. La specifica OCI Runtime definisce `maskedPaths` come percorsi assoluti che non devono essere leggibili all'interno del container. <sup>[[1]](#references)</sup>

Questo è importante perché molte tecniche di evasione dal container e di attacco all'host iniziano leggendo o scrivendo file speciali in `/proc` o `/sys`. Se queste posizioni sono mascherate, l'aggressore perde l'accesso diretto a una parte utile della superficie di controllo del kernel, anche dopo aver ottenuto l'esecuzione di codice all'interno del container.

## <span class="translation-source-anchor" id="operation"></span>Operazione

I runtime mascherano comunemente percorsi selezionati, ad esempio:

- `/proc/kcore`
- `/proc/keys`
- `/proc/latency_stats`
- `/proc/timer_list`
- `/proc/sched_debug`
- `/sys/firmware`

L'elenco esatto dipende dal runtime e dalla configurazione dell'host. La proprietà importante è che il percorso diventa inaccessibile o viene sostituito dal punto di vista del container, anche se continua a esistere sull'host.

## <span class="translation-source-anchor" id="lab"></span>Laboratorio

Esamina la configurazione dei percorsi mascherati esposta da Docker:

```bash
docker inspect <container> | jq '.[0].HostConfig.MaskedPaths'
```

Esamina il comportamento effettivo dei mount all'interno del workload:

```bash
mount | grep -E '/proc|/sys'
ls -ld /proc/kcore /proc/keys /sys/firmware 2>/dev/null
```

Un percorso elencato non è necessariamente leggibile: runc può mascherare un file con un bind mount di `/dev/null` e una directory con un tmpfs vuoto in sola lettura. Controlla il punto di mount esatto, non soltanto se `ls` ha esito positivo. <sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-impact"></span>Impatto sulla sicurezza

La mascheratura non costituisce il principale confine di isolamento, ma rimuove diversi obiettivi di alto valore dopo una compromissione. Senza mascheratura, un container compromesso potrebbe riuscire a esaminare lo stato del kernel, leggere informazioni sensibili sui processi o sulle chiavi, oppure interagire con oggetti procfs/sysfs che non avrebbero mai dovuto essere visibili all'applicazione.

## <span class="translation-source-anchor" id="misconfigurations"></span>Configurazioni errate

L'errore principale consiste nello smascherare ampie categorie di percorsi per comodità o per eseguire il debug. In Podman questo può presentarsi come `--security-opt unmask=ALL` o come smascheratura mirata. <sup>[[2]](#references)</sup> In Kubernetes, l'esposizione eccessivamente ampia di proc può avvenire tramite `procMount: Unmasked`; per questa impostazione, Kubernetes attuale richiede `spec.hostUsers: false` (uno spazio dei nomi utente), mentre le versioni dalla 1.12 alla 1.29 non applicavano questo requisito. <sup>[[3]](#references)</sup> Un altro problema grave consiste nell'esporre `/proc` o `/sys` dell'host tramite un bind mount, eludendo del tutto il principio di una vista ridotta del container.

## <span class="translation-source-anchor" id="abuse"></span>Sfruttare

Se la mascheratura è debole o assente, inizia individuando i percorsi procfs/sysfs sensibili direttamente raggiungibili:

```bash
for p in /proc/kcore /proc/keys /proc/timer_list /sys/firmware; do
  printf "%s: " "$p"
  findmnt -M "$p" -n -o TARGET,SOURCE,FSTYPE,OPTIONS
done
mount | grep -E '/proc|/sys'  # Review the wider procfs/sysfs layout
```

Se un percorso che dovrebbe essere mascherato è accessibile, esaminalo attentamente:

```bash
head -n 20 /proc/timer_list 2>/dev/null   # Scheduler / timer internals, useful for host fingerprinting and confirming kernel data exposure
head /proc/keys 2>/dev/null             # View-permitted key metadata, not key payloads
ls -la /sys/firmware 2>/dev/null          # Firmware / boot environment metadata; useful for host fingerprinting and low-level platform recon
zcat /proc/config.gz 2>/dev/null | head   # Kernel build configuration; useful to confirm enabled subsystems and exploit preconditions
head -n 50 /proc/sched_debug 2>/dev/null  # Scheduler and process metadata; may reveal host tasks and cgroup relationships
```

Cosa possono rivelare questi comandi:

- `/proc/timer_list` può esporre dati sui timer e sullo scheduler dell'host. Si tratta perlopiù di uno strumento di ricognizione, ma conferma che il container può leggere informazioni relative al kernel normalmente nascoste.
- `/proc/keys` elenca solo i metadati delle chiavi per cui il lettore dispone del permesso **view** , in base ai controlli LSM. Può rivelare i tipi e le descrizioni delle chiavi, ma non ne scarica i payload. <sup>[[6]](#references)</sup>
- `/sys/firmware` aiuta a identificare la modalità di avvio, le interfacce del firmware e i dettagli della piattaforma, utili per l’impronta digitale dell’host e per capire se il carico di lavoro vede lo stato a livello di host.
- `/proc/config.gz` può rivelare la configurazione del kernel in esecuzione, utile per verificare i prerequisiti di exploit pubblici per il kernel o per capire perché una funzionalità specifica sia accessibile.
- `/proc/sched_debug` espone lo stato dello scheduler e spesso smentisce l’aspettativa intuitiva che lo spazio dei nomi PID nasconda completamente le informazioni sui processi non correlati.

Tra i risultati interessanti figurano letture dirette di questi file, prove che i dati appartengono all’host e non a una vista limitata del container, oppure l’accesso ad altre posizioni di procfs/sysfs che di norma vengono mascherate.

### <span class="translation-source-anchor" id="mask-source-race-during-container-startup"></span>Race sulla sorgente del mascheramento durante l’avvio del container

Nelle implementazioni vulnerabili di runc, il mascheramento dei file dipende dall’inode di `/dev/null` del container. Un aggressore in grado di predisporre container simultanei con mount condivisi, inclusi passaggi paralleli di BuildKit, può sfruttare una race durante l’avvio e rimuovere `/dev/null` prima che runc lo monti in bind sopra i file di procfs da mascherare. Il runtime tratta quindi la **sorgente** mancante come se fosse assente una destinazione di mascheramento e salta silenziosamente tali mascheramenti dei file. L’errore dipende da una race durante la configurazione del runtime; rimuovere `/dev/null` dopo l’avvio non annulla un mascheramento già applicato. <sup>[[4]](#references)</sup>

Dopo un test controllato, confronta l’elenco dei mascheramenti richiesti con i mountpoint esatti all’interno del nuovo container. <sup>[[4]](#references)</sup> `findmnt -M` verifica il mountpoint indicato, senza ripiegare su un mount padre; se `findmnt` non è disponibile, esamina `/proc/self/mountinfo`. <sup>[[5]](#references)</sup> Un comando `ls` riuscito o un `cat` vuoto non dimostrano che il mascheramento sia assente. <sup>[[4]](#references)</sup>

Usa i [controlli seguenti](#checks) per confrontare i mascheramenti richiesti con i mount esatti nel nuovo container.

Un mascheramento di file omesso può esporre dati di procfs se i normali permessi e le policy LSM lo consentono. Questo **non** rende di per sé scrivibile `/proc/sys`: si tratta di un controllo separato sui [percorsi in sola lettura](read-only-paths.md). La distinta sostituzione del link simbolico `/dev/null`, che può reindirizzare un mount bind verso una destinazione procfs scrivibile, è trattata nella [race del runtime nello spazio dei nomi PID](namespaces/pid-namespace.md#maskedpaths-race-to-host-procfs). <sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="checks"></span>Verifiche

Lo scopo di questi controlli è determinare quali percorsi il runtime abbia nascosto intenzionalmente e se il carico di lavoro attuale veda ancora un filesystem con accesso al kernel ridotto.

```bash
docker inspect <container> | jq '.[0].HostConfig.MaskedPaths'   # Runtime-declared masked paths
mount | grep -E '/proc|/sys'                                    # Actual procfs/sysfs mount layout
for p in /proc/kcore /proc/keys /proc/timer_list /sys/firmware; do
  printf "%s: " "$p"
  findmnt -M "$p" -n -o TARGET,SOURCE,FSTYPE,OPTIONS
done
```

Usa un controllo del mount esatto, perché un file mascherato può comunque esistere e una lettura può restituire un risultato vuoto da `/dev/null`. Un mountpoint assente è un elemento da approfondire, non una prova di per sé che i dati dell’host siano leggibili. <sup>[[4]](#references)[[5]](#references)</sup>

Ecco cosa è interessante:

- Un elenco lungo di percorsi mascherati è normale nei runtime con protezioni rafforzate.
- L’assenza del mascheramento di voci sensibili di procfs merita un esame più attento.
- Se un percorso sensibile è accessibile e il container dispone anche di capacità elevate o mount estesi, l’esposizione è più rilevante.

## <span class="translation-source-anchor" id="runtime-defaults"></span>Impostazioni predefinite del runtime

| Runtime / piattaforma | Stato predefinito | Comportamento predefinito | Indebolimenti manuali comuni |
| --- | --- | --- | --- |
| Docker Engine | Abilitato per impostazione predefinita | Docker definisce un elenco predefinito di percorsi mascherati | espone i mount proc/sys dell’host, `--privileged` |
| Podman | Abilitato per impostazione predefinita | Podman applica i percorsi mascherati predefiniti, salvo rimozione manuale della mascheratura | `--security-opt unmask=ALL`, rimozione mirata della mascheratura, `--privileged` |
| Kubernetes | Eredita le impostazioni predefinite del runtime | Usa il comportamento di mascheratura del runtime sottostante, a meno che le impostazioni del Pod non indeboliscano la protezione di proc | `procMount: Unmasked` (nelle versioni attuali richiede `hostUsers: false`), configurazioni di workload privilegiati, mount estesi dell’host |
| containerd / CRI-O in Kubernetes | Impostazione predefinita del runtime | In genere applica i percorsi mascherati definiti da OCI/runtime, salvo sovrascritture | modifiche dirette alla configurazione del runtime, gli stessi percorsi di indebolimento in Kubernetes |

In genere i percorsi mascherati sono presenti per impostazione predefinita. Il problema operativo principale non è la loro assenza dal runtime, ma la rimozione intenzionale della mascheratura o i bind mount dell’host che annullano la protezione.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Open Container Initiative - Configurazione dei container Linux: percorsi mascherati](https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#masked-paths)
- [2] [Documentazione di Podman - opzioni di sicurezza di `podman run`](https://docs.podman.io/en/latest/markdown/podman-run.1.html#security-opt-option)
- [3] [Documentazione di Kubernetes - ProcMount](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/#set-the-proc-mount-type-for-a-container)
- [4] [avviso runc: race della sorgente di mount con percorso mascherato](https://github.com/opencontainers/runc/security/advisories/GHSA-9493-h29p-rfm2)
- [5] [manuale di findmnt(8)](https://man7.org/linux/man-pages/man8/findmnt.8.html)
- [6] [manuale di keyrings(7)](https://man7.org/linux/man-pages/man7/keyrings.7.html)

{{#include ../../../../banners/hacktricks-training.md}}
