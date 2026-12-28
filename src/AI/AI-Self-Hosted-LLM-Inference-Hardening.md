# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Rafforzamento dell'inferenza LLM self-hosted

{{#include ../banners/hacktricks-training.md}}

Eseguire un server LLM locale per dati riservati crea una superficie di attacco diversa da quella delle API ospitate nel cloud: gli endpoint di inferenza e debug possono esporre i prompt, lo stack di serving espone solitamente un proxy inverso e i nodi dei dispositivi GPU consentono l’accesso a vaste superfici `ioctl()`. Se stai valutando o implementando un servizio di inferenza on-premise, esamina almeno i seguenti punti.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Fuga di prompt tramite endpoint di debug e monitoraggio

Considera l’API di inferenza un **servizio sensibile multiutente**. Le route di debug o monitoraggio possono esporre il contenuto dei prompt, lo stato degli slot, i metadati del modello o informazioni sulle code interne. In `llama.cpp`, l'endpoint `/slots` è particolarmente sensibile perché espone lo stato di ogni slot ed è destinato esclusivamente all'ispezione/gestione degli slot.<sup>[[1]](#references)</sup>

Per il fingerprinting black-box e il test dei runner di modelli esposti e dei servizi di IA correlati, consulta [Servizi di IA self-hosted esposti](AI-Exposed-Self-Hosted-AI-Services.md).

- Metti un proxy inverso davanti al server di inferenza e **nega per impostazione predefinita**.
- Consenti esclusivamente le combinazioni esatte di metodo HTTP e percorso necessarie al client/UI.
- Disabilita gli endpoint di introspezione nel backend stesso ogni volta che è possibile, ad esempio `llama-server --no-slots`.<sup>[[2]](#references)</sup>
- Associa il proxy inverso a `127.0.0.1` ed esponilo tramite un trasporto autenticato, ad esempio l'inoltro di porte locali SSH, invece di renderlo accessibile sulla LAN.

Esempio di allowlist con nginx:

```nginx
map "$request_method:$uri" $llm_whitelist {
    default 0;

    "GET:/health"              1;
    "GET:/v1/models"           1;
    "POST:/v1/completions"     1;
    "POST:/v1/chat/completions" 1;
}

server {
    listen 127.0.0.1:80;

    location / {
        if ($llm_whitelist = 0) { return 403; }
        proxy_pass http://unix:/run/llama-cpp/llama-cpp.sock:;
    }
}
```

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>Container rootless senza rete e socket UNIX

Se il demone di inferenza supporta l'ascolto su un socket UNIX, preferisci questa opzione a TCP ed esegui il container con **nessuno stack di rete**:<sup>[[1]](#references)</sup>

```bash
podman run --rm -d \
  --network none \
  --user 1000:1000 \
  --userns=keep-id \
  --umask=007 \
  --volume /var/lib/models:/models:ro \
  --volume /srv/llm/socks:/run/llama-cpp \
  ghcr.io/ggml-org/llama.cpp:server-cuda13 \
    --host /run/llama-cpp/llama-cpp.sock \
    --model /models/model.gguf \
    --parallel 4 \
    --no-slots
```

Benefits:
- `--network none` elimina l’esposizione TCP/IP in ingresso e in uscita ed evita gli helper in modalità utente che altrimenti sarebbero necessari per i container rootless.
- Un socket UNIX consente di usare i permessi/ACL POSIX sul percorso del socket come primo livello di controllo degli accessi.
- `--userns=keep-id` e Podman senza privilegi riducono l’impatto di un’evasione dal container, perché l’utente root nel container non è l’utente root dell’host.
- I montaggi di modelli in sola lettura riducono il rischio che i modelli vengano manomessi dall’interno del container.

Per i deployment persistenti, le stesse restrizioni possono essere espresse come unità Podman Quadlet. Se l'accesso alla GPU viene delegato tramite la Container Device Interface, mantieni la specifica del dispositivo CDI il più circoscritta possibile, anziché esporre ogni nodo dell'acceleratore.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>Riduzione al minimo dei nodi di dispositivo GPU

Per l'inferenza con GPU, i file `/dev/nvidia*` sono superfici di attacco locali di grande valore perché espongono ampi gestori `ioctl()` del driver e potenzialmente percorsi condivisi di gestione della memoria GPU.<sup>[[1]](#references)</sup>

- Non lasciare `/dev/nvidia*` scrivibile da chiunque.
- Limita `nvidia`, `nvidiactl` e `nvidia-uvm` con `NVreg_DeviceFileUID/GID/Mode`, regole udev e ACL, in modo che solo l'UID mappato del contenitore possa aprirli.
- Տեղադրեք ավելորդ մոդուլները սև ցուցակում, օրինակ՝ `nvidia_drm`, `nvidia_modeset` և `nvidia_peermem`, առանց գրաֆիկական միջավայրի աշխատող inference հոսթերում։
- Precarica all'avvio solo i moduli necessari, invece di lasciare che il runtime li `modprobe` opportunisticamente durante l'avvio dell'inferenza.

Example:

```bash
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Un punto importante da verificare è **`/dev/nvidia-uvm`**. Anche se il carico di lavoro non utilizza esplicitamente `cudaMallocManaged()`, i runtime CUDA recenti potrebbero comunque richiedere `nvidia-uvm`. Poiché questo dispositivo è condiviso e gestisce la memoria virtuale della GPU, consideralo una superficie di esposizione dei dati tra tenant. Se il backend di inferenza lo supporta, un backend Vulkan può rappresentare un compromesso interessante, perché potrebbe evitare del tutto di esporre `nvidia-uvm` al container.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>Inference-ի աշխատող պրոցեսների մեկուսացում LSM-ով

Inference-ի գործընթացի պաշտպանության լրացուցիչ շերտի համար պետք է օգտագործել AppArmor/SELinux/seccomp-ը․<sup>[[1]](#references)</sup>

- Թույլատրեք միայն այն ընդհանուր գրադարանները, մոդելների ուղիները, socket-ների պանակը և GPU սարքերի հանգույցները, որոնք իսկապես անհրաժեշտ են։
- Բացահայտորեն արգելեք բարձր ռիսկայնության հնարավորությունները, ինչպիսիք են `sys_admin`, `sys_module`, `sys_rawio` և `sys_ptrace`։
- Mantieni la directory del modello in sola lettura e limita i percorsi scrivibili esclusivamente alle directory del socket e della cache di runtime.
- Monitora i log dei dinieghi, perché forniscono dati di telemetria utili per il rilevamento quando il server del modello o un payload post-sfruttamento tenta di uscire dal comportamento previsto.

AppArmor-ի կանոնների օրինակ՝ GPU-ով աշխատող գործընթացի համար․

```text
deny capability sys_admin,
deny capability sys_module,
deny capability sys_rawio,
deny capability sys_ptrace,

/usr/lib/x86_64-linux-gnu/** mr,
/dev/nvidiactl rw,
/dev/nvidia0 rw,
/var/lib/models/** r,
owner /srv/llm/** rw,
```

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Synacktiv - Approfondimento sulla distribuzione di un server LLM on-premise con privilegi ridotti](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [README del server llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Quadlet di Podman: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [specifica CNCF Container Device Interface (CDI)](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)

{{#include ../banners/hacktricks-training.md}}
