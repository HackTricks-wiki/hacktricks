# <span class="translation-source-anchor" id="rafforzamento-dellinferenza-llm-self-hosted"></span><span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Rafforzare l’inferenza LLM self-hosted

{{#include ../banners/hacktricks-training.md}}

Eseguire un server LLM locale per dati riservati crea una superficie di attacco diversa da quella delle API ospitate nel cloud: gli endpoint di inferenza e debug possono esporre i prompt, lo stack di serving espone di solito un reverse proxy e i nodi dispositivo GPU consentono l’accesso a vaste superfici `ioctl()`. Se stai valutando o distribuendo un servizio di inferenza on-premise, verifica almeno i seguenti aspetti.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Fuga di prompt tramite endpoint di debug e monitoraggio

Considera l’API di inferenza come un **servizio sensibile multiutente**. Le route di debug o monitoraggio possono esporre il contenuto dei prompt, lo stato degli slot, i metadati del modello o informazioni sulle code interne. In `llama.cpp`, l’endpoint `/slots` è particolarmente sensibile perché espone lo stato dei singoli slot ed è pensato esclusivamente per ispezionarli e gestirli.<sup>[[1]](#references)</sup>

Per il fingerprinting black-box e i test dei runner di modelli esposti e dei servizi IA correlati, consulta [Servizi IA self-hosted esposti](AI-Exposed-Self-Hosted-AI-Services.md).

- Posiziona un reverse proxy davanti al server di inferenza e **nega tutto per impostazione predefinita**.
- Consenti tramite allowlist solo le combinazioni esatte di metodo HTTP e percorso necessarie al client o all’interfaccia utente.
- Disabilita gli endpoint di introspezione direttamente nel backend ogni volta che è possibile, ad esempio con `llama-server --no-slots`.<sup>[[2]](#references)</sup>
- Associa il reverse proxy a `127.0.0.1` e rendilo accessibile tramite un canale autenticato, come l’inoltro locale delle porte SSH, invece di pubblicarlo sulla LAN.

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

## <span class="translation-source-anchor" id="container-rootless-senza-rete-e-socket-unix"></span><span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>Container rootless senza rete e con socket UNIX

Se il demone di inferenza supporta l’ascolto su un socket UNIX, preferiscilo al TCP ed esegui il container **senza stack di rete**:<sup>[[1]](#references)</sup>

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
- `--network none` rimuove l’esposizione TCP/IP in entrata e in uscita ed evita gli helper in modalità utente che altrimenti sarebbero necessari ai container rootless.
- Un socket UNIX consente di usare permessi POSIX e ACL sul percorso del socket come primo livello di controllo degli accessi.
- `--userns=keep-id` e Podman rootless riducono l’impatto di un’evasione dal container, perché l’utente root del container non è root sull’host.
- Montare i modelli in sola lettura riduce il rischio che vengano manomessi dall’interno del container.

Per le distribuzioni persistenti, le stesse restrizioni si possono esprimere tramite unità Podman Quadlet. Se l’accesso alla GPU viene delegato tramite la Container Device Interface, mantieni la specifica del dispositivo CDI il più circoscritta possibile invece di esporre tutti i nodi acceleratori.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="riduzione-al-minimo-dei-nodi-di-dispositivo-gpu"></span><span class="translation-source-anchor" id="gpu-device-node-minimization"></span>Riduzione al minimo dei nodi dispositivo GPU

Per l’inferenza basata su GPU, i file `/dev/nvidia*` rappresentano superfici di attacco locali di grande valore, poiché espongono ampi handler `ioctl()` del driver e potenzialmente percorsi condivisi di gestione della memoria GPU.<sup>[[1]](#references)</sup>

- Non lasciare i file `/dev/nvidia*` scrivibili da tutti.
- Limita l’accesso a `nvidia`, `nvidiactl` e `nvidia-uvm` tramite `NVreg_DeviceFileUID/GID/Mode`, regole udev e ACL, in modo che possano aprirli solo gli UID mappati del container.
- Escludi moduli non necessari come `nvidia_drm`, `nvidia_modeset` e `nvidia_peermem` negli host di inferenza headless.
- Precarica all'avvio solo i moduli necessari, invece di lasciare che il runtime li carichi opportunisticamente con `modprobe` durante l'avvio dell'inferenza.

Example:

```bash
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Un punto importante da verificare è **`/dev/nvidia-uvm`**. Anche se il carico di lavoro non usa esplicitamente `cudaMallocManaged()`, i runtime CUDA recenti potrebbero comunque richiedere `nvidia-uvm`. Poiché questo dispositivo è condiviso e gestisce la memoria virtuale della GPU, consideralo una possibile superficie di esposizione dei dati tra tenant. Se il backend di inferenza lo supporta, un backend Vulkan può rappresentare un compromesso interessante, perché potrebbe evitare del tutto di esporre `nvidia-uvm` al container.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="inference-ի-աշխատող-պրոցեսների-մեկուսացում-lsm-ով"></span><span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>Confinamento LSM per i processi di inferenza

È opportuno usare AppArmor/SELinux/seccomp come difesa in profondità attorno al processo di inferenza:<sup>[[1]](#references)</sup>

- Consenti solo le librerie condivise, i percorsi dei modelli, la directory dei socket e i nodi dei dispositivi GPU effettivamente necessari.
- Nega esplicitamente le capability ad alto rischio, come `sys_admin`, `sys_module`, `sys_rawio` e `sys_ptrace`.
- Mantieni la directory dei modelli in sola lettura e limita i percorsi scrivibili alle sole directory dei socket e della cache del runtime.
- Monitora i log dei dinieghi: forniscono dati di telemetria utili per il rilevamento quando il server del modello o un payload eseguito dopo la compromissione tenta di evadere dal comportamento previsto.

Esempio di regole AppArmor per un worker con GPU:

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

- [1] [Synacktiv - Analisi approfondita della distribuzione di un server LLM on-premise con privilegi limitati](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [README del server llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Quadlet di Podman: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [Specifiche della Container Device Interface (CDI) della CNCF](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)

{{#include ../banners/hacktricks-training.md}}
