# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Absicherung selbst gehosteter LLM-Inferenz

{{#include ../banners/hacktricks-training.md}}

Der Betrieb eines lokalen LLM-Servers für vertrauliche Daten schafft eine andere Angriffsfläche als cloudgehostete APIs: Inferenz- und Debug-Endpunkte können Prompts offenlegen, der Serving-Stack stellt üblicherweise einen Reverse-Proxy bereit, und GPU-Geräteknoten ermöglichen den Zugriff auf umfangreiche `ioctl()`-Schnittstellen. Wenn Sie einen lokalen Inferenzdienst bewerten oder bereitstellen, sollten Sie mindestens die folgenden Punkte prüfen.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Offenlegung von Prompts über Debug- und Monitoring-Endpunkte

Behandle die Inference-API als **sensiblen Dienst für mehrere Benutzer**. Debug- oder Überwachungsrouten können Prompt-Inhalte, den Zustand von Slots, Modellmetadaten oder interne Warteschlangeninformationen offenlegen.<sup>[[1]](#references)</sup>

In aktuellem `llama.cpp` ist `GET /slots` standardmäßig aktiviert, liefert aber normalerweise Verarbeitungsmetriken und Sampling-Einstellungen, keine vollständigen Prompts.<sup>[[2]](#references)[[5]](#references)</sup> Wenn `LLAMA_SERVER_SLOTS_DEBUG` auf einen Wert ungleich null gesetzt wird, werden Prompt- und generierter Text in Slot-Antworten wieder offengelegt.<sup>[[6]](#references)</sup> In gemeinsam genutzten Bereitstellungen sollte die Variable nicht gesetzt oder auf null gesetzt sein; eine zugängliche Antwort von `/slots` allein belegt keine Offenlegung von Prompts.<sup>[[6]](#references)[[1]](#references)</sup>

Informationen zum Black-Box-Fingerprinting und Testen offengelegter, selbst gehosteter Modell-Runner und verwandter KI-Dienste finden Sie unter [Offengelegte, selbst gehostete KI-Dienste](AI-Exposed-Self-Hosted-AI-Services.md).

- Schalten Sie dem Inferenzserver einen Reverse-Proxy vor und **verweigern Sie standardmäßig alle Zugriffe**.
- Setzen Sie ausschließlich die HTTP-Methode- und Pfadkombinationen auf die Allowlist, die vom Client bzw. der Benutzeroberfläche benötigt werden.
- Deaktivieren Sie nach Möglichkeit die Introspektionsendpunkte direkt im Backend, zum Beispiel mit `llama-server --no-slots`.<sup>[[2]](#references)</sup>
- Binden Sie den Reverse-Proxy an `127.0.0.1` und machen Sie ihn über einen authentifizierten Transport wie SSH-Local-Port-Forwarding zugänglich, statt ihn im LAN bereitzustellen.

Beispiel für eine Allowlist mit nginx:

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

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>Rootless-Container ohne Netzwerk und mit UNIX-Sockets

Wenn der Inference-Daemon das Lauschen an einem UNIX-Socket unterstützt, sollte dieser TCP vorgezogen und der Container in einem **isolierten Netzwerk-Namespace ohne Netzwerkverbindung** ausgeführt werden.<sup>[[9]](#references)</sup>

Das CUDA-Beispiel erfordert eine generierte NVIDIA-CDI-Spezifikation und Host-Geräteberechtigungen für den zugeordneten Containerbenutzer. Wählen Sie eine GPU explizit aus, statt alle GPUs freizugeben.<sup>[[7]](#references)</sup>

```bash
podman run --rm -d \
  --network none \
  --user 1000:1000 \
  --userns=keep-id \
  --umask=007 \
  --device nvidia.com/gpu=0 \
  --volume /var/lib/models:/models:ro \
  --volume /srv/llm/socks:/run/llama-cpp \
  ghcr.io/ggml-org/llama.cpp:server-cuda13 \
    --host /run/llama-cpp/llama-cpp.sock \
    --model /models/model.gguf \
    --parallel 4 \
    --no-slots
```

Benefits:
- `--network none` entfernt die eingehende und ausgehende TCP/IP-Erreichbarkeit und macht User-Mode-Helfer überflüssig, die Rootless-Container sonst benötigen würden.
- Ein UNIX-Socket ermöglicht es Ihnen, POSIX-Berechtigungen und ACLs auf den Socket-Pfad als erste Zugriffskontrollschicht anzuwenden.
- `--userns=keep-id` und Rootless Podman verringern die Auswirkungen eines Container-Ausbruchs, da der Root-Benutzer im Container nicht dem Root-Benutzer auf dem Host entspricht.
- Schreibgeschützte Modelleinbindungen verringern das Risiko, dass das Modell aus dem Container heraus manipuliert wird.

Bei dauerhaften Bereitstellungen lassen sich dieselben Einschränkungen als Podman-Quadlet-Units festlegen. Wenn der GPU-Zugriff über die Container Device Interface delegiert wird, sollte die CDI-Gerätespezifikation so eng wie möglich gefasst sein, statt alle Beschleunigerknoten offenzulegen.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>Minimierung von GPU-Geräteknoten

Bei GPU-gestützter Inferenz sind `/dev/nvidia*`-Dateien besonders wertvolle lokale Angriffsflächen, da sie umfangreiche Treiber-Handler für `ioctl()` und potenziell gemeinsam genutzte GPU-Speicherverwaltungspfade zugänglich machen.<sup>[[1]](#references)</sup>

- Lassen Sie `/dev/nvidia*` nicht für alle Benutzer beschreibbar.
- Verwenden Sie `NVreg_DeviceFileUID/GID/Mode` und ACLs für zugeordnete Benutzer für `/dev/nvidia[0-9]*` und `/dev/nvidiactl`, setzen Sie Berechtigungen für `/dev/nvidia-uvm` und `/dev/nvidia-uvm-tools` jedoch separat durch, da der Erstellungsmechanismus von `nvidia-modprobe` diese Modulparameter nicht ausliest.<sup>[[8]](#references)[[1]](#references)</sup>
- Setzen Sie unnötige Module wie `nvidia_drm`, `nvidia_modeset` und `nvidia_peermem` auf die Sperrliste von Inferenz-Hosts ohne Monitor.
- Laden Sie beim Start nur die erforderlichen Module vor, statt der Laufzeit zu überlassen, sie beim Start der Inferenz bei Bedarf mit `modprobe` zu laden.

Beispiel für `/etc/modprobe.d/nvidia-devices.conf` für die Hauptgeräte-Knoten von NVIDIA:<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Gehen Sie nicht davon aus, dass die obigen Moduleinstellungen die UVM-Knoten absichern. Setzen Sie deren Modus und ACLs für zugeordnete Benutzer separat über eine Geräteerstellungsregel oder einen Dienst durch und überprüfen Sie anschließend die tatsächlich wirksamen Berechtigungen nach dem erneuten Laden der Treiber und nach Neustarts.<sup>[[8]](#references)[[1]](#references)</sup>

Ein wichtiger Prüfpunkt ist **`/dev/nvidia-uvm`**. Auch wenn die Workload `cudaMallocManaged()` nicht ausdrücklich verwendet, benötigen aktuelle CUDA-Laufzeitumgebungen möglicherweise dennoch `nvidia-uvm`. Da dieses Gerät gemeinsam genutzt wird und die Verwaltung des virtuellen GPU-Speichers übernimmt, sollten Sie es als Angriffsfläche für Datenlecks zwischen Mandanten behandeln. Falls das Inferenz-Backend dies unterstützt, kann ein Vulkan-Backend ein interessanter Kompromiss sein, da sich damit möglicherweise ganz vermeiden lässt, `nvidia-uvm` dem Container bereitzustellen.<sup>[[1]](#references)</sup>

Informationen zu den zugrunde liegenden Namespace- und Gerätezugriffsgrenzen finden Sie unter [Containersicherheit](../linux-hardening/containers-namespaces/container-security/).

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>LSM-Einschränkungen für Inferenz-Worker

AppArmor/SELinux/seccomp sollten als zusätzliche Schutzebene um den Inferenzprozess eingesetzt werden:<sup>[[1]](#references)</sup>

- Erlauben Sie nur die tatsächlich benötigten gemeinsam genutzten Bibliotheken, Modellpfade, Socket-Verzeichnisse und GPU-Geräteknoten.
- Verweigern Sie ausdrücklich risikoreiche Berechtigungen wie `sys_admin`, `sys_module`, `sys_rawio` und `sys_ptrace`.
- Belassen Sie das Modellverzeichnis im Nur-Lese-Modus und beschränken Sie beschreibbare Pfade ausschließlich auf die Socket- und Cache-Verzeichnisse der Laufzeit.
- Überwachen Sie die Ablehnungsprotokolle, da sie wertvolle Erkennungsdaten liefern, wenn der Modellserver oder eine Payload nach einer Kompromittierung versucht, aus seiner vorgesehenen Umgebung auszubrechen.

Beispielregeln für AppArmor für einen GPU-gestützten Worker:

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

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Synacktiv – Tiefgehende Analyse der Bereitstellung eines LLM-Servers mit geringen Berechtigungen vor Ort](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [README des llama.cpp-Servers](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Podman-Quadlets: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [CNCF-Spezifikation für die Container Device Interface (CDI)](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)
- [5] [llama.cpp — Slot-Überwachung standardmäßig mit einer reinen Metrikantwort aktivieren](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp — Slot-Serialisierung und Debug-Modus-Steuerung](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA Container Toolkit — CDI-Unterstützung](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe – Initialisierung der Berechtigungen für Geräteknoten und UVM-Erstellung](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Podman run – Netzwerk-Namespaces und Gerätezugriff](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
