# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Verharding van self-gehoste LLM-afleiding

{{#include ../banners/hacktricks-training.md}}

Die gebruik van ’n plaaslike LLM-bediener vir vertroulike data skep ’n ander aanvalsvlak as wolkgehuisveste API’s: afleidings-/ontfoutingsendpunte kan aanwysings uitlek, die bedieningslaag stel gewoonlik ’n omgekeerde instaanbediener bloot, en GPU-toestelnodes bied toegang tot groot `ioctl()`-aanvalsoppervlakke. As jy ’n plaaslike afleidingsdiens beoordeel of ontplooi, hersien ten minste die volgende punte.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Uitlek van aanwysings via ontfoutings- en moniteringsendpunte

Behandel die afleidings-API as ’n **sensitiewe diens vir veelvuldige gebruikers**. Ontfoutings- of moniteringsroetes kan die inhoud van aanwysings, gleuftoestand, modelmetadata of interne tou-inligting blootlê. In `llama.cpp` is die `/slots`-eindpunt besonder sensitief omdat dit toestand per gleuf blootlê en slegs vir gleufinspeksie/-bestuur bedoel is.<sup>[[1]](#references)</sup>

Vir swartboksvingerafdrukke en toetsing van blootgestelde modeluitvoerders en verwante KI-dienste, kyk na [Blootgestelde self-gehoste KI-dienste](AI-Exposed-Self-Hosted-AI-Services.md).

- Plaas ’n omgekeerde instaanbediener voor die afleidingsbediener en **weier by verstek**.
- Laat slegs die presiese kombinasies van HTTP-metode + pad toe wat die kliënt/koppelvlak benodig.
- Deaktiveer inspeksie-eindpunte in die agterkant self waar moontlik, byvoorbeeld `llama-server --no-slots`.<sup>[[2]](#references)</sup>
- Bind die omgekeerde instaanbediener aan `127.0.0.1` en stel dit bloot deur ’n geverifieerde verbinding, soos SSH-plaaslike poortaanstuur, eerder as om dit op die LAN te publiseer.

Voorbeeld van ’n toelaatlys met nginx:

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

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>Wortellose houers sonder netwerk en met UNIX-sokke

As die afleidingsdaemon op ’n UNIX-sok kan luister, verkies dit bo TCP en laat loop die houer met **geen netwerkstapel**:<sup>[[1]](#references)</sup>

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
- `--network none` verwyder inkomende/uitgaande TCP/IP-blootstelling en vermy gebruikersmodushelpers wat wortellose houers andersins sou benodig.
- Met ’n UNIX-sok kan jy POSIX-toestemmings/ACL’s op die sokpad gebruik as die eerste toegangsbeheerlaag.
- `--userns=keep-id` en wortellose Podman beperk die impak van ’n houerontsnapping omdat houerwortel nie gasheerwortel is nie.
- Modelmonterings wat slegs leesbaar is, verminder die kans dat die model vanuit die houer gepeuter word.

Vir aanhoudende ontplooiings kan dieselfde beperkings as Podman Quadlet-eenhede uitgedruk word. As GPU-toegang deur die Container Device Interface gedelegeer word, hou die CDI-toestelspesifikasie so beperk moontlik eerder as om elke versnellerknoop bloot te stel.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>Beperking van GPU-toestelnodes

Vir GPU-aangedrewe afleiding is `/dev/nvidia*`-lêers waardevolle plaaslike aanvalsoppervlakke omdat hulle groot drywer-`ioctl()`-hanteerders en moontlik gedeelde GPU-geheuebestuurspaaie blootstel.<sup>[[1]](#references)</sup>

- Moenie `/dev/nvidia*` wêreldskryfbaar laat nie.
- Beperk `nvidia`, `nvidiactl` en `nvidia-uvm` met `NVreg_DeviceFileUID/GID/Mode`, udev-reëls en ACL’s sodat slegs die toegewysde houer-UID dit kan oopmaak.
- Swartlys onnodige modules soos `nvidia_drm`, `nvidia_modeset` en `nvidia_peermem` op koplose afleidingsgashere.
- Laai slegs die vereiste modules vooraf tydens selflaai, eerder as om die looptyd toe te laat om dit opportunisties met `modprobe` tydens die opstart van afleiding te laai.

Example:

```bash
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Een belangrike beoordelingspunt is **`/dev/nvidia-uvm`**. Selfs al gebruik die werklading nie uitdruklik `cudaMallocManaged()` nie, kan onlangse CUDA-looptye steeds `nvidia-uvm` vereis. Omdat hierdie toestel gedeel word en GPU-virtuele geheuebestuur hanteer, moet dit as ’n oppervlak vir datablootstelling tussen huurders beskou word. As die afleidingsagterkant dit ondersteun, kan ’n Vulkan-agterkant ’n interessante kompromis wees, omdat dit kan verhoed dat `nvidia-uvm` enigsins aan die houer blootgestel word.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>LSM-beperking vir afleidingswerkers

AppArmor/SELinux/seccomp behoort as verdediging in diepte rondom die afleidingsproses gebruik te word:<sup>[[1]](#references)</sup>

- Laat slegs die gedeelde biblioteke, modelpaaie, sokgids en GPU-toestelnodusse toe wat werklik nodig is.
- Verbied uitdruklik hoërisiko-vermoëns soos `sys_admin`, `sys_module`, `sys_rawio` en `sys_ptrace`.
- Hou die modelgids leesalleen en beperk skryfbare paaie tot slegs die looptyd se sok- en kasgidse.
- Monitor ontkenningslogboeke, want dit verskaf nuttige opsporingstelemetrie wanneer die modelbediener of ’n loonvrag ná uitbuiting probeer om uit sy verwagte gedrag te ontsnap.

Voorbeeld van AppArmor-reëls vir ’n GPU-aangedrewe werker:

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

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Synacktiv - Diepgaande ontleding van die ontplooiing van ’n plaaslike LLM-bediener met lae voorregte](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [llama.cpp-bediener-README](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Podman-quadlets: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [CNCF Container Device Interface (CDI)-spesifikasie](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)

{{#include ../banners/hacktricks-training.md}}
