# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Verharding van self-gehoste LLM-afleiding

{{#include ../banners/hacktricks-training.md}}

Die gebruik van ’n plaaslike LLM-bediener vir vertroulike data skep ’n ander aanvalsvlak as wolkgehuisveste API’s: afleidings-/ontfoutingsendpunte kan aanwysings uitlek, die bedieningslaag stel gewoonlik ’n omgekeerde instaanbediener bloot, en GPU-toestelnodes bied toegang tot groot `ioctl()`-aanvalsoppervlakke. As jy ’n plaaslike afleidingsdiens beoordeel of ontplooi, hersien ten minste die volgende punte.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Uitlek van aanwysings via ontfoutings- en moniteringsendpunte

Behandel die afleidings-API as ’n **diens wat sensitief is vir veelvuldige gebruikers**. Ontfoutings- of moniteringsroetes kan promptinhoud, gleuftoestand, modelmetadata of interne tou-inligting blootstel.<sup>[[1]](#references)</sup>

In huidige `llama.cpp` is `GET /slots` by verstek geaktiveer, maar dit gee gewoonlik verwerkingsmetrieke en steekproefinstellings terug, nie volledige prompts nie.<sup>[[2]](#references)[[5]](#references)</sup> As `LLAMA_SERVER_SLOTS_DEBUG` op ’n nie-nulwaarde gestel word, stel dit prompt- en gegenereerde teks weer in gleufantwoorde bloot.<sup>[[6]](#references)</sup> Laat dit ongestel of op nul in gedeelde ontplooiings; ’n toeganklike `/slots`-antwoord bewys op sigself nie dat prompts blootgelê is nie.<sup>[[6]](#references)[[1]](#references)</sup>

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

As die afleidingsdaemon luister op ’n UNIX-sokkel ondersteun, verkies dit bo TCP en laat die houer loop in ’n **geïsoleerde netwerknaamruimte sonder netwerkverbinding**.<sup>[[9]](#references)</sup>

Die CUDA-voorbeeld vereis ’n gegenereerde NVIDIA-CDI-spesifikasie en gasheertoesteltoestemmings vir die toegewysde houergebruiker. Kies een GPU uitdruklik eerder as om alle GPU’s te delegeer.<sup>[[7]](#references)</sup>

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
- `--network none` verwyder inkomende/uitgaande TCP/IP-blootstelling en vermy gebruikersmodushelpers wat wortellose houers andersins sou benodig.
- Met ’n UNIX-sok kan jy POSIX-toestemmings/ACL’s op die sokpad gebruik as die eerste toegangsbeheerlaag.
- `--userns=keep-id` en wortellose Podman beperk die impak van ’n houerontsnapping omdat houerwortel nie gasheerwortel is nie.
- Modelmonterings wat slegs leesbaar is, verminder die kans dat die model vanuit die houer gepeuter word.

Vir aanhoudende ontplooiings kan dieselfde beperkings as Podman Quadlet-eenhede uitgedruk word. As GPU-toegang deur die Container Device Interface gedelegeer word, hou die CDI-toestelspesifikasie so beperk moontlik eerder as om elke versnellerknoop bloot te stel.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>Beperking van GPU-toestelnodes

Vir GPU-aangedrewe afleiding is `/dev/nvidia*`-lêers waardevolle plaaslike aanvalsoppervlakke omdat hulle groot drywer-`ioctl()`-hanteerders en moontlik gedeelde GPU-geheuebestuurspaaie blootstel.<sup>[[1]](#references)</sup>

- Moenie `/dev/nvidia*` wêreldskryfbaar laat nie.
- Gebruik `NVreg_DeviceFileUID/GID/Mode` en ACL’s vir gekarteerde gebruikers vir `/dev/nvidia[0-9]*` en `/dev/nvidiactl`, maar dwing toestemmings afsonderlik af vir `/dev/nvidia-uvm` en `/dev/nvidia-uvm-tools`, omdat die skeppingsroete via `nvidia-modprobe` nie dié moduleparameters lees nie.<sup>[[8]](#references)[[1]](#references)</sup>
- Swartlys onnodige modules soos `nvidia_drm`, `nvidia_modeset` en `nvidia_peermem` op koplose afleidingsgashere.
- Laai slegs die vereiste modules vooraf tydens selflaai, eerder as om die looptyd toe te laat om dit opportunisties met `modprobe` tydens die opstart van afleiding te laai.

Voorbeeld van `/etc/modprobe.d/nvidia-devices.conf` vir die hoof-NVIDIA-toestelnodusse:<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Moenie aanvaar dat die module-instellings hier bo die UVM-nodusse beveilig het nie. Dwing hul modus en ACL’s vir gekarteerde gebruikers afsonderlik af deur ’n toestelskeppingsreël of -diens, en verifieer dan die effektiewe toestemmings nadat die drywer herlaai is en ná herlaaie van die stelsel.<sup>[[8]](#references)[[1]](#references)</sup>

Een belangrike beoordelingspunt is **`/dev/nvidia-uvm`**. Selfs al gebruik die werklading nie uitdruklik `cudaMallocManaged()` nie, kan onlangse CUDA-looptye steeds `nvidia-uvm` vereis. Omdat hierdie toestel gedeel word en GPU-virtuele geheuebestuur hanteer, moet dit as ’n oppervlak vir datablootstelling tussen huurders beskou word. As die afleidingsagterkant dit ondersteun, kan ’n Vulkan-agterkant ’n interessante kompromis wees, omdat dit kan verhoed dat `nvidia-uvm` enigsins aan die houer blootgestel word.<sup>[[1]](#references)</sup>

Sien [Houer-sekuriteit](../linux-hardening/containers-namespaces/container-security/) vir die onderliggende naamruimte- en toesteltoeganggrense.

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
- [5] [llama.cpp — aktiveer gleufmonitering by verstek met ’n antwoord wat slegs maatstawwe bevat](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp — gleufserialisering en beheer van ontfoutingsmodus](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA Container Toolkit — CDI-ondersteuning](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe — inisialisering van toestelnode-toestemmings en UVM-skepping](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Podman run — netwerknaamruimtes en toesteltoegang](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
