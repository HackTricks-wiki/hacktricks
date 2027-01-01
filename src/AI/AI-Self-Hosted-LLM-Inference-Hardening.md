# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Ојачавање самостално хостованог LLM система за инференцију

{{#include ../banners/hacktricks-training.md}}

Покретање локалног LLM сервера за поверљиве податке ствара другачију површину за напад од API-ја хостованих у облаку: крајње тачке за инференцију/отклањање грешака могу да открију упите, стек за послуживање обично излаже обрнути прокси, а чворови GPU уређаја омогућавају приступ великом броју `ioctl()` интерфејса. Ако процењујете или постављате локалну услугу за инференцију, прегледајте барем следеће ставке.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Откривање упита преко крајњих тачака за отклањање грешака и надзор

Tretirajte API za zaključivanje kao **osetljivu uslugu za više korisnika**. Rute za otklanjanje grešaka ili nadzor mogu da izlože sadržaj promptova, stanje slotova, metapodatke modela ili informacije o internom redu čekanja.<sup>[[1]](#references)</sup>

U aktuelnom `llama.cpp`, `GET /slots` je podrazumevano omogućen, ali obično vraća metrike obrade i podešavanja uzorkovanja, a ne cele promptove.<sup>[[2]](#references)[[5]](#references)</sup> Podešavanje `LLAMA_SERVER_SLOTS_DEBUG` na vrednost različitu od nule ponovo izlaže promptove i generisani tekst u odgovorima slotova.<sup>[[6]](#references)</sup> U zajedničkim okruženjima ostavite ovu promenljivu nepodešenu ili je postavite na nulu; sama dostupnost odgovora sa `/slots` ne dokazuje da su promptovi otkriveni.<sup>[[6]](#references)[[1]](#references)</sup>

За црно-кутијно отискавање и тестирање изложених извршилаца модела и сродних AI услуга погледајте [Изложене самостално хостоване AI услуге](AI-Exposed-Self-Hosted-AI-Services.md).

- Поставите обрнути прокси испред сервера за инференцију и **подразумевано одбијајте приступ**.
- На листу дозвољених додајте само тачне комбинације HTTP метода и путање које су потребне клијенту/корисничком интерфејсу.
- Кад год је могуће, искључите крајње тачке за интроспекцију у самом позадинском систему, на пример `llama-server --no-slots`.<sup>[[2]](#references)</sup>
- Повежите обрнути прокси са `127.0.0.1` и изложите га путем аутентификованог транспорта, као што је прослеђивање локалног порта преко SSH-а, уместо да га објавите на LAN мрежи.

Пример листе дозвољених за nginx:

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

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>Контејнери без root привилегија, без мреже и са UNIX сокетима

Ako demon za zaključivanje podržava osluškivanje na UNIX soketu, dajte prednost tome u odnosu na TCP i pokrenite kontejner u **izolovanom mrežnom prostoru imena bez mrežne povezanosti**.<sup>[[9]](#references)</sup>

Primer za CUDA zahteva generisanu NVIDIA CDI specifikaciju i dozvole za host uređaj za mapiranog korisnika kontejnera. Izaberite izričito jedan GPU umesto da prepustite izbor svih GPU-ova.<sup>[[7]](#references)</sup>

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
- `--network none` уклања изложеност долазном/одлазном TCP/IP саобраћају и избегава помоћне програме у корисничком режиму који би иначе били потребни контејнерима без root привилегија.
- UNIX сокет омогућава да POSIX дозволе/ACL-ове на путањи сокета користите као први слој контроле приступа.
- `--userns=keep-id` и Podman без root привилегија смањују утицај пробоја из контејнера јер root у контејнеру није root на хосту.
- Монтирање модела само за читање смањује могућност неовлашћене измене модела изнутар контејнера.

За трајне инсталације, иста ограничења могу се изразити као Podman Quadlet јединице. Ако се приступ GPU-у делегира преко Container Device Interface-а, спецификацију CDI уређаја ограничите што је више могуће, уместо да излажете сваки акцелераторски чвор.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>Свођење броја GPU чворова уређаја на минимум

За инференцију засновану на GPU-у, датотеке `/dev/nvidia*` представљају вредне локалне површине за напад јер излажу велике управљаче `ioctl()` у драјверу и потенцијално дељене путање за управљање GPU меморијом.<sup>[[1]](#references)</sup>

- Не остављајте `/dev/nvidia*` са дозволом уписа за све кориснике.
- Koristite `NVreg_DeviceFileUID/GID/Mode` i ACL-ove za mapirane korisnike za `/dev/nvidia[0-9]*` i `/dev/nvidiactl`, ali zasebno nametnite dozvole za `/dev/nvidia-uvm` i `/dev/nvidia-uvm-tools`, jer putanja kreiranja koju koristi `nvidia-modprobe` ne čita te parametre modula.<sup>[[8]](#references)[[1]](#references)</sup>
- Ставите на црну листу непотребне модуле као што су `nvidia_drm`, `nvidia_modeset` и `nvidia_peermem` на хостовима за инференцију без графичког окружења.
- Унапред учитавајте само потребне модуле при покретању, уместо да их окружење током извршавања проактивно учитава помоћу `modprobe` приликом покретања инференције.

Primer fajla `/etc/modprobe.d/nvidia-devices.conf` za glavne čvorove NVIDIA uređaja:<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Nemojte pretpostavljati da su gornja podešavanja modula obezbedila UVM čvorove. Zasebno nametnite njihov režim dozvola i ACL-ove za mapirane korisnike putem pravila ili usluge za kreiranje uređaja, a zatim proverite efektivne dozvole nakon ponovnog učitavanja upravljačkih programa i ponovnih pokretanja sistema.<sup>[[8]](#references)[[1]](#references)</sup>

Једна важна ставка за проверу је **`/dev/nvidia-uvm`**. Чак и ако радно оптерећење изричито не користи `cudaMallocManaged()`, новија CUDA окружења током извршавања могу и даље захтевати `nvidia-uvm`. Пошто се овај уређај дели и управља виртуелном меморијом GPU-а, третирајте га као површину за излагање података између закупаца. Ако га позадински систем за инференцију подржава, Vulkan може бити занимљив компромис јер можда уопште неће бити потребно излагати `nvidia-uvm` контејнеру.<sup>[[1]](#references)</sup>

O granicama prostora imena i pristupa uređajima pogledajte [Bezbednost kontejnera](../linux-hardening/containers-namespaces/container-security/).

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>LSM ограничења за раднике за инференцију

AppArmor/SELinux/seccomp треба користити као додатни слој заштите око процеса за инференцију:<sup>[[1]](#references)</sup>

- Дозволите само дељене библиотеке, путање до модела, директоријум сокета и чворове уређаја GPU-а који су заиста неопходни.
- Изричито забраните високоризичне могућности као што су `sys_admin`, `sys_module`, `sys_rawio` и `sys_ptrace`.
- Држите директоријум модела само за читање, а путање за писање ограничите искључиво на директоријуме сокета и кеша окружења за извршавање.
- Пратите евиденције одбијених приступа јер пружају корисне податке за откривање када сервер модела или корисни терет након експлоатације покуша да изађе из предвиђених оквира понашања.

Пример AppArmor правила за радника који користи GPU:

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

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Synacktiv — детаљан преглед примене локалног LLM сервера са ниским привилегијама](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [README за llama.cpp сервер](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Podman квадлети: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [CNCF спецификација интерфејса за контејнерске уређаје (CDI)](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)
- [5] [llama.cpp — podrazumevano omogući nadgledanje slotova, uz odgovor koji sadrži samo metrike](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp — serijalizacija slotova i kontrola pristupa u režimu za otklanjanje grešaka](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA Container Toolkit — podrška za CDI](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe — inicijalizacija dozvola za čvorove uređaja i kreiranje UVM-a](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Pokretanje Podman-a — mrežni imenski prostori i pristup uređajima](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
