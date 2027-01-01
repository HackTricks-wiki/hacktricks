# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Kuimarisha Uendeshaji wa Uhitimishaji wa LLM unaojidhibitiwa

{{#include ../banners/hacktricks-training.md}}

Kuendesha seva ya ndani ya LLM kwa data za siri huleta eneo la mashambulizi tofauti na API zinazopangishwa kwenye wingu: sehemu za mwisho za uelekezaji wa hitimisho/utatuzi zinaweza kufichua vidokezo, rundo la huduma kwa kawaida huweka proksi ya kinyume wazi, na nodi za kifaa cha GPU hutoa ufikiaji wa nyuso kubwa za `ioctl()`. Ikiwa unatathmini au unapeleka huduma ya hitimisho iliyo ndani ya mazingira yako, kagua angalau mambo yafuatayo.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Kuvuja kwa vidokezo kupitia sehemu za mwisho za utatuzi na ufuatiliaji

Chukulia API ya inference kama **huduma nyeti inayotumiwa na watumiaji wengi**. Njia za utatuzi au ufuatiliaji zinaweza kufichua maudhui ya prompt, hali ya slot, metadata ya modeli au maelezo ya ndani ya foleni.<sup>[[1]](#references)</sup>

Katika `llama.cpp` ya sasa, `GET /slots` imewezeshwa kwa chaguomsingi lakini kwa kawaida hurejesha vipimo vya uchakataji na mipangilio ya uchukuaji sampuli, si prompt kamili.<sup>[[2]](#references)[[5]](#references)</sup> Kuweka `LLAMA_SERVER_SLOTS_DEBUG` kuwa thamani isiyo sifuri hufichua tena prompt na maandishi yaliyotengenezwa katika majibu ya slot.<sup>[[6]](#references)</sup> Iache bila kuwekwa au iweke sifuri katika mifumo inayotumiwa kwa pamoja; jibu la `/slots` linaloweza kufikiwa pekee halithibitishi kuwa prompt imefichuliwa.<sup>[[6]](#references)[[1]](#references)</sup>

Kwa ajili ya utambuzi na majaribio ya kisanduku cheusi ya programu za uendeshaji modeli zilizo wazi na huduma zinazohusiana za AI, angalia [Huduma za AI za Kujipangia Zilizo Wazi](AI-Exposed-Self-Hosted-AI-Services.md).

- Weka proksi ya kinyume mbele ya seva ya hitimisho na **zuia kwa chaguomsingi**.
- Orodhesha ruhusa tu kwa michanganyiko kamili ya mbinu ya HTTP + njia inayohitajika na mteja/UI.
- Zima sehemu za mwisho za kujichunguza kwenye mfumo wa nyuma wenyewe kila inapowezekana, kwa mfano `llama-server --no-slots`.<sup>[[2]](#references)</sup>
- Funga proksi ya kinyume kwenye `127.0.0.1` na uifikie kupitia usafirishaji ulioidhinishwa kama vile uelekezaji wa mlango wa ndani wa SSH badala ya kuichapisha kwenye LAN.

Mfano wa orodha ya ruhusa kwa nginx:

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

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>Kontena zisizo na root zisizo na mtandao na soketi za UNIX

Ikiwa daemon ya inference inaruhusu kusikiliza kupitia soketi ya UNIX, pendelea hilo badala ya TCP na uendeshe kontena katika **nafasi ya mtandao iliyotengwa bila muunganisho wa mtandao**.<sup>[[9]](#references)</sup>

Mfano wa CUDA unahitaji vipimo vya NVIDIA CDI vilivyotengenezwa na ruhusa za kifaa cha seva pangishi kwa mtumiaji wa kontena aliyepangiwa. Chagua GPU moja mahususi badala ya kukabidhi GPU zote.<sup>[[7]](#references)</sup>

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
- `--network none` huondoa ufichuaji wa TCP/IP unaoingia/unaotoka na kuepuka visaidizi vya hali ya mtumiaji ambavyo kontena zisizo na root zingehitaji vinginevyo.
- Soketi ya UNIX hukuwezesha kutumia ruhusa/ACL za POSIX kwenye njia ya soketi kama safu ya kwanza ya udhibiti wa ufikiaji.
- `--userns=keep-id` na Podman isiyo na root hupunguza athari za kuvunjwa kwa kontena kwa sababu root ya kontena si root ya seva mwenyeji.
- Uwekaji wa modeli wa kusoma tu hupunguza uwezekano wa modeli kuchezewa kutoka ndani ya kontena.

Kwa usambazaji endelevu, vizuizi vilevile vinaweza kuwakilishwa kama vitengo vya Podman Quadlet. Ikiwa ufikiaji wa GPU unakabidhiwa kupitia Container Device Interface, weka vipimo vya kifaa cha CDI kwa upeo mwembamba iwezekanavyo badala ya kufichua kila nodi ya kichapuzi.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>Kupunguza nodi za kifaa cha GPU

Kwa hitimisho linalotumia GPU, faili za `/dev/nvidia*` ni nyuso za mashambulizi za ndani zenye thamani kubwa kwa sababu hufichua vishughulikiaji vikubwa vya kiendeshi vya `ioctl()` na huenda njia za usimamizi wa kumbukumbu ya GPU zinazoshirikiwa.<sup>[[1]](#references)</sup>

- Usiache `/dev/nvidia*` ikiwa inaweza kuandikwa na kila mtu.
- Tumia `NVreg_DeviceFileUID/GID/Mode` na ACL za watumiaji waliopangiwa kwa `/dev/nvidia[0-9]*` na `/dev/nvidiactl`, lakini weka ruhusa kando kwenye `/dev/nvidia-uvm` na `/dev/nvidia-uvm-tools` kwa sababu njia ya uundaji ya `nvidia-modprobe` haisomi vigezo hivyo vya moduli.<sup>[[8]](#references)[[1]](#references)</sup>
- Weka kwenye orodha ya kuzuia moduli zisizohitajika kama vile `nvidia_drm`, `nvidia_modeset`, na `nvidia_peermem` kwenye seva za inference zisizo na kiolesura.
- Pakia mapema moduli zinazohitajika tu wakati wa kuwasha, badala ya kuruhusu runtime kuzitumia `modprobe` inapobidi wakati wa kuanzisha inference.

Mfano wa `/etc/modprobe.d/nvidia-devices.conf` kwa nodi kuu za vifaa vya NVIDIA:<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Usidhani kuwa mipangilio ya moduli iliyo hapo juu imeimarisha usalama wa nodi za UVM. Weka hali yake na ACL za watumiaji waliopangiwa kando kupitia kanuni au huduma ya uundaji wa vifaa, kisha uthibitishe ruhusa zinazotumika baada ya kupakia upya viendeshi na kuwasha upya mfumo.<sup>[[8]](#references)[[1]](#references)</sup>

Jambo moja muhimu la kukagua ni **`/dev/nvidia-uvm`**. Hata kama mzigo wa kazi hautumii `cudaMallocManaged()` moja kwa moja, runtime za CUDA za hivi karibuni bado zinaweza kuhitaji `nvidia-uvm`. Kwa kuwa kifaa hiki kinashirikiwa na hushughulikia usimamizi wa kumbukumbu pepe ya GPU, kichukulie kama eneo linaloweza kusababisha ufichuaji wa data kati ya wapangaji. Ikiwa mfumo wa inference unaunga mkono, mfumo wa Vulkan unaweza kuwa chaguo la kuvutia la kubadilishana faida na hasara, kwa kuwa huenda ukaepusha kabisa kuipa kontena ufikiaji wa `nvidia-uvm`.<sup>[[1]](#references)</sup>

Kwa maelezo kuhusu mipaka ya nafasi za majina na ufikiaji wa vifaa, tazama [Usalama wa Kontena](../linux-hardening/containers-namespaces/container-security/).

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>Uwekaji vizuizi wa LSM kwa michakato ya inference

AppArmor/SELinux/seccomp zinapaswa kutumiwa kama safu za ziada za ulinzi kuzunguka mchakato wa inference:<sup>[[1]](#references)</sup>

- Ruhusu tu maktaba za pamoja, njia za modeli, saraka ya soketi na nodi za vifaa vya GPU zinazohitajika hasa.
- Kataa waziwazi uwezo wenye hatari kubwa kama vile `sys_admin`, `sys_module`, `sys_rawio`, na `sys_ptrace`.
- Weka saraka ya modeli katika hali ya kusomeka pekee na uweke njia zinazoweza kuandikwa kwenye saraka za soketi/cache za runtime pekee.
- Fuatilia kumbukumbu za matukio ya kunyimwa ruhusa, kwa kuwa hutoa taarifa muhimu za ufuatiliaji wa ugunduzi pale seva ya modeli au mzigo wa programu wa baada ya unyonyaji unapojaribu kukwepa tabia inayotarajiwa.

Mfano wa kanuni za AppArmor kwa mchakato wa GPU:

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

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Synacktiv - Uchambuzi wa kina wa usambazaji wa seva ya LLM ya ndani yenye haki chache](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [README ya seva ya llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Quadlet za Podman: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [Vipimo vya CNCF Container Device Interface (CDI)](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)
- [5] [llama.cpp — kuwezesha ufuatiliaji wa nafasi za uchakataji kwa chaguomsingi, kwa jibu la vipimo pekee](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp — usanifishaji wa nafasi za uchakataji na udhibiti wa hali ya utatuzi](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA Container Toolkit — usaidizi wa CDI](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe — uanzishaji wa ruhusa za nodi ya kifaa na uundaji wa UVM](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Podman run — nafasi za majina za mtandao na ufikiaji wa kifaa](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
