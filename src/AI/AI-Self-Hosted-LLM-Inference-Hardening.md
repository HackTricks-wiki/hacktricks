# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Kendi Sunucunuzda Barındırılan LLM Çıkarımını Güçlendirme

{{#include ../banners/hacktricks-training.md}}

Gizli veriler için yerel bir LLM sunucusu çalıştırmak, bulutta barındırılan API’lerden farklı bir saldırı yüzeyi oluşturur: çıkarım/hata ayıklama uç noktaları istemleri sızdırabilir, sunum yığını genellikle bir ters proxy sunar ve GPU aygıt düğümleri geniş `ioctl()` yüzeylerine erişim sağlar. Şirket içinde çalışan bir çıkarım hizmetini değerlendiriyor veya devreye alıyorsanız, en azından aşağıdaki noktaları gözden geçirin.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Hata ayıklama ve izleme uç noktaları üzerinden istem sızıntısı

Çıkarım API’sini **birden çok kullanıcıya açık hassas bir hizmet** olarak ele alın. Hata ayıklama veya izleme yolları istem içeriklerini, yuva durumunu, model meta verilerini ya da dahili kuyruk bilgilerini açığa çıkarabilir. `llama.cpp` içinde `/slots` uç noktası özellikle hassastır; yuva başına durumu açığa çıkarır ve yalnızca yuvaları inceleme/yönetme amacıyla kullanılır.<sup>[[1]](#references)</sup>

Açığa çıkmış model çalıştırıcılarının ve ilgili yapay zekâ hizmetlerinin kara kutu parmak izi çıkarma ve test işlemleri için [İnternete Açık, Kendi Barındırdığınız Yapay Zekâ Hizmetleri](AI-Exposed-Self-Hosted-AI-Services.md) sayfasına bakın.

- Çıkarım sunucusunun önüne bir ters proxy koyun ve **varsayılan olarak reddedin**.
- Yalnızca istemci/kullanıcı arayüzünün ihtiyaç duyduğu kesin HTTP yöntemi + yol birleşimlerine izin verin.
- Mümkün olduğunda arka uçtaki inceleme uç noktalarını devre dışı bırakın; örneğin `llama-server --no-slots`.<sup>[[2]](#references)</sup>
- Ters proxy’yi `127.0.0.1` adresine bağlayın ve yerel ağda yayımlamak yerine SSH yerel bağlantı noktası yönlendirme gibi kimlik doğrulamalı bir taşıma yöntemiyle erişime açın.

nginx için izin listesi örneği:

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

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>Ağsız ve UNIX soketli, ayrıcalıksız kapsayıcılar

Çıkarım arka plan programı UNIX soketini dinlemeyi destekliyorsa TCP yerine bunu tercih edin ve kapsayıcıyı **ağ yığını olmadan** çalıştırın:<sup>[[1]](#references)</sup>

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
- `--network none`, gelen/giden TCP/IP erişimini kaldırır ve ayrıcalıksız kapsayıcıların aksi takdirde ihtiyaç duyacağı kullanıcı alanı yardımcılarını devre dışı bırakır.
- UNIX soketi, ilk erişim denetimi katmanı olarak soket yolunda POSIX izinlerini/ACL’lerini kullanmanıza olanak tanır.
- `--userns=keep-id` ve ayrıcalıksız Podman, kapsayıcıdan kaçışın etkisini azaltır; çünkü kapsayıcıdaki root, ana makinedeki root değildir.
- Salt okunur model bağlamaları, kapsayıcı içinden modelin kurcalanması olasılığını azaltır.

Kalıcı dağıtımlarda aynı kısıtlamalar Podman Quadlet birimleri olarak da tanımlanabilir. GPU erişimi Container Device Interface üzerinden devrediliyorsa, tüm hızlandırıcı düğümlerini açığa çıkarmak yerine CDI aygıt belirtimini olabildiğince dar tutun.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>GPU aygıt düğümlerini en aza indirme

GPU destekli çıkarımda `/dev/nvidia*` dosyaları, geniş sürücü `ioctl()` işleyicilerini ve muhtemelen paylaşılan GPU bellek yönetimi yollarını açığa çıkardıkları için yerel saldırı yüzeyleri arasında yüksek değere sahiptir.<sup>[[1]](#references)</sup>

- `/dev/nvidia*` dosyalarını herkes tarafından yazılabilir durumda bırakmayın.
- Yalnızca eşlenmiş kapsayıcı UID’sinin bu aygıtları açabilmesi için `nvidia`, `nvidiactl` ve `nvidia-uvm` aygıtlarını `NVreg_DeviceFileUID/GID/Mode`, udev kuralları ve ACL’lerle kısıtlayın.
- Başsız çıkarım sunucularında `nvidia_drm`, `nvidia_modeset` ve `nvidia_peermem` gibi gereksiz modülleri kara listeye alın.
- Çalışma zamanının çıkarım başlatılırken modülleri fırsat buldukça `modprobe` ile yüklemesine izin vermek yerine, önyükleme sırasında yalnızca gerekli modülleri önceden yükleyin.

Example:

```bash
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Önemli bir inceleme noktası **`/dev/nvidia-uvm`** aygıtıdır. İş yükü açıkça `cudaMallocManaged()` kullanmasa bile, güncel CUDA çalışma zamanları yine de `nvidia-uvm` gerektirebilir. Bu aygıt paylaşıldığı ve GPU sanal bellek yönetimini üstlendiği için, onu kiracılar arası veri ifşasına yol açabilecek bir yüzey olarak değerlendirin. Çıkarım arka ucu destekliyorsa Vulkan arka ucu ilginç bir ödün olabilir; çünkü `nvidia-uvm` aygıtının kapsayıcıya hiç açılmasını önleyebilir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>Çıkarım çalışanları için LSM kısıtlaması

Çıkarım sürecine ek bir savunma katmanı sağlamak için AppArmor/SELinux/seccomp kullanılmalıdır:<sup>[[1]](#references)</sup>

- Yalnızca gerçekten gerekli olan paylaşılan kitaplıklara, model yollarına, soket dizinine ve GPU aygıt düğümlerine izin verin.
- `sys_admin`, `sys_module`, `sys_rawio` ve `sys_ptrace` gibi yüksek riskli yetenekleri açıkça reddedin.
- Model dizinini salt okunur tutun ve yazılabilir yolları yalnızca çalışma zamanı soket/önbellek dizinleriyle sınırlandırın.
- Model sunucusu veya istismar sonrası bir yük beklenen davranış sınırlarının dışına çıkmaya çalıştığında, erişim engelleme günlükleri yararlı tespit telemetrisi sağladığından bunları izleyin.

GPU destekli bir çalışan için örnek AppArmor kuralları:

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

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Synacktiv - Şirket içi, düşük ayrıcalıklı bir LLM sunucusunun dağıtımına derinlemesine bakış](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [llama.cpp sunucu README dosyası](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Podman quadlet'leri: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [CNCF Container Device Interface (CDI) belirtimi](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)

{{#include ../banners/hacktricks-training.md}}
