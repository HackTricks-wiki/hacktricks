# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Kendi Sunucunuzda Barındırılan LLM Çıkarımını Güçlendirme

{{#include ../banners/hacktricks-training.md}}

Gizli veriler için yerel bir LLM sunucusu çalıştırmak, bulutta barındırılan API’lerden farklı bir saldırı yüzeyi oluşturur: çıkarım/hata ayıklama uç noktaları istemleri sızdırabilir, sunum yığını genellikle bir ters proxy sunar ve GPU aygıt düğümleri geniş `ioctl()` yüzeylerine erişim sağlar. Şirket içinde çalışan bir çıkarım hizmetini değerlendiriyor veya devreye alıyorsanız, en azından aşağıdaki noktaları gözden geçirin.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Hata ayıklama ve izleme uç noktaları üzerinden istem sızıntısı

Çıkarım API’sini **birden fazla kullanıcıya hizmet veren hassas bir servis** olarak değerlendirin. Hata ayıklama veya izleme rotaları; istem içeriğini, slot durumunu, model meta verilerini ya da dahili kuyruk bilgilerini açığa çıkarabilir.<sup>[[1]](#references)</sup>

Güncel `llama.cpp` sürümünde `GET /slots` varsayılan olarak etkindir ancak normalde işleme ölçümlerini ve örnekleme ayarlarını döndürür, tam istemleri değil.<sup>[[2]](#references)[[5]](#references)</sup> `LLAMA_SERVER_SLOTS_DEBUG` değişkeninin sıfırdan farklı bir değere ayarlanması, istem ve oluşturulan metni slot yanıtlarında yeniden görünür hâle getirir.<sup>[[6]](#references)</sup> Paylaşımlı dağıtımlarda bu değişkeni ayarlamayın veya sıfır olarak bırakın; `/slots` yanıtına erişilebilmesi tek başına istemlerin açığa çıktığını kanıtlamaz.<sup>[[6]](#references)[[1]](#references)</sup>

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

Çıkarım arka plan programı bir UNIX soketini dinlemeyi destekliyorsa TCP yerine bunu tercih edin ve kapsayıcıyı **ağ bağlantısı olmayan yalıtılmış bir ağ ad alanında** çalıştırın.<sup>[[9]](#references)</sup>

CUDA örneği, oluşturulmuş bir NVIDIA CDI belirtimi ve eşlenen kapsayıcı kullanıcısı için ana makine aygıtı izinleri gerektirir. Tüm GPU’ları devretmek yerine tek bir GPU’yu açıkça seçin.<sup>[[7]](#references)</sup>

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
- `--network none`, gelen/giden TCP/IP erişimini kaldırır ve ayrıcalıksız kapsayıcıların aksi takdirde ihtiyaç duyacağı kullanıcı alanı yardımcılarını devre dışı bırakır.
- UNIX soketi, ilk erişim denetimi katmanı olarak soket yolunda POSIX izinlerini/ACL’lerini kullanmanıza olanak tanır.
- `--userns=keep-id` ve ayrıcalıksız Podman, kapsayıcıdan kaçışın etkisini azaltır; çünkü kapsayıcıdaki root, ana makinedeki root değildir.
- Salt okunur model bağlamaları, kapsayıcı içinden modelin kurcalanması olasılığını azaltır.

Kalıcı dağıtımlarda aynı kısıtlamalar Podman Quadlet birimleri olarak da tanımlanabilir. GPU erişimi Container Device Interface üzerinden devrediliyorsa, tüm hızlandırıcı düğümlerini açığa çıkarmak yerine CDI aygıt belirtimini olabildiğince dar tutun.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>GPU aygıt düğümlerini en aza indirme

GPU destekli çıkarımda `/dev/nvidia*` dosyaları, geniş sürücü `ioctl()` işleyicilerini ve muhtemelen paylaşılan GPU bellek yönetimi yollarını açığa çıkardıkları için yerel saldırı yüzeyleri arasında yüksek değere sahiptir.<sup>[[1]](#references)</sup>

- `/dev/nvidia*` dosyalarını herkes tarafından yazılabilir durumda bırakmayın.
- `NVreg_DeviceFileUID/GID/Mode` ve `/dev/nvidia[0-9]*` ile `/dev/nvidiactl` için eşlenmiş kullanıcı ACL’lerini kullanın; ancak `/dev/nvidia-uvm` ve `/dev/nvidia-uvm-tools` izinlerini ayrı olarak uygulayın, çünkü bu aygıtların `nvidia-modprobe` tarafından oluşturulma yolu söz konusu modül parametrelerini okumaz.<sup>[[8]](#references)[[1]](#references)</sup>
- Başsız çıkarım sunucularında `nvidia_drm`, `nvidia_modeset` ve `nvidia_peermem` gibi gereksiz modülleri kara listeye alın.
- Çalışma zamanının çıkarım başlatılırken modülleri fırsat buldukça `modprobe` ile yüklemesine izin vermek yerine, önyükleme sırasında yalnızca gerekli modülleri önceden yükleyin.

Ana NVIDIA aygıt düğümleri için örnek `/etc/modprobe.d/nvidia-devices.conf`:<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Yukarıdaki modül ayarlarının UVM düğümlerini güvenli hâle getirdiğini varsaymayın. İzin kiplerini ve eşlenmiş kullanıcı ACL’lerini bir aygıt oluşturma kuralı veya hizmeti aracılığıyla ayrıca uygulayın; ardından sürücü yeniden yüklendikten ve sistem yeniden başlatıldıktan sonra geçerli izinleri doğrulayın.<sup>[[8]](#references)[[1]](#references)</sup>

Önemli bir inceleme noktası **`/dev/nvidia-uvm`** aygıtıdır. İş yükü açıkça `cudaMallocManaged()` kullanmasa bile, güncel CUDA çalışma zamanları yine de `nvidia-uvm` gerektirebilir. Bu aygıt paylaşıldığı ve GPU sanal bellek yönetimini üstlendiği için, onu kiracılar arası veri ifşasına yol açabilecek bir yüzey olarak değerlendirin. Çıkarım arka ucu destekliyorsa Vulkan arka ucu ilginç bir ödün olabilir; çünkü `nvidia-uvm` aygıtının kapsayıcıya hiç açılmasını önleyebilir.<sup>[[1]](#references)</sup>

Temel ad alanı ve aygıt erişimi sınırları için [Konteyner Güvenliği](../linux-hardening/containers-namespaces/container-security/) bölümüne bakın.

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
- [5] [llama.cpp — yuva izlemeyi varsayılan olarak yalnızca ölçümleri içeren bir yanıtla etkinleştirme](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp — yuva serileştirme ve hata ayıklama modu denetimi](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA Container Toolkit — CDI desteği](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe — aygıt düğümü izinlerinin başlatılması ve UVM oluşturma](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Podman run — ağ ad alanları ve aygıt erişimi](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
