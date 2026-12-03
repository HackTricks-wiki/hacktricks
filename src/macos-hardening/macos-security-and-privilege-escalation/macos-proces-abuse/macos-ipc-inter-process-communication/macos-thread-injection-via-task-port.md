# <span class="translation-source-anchor" id="macos-thread-injection-via-task-port"></span>Görev Bağlantı Noktası Üzerinden macOS İş Parçacığı Enjeksiyonu

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="code"></span>Kod

- [https://github.com/bazad/threadexec](https://github.com/bazad/threadexec)
- [https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36](https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36)

## <span class="translation-source-anchor" id="1-thread-hijacking"></span>1. İş Parçacığı Ele Geçirme

Başlangıçta, uzak görevden bir iş parçacığı listesi almak için görev bağlantı noktasında `task_threads()` işlevi çağrılır. Ele geçirmek üzere bir iş parçacığı seçilir. Bu yaklaşım, yeni bir uzak iş parçacığı oluşturmanın `thread_create_running()` işlevini engelleyen azaltım nedeniyle yasak olması bakımından geleneksel kod enjeksiyonu yöntemlerinden ayrılır.<sup>[[1]](#references)</sup>

İş parçacığını denetlemek için `thread_suspend()` çağrılır ve yürütülmesi durdurulur.<sup>[[1]](#references)</sup>

Uzak iş parçacığında izin verilen tek işlemler onu **durdurmak** ve **başlatmak** ile yazmaç değerlerini **almak**/**değiştirmek** tir. Uzak işlev çağrıları, `x0` ile `x7` yazmaçlarına **bağımsız değişkenler** atanıp, `pc` istenen işlevi gösterecek şekilde ayarlanarak ve iş parçacığı yeniden başlatılarak başlatılır. Dönüşten sonra iş parçacığının çökmesini önlemek için dönüşün algılanması gerekir.<sup>[[1]](#references)</sup>

Bir yöntem, işlev çağrısından önce `lr` yazmacını geçersiz bir adrese ayarlayıp `thread_set_exception_ports()` kullanarak uzak iş parçacığı için bir **istisna işleyicisi** kaydetmektir. Bu, işlev yürütüldükten sonra bir istisnayı tetikleyerek istisna bağlantı noktasına ileti gönderir; böylece dönüş değerini kurtarmak için iş parçacığının durumu incelenebilir. Alternatif olarak, Ian Beer’ın *triple_fetch* açığından uyarlanan yöntemde `lr` sonsuz döngüye ayarlanır; ardından `pc` bu komutu gösterene kadar iş parçacığının yazmaçları sürekli izlenir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2-mach-ports-for-communication"></span>2. İletişim için Mach bağlantı noktaları

Sonraki aşama, uzak iş parçacığıyla iletişimi sağlamak için Mach bağlantı noktalarının oluşturulmasını içerir. Bu bağlantı noktaları, görevler arasında istenen gönderme/alma haklarının aktarılmasında önemli rol oynar.<sup>[[1]](#references)</sup>

Çift yönlü iletişim için iki Mach alma hakkı oluşturulur: biri yerel görevde, diğeri uzak görevde. Ardından her bağlantı noktası için bir gönderme hakkı karşı görevine aktarılır ve böylece ileti alışverişi mümkün olur.<sup>[[1]](#references)</sup>

Yerel bağlantı noktasında alma hakkı yerel görevde tutulur. Bağlantı noktası `mach_port_allocate()` ile oluşturulur. Zorluk, bu bağlantı noktasının gönderme hakkını uzak göreve aktarmaktır.<sup>[[1]](#references)</sup>

Bir yöntem, yerel bağlantı noktasına ait gönderme hakkını uzak iş parçacığının `THREAD_KERNEL_PORT` alanına yerleştirmek için `thread_set_special_port()` işlevinden yararlanmaktır. Ardından uzak iş parçacığına, gönderme hakkını almak için `mach_thread_self()` çağrısı yaptırılır.<sup>[[1]](#references)</sup>

Uzak bağlantı noktası için süreç temelde tersine işler. `mach_port_allocate()` dönüş mekanizması nedeniyle uygun olmadığından, uzak iş parçacığına `mach_reply_port()` aracılığıyla bir Mach bağlantı noktası oluşturması söylenir. Bağlantı noktası oluşturulduktan sonra, gönderme hakkı oluşturmak için uzak iş parçacığında `mach_port_insert_right()` çağrılır. Bu hak daha sonra `thread_set_special_port()` kullanılarak çekirdekte saklanır. Yerel göreve dönüldüğünde, uzak görevde yeni ayrılan Mach bağlantı noktasına ait gönderme hakkını edinmek için uzak iş parçacığında `thread_get_special_port()` kullanılır.<sup>[[1]](#references)</sup>

Bu adımlar tamamlandığında Mach bağlantı noktaları oluşturulmuş olur ve çift yönlü iletişimin temeli atılır.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="3-basic-memory-readwrite-primitives"></span>3. Temel Bellek Okuma/Yazma İlkelleri

Bu bölümde, temel bellek okuma/yazma ilkelleri oluşturmak için yürütme ilkelinin kullanımına odaklanılıyor. Bu ilk adımlar, uzaktaki süreç üzerinde daha fazla denetim kazanmak için kritik öneme sahiptir; ancak bu aşamadaki temel işlevlerin kullanım alanı sınırlıdır. Yakında bunlar daha gelişmiş sürümlere yükseltilecek.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory-reading-and-writing-using-the-execute-primitive"></span>execute temel işlevini kullanarak belleği okuma ve yazma

Amaç, belirli işlevleri kullanarak belleği okumak ve yazmaktır. **Belleği okumak** için:

```c
uint64_t read_func(uint64_t *address) {
    return *address;
}
```

**Belleğe yazmak** için:

```c
void write_func(uint64_t *address, uint64_t value) {
    *address = value;
}
```

Bu işlevler aşağıdaki assembly koduna karşılık gelir:

```
_read_func:
    ldr x0, [x0]
    ret
_write_func:
    str x1, [x0]
    ret
```

### <span class="translation-source-anchor" id="identifying-suitable-functions"></span>Uygun işlevleri belirleme

Yaygın kitaplıkların taranması, bu işlemler için uygun adayları ortaya çıkardı:<sup>[[1]](#references)</sup>

1. **Belleği okuma — `property_getName()`** (libobjc):

```c
const char *property_getName(objc_property_t prop) {
    return prop->name;
}
```

2. **Belleğe yazma — `_xpc_int64_set_value()`** (libxpc):

```c
__xpc_int64_set_value:
    str x1, [x0, #0x18]
    ret
```

İstenilen bir adrese 64 bit yazma yapmak için:

```c
_xpc_int64_set_value(address - 0x18, value);
```

Bu temel işlevler belirlendiğine göre, uzaktaki süreci denetlemede önemli bir ilerleme sağlayacak paylaşımlı belleği oluşturmaya geçilebilir.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="4-shared-memory-setup"></span>4. Paylaşımlı Belleği Ayarlama

Amaç, yerel ve uzak görevler arasında paylaşımlı bellek oluşturarak veri aktarımını kolaylaştırmak ve birden fazla bağımsız değişken alan işlevlerin çağrılmasını sağlamaktır. Bu yaklaşım, `libxpc` kitaplığından ve Mach bellek girişlerini temel alan `OS_xpc_shmem` nesne türünden yararlanır.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="process-overview"></span>Sürece genel bakış

1. **Bellek ayırma**
   * Paylaşım için `mach_vm_allocate()` kullanarak bellek ayırın.  
   * Ayrılan bölge için bir `OS_xpc_shmem` nesnesi oluşturmak üzere `xpc_shmem_create()` kullanın.
2. **Uzak süreçte paylaşımlı bellek oluşturma**
   * Uzak süreçte `OS_xpc_shmem` nesnesi için bellek ayırın (`remote_malloc`).  
   * Yerel şablon nesnesini kopyalayın; gömülü Mach gönderme hakkının `0x18` uzaklığındaki düzeltmesi yine de gereklidir.
3. **Mach bellek girişini düzeltme**
   * `thread_set_special_port()` ile bir gönderme hakkı ekleyin ve `0x18` alanının üzerine uzak girişin adını yazın.
4. **Son işlemler**
   * Uzak nesneyi doğrulayın ve `xpc_shmem_remote()` için uzak çağrı yaparak eşleyin.

## <span class="translation-source-anchor" id="5-achieving-full-control"></span>5. Tam Denetimi Ele Geçirme

Keyfî kod yürütme ve paylaşımlı bellek üzerinden arka kanal kullanılabilir olduğunda hedef süreci fiilen kontrolünüz altına almış olursunuz:<sup>[[1]](#references)</sup>

* **Keyfî bellek okuma/yazma** — yerel ve paylaşımlı bölgeler arasında `memcpy()` kullanın.  
* **8’den fazla bağımsız değişkenle işlev çağrıları** — arm64 çağrı kuralına göre fazladan bağımsız değişkenleri yığına yerleştirin.  
* **Mach bağlantı noktası aktarımı** — hakları, önceden oluşturulmuş bağlantı noktaları üzerinden Mach iletileriyle aktarın.  
* **Dosya tanımlayıcısı aktarımı** — fileport’lardan yararlanın (*triple_fetch*’e bakın).

Tüm bunlar, kolayca yeniden kullanılabilmesi için [`threadexec`](https://github.com/bazad/threadexec) kitaplığında bir araya getirilmiştir.

---

## <span class="translation-source-anchor" id="6-apple-silicon-arm64e-nuances"></span>6. Apple Silicon (arm64e) ile İlgili Ayrıntılar

Apple Silicon aygıtlarında (arm64e) **İşaretçi Kimlik Doğrulama Kodları (PAC)** , tüm dönüş adreslerini ve pek çok işlev işaretçisini korur. *Mevcut kodu yeniden kullanan* iş parçacığı ele geçirme teknikleri çalışmaya devam eder; çünkü `lr`/`pc` içindeki özgün değerler zaten geçerli PAC imzaları taşır. Saldırganın denetimindeki belleğe dallanmaya çalıştığınızda sorunlar ortaya çıkar:

1. Hedefin içinde yürütülebilir bellek ayırın (uzak `mach_vm_allocate` + `mprotect(PROT_EXEC)`).
2. Yükünüzü kopyalayın.
3. İşaretçiyi *uzak* süreçte imzalayın:

```c
uint64_t ptr = (uint64_t)payload;
ptr = ptrauth_sign_unauthenticated((void*)ptr, ptrauth_key_asia, 0);
```

4. Ele geçirilmiş iş parçacığının durumunda `pc = ptr` ayarlayın.

Alternatif olarak, mevcut gadget’ları/işlevleri zincirleyerek PAC uyumluluğunu koruyun (geleneksel ROP).

## <span class="translation-source-anchor" id="7-detection--hardening-with-endpointsecurity"></span>7. EndpointSecurity ile Tespit ve Güçlendirme

**EndpointSecurity (ES)** çatısı, savunmacıların iş parçacığı enjeksiyonu girişimlerini gözlemlemesine veya engellemesine olanak tanıyan çekirdek olaylarını sunar:

* `ES_EVENT_TYPE_AUTH_GET_TASK` – bir süreç başka bir görevin bağlantı noktası için istekte bulunduğunda tetiklenir (ör. `task_for_pid()`).
* `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE` – bir iş parçacığı *farklı* bir görevde oluşturulduğunda bildirilir.<sup>[[3]](#references)</sup>
* `ES_EVENT_TYPE_NOTIFY_THREAD_SET_STATE` (macOS 14 Sonoma’da eklendi) – mevcut bir iş parçacığının kayıtlarının değiştirilmesini belirtir.

Uzak iş parçacığı olaylarını yazdıran minimal bir Swift istemcisi:

```swift
import EndpointSecurity

let client = try! ESClient(subscriptions: [.notifyRemoteThreadCreate]) {
    (_, msg) in
    if let evt = msg.remoteThreadCreate {
        print("[ALERT] remote thread in pid \(evt.target.pid) by pid \(evt.thread.pid)")
    }
}
RunLoop.main.run()
```

**osquery** ≥ 5.8 ile sorgulama:

```sql
SELECT target_pid, source_pid, target_path
FROM es_process_events
WHERE event_type = 'REMOTE_THREAD_CREATE';
```

### <span class="translation-source-anchor" id="hardened-runtime-considerations"></span>Sertleştirilmiş çalışma zamanı hakkında dikkat edilmesi gerekenler

Uygulamanızı **olmayan** `com.apple.security.get-task-allow` yetkisiyle dağıtmak, root olmayan saldırganların uygulamanın görev bağlantı noktasını edinmesini önler. Sistem Bütünlüğü Koruması (SIP) birçok Apple ikilisini korumaya devam eder; ancak üçüncü taraf yazılımların bu korumadan açıkça çıkması gerekir.

## <span class="translation-source-anchor" id="8-recent-public-tooling-2023-2025"></span>8. Yakın Dönemdeki Herkese Açık Araçlar (2023-2025)

| Araç | Yıl | Açıklamalar |
|------|------|---------|
| [`task_vaccine`](https://github.com/rodionovd/task_vaccine) | 2023 | Ventura/Sonoma’da PAC farkındalıklı iş parçacığı ele geçirmeyi gösteren kompakt PoC<sup>[[2]](#references)</sup> |
| `remote_thread_es` | 2024 | Birçok EDR sağlayıcısının `REMOTE_THREAD_CREATE` olaylarını ortaya çıkarmak için kullandığı EndpointSecurity yardımcısı |

> Bu projelerin kaynak kodunu okumak, macOS 13/14’te sunulan API değişikliklerini anlamak ve Intel ↔ Apple Silicon arasında uyumluluğu korumak açısından yararlıdır.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [task_threads() kullanarak platform ikilisi kısıtlamalarını aşma - bazad.github.io](https://bazad.github.io/2018/10/bypassing-platform-binary-task-threads/)
- [2] [rodionovd/görev_aşısı - GitHub](https://github.com/rodionovd/task_vaccine)
- [3] [ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE - Apple Geliştirici Belgeleri](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_remote_thread_create)

{{#include ../../../../banners/hacktricks-training.md}}
