# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>macOS xpc_connection_get_audit_token Saldırısı

{{#include ../../../../../../banners/hacktricks-training.md}}

**Daha fazla bilgi için orijinal gönderiye bakın:** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/). Bu bir özettir:<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mach-messages-basic-info"></span>Mach İletileri Hakkında Temel Bilgiler

Mach iletilerinin ne olduğunu bilmiyorsanız şu sayfaya göz atın:


{{#ref}}
../../
{{#endref}}

Şimdilik şunu hatırlayın ([buradaki tanım](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>\
Mach iletileri, mach çekirdeğine yerleşik, **tek alıcılı, çok göndericili bir iletişim** kanalı olan bir _mach bağlantı noktası_ üzerinden gönderilir. **Birden fazla süreç** bir mach bağlantı noktasına ileti gönderebilir, ancak herhangi bir anda **bu noktadan yalnızca tek bir süreç ileti okuyabilir**. Dosya tanımlayıcıları ve soketler gibi, mach bağlantı noktaları da çekirdek tarafından ayrılır ve yönetilir; süreçler yalnızca, kullanmak istedikleri mach bağlantı noktalarını çekirdeğe bildirmek için kullanabilecekleri bir tamsayı görür.

## <span class="translation-source-anchor" id="xpc-connection"></span>XPC Bağlantısı

Bir XPC bağlantısının nasıl kurulduğunu bilmiyorsanız şuraya göz atın:


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>Güvenlik Açığının Özeti

Bilmeniz gereken ilginç nokta, **XPC soyutlamasının bire bir bağlantı olmasıdır**; ancak bu, **birden fazla göndericiye sahip olabilen** bir teknolojiyi temel alır, yani:

- Mach bağlantı noktaları tek alıcılı, **çok göndericili** yapıdadır.
- Bir XPC bağlantısının denetim belirteci, **en son alınan iletiden kopyalanan denetim belirtecidir**.
- Bir XPC bağlantısının **denetim belirtecini** edinmek, birçok **güvenlik denetimi** için kritik önemdedir.<sup>[[1]](#references)</sup>

Önceki durum kulağa umut verici gelse de bunun sorun yaratmayacağı bazı senaryolar vardır ([buradan](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>

- Denetim belirteçleri, bir bağlantının kabul edilip edilmeyeceğine karar vermek için genellikle yetkilendirme denetimlerinde kullanılır. Bu işlem hizmet bağlantı noktasına gönderilen bir iletiyle yapıldığından, **henüz bir bağlantı kurulmuş değildir**. Bu bağlantı noktasına gönderilen diğer iletiler, ek bağlantı istekleri olarak ele alınır. Dolayısıyla, **bağlantı kabul edilmeden önce yapılan denetimler güvenlik açığına karşı savunmasız değildir** (bu aynı zamanda `-listener:shouldAcceptNewConnection:` içinde denetim belirtecinin güvenli olduğu anlamına gelir). Bu nedenle **belirli eylemleri doğrulayan XPC bağlantılarını** arıyoruz.
- XPC olay işleyicileri eşzamanlı olarak çalıştırılır. Bu, eşzamanlı dağıtım kuyruklarında bile bir ileti için olay işleyicisinin, sonraki ileti için çağrılmadan önce tamamlanması gerektiği anlamına gelir. Bu nedenle bir **XPC olay işleyicisinin içindeyken denetim belirteci** , diğer normal (yanıt olmayan!) iletiler tarafından üzerine yazılamaz.<sup>[[1]](#references)</sup>

Bunun istismar edilebileceği iki farklı yöntem:

1. Variant1:
   - **İstismar eden** , **A** hizmetine ve **B** hizmetine **bağlanır**
     - **B** hizmeti, kullanıcının çağırmasına izin verilmeyen **ayrıcalıklı bir işlevselliği** A hizmetinde çağırabilir
   - **A** hizmeti, **`xpc_connection_get_audit_token`** işlevini, bir bağlantının _**olay işleyicisinin içinde değil**_ **`dispatch_async`** içindeki bir bağlantının **olay işleyicisi**
     - Bu nedenle, olay işleyicisinin dışında eşzamansız olarak dağıtıldığından **farklı** bir ileti **Denetim Belirteci'nin üzerine yazabilir** .
   - İstismar, **A hizmetine ait SEND hakkını B hizmetine** aktarır.
     - Böylece **B** hizmeti, **A** hizmetine **iletileri** gerçekten **gönderiyor** olacaktır.
   - **İstismar** , **ayrıcalıklı eylemi** **çağırmaya** çalışır. Bir RC'de **A** hizmeti, **eylemin** yetkilendirmesini **denetlerken** **B hizmeti Denetim Belirteci'nin üzerine yazdı** (böylece istismara ayrıcalıklı eylemi çağırma erişimi sağlanır).
2. Varyant 2:
   - **B** hizmeti, kullanıcının çağırmasına izin verilmeyen **ayrıcalıklı bir işlevselliği** A hizmetinde çağırabilir
   - İstismar **A hizmetine** bağlanır; A, istismara belirli bir **yeniden oynatma** **bağlantı noktasında** yanıt bekleyen bir **ileti** **gönderir** .
   - İstismar, **B** **hizmetine bu yanıt bağlantı noktasını** içeren bir ileti gönderir.
   - **B hizmeti yanıt verdiğinde**, iletiyi **A hizmetine gönderir**, **oysa** **istismar** , ayrı bir **A hizmetine ileti** göndererek **ayrıcalıklı bir işlevselliğe erişmeye** çalışır ve B hizmetinin yanıtının tam doğru anda (Yarış Durumu) Denetim Belirteci'nin üzerine yazmasını bekler.

## Varyant 1: xpc_connection_get_audit_token işlevini bir olay işleyicisinin dışında çağırma <a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Scenario:

- Bağlanabildiğimiz iki Mach hizmeti: **`A`** ve **`B`** (bu, korumalı alan profilini ve bağlantıyı kabul etmeden önce yapılan yetkilendirme denetimlerini temel alır).
- _**A**_ , **`B`** 'nin geçebileceği (ancak uygulamamızın geçemeyeceği) belirli bir eylem için **yetkilendirme denetimine** sahip olmalıdır.
  - Örneğin, B'nin bazı **yetkileri** varsa veya **root** olarak çalışıyorsa, A'dan ayrıcalıklı bir eylem gerçekleştirmesini istemesine izin verilebilir.
- Bu yetkilendirme denetimi için **`A`** , denetim belirtecini eşzamansız olarak alır; örneğin **`dispatch_async`** içinden `xpc_connection_get_audit_token` çağrısı yaparak.

> [!CAUTION]
> Bu durumda saldırgan, **Yarış Durumu** tetikleyerek birkaç kez **istismar** oluşturabilir ve bu istismar **A'dan bir eylemi gerçekleştirmesini ister** B'ye **`A`'ya ileti göndertirken** bunu birkaç kez yapar. Yarış durumu **başarılı** olduğunda, **B** 'nin **denetim belirteci** , A'nın **istismarımızın** isteğini **işlediği** **sırada** belleğe kopyalanır; böylece istismar **yalnızca B'nin isteyebileceği ayrıcalıklı eyleme erişim** kazanır.

Bu durumda **`A`** , `smd`; **`B`** ise `diagnosticd` idi. smb'den [`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc) işlevi, yeni bir ayrıcalıklı yardımcı araç yüklemek için kullanılabilir (**root** olarak). **root olarak çalışan bir işlem** **smd** ile iletişim kurarsa başka hiçbir denetim yapılmaz.

Bu nedenle, **B** hizmeti **`diagnosticd`** 'dir; çünkü **root** olarak çalışır ve bir işlemi **izlemek** için kullanılabilir, dolayısıyla izleme başladıktan sonra saniyede **birden fazla ileti gönderir.**

Saldırıyı gerçekleştirmek için:

1. Standart XPC protokolünü kullanarak `smd` adlı hizmete bir **bağlantı** başlatın.
2. `diagnosticd`'ye ikincil bir **bağlantı** kurun. Normal prosedürün aksine, istemci portunun gönderme hakkı, iki yeni Mach portu oluşturup göndermek yerine `smd` bağlantısıyla ilişkili **gönderme hakkının** bir kopyasıyla değiştirilir.
3. Sonuç olarak, XPC iletileri `diagnosticd`'ye yönlendirilebilir; ancak `diagnosticd`'den gelen yanıtlar `smd`'ye yönlendirilir. `smd` açısından, hem kullanıcıdan hem de `diagnosticd`'den gelen iletiler aynı bağlantıdan geliyormuş gibi görünür.

![Sömürü sürecini gösteren görsel](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. Sonraki adımda `diagnosticd`'ye seçilen bir işlemi (muhtemelen kullanıcının kendi işlemini) izlemeye başlaması talimatı verilir. Aynı anda `smd`'ye çok sayıda sıradan 1004 iletisi gönderilir. Buradaki amaç, yükseltilmiş ayrıcalıklara sahip bir araç yüklemektir.
5. Bu eylem, `handle_bless` işlevinde bir yarış koşulunu tetikler. Zamanlama kritik önemdedir: `xpc_connection_get_pid` işlev çağrısı, kullanıcının işleminin PID'sini döndürmelidir (çünkü ayrıcalıklı araç kullanıcının uygulama paketinde bulunur). Ancak `xpc_connection_get_audit_token` işlevi, özellikle `connection_is_authorized` alt yordamında, `diagnosticd`'ye ait denetim belirtecini referans almalıdır.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>Varyant 2: yanıt yönlendirme

XPC (Süreçler Arası İletişim) ortamında, olay işleyicileri eşzamanlı çalışmasa da yanıt iletilerinin işlenmesi kendine özgü bir davranış sergiler. Özellikle, yanıt bekleyen ileti göndermek için iki farklı yöntem vardır:

1. **`xpc_connection_send_message_with_reply`**: Burada XPC iletisi belirlenmiş bir kuyrukta alınır ve işlenir.
2. **`xpc_connection_send_message_with_reply_sync`**: Buna karşılık, bu yöntemde XPC iletisi geçerli gönderim kuyruğunda alınır ve işlenir.

Bu ayrım çok önemlidir; çünkü **yanıt paketlerinin XPC olay işleyicisi çalışırken eşzamanlı olarak ayrıştırılması** olasılığını doğurur. Dikkat çekici biçimde, `_xpc_connection_set_creds` denetim belirtecinin kısmen üzerine yazılmasını önlemek için kilitleme uygular; ancak bu korumayı bağlantı nesnesinin tamamına yaymaz. Sonuç olarak, bir paketin ayrıştırılması ile olay işleyicisinin çalıştırılması arasındaki sürede denetim belirtecinin değiştirilebildiği bir güvenlik açığı oluşur.

Bu güvenlik açığından yararlanmak için aşağıdaki kurulum gerekir:

- Her ikisi de bağlantı kurabilen, **`A`** ve **`B`** olarak adlandırılan iki Mach hizmeti.
- **`A`** hizmeti, yalnızca **`B`** 'nin gerçekleştirebileceği (kullanıcının uygulamasının gerçekleştiremeyeceği) belirli bir eylem için yetkilendirme denetimi içermelidir.
- **`A`** hizmeti, yanıt bekleyen bir ileti göndermelidir.
- Kullanıcı, **`B`** 'ye yanıt vereceği bir mesaj gönderebilir.

İstismar süreci aşağıdaki adımları içerir:

1. **`A`** hizmetinin yanıt bekleyen bir mesaj göndermesini bekleyin.
2. **`A`**'ya doğrudan yanıt vermek yerine, yanıt portu ele geçirilir ve **`B`** hizmetine mesaj göndermek için kullanılır.
3. Daha sonra, yasak eylemi içeren bir ileti gönderilir ve bunun **`B`**'den gelen yanıtla eşzamanlı olarak işlenmesi beklenir.<sup>[[1]](#references)</sup>

Aşağıda açıklanan saldırı senaryosunun görsel bir temsili yer almaktadır:

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="discovery-problems"></span>Keşif Sorunları

- **Kullanım Örneklerini Bulmadaki Zorluklar**: `xpc_connection_get_audit_token` kullanım örneklerini aramak, hem statik hem de dinamik analizde zorluydu.
- **Yöntem**: Olay işleyicilerinden kaynaklanmayan çağrıları filtrelemek için Frida, `xpc_connection_get_audit_token` işlevine kanca atmak amacıyla kullanıldı. Ancak bu yöntem yalnızca kancanın uygulandığı süreçle sınırlıydı ve etkin kullanım gerektiriyordu.
- **Analiz Araçları**: Ulaşılabilir Mach hizmetlerini incelemek için IDA/Ghidra gibi araçlar kullanıldı, ancak süreç zaman alıyordu ve dyld paylaşımlı önbelleğini içeren çağrılar nedeniyle karmaşıklaşıyordu.
- **Betik Yazma Sınırlamaları**: `dispatch_async` bloklarından `xpc_connection_get_audit_token` çağrılarına yönelik analiz için betik yazma girişimleri, blokları ayrıştırmanın karmaşıklığı ve dyld paylaşımlı önbelleğiyle etkileşimler nedeniyle sekteye uğradı.<sup>[[1]](#references)</sup>

## Düzeltme <a href="#the-fix" id="the-fix"></a>

- **Bildirilen Sorunlar**: `smd` içinde bulunan genel ve özel sorunları açıklayan bir rapor Apple'a sunuldu.
- **Apple'ın Yanıtı**: Apple, `smd` içindeki sorunu `xpc_connection_get_audit_token` yerine `xpc_dictionary_get_audit_token` kullanarak giderdi.<sup>[[1]](#references)[[2]](#references)</sup>
- **Düzeltmenin Niteliği**: `xpc_dictionary_get_audit_token` işlevi, denetim belirtecini alınan XPC mesajına bağlı mach mesajından doğrudan aldığı için güvenli kabul edilir. Ancak `xpc_connection_get_audit_token` gibi genel API'nin bir parçası değildir.
- **Daha Kapsamlı Bir Düzeltmenin Olmaması**: Apple'ın, örneğin bağlantının kaydedilmiş denetim belirteciyle eşleşmeyen mesajları yok saymak gibi daha kapsamlı bir düzeltmeyi neden uygulamadığı hâlâ belirsiz. Bazı senaryolarda (ör. `setuid` kullanımı) denetim belirtecinin meşru biçimde değişebilmesi bu konuda etkili olmuş olabilir.
- **Mevcut Durum**: Sorun iOS 17 ve macOS 14'te devam ediyor ve bu durum, sorunu belirleyip anlamaya çalışanlar için zorluk oluşturuyor.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>Pratikte savunmasız kod yollarını bulma (2024–2025)

Bu hata sınıfı için XPC hizmetlerini denetlerken, mesajın olay işleyicisinin dışında veya yanıt işleme sırasında eşzamanlı olarak gerçekleştirilen yetkilendirmeye odaklanın.

Statik triyaj ipuçları:
- `xpc_connection_get_audit_token` çağrılarına, `dispatch_async`/`dispatch_after` aracılığıyla sıraya alınan bloklardan veya ileti işleyicisinin dışında çalışan diğer işçi kuyruklarından erişilebiliyor mu diye arayın.
- Bağlantı başına ve ileti başına durumu karıştıran yetkilendirme yardımcılarını arayın (ör. PID'yi `xpc_connection_get_pid` işlevinden, ancak denetim belirtecini `xpc_connection_get_audit_token` işlevinden alma).
- NSXPC kodunda, denetimlerin `-listener:shouldAcceptNewConnection:` içinde yapıldığını veya ileti başına yapılan denetimlerde uygulamanın ileti başına bir denetim belirteci kullandığını (ör. alt düzey kodda iletinin sözlüğü üzerinden `xpc_dictionary_get_audit_token`) doğrulayın.

Dinamik triyaj ipuçları:
- `xpc_connection_get_audit_token` işlevini hook’layın ve kullanıcı yığınında olay teslim yolu (ör. `_xpc_connection_mach_event`) bulunmayan çağrıları işaretleyin. Frida hook örneği:

```javascript
Interceptor.attach(Module.getExportByName(null, 'xpc_connection_get_audit_token'), {
  onEnter(args) {
    const bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
      .map(DebugSymbol.fromAddress).join('\n');
    if (!bt.includes('_xpc_connection_mach_event')) {
      console.log('[!] xpc_connection_get_audit_token outside handler\n' + bt);
    }
  }
});
```

Notes:
- macOS’ta korumalı/Apple ikililerini araçlandırmak için SIP’nin devre dışı bırakılması veya bir geliştirme ortamı gerekebilir; kendi derlemelerinizi ya da kullanıcı alanı servislerini test etmeyi tercih edin.
- Yanıt iletme yarışları (Varyant 2) için, `xpc_connection_send_message_with_reply` çağrılarının zamanlamasını normal isteklerle karşılaştırmalı olarak fuzz’layıp yanıt paketlerinin eşzamanlı ayrıştırılmasını izleyin ve yetkilendirme sırasında kullanılan etkin denetim belirtecinin etkilenip etkilenemeyeceğini kontrol edin.

## <span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>Muhtemelen ihtiyaç duyacağınız istismar yapı taşları

- Çoklu gönderici kurulumu (Varyant 1): A ve B’ye bağlantılar oluşturun; A’nın istemci portunun gönderme hakkını çoğaltıp B’nin istemci portu olarak kullanın; böylece B’nin yanıtları A’ya iletilir.

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- Yanıtı ele geçirme (Varyant 2): A’nın bekleyen isteğinden gönderme-bir-kez hakkını (yanıt portu) yakalayın, ardından ayrıcalıklı isteğiniz ayrıştırılırken B’ye bu yanıt portunu kullanarak hazırlanmış bir ileti gönderin; böylece B’nin yanıtı A’ya ulaşır.

Bunlar, XPC önyükleme ve ileti biçimleri için düşük seviyeli Mach iletisi oluşturmayı gerektirir; kesin paket düzenleri ve bayraklar için bu bölümdeki Mach/XPC temel bilgileri sayfalarına göz atın.

## <span class="translation-source-anchor" id="useful-tooling"></span>Kullanışlı araçlar

- XPC dinleme/dinamik inceleme: açık kaynaklı bir XPC dinleyicisi olan gxpc, çoklu gönderici kurulumlarını ve zamanlamayı doğrulamak için bağlantıları listelemeye ve trafiği gözlemlemeye yardımcı olabilir. Örnek: `gxpc -p <PID> --whitelist <service-name>`.
- libxpc için klasik dyld araya girme: kara kutu testleri sırasında çağrı noktalarını ve yığınları kaydetmek için `xpc_connection_send_message*` ve `xpc_connection_get_audit_token` işlevlerine araya girin.



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Sektör 7 – Hepimiz Aynı Anda Konuşmayalım! Denetim Belteci Sahteciliğiyle macOS’ta Ayrıcalıkları Yükseltme](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – macOS Ventura 13.4’ün güvenlik içeriği hakkında (CVE‑2023‑32405)](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

