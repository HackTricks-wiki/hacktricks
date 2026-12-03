# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>macOS Ağ Hizmetleri ve Protokolleri

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>Uzaktan Erişim Hizmetleri

Bunlar, macOS sistemlerine uzaktan erişim için kullanılan yaygın hizmetlerdir.<sup>[[11]](#references)</sup>\
Bu hizmetleri `System Settings` --> `Sharing` bölümünden etkinleştirebilir/devre dışı bırakabilirsiniz.<sup>[[1]](#references)</sup>

- **VNC**, “Ekran Paylaşımı” olarak bilinir (tcp:5900)
- **SSH**, “Uzaktan Giriş” olarak adlandırılır (tcp:22)
- **Apple Remote Desktop** (ARD) veya “Uzaktan Yönetim” (tcp:3283, tcp:5900)
- **AppleEvent**, “Uzaktaki Apple Etkinliği” olarak bilinir (tcp:3031)

Aşağıdaki komutu çalıştırarak bunlardan herhangi birinin etkin olup olmadığını kontrol edin:

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>Paylaşım yapılandırmasını yerel olarak listeleme

Bir Mac'te zaten yerel kod yürütme erişiminiz varsa yalnızca dinleyen yuvaları değil, **yapılandırılmış durumu da kontrol edin**. `systemsetup` ve `launchctl` genellikle hizmetin yönetimsel olarak etkin olup olmadığını gösterirken `kickstart` ve `system_profiler`, etkin ARD/Paylaşım yapılandırmasını doğrulamaya yardımcı olur:

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>ARD üzerinde sızma testi

Apple Remote Desktop (ARD), macOS için uyarlanmış, ek özellikler sunan gelişmiş bir [Sanal Ağ Bilgi İşlemi (VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing) sürümüdür. ARD'deki dikkate değer bir güvenlik açığı, ekran denetimi parolası için kullanılan ve parolanın yalnızca ilk 8 karakterini dikkate alan kimlik doğrulama yöntemidir; bu nedenle, varsayılan hız sınırları olmadığından Hydra veya [GoRedShell](https://github.com/ahhh/GoRedShell/) gibi araçlarla [kaba kuvvet saldırılarına](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html) karşı savunmasızdır.<sup>[[2]](#references)</sup>

Savunmasız örnekler, **nmap**'in `vnc-info` betiği kullanılarak belirlenebilir. `VNC Authentication (2)` desteği sunan hizmetler, parolanın 8 karakterde kesilmesi nedeniyle özellikle kaba kuvvet saldırılarına açıktır.

Yetki yükseltme, GUI erişimi veya kullanıcı izleme gibi çeşitli yönetim görevleri için ARD'yi etkinleştirmek üzere şu komutu kullanın:

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARD; gözlem, paylaşımlı denetim ve tam denetim dahil olmak üzere çeşitli denetim düzeyleri sunar ve oturumlar kullanıcı parolası değiştirildikten sonra bile devam eder. Unix komutlarının doğrudan gönderilmesine ve yönetici kullanıcılar için bu komutların root olarak yürütülmesine olanak tanır. Görev zamanlama ve Uzaktan Spotlight araması, birden fazla makinede hassas dosyaları uzaktan ve düşük etkili biçimde aramayı kolaylaştıran önemli özelliklerdir.

Operatör açısından bakıldığında, yönetilen filolarda **Monterey 12.1 ve sonraki sürümler uzaktan etkinleştirme iş akışlarını değiştirdi** . Kurbanın MDM'sini zaten denetliyorsanız Apple'ın `EnableRemoteDesktop` komutu, daha yeni sistemlerde uzak masaüstü işlevini etkinleştirmenin genellikle en sorunsuz yoludur. Ana bilgisayarda zaten bir erişim noktanız varsa, komut satırından ARD ayrıcalıklarını incelemek veya yeniden yapılandırmak için `kickstart` hâlâ kullanışlıdır.

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Apple Ekran Paylaşımı (RFB 003.889 / güvenlik türü 36) kimlik doğrulama öncesi dosya kopyalama istismarı

Son `screensharingd` araştırmaları, Apple Ekran Paylaşımı'nın her zaman klasik VNC kimlik doğrulamasından ibaret olmadığını gösterdi: daha yeni sürümler **RFB `003.889`** kullanıyor ve **güvenlik türü `36`** duyuruyor; burada önce **SRP** ile kimlik doğrulanıyor ve `ccsrp_server_verify_session` başarılı olduktan sonra ancak **ChaCha20-Poly1305** devreye alınıyor. Kamuya açık açıklama, hatanın **macOS Tahoe 26.6** sürümünde düzeltildiğini bildiriyor (**27 Temmuz 2026**).<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Akılda tutulması gereken yararlı bir örüntü **eski durum bilgisini kullanan ayrıştırıcı atlatmasıdır**: 4 baytlık uzunluk okuması başarılı olduktan sonra, tüm aşırı boyut/hata dalları yeni bir hata döndürmelidir. Etkilenen derlemelerde, büyük endian biçimindeki bir SRP çerçeve uzunluğu **`>= 32768`** , ret yolunun önceki `NetBufferRead` başarısını (`0`) yeniden kullanmasına neden olur; böylece hiçbir parola kanıtı çalıştırılmamış ve hiçbir aktarım şifrelemesi kurulmamış olsa da çağıran, oturumu kimliği doğrulanmış olarak işaretler. Okunmamış baytlar paylaşılan soket arabelleğinde kaldığından, saldırgan **hatalı biçimlendirilmiş SRP verilerini ve kimlik doğrulaması sonrası RFB iletilerini aynı TCP patlaması içinde ardışık olarak gönderebilir** ve bunların **açık metinli, kimliği doğrulanmış trafik** olarak ayrıştırılmasını sağlayabilir.<sup>[[8]](#references)</sup>

Atlatmadan sonra Apple'ın özel **dosya kopyalama** iletisi **`0x22`** , `screensharingd` kök olarak çalıştığı için bir **kök yetkisiyle dosya okuma/yazma olanağına** dönüşür:<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`: rastgele dosya okuma
- `kind=2` / `StartFileReceive`: rastgele dosya yazma
- Farklı `sid` değerleri, tek bir bağlantıda birden fazla işlemi ardışık olarak göndermenizi sağlar
- `kind=101` (`NewItem`) için, normal bir dosya belirtmek üzere `14`. baytı / `arg[0]` değerini `0x01` olarak ayarlayın; `+42` yük ofsetini **sıfır olmayan** büyük endian biçimli bir dosya boyutuna, `+0x5a` yük ofsetini ise istenen Unix kipine ayarlayın (crontab hedefleniyorsa `0600`).

Yazılabilir yollardaki ilginç yazma sonrası yönlendirme hedefleri arasında **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`** ve **`/var/root/.ssh/authorized_keys`** bulunur. **SIP, kimlik doğrulama atlatmasını veya kök yetkisiyle dosya okumayı engellemez**, ancak **`/var/at`** gibi bazı yazma hedeflerini engeller; bu nedenle cron tabanlı yürütme yalnızca SIP devre dışıyken çalışır. SIP'in varsayılan olarak etkin olduğu sistemlerde, anında kod yürütme yerine **"ayrıcalıklı, otomatik olarak kullanılan dosyalara kök yetkisiyle yazma"** olasılığını düşünün.<sup>[[8]](#references)</sup>

Aynı araştırmadan bir başka SRP tuzağı: sunucular yalnızca `A > 0` değerini değil, (RFC 5054 uyarınca) **`A mod N != 0`** koşulunu doğrulamalıdır. **`A = N`** değerinin kabul edilmesi, paylaşılan gizli anahtarı sıfıra zorlayabilir ve parola doğrulamasını zayıflatabilir.<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**Algılama fikirleri**

- İlk SRP çerçeve uzunluğu **`>= 32768`** olan güvenlik türü `36` oturumları
- Başarılı bir SRP kanıtı/şifre kurulumu olmadan, açık metinli **`0x22`** dosya kopyalama trafiğini işlemeye başlayan oturumlar
- **TCP/5900** bağlantı noktasına tekrarlanan, kısa ömürlü denemeler ve tek bir patlamadaki birden fazla dosya kopyalama `sid` değeri
- Screen Sharing'e maruz kalındıktan sonra beklenmedik biçimde **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`** oluşturulması, veya Screen Sharing'e maruz kalındıktan sonra **`/var/root/.ssh/authorized_keys`** oluşturulması

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Apple Uzaktan Etkinliklerini (RAE / EPPC) Sızma Testine Tabi Tutma

Apple, modern Sistem Ayarları'nda bu özelliği **Uzaktan Uygulama Betikleme** olarak adlandırıyor. Kaputun altında, `com.apple.AEServer` hizmeti aracılığıyla **TCP/3031** üzerinden **EPPC** kullanarak **Apple Event Manager** 'ı uzaktan erişime açar. Palo Alto Unit 42, geçerli kimlik bilgileri ile etkin bir RAE hizmetinin, bir operatörün uzaktaki bir Mac'te betiklenebilir uygulamaları yönetmesine olanak tanıması nedeniyle bu yöntemin pratik bir **macOS yanal hareket** aracı olduğunu yeniden vurguladı.<sup>[[6]](#references)</sup>

Faydalı kontroller:

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

Hedefte zaten yönetici/root yetkiniz varsa ve bunu etkinleştirmek istiyorsanız:

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

Başka bir Mac'ten temel bağlantı testi:

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

Uygulamada, kötüye kullanım senaryosu Finder ile sınırlı değildir. Gerekli Apple etkinliklerini kabul eden tüm **komut dosyasıyla denetlenebilir uygulamalar** uzaktan saldırı yüzeyine dönüşür; bu da RAE'yi, dahili macOS ağlarında kimlik bilgileri çalındıktan sonra özellikle ilgi çekici kılar.

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>Yakın tarihli Ekran Paylaşımı / ARD güvenlik açıkları (2023-2025)

| Yıl | CVE | Bileşen | Etki | Düzeltildiği sürüm |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|Ekran Paylaşımı|Oturumun hatalı görüntülenmesi, *yanlış* masaüstünün veya pencerenin aktarılmasına ve hassas bilgilerin sızmasına neden olabilirdi.|macOS Sonoma 14.2.1 (Aralık 2023) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|Ekran Paylaşımı Sunucusu|Ekran paylaşımı erişimi olan bir kullanıcı, durum yönetimindeki bir sorun nedeniyle **başka bir kullanıcının ekranını** görebilirdi.|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1 (Ekim-Aralık 2024) <sup>[[7]](#references)</sup>|

**Sıkılaştırma ipuçları**

* Kesinlikle gerekmediğinde *Ekran Paylaşımı*/*Uzaktan Yönetim* özelliklerini devre dışı bırakın.
* macOS'i en güncel güvenlik yamalarıyla güncel tutun (Apple genellikle son üç ana sürüm için güvenlik düzeltmeleri yayımlar).
* Mümkün olduğunda **Güçlü bir parola** kullanın *ve* *“VNC görüntüleyicileri ekranı parolayla denetleyebilir”* seçeneğini **devre dışı** tutun.
* TCP 5900/3283 bağlantı noktalarını İnternet'e açmak yerine hizmeti bir VPN'in arkasına alın.
* `ARDAgent`'ı yerel alt ağla sınırlamak için bir Uygulama Güvenlik Duvarı kuralı ekleyin:

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Bonjour protokolü

Apple tarafından tasarlanan Bonjour, **aynı ağdaki cihazların birbirlerinin sunduğu hizmetleri algılamasını** sağlar. Rendezvous, **Sıfır Yapılandırma** veya Zeroconf olarak da bilinen bu teknoloji, bir cihazın TCP/IP ağına katılmasını, **otomatik olarak bir IP adresi seçmesini** ve hizmetlerini diğer ağ cihazlarına yayınlamasını sağlar.

Bonjour tarafından sağlanan Sıfır Yapılandırmalı Ağ, cihazların şunları yapabilmesini sağlar:

- DHCP sunucusu olmasa bile **otomatik olarak bir IP adresi edinme** .
- DNS sunucusu gerektirmeden **ad-adres çevirisi** yapma.
- Ağda kullanılabilir **hizmetleri keşfetme** .

Bonjour kullanan cihazlar kendilerine **169.254/16 aralığından bir IP adresi** atar ve bu adresin ağda benzersiz olduğunu doğrular. Mac'ler bu alt ağ için bir yönlendirme tablosu girdisini korur; bu, `netstat -rn | grep 169` komutuyla doğrulanabilir.

Bonjour, DNS için **Multicast DNS (mDNS) protokolünü** kullanır. mDNS, **5353/UDP bağlantı noktası** üzerinden çalışır; **standart DNS sorgularını** kullanır, ancak bunları **224.0.0.251 çok noktaya yayın adresine** yöneltir. Bu yaklaşım, ağda dinleme yapan tüm cihazların sorguları alıp yanıtlayabilmesini sağlayarak kayıtlarının güncellenmesini kolaylaştırır.

Ağa katılan her cihaz kendine, genellikle **.local** ile biten bir ad seçer; bu ad ana bilgisayar adından türetilebilir veya rastgele oluşturulabilir.

Ağ içindeki hizmet keşfi, **DNS Service Discovery (DNS-SD)** ile sağlanır. DNS SRV kayıtlarının biçiminden yararlanan DNS-SD, birden çok hizmetin listelenmesini sağlamak için **DNS PTR kayıtlarını** kullanır. Belirli bir hizmeti arayan istemci, `<Service>.<Domain>` için bir PTR kaydı ister; hizmet birden fazla ana bilgisayarda sunuluyorsa karşılığında `<Instance>.<Service>.<Domain>` biçiminde bir PTR kayıtları listesi alır.

`dns-sd` yardımcı programı, **ağ hizmetlerini keşfetmek ve duyurmak** için kullanılabilir. Kullanımına ilişkin bazı örnekler:

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>SSH hizmetlerini arama

Ağda SSH hizmetlerini aramak için şu komut kullanılır:

```bash
dns-sd -B _ssh._tcp
```

Bu komut, \_ssh.\_tcp hizmetlerini taramaya başlar ve zaman damgası, bayraklar, arayüz, etki alanı, hizmet türü ve örnek adı gibi ayrıntıları görüntüler.

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>HTTP hizmeti duyurma

Bir HTTP hizmetini duyurmak için şunu kullanabilirsiniz:

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

Bu komut, `/index.html` yolu ile 80 numaralı bağlantı noktasında "Index" adlı bir HTTP hizmetini kaydeder.

Ardından ağdaki HTTP hizmetlerini aramak için:

```bash
dns-sd -B _http._tcp
```

Bir hizmet başlatıldığında, varlığını çok noktaya yayın yoluyla bildirerek alt ağdaki tüm cihazlara kullanılabilir olduğunu duyurur. Bu hizmetlerle ilgilenen cihazların istek göndermesi gerekmez; yalnızca bu duyuruları dinlemeleri yeterlidir.

Daha kullanıcı dostu bir arayüz için Apple App Store'da bulunan **Discovery - DNS-SD Browser** uygulaması, yerel ağınızda sunulan hizmetleri görselleştirebilir.

Alternatif olarak, `python-zeroconf` kitaplığını kullanarak hizmetleri tarayıp keşfetmek için özel betikler yazılabilir. [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) betiği, `_http._tcp.local.` hizmetleri için bir hizmet tarayıcısının nasıl oluşturulacağını ve eklenen ya da kaldırılan hizmetlerin nasıl yazdırılacağını gösterir:

```python
from zeroconf import ServiceBrowser, Zeroconf

class MyListener:

    def remove_service(self, zeroconf, type, name):
        print("Service %s removed" % (name,))

    def add_service(self, zeroconf, type, name):
        info = zeroconf.get_service_info(type, name)
        print("Service %s added, service info: %s" % (name, info))

zeroconf = Zeroconf()
listener = MyListener()
browser = ServiceBrowser(zeroconf, "_http._tcp.local.", listener)
try:
    input("Press enter to exit...\n\n")
finally:
    zeroconf.close()
```

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>macOS'a özgü Bonjour keşfi

macOS ağlarında Bonjour, hedef sisteme doğrudan dokunmadan **uzaktan yönetim arayüzlerini** bulmanın genellikle en kolay yoludur. Apple Remote Desktop, istemcileri Bonjour üzerinden keşfedebilir; bu nedenle aynı keşif verileri saldırganlar için de kullanışlıdır.

```bash
# Enumerate every advertised service type first
dns-sd -B _services._dns-sd._udp local

# Then look for common macOS admin surfaces
dns-sd -B _rfb._tcp local      # Screen Sharing / VNC
dns-sd -B _ssh._tcp local      # Remote Login
dns-sd -B _eppc._tcp local     # Remote Apple Events / EPPC

# Resolve a specific instance to hostname, port and TXT data
dns-sd -L "<Instance>" _rfb._tcp local
dns-sd -L "<Instance>" _eppc._tcp local
```

Daha kapsamlı **mDNS sahteciliği, kimliğe bürünme ve alt ağlar arası keşif** teknikleri için ilgili özel sayfaya bakın:

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>Ağ üzerinden Bonjour'ı numaralandırma

* **Nmap NSE** – tek bir ana bilgisayarın duyurduğu hizmetleri keşfedin:

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  `dns-service-discovery` betiği, `_services._dns-sd._udp.local` sorgusu gönderir ve ardından duyurulan her hizmet türünü numaralandırır. 

* **mdns_recon** – tek noktaya yayın sorgularını yanıtlayan *yanlış yapılandırılmış* mDNS yanıtlayıcılarını bulmak için tüm aralıkları tarayan Python aracı (alt ağlar/WAN üzerinden erişilebilen aygıtları bulmak için kullanışlıdır):

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  Bu işlem, yerel bağlantının dışından Bonjour aracılığıyla SSH sunan ana bilgisayarları döndürür. 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>Güvenlik hususları ve son güvenlik açıkları (2024-2025)

| Yıl | CVE | Önem derecesi | Sorun | Düzeltmenin bulunduğu sürüm |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|Orta|*mDNSResponder* 'daki bir mantık hatası, özel olarak hazırlanmış bir paketin **hizmet reddi** saldırısını tetiklemesine olanak tanıyordu.|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0 (Eylül 2024) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|Yüksek|*mDNSResponder* 'daki bir doğruluk sorunu, **yerel ayrıcalık yükseltme** saldırısı için kullanılabiliyordu.|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5 (Mayıs 2025) <sup>[[5]](#references)</sup>|

**Azaltma önerileri**

1. UDP 5353'ü *yerel bağlantı* kapsamıyla sınırlandırın; kablosuz denetleyicilerde, yönlendiricilerde ve ana makine tabanlı güvenlik duvarlarında engelleyin veya hızını sınırlayın.
2. Hizmet keşfi gerektirmeyen sistemlerde Bonjour'u tamamen devre dışı bırakın:

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. Bonjour'un kurum içinde gerekli olduğu ancak ağ sınırlarını asla aşmaması gereken ortamlarda *AirPlay Alıcısı* profil kısıtlamalarını (MDM) veya bir mDNS proxy'si kullanın.
4. **Sistem Bütünlüğü Koruması'nı (SIP)** etkinleştirin ve macOS'u güncel tutun; yukarıdaki her iki güvenlik açığı da hızla yamalandı, ancak tam koruma için SIP'nin etkin olması gerekiyordu.

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Bonjour'u devre dışı bırakma

Güvenlikle ilgili endişeler veya Bonjour'u devre dışı bırakmak için başka nedenler varsa, aşağıdaki komut kullanılarak kapatılabilir:

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Mac Hacker'ın El Kitabı](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx - macOS Kırmızı Takım Çalışmaları 206: ARD (Apple Uzak Masaüstü Protokolü)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - macOS'ta Yatay Hareket: Özgün ve Yaygın Teknikler ile Gerçek Dünya Örnekleri](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Apple Destek - macOS Sonoma 14.7.2'nin güvenlik içeriği hakkında](https://support.apple.com/en-us/121840)
- [8] [Apple Ekran Paylaşımı Ön Kimlik Doğrulamasız RCE](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Apple Destek - macOS Tahoe 26.6'nın güvenlik içeriği hakkında](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - TLS Kimlik Doğrulaması için Güvenli Uzak Parola (SRP) Protokolünü Kullanma](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [Mac Kötü Amaçlı Yazılımları Sanatı, Cilt I: Analiz - Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
