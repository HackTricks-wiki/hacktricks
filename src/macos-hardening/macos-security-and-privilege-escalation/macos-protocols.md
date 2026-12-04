# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>macOS Ağ Hizmetleri ve Protokolleri

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>Uzaktan Erişim Hizmetleri

Bunlar, macOS sistemlerine uzaktan erişim için kullanılan yaygın hizmetlerdir.<sup>[[11]](#references)</sup>\
Bu hizmetleri `System Settings` --> `Sharing` bölümünden etkinleştirebilir veya devre dışı bırakabilirsiniz.<sup>[[1]](#references)</sup>

- “Ekran Paylaşımı” olarak bilinen **VNC** (tcp:5900)
- “Uzaktan Giriş” olarak adlandırılan **SSH** (tcp:22)
- **Apple Remote Desktop** (ARD) veya “Uzaktan Yönetim” (tcp:3283, tcp:5900)
- “Uzaktaki Apple Etkinliği” olarak bilinen **AppleEvent** (tcp:3031)

Herhangi birinin etkin olup olmadığını şu komutla kontrol edin:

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

Bir Mac'te zaten yerel kod yürütme erişiminiz varsa, yalnızca dinleme yapan soketleri değil, **yapılandırılmış durumu da kontrol edin**. `systemsetup` ve `launchctl` genellikle hizmetin yönetimsel olarak etkinleştirilip etkinleştirilmediğini gösterirken, `kickstart` ve `system_profiler` etkin ARD/Paylaşım yapılandırmasını doğrulamaya yardımcı olur:

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>ARD üzerinde sızma testi

Apple Remote Desktop (ARD), macOS için uyarlanmış, ek özellikler sunan [Sanal Ağ Bilgi İşlemi (VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing)'nin geliştirilmiş bir sürümüdür. ARD'deki dikkate değer bir güvenlik açığı, kontrol ekranı parolası için kullanılan kimlik doğrulama yöntemidir; bu yöntem parolanın yalnızca ilk 8 karakterini kullanır ve bu nedenle varsayılan hız sınırı olmadığından Hydra veya [GoRedShell](https://github.com/ahhh/GoRedShell/) gibi araçlarla [kaba kuvvet saldırılarına](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html) karşı savunmasızdır.<sup>[[2]](#references)</sup>

Savunmasız örnekler, **nmap**'in `vnc-info` betiği kullanılarak belirlenebilir. `VNC Authentication (2)` destekleyen hizmetler, parolanın 8 karakterde kesilmesi nedeniyle özellikle kaba kuvvet saldırılarına açıktır.

Yetki yükseltme, GUI erişimi veya kullanıcı izleme gibi çeşitli yönetim görevleri için ARD'yi etkinleştirmek üzere şu komutu kullanın:

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARD; gözlem, paylaşımlı kontrol ve tam kontrol gibi çeşitli kontrol düzeyleri sunar ve oturumlar kullanıcı parolası değiştirildikten sonra bile devam eder. Unix komutlarının doğrudan gönderilmesine ve yönetici kullanıcılar için bu komutların root olarak yürütülmesine olanak tanır. Görev zamanlama ve Uzaktan Spotlight araması, birden fazla makinede hassas dosyaları uzaktan ve düşük etkili biçimde aramayı kolaylaştıran önemli özelliklerdir.

Bir operatörün bakış açısından, **Monterey 12.1 ve sonraki sürümler, yönetilen cihaz filolarındaki uzaktan etkinleştirme iş akışlarını değiştirdi** . Kurbanın MDM'sini zaten kontrol ediyorsanız, Apple'ın `EnableRemoteDesktop` komutu yeni sistemlerde uzak masaüstü işlevini etkinleştirmenin çoğu zaman en sorunsuz yoludur. Ana bilgisayarda zaten bir erişim noktanız varsa, `kickstart` komut satırından ARD ayrıcalıklarını incelemek veya yeniden yapılandırmak için hâlâ kullanışlıdır.

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Apple Ekran Paylaşımı (RFB 003.889 / güvenlik türü 36): kimlik doğrulaması öncesi dosya kopyalama istismarı

Son dönemdeki `screensharingd` araştırmaları, Apple Ekran Paylaşımı'nın her zaman klasik VNC kimlik doğrulamasından ibaret olmadığını gösterdi: Yeni sürümler **RFB `003.889`** kullanıyor ve **güvenlik türü `36`** bildiriyor; burada önce kimlik doğrulaması **SRP** ile yapılır ve **ChaCha20-Poly1305** yalnızca `ccsrp_server_verify_session` başarılı olduktan sonra devreye alınır. Jayımlanan açıklama, hatanın **macOS Tahoe 26.6** (**27 Temmuz 2026**) sürümünde düzeltildiğini bildiriyor.<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Hatırlamakta fayda olan bir örüntü, **eski durum bilgisini kullanan ayrıştırıcı atlatmasıdır**: 4 baytlık uzunluk okuma işlemi başarılı olduktan sonra, büyük boyut/hata içeren her dal yeni bir hata döndürmelidir. Etkilenen derlemelerde, büyük endian biçimindeki bir SRP çerçeve uzunluğu **`>= 32768`** , reddetme yolunun önceki `NetBufferRead` başarısını (`0`) yeniden kullanmasına neden olur; böylece parola kanıtı çalıştırılmamış ve aktarım şifrelemesi yüklenmemiş olsa bile çağıran taraf oturumu kimliği doğrulanmış olarak ayarlar. Okunmamış baytlar paylaşılan soket arabelleğinde kaldığından, saldırgan **hatalı biçimlendirilmiş SRP verilerini ve kimlik doğrulaması sonrası RFB mesajlarını aynı TCP patlamasında ardışık olarak gönderebilir** ve bunların **açık metinli, kimliği doğrulanmış trafik** olarak ayrıştırılmasını sağlayabilir.<sup>[[8]](#references)</sup>

Atlatmanın ardından Apple'ın tescilli **dosya kopyalama** mesajı **`0x22`** , `screensharingd` kök yetkisiyle çalıştığından **kök yetkisiyle dosya okuma/yazma olanağına** dönüşür:<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`: herhangi bir dosyayı okuma
- `kind=2` / `StartFileReceive`: herhangi bir dosyaya yazma
- Farklı `sid` değerleri, tek bir bağlantıda birden çok işlemi ardışık olarak göndermenizi sağlar
- `kind=101` (`NewItem`) içinde, normal bir dosya için `14`. baytı / `arg[0]` değerini `0x01` olarak, `+42` yük ofsetini **sıfırdan farklı** big-endian dosya boyutu olarak ve `+0x5a` yük ofsetini istenen Unix kipine (`0600`, crontab hedefleniyorsa) ayarlayın

Yazma sonrasında kullanılabilecek ilginç yollar arasında **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`** ve **`/var/root/.ssh/authorized_keys`** bulunur. **SIP, kimlik doğrulama atlatmasını veya kök yetkisiyle dosya okumayı engellemez**, ancak **`/var/at`** gibi bazı hedeflere yazılmasını engeller; bu nedenle cron tabanlı çalıştırma yalnızca SIP devre dışıyken mümkündür. SIP'nin varsayılan olarak etkin olduğu ana makinelerde, anında kod çalıştırmaktan ziyade **"ayrıcalıklı, otomatik olarak kullanılan dosyalara kök yetkisiyle yazma"** olasılığını düşünün.<sup>[[8]](#references)</sup>

Aynı araştırmada belirtilen bir başka SRP tuzağı: Sunucular yalnızca `A > 0` değil, **`A mod N != 0`** koşulunu doğrulamalıdır (RFC 5054 uyarınca). **`A = N`** değerini kabul etmek, paylaşılan sırrı sıfıra zorlayabilir ve parola doğrulamasını zayıflatabilir.<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**Tespit fikirleri**

- İlk SRP çerçeve uzunluğu **`>= 32768`** olan güvenlik türü `36` oturumları
- Başarılı bir SRP kanıtı/şifre yüklemesi gerçekleşmeden önce açık metinli **`0x22`** dosya kopyalama trafiğini işlemeye başlayan oturumlar
- **TCP/5900** bağlantı noktasına tekrarlanan, kısa ömürlü yeniden denemeler ve tek bir patlamada birden fazla dosya kopyalama `sid` değeri
- Screen Sharing'e maruz kalmanın ardından beklenmedik şekilde oluşturulan **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`**, veya Screen Sharing'e maruz kalmanın ardından **`/var/root/.ssh/authorized_keys`** dosyasının beklenmedik şekilde oluşturulması

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Uzak Apple Etkinliklerini (RAE / EPPC) Sızma Testine Tabi Tutma

Apple, modern Sistem Ayarları'nda bu özelliği **Uzaktan Uygulama Betikleme** olarak adlandırıyor. Arka planda bu özellik, `com.apple.AEServer` hizmeti aracılığıyla **TCP/3031** üzerinden **EPPC** kullanarak **Apple Event Manager** 'ı uzaktan erişime açar. Palo Alto Unit 42, geçerli kimlik bilgilerinin ve etkin bir RAE hizmetinin operatörün uzaktaki bir Mac'te betiklenebilir uygulamaları yönetmesine olanak tanıması nedeniyle bunu pratik bir **macOS yatay hareket** olanağı olarak yeniden gündeme getirdi.<sup>[[6]](#references)</sup>

Yararlı kontroller:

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

Uygulamada kötüye kullanım senaryosu Finder'la sınırlı değildir. Gerekli Apple etkinliklerini kabul eden tüm **betiklenebilir uygulamalar** uzaktan saldırı yüzeyine dönüşür; bu da RAE'yi özellikle şirket içi macOS ağlarında kimlik bilgileri çalındıktan sonra ilgi çekici kılar.

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>Son Screen Sharing / ARD güvenlik açıkları (2023-2025)

| Yıl | CVE | Bileşen | Etki | Düzeltildiği sürüm |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|Ekran Paylaşımı|Oturumun hatalı görüntülenmesi, *yanlış* masaüstünün veya pencerenin iletilmesine ve hassas bilgilerin sızmasına yol açabilirdi.|macOS Sonoma 14.2.1 (Aralık 2023) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|Ekran Paylaşımı Sunucusu|Durum yönetimindeki bir sorun nedeniyle, ekran paylaşımı erişimi olan bir kullanıcı **başka bir kullanıcının ekranını** görüntüleyebilir.|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1 (Ekim-Aralık 2024) <sup>[[7]](#references)</sup>|

**Güçlendirme ipuçları**

* Kesinlikle gerekli olmadığında *Ekran Paylaşımı*/*Uzaktan Yönetim* özelliğini devre dışı bırakın.
* macOS'i tamamen güncel tutun (Apple genellikle son üç büyük sürüm için güvenlik düzeltmeleri yayımlar).
* **Güçlü bir parola** kullanın *ve* mümkün olduğunda *“VNC görüntüleyicileri parolayla ekranı denetleyebilir”* seçeneğini **devre dışı** bırakın.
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
- Ağda bulunan **hizmetleri keşfetme** .

Bonjour kullanan cihazlar kendilerine **169.254/16 aralığından bir IP adresi** atar ve bu adresin ağda benzersiz olduğunu doğrular. Mac'ler bu alt ağ için bir yönlendirme tablosu girdisi tutar; bunu `netstat -rn | grep 169` komutuyla doğrulayabilirsiniz.

DNS için Bonjour, **Çoklu Yayın DNS (mDNS) protokolünü** kullanır. mDNS, **5353/UDP bağlantı noktası** üzerinden çalışır; **standart DNS sorgularını** kullanır ancak sorguları **224.0.0.251 çoklu yayın adresine** yöneltir. Bu yöntem, ağdaki tüm dinleyen cihazların sorguları alıp yanıtlayabilmesini ve böylece kayıtlarını güncelleyebilmesini sağlar.

Ağa katıldığında her cihaz kendisine, genellikle **.local** ile biten bir ad seçer; bu ad ana bilgisayar adından türetilebilir veya rastgele oluşturulabilir.

Ağ içindeki hizmet keşfi, **DNS Hizmet Keşfi (DNS-SD)** ile sağlanır. DNS SRV kayıtlarının biçiminden yararlanan DNS-SD, birden fazla hizmeti listelemek için **DNS PTR kayıtlarını** kullanır. Belirli bir hizmeti arayan istemci, `<Service>.<Domain>` için bir PTR kaydı ister; hizmet birden fazla ana bilgisayardan sunuluyorsa yanıt olarak `<Instance>.<Service>.<Domain>` biçiminde düzenlenmiş PTR kayıtlarının listesini alır.

`dns-sd` yardımcı programı, **ağ hizmetlerini keşfetmek ve duyurmak** için kullanılabilir. Kullanımına ilişkin bazı örnekler:

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>SSH Hizmetlerini Arama

Ağdaki SSH hizmetlerini aramak için şu komut kullanılır:

```bash
dns-sd -B _ssh._tcp
```

Bu komut, \_ssh.\_tcp hizmetleri için taramayı başlatır ve zaman damgası, işaretler, arayüz, etki alanı, hizmet türü ve örnek adı gibi ayrıntıları görüntüler.

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>HTTP Hizmeti Duyurma

Bir HTTP hizmetini duyurmak için şu komutu kullanabilirsiniz:

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

Bu komut, `/index.html` yolunu kullanarak 80 numaralı bağlantı noktasında "Index" adlı bir HTTP hizmetini kaydeder.

Ardından ağdaki HTTP hizmetlerini aramak için:

```bash
dns-sd -B _http._tcp
```

Bir hizmet başlatıldığında, varlığını çoklu yayın yoluyla bildirerek alt ağdaki tüm cihazlara kullanılabilir olduğunu duyurur. Bu hizmetlerle ilgilenen cihazların istek göndermesi gerekmez; yalnızca bu duyuruları dinlemeleri yeterlidir.

Daha kullanıcı dostu bir arayüz için Apple App Store'da bulunan **Discovery - DNS-SD Browser** uygulaması, yerel ağınızda sunulan hizmetleri görselleştirebilir.

Alternatif olarak, `python-zeroconf` kitaplığını kullanarak hizmetleri taramak ve keşfetmek için özel betikler yazılabilir. [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) betiği, `_http._tcp.local.` hizmetleri için bir hizmet tarayıcısı oluşturmayı ve eklenen ya da kaldırılan hizmetleri yazdırmayı gösterir:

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

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>macOS'a özgü Bonjour taraması

macOS ağlarında Bonjour, hedef sisteme doğrudan dokunmadan **uzaktan yönetim arayüzlerini** bulmanın genellikle en kolay yoludur. Apple Remote Desktop'ın kendisi Bonjour aracılığıyla istemcileri keşfedebilir; bu nedenle aynı keşif verileri saldırganlar için de yararlıdır.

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

Daha kapsamlı **mDNS sahteciliği, kimliğe bürünme ve alt ağlar arası keşif** teknikleri için özel sayfaya göz atın:

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>Ağ üzerinden Bonjour'u numaralandırma

* **Nmap NSE** – tek bir ana bilgisayarın duyurduğu hizmetleri keşfeder:

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  `dns-service-discovery` betiği, `_services._dns-sd._udp.local` sorgusu gönderir ve ardından duyurulan her hizmet türünü numaralandırır. 

* **mdns_recon** – tek noktaya yayın sorgularını yanıtlayan *yanlış yapılandırılmış* mDNS yanıtlayıcılarını aramak için tüm adres aralıklarını tarayan Python aracı (alt ağlar/WAN üzerinden erişilebilen cihazları bulmak için kullanışlıdır):

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  Bu, yerel bağlantının dışından Bonjour aracılığıyla SSH sunan ana bilgisayarları döndürür. 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>Güvenlik hususları ve yakın tarihli güvenlik açıkları (2024-2025)

| Yıl | CVE | Önem derecesi | Sorun | Düzeltmenin yapıldığı sürüm |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|Orta|*mDNSResponder* içindeki bir mantık hatası, özel hazırlanmış bir paketin **hizmet reddine** yol açmasına olanak tanıyordu.|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0 (Eylül 2024) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|Yüksek|*mDNSResponder* içindeki bir doğruluk sorunu, **yerel ayrıcalık yükseltme** amacıyla kötüye kullanılabilirdi.|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5 (Mayıs 2025) <sup>[[5]](#references)</sup>|

**Azaltma önerileri**

1. UDP 5353'ü *bağlantı yerel* kapsamıyla sınırlayın; kablosuz ağ denetleyicilerinde, yönlendiricilerde ve ana makine tabanlı güvenlik duvarlarında engelleyin veya hızını sınırlayın.
2. Hizmet keşfi gerektirmeyen sistemlerde Bonjour'u tamamen devre dışı bırakın:

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. Bonjour'un dahili olarak gerekli olduğu ancak ağ sınırlarını asla aşmaması gereken ortamlarda *AirPlay Alıcısı* profil kısıtlamalarını (MDM) veya bir mDNS proxy'si kullanın.
4. **Sistem Bütünlüğü Koruması'nı (SIP)** etkinleştirin ve macOS'u güncel tutun. Yukarıdaki her iki güvenlik açığı da hızla yamalanmıştı ancak tam koruma için SIP'nin etkin olmasına bağlıydı.

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Bonjour'u devre dışı bırakma

Güvenlikle ilgili kaygılar veya Bonjour'u devre dışı bırakmak için başka nedenler varsa, aşağıdaki komut kullanılarak kapatılabilir:

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Mac Hacker'ın El Kitabı](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx - macOS Red Teaming 206: ARD (Apple Uzak Masaüstü Protokolü)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - macOS'ta Yanal Hareket: Özgün ve Yaygın Teknikler ve Gerçek Dünya Örnekleri](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Apple Destek - macOS Sonoma 14.7.2'nin güvenlik içeriği hakkında](https://support.apple.com/en-us/121840)
- [8] [Apple Ekran Paylaşımı Ön Kimlik Doğrulamasız RCE](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Apple Destek - macOS Tahoe 26.6'nın güvenlik içeriği hakkında](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - TLS Kimlik Doğrulaması için Güvenli Uzak Parola (SRP) Protokolünün Kullanımı](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [Mac Zararlı Yazılımlarının Sanatı, Cilt I: Analiz - Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
