# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>Yerel Ağ ve Soket İncelemesi

{{#include ../../banners/hacktricks-training.md}}

Bir Linux ana bilgisayarında kabuk erişimi elde ettikten sonra, en kullanışlı ağ hedefleri çoğu zaman dışarıya açık değildir. Yalnızca döngü arabiriminde çalışan hizmetler, veth ağları, Unix soketleri, geçici dinleyiciler, paket yakalamaları ve yerel güvenlik duvarı kuralları kimlik bilgilerini veya yalnızca yerelden erişilebilen saldırı yüzeylerini açığa çıkarabilir.

Bu sayfa genel uzaktan ağ sızma testlerini değil, yerel ortamda uygulanabilir sömürü sonrası teknikleri ele alır. İlgili iş akışları için [Ağ Bilgileri](./) sayfasına bakın.

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>Döngü Arabirimi ve Yerel Hizmetleri Numaralandırma

Dinleyen hizmetleri, bağlandıkları adresleri ve izinler elverdiğinde bu hizmetleri çalıştıran süreçleri belirleyerek başlayın.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

Önemli örüntüler:

- `127.0.0.1:<port>` veya `[::1]:<port>`: varsayılan olarak yalnızca ana bilgisayardan erişilebilir.<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`: filtrelenmediği sürece tüm IPv4 arabirimlerinden erişilebilir.<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12` veya `192.168.0.0/16` adreslerinin `veth*`, `docker*`, `br-*` ya da `cni*` üzerinde olması: büyük olasılıkla kapsayıcı veya yerel laboratuvar ağları.<sup>[[23]](#references)[[24]](#references)</sup>
- `/run`, `/var/run`, `/tmp` altındaki veya uygulama dizinlerindeki Unix soketleri: yerel IPC saldırı yüzeyleri.<sup>[[5]](#references)</sup>

Geçmişteki [snapd soket ayrıştırma sorunu, CVE-2019-7304](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing) için çalışan arka plan sürecini, yerel API soketini ve kurulu paketi ya da snap revizyonunu dağıtımın düzeltmesiyle karşılaştırarak inceleyin. Hata `snap-confine` içinde değil, snapd'nin eşin soket adresini doğrulamasındaydı; set-user-ID bitine sahip bir `snap-confine` dosyası veya tek başına bir üst kaynak sürüm dizgesi, etkilenme durumunu kanıtlamaz. Ubuntu, sürüme özgü paket sürümlerinde düzeltmeler yayımladı; ayrıca snapd, dağıtım paketinden bağımsız olarak snap üzerinden güncellenmiş olabilir. Ayrıcalıklı API sınırını değerlendirmeden önce gerçekten çalışan derlemeyi ve yerel sokete erişilebilirliği doğrulayın. Pasif numaralandırma, özel hazırlanmış bir soket isteği göndermemeli veya snap yüklememelidir.

[`socat` üzerinden `EXEC` kullanılarak başlatılan](https://man7.org/linux/man-pages/man1/socat.1.html) bir döngü arabirimi dinleyicisi, yerel istemci girdisini ayrı bir programa aktarabilir. Kök sahibi özel bir hizmeti ayrıcalık yükseltme olasılığı olarak değerlendirmeden önce dinleyicinin komutunu, yürütülebilir dosyanın yolunu, alt sürecin etkin kimliğini, yerel erişilebilirliği ve kimlik doğrulamasını birlikte inceleyin. Bellek güvenliği açığı veya güvenli olmayan girdiden komuta giden yol, belirli ikili dosya ve derlemeye ilişkin kanıt gerektirir; bağlantı noktası numarası, `socat` süreci ya da tek başına kök sahibi olması bunu kanıtlamaz. Pasif numaralandırmada hizmete girdi göndermek yerine süreç, soket ve dosya üst verilerini incelemekle yetinin.

Yerel bir Salt master, döngü arabiriminde veya kapsayıcıdan ana bilgisayara yayımlanan bir bağlantı noktasında da olmak üzere TCP 4505 ve 4506'yı dinleyebilir. [Salt'ın 3000.2 sürüm notlarında](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html) kimlik doğrulaması gerektirmeyen bir yöntem erişimi açığı açıklanıyor, CVE-2020-11651; üst kaynakta 2019.2.4 ve 3000.2 sürümlerinde düzeltildi. Bunu ayrıcalık yükseltme olasılığı olarak değerlendirmeden önce dinleyiciyi gerçek `salt-master` süreciyle, erişilebilir arabirimle, kurulu paket ve üretici yamalarıyla, ayrıca etkin kapsayıcı veya ana bilgisayar kimliğiyle ilişkilendirin; bir bağlantı noktası veya tek başına üst kaynak sürümü kanıt değildir. Master bir kapsayıcı içinde çalışıyorsa, ana bilgisayarda kök yetkisi elde edilmesi ayrı bir sınırdır: kullanılabilir bir ana bilgisayar çalışma zamanı API soketinin kapsayıcıya bağlandığını ve oradan erişilebilir olduğunu doğrulayın. Etkilenme durumunu belirlemek için pasif numaralandırma Salt istek sunucusunu sorgulamamalı veya kapsayıcı oluşturmamalıdır. Bkz. [Salt bağlantı noktası belgelerine](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) ve [çalışma zamanı API'si triyajına](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md).

Hafif yoklamalarla yerel bağlantı noktalarını eşleyin.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

Varsa yerel olarak `nmap` kullanın.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>Soketle etkinleştirilen hizmetler ve devralınan ağ erişimi

systemd tarafından yönetilen bir dinleyici, ilk bağlantıda şu anda etkin olmayan bir hizmeti başlatabilir. Daemon'u `ps` çıktısında görünmüyor diye bir uç noktayı göz ardı etmeyin.<sup>[[29]](#references)</sup>

Soket adreslerini etkinleştirdikleri birimlerle eşleyin. `--all`, etkin olmayan soket birimlerini de içerir; bu nedenle listeyi `ActiveState` ve etkin dinleyicilerle karşılaştırın. Kullanıcı yöneticisi komutu, tüm kullanıcıların soketlerini değil, geçerli kullanıcının yöneticisini kapsar.<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

`app.socket` yerine keşfedilen birimi yazın ve `ACTIVATES`/`Triggers` hedefini izleyin. `Accept=yes` olduğunda, `app.service` olduğunu varsaymak yerine eşleşen `app@.service` şablonunu ve etkin örnekleri inceleyin.<sup>[[29]](#references)</sup> Her iki birim dosyasını ve ek yapılandırma dosyalarını `cat` ile okuyun, ardından yüklenmiş özellikleri `show` ile karşılaştırın: yönetici yeniden yüklenmeden düzenlenen dosyalar, yüklenmiş yapılandırmadan farklı olabilir.<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

Yanlış sınırda uygulanan denetimleri arayın:

- **`PrivateNetwork=yes` hizmette:** etkinleştirme soketleri genellikle ana makinenin ağ ad alanından kaynaklanır ve yalıtılmış hizmet tarafından kullanılabilir durumda kalır. Hizmetin özel loopback'inden değil, soketin ad alanından test edin; soket biriminin kendisinin başka bir ad alanı seçip seçmediğini denetleyin.<sup>[[29]](#references)[[31]](#references)</sup>
- **`RestrictAddressFamilies=AF_UNIX` hizmette:** bu ayar, devralınmış bir TCP soketini yasaklamaz. Soket oluşturmayı kısıtlar; soket etkinleştirme tanımlayıcılarının kullanımını değil.<sup>[[31]](#references)[[34]](#references)</sup>
- **`IPAddressDeny=any` yalnızca hizmette:** IP erişim listesi, soket etkinleştirme yoluyla alınan tanımlayıcıları filtrelemez. Uç noktanın engellendiği sonucuna varmadan önce soket biriminin kendi izin/ret listelerini ve üst dilimlerini inceleyin. Bu IP filtreleri Unix soketlerini kapsamaz.<sup>[[32]](#references)</sup>

Bir HTTP dinleyicisi belirledikten sonra, birimleri veya güvenlik duvarı kurallarını değiştirmeden erişim noktasını oluşturan hesap olarak erişilebilirliğini sınayın. İstek hizmeti etkinleştirebilir.<sup>[[29]](#references)</sup> Bu doğrudan testte proxy kullanımını devre dışı bırakın ve süreyi sınırlayın.<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

Yanıt alınması erişilebilirliği gösterir; ayrıcalıklı API işlemlerini gerçekleştirme iznini değil. Uygun olduğu şekilde [Unix soketi etkileşimi](#unix-socket-interaction-and-command-injection) veya [soket komut enjeksiyonu](socket-command-injection.md) ile devam edin. [Yazılabilir hizmet/soket birimleri](../interesting-files-permissions/write-to-root.md#service--socket-files) ayrı bir yetki yükseltme yoludur.

Ubuntu 24.04 LTS, oluşturulan dinleyici yapılandırmasına pratik bir örnektir: SSH soket oluşturucusu, bağlantı noktası/adres ayarlarını SSH daemon yapılandırmasından türetir. Yalnızca daemon'un yapılandırma dosyasına güvenmek yerine soket ek yapılandırma dosyalarını ve yüklenmiş dinleyicileri inceleyin.<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>Gizli veth ve kapsayıcı alt ağları

Kapsayıcılaştırılmış veya laboratuvar ortamları, hizmetleri çoğu zaman yalnızca bir köprü ya da veth alt ağında sunar. Bir hizmetin erişilemez olduğunu varsaymadan önce arayüzleri ve rotaları listeleyin.<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

Muhtemel yerel alt ağları bulun.<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

Keşfedilen bir alt ağı dikkatle yoklayın.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

Bu teknik, bir web paneli, hata ayıklama uç noktası veya yardımcı hizmet dış taramalarda görünmediği hâlde ele geçirilmiş ana makineden ya da kapsayıcı ağından erişilebilir olduğunda kullanışlıdır.

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>Kullanıcı sınırlarını aşan Notebook hizmeti belirteçleri

Loopback üzerinde çalışan bir notebook hizmeti, işlem çıktısına yazdırılan bir başlangıç belirteciyle kimlik doğrulayabilir. Bu çıktı başka bir yerel hesabın okuyabildiği bir günlük dosyasına yönlendirilirse belirteç kullanıcı sınırını aşabilir ve notebook sunucusunun hesabında kod yürütülmesine olanak tanıyabilir. Bir günlük yolunu ayrıcalık yükseltme ipucu olarak değerlendirmeden önce dinleyen işlemin sahibini, günlük hedefini ve izinlerini, geçerli belirteç yapılandırmasını ve notebook erişim denetimlerini birlikte inceleyin. Pasif keşif sırasında günlük meta verilerini listeleyin; belirteçleri yazdırmayın veya yalnızca ana makineyi sınıflandırmak amacıyla hizmete bağlanmayın.

Bir Jupyter Lab hizmeti, belirtecini yalnızca başlangıç günlüklerinde değil, okunabilir bir systemd `ExecStart` satırında veya çalışan komut satırında da (`ps auxww`) açığa çıkarabilir. Bildirilen örnekte `User=analyst` ve `--ServerApp.token`, hem kimlik bilgisini hem de `127.0.0.1:8888` adresini dinleyen hizmetin arkasındaki hesabı belirledi. Ana makineye erişim varken belirteç ve `ssh -L 8888:127.0.0.1:8888 user@host`, bu hizmet kullanıcısı olarak Jupyter Lab'ın Terminal'ine erişim sağladı. Etkili birim kullanıcısını, işlem bağımsız değişkenlerini, dinleyiciyi ve belirtecin geçerliliğini birlikte denetleyin; yalnızca loopback'e bağlanmak bir yetkilendirme sınırı oluşturmaz.<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>socat veya SSH ile Yerel Yönlendirme

Bir hizmet loopback'e bağlıysa, hizmetin kendisini değiştirmek yerine izin verilen bir kanal üzerinden erişime açın.

Yalnızca yerel HTTP hizmetini SSH ile yönlendirin.<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

Kabuk erişiminiz varsa yerel bir bağlantı noktasını `socat` ile köprüleyin.<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

Yerel test için bir Unix soketini TCP'ye yönlendirin.<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

Bu, tek başına hiçbir açığı istismar etmez. Yerel araçlarınızın erişebilmesi için yalnızca yerel olan bir yüzeyi erişilebilir hâle getirir; böylece onunla sıradan bir hizmet gibi etkileşim kurabilirsiniz.

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>Banner Alma ve Basit Protokoller

Her hizmet HTTP kullanmaz. Birçok yerel hizmet, banner veya tek satırlık protokol aracılığıyla yeterli bilgiyi açığa çıkarır.

Temel yoklamalar.<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

Tarayıcı kullanmadan HTTP denetimi.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

TLS için.<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

Amaç; protokolü, kimlik doğrulama şemasını ve sürümü belirlemek, ayrıca hizmetin yerel istemcilere güvenip güvenmediğini saptamaktır.

Bir aiohttp dinleyicisi için sürümünün yanı sıra statik rota yapılandırmasını da inceleyin. CVE-2024-23334, statik bir rotada `follow_symlinks=True` etkinleştirildiğinde 3.9.2 öncesi aiohttp sürümlerini etkiler: bu rotaya yapılan istekler, statik kök dizinin dışındaki dosyaları okuyabilir. Hizmet root olarak çalışıyorsa ve rotaya erişilebiliyorsa root tarafından okunabilen dosyaları açığa çıkarabilir. Bir sürüm bandı veya loopback adresine bağlanma, tek başına savunmasız yapılandırmayı ya da dosyalara erişimi kanıtlamaz.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>Loopback Trafiğini Yakalama

Yerel trafik; başlıkları, bearer token’ları, Basic Auth kimlik bilgilerini veya uygulamaya özgü gizli bilgileri açığa çıkarabilir.<sup>[[17]](#references)[[25]](#references)</sup> Yalnızca yetkili ortamlarda yakalama yapın.

Loopback HTTP trafiğini yakalayın.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

Belirli bir yerel hizmeti yakalayın.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

Yakalanmış veya günlüğe kaydedilmiş bir başlıktaki Basic Auth bilgisini çözümleyin.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

Metin yakalamalarında aranabilecek yararlı dizeler:

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>TLS Anahtar Günlüğü

Bir laboratuvar ortamında istemci sürecinin ortamını denetleyebiliyorsanız, `SSLKEYLOGFILE` TLS oturumlarının Wireshark'ta veya uyumlu araçlarla çözümlenmesini sağlayabilir.<sup>[[19]](#references)[[20]](#references)</sup> Bu, TLS'in kendisine saldırmadan yerel HTTPS trafiğini anlamak için yararlıdır.

Anahtar günlüğü etkinleştirilmiş bir istemci çalıştırın.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

Aynı anda trafiği yakalayın.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

Ardından `/tmp/tls.pcap` ve `/tmp/sslkeys.log` dosyalarını Wireshark'a yükleyin. Bu yalnızca istemci kitaplığı NSS tarzı anahtar günlüğünü destekliyorsa ve bağlantı kurulmadan önce ortamı ayarlayabiliyorsanız çalışır.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Unix Soketi Etkileşimi ve Komut Enjeksiyonu

Unix soketleri yerel IPC uç noktalarıdır.<sup>[[5]](#references)</sup> HTTP API'leri, özel protokoller veya güvenli olmayan komut işleyicileri sunabilirler.<sup>[[12]](#references)[[14]](#references)</sup>

Grup yazma izni olan, root'a ait bir soket bir yetkilendirme sınırıdır; tek başına güvenlik açığı değildir. Risk değerlendirmesi yapmadan önce grubunu ve kipini mevcut hesapla karşılaştırın, dinleyen süreci belirleyin ve bu sürecin istemcilerden aldığı verileri inceleyin. Özellikle, gönderilen PHP'yi çalıştıran ayrıcalıklı bir hizmet, çağıranın seçtiği `php.ini` yoluna güveniyorsa veya çağıranın `disable_functions` ya da `open_basedir` değerlerini değiştirmesine izin veriyorsa ikinci bir sınırı da aşabilir; etkin yapılandırmayı ve hizmetin doğrulama akışını inceleyin. [PHP yapılandırma kılavuzu](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md) bu yönergeleri açıklar. Yalnızca soket meta verileri, kod yürütüldüğünü kanıtlamaz.

Soketleri bulun.<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Unix soketi üzerinden HTTP ile etkileşim kurun.<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

Ham bir soketle etkileşim kurun.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

Kullanıcı denetimindeki soket girdisi bir kabuğa veya ayrıcalıklı yardımcı programa aktarılırsa komut enjeksiyonuna yol açabilir.<sup>[[26]](#references)</sup> Odaklanmış bir örnek için [Soket Üzerinden Komut Enjeksiyonu](socket-command-injection.md) konusuna bakın.

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>nftables İncelemesi ve Yetkili Kural Değişiklikleri

Yerel güvenlik duvarı kuralları, bir hizmetin yerel olarak görünürken uzaktan neden engellendiğini veya yüksek numaralı bir bağlantı noktasının bir arayüzden neden erişilemez göründüğünü açıklayabilir.<sup>[[22]](#references)</sup>

Kuralları inceleyin.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

Hedef bağlantı noktasını etkileyen DROP kurallarını arayın.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

Yetkili bir laboratuvar ortamında, belirli bir engelleme kuralını tanıtıcısına göre kaldırın.<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

Tüm tabloları temizlemek yerine tam tanıtıcıyı silmeyi tercih edin. Yöntem, davranışa neden olan filtreyi tam olarak belirleyip yalnızca o kuralı değiştirmektir.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>Hızlı İş Akışı

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

Yalnızca yerel olarak çalışan, daha ayrıcalıklı bir kullanıcı olarak çalışan, yönetim/hata ayıklama işlevleri sunan veya loopback/kapsayıcı ağı istemcilerine güvenen hizmetlere öncelik verin.



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [ss(8) — Linux kılavuz sayfası](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — Linux kılavuz sayfası](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — Linux kılavuz sayfası](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: IP Sürüm 6 Adresleme Mimarisi](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — Linux kılavuz sayfası](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [Yönlendirmeler (Bash Başvuru Kılavuzu)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [timeout çağrısı (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [Bağlantı Noktası Tarama Teknikleri (Nmap Başvuru Kılavuzu)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [Uzak Makine Keşfi (Nmap Başvuru Kılavuzu)](https://nmap.org/book/man-host-discovery.html)
- [10] [Bağlantı Noktası Belirtimi ve Tarama Sırası (Nmap Başvuru Kılavuzu)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — Linux kılavuz sayfası](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — Linux kılavuz sayfası](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — OpenBSD kılavuz sayfası](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — OpenSSL Belgeleri](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — Linux kılavuz sayfası](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: 'Basic' HTTP Kimlik Doğrulama Şeması](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [base64 çağrısı (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — OpenSSL Belgeleri](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wireshark Wiki](https://wiki.wireshark.org/tls)
- [21] [Wireshark Kullanım Kılavuzu](https://www.wireshark.org/docs/wsug_html/)
- [22] [nftables kılavuzu](https://netfilter.org/projects/nftables/manpage.html)
- [23] [Özel İnternetler için Adres Tahsisi (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — Linux kılavuz sayfası](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [OAuth 2.0 Yetkilendirme Çerçevesi: Bearer Belirteci Kullanımı (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78: İşletim Sistemi Komutlarında Kullanılan Özel Öğelerin Uygunsuz Biçimde Etkisizleştirilmesi](https://cwe.mitre.org/data/definitions/78.html)
- [27] [aiohttp bakım sorumlusu güvenlik duyurusu: follow_symlinks ile statik rota geçişi](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — systemd ve işlem bağımsız değişkenleri aracılığıyla açığa çıkan Jupyter belirteci](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — Soket birimi yapılandırması](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — Birimleri, soketleri ve yüklenen özellikleri inceleme](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — Ağ ad alanları ve adres ailesi kısıtlamaları](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — Soket ve hizmet IP erişim listeleri](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu: SSHd artık soket tabanlı etkinleştirme kullanıyor](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux Audit: RestrictAddressFamilies ayarı](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
