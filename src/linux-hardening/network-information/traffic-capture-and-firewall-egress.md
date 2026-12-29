# <span class="translation-source-anchor" id="traffic-capture-firewall-and-egress-triage"></span>Trafik Yakalama, Güvenlik Duvarı ve Dışa Giden Trafik İncelemesi

{{#include ../../banners/hacktricks-training.md}}

[Yerel dinleyicileri ve Unix soketlerini](local-network-and-socket-triage.md) bulduktan sonra, trafiğin hangi arayüzlerden geçtiğini ve erişilebilirliği hangi güvenlik duvarı ya da proxy kurallarının etkilediğini inceleyin. Yalnızca loopback üzerinden erişilebilen bir hizmet, başka bir ana bilgisayardan erişilemiyor olsa bile hassas HTTP başlıkları taşıyabilir.

## <span class="translation-source-anchor" id="check-capture-permissions-and-choose-an-interface"></span>Yakalama izinlerini kontrol edin ve bir arayüz seçin

```bash
ip -br addr
ip route
getcap "$(command -v dumpcap)" 2>/dev/null
tcpdump -D 2>/dev/null
```

`dumpcap`, geçerli kullanıcının sudo erişimi olmasa bile paket yakalama yeteneklerine sahip olabilir. Yürütülebilir dosyanın gerçek yeteneklerini ve grup izinlerini kontrol edin. İşe yarayacak en küçük arayüzü, süreyi ve filtreyi seçerek yakalama yapın; yakalamada kimlik bilgileri veya kişisel veriler bulunabilir.

```bash
sudo tcpdump -i lo -s 0 -w /tmp/loopback.pcap 'tcp port 8080'
tshark -r /tmp/loopback.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
tcpflow -r /tmp/loopback.pcap 2>/dev/null
```

`tcpflow`, düz metin TCP akışlarını yeniden oluşturur; `tshark` ise yakalamadan alanları filtreleyip çıkarabilir. TLS trafiğinin şifresini çözmek için uç nokta anahtarları veya bağlantıdan önce `SSLKEYLOGFILE` için yapılandırılmış, desteklenen bir istemci gerekir. [Yerel ağ inceleme sayfası](local-network-and-socket-triage.md#tls-key-logging) bu iş akışını gösterir. Şifrelenmiş bir yakalamanın okunabilir düz metin olduğunu varsaymayın.

Saklanan olay inceleme dosyaları bu değerlendirmeyi değiştirebilir. Bir [Linux çekirdek dökümü, işlem belleğinin bir görüntüsüdür](https://man7.org/linux/man-pages/man5/core.5.html) ve oturum anahtarını içerebilir; okunabilir bir dökümle paket yakalama aynı işlem ve oturumdan alınmışsa, bir analist bu trafiğin şifresini çözebilir. Önce dosya yollarını ve izinlerini envanterleyin; ardından işlem kimliğini, yakalama zamanını, protokolü ve anahtar biçimini ayrı ayrı doğrulayın. Şifresi çözülmüş trafik veya kurtarılmış bir arşiv, ifşa olasılığına işaret eder; başka bir hesabın erişimine kanıt oluşturmaz: kısmi SSH anahtar malzemesi hâlâ yeniden oluşturulmalı, karşılık gelen açık anahtarla eşleştirilmeli ve söz konusu hesabın SSH ilkesi tarafından kabul edilmelidir. Geniş kapsamlı envanter çıktısında çekirdek dökümü içeriklerini veya yakalanan yükleri göstermeyin.

## <span class="translation-source-anchor" id="identify-firewall-layers"></span>Güvenlik duvarı katmanlarını belirleyin

```bash
sudo nft list ruleset 2>/dev/null
sudo iptables-save 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null
```

`nftables` ve `iptables`, UFW veya firewalld gibi dağıtım sarmalayıcıları üzerinden sunulabilir. Etkin kuralları ve sarmalayıcının kalıcı yapılandırmasını okuyun; bir gösterimde görünen kural başka bir araç tarafından oluşturulmuş olabilir. Engellenen bir hizmeti belirli bir kurala bağlamadan önce arayüzü, yönü, kaynağı, hedefi, protokolü, bağlantı noktasını ve bağlantı durumunu inceleyin. Odaklanmış bir örnek için [nftables kural incelemesi](local-network-and-socket-triage.md#nftables-review-and-authorized-rule-changes) sayfasına bakın.

Kural başvurusu için [iptables zincirleri, filtreleme ve kalıcılık](iptables-and-suricata.md#iptables) sayfasına bakın. IDS/IPS kurulumu, satır içi yapılandırma ve imzalar için [Suricata kurulumu ve kuralları](iptables-and-suricata.md#suricata) sayfasına bakın.

## <span class="translation-source-anchor" id="test-egress-and-proxy-behavior"></span>Dışa giden trafiği ve proxy davranışını test edin

```bash
ip route get 1.1.1.1
getent hosts example.com
curl -I --connect-timeout 3 https://example.com/
printenv http_proxy https_proxy all_proxy no_proxy 2>/dev/null
```

DNS hatasını TCP, TLS veya proxy hatasından ayırın. Değerlendirmeyle ilgili belirli hedefi ve protokolü test edin; ICMP erişilebilir olması TCP veya UDP trafiğine izin verildiği anlamına gelmez. Bir proxy yapılandırılmışsa, amaçlanan proxy üzerinden gönderilen isteği, aynı hedefe yönelik ve geçerli `no_proxy` kurallarına tabi olan istekle karşılaştırın. Yerel bir bağlantı noktası yönlendirmesi de loopback hizmetini başka yerlerden erişilebilir hâle getirebilir. Bu nedenle, güvenlik duvarı görünümü ile gözlemlenen erişim uyuşmadığında etkin dinleyicileri ve SSH tünellerini inceleyin.
{{#include ../../banners/hacktricks-training.md}}
