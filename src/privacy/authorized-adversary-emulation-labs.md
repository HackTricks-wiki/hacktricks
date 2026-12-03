# <span class="translation-source-anchor" id="authorized-adversary-emulation-labs"></span>Yetkili Adversary-Emulation Laboratuvarları

{{#include ../banners/hacktricks-training.md}}

Bu alıştırmalar, yetkisiz sistem ihlalini değil, **gözlemlenebilir mimariyi** yeniden oluşturur. Bunları Docker yüklü, hassas kimlik bilgileri içermeyen ve üçüncü taraf hedeflere yönlendirmesi olmayan özel bir Linux laboratuvar ana makinesinde çalıştırın. Kaldırma işleminin açıkça yapılabilmesi için adlar sabittir.

{% hint style="danger" %}
Aşağıdaki size ait kapsayıcıları, AP'leri, yönlendiricileri, hesapları veya sentetik işlemleri; herkese açık proxy'lerle, komşunuzun Wi-Fi ağıyla, denetiminizde olmayan bir üretim CDN kiracısıyla ya da gerçek yasa dışı fonlarla değiştirmeyin. Yazılı yetkilendirme, her sistemi ve radyo ortamını kapsamalıdır.
{% endhint %}

## <span class="translation-source-anchor" id="lab-1-owned-orb-and-redirector-chain"></span>Laboratuvar 1: size ait ORB ve yönlendirici zinciri

**Amaç:** Her aktarma noktasının yalnızca komşu atlamaları gördüğünü, hedefin ise yalnızca çıkış noktasını kaydettiğini göstermek. Bu, ele geçirilmiş aygıtlar olmadan T1090.003/T1584 yapısını taklit eder.

**Gereksinimler:** Docker Engine ve `ht-orb-` ile başlayan, kullanılmayan kapsayıcı adları.

### <span class="translation-source-anchor" id="build"></span>Derleme

```bash
docker network create ht-orb-entry
docker network create ht-orb-transit
docker network create ht-orb-target

docker run -d --name ht-orb-target --network ht-orb-target nginx:alpine

docker run -d --name ht-orb-r2 --network ht-orb-transit \
  alpine/socat -d -d TCP-LISTEN:8080,fork,reuseaddr TCP:ht-orb-target:80
docker network connect ht-orb-target ht-orb-r2

docker run -d --name ht-orb-r1 --network ht-orb-entry \
  alpine/socat -d -d TCP-LISTEN:8080,fork,reuseaddr TCP:ht-orb-r2:8080
docker network connect ht-orb-transit ht-orb-r1

docker run --rm --network ht-orb-entry curlimages/curl:latest \
  -sS http://ht-orb-r1:8080/ >/dev/null
```

### <span class="translation-source-anchor" id="verify-the-visibility-boundaries"></span>Görünürlük sınırlarını doğrulayın

```bash
docker logs ht-orb-target
docker logs ht-orb-r1
docker logs ht-orb-r2
docker inspect -f '{{range .NetworkSettings.Networks}}{{.NetworkID}} {{.IPAddress}}{{println}}{{end}}' \
  ht-orb-r1 ht-orb-r2 ht-orb-target
```

Beklenen sonuç: Nginx, `ht-orb-target` üzerinde tek seferlik istemcinin değil, `ht-orb-r2` adresini kaydeder. Aktarma günlükleri yalnızca komşu ağlarından gelen bağlantıları gösterir. Docker kontrol düzlemi incelemesi yine de yolun tamamını yeniden oluşturabilir; bu, sağlayıcı/yönetleyici kanıtlarına benzer.

### <span class="translation-source-anchor" id="detection-experiments"></span>Tespit deneyleri

1. İstekleri her 60 saniyede bir yineleyin ve istekler arası süreyi ve bayt sayısını grafiğe dökün.
2. `ht-orb-r2` öğesini yeni adlandırılmış bir kapsayıcı/adresle değiştirin; ancak aynı sıklığı ve uygulama isteğini koruyun. Yalnızca IP'ye dayalı bir kuralın zinciri kaçırdığını, davranışın ise hâlâ bağlantı kurduğunu doğrulayın.
3. Laboratuvar ana makinesinde `tcpdump` kullanarak üç Docker köprüsünde yakalama yapın ve zaman damgalarını karşılaştırın.
4. `ht-orb-r2` öğesini durdurun; giriş noktasından hedefe doğrudan bir yedek bağlantı olmadığını doğrulayın.

### <span class="translation-source-anchor" id="teardown"></span>Kaldırma

```bash
docker rm -f ht-orb-r1 ht-orb-r2 ht-orb-target
docker network rm ht-orb-entry ht-orb-transit ht-orb-target
```

## <span class="translation-source-anchor" id="lab-2-snihost-mismatch-and-redirector-logging"></span>Laboratuvar 2: SNI/Host uyuşmazlığı ve yönlendirici günlük kaydı

**Amaç:** Etki alanı ön yüzlemesinin arkasındaki yönlendirme temelini özel bir yerel uçta yeniden oluşturmak ve nerede görünür olduğunu göstermek. Herkese açık bir CDN kullanılmaz.

### <span class="translation-source-anchor" id="build-a-local-tls-edge"></span>Yerel bir TLS ucu oluşturun

```bash
ht_front_dir="$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=front.lab' \
  -keyout "$ht_front_dir/key.pem" -out "$ht_front_dir/cert.pem"

cat >"$ht_front_dir/default.conf" <<'EOF'
log_format routing '$remote_addr sni=$ssl_server_name host=$host request="$request"';
server {
    listen 443 ssl;
    server_name front.lab;
    ssl_certificate /etc/nginx/tls/cert.pem;
    ssl_certificate_key /etc/nginx/tls/key.pem;
    access_log /var/log/nginx/access.log routing;
    location / {
        if ($host != origin.lab) { return 404; }
        proxy_pass http://ht-front-target:80;
    }
}
EOF

docker network create ht-front-net
docker run -d --name ht-front-target --network ht-front-net nginx:alpine
docker run -d --name ht-front-edge --network ht-front-net -p 127.0.0.1:8443:443 \
  -v "$ht_front_dir/default.conf:/etc/nginx/conf.d/default.conf:ro" \
  -v "$ht_front_dir:/etc/nginx/tls:ro" nginx:alpine
```

### <span class="translation-source-anchor" id="send-and-observe-the-mismatch"></span>Uyuşmazlık isteğini gönderin ve gözlemleyin

```bash
curl -k --resolve front.lab:8443:127.0.0.1 \
  -H 'Host: origin.lab' https://front.lab:8443/
docker logs ht-front-edge
```

Beklenen günlük alanları arasında `sni=front.lab host=origin.lab` bulunur. ECH kullanılmıyorsa istemci-uç noktası paket yakalaması SNI'yi açığa çıkarır; HTTP Host bu bağlantıda şifrelenir. Sonlandırıcı uç nokta her ikisini de görür.

Şimdi normal bir istek gönderin ve ilkenin isteği reddettiğini doğrulayın:

```bash
curl -k --resolve front.lab:8443:127.0.0.1 https://front.lab:8443/
```

### <span class="translation-source-anchor" id="detection-assertion"></span>Tespit doğrulaması

`sni != host` için uyarı oluşturmayı, ancak bağlantı noktalarını/büyük-küçük harfleri normalleştirdikten ve bilinen ters proxy istisnalarını kontrol ettikten sonra etkinleştirin. Önem derecesi atamadan önce süreç ve kiracı/kaynak bağlamını ekleyin.

### <span class="translation-source-anchor" id="teardown-1"></span>Kaldırma

```bash
docker rm -f ht-front-edge ht-front-target
docker network rm ht-front-net
rm -rf -- "$ht_front_dir"
```

## <span class="translation-source-anchor" id="lab-3-fast-flux-dns-telemetry"></span>Lab 3: Hızlı akışlı DNS telemetrisi

**Amaç:** güvenli, düşük TTL’li/çoklu ASN benzeri bir DNS veri kümesi oluşturmak ve bir analitiği doğrulamak. Döndürülen RFC 5737 belgeleme adresleri bu amaçla yönlendirilemez.

### <span class="translation-source-anchor" id="run-an-authoritative-server"></span>Yetkili bir sunucu çalıştırın

```bash
ht_dns_dir="$(mktemp -d)"
cat >"$ht_dns_dir/Corefile" <<'EOF'
.:53 {
    log
    errors
    file /zones/db.lab lab
}
EOF

mkdir -p "$ht_dns_dir/zones"
cat >"$ht_dns_dir/zones/db.lab" <<'EOF'
$ORIGIN lab.
@ 60 IN SOA ns.lab. hostmaster.lab. 1 60 60 60 5
@ 60 IN NS ns.lab.
ns 60 IN A 192.0.2.53
flux 5 IN A 192.0.2.10
flux 5 IN A 198.51.100.20
flux 5 IN A 203.0.113.30
EOF

docker run -d --name ht-flux-dns -p 127.0.0.1:1053:53/udp \
  -v "$ht_dns_dir/Corefile:/Corefile:ro" \
  -v "$ht_dns_dir/zones:/zones:ro" coredns/coredns:latest -conf /Corefile

for query_number in 1 2 3 4 5; do
  dig @127.0.0.1 -p 1053 flux.lab A +noall +answer
done
docker logs ht-flux-dns
```

Beklenen sonuç: her yanıt üç belgeleme IP’si ve 5 saniyelik bir TTL içerir. Gerçek hızlı akış, zaman içinde alt kümeleri de döndürür; birden fazla dönem oluşturmak için bölge seri numarasını/adreslerini değiştirip bu geçici sunucuyu yeniden başlatın.

### <span class="translation-source-anchor" id="analytic-validation"></span>Analitiği doğrulama

Beş dakikalık bir pencere için `median(TTL)`, farklı yanıtları, farklı sentetik ASN/coğrafya etiketlerini ve yanıt değişim sıklığını hesaplayın. En az iki şüpheli boyutun yanı sıra bir süreç/sonraki aşama olayı da gerektirin. Yanlış pozitifleri ölçmek için aynı analitiği bilinen bir CDN örneğinde çalıştırın.

### <span class="translation-source-anchor" id="teardown-2"></span>Ortamı kapatma

```bash
docker rm -f ht-flux-dns
rm -rf -- "$ht_dns_dir"
```

## <span class="translation-source-anchor" id="lab-4-nearest-neighbor-wireless-pivot"></span>Lab 4: En yakın komşu üzerinden kablosuz pivot

**Amaç:** APT28’in ağ sınırı uyuşmazlığını, sahip olduğunuz iki “kuruluşla” yeniden oluşturmak. Wi-Fi donanım/sürücü komutları değişkenlik gösterdiğinden, bu laboratuvar her radyo için tek bir `hostapd` komutunun uygun olduğunu varsaymak yerine doğrulanabilir roller ve kanıtlar tanımlar.

### <span class="translation-source-anchor" id="equipment"></span>Ekipman

- sahibi olduğunuz, yalıtılmış laboratuvar kanallarında/SSID’lerinde `HT-NEIGHBOR` ve `HT-TARGET` çalışan iki AP;
- yalnızca `HT-TARGET` üzerinden erişilebilen bir hedef hizmet;
- her iki AP’ye de bağlanabilen, size ait çift radyolu bir Linux pivot makinesi;
- `HT-NEIGHBOR` arkasında bir uzaktan denetim iş istasyonu;
- RADIUS/NAC veya AP ilişkilendirme günlükleri, DHCP günlükleri ve pivot denetim/süreç günlükleri.

### <span class="translation-source-anchor" id="procedure"></span>Yordam

1. Kurulumu fiziksel olarak yalıtın veya sinyali zayıflatın; böylece hiçbir SSID yetkili alanın dışına çıkmasın. Bunu bir saha taramasıyla doğrulayın.
2. `HT-TARGET` ağını bir tatbikat kimliğiyle yapılandırın ve ilk çalıştırmada cihaz sertifikası/durum doğrulamasını bilerek devre dışı bırakın. Bunu test edilen koşul olarak kaydedin.
3. Pivotun ilk arayüzünü `HT-NEIGHBOR` ağına, ikinci arayüzünü `HT-TARGET` ağına bağlayın. Genel bir köprüyü **etkinleştirmeyin** ; yalnızca hedef hizmet/port trafiğine ana makine güvenlik duvarı üzerinden izin verin.
4. İş istasyonundan pivota kimliği doğrulanmış bir tünel açın ve hedef hizmeti bu tünel üzerinden isteyin.
5. Pivot sürecinin/arayüzünün oluşturulmasını, her iki AP bağlantısını, hedef RADIUS olayını, DHCP kiralamasını ve hedef kaynak adresini kaydedin.
6. Denetim ekibinden, denetleyici haritası olmadan zinciri yeniden oluşturmasını isteyin.
7. `HT-TARGET` ağında EAP-TLS/yönetilen cihaz durumu denetimini etkinleştirin, pivotun onaylı hedef sertifikasını kaldırın ve tekrarlayın. Erişim, ağa kabul aşamasında başarısız olmalıdır.
8. İlk kez görülen, rastgeleleştirilmiş bir MAC adresiyle tekrarlayın. Sertifika/cihaz kararının hâlâ doğru çalıştığını ve hiçbir kuralın tek başına MAC adresini kimlik olarak kullanmadığını doğrulayın.

### <span class="translation-source-anchor" id="success-criteria"></span>Başarı ölçütleri

- Hedef, iş istasyonu yerine başlangıçta yerel bir Wi-Fi istemcisi görür.
- Birleştirilmiş telemetri, komşu kontrolü ve hedef radyosu yollarının eşzamanlı olduğu tek bir sıçrama noktası belirler.
- Sertifika/cihaz tabanlı erişim, ikinci çalıştırmayı engeller.
- Yalıtılmış laboratuvarın dışındaki bir ağa hiçbir paket ulaşmaz.

## <span class="translation-source-anchor" id="lab-5-dead-drop-resolver-sequence"></span>Laboratuvar 5: ölü posta bırakma çözümleyicisi dizisi

**Amaç:** Gerçek gibi görünen bir nesneyi okuyan, bir işaretçiyi çözen ve hemen ardından ikinci bir hizmetle iletişim kuran süreci tespit etmek.

### <span class="translation-source-anchor" id="build-1"></span>Kurulum

```bash
docker network create ht-ddr-net
docker run -d --name ht-ddr-c2 --network ht-ddr-net nginx:alpine

docker run -d --name ht-ddr-web --network ht-ddr-net python:3-alpine \
  sh -c 'mkdir -p /srv && printf aHR0cDovL2h0LWRkci1jMjo4MC8= > /srv/profile.txt && python -m http.server 8000 -d /srv'

docker run --rm --name ht-ddr-client --network ht-ddr-net python:3-alpine \
  python -c 'import base64,urllib.request; p=urllib.request.urlopen("http://ht-ddr-web:8000/profile.txt").read(); u=base64.b64decode(p).decode(); print(urllib.request.urlopen(u).status)'

docker logs ht-ddr-web
docker logs ht-ddr-c2
```

Kodlanmış içerik `http://ht-ddr-c2:80/` şeklindedir. Etkili bir tespit; aynı kısa ömürlü sürecin/kapsayıcının `/profile.txt` dosyasını okumasını, içeriğin kodunu çözmesini ve saniyeler içinde `ht-ddr-c2` ile iletişim kurmasını ilişkilendirir. Nesne yanıtının karmasını alıp koruyun.

### <span class="translation-source-anchor" id="teardown-3"></span>Temizleme

```bash
docker rm -f ht-ddr-web ht-ddr-c2
docker network rm ht-ddr-net
```

## <span class="translation-source-anchor" id="lab-6-synthetic-peel-chain-and-bridge-graph"></span>Laboratuvar 6: sentetik peel zinciri ve köprü grafiği

**Amaç:** gerçek varlıklar, hesaplar veya hizmetler olmadan değer izleme alıştırması yapmak.

### <span class="translation-source-anchor" id="create-and-trace-the-dataset"></span>Veri kümesini oluşturma ve izleme

```bash
ht_graph_dir="$(mktemp -d)"
cat >"$ht_graph_dir/edges.csv" <<'EOF'
time,chain,source,destination,amount,label
10:00,A,theft,a1,100,source
10:10,A,a1,shop1,3,payment
10:10,A,a1,a2,96.9,change
10:20,A,a2,shop2,4,payment
10:20,A,a2,a3,92.8,change
10:30,A,a3,bridge_in,90,bridge_deposit
10:36,X,bridge_in,bridge_out,89.5,bridge_link_inference
10:36,B,bridge_out,b1,89.5,bridge_withdrawal
10:50,B,b1,exchange,89,service_deposit
EOF

python3 - "$ht_graph_dir/edges.csv" <<'PY'
import csv, sys
edges = list(csv.DictReader(open(sys.argv[1], newline="")))
frontier, seen = {"theft"}, set()
while frontier:
    src = frontier.pop()
    for e in edges:
        if e["source"] == src and (src, e["destination"]) not in seen:
            seen.add((src, e["destination"]))
            print(f'{e["time"]} {e["chain"]}: {src} -> {e["destination"]} {e["amount"]} [{e["label"]}]')
            frontier.add(e["destination"])
PY
```

Analistler peel/değişim örüntüsünü belirlemeli, köprü bağlantısını ayrıca desteklenmesi gereken bir çıkarım olarak ele almalı, ücret/değer farkını hesaplamalı ve borsayı zincir dışı kanıt talebi olarak işaretlemelidir. Bir değeri/zamanı değiştirin ve güven düzeyinin nasıl değiştiğini belgeleyin.

### <span class="translation-source-anchor" id="teardown-4"></span>Temizleme

```bash
rm -rf -- "$ht_graph_dir"
```

## <span class="translation-source-anchor" id="lab-7-passive-traffic-signaling-sensor"></span>Laboratuvar 7: pasif trafik sinyalleme sensörü

**Amaç:** Bir kabuk, kalıcılık veya uzaktan erişim oluşturmadan, pasif ve sihirli değerle etkinleştirilen bir implantın ağ imzasını taklit etmek. Dinleyici yalnızca döngü geri adresine bağlanır ve zararsız bir olayı kaydeder.

```bash
ht_signal_dir="$(mktemp -d)"
cat >"$ht_signal_dir/listener.py" <<'PY'
import hmac, socket

token = b"HT-LAB-ACTIVATE"
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 45679))
for _ in range(2):
    data, peer = sock.recvfrom(1024)
    if hmac.compare_digest(data, token):
        print(f"authorized lab activation from {peer[0]}", flush=True)
PY

python3 "$ht_signal_dir/listener.py" >"$ht_signal_dir/events.log" &
ht_signal_pid=$!
sleep 1

python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"ordinary-traffic", ("127.0.0.1", 45679))
s.sendto(b"HT-LAB-ACTIVATE", ("127.0.0.1", 45679))
PY

wait "$ht_signal_pid"
cat "$ht_signal_dir/events.log"
rm -rf -- "$ht_signal_dir"
```

Beklenen sonuç: olağan trafik hiçbir uygulama olayı üretmez; yalnızca belirlenen belirteç üretir. Çalıştırma sırasında döngü geri trafiğini yakalayın ve bir ağ sensörünün her iki datagramı da görebildiğini doğrulayın. Ardından, beklenmeyen ve uzun süre çalışan paket dinleyicisini veya paket yakalama filtresini tespit eden ana bilgisayar denetimlerini değerlendirin. Gerçek RedPenguin pasif implantları bir yönlendiricideki trafiği inceliyor ve tehlikeli işlevler sunuyordu; bu laboratuvar özellikle bunların hiçbirini yapmaz.

## <span class="translation-source-anchor" id="exercise-report-template"></span>Alıştırma raporu şablonu

Her laboratuvar için şunları kaydedin:

- yetkilendirme ve yalıtılmış kapsam;
- hipotez ve ATT&CK tekniği;
- topoloji ve gözlemci tablosu;
- kesin başlangıç/bitiş zamanı ve yapılandırma karmaları;
- sensör başına beklenen olaylar;
- gerçekte gözlemlenen olaylar ve saklama boşlukları;
- analitik mantığı, eşik ve yanlış pozitif örneği;
- hedef ekibin yolu yeniden oluşturup oluşturmadığı;
- hafifletme yeniden testi sonucu; ve
- söküm/kurtarma kanıtı.

Bir tatbikat, hafifletme uygulandıktan sonra tespit yeniden çalıştırılana ve tüm laboratuvar kaynakları kaldırılana kadar tamamlanmış sayılmaz.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [MITRE ATT&CK — Çok Atlamalı Proxy (T1090.003)](https://attack.mitre.org/techniques/T1090/003/)
- [2] [MITRE ATT&CK — Alan Adı Ön Yüzleme (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [3] [MITRE ATT&CK — Hızlı Akış DNS'i (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [4] [Volexity — En Yakın Komşu Saldırısı](https://www.volexity.com/blog/2024/11/22/the-nearest-neighbor-attack-how-a-russian-apt-weaponized-nearby-wi-fi-networks-for-covert-access/)
- [5] [MITRE ATT&CK — Ölü Bırakma Çözümleyicisi (T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [6] [MITRE ATT&CK — Trafik Sinyallemesi (T1205)](https://attack.mitre.org/techniques/T1205/)
{{#include ../banners/hacktricks-training.md}}
