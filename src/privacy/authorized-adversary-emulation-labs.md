# <span class="translation-source-anchor" id="authorized-adversary-emulation-labs"></span>Gemagtigde laboratoriums vir teenstander-emulering

{{#include ../banners/hacktricks-training.md}}

Hierdie oefeninge boots **waarneembare argitektuur** na, nie ongemagtigde kompromittering nie. Voer dit uit op ’n toegewyde Linux-laboratoriumgasheer met Docker, sonder sensitiewe aanmeldbewyse en sonder ’n roete na teikens van derde partye. Die name is vasgestel sodat afbreekwerk ondubbelsinnig is.

{% hint style="danger" %}
Moenie die besitte houers, AP’s, roeteerders, rekeninge of sintetiese transaksies hieronder vervang met openbare instaanbedieners, ’n buurman se Wi-Fi, ’n produksie-CDN-huurder wat jy nie beheer nie, of werklike onwettige fondse nie. Skriftelike magtiging moet elke stelsel en radio-omgewing dek.
{% endhint %}

## <span class="translation-source-anchor" id="lab-1-owned-orb-and-redirector-chain"></span>Laboratorium 1: besitte ORB- en herleierketting

**Doelwit:** toon dat ’n teiken slegs die uittreepunt aanteken, terwyl elke aflos slegs die aangrensende spronge sien. Dit boots die T1090.003/T1584-struktuur na sonder gekompromitteerde toestelle.

**Vereistes:** Docker Engine en ongebruikte houername wat begin met `ht-orb-`.

### <span class="translation-source-anchor" id="build"></span>Bou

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

### <span class="translation-source-anchor" id="verify-the-visibility-boundaries"></span>Verifieer die sigbaarheidsgrense

```bash
docker logs ht-orb-target
docker logs ht-orb-r1
docker logs ht-orb-r2
docker inspect -f '{{range .NetworkSettings.Networks}}{{.NetworkID}} {{.IPAddress}}{{println}}{{end}}' \
  ht-orb-r1 ht-orb-r2 ht-orb-target
```

Verwagte resultaat: Nginx teken die `ht-orb-r2`-adres op `ht-orb-target` aan, nie dié van die eenmalige kliënt nie. Afloslogboeke toon slegs verbindings vanaf hul aangrensende netwerk. Deur Docker se beheervlak te inspekteer, kan die hele pad steeds gerekonstrueer word—soortgelyk aan bewyse van verskaffers/beheerders.

### <span class="translation-source-anchor" id="detection-experiments"></span>Opsporingseksperimente

1. Herhaal versoeke elke 60 sekondes en teken die tyd tussen aankomste en grepe grafies aan.
2. Vervang `ht-orb-r2` met ’n nuwe benoemde houer/adres, maar behou dieselfde tempo en toepassingsversoek; bevestig dat ’n reël wat slegs IP-adresse gebruik, die ketting mis, terwyl gedrag steeds die skakel aandui.
3. Neem verkeer op die drie Docker-brûe vas met `tcpdump` op die laboratoriumgasheer en vergelyk tydstempels.
4. Stop `ht-orb-r2`; verifieer dat daar geen direkte terugval van die ingang na die teiken is nie.

### <span class="translation-source-anchor" id="teardown"></span>Breek af

```bash
docker rm -f ht-orb-r1 ht-orb-r2 ht-orb-target
docker network rm ht-orb-entry ht-orb-transit ht-orb-target
```

## <span class="translation-source-anchor" id="lab-2-snihost-mismatch-and-redirector-logging"></span>Laboratorium 2: SNI-/Host-wanpassing en herleierlogging

**Doelwit:** boots die roeteringsprimitief agter domeinvoorhou na op ’n private plaaslike randpunt, en wys waar dit sigbaar is. Geen openbare CDN is hierby betrokke nie.

### <span class="translation-source-anchor" id="build-a-local-tls-edge"></span>Bou ’n plaaslike TLS-randpunt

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

### <span class="translation-source-anchor" id="send-and-observe-the-mismatch"></span>Stuur die wanpassing en neem dit waar

```bash
curl -k --resolve front.lab:8443:127.0.0.1 \
  -H 'Host: origin.lab' https://front.lab:8443/
docker logs ht-front-edge
```

Verwagte logvelde sluit `sni=front.lab host=origin.lab` in. Die pakkievaslegging tussen kliënt en randpunt stel SNI bloot, tensy ECH gebruik word; die HTTP Host is op daardie skakel geënkripteer. Die randpunt wat die verbinding beëindig, sien albei.

Stuur nou ’n normale versoek en bevestig dat die beleid dit verwerp:

```bash
curl -k --resolve front.lab:8443:127.0.0.1 https://front.lab:8443/
```

### <span class="translation-source-anchor" id="detection-assertion"></span>Opsporingskontrole

Waarsku op `sni != host` eers nadat poorte/hoofletters genormaliseer is en bekende uitsonderings vir omgekeerde instaanbedieners nagegaan is. Voeg proses- en huurder-/oorsprongkonteks by voordat die erns bepaal word.

### <span class="translation-source-anchor" id="teardown-1"></span>Breek af

```bash
docker rm -f ht-front-edge ht-front-target
docker network rm ht-front-net
rm -rf -- "$ht_front_dir"
```

## <span class="translation-source-anchor" id="lab-3-fast-flux-dns-telemetry"></span>Lab 3: Fastvloed-DNS-telemetrie

**Doel:** genereer ’n veilige DNS-datastel met lae TTL-waardes en veelvuldige ASN’e, en valideer ’n analitiese reël. Die teruggestuurde dokumentasie-adresse volgens RFC 5737 is vir hierdie doel nie roeteerbaar nie.

### <span class="translation-source-anchor" id="run-an-authoritative-server"></span>Begin ’n gesaghebbende bediener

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

Verwagte resultaat: elke antwoord bevat drie dokumentasie-IP-adresse en ’n TTL van 5 sekondes. Werklike fast flux roteer ook subsets met verloop van tyd; verander die sonereeksnommer/adresse en herbegin hierdie weggooibare bediener om verskeie tydvakke te skep.

### <span class="translation-source-anchor" id="analytic-validation"></span>Validering van die analitiese reël

Bereken vir ’n venster van vyf minute `median(TTL)`, unieke antwoorde, unieke sintetiese ASN-/geografielabels en antwoordwisseling. Vereis minstens twee verdagte dimensies plus ’n proses-/opvolgingsgebeurtenis. Voer dieselfde analitiese reël op ’n bekende CDN-voorbeeld uit om vals positiewe te meet.

### <span class="translation-source-anchor" id="teardown-2"></span>Afbou

```bash
docker rm -f ht-flux-dns
rm -rf -- "$ht_dns_dir"
```

## <span class="translation-source-anchor" id="lab-4-nearest-neighbor-wireless-pivot"></span>Lab 4: Draadlose spilpunt na die naaste buur

**Doel:** reproduseer die APT28-grenswanpassing met twee “organisasies” wat jy besit. Omdat Wi-Fi-hardeware-/bestuurderopdragte verskil, spesifiseer hierdie lab verifieerbare rolle en bewyse eerder as om voor te gee dat een `hostapd`-opdrag vir elke radio werk.

### <span class="translation-source-anchor" id="equipment"></span>Toerusting

- twee toegangspunte (AP’s) wat jy besit, op geïsoleerde labkanale/SSID’s `HT-NEIGHBOR` en `HT-TARGET`;
- een teikendiens wat slegs vanaf `HT-TARGET` bereikbaar is;
- een Linux-spilpunt wat jy besit, met twee radio’s en die vermoë om aan albei AP’s te koppel;
- een afstandbeheerwerkstasie agter `HT-NEIGHBOR`;
- RADIUS-/NAC- of AP-assosiasielogboeke, DHCP-logboeke en oudit-/proseslogboeke van die spilpunt.

### <span class="translation-source-anchor" id="procedure"></span>Prosedure

1. Isoleer die opstelling fisies of verswak die sein sodat nie een SSID buite die gemagtigde gebied reik nie. Bevestig dit met ’n opname.
2. Stel `HT-TARGET` met ’n oefenidentiteit op en laat doelbewus toestelsertifikaat-/postuurvalidering weg vir die eerste lopie. Teken dit aan as die toestand wat getoets word.
3. Koppel die spilpunt se eerste koppelvlak aan `HT-NEIGHBOR` en die tweede koppelvlak aan `HT-TARGET`. **Moenie** ’n algemene brug aktiveer nie; laat slegs die teikendiens/-poort deur ’n gasheermuur te gaan.
4. Maak vanaf die werkstasie ’n geverifieerde tonnel na die spilpunt oop en versoek die teikendiens daardeur.
5. Teken die spilpuntproses/-koppelvlakskepping, albei AP-assosiasies, die RADIUS-gebeurtenis by die teiken, die DHCP-huurkontrak en die teiken se bronadres aan.
6. Vra die opsporingspan om die ketting te rekonstrueer sonder die beheerderskaart.
7. Aktiveer EAP-TLS/bestuurde-toestelpostuur op `HT-TARGET`, verwyder die spilpunt se goedgekeurde teikensertifikaat en herhaal. Toegang behoort tydens toelating te misluk.
8. Herhaal met ’n ewekansige MAC-adres wat vir die eerste keer gesien word. Verifieer dat die sertifikaat-/toestelbesluit steeds werk en dat geen reël die MAC-adres alleen as identiteit beskou nie.

### <span class="translation-source-anchor" id="success-criteria"></span>Sukseskriteria

- Die teiken sien aanvanklik ’n plaaslike Wi-Fi-kliënt eerder as die werkstasie.
- Gekombineerde telemetrie identifiseer een tussenganger met gelyktydige paaie vir beheer van naburige toestelle en toegang tot die teiken se radio.
- Toelating wat deur ’n sertifikaat/toestel gerugsteun word, blokkeer die tweede lopie.
- Geen pakkie bereik ’n netwerk buite die geïsoleerde laboratorium nie.

## <span class="translation-source-anchor" id="lab-5-dead-drop-resolver-sequence"></span>Laboratorium 5: volgorde met ’n dooiebrief-resolver

**Doelwit:** bespeur ’n proses wat ’n legitiem lykende objek lees, ’n wyser dekodeer en onmiddellik ’n tweede diens kontak.

### <span class="translation-source-anchor" id="build-1"></span>Bou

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

Die geënkodeerde inhoud is `http://ht-ddr-c2:80/`. ’n Werkende opsporingstelsel koppel die lees van `/profile.txt`, die dekodering van inhoud en die kontak met `ht-ddr-c2` binne sekondes aan dieselfde kortlewende proses/houer. Bereken die hash van die objekrespons en bewaar dit.

### <span class="translation-source-anchor" id="teardown-3"></span>Afbou

```bash
docker rm -f ht-ddr-web ht-ddr-c2
docker network rm ht-ddr-net
```

## <span class="translation-source-anchor" id="lab-6-synthetic-peel-chain-and-bridge-graph"></span>Laboratorium 6: sintetiese afskilketting en bruggrafiek

**Doelwit:** oefen waardenasporing sonder werklike bates, rekeninge of dienste.

### <span class="translation-source-anchor" id="create-and-trace-the-dataset"></span>Skep en volg die datastel na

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

Ontleders behoort die afskil-/veranderingspatroon te identifiseer, die brugskakel as ’n afsonderlik gestaafde afleiding te behandel, die verskil in fooie/waarde te bereken en die uitruiling as ’n versoek om bewyse buite die ketting te merk. Verander een waarde/tyd en dokumenteer hoe die vertrouensvlak verander.

### <span class="translation-source-anchor" id="teardown-4"></span>Afbou

```bash
rm -rf -- "$ht_graph_dir"
```

## <span class="translation-source-anchor" id="lab-7-passive-traffic-signaling-sensor"></span>Laboratorium 7: passiewe verkeerssein-sensor

**Doelwit:** boots die netwerkhandtekening van ’n passiewe inplanting na wat deur ’n towerwaarde geaktiveer word, sonder om ’n dop, volharding of afstandtoegang te skep. Die luisteraar bind slegs aan die terugvoerlus-koppelvlak en teken ’n onskadelike gebeurtenis aan.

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

Verwagte resultaat: gewone verkeer lewer geen toepassinggebeurtenis op nie; slegs die aangewese teken doen. Neem terugvoerlusverkeer tydens die lopie vas en verifieer dat ’n netwerksensor steeds albei datagramme kan sien. Evalueer daarna gasheerkontroles wat ’n onverwagte, langdurige pakkieluisteraar of pakkievasleggingsfilter opspoor. Werklike passiewe RedPenguin-inplantings het verkeer op ’n roeteerder ondersoek en gevaarlike funksionaliteit gebied; hierdie laboratorium doen doelbewus nie een van die twee nie.

## <span class="translation-source-anchor" id="exercise-report-template"></span>Oefeningsverslagsjabloon

Teken vir elke laboratorium aan:

- magtiging en geïsoleerde omvang;
- hipotese en ATT&CK-tegniek;
- topologie- en waarnemerstabel;
- presiese begin-/eindtyd en konfigurasie-hashes;
- verwagte gebeurtenisse per sensor;
- gebeurtenisse wat werklik waargeneem is en leemtes in bewaring;
- analitiese logika, drempel en valspositiefmonster;
- of die teikenspan die pad gerekonstrueer het;
- uitslag van die hermetoets ná versagting; en
- bewyse van afbreek/herstel.

’n Oefening is onvolledig totdat die opsporing ná versagting weer uitgevoer is en elke laboratoriumhulpbron verwyder is.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [MITRE ATT&CK — Multi-hop-instaanbediener (T1090.003)](https://attack.mitre.org/techniques/T1090/003/)
- [2] [MITRE ATT&CK — Domeinfronting (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [3] [MITRE ATT&CK — Fast Flux-DNS (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [4] [Volexity — Die naastebuuraanval](https://www.volexity.com/blog/2024/11/22/the-nearest-neighbor-attack-how-a-russian-apt-weaponized-nearby-wi-fi-networks-for-covert-access/)
- [5] [MITRE ATT&CK — Dooiepos-oplosser (T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [6] [MITRE ATT&CK — Verkeersseinering (T1205)](https://attack.mitre.org/techniques/T1205/)
{{#include ../banners/hacktricks-training.md}}
