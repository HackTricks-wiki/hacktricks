# <span class="translation-source-anchor" id="traffic-capture-firewall-and-egress-triage"></span>Verkeersvaslegging, brandmuur- en uitgaande-verkeer-triage

{{#include ../../banners/hacktricks-training.md}}

Nadat jy [plaaslike luisterpoorte en Unix-sokke](local-network-and-socket-triage.md) opgespoor het, ondersoek watter koppelvlakke hul verkeer dra en watter brandmuur- of instaanbedienerreëls bereikbaarheid beïnvloed. ’n Diens wat net op die terugvoerkoppelvlak luister, kan sensitiewe HTTP-opskrifte dra, selfs wanneer dit nie vanaf ’n ander gasheer bereikbaar is nie.

## <span class="translation-source-anchor" id="check-capture-permissions-and-choose-an-interface"></span>Gaan vasleggingsregte na en kies ’n koppelvlak

```bash
ip -br addr
ip route
getcap "$(command -v dumpcap)" 2>/dev/null
tcpdump -D 2>/dev/null
```

`dumpcap` kan pakkievasleggingsvermoëns hê selfs wanneer die huidige gebruiker nie sudo-toegang het nie. Gaan die uitvoerbare lêer se werklike vermoëns en groepregte na. Vang verkeer op die kleinste nuttige koppelvlak vas, vir die kortste bruikbare tydsduur en met ’n toepaslike filter; ’n vaslegging kan aanmeldbewyse of persoonlike data bevat.

```bash
sudo tcpdump -i lo -s 0 -w /tmp/loopback.pcap 'tcp port 8080'
tshark -r /tmp/loopback.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
tcpflow -r /tmp/loopback.pcap 2>/dev/null
```

`tcpflow` rekonstrueer gewone-teks-TCP-strome; `tshark` kan ’n vaslegging filter en velde daaruit onttrek. Vir TLS-verkeer vereis dekripsie eindsleutels of ’n ondersteunde kliënt wat voor die verbinding vir `SSLKEYLOGFILE` opgestel is. Die [plaaslike-netwerk-triagebladsy](local-network-and-socket-triage.md#tls-key-logging) wys dié werkvloei. Moenie ’n geënkripteerde vaslegging as leesbare gewone teks beskou nie.

Gestoorde voorvalartefakte kan daardie beoordeling verander. ’n [Linux-kernstorting is ’n beeld van die proses se geheue](https://man7.org/linux/man-pages/man5/core.5.html), wat moontlik ’n sessiesleutel behou; as ’n leesbare storting en pakkievaslegging van dieselfde proses en sessie afkomstig is, kan ’n ontleder moontlik daardie verkeer dekripteer. Maak eers ’n inventaris van artefakpaaie en -regte, en verifieer daarna afsonderlik die prosesidentiteit, vasleggingstyd, protokol en sleutelformaat. Gedekripteerde verkeer of ’n herwonne argief is ’n leidraad tot moontlike openbaarmaking, nie bewys van ’n ander rekening se toegang nie: enige gedeeltelike SSH-sleutelmateriaal moet steeds gerekonstrueer en met die ooreenstemmende publieke sleutel vergelyk word, en die rekening se SSH-beleid moet dit aanvaar. Moenie kernstortings se inhoud of vasleggingvragte in breë enumerasie-uitvoer uitdump nie.

## <span class="translation-source-anchor" id="identify-firewall-layers"></span>Identifiseer brandmuurlae

```bash
sudo nft list ruleset 2>/dev/null
sudo iptables-save 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null
```

`nftables` en `iptables` kan deur verspreidingspesifieke omhulsels soos UFW of firewalld beskikbaar gestel word. Lees die aktiewe reëls en die omhulsel se volgehoue konfigurasie; ’n reël wat in een voorstelling sigbaar is, is moontlik deur ’n ander nutsprogram gegenereer. Ondersoek koppelvlak, rigting, bron, bestemming, protokol, poort en verbindingstoestand voordat jy ’n geblokkeerde diens aan ’n bepaalde reël toeskryf. Sien [hersiening van nftables-reëls](local-network-and-socket-triage.md#nftables-review-and-authorized-rule-changes) vir ’n gerigte voorbeeld.

Vir die reëlverwysing, sien [iptables-kettings, filtering en volharding](iptables-and-suricata.md#iptables). Vir IDS/IPS-installasie, inlynkonfigurasie en handtekeninge, sien [Suricata-opstelling en -reëls](iptables-and-suricata.md#suricata).

## <span class="translation-source-anchor" id="test-egress-and-proxy-behavior"></span>Toets uitgaande verkeer en instaanbedienergedrag

```bash
ip route get 1.1.1.1
getent hosts example.com
curl -I --connect-timeout 3 https://example.com/
printenv http_proxy https_proxy all_proxy no_proxy 2>/dev/null
```

Onderskei DNS-faling van TCP-, TLS- of instaanbedienerfaling. Toets die spesifieke bestemming en protokol wat vir die beoordeling ter sake is; ICMP-bereikbaarheid beteken nie dat TCP of UDP toegelaat word nie. As ’n instaanbediener opgestel is, vergelyk die bedoelde instaanbediener-versoek met dieselfde teiken onder die toepaslike `no_proxy`-reëls. ’n Plaaslike poortaanstuur kan ook ’n terugvoerkoppelvlakdiens elders beskikbaar maak; hersien dus aktiewe luisterpoorte en SSH-tonnels wanneer die brandmuuroorsig en waargenome blootstelling nie ooreenstem nie.
{{#include ../../banners/hacktricks-training.md}}
