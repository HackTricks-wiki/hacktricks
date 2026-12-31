# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>Plaaslike netwerk- en sokondersoek

{{#include ../../banners/hacktricks-training.md}}

Nadat jy ’n shell op ’n Linux-gasheer verkry het, is die nuttigste netwerkdoelwitte dikwels nie ekstern blootgestel nie. Dienste wat slegs op loopback luister, veth-netwerke, Unix-sokke, tydelike luisteraars, pakkievasleggings en plaaslike brandmuurreëls kan geloofsbriewe of aanvalsvlakke wat slegs plaaslik beskikbaar is, blootlê.

Hierdie bladsy fokus op praktiese plaaslike tegnieke ná uitbuiting, nie op algemene pentoetsing van afgeleë netwerke nie. Sien [Netwerkinligting](./) vir die verwante werkvloeie.

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>Ondersoek van loopback- en plaaslike dienste

Begin deur luisterende dienste, hul bindadresse en die eienaarsproses te identifiseer wanneer toestemmings dit toelaat.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

Belangrike patrone:

- `127.0.0.1:<port>` of `[::1]:<port>`: by verstek slegs vanaf die gasheer bereikbaar.<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`: bereikbaar op alle IPv4-koppelvlakke, tensy dit gefiltreer word.<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12` of `192.168.0.0/16` op `veth*`, `docker*`, `br-*`, `cni*`: waarskynlik houer- of plaaslike laboratoriumnetwerke.<sup>[[23]](#references)[[24]](#references)</sup>
- Unix-sokke onder `/run`, `/var/run`, `/tmp` of toepassingsgidse: plaaslike IPC-aanvalsvlakke.<sup>[[5]](#references)</sup>

Vir die historiese [snapd-sokontleedprobleem, CVE-2019-7304](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing), ondersoek die lopende daemoon, sy plaaslike API-sok en die geïnstalleerde pakket- of snap-hersiening teen die regstelling vir daardie verspreiding. Die fout was in snapd se validering van ’n eweknie se sokadres, nie in `snap-confine` nie; ’n `snap-confine`-lêer met set-user-ID of ’n stroomop-weergawestring alleen kan nie blootstelling bevestig nie. Ubuntu het regstellings met weergawe-spesifieke pakkette uitgereik, en snapd kon onafhanklik van die verspreidingspakket vanaf ’n snap verfris gewees het. Bevestig die werklike lopende bou en plaaslike bereikbaarheid van die sok voordat jy die bevoorregte API-grens beoordeel. Passiewe opsomming behoort nie ’n vervaardigde sokversoek te stuur of ’n snap te installeer nie.

’n Loopback-luisteraar wat deur [`socat` met `EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html) geloods word, kan plaaslike kliëntinvoer na ’n afsonderlike program deurgee. Vergelyk die luisteraar se opdrag, uitvoerbare pad, effektiewe kindproses-identiteit, plaaslike bereikbaarheid en verifikasie voordat jy ’n pasgemaakte diens in worteleienaarskap as ’n leidraad vir voorregverhoging beskou. ’n Geheueveiligheidsfout of onveilige pad van invoer na opdrag vereis bewyse uit die spesifieke binêre lêer en bou; die poortnommer, `socat`-proses of worteleienaarskap alleen bewys dit nie. Passiewe opsomming behoort by proses-, sok- en lêermetadata te stop, eerder as om invoer na die diens te stuur.

’n Plaaslike Salt-meester kan op TCP 4505 en 4506 luister, ook op loopback of ’n houer-gepubliseerde gasheerpoort. [Salt se 3000.2-vrystellingsaantekeninge](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html) beskryf ’n fout wat metode-toegang sonder verifikasie moontlik maak, CVE-2020-11651, reggestel in stroomop-weergawes 2019.2.4 en 3000.2. Vergelyk die luisteraar met die werklike `salt-master`-proses, bereikbare koppelvlak, geïnstalleerde pakket en verskafferregstellings, en sy effektiewe houer- of gasheeridentiteit voordat jy dit as ’n leidraad vir voorregverhoging beskou; ’n poort of stroomop-weergawe alleen is nie bewys nie. As ’n meester binne ’n houer loop, is impak op gasheerwortel ’n afsonderlike grens: bevestig dat ’n bruikbare API-sok van die gasheerruntime gemonteer en vanuit daardie houer toeganklik is. Passiewe opsomming behoort nie die Salt-versoekbediener te navraagdoen of ’n houer te skep om blootstelling te bepaal nie. Sien [Salt se poortdokumentasie](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) en [triage van die looptyd-API](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md).

Karteer plaaslike poorte met liggewig-probes.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

Gebruik `nmap` plaaslik indien dit beskikbaar is.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>Sokgeaktiveerde dienste en oorgeërfde netwerktoegang

’n Luisteraar wat deur systemd besit word, kan ’n tans onaktiewe diens met die eerste verbinding begin. Moenie ’n eindpunt uitsluit bloot omdat sy daemon nie in `ps` verskyn nie.<sup>[[29]](#references)</sup>

Karteer sokadresse na die eenhede wat hulle aktiveer. `--all` sluit onaktiewe sokeenhede in; korreleer dus die lys met `ActiveState` en aktiewe luisteraars. Die gebruikerbestuurder-opdrag dek die huidige gebruiker se bestuurder, nie elke gebruiker se sokke nie.<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

Vervang `app.socket` met ’n ontdekte eenheid en volg die teiken van `ACTIVATES`/`Triggers`. Met `Accept=yes`, ondersoek die ooreenstemmende `app@.service`-sjabloon en enige aktiewe instansie, eerder as om `app.service` te veronderstel.<sup>[[29]](#references)</sup> Lees albei eenheidlêers en aftrekstukke met `cat`, vergelyk dan die gelaaide eienskappe met `show`: lêers wat geredigeer is sonder om die bestuurder te herlaai, kan van die gelaaide konfigurasie verskil.<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

Soek na kontroles wat op die verkeerde grens toegepas word:

- **`PrivateNetwork=yes` op die diens:** aktiveringsokke kom gewoonlik uit die gasheernetwerknaamruimte en bly bruikbaar vir die geïsoleerde diens. Toets vanuit die sok se naamruimte, nie die diens se private teruglusadres nie; kyk of die sokeenheid self ’n ander naamruimte kies.<sup>[[29]](#references)[[31]](#references)</sup>
- **`RestrictAddressFamilies=AF_UNIX` op die diens:** dit verbied nie ’n oorgeërfde TCP-sok nie. Dit beperk die skep van sokke, eerder as die gebruik van sokaktiveringsbeskrywers.<sup>[[31]](#references)[[34]](#references)</sup>
- **`IPAddressDeny=any` net op die diens:** sy IP-toegangslys filtreer nie beskrywers wat deur sokaktivering ontvang word nie. Ondersoek die sokeenheid se eie toelaat-/weierlyste en sy ouerskywe voordat jy aflei dat die eindpunt geblokkeer is. Hierdie IP-filters dek nie Unix-sokke nie.<sup>[[32]](#references)</sup>

Nadat jy ’n HTTP-luisteraar geïdentifiseer het, toets sy bereikbaarheid as die foothold-rekening sonder om eenhede of brandmuurreëls te verander. Die versoek kan die diens aktiveer.<sup>[[29]](#references)</sup> Skakel instaanbedienergebruik vir hierdie direkte toets af en beperk die duur daarvan.<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

’n Antwoord bevestig bereikbaarheid, nie toestemming om bevoorregte API-bewerkings uit te voer nie. Gaan voort met [interaksie met Unix-sokke](#unix-socket-interaction-and-command-injection) of [opdraginspuiting deur sokke](socket-command-injection.md), na gelang van die geval. [Skryfbare diens-/sokeenhede](../interesting-files-permissions/write-to-root.md#service--socket-files) is ’n afsonderlike eskalasiepad.

Ubuntu 24.04 LTS is ’n praktiese voorbeeld van gegenereerde luisteraarkonfigurasie: sy SSH-sokgenerator lei poort-/adresinstellings van die SSH-daemon se konfigurasie af. Ondersoek sok-aftrekstukke en gelaaide luisteraars, eerder as om net op die daemon se konfigurasielêer staat te maak.<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>Versteekte veth- en houersubnette

Houergestuurde of laboratoriumomgewings stel dikwels dienste net op ’n brug- of veth-subnet beskikbaar. Inventariseer koppelvlakke en roetes voordat jy aanvaar dat ’n diens onbereikbaar is.<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

Vind waarskynlike plaaslike subnette.<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

Ondersoek ’n ontdekte subnet versigtig.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

Die tegniek is nuttig wanneer ’n webpaneel, ontfoutings-eindpunt of hulpdiens vir eksterne skanderings versteek is, maar vanaf die gekompromitteerde gasheer of houernetwerk bereikbaar is.

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>Notebook-dienstbewyse oor gebruikersgrense heen

’n Notebook-diens wat aan loopback gekoppel is, kan met ’n opstarttoken staaf wat na sy prosesuitvoer geskryf word. As daardie uitvoer herlei word na ’n loglêer wat vir ’n ander plaaslike rekening leesbaar is, kan die token ’n gebruikersgrens oorsteek en kode-uitvoering in die notebook-bediener se rekening moontlik maak. Vergelyk die eienaar van die luisterproses, die bestemming en toestemmings van die loglêer, die huidige tokenkonfigurasie en notebook-toegangsbeheer voordat jy ’n logpad as ’n moontlike eskalasieroete beskou. Lys logmetadata tydens passiewe enumerasie; moenie tokens druk of aan die diens koppel bloot om die gasheer te klassifiseer nie.

’n Jupyter Lab-diens kan sy token ook in ’n leesbare systemd `ExecStart` of in die lopende opdragreël (`ps auxww`) blootlê, en nie net in opstartlogboeke nie. In die gerapporteerde voorbeeld het `User=analyst` en `--ServerApp.token` sowel die aanmeldbewys as die rekening agter ’n `127.0.0.1:8888`-luisteraar geïdentifiseer. Met toegang tot die gasheer het die token en `ssh -L 8888:127.0.0.1:8888 user@host` toegang tot Jupyter Lab se Terminal as daardie diensgebruiker moontlik gemaak. Kontroleer die effektiewe eenheidgebruiker, prosesargumente, luisteraar en token se geldigheid saam; ’n loopback-binding is op sigself nie ’n magtigingsgrens nie.<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>Plaaslike pivotering met socat of SSH

As ’n diens aan loopback gekoppel is, stel dit deur ’n toegelate kanaal beskikbaar eerder as om die diens self te verander.

Stuur ’n plaaslike HTTP-diens met SSH deur.<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

Brug ’n plaaslike poort met `socat` wanneer jy reeds doptoegang het.<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

Stuur ’n Unix-sokkel na TCP deur vir plaaslike toetsing.<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

Dit buit op sigself niks uit nie. Dit maak ’n oppervlak wat slegs plaaslik beskikbaar is, bereikbaar vanaf jou gereedskap sodat jy daarmee kan kommunikeer soos met ’n gewone diens.

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>Banierondersoek en eenvoudige protokolle

Nie elke diens is HTTP nie. Baie plaaslike dienste verklap genoeg inligting deur ’n banier of eenreëlprotokol.

Basiese ondersoeke.<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

HTTP-kontrole sonder ’n blaaier.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

Vir TLS.<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

Die doel is om die protokol, verifikasiemetode en weergawe te identifiseer, en vas te stel of die diens plaaslike kliënte vertrou.

Vir ’n aiohttp-luisteraar, hersien die statiese roetekonfigurasie sowel as die weergawe daarvan. CVE-2024-23334 raak aiohttp-weergawes voor 3.9.2 wanneer ’n statiese roete `follow_symlinks=True` aktiveer: versoeke na daardie roete kan lêers buite die statiese wortel lees. As die diens as root loop, kan dit lêers blootlê wat vir root leesbaar is, mits die roete bereikbaar is. ’n Weergawebanier of loopback-binding alleen bewys nie die kwesbare konfigurasie of lêertoegang nie.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>Vaslegging van loopback-verkeer

Plaaslike verkeer kan opskrifte, bearer-tokens, Basic Auth-aanmeldingsbesonderhede of toepassingspesifieke geheime blootlê.<sup>[[17]](#references)[[25]](#references)</sup> Neem slegs in gemagtigde omgewings vas.

Vang loopback-HTTP-verkeer vas.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

Vang verkeer van ’n spesifieke plaaslike diens vas.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

Dekodeer Basic Auth uit ’n vasgelegde of aangetekende opskrif.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

Nuttige stringe om in teksvasleggings na te soek:

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>TLS-sleutelaantekening

As jy in ’n laboratorium die kliëntproses se omgewing kan beheer, kan `SSLKEYLOGFILE` TLS-sessies ontsyferbaar maak in Wireshark of versoenbare nutsmiddels.<sup>[[19]](#references)[[20]](#references)</sup> Dit is nuttig om plaaslike HTTPS-verkeer te verstaan sonder om TLS self aan te val.

Laat ’n kliënt loop met sleutelaantekening geaktiveer.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

Vang terselfdertyd die verkeer vas.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

Laai dan `/tmp/tls.pcap` en `/tmp/sslkeys.log` in Wireshark. Dit werk slegs wanneer die kliëntbiblioteek NSS-styl-sleutelaantekening ondersteun en jy die omgewing kan stel voordat die verbinding gemaak word.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Unix-sokinteraksie en opdrag-inspuiting

Unix-sokke is plaaslike IPC-eindpunte.<sup>[[5]](#references)</sup> Hulle kan HTTP-API’s, pasgemaakte protokolle of onveilige opdraghanteerders blootlê.<sup>[[12]](#references)[[14]](#references)</sup>

’n Sok wat deur root besit word en groep-skryftoestemming het, is ’n magtigingsgrens, nie op sigself ’n kwesbaarheid nie. Vergelyk die groep en modus daarvan met die huidige rekening, identifiseer die luisterende proses en hersien wat dié proses van kliënte aanvaar voordat jy risiko bepaal. Veral ’n bevoorregte diens wat ingediende PHP uitvoer, kan ’n tweede grens oorsteek as dit ook ’n pad na `php.ini` vertrou wat deur die oproeper gekies is, of die oproeper toelaat om `disable_functions` of `open_basedir` te verander; ondersoek die effektiewe konfigurasie en die diens se valideringspad. Die [PHP-konfigurasiegids](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md) verduidelik dié direktiewe. Sokmetadata alleen bewys nie kode-uitvoering nie.

Vind sokke.<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Interaksie met HTTP oor ’n Unix-sok.<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

Interaksie met ’n rou sok.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

As gebruikerinvoer vir ’n sok aan ’n dop of bevoorregte helper deurgegee word, kan dit opdrag-inspuiting tot gevolg hê.<sup>[[26]](#references)</sup> Sien [Sokopdrag-inspuiting](socket-command-injection.md) vir ’n gefokusde voorbeeld.

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>Hersiening van nftables en gemagtigde reëlveranderings

Plaaslike brandmuurreëls kan verklaar waarom ’n diens plaaslik sigbaar is, maar op afstand geblokkeer word, of waarom ’n hoë poort vanaf een koppelvlak onbereikbaar lyk.<sup>[[22]](#references)</sup>

Gaan reëls na.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

Soek na reëls wat verkeer na ’n teikenpoort laat val.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

Verwyder in ’n gemagtigde laboratorium ’n spesifieke blokkeringsreël volgens sy handvatsel.<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

Verkies om die presiese handvatsel te verwyder eerder as om volledige tabelle leeg te maak. Die tegniek is om die presiese filter te identifiseer wat die gedrag veroorsaak en slegs daardie reël te verander.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>Vinnige werkvloei

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

Prioritiseer dienste wat slegs plaaslik beskikbaar is, as ’n gebruiker met meer voorregte loop, administrasie-/ontfoutingsfunksies blootstel, of plaaslike teruglus-/houernetwerkkliënte vertrou.



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [ss(8) — Linux-handleidingbladsy](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — Linux-handleidingbladsy](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — Linux-handleidingbladsy](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: Adresseringsargitektuur vir IP-weergawe 6](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — Linux-handleidingbladsy](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [Herleiding (Bash-verwysingshandleiding)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [timeout-aanroep (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [Poortskanderingstegnieke (Nmap-verwysingsgids)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [Gasheerontdekking (Nmap-verwysingsgids)](https://nmap.org/book/man-host-discovery.html)
- [10] [Poortspesifikasie en skanderingsvolgorde (Nmap-verwysingsgids)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — Linux-handleidingbladsy](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — Linux-handleidingbladsy](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — OpenBSD-handleidingbladsy](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — OpenSSL-dokumentasie](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — Linux-handleidingbladsy](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: Die HTTP-verifikasieskema ‘Basic’](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [base64-aanroep (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — OpenSSL-dokumentasie](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wireshark-wiki](https://wiki.wireshark.org/tls)
- [21] [Wireshark-gebruikersgids](https://www.wireshark.org/docs/wsug_html/)
- [22] [nftables-handleiding](https://netfilter.org/projects/nftables/manpage.html)
- [23] [Adres-toewysing vir private internetwerke (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — Linux-handleidingbladsy](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [Die OAuth 2.0-magtigingsraamwerk: Gebruik van draertokens (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78: Onbehoorlike neutralisering van spesiale elemente wat in ’n OS-opdrag gebruik word](https://cwe.mitre.org/data/definitions/78.html)
- [27] [aiohttp-instandhoueradvies: deurkruising van statiese roetes met follow_symlinks](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — Jupyter-token blootgestel deur systemd en prosesargumente](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — Sok-eenheidkonfigurasie](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — Inspekteer eenhede, sokke en gelaaide eienskappe](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — Netwerknaamruimtes en beperkings op adresfamilies](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — IP-toegangslyste vir sokke en dienste](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu: SSHd gebruik nou sokgebaseerde aktivering](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux-oudit: RestrictAddressFamilies-instelling](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
