# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>Provera lokalne mreže i soketa

{{#include ../../banners/hacktricks-training.md}}

Nakon pristupa komandnoj ljusci na Linux hostu, najkorisnije mrežne mete često nisu izložene spolja. Servisi dostupni samo preko loopback interfejsa, veth mreže, Unix soketi, privremeni slušaoci, snimci paketa i lokalna pravila zaštitnog zida mogu otkriti akreditive ili površine napada dostupne samo lokalno.

Ova stranica se bavi praktičnim tehnikama posteksploatacije na lokalnom sistemu, a ne opštim testiranjem bezbednosti udaljenih mreža. Povezane postupke potražite u odeljku [Informacije o mreži](./).

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>Popisivanje loopback interfejsa i lokalnih servisa

Počnite tako što ćete utvrditi koji servisi slušaju, njihove adrese na kojima su vezani i proces koji ih poseduje, ako dozvole to dopuštaju.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

Važni obrasci:

- `127.0.0.1:<port>` ili `[::1]:<port>`: podrazumevano dostupno samo sa hosta.<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`: dostupno na svim IPv4 interfejsima, osim ako pristup nije filtriran.<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12` ili `192.168.0.0/16` na interfejsima `veth*`, `docker*`, `br-*` ili `cni*`: verovatno kontejnerske ili lokalne laboratorijske mreže.<sup>[[23]](#references)[[24]](#references)</sup>
- Unix soketi u direktorijumima `/run`, `/var/run`, `/tmp` ili direktorijumima aplikacija: površine za lokalnu međuprocesnu komunikaciju (IPC).<sup>[[5]](#references)</sup>

Za istorijski [problem u obradi soketa snapd-a, CVE-2019-7304](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing), pregledajte pokrenuti demon, njegov lokalni API soket i instalirani paket ili reviziju snap paketa i uporedite ih sa ispravkom za tu distribuciju. Greška je bila u proveri snapd-a za adresu soketa drugog procesa, a ne u `snap-confine`; datoteka `snap-confine` sa set-user-ID bitom ili sam niz verzije iz upstream-a ne mogu da potvrde izloženost. Ubuntu je isporučio ispravke u verzijama paketa specifičnim za izdanja, a snapd je možda ažuriran iz snap paketa nezavisno od paketa distribucije. Pre procene granice privilegovanog API-ja, potvrdite stvarno pokrenutu verziju i dostupnost lokalnog soketa. Pasivno popisivanje ne bi trebalo da šalje posebno oblikovan zahtev preko soketa niti da instalira snap paket.

Slušalac na loopback interfejsu pokrenut preko [`socat` sa opcijom `EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html) može da prosledi ulaz lokalnog klijenta drugom programu. Pre nego što prilagođenu uslugu u vlasništvu korisnika root označite kao mogući put do eskalacije privilegija, proverite komandu slušaoca, putanju izvršne datoteke, efektivni identitet podređenog procesa, lokalnu dostupnost i autentifikaciju. Za utvrđivanje greške u bezbednosti memorije ili nebezbednog puta od ulaza do komande potrebni su dokazi iz konkretnog binarnog fajla i verzije; broj porta, proces `socat` ili vlasništvo korisnika root sami po sebi nisu dovoljni. Pasivno popisivanje treba da se ograniči na metapodatke procesa, soketa i datoteka, bez slanja ulaza servisu.

Lokalni Salt master može da sluša na TCP portovima 4505 i 4506, uključujući loopback interfejs ili port hosta objavljen iz kontejnera. [Beleške o izdanju Salt 3000.2](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html) opisuju grešku koja je omogućavala pristup metodama bez autentifikacije, CVE-2020-11651, ispravljenu u upstream verzijama 2019.2.4 i 3000.2. Pre nego što ovo označite kao mogući put do eskalacije privilegija, uporedite slušaoca sa stvarnim procesom `salt-master`, dostupnim interfejsom, instaliranim paketom i ispravkama dobavljača, kao i efektivnim identitetom kontejnera ili hosta; sam port ili upstream verzija nisu dokaz. Ako master radi unutar kontejnera, uticaj na root pristup hostu predstavlja zasebnu granicu: proverite da li je upotrebljiv soket API-ja okruženja za izvršavanje na hostu montiran i dostupan iz tog kontejnera. Pasivno popisivanje ne bi trebalo da šalje upite Salt serveru zahteva niti da pravi kontejner radi utvrđivanja izloženosti. Pogledajte [Saltovu dokumentaciju za portove](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) i [trijažu API-ja tokom izvršavanja](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md).

Mapirajte lokalne portove pomoću laganih sondi.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

Ako je dostupan, koristite `nmap` lokalno.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>Usluge koje aktiviraju soketi i nasleđeni mrežni pristup

Soket kojim upravlja systemd može da pokrene trenutno neaktivnu uslugu pri prvoj vezi. Nemojte odbaciti krajnju tačku samo zato što njen demon nije prisutan u `ps`.<sup>[[29]](#references)</sup>

Mapirajte adrese soketa na jedinice koje aktiviraju. Opcija `--all` obuhvata neaktivne jedinice soketa, pa povežite spisak sa vrednošću `ActiveState` i aktivnim osluškivačima. Komanda za upravljač korisnika obuhvata upravljač trenutnog korisnika, a ne sokete svih korisnika.<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

Zamenite `app.socket` otkrivenom jedinicom i pratite njeno odredište `ACTIVATES`/`Triggers`. Kada je `Accept=yes`, pregledajte odgovarajući predložak `app@.service` i sve aktivne instance, umesto da pretpostavite da je u pitanju `app.service`.<sup>[[29]](#references)</sup> Pročitajte obe datoteke jedinica i dopunske datoteke pomoću `cat`, zatim uporedite učitana svojstva pomoću `show`: datoteke izmenjene bez ponovnog učitavanja upravljača mogu se razlikovati od učitane konfiguracije.<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

Potražite kontrole primenjene na pogrešnoj granici:

- **`PrivateNetwork=yes` za uslugu:** soketi za aktivaciju obično potiču iz mrežnog imenskog prostora domaćina i ostaju upotrebljivi iz izolovane usluge. Testirajte iz imenskog prostora soketa, a ne iz privatne povratne petlje usluge; proverite da li sama jedinica soketa bira drugi imenski prostor.<sup>[[29]](#references)[[31]](#references)</sup>
- **`RestrictAddressFamilies=AF_UNIX` za uslugu:** ovo ne zabranjuje nasleđeni TCP soket. Ograničava kreiranje soketa, a ne korišćenje deskriptora za aktivaciju soketa.<sup>[[31]](#references)[[34]](#references)</sup>
- **`IPAddressDeny=any` samo za uslugu:** njena lista IP pristupa ne filtrira deskriptore primljene putem aktivacije soketa. Pregledajte sopstvene liste dozvola/zabrana jedinice soketa i njenih nadređenih isečaka pre nego što zaključite da je krajnja tačka blokirana. Ovi IP filteri ne obuhvataju Unix sokete.<sup>[[32]](#references)</sup>

Nakon što identifikujete HTTP osluškivač, testirajte njegovu dostupnost kao nalog koji ste kompromitovali, bez menjanja jedinica ili pravila zaštitnog zida. Zahtev može da aktivira uslugu.<sup>[[29]](#references)</sup> Za ovaj direktni test isključite korišćenje proksija i ograničite trajanje.<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

Odgovor potvrđuje dostupnost, ali ne i dozvolu za obavljanje privilegovanih API operacija. Po potrebi nastavite sa [interakcijom sa Unix soketom](#unix-socket-interaction-and-command-injection) ili [ubacivanjem komandi u soket](socket-command-injection.md). [Jedinice usluge/soketa sa dozvolom za pisanje](../interesting-files-permissions/write-to-root.md#service--socket-files) predstavljaju zaseban put za eskalaciju.

Ubuntu 24.04 LTS je praktičan primer generisane konfiguracije osluškivača: njegov generator SSH soketa izvodi podešavanja porta/adrese iz konfiguracije SSH demona. Pregledajte dopunske datoteke soketa i učitane osluškivače, umesto da se oslanjate samo na konfiguracionu datoteku demona.<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>Skriveni veth i podmreže kontejnera

U okruženjima sa kontejnerima ili laboratorijskim okruženjima usluge su često dostupne samo na mostu ili veth podmreži. Nabrojte interfejse i rute pre nego što pretpostavite da usluga nije dostupna.<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

Pronađite verovatne lokalne podmreže.<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

Pažljivo ispitajte otkrivenu podmrežu.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

Ova tehnika je korisna kada su veb-panel, krajnja tačka za otklanjanje grešaka ili pomoćna usluga skriveni od spoljašnjih skeniranja, ali dostupni sa kompromitovanog domaćina ili iz mreže kontejnera.

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>Notebook servisni tokeni između korisnika

Notebook servis na loopback adresi može da se autentifikuje početnim tokenom ispisanim u izlaz procesa. Ako se taj izlaz preusmerava u evidenciju koju može da čita drugi lokalni nalog, token može preći granicu između korisnika i omogućiti izvršavanje koda pod nalogom notebook servera. Pre nego što putanju evidencije tretirate kao trag za eskalaciju, utvrdite vlasnika procesa koji osluškuje, odredište evidencije i dozvole, trenutnu konfiguraciju tokena i kontrole pristupa notebook-u. Tokom pasivnog prikupljanja podataka zabeležite metapodatke evidencije; nemojte ispisivati tokene niti se povezivati sa servisom samo da biste klasifikovali host.

Servis Jupyter Lab može da izloži svoj token i u čitljivom systemd `ExecStart` ili u komandnoj liniji procesa u pokretu (`ps auxww`), a ne samo u evidencijama pokretanja. U prijavljenom primeru, `User=analyst` i `--ServerApp.token` otkrili su i pristupni podatak i nalog iza procesa koji osluškuje na `127.0.0.1:8888`. Uz pristup hostu, token i `ssh -L 8888:127.0.0.1:8888 user@host` omogućili su pristup terminalu Jupyter Lab-a kao korisnik tog servisa. Proverite efektivnog korisnika jedinice, argumente procesa, proces koji osluškuje i validnost tokena zajedno; samo vezivanje za loopback nije granica autorizacije.<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>Lokalno prosleđivanje pomoću socat-a ili SSH-a

Ako je servis vezan za loopback, izložite ga preko dozvoljenog kanala umesto da menjate sam servis.

Prosledite lokalni HTTP servis pomoću SSH-a.<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

Povežite lokalni port pomoću `socat` kada već imate pristup ljusci.<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

Prosledite Unix utičnicu na TCP radi lokalnog testiranja.<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

Ovim se samo po sebi ništa ne iskorišćava. Lokalnu površinu napada čini dostupnom vašim alatima kako biste mogli da komunicirate s njom kao s običnim servisom.

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>Prikupljanje banera i jednostavni protokoli

Nisu svi servisi HTTP. Mnogi lokalni servisi otkrivaju dovoljno informacija putem banera ili jednolinijskog protokola.

Osnovne provere.<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

HTTP provera bez pregledača.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

Za TLS.<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

Cilj je utvrditi protokol, šemu autentifikacije, verziju i da li servis veruje lokalnim klijentima.

Kod aiohttp procesa koji osluškuje, proverite konfiguraciju statičkih ruta, kao i njegovu verziju. CVE-2024-23334 utiče na aiohttp verzije starije od 3.9.2 kada statička ruta omogućava `follow_symlinks=True`: zahtevi upućeni toj ruti mogu da čitaju datoteke izvan statičkog korena. Ako se servis izvršava kao root, može da izloži datoteke koje root može da čita, pod uslovom da je ruta dostupna. Sama oznaka verzije ili vezivanje za loopback interfejs ne potvrđuju ranjivu konfiguraciju niti pristup datotekama.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>Snimanje loopback saobraćaja

Lokalni saobraćaj može otkriti zaglavlja, bearer tokene, akreditive za Basic Auth ili tajne specifične za aplikaciju.<sup>[[17]](#references)[[25]](#references)</sup> Snimajte saobraćaj samo u ovlašćenim okruženjima.

Snimite loopback HTTP saobraćaj.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

Snimite saobraćaj određene lokalne usluge.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

Dekodirajte Basic Auth iz snimljenog ili evidentiranog zaglavlja.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

Korisni nizovi koje treba tražiti u tekstualnim snimcima:

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>Evidentiranje TLS ključeva

Ako u laboratorijskom okruženju možete da kontrolišete okruženje klijentskog procesa, `SSLKEYLOGFILE` može omogućiti dešifrovanje TLS sesija u Wireshark-u ili kompatibilnim alatima.<sup>[[19]](#references)[[20]](#references)</sup> Ovo je korisno za razumevanje lokalnog HTTPS saobraćaja bez napada na sam TLS.

Pokrenite klijenta sa omogućenim evidentiranjem ključeva.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

Istovremeno snimajte saobraćaj.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

Zatim učitajte `/tmp/tls.pcap` i `/tmp/sslkeys.log` u Wireshark. Ovo funkcioniše samo kada klijentska biblioteka podržava evidentiranje ključeva u stilu NSS-a i kada možete da podesite okruženje pre uspostavljanja veze.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Interakcija sa Unix utičnicama i ubacivanje komandi

Unix utičnice su lokalne IPC krajnje tačke.<sup>[[5]](#references)</sup> Mogu da izlažu HTTP API-je, prilagođene protokole ili nebezbedne rukovaoce komandama.<sup>[[12]](#references)[[14]](#references)</sup>

Utičnica u vlasništvu root-a sa dozvolom za grupno upisivanje predstavlja granicu ovlašćenja, a ne ranjivost samu po sebi. Uporedite njenu grupu i režim dozvola sa trenutnim nalogom, utvrdite koji proces osluškuje i proverite šta taj proces prihvata od klijenata pre nego što procenite rizik. Posebno, privilegovana usluga koja izvršava poslati PHP može preći drugu granicu ako takođe veruje putanji `php.ini` koju bira pozivalac ili mu dozvoljava da promeni `disable_functions` ili `open_basedir`; proverite efektivnu konfiguraciju i putanju provere usluge. [Vodič za PHP konfiguraciju](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md) objašnjava te direktive. Sami metapodaci utičnice ne potvrđuju izvršavanje koda.

Pronađite utičnice.<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Interakcija sa HTTP-om preko Unix utičnice.<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

Interakcija sa sirovom utičnicom.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

Ako se korisnički kontrolisani ulaz iz utičnice prosledi ljusci ili privilegovanom pomoćnom programu, to može dovesti do ubacivanja komandi.<sup>[[26]](#references)</sup> Za konkretan primer pogledajte [Ubacivanje komandi preko utičnice](socket-command-injection.md).

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>Pregled nftables pravila i ovlašćene izmene

Lokalna pravila zaštitnog zida mogu objasniti zašto je servis lokalno dostupan, ali blokiran sa udaljene lokacije, ili zašto se čini da je visoki port nedostupan preko jednog interfejsa.<sup>[[22]](#references)</sup>

Pregledajte pravila.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

Potražite pravila koja odbacuju saobraćaj ka ciljnom portu.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

U ovlašćenom laboratorijskom okruženju uklonite određeno blokirajuće pravilo pomoću njegovog rukovaoca.<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

Prednost dajte brisanju tačnog rukovaoca umesto pražnjenju čitavih tabela. Tehnika je da se utvrdi koji tačno filter uzrokuje ovakvo ponašanje i izmeni samo to pravilo.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>Brzi tok rada

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

Dajte prednost servisima koji su dostupni samo lokalno, rade pod privilegovanijim korisnikom, izlažu administrativne funkcije ili funkcije za otklanjanje grešaka, ili veruju klijentima sa loopback interfejsa ili mreže kontejnera.



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [ss(8) — priručnik za Linux](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — priručnik za Linux](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — priručnik za Linux](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: Arhitektura adresiranja za IP verziju 6](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — priručnik za Linux](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [Preusmeravanja (referentni priručnik za Bash)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [Pozivanje komande timeout (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [Tehnike skeniranja portova (referentni vodič za Nmap)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [Otkrivanje hostova (referentni vodič za Nmap)](https://nmap.org/book/man-host-discovery.html)
- [10] [Specifikacija portova i redosled skeniranja (referentni vodič za Nmap)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — priručnik za Linux](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — priručnik za Linux](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — priručnik za OpenBSD](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — dokumentacija za OpenSSL](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — priručnik za Linux](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: HTTP šema autentifikacije „Basic”](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [Pozivanje komande base64 (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — OpenSSL dokumentacija](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wireshark Wiki](https://wiki.wireshark.org/tls)
- [21] [Wireshark korisnički vodič](https://www.wireshark.org/docs/wsug_html/)
- [22] [nftables priručnik](https://netfilter.org/projects/nftables/manpage.html)
- [23] [Dodela adresa za privatne mreže (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — stranica priručnika za Linux](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [Okvir za autorizaciju OAuth 2.0: upotreba tokena nosioca (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78: Nepravilna neutralizacija specijalnih elemenata korišćenih u OS komandi](https://cwe.mitre.org/data/definitions/78.html)
- [27] [Obaveštenje održavaoca aiohttp-a: prolazak kroz statičke rute pomoću follow_symlinks](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — Jupyter token izložen putem systemd-a i argumenata procesa](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — konfiguracija socket jedinice](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — pregled jedinica, socket-a i učitanih svojstava](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — mrežni imenski prostori i ograničenja porodica adresa](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — liste dozvoljenog IP pristupa za socket-e i servise](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu: SSHd sada koristi aktivaciju zasnovanu na socket-u](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux Audit: podešavanje RestrictAddressFamilies](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
