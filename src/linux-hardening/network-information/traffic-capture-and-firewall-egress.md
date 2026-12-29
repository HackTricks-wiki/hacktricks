# <span class="translation-source-anchor" id="traffic-capture-firewall-and-egress-triage"></span>Trijaža mrežnog saobraćaja, zaštitnog zida i izlaznog saobraćaja

{{#include ../../banners/hacktricks-training.md}}

Nakon što pronađete [lokalne procese koji osluškuju i Unix sokete](local-network-and-socket-triage.md), proverite preko kojih interfejsa prolazi njihov saobraćaj i koja pravila zaštitnog zida ili proksija utiču na dostupnost. Usluga dostupna samo preko loopback interfejsa može prenositi osetljiva HTTP zaglavlja čak i kada joj se ne može pristupiti sa drugog hosta.

## <span class="translation-source-anchor" id="check-capture-permissions-and-choose-an-interface"></span>Proverite dozvole za snimanje i izaberite interfejs

```bash
ip -br addr
ip route
getcap "$(command -v dumpcap)" 2>/dev/null
tcpdump -D 2>/dev/null
```

`dumpcap` može imati mogućnosti za snimanje paketa čak i kada trenutni korisnik nema sudo pristup. Proverite stvarne mogućnosti izvršne datoteke i dozvole grupe. Snimajte sa najmanjeg korisnog interfejsa, u najkraćem potrebnom trajanju i uz odgovarajući filter; snimak može sadržati akreditive ili lične podatke.

```bash
sudo tcpdump -i lo -s 0 -w /tmp/loopback.pcap 'tcp port 8080'
tshark -r /tmp/loopback.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
tcpflow -r /tmp/loopback.pcap 2>/dev/null
```

`tcpflow` rekonstruiše TCP tokove u otvorenom tekstu; `tshark` može da filtrira snimak i izdvoji polja iz njega. Za TLS saobraćaj, dešifrovanje zahteva ključeve krajnje tačke ili podržani klijent konfigurisan za `SSLKEYLOGFILE` pre uspostavljanja veze. [Stranica za trijažu lokalne mreže](local-network-and-socket-triage.md#tls-key-logging) prikazuje taj postupak. Nemojte smatrati da je šifrovani snimak čitljiv tekst.

Sačuvani artefakti incidenta mogu promeniti tu procenu. [Linux core dump je slika memorije procesa](https://man7.org/linux/man-pages/man5/core.5.html), u kojoj može ostati ključ sesije; ako su čitljiv dump i snimak paketa nastali od istog procesa i sesije, analitičar bi možda mogao da dešifruje taj saobraćaj. Najpre popišite putanje artefakata i dozvole, a zatim zasebno proverite identitet procesa, vreme snimanja, protokol i format ključa. Dešifrovani saobraćaj ili pronađena arhiva predstavljaju trag o mogućem otkrivanju podataka, a ne dokaz pristupa nalogu druge osobe: svaki delimični materijal SSH ključa i dalje treba rekonstruisati, upariti sa odgovarajućim javnim ključem i proveriti da li ga prihvata SSH politika tog naloga. Nemojte prikazivati sadržaj core dump-a ili sadržaj paketa u opširnom izlazu enumeracije.

## <span class="translation-source-anchor" id="identify-firewall-layers"></span>Utvrdite slojeve zaštitnog zida

```bash
sudo nft list ruleset 2>/dev/null
sudo iptables-save 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null
```

`nftables` i `iptables` mogu biti dostupni preko omotača specifičnih za distribuciju, kao što su UFW ili firewalld. Pročitajte aktivna pravila i sačuvanu konfiguraciju omotača; pravilo prikazano u jednom obliku možda je generisao neki drugi alat. Pre nego što blokiranu uslugu pripišete određenom pravilu, proverite interfejs, smer, izvor, odredište, protokol, port i stanje veze. Pogledajte [pregled pravila nftables](local-network-and-socket-triage.md#nftables-review-and-authorized-rule-changes) za konkretan primer.

Za referencu o pravilima pogledajte [lance, filtriranje i trajnost iptables pravila](iptables-and-suricata.md#iptables). Za instalaciju IDS/IPS-a, konfiguraciju u liniji i potpise pogledajte [podešavanje i pravila za Suricata](iptables-and-suricata.md#suricata).

## <span class="translation-source-anchor" id="test-egress-and-proxy-behavior"></span>Testirajte izlazni saobraćaj i ponašanje proksija

```bash
ip route get 1.1.1.1
getent hosts example.com
curl -I --connect-timeout 3 https://example.com/
printenv http_proxy https_proxy all_proxy no_proxy 2>/dev/null
```

Razlikujte neuspeh DNS-a od problema sa TCP-om, TLS-om ili proksijem. Testirajte određeno odredište i protokol relevantne za procenu; dostupnost preko ICMP-a ne znači da su TCP ili UDP dozvoljeni. Ako je proksi konfigurisan, uporedite predviđeni zahtev preko proksija sa zahtevom ka istom odredištu uz primenu odgovarajućih pravila `no_proxy`. Lokalno prosleđivanje porta takođe može učiniti uslugu na loopback interfejsu dostupnom drugde, zato proverite aktivne procese koji osluškuju i SSH tunele kada se prikaz zaštitnog zida ne poklapa sa uočenom izloženošću.
{{#include ../../banners/hacktricks-training.md}}
