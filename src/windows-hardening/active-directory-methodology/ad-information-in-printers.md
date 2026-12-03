# <span class="translation-source-anchor" id="information-in-printers"></span>Informacije na štampačima

{{#include ../../banners/hacktricks-training.md}}

Štampač sa sačuvanim LDAP akreditivima može da ih otkrije ako mu se promeni podešavanje servera, a zatim se autentifikuje na zlonamernoj krajnjoj tački.<sup>[[2]](#references)</sup> Ishod zavisi od načina povezivanja: nezaštićeno jednostavno povezivanje otkriva lozinku, dok SASL povezivanje zasnovano na izazovu i odgovoru ne otkriva lozinku u otvorenom tekstu.<sup>[[8]](#references)</sup> Pogledajte [LDAP autentifikacija i bezbednost prenosa](../../network-services-pentesting/pentesting-ldap.md#cleartext-credentials-and-tls-downgrade-risks).

Takođe, mnogi štampači sadrže **evidencije sa korisničkim imenima** ili čak mogu da **preuzmu sva korisnička imena** sa kontrolera domena.

Sve ove **osetljive informacije** i česti **nedostatak bezbednosti** čine štampače veoma zanimljivim napadačima.

Neki uvodni tekstovi na blogovima o ovoj temi:

- [https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/](https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/)<sup>[[4]](#references)</sup>
- [https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)<sup>[[5]](#references)</sup>

---

## <span class="translation-source-anchor" id="printer-configuration"></span>Konfiguracija štampača

- **Lokacija**: Spisak LDAP servera obično se nalazi u veb-interfejsu (npr. *Network ➜ LDAP Setting ➜ Setting Up LDAP*).
- **Ponašanje**: Mnogi ugrađeni veb-serveri dozvoljavaju izmene LDAP servera **bez ponovnog unosa akreditiva** (funkcija za lakšu upotrebu → bezbednosni rizik).
- **Iskorišćavanje**: Preusmerite adresu LDAP servera na host pod kontrolom napadača i upotrebite dugme *Test Connection* / *Address Book Sync* da biste primorali štampač da se poveže sa vama.

---

## <span class="translation-source-anchor" id="capturing-credentials"></span>Hvatanje akreditiva

### <span class="translation-source-anchor" id="method-1--netcat-listener"></span>Metod 1 – Netcat osluškivač

```bash
sudo nc -k -v -l -p 389     # Plain LDAP only
```

Jednostavan BindRequest može da otkrije DN za povezivanje i lozinku u BER toku, čak i ako server kasnije odbije prijavu. Anonimna pretraga ili samo SASL pregovaranje ne otkrivaju sačuvanu lozinku.<sup>[[8]](#references)</sup>

Običan `nc` osluškivač na portu 636/3269 vidi TLS rukovanje, a ne LDAP povezivanje. Za LDAPS je potrebna krajnja tačka koja podržava TLS. Sama provera sertifikata ne sprečava prosleđivanje akreditiva ako štampač prihvati promenjeno ime hosta, a nova krajnja tačka ima važeći sertifikat za to ime hosta; klijent mora i da ograniči koji server je ovlašćen da primi sačuvani akreditiv.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="method-2--full-rogue-ldap-server-recommended"></span>Metod 2 – Potpuni zlonamerni LDAP server (preporučeno)

Štampač može da zahteva važeći LDAP odgovor pre nego što pokuša povezivanje.<sup>[[10]](#references)</sup> Potpuni LDAP server može da obradi tu preliminarnu razmenu, ali ne može da navede klijenta koji je vezan za snažan SASL mehanizam ili predviđeni TLS server da otkrije lozinku.<sup>[[8]](#references)[[10]](#references)</sup>

```bash
# Debian/Ubuntu example
sudo apt install slapd ldap-utils
sudo dpkg-reconfigure slapd   # use a base DN compatible with the printer lookup

# run slapd in foreground / debug 2
slapd -d 2 -h "ldap:///"      # only LDAP, no LDAPS
```

Pretragu smatrajte dokazom povezivanja, a ne dokazom otkrivanja lozinke. Lozinka se otkriva samo ako klijent pošalje zahtev za povezivanje koji sadrži lozinku u otvorenom tekstu; proverite stvarni mehanizam povezivanja i stanje TLS-a.<sup>[[8]](#references)</sup>

> 💡 Responder obuhvata zlonamerne LDAP i SMB usluge za autentifikaciju. Jednostavno LDAP povezivanje može da otkrije konfigurisanu lozinku, dok NTLM autentifikacija daje materijal za izazov i odgovor; nemojte oba ishoda opisivati kao lozinku u otvorenom tekstu.

### <span class="translation-source-anchor" id="sasl-mechanism-selection"></span>Izbor SASL mehanizma

Neki LDAP klijenti u štampačima biraju među mehanizmima koje LDAP server oglašava.<sup>[[8]](#references)[[10]](#references)</sup> Istraživanje je pokazalo da klijent koji prihvata oglašeni SASL mehanizam sa lozinkom u otvorenom tekstu može da pošalje lozinku umesto da, kao pri uobičajenom NTLM pregovaranju, otkrije samo podatke za izazov i odgovor.<sup>[[9]](#references)[[10]](#references)</sup> Ovo je **propust u pravilima klijenta**, a ne osobina svih SASL povezivanja: klijent koji zahteva snažniji mehanizam ili je vezan za predviđeni TLS server trebalo bi u suprotnom da bezbedno prekine vezu.<sup>[[8]](#references)</sup> OpenLDAP podrazumevano isključuje SASL mehanizme koji podržavaju lozinke u otvorenom tekstu, tako da standardni demon ne potvrđuje da se takvo ponašanje javlja na štampaču.<sup>[[11]](#references)</sup>

---

## <span class="translation-source-anchor" id="recent-pass-back-vulnerabilities-2024-2025"></span>Недавне рањивости типа „pass-back“ (2024–2025)

„Pass-back“ *није* теоријски проблем – произвођачи и током 2024. и 2025. објављују безбедносна обавештења која тачно описују ову врсту напада.

### <span class="translation-source-anchor" id="xerox-versalink--cve-2024-12510--cve-2024-12511"></span>Xerox VersaLink – CVE-2024-12510 и CVE-2024-12511

Фирмвер ≤ 57.69.91 за Xerox VersaLink C70xx MFP уређаје омогућавао је аутентификованом администратору (или било коме ако су подразумевани акредитиви остали непромењени) да:

* **CVE-2024-12510 – LDAP „pass-back“**: промени адресу LDAP сервера и покрене претрагу, због чега уређај открива нападачу контролисаном хосту конфигурисане Windows акредитиве.
* **CVE-2024-12511 – SMB/FTP „pass-back“**: исти проблем преко одредишта за *скенирање у фасциклу* , при чему се откривају NetNTLMv2 или FTP акредитиви у отвореном тексту.<sup>[[2]](#references)</sup>

Довољан је једноставан слушалац, као што је:

```bash
sudo nc -k -v -l -p 389     # capture LDAP bind
```

или злонамерни SMB сервер (`impacket-smbserver`) да би се прикупили акредитиви.  

### <span class="translation-source-anchor" id="canon-imagerunner--imageclass--advisory-20-may-2025"></span>Canon imageRUNNER / imageCLASS – обавештење од 20. маја 2025.

Canon је потврдио слабост типа **SMTP/LDAP „pass-back“** у десетинама линија производа Laser и MFP. Нападач са администраторским приступом може да измени конфигурацију сервера и преузме сачуване акредитиве за LDAP **или** SMTP (многе организације користе привилеговани налог за омогућавање скенирања у е-пошту).<sup>[[3]](#references)</sup>

Упутства произвођача изричито препоручују:

1. Ажурирање на закрпљени фирмвер чим буде доступан.
2. Коришћење јаких, јединствених администраторских лозинки.
3. Избегавање привилегованих AD налога за интеграцију штампача.

---

### <span class="translation-source-anchor" id="brother-devices-and-oem-variants--serial-derived-admin-access-to-service-credentials"></span>Brother уређаји и OEM варијанте – администраторски приступ и акредитиви за сервис изведени из серијског броја

Координисано обелодањивање из 2025. показало је нарочито користан низ корака напада на погођеним Brother уређајима; неки делови скупа рањивости погађају и OEM моделе, па проверите тачан модел у обавештењу произвођача. Неаутентификован нападач може да прибави серијски број уређаја преко HTTP/HTTPS/IPP-а на рањивом фирмверу, а серијски бројеви могу бити доступни и преко протокола за управљање као што су SNMP или PJL. Ако фабричка лозинка никада није промењена, серијски број омогућава да се администраторска лозинка одреди на једнозначан начин. Након аутентификације, засебна „pass-back“ слабост CVE-2024-51984 открива конфигурисане лозинке за спољне услуге, попут LDAP-а или FTP-а, у отвореном тексту, претварајући приступ управљању штампачем у мрежне акредитиве који се могу поново користити. Фирмвер отклања откривање лозинки за услуге, али оператер и даље мора да замени почетну администраторску лозинку изведену из серијског броја на уређајима произведеним раније.<sup>[[6]](#references)</sup>

Актуелни Metasploit садржи помоћни модул који открива серијски број преко HTTP-а, SNMP-а или PJL-а, генерише могућу почетну лозинку и, по жељи, проверава је у веб-конзоли. `DiscoverSerialVia=AUTO` испробава подржане начине откривања; уместо тога наведите `TargetSerial` ако инвентар опреме већ садржи серијски број.<sup>[[7]](#references)</sup>

```text
msfconsole -q
use auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978
set RHOSTS <printer-ip>
set DiscoverSerialVia AUTO
run
```

Резултат користите само за проверу овлашћене опреме. Да ли ће лозинка функционисати зависи од тачног модела и, што је најважније, од тога да ли је фабричка администраторска лозинка већ промењена.<sup>[[6]](#references)[[7]](#references)</sup>

---

## <span class="translation-source-anchor" id="automated-enumeration--exploitation-tools"></span>Алати за аутоматизовано набрајање и експлоатацију

| Alat | Svrha | Primer |
|------|---------|---------|
| **PRET** (alat za eksploataciju štampača) | Zloupotreba PostScript/PJL/PCL-a, pristup sistemu datoteka, provera podrazumevanih akreditiva, *otkrivanje putem SNMP-a*; pogledajte [procenu PJL-a](../../network-services-pentesting/9100-pjl.md) | `python pret.py 192.168.1.50 pjl` |
| **Praeda** | Prikupljanje konfiguracije (uključujući adresare i LDAP akreditive) putem HTTP/HTTPS-a | `perl praeda.pl -t 192.168.1.50` |
| **Responder / ntlmrelayx** | Pokrenite lažne servise za autentifikaciju i uhvatite/prosledite NetNTLM podatke iz SMB povratnih poziva | `sudo responder -I eth0 -v` |
| **Metasploit Brother pomoćni modul** | Otkrijte serijski broj, izvedite moguću fabričku administratorsku lozinku i proverite pristup veb-konzoli | `use auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978` |

---

## <span class="translation-source-anchor" id="hardening--detection"></span>Ojačavanje bezbednosti i otkrivanje

1. Pravovremeno **primenjujte zakrpe / ažurirajte firmver** na MFP uređajima (proverite bezbednosna obaveštenja dobavljača).
2. **Zamenite fabričke administratorske lozinke** – samo firmver ne uklanja početne lozinke izvedene iz serijskog broja sa ranije proizvedenih pogođenih Brother/OEM uređaja.<sup>[[6]](#references)</sup>
3. **Nalozi usluga sa najmanjim privilegijama** – nikada ne koristite Domain Admin za LDAP/SMB/SMTP; ograničite opseg OU jedinica na *samo za čitanje* .
4. **Ograničite pristup za upravljanje** – smestite veb/IPP/SNMP interfejse štampača u VLAN za upravljanje ili iza ACL/VPN-a.
5. **Ograničite odlazni saobraćaj štampača** – dozvolite svakom uređaju da komunicira samo sa očekivanim odredištima za DC/LDAP, poštu, DNS/NTP, štampanje i datoteke za skeniranje. Napad Pass-back zahteva povratni poziv ka krajnjoj tački koju je odabrao napadač.
6. **Onemogućite nekorišćene protokole** – FTP, Telnet, sirovi port 9100, starije SSL šifre.
7. **Omogućite evidentiranje za reviziju** – neki uređaji mogu da beleže neuspehe LDAP/SMTP-a putem syslog-a; povežite neočekivana povezivanja.
8. **Nadgledajte odredišta za autentifikaciju** – upozorite kada štampač pokrene LDAP, SMB, SMTP ili FTP ka hostu izvan liste dozvoljenih, naročito neposredno nakon prijave za upravljanje ili promene konfiguracije.
9. **Koristite SNMPv3 ili onemogućite SNMP** – zajednica `public` često otkriva podatke o uređaju i serijski broj.

---



---



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [To je samo štampač… Šta je najgore što može da se desi?](https://grimhacker.com/2018/03/09/just-a-printer/)
- [2] [Višenamenski štampač Xerox Versalink C7025: ranjivosti napada Pass-Back (otklonjene)](https://www.rapid7.com/blog/post/2025/02/14/xerox-versalink-c7025-multifunction-printer-pass-back-attack-vulnerabilities-fixed/)
- [3] [CP2025-004 Ublažavanje/otklanjanje ranjivosti za proizvodne štampače, višenamenske štampače za kancelarije i male kancelarije i laserske štampače](https://psirt.canon/advisory-information/cp2025-004/)
- [4] [Dobavljanje domenskih akreditiva preko štampača pomoću alata Netcat](https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/)
- [5] [Iskorišćavanje multifunkcionalnih štampača tokom penetracionog testiranja](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)
- [6] [Više Brother uređaja: više ranjivosti (ISPRAVLJENO)](https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/)
- [7] [Metasploit: modul za zaobilaženje podrazumevane administratorske autentifikacije na uređajima Brother](https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978.rb)
- [8] [RFC 4513 – LDAP metode autentifikacije i bezbednosni mehanizmi](https://datatracker.ietf.org/doc/html/rfc4513)
- [9] [Docker server za LDAP passback](https://github.com/cybertrinchera/ldap-passback-docker)
- [10] [LDAP passback napad – ACCEIS](https://www.acceis.fr/ldap-pass-back-attack/)
- [11] [slapd-config(5) – bezbednosna svojstva SASL-a](https://man7.org/linux/man-pages/man5/slapd-config.5.html)
{{#include ../../banners/hacktricks-training.md}}
