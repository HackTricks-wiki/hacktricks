# <span class="translation-source-anchor" id="information-in-printers"></span>Inligting in drukkers

{{#include ../../banners/hacktricks-training.md}}

’n Drukker met gestoorde LDAP-eiebewyse kan dit blootlê as sy bedienerinstelling verander word en dit daarna by ’n kwaadwillige eindpunt aanmeld.<sup>[[2]](#references)</sup> Die resultaat hang van die bindmetode af: ’n onbeskermde eenvoudige bind maak die wagwoord bekend, terwyl ’n SASL-uitdaging-en-antwoord-bind dit nie as gewone teks bekend maak nie.<sup>[[8]](#references)</sup> Sien [LDAP-verifikasie en vervoerbeveiliging](../../network-services-pentesting/pentesting-ldap.md#cleartext-credentials-and-tls-downgrade-risks).

Daarbenewens bevat verskeie drukkers **logboeke met gebruikersname** of kan hulle selfs **alle gebruikersname vanaf die domeinbeheerder aflaai** .

Al hierdie **sensitiewe inligting** en die algemene **gebrek aan sekuriteit** maak drukkers baie interessant vir aanvallers.

Enkele inleidende blogs oor die onderwerp:

- [https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/](https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/)<sup>[[4]](#references)</sup>
- [https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)<sup>[[5]](#references)</sup>

---

## <span class="translation-source-anchor" id="printer-configuration"></span>Drukkeropstelling

- **Ligging**: Die LDAP-bedienerlys word gewoonlik in die webkoppelvlak gevind (bv. *Netwerk ➜ LDAP-instelling ➜ LDAP opstel*).
- **Gedrag**: Baie ingebedde webbedieners laat toe dat LDAP-bedieners gewysig word **sonder om eiebewyse weer in te voer** (’n gebruiksgemakfunksie → sekuriteitsrisiko).
- **Uitbuiting**: Verander die LDAP-bedieneradres na ’n aanvallerbeheerde gasheer en gebruik die *Toets verbinding* - / *Sinkroniseer adresboek* -knoppie om die drukker te dwing om by jou aan te meld.

---

## <span class="translation-source-anchor" id="capturing-credentials"></span>Vaslegging van eiebewyse

### <span class="translation-source-anchor" id="method-1--netcat-listener"></span>Metode 1 – Netcat-luisteraar

```bash
sudo nc -k -v -l -p 389     # Plain LDAP only
```

’n Eenvoudige BindRequest kan die bind-DN en wagwoord in die BER-stroom blootlê, selfs al weier die bediener later die aanmelding. ’n Anonieme soektog of SASL-onderhandeling alleen blootlê nie daardie gestoorde wagwoord nie.<sup>[[8]](#references)</sup>

’n Gewone `nc`-luisteraar op poort 636/3269 sien ’n TLS-handdruk, nie ’n LDAP-bind nie. LDAPS vereis ’n TLS-geskikte eindpunt. Sertifikaatvalidering alleen keer nie terugstuur van eiebewyse nie as die drukker ’n veranderde gasheernaam aanvaar en die nuwe eindpunt ’n geldige sertifikaat vir daardie gasheernaam het; die kliënt moet ook beperk watter bediener gemagtig is om die gestoorde eiebewys te ontvang.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="method-2--full-rogue-ldap-server-recommended"></span>Metode 2 – Volwaardige kwaadwillige LDAP-bediener (aanbeveel)

’n Drukker kan ’n geldige LDAP-antwoord vereis voordat dit probeer bind.<sup>[[10]](#references)</sup> ’n Volwaardige LDAP-bediener kan daardie voorlopige uitwisseling hanteer, maar dit kan nie ’n kliënt wat aan ’n sterk SASL-meganisme of die bedoelde TLS-bediener vasgepennet is, dwing om sy wagwoord bekend te maak nie.<sup>[[8]](#references)[[10]](#references)</sup>

```bash
# Debian/Ubuntu example
sudo apt install slapd ldap-utils
sudo dpkg-reconfigure slapd   # use a base DN compatible with the printer lookup

# run slapd in foreground / debug 2
slapd -d 2 -h "ldap:///"      # only LDAP, no LDAPS
```

Beskou ’n soektog as bewys van ’n verbinding, nie as bewys dat ’n wagwoord blootgelê is nie. ’n Wagwoord word slegs blootgelê as die kliënt ’n bind met ’n wagwoord in gewone teks stuur; kontroleer die werklike bindmeganisme en TLS-status.<sup>[[8]](#references)</sup>

> 💡 Responder sluit kwaadwillige LDAP- en SMB-verifikasiedienste in. ’n Eenvoudige LDAP-bind kan die opgestelde wagwoord blootlê, terwyl NTLM-verifikasie uitdaging-en-antwoord-materiaal oplewer; moenie albei uitkomste as ’n wagwoord in gewone teks beskryf nie.

### <span class="translation-source-anchor" id="sasl-mechanism-selection"></span>Keuse van SASL-meganisme

Sommige LDAP-kliënte op drukkers kies uit die meganismes wat ’n LDAP-bediener adverteer.<sup>[[8]](#references)[[10]](#references)</sup> Navorsing het getoon dat ’n kliënt wat bereid is om ’n geadverteerde SASL-meganisme met gewone teks te aanvaar, ’n wagwoord kan stuur waar sy gewone NTLM-onderhandeling slegs uitdaging-en-antwoord-data sou oplewer.<sup>[[9]](#references)[[10]](#references)</sup> Dit is ’n **mislukking van kliëntbeleid**, nie ’n eienskap van alle SASL-bindings nie: ’n kliënt wat ’n sterker meganisme vereis of aan die bedoelde TLS-bediener vaspen, behoort eerder veilig te faal.<sup>[[8]](#references)</sup> OpenLDAP deaktiveer SASL-meganismes wat gewone teks kan gebruik by verstek, dus bewys ’n standaardbediener nie dat hierdie gedrag op ’n drukker voorkom nie.<sup>[[11]](#references)</sup>

---

## <span class="translation-source-anchor" id="recent-pass-back-vulnerabilities-2024-2025"></span>Onlangse terugstuurkwesbaarhede (2024–2025)

Terugstuur is *nie* ’n teoretiese probleem nie – verskaffers publiseer steeds in 2024/2025 kennisgewings wat hierdie aanvalsklas presies beskryf.

### <span class="translation-source-anchor" id="xerox-versalink--cve-2024-12510--cve-2024-12511"></span>Xerox VersaLink – CVE-2024-12510 en CVE-2024-12511

Firmware ≤ 57.69.91 van Xerox VersaLink C70xx-MFP’s het ’n geverifieerde administrateur (of enigiemand wanneer die verstekaanmeldingsbesonderhede onveranderd gebly het) toegelaat om:

* **CVE-2024-12510 – LDAP-terugstuur**: die LDAP-bedieneradres te verander en ’n opsoekaksie te aktiveer, wat veroorsaak dat die toestel die gekonfigureerde Windows-aanmeldingsbesonderhede aan die aanvallerbeheerde gasheer uitlek.
* **CVE-2024-12511 – SMB/FTP-terugstuur**: dieselfde probleem via *skandeer-na-vouer* -bestemmings, waardeur NetNTLMv2- of FTP-aanmeldingsbesonderhede in gewone teks uitlek.<sup>[[2]](#references)</sup>

’n Eenvoudige luisteraar soos:

```bash
sudo nc -k -v -l -p 389     # capture LDAP bind
```

of ’n kwaadwillige SMB-bediener (`impacket-smbserver`) is genoeg om die aanmeldingsbesonderhede in te samel.  

### <span class="translation-source-anchor" id="canon-imagerunner--imageclass--advisory-20-may-2025"></span>Canon imageRUNNER / imageCLASS – kennisgewing van 20 Mei 2025

Canon het ’n **SMTP/LDAP-terugstuur** -swakheid in tientalle Laser- en MFP-produkreekse bevestig. ’n Aanvaller met administrateurtoegang kan die bedienerkonfigurasie wysig en die gestoorde aanmeldingsbesonderhede vir LDAP **of** SMTP bekom (baie organisasies gebruik ’n rekening met uitgebreide regte vir skandeer-na-e-pos).<sup>[[3]](#references)</sup>

Die verskaffer se riglyne beveel uitdruklik die volgende aan:

1. Werk na reggestelde firmware op sodra dit beskikbaar is.
2. Gebruik sterk, unieke administrateurwagwoorde.
3. Vermy AD-rekeninge met uitgebreide regte vir drukkerintegrasie.

---

### <span class="translation-source-anchor" id="brother-devices-and-oem-variants--serial-derived-admin-access-to-service-credentials"></span>Brother-toestelle en OEM-variante – reeksnommerafgeleide administrateurtoegang tot diensaanmeldingsbesonderhede

’n Gekoördineerde bekendmaking in 2025 het ’n besonder nuttige aanvalsketting op geraakte Brother-toestelle getoon; dele van die kwesbaarhede raak ook OEM-modelle, so vergelyk die presiese model met die verskaffer se kennisgewing. ’n Aanvaller sonder verifikasie kan die toestel se reeksnommer via HTTP/HTTPS/IPP op kwesbare firmware bekom, terwyl reeksnommers ook deur bestuursprotokolle soos SNMP of PJL beskikbaar kan wees. As die fabriekswagwoord nooit verander is nie, lewer die reeksnommer die administrateurwagwoord deterministies op. Ná verifikasie stel die afsonderlike terugstuurfout CVE-2024-51984 gekonfigureerde wagwoorde vir eksterne dienste, soos LDAP of FTP, in gewone teks bloot, wat drukkerbestuurstoegang in herbruikbare netwerk-aanmeldingsbesonderhede omskep. Firmware herstel die blootlegging van dienswagwoorde, maar toestelle wat reeds vervaardig is, vereis steeds dat die operateur die reeksnommerafgeleide aanvanklike administrateurwagwoord vervang.<sup>[[6]](#references)</sup>

Die huidige Metasploit bevat ’n hulpmodule wat die reeksnommer via HTTP, SNMP of PJL ontdek, die moontlike aanvanklike wagwoord genereer en dit opsioneel teen die webkonsole verifieer. `DiscoverSerialVia=AUTO` probeer die ondersteunde ontdekkingsmetodes; verskaf eerder `TargetSerial` wanneer die bate-inventaris reeds die reeksnommer bevat.<sup>[[7]](#references)</sup>

```text
msfconsole -q
use auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978
set RHOSTS <printer-ip>
set DiscoverSerialVia AUTO
run
```

Gebruik die resultaat slegs om gemagtigde bates te valideer. Of die wagwoord werk, hang af van die presiese model en, veral, of die fabriekswagwoord vir die administrateur reeds verander is.<sup>[[6]](#references)[[7]](#references)</sup>

---

## <span class="translation-source-anchor" id="automated-enumeration--exploitation-tools"></span>Outomatiese opsommings- en uitbuitingsnutsgoed

| Nutsprogram | Doel | Voorbeeld |
|------|---------|---------|
| **PRET** (Drukker-uitbuitingstelkit) | Misbruik van PostScript/PJL/PCL, toegang tot lêerstelsel, nagaan van verstekbewyse, *SNMP-ontdekking*; sien [PJL-assessering](../../network-services-pentesting/9100-pjl.md) | `python pret.py 192.168.1.50 pjl` |
| **Praeda** | Versamel konfigurasie (insluitend adresboeke en LDAP-bewyse) via HTTP/HTTPS | `perl praeda.pl -t 192.168.1.50` |
| **Responder / ntlmrelayx** | Begin skelm verifikasiedienste en vang NetNTLM vanaf SMB-terugroepe vas/stuur dit aan | `sudo responder -I eth0 -v` |
| **Metasploit Brother-hulpmodule** | Ontdek ’n reeksnommer, lei die moontlike fabriekadministrateurwagwoord af en verifieer toegang tot die webkonsole | `use auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978` |

---

## <span class="translation-source-anchor" id="hardening--detection"></span>Verharding en opsporing

1. **Werk MFP's se pleisters/firmware op** betyds by (raadpleeg die verskaffer se PSIRT-bulletins).
2. **Vervang fabriekadministrateurwagwoorde** – firmware alleen verwyder nie aanvanklike wagwoorde wat uit reeksnommers afgelei word van voorheen vervaardigde, geraakte Brother-/OEM-toestelle nie.<sup>[[6]](#references)</sup>
3. **Diensrekeninge met die minste voorregte** – gebruik nooit Domeinadministrateur vir LDAP/SMB/SMTP nie; beperk dit tot *leesalleen* -OU-omvang.
4. **Beperk bestuurstoegang** – plaas die drukker se web-/IPP-/SNMP-koppelvlakke in ’n bestuurs-VLAN of agter ’n ACL/VPN.
5. **Beperk drukkers se uitgaande verkeer** – laat elke toestel slegs toe om die verwagte DC/LDAP-, pos-, DNS/NTP-, druk- en skandeer-lêerbestemmings te kontak. Pass-back vereis ’n terugroep na ’n aanvallergekose eindpunt.
6. **Deaktiveer ongebruikte protokolle** – FTP, Telnet, rou-9100 en ouer SSL-syfers.
7. **Aktiveer ouditregistrasie** – sommige toestelle kan LDAP-/SMTP-mislukkings na syslog stuur; korreleer onverwagte bindings.
8. **Monitor verifikasiebestemmings** – waarsku wanneer ’n drukker LDAP, SMB, SMTP of FTP na ’n gasheer buite sy toelaatlys begin, veral onmiddellik ná ’n bestuursaanmelding of konfigurasieverandering.
9. **SNMPv3 of deaktiveer SNMP** – die gemeenskap `public` lek dikwels toestel- en reeksnommerinligting.

---



---



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Dis net ’n drukker… Wat is die ergste wat kan gebeur?](https://grimhacker.com/2018/03/09/just-a-printer/)
- [2] [Xerox Versalink C7025-multifunksiedrukker: kwesbaarhede vir terugstuur-aanvalle (reggestel)](https://www.rapid7.com/blog/post/2025/02/14/xerox-versalink-c7025-multifunction-printer-pass-back-attack-vulnerabilities-fixed/)
- [3] [CP2025-004-versagting/remediëring van kwesbaarhede vir produksiedrukkers, multifunksiedrukkers vir kantoor-/kleinkantooromgewings en laserdrukkers](https://psirt.canon/advisory-information/cp2025-004/)
- [4] [Domeinbewyse verkry deur ’n drukker met Netcat](https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/)
- [5] [Benutting van multifunksiedrukkers tydens ’n penetrasietoetsopdrag](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)
- [6] [Verskeie Brother-toestelle: verskeie kwesbaarhede (REGGESTEL)](https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/)
- [7] [Metasploit: Brother-module vir die omseiling van verstekadministrateurverifikasie](https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978.rb)
- [8] [RFC 4513 – LDAP-verifikasiemetodes en sekuriteitsmeganismes](https://datatracker.ietf.org/doc/html/rfc4513)
- [9] [LDAP-passback-Docker-bediener](https://github.com/cybertrinchera/ldap-passback-docker)
- [10] [LDAP-passback-aanval – ACCEIS](https://www.acceis.fr/ldap-pass-back-attack/)
- [11] [slapd-config(5) – SASL-sekuriteitseienskappe](https://man7.org/linux/man-pages/man5/slapd-config.5.html)
{{#include ../../banners/hacktricks-training.md}}
