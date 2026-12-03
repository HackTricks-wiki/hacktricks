# <span class="translation-source-anchor" id="diamond-ticket"></span>Diamantkaartjie

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="diamond-ticket-1"></span>Diamantkaartjie

**Soos ’n goue kaartjie**, is ’n diamantkaartjie ’n TGT wat gebruik kan word om **toegang tot enige diens as enige gebruiker te verkry**. ’n Goue kaartjie word heeltemal vanlyn vervals, met die krbtgt-hash van daardie domein geënkripteer en dan in ’n aanmeldingsessie geplaas om te gebruik. Omdat domeinbeheerders nie tred hou met watter TGT’s hulle (of dit) wettig uitgereik het nie, sal hulle TGT’s wat met hul eie krbtgt-hash geënkripteer is, geredelik aanvaar.<sup>[[1]](#references)</sup>

Daar is twee algemene tegnieke om die gebruik van goue kaartjies op te spoor:

- Soek na TGS-REQ’s sonder ’n ooreenstemmende AS-REQ.
- Soek na TGT’s met onwaarskynlike waardes, soos Mimikatz se verstekleeftyd van 10 jaar.

’n **Diamantkaartjie** word geskep deur **die velde van ’n wettige TGT wat deur ’n DC uitgereik is, te wysig**. Dit word bewerkstellig deur ’n **TGT** te **versoek** , dit met die domein se krbtgt-hash te **dekripteer** , die verlangde velde van die kaartjie te **wysig** en dit dan weer te **enkripteer**. Dit **oorkom die twee bogenoemde tekortkominge** van ’n goue kaartjie omdat:<sup>[[1]](#references)</sup>

- TGS-REQ’s deur ’n voorafgaande AS-REQ voorafgegaan sal word.
- Die TGT is deur ’n DC uitgereik, wat beteken dat dit al die korrekte besonderhede uit die domein se Kerberos-beleid sal bevat. Hoewel dit akkuraat in ’n goue kaartjie vervals kan word, is dit ingewikkelder en vatbaar vir foute.

### <span class="translation-source-anchor" id="requirements--workflow"></span>Vereistes en werkvloei

- **Kriptografiese materiaal**: die krbtgt AES256-sleutel (verkieslik) of NTLM-hash om die TGT te dekripteer en weer te onderteken.
- **Wettige TGT-blob**: verkry met `/tgtdeleg`, `asktgt`, `s4u` of deur kaartjies uit die geheue uit te voer.
- **Konteksdata**: die teikengebruiker se RID, groep-RID’s/SID’s en (opsioneel) LDAP-afgeleide PAC-kenmerke.
- **Dienssleutels** (slegs as jy van plan is om dienskaartjies weer te skep): AES-sleutel van die diens-SPN wat nageboots moet word.

1. Verkry ’n TGT vir enige gebruiker onder jou beheer via AS-REQ (Rubeus `/tgtdeleg` is gerieflik, want dit dwing die kliënt om die Kerberos GSS-API-handdruk sonder geloofsbriewe uit te voer).
2. Dekripteer die teruggestuurde TGT met die krbtgt-sleutel en wysig PAC-kenmerke (gebruiker, groepe, aanmeldingsinligting, SID’s, toestel-eise, ens.).
3. Enkripteer/onderteken die kaartjie weer met dieselfde krbtgt-sleutel en plaas dit in die huidige aanmeldingsessie (`kerberos::ptt`, `Rubeus.exe ptt`...).
4. Herhaal die proses opsioneel met ’n dienskaartjie deur ’n geldige TGT-blob saam met die teikendienssleutel te verskaf om ongemerk op die netwerk te bly.

### <span class="translation-source-anchor" id="updated-rubeus-tradecraft-2024"></span>Opgedateerde Rubeus-tegnieke (2024+)

Onlangse werk deur Huntress het die `diamond`-aksie binne Rubeus gemoderniseer deur die `/ldap`- en `/opsec`-verbeterings oor te dra wat voorheen net vir goue/silwer kaartjies bestaan het. `/ldap` haal nou werklike PAC-konteks op deur LDAP te raadpleeg **en** SYSVOL te koppel om rekening-/groepkenmerke plus Kerberos-/wagwoordbeleid (bv. `GptTmpl.inf`) te onttrek, terwyl `/opsec` die AS-REQ/AS-REP-vloei met Windows laat ooreenstem deur die tweestap-voorafverifikasie-uitruiling uit te voer en slegs AES plus realistiese KDCOptions af te dwing. Dit verminder opvallende aanwysers soos ontbrekende PAC-velde of lewensduur wat nie met die beleid ooreenstem nie.<sup>[[3]](#references)</sup>

```powershell
# Query RID/context data (PowerView/SharpView/AD modules all work)
Get-DomainUser -Identity <username> -Properties objectsid | Select-Object samaccountname,objectsid

# Craft a high-fidelity diamond TGT and inject it
./Rubeus.exe diamond /tgtdeleg \
  /ticketuser:svc_sql /ticketuserid:1109 \
  /groups:512,519 \
  /krbkey:<KRBTGT_AES256_KEY> \
  /ldap /ldapuser:MARVEL\loki /ldappassword:Mischief$ \
  /opsec /nowrap
```

- `/ldap` (met opsionele `/ldapuser` en `/ldappassword`) raadpleeg AD en SYSVOL om die teikengebruiker se PAC-beleidsdata na te boots.
- `/opsec` dwing ’n Windows-agtige AS-REQ-hervraag af, stel raserige vlae op nul en hou by AES256.
- `/tgtdeleg` voorkom dat jy aan die slagoffer se gewone tekswagwoord of NTLM-/AES-sleutel hoef te raak, terwyl dit steeds ’n dekripteerbare TGT teruggee.

### <span class="translation-source-anchor" id="service-ticket-recutting"></span>Hersamestelling van dienskaartjies

Dieselfde Rubeus-opdatering het die vermoë bygevoeg om die diamanttegniek op TGS-blobs toe te pas. Deur `diamond` ’n **basis64-geënkodeerde TGT** (van `asktgt`, `/tgtdeleg` of ’n TGT wat voorheen vervals is), die **diens-SPN** en die **diens-AES-sleutel** te voer, kan jy realistiese dienskaartjies skep sonder om aan die KDC te raak—wat effektief ’n meer onopvallende silwerkaartjie oplewer.<sup>[[3]](#references)</sup>

```powershell
./Rubeus.exe diamond \
  /ticket:<BASE64_TGT_OR_KRB-CRED> \
  /service:cifs/dc01.lab.local \
  /servicekey:<AES256_SERVICE_KEY> \
  /ticketuser:svc_sql /ticketuserid:1109 \
  /ldap /opsec /nowrap
```

Hierdie werksvloei is ideaal wanneer jy reeds ’n diensrekeningsleutel beheer (bv. een wat met `lsadump::lsa /inject` of `secretsdump.py` uitgehaal is) en ’n eenmalige TGS wil skep wat perfek by AD-beleid, tydlyne en PAC-data pas, sonder om enige nuwe AS-/TGS-verkeer te genereer.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="sapphire-style-pac-swaps-2025"></span>PAC-omruilings in saffierstyl (2025)

’n Nuwer variasie, wat soms ’n **saffierkaartjie** genoem word, kombineer Diamond se grondslag van ’n “regte TGT” met **S4U2self+U2U** om ’n bevoorregte PAC te steel en dit in jou eie TGT te plaas. In plaas daarvan om ekstra SID’s te versin, versoek jy ’n U2U S4U2self-kaartjie vir ’n gebruiker met hoë voorregte, waar `sname` na die versoeker met lae voorregte verwys; die KRB_TGS_REQ dra die versoeker se TGT in `additional-tickets` en stel `ENC-TKT-IN-SKEY` in, sodat die dienskaartjie met daardie gebruiker se sleutel gedekripteer kan word. Jy onttrek dan die bevoorregte PAC en voeg dit by jou geldige TGT voordat jy dit weer met die krbtgt-sleutel onderteken.<sup>[[2]](#references)[[5]](#references)</sup>

Impacket se `ticketer.py` bied nou ondersteuning vir saffierkaartjies via `-impersonate` + `-request` (’n regstreekse KDC-uitruiling):<sup>[[2]](#references)[[5]](#references)</sup>

```bash
python3 ticketer.py -request -impersonate 'DAuser' \
  -domain 'lab.local' -user 'lowpriv' -password 'Passw0rd!' \
  -aesKey '<krbtgt_aes256>' -domain-sid 'S-1-5-21-111-222-333'
# inject resulting .ccache
export KRB5CCNAME=lowpriv.ccache
python3 psexec.py lab.local/DAuser@dc.lab.local -k -no-pass
```

- `-impersonate` aanvaar ’n gebruikernaam of SID; `-request` vereis geldige gebruikersbewyse en krbtgt-sleuteldata (AES/NTLM) om kaartjies te dekripteer en reg te maak.

Belangrike OPSEC-aanwysers wanneer hierdie variant gebruik word:<sup>[[5]](#references)</sup>

- TGS-REQ sal `ENC-TKT-IN-SKEY` en `additional-tickets` (die slagoffer se TGT) bevat — iets wat selde in normale verkeer voorkom.
- `sname` is dikwels gelyk aan die versoekende gebruiker (selfdiens-toegang), en Gebeurtenis-ID 4769 wys die oproeper en teiken as dieselfde SPN/gebruiker.
- Verwag gepaarde 4768-/4769-inskrywings met dieselfde kliëntrekenaar maar verskillende CNAMES (versoeker met lae voorregte teenoor PAC-eienaar met hoë voorregte).

### <span class="translation-source-anchor" id="opsec--detection-notes"></span>OPSEC- en opsporingsaantekeninge

- Die tradisionele jagterheuristieke (TGS sonder AS, lewensduur van ’n dekade) geld steeds vir goue kaartjies, maar diamantkaartjies kom hoofsaaklik aan die lig wanneer die **PAC-inhoud of groepkartering onmoontlik lyk**. Vul elke PAC-veld in (aanmeldure, gebruikersprofielpaaie, toestel-ID’s) sodat outomatiese vergelykings nie die vervalsing onmiddellik merk nie.<sup>[[3]](#references)</sup>
- **Moenie te veel groepe/RID’s byvoeg nie**. As jy slegs `512` (Domeinadministrateurs) en `519` (Ondernemingsadministrateurs) nodig het, stop daar en maak seker dat die teikenrekening geloofwaardig aan daardie groepe elders in AD behoort. Oormatige `ExtraSids` verklap die vervalsing.
- Sapphire-stylus omruilings laat U2U-vingerafdrukke: `ENC-TKT-IN-SKEY` + `additional-tickets` plus ’n `sname` wat in 4769 na ’n gebruiker (dikwels die versoeker) verwys, en ’n daaropvolgende 4624-aanmelding wat van die vervalste kaartjie afkomstig is. Korrelleer dié velde eerder as om net na leemtes in AS-versoeke te soek.<sup>[[5]](#references)</sup>
- Microsoft het begin om **uitreiking van RC4-dienskaartjies** geleidelik uit te faseer weens CVE-2026-20833; die afdwinging van slegs AES-etipes op die KDC versterk die domein en strook met diamond/sapphire-gereedskap (/opsec dwing reeds AES af). Die insluiting van RC4 in vervalste PAC's sal al hoe meer uitstaan.<sup>[[6]](#references)</sup>
- Splunk se Security Content-projek versprei aanvalreeks-telemetrie vir diamond-kaartjies, tesame met opsporings soos *Windows Domain Admin Impersonation Indicator*, wat ongewone reekse van Gebeurtenis-ID's 4768/4769/4624 en PAC-groepveranderings korreleer. Deur daardie datastel weer af te speel (of jou eie met die opdragte hierbo te genereer), kan jy SOC-dekking vir T1558.001 bekragtig en terselfdertyd konkrete waarskuwingslogika kry om te ontduik.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Palo Alto Unit 42 – Kosbare Edelstene: Die nuwe generasie Kerberos-aanvalle (2022)](https://unit42.paloaltonetworks.com/next-gen-kerberos-attacks/)
- [2] [Kernsekuriteit – Impacket: Ons is mal daaroor om met kaartjies te speel (2023)](https://www.coresecurity.com/core-labs/articles/impacket-we-love-playing-tickets)
- [3] [Huntress – Hersny die Kerberos-diamantkaartjie (2025)](https://www.huntress.com/blog/recutting-the-kerberos-diamond-ticket)
- [4] [Splunk-sekuriteitsinhoud – Diamond Ticket-aanvaldata en -opsporings (2023)](https://research.splunk.com/attack_data/be469518-9d2d-4ebb-b839-12683cd18a7c/)
- [5] [Habr – Die skadukant van juwele: Diamant- en saffierkaartjie (2025)](https://habr.com/ru/articles/891620/)
- [6] [Microsoft – afdwinging van RC4-dienskaartjies vir CVE-2026-20833](https://support.microsoft.com/en-us/topic/how-to-manage-kerberos-kdc-usage-of-rc4-for-service-account-ticket-issuance-changes-related-to-cve-2026-20833-1ebcda33-720a-4da8-93c1-b0496e1910dc)

{{#include ../../banners/hacktricks-training.md}}
