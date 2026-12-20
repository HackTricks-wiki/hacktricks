# <span class="translation-source-anchor" id="industrial-control-systems-hacking"></span>Inbraak in industriële beheerstelsels

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="about-this-section"></span>Oor hierdie afdeling

Hierdie afdeling stel komponente, argitekture, protokolle en metodes vir sekuriteitsassessering van industriële beheerstelsels (ICS) bekend. ICS vorm deel van die breër domein van bedryfstegnologie (OT): programmeerbare stelsels en toestelle wat fisiese prosesse monitor of veranderinge daarin veroorsaak. Algemene voorbeelde sluit in toesigbeheer- en data-insamelingstelsels (SCADA), verspreide beheerstelsels (DCS'e) en programmeerbare logikabeheerders (PLC's).<sup>[[1]](#references)</sup>

Sekuriteitswerk in hierdie omgewings moet rekening hou met vereistes wat verskil van dié van konvensionele IT, waaronder prosesveiligheid, betroubaarheid, beskikbaarheid, deterministiese werking en die lewensduur van toerusting. ’n Tegnies geldige sekuriteitsbeheermaatreël kan steeds ongeskik wees as dit die fisiese proses ontwrig; daarom moet toetsing en remediëring met die stelseleienaar en bedryfspersoneel gekoördineer word.<sup>[[1]](#references)</sup>

Kompromittering of toevallige ontwrigting kan produksie staak, toerusting beskadig, gevaarlike materiaal vrystel, die omgewing benadeel, of beserings en lewensverlies veroorsaak. Hierdie moontlike fisiese impak is waarom begrip van die beheerde proses en die veilige bedryfsperke daarvan vóór aktiewe toetsing noodsaaklik is.<sup>[[1]](#references)</sup>

Baie OT-ontplooiings behou verouderde bedryfstelsels, toepassings en protokolle omdat toerusting ’n lang dienslewe het en veranderinge bedryfs- en veiligheidstoetsing vereis. Sommige protokolle is ontwerp sonder moderne verifikasie of enkripsie, en pleisterwerk kan deur verskaffersondersteuning of onderhoudsvensters beperk word; gebruik segmentering, toegangsbeheer en monitering as direkte opgraderings nie haalbaar is nie.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="assessment-priorities"></span>Assesseringprioriteite

Begin deur die beheerde proses, stelselgrense, netwerktopologie, bates, datavloeie, vertrouensverhoudings en eksterne verbindings te verstaan. Soortgelyke toesteltipes kan op verskillende terreine verskillende funksies verrig; moenie dus aanneem dat een ontplooiing se argitektuur of impakmodel op ’n ander van toepassing is nie.<sup>[[1]](#references)</sup>

Gee waar moontlik voorkeur aan passiewe ontdekking en bestaande ingenieursdokumentasie. Enige aktiewe skandering of uitbuiting moet ’n goedgekeurde toetsplan volg wat veiligheidsbeperkings, onderhoudsvensters, herstelprosedures en stopvoorwaardes bepaal. Bevindings moet beoordeel word vir sowel kuberveiligheidsimpak as moontlike uitwerking op die fisiese proses.<sup>[[1]](#references)</sup>

Dieselfde argitektoniese kennis ondersteun verdedigingsaktiwiteite soos bate-inventarisering, netwerksegmentering, monitering, voorvalreaksie en risikogebaseerde kwesbaarheidsbestuur.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Misbruik van ’n toesighoudende verkoelingsbeheerder

’n Bestuurder vir ’n verkoelingstelsel koördineer kompressor- en kasbeheerders, maar verkoel nie self die kaste nie. Toegang tot sy bestuurskoppelvlak kan dus beheer oor talle ondergeskikte toestelle moontlik maak deur normale konfigurasieverspreiding. Dit verskil daarvan om een termostaat te verander of ’n kompressor direk aan te dryf.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Aanmelding met ’n datumafgeleide onderhoudskode

Op die betrokke Danfoss-stelselbestuurders aanvaar ’n alternatiewe XML-aanmelding ’n kode wat van die beheerder se datum afgelei is, eerder as ’n rekeningwagwoord.<sup>[[2]](#references)[[3]](#references)</sup> Op die SM800 en SC255, het Synacktiv die `eds_only`- en `quantum_only`-eienskappe deur `xml_load_file` en `check_authorize` tot by `check_code_of_day` nagespoor. Sy advies wys ook dat `read_date_time` op `xml.cgi` die beheerder se datum sonder verifikasie openbaar.<sup>[[2]](#references)</sup> Claroty het ’n ooreenstemmende `getauth`-roete op die AK-SM 800A gevind, maar het die snellerkenmerke geredigeer; daar moet nie aangeneem word dat die kenmerkname van die ouer modelle op dié platform sal werk nie.<sup>[[3]](#references)</sup>

Synacktiv dokumenteer die datumnavraag sonder verifikasie soos volg:<sup>[[2]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Die kode het geen toestelspe­sifieke geheim nie: die algoritme kan uit [firmware](../hardware-physical-access/firmware-analysis/) herwin word en ’n geloofsbrief lewer wat op die datum geldig is vir toestelle met dieselfde betrokke implementering.<sup>[[2]](#references)[[3]](#references)</sup> Bevestig eers die model en firmware. ’n Datumrespons alleen bewys nie dat die alternatiewe aanmelding beskikbaar is of dat ’n sessie verkry is nie.

### <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Grootskaalse konfigurasie- en ontvriesverwarmermisbruik

Nadat administratiewe toegang verkry is, bepaal watter vertoonkasbeheerders aan die stelselbestuurder gekoppel is en of sy konfigurasieverspreidingsfunksie hulle almal saam kan bywerk. ’n Verandering aan die vertoonkas se stelpunt verhit die kas normaalweg net tot kamertemperatuur. Om dit bo die omgewingstemperatuur te verhit, is die vertoonkasbeheerder se elektriese verdamperontvriesverwarmer die relevante beheer: ontvriesing stop verkoeling en laat dié verwarmer loop totdat ’n sensor of tydhouer die siklus beëindig. Deur die ontvriesmetode, skedule, beëindigingstemperatuur en tydsbeperking te verander, kan die verwarmer eerder aanhou werk. Die bestuurder kan dié veranderinge oor baie vertoonkaste versprei en gepaardgaande alarms onderdruk, en sodoende een kompromittering van die toesigstelsel in ’n prosesverandering vir die hele winkel omskep.<sup>[[4]](#references)</sup>

Dit is ’n gevaar vir die fisiese proses, nie ’n veilige bewys-van-konsep op ’n stelsel wat in werking is nie. Waar dit voorkom, kan termiese afskakelaars die verwarmer se werking beperk, maar voortdurende werking kan steeds ’n bestaande swak elektriese verbinding oorverhit. Valideer die konfigurasie en impak slegs in ’n goedgekeurde laboratorium of volgens die operateur se prosesveiligheidsplan.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="protocol-entry-points"></span>Protokoltoegangspunte

Die hoofstukke oor protokolspesifieke toetsing is onder Netwerkdienste; kies die protokol wat op die teiken waargeneem is, eerder as om hierdie oorsig van OT-assesserings as ’n plaasvervanger vir die dienstoetse daarvan te gebruik:

- [DDS/RTPS-ontdekking en diensnabootsing](../network-services-pentesting/dds-rtps-security.md#ddsrtps-attack-surface) dek die vertrouensgrense van deelnemers, onderwerpe en dienspoorte in robotika en ander intydse stelsels.
- [Modbus (TCP- en seriële variante)](../network-services-pentesting/pentesting-modbus.md) dek funksiekodes en registertoegang.
- [IEC 61850 MMS](../network-services-pentesting/102-pentesting-iec-61850-mms.md) dek die MMS-diens en verwante GOOSE/SV-verkeer.
- [IEC 60870-5-104](../network-services-pentesting/2404-pentesting-iec-60870-5-104.md) dek diensenumerasie en beheerpunte.
- [DNP3](../network-services-pentesting/20000-pentesting-dnp3.md) dek funksiekodes en beheersemantiek.
- [EtherNet/IP (CIP)](../network-services-pentesting/44818-ethernetip.md) dek toestelidentiteit en CIP-enumerasie.
- [PROFINET IO](../network-services-pentesting/pentesting-profinet.md) dek DCP, RT en CM-RPC.
- [OPC UA](../network-services-pentesting/4840-pentesting-opc-ua.md) dek die industriële data-uitruildiens.
- [BACnet](../network-services-pentesting/47808-udp-bacnet.md) dek gebou-outomatiseringsbeheernetwerke.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [NIST SP 800-82 Rev. 3 - Gids vir OT-sekuriteit (bedryfstegnologie)](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [2] [Synacktiv - Omseiling van verifikasie in Danfoss System-Managers SM800 en SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [3] [Claroty Team82 - Vries die beheerder, ontvries die kos](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [4] [Pen Test Partners - Jy het nie ’n nasiestaat nodig om ’n yskas op te warm nie](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
