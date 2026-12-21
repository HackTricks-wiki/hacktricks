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

Vir ’n modelspesifieke voorbeeld van toesighoudende beheer oor verkoelingseenhede, sien [datumafgeleide instandhoudingskodelaai en misbruik van grootmaatkonfigurasie/ontdooiverwarmer](supervisory-refrigeration-controller-abuse.md).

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

{{#include ../banners/hacktricks-training.md}}
