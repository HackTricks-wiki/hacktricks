# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>Verkennings- en bedreigingsintelligensie-API's

{{#include ../../banners/hacktricks-training.md}}

Hierdie dienste ondersteun werkvloeie vir verkenning, reputasie, datalekke of verryking. Hul API's, kwotas, pryse en toegelate gebruike verander gereeld; raadpleeg die huidige verskafferdokumentasie en bevestig die magtiging vir die opdrag voordat jy kliëntidentifiseerders of sensitiewe data stuur. Sien die [Metodologie vir eksterne verkenning](README.md) vir die volgorde van bate-ontdekking.

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[Projek Heuningpot](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

Doen navraag of 'n IP-adres met verdagte of kwaadwillige aktiwiteit geassosieer is. Toegang kan 'n rekening of API-sleutel vereis.

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

Kontroleer of 'n IP-adres, gebruikersnaam of e-posadres met outomatiese rekeningregistrasie of ander aangemelde botaktiwiteit geassosieer is.

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

Vind en verifieer professionele e-posadresse en domeinverwante kontakpatrone. Gaan die huidige plan na vir versoeklimiete en toegelate gebruike.

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

Soek na aanwysers van bedreigingsintelligensie en aktiwiteit wat met IP-adresse en domeine geassosieer word.

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

Verryk 'n e-posadres, domein of maatskappy met beskikbare besigheids-/profieldata. Dekking, toegang en privaatheidsbeperkings hang af van die huidige produk en plan.

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

Identifiseer tegnologieë wat op webwerwe waargeneem is en verkry historiese of verhoudingsdata waar die gekose plan dit toelaat.

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

Kontroleer of 'n IP-adres met verdagte of kwaadwillige aktiwiteit geassosieer word. Bevestig die huidige API-planne en -limiete.

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

Soek FortiGuard-kategorisering en bedreigingsintelligensie vir domeine, URL's of IP-adresse op. Beskikbaarheid verskil per diens.

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

Kontroleer of 'n IP-adres gelys is weens aangemelde strooiposaktiwiteit.

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

Kry 'n domein se reputasie op grond van die diens se gemeenskap en ander seine.

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

Verkry geoligging, ASN, organisasie en verwante metadata vir ’n IP-adres. Gaan die huidige plan na vir kwotas.

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

Hierdie platform verskaf DNS- en infrastruktuurintelligensie, soos historiese resolusies, domeine wat met IP-adresse of naam bedieners geassosieer word, en verwante rekords. Historiese DNS kan ’n vorige oorsprongadres blootlê, maar omseil nie ’n CDN betroubaar nie en moet bekragtig word.

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

Verryk ’n e-posadres, domein of maatskappynaam met beskikbare identiteits- en sakekenmerke. Hanteer persoonlike data volgens magtigings- en privaatheidsvereistes.

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence (oorgang vanaf die ou weergawe) <sup>[[14]](#references)</sup>

RiskIQ se PassiveTotal-vermoëns is na Microsoft Defender Threat Intelligence oorgedra. Produktoegang, API’s en behoue funksionaliteit het verander, dus gebruik Microsoft se huidige dokumentasie eerder as aannames oor die ou PassiveTotal.

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

Soek domeine, IP-adresse, e-posadresse en geïndekseerde historiese of uitgelekte data, onderhewig aan die diens se toegangsbeheer.

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[IBM X-Force-uitruiling](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

Soek IP-adresse en ander aanwysers vir bedreigingsintelligensie- en reputasiedata.

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

Soek IP-adresse of -reekse na waarnemings van internetskandering en algemene diensaktiwiteit. Gaan die huidige proef- en gemeenskapstoegangvoorwaardes na.

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

Kry inligting oor internetskanderings en dienste vir ’n IP-adres, gasheer of soeknavraag. API-toegang hang van die rekeningplan af.

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

Soek gasheer-, sertifikaat-, domein- en internetdiensdatastelle; die datamodel en dekking daarvan verskil van Shodan s’n.

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[GrayHatWarfare-emmer-soektog](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

Soek die verskaffer se indeks van wolkbergingsobjekte en -emmers wat in die openbaar waargeneem is, volgens sleutelwoord.

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

Soek geïndekseerde data van sekuriteitsbreuke vir e-posadresse, gebruikersname, domeine en verwante rekords. Gebruik dit slegs met magtiging en vermy onnodige blootstelling aan data van sekuriteitsbreuke.

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

Soek geïndekseerde plakselinhoud vir voorkomste van ’n e-posadres of ander term. Verifieer dat die diens steeds beskikbaar is voordat jy dit integreer.

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

Kry reputasie- en risikoseine vir ’n e-posadres op.

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject (histories) <sup>[[24]](#references)</sup>

Het histories soektogte in uitgelekte e-pos-/wagwoorddata geadverteer. Beskou die diens as ’n hoërisiko-derdepartyverwerker en verifieer die beskikbaarheid, wettigheid en magtiging daarvan voordat jy dit gebruik.

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge (gestaak) <sup>[[25]](#references)</sup>

Het internet-skan-, blootstellings- en bedreigingsintelligensiedata vir IP-adresse en verwante bates aangebied. Die webwerf herlei nou na ’n Coalition-oorgangskennisgewing en die API weier versoeke, dus moet dit as onbeskikbaar beskou word.

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[Is ek gekompromitteer?](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

Kontroleer of ’n e-posadres of geverifieerde domein in bekende datalekke voorkom. Die afsonderlike Pwned Passwords-diens kontroleer wagwoordhashes volgens voorvoegsel; dit **onthul nie** wagwoorde in gewone teks nie.

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[Is ek afgepers?](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

Kyk of ’n e-posadres, telefoonnommer, gebruikersnaam of domein in losprysware-lekdata, stealer-logboeke of data-oortredings voorkom. Die API vereis die persoonlike token wat saam met ’n betaalde plan kom, gestuur as `Authorization: Bearer <token>`.

## [Breach House](https://breach.house/) <sup>[[34]](#references)</sup>

Soek deur losprysware- en data-oortredingplasings wat van lekwerwe versamel is, met die bron en ontdekkingsdatum van elke plasing. API-toegang is deel van die Professional-plan; die token word in `Authorization: Bearer <token>` of in die `X-API-Key`-opskrif geplaas.

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

Kry IP-geoligging, datasentrum-, ASN-, instaanbediener-/VPN- en verwante verrykingsvelde. Kwotas hang van die huidige plan af.

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
IP-geoligging en OSINT-georiënteerde verryking met geselekteerde datapunte. Gaan die huidige bepalings vir kommersiële gebruik na.

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
Soek ’n domein op (registrateur, registrasie- en vervaldatums, naambedieners, gasheer-IP en land) of ’n IP-adres (die ander domeine wat daarop gehuisves word), en kyk of ’n domein of IP op sy gratis lyste van gekompromitteerde domeine en adresse verskyn: uitvissing- en sinkholed-wanwaredomeine, en adresse wat sy heuningpot-sensors in die afgelope 48 uur aangeval het. Die websoektogte en die API vir kontrole van gekompromitteerde items vereis geen rekening nie; API-toegang tot die soektogte vereis ’n betaalde plan.


[DNSDumpster](https://dnsdumpster.com/) verskaf DNS-verkenningsresultate.<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/) verskaf intelligensie oor webwerwe, huisvesting en internetinfrastruktuur.<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/) verskaf ’n aanlyn-koppelvlak vir die ontdekking van subdomeine.<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Projek Heuningpot](https://www.projecthoneypot.org/)
- [2] [BotScout API](https://botscout.com/api.htm)
- [3] [Hunter API](https://hunter.io/api-documentation)
- [4] [AlienVault OTX-API](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [Vertrouensweb](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Microsoft Defender-bedreigingsintelligensie](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [IBM X-Force-uitruil](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [Cornell-navorsing — Protokolle vir die nagaan van gekompromitteerde geloofsbriewe (sluit GhostProject in)](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [Is ek al gekompromitteer-API](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [Netcraft](https://www.netcraft.com/)
- [31] [NMMapper Subdomeinsoeker](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [NetAPI API-dokumentasie](https://netapi.com/help/api/)
- [33] [Is ek afgepers? API](https://haveibeenransom.com/howapi)
- [34] [Breach House API-dokumentasie](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
