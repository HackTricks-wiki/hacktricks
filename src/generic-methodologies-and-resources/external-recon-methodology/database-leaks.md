# <span class="translation-source-anchor" id="database-leaks"></span>Databasislekkasies

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>Soekenjins vir databreuke

Vir API-toegang en diensspesifieke voorbehoude wanneer jy na data oor databreuke of reputasie soek, sien die [Katalogus van API's vir verkenning en bedreigingsintelligensie](reconnaissance-and-threat-intelligence-apis.md).

- [GreyNoise Visualizer](https://viz.greynoise.io/) - Soek IP's en CIDR's op, en bevraagteken skandeerderaktiwiteit volgens merkers, CVE's en metadata.<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) - Soek na blootgestelde data volgens gebruikersname, e-posadresse, IP-adresse en ander keurders; monitering en 'n API is ook beskikbaar.<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) - Kyk of 'n e-posadres in bekende databreuke of plakrekords voorkom; kennisgewings en 'n API is ook beskikbaar.<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) - Soek na aangemelde swendelaarrekords volgens profielfoto, e-pos, gebruikersnaam, telefoonnommer, kripto-adres of webwerf.<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) - Soek op keurders soos e-posadresse, domeine, URL's, IP's en CIDR's in geïndekseerde bronne.<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) - Kyk of 'n besigheids-e-posadres of domein blootgestelde aanmeldbesonderhede, identiteite wat deur infostealers besmet is, en gesteelde sessiekoekies bevat.<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) - Soek deur uitgelekte databasisse met behulp van domeine, name, e-posadresse, ID's, telefoonnommers, IP's, URL's of hashes.<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) - Kyk of jou e-posadres of gebruikersnaam gekompromitteer is.
- [LeakCheck](https://leakcheck.io/) - Soek na blootgestelde data oor e-posadresse, gebruikersname, telefone, hashes of domeine, en monitor vir nuwe inskrywings.<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) - Vind e-posadresse vir 'n gegewe maatskappy.
- [Library of Leaks](https://search.libraryofleaks.org/) - Soek deur openbare dokumente, maatskappye en mense, insluitend datastelle van lekkasies.<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) - Soek na uitgelekte aanmeldbesonderhede volgens e-posadres, domein of rou string, en monitor vir nuwe blootstellings.<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) - Soek deur infostealer-logboeke van besmette toestelle en monitor nuwe data.<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) - Soek deur databreuke en monitor die blootstelling van aanmeldbesonderhede.<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) - Gemeenskapsgedrewe soekenjin vir databasisdatabreuke.
- [Leaked.domains](https://leaked.domains/) - Soek na uitgelekte aanmeldbesonderhede en verwante rekords volgens domein, e-posadres, gebruikersnaam, wagwoord, IP en ander keurders.<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) - Monitor aktiwiteit op die donker web, aanmeldbesonderhede-lekkasies, infostealer-data en handelsmerkvermeldings.<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) - Soek- en moniteringsplatform vir Pastebin-stortings.
- [Have I Been Ransomed?](https://haveibeenransom.com/) - Kyk of 'n e-posadres, telefoonnommer, gebruikersnaam of domein in losprysware-lekdata, stealer-logboeke of databreuke voorkom; 'n API is ook beskikbaar.<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) - Soek deur losprysware- en databreukplasings wat van lekwwe versamel is, met die bron en ontdekkingsdatum van elke plasing; 'n API is ook beskikbaar.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>Gereedskap om datalekkasies te karteer

- [Leaker](https://github.com/vflame6/leaker) - Passiewe CLI vir die ontdekking van datalekke wat verskeie aanlynbronne deursoek volgens e-posadres, gebruikersnaam, domein, sleutelwoord of telefoonnommer.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Gebruik van die GreyNoise-visualiseerder](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [Is ek al gekap?](https://haveibeenpwned.com/)
- [4] [Wêreldwye swendeldatabasis - ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [Gaan jou blootstelling na - SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [Soekenjin vir datalekke - LeakCheck](https://leakcheck.io/)
- [9] [Biblioteek van lekkasies](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup - Soekenjin vir datalekke](https://leak-lookup.com/)
- [13] [Leaked.Domains - Universele soektog](https://leaked.domains/)
- [14] [WhiteIntel - Intelligensie- en moniteringsplatform vir die donker web](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [Is ek al afgepers? API](https://haveibeenransom.com/howapi)
- [17] [Breach House API-dokumentasie](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
