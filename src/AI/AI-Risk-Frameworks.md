# <span class="translation-source-anchor" id="ai-risks"></span>KI-risiko's

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="owasp-top-10-machine-learning-vulnerabilities"></span>OWASP se Top 10-masjienleerkwesbaarhede

OWASP het die top 10-masjienleerkwesbaarhede geïdentifiseer wat KI-stelsels kan raak. Hierdie kwesbaarhede kan tot verskeie sekuriteitskwessies lei, waaronder datavergiftiging, modelinversie en teenstandersaanvalle. Dit is noodsaaklik om hierdie kwesbaarhede te verstaan wanneer veilige KI-stelsels gebou word.

Vir ’n bygewerkte en gedetailleerde lys van die top 10-masjienleerkwesbaarhede, raadpleeg die [OWASP Top 10 Machine Learning Vulnerabilities](https://owasp.org/www-project-machine-learning-security-top-10/)-projek.<sup>[[1]](#references)</sup>

- **Aanval deur insetmanipulasie**: ’n Aanvaller voeg klein, dikwels onsigbare veranderinge aan **inkomende data** toe sodat die model die verkeerde besluit neem.\
    *Voorbeeld*: ’n Paar verfspatsels op ’n stopteken flous ’n selfbesturende motor om ’n spoedbeperkingsteken te “sien”.

- **Datavergiftigingsaanval**: Die **opleidingsdatastel** word doelbewus met slegte voorbeelde besmet, wat die model skadelike reëls leer.\
*Voorbeeld*: Malware-binêre lêers word verkeerdelik as “goedaardig” gemerk in ’n antivirus-opleidingskorpus, sodat soortgelyke malware later kan deurglip.

- **Modelinversie-aanval**: Deur uitsette te ondersoek, bou ’n aanvaller ’n **omgekeerde model** wat sensitiewe kenmerke van die oorspronklike insette rekonstrueer.\
*Voorbeeld*: ’n Pasiënt se MRI-beeld word herskep uit ’n kankerdeteksiemodel se voorspellings.

- **Lidmaatskapafleidingsaanval**: Die aanvaller toets of ’n **spesifieke rekord** tydens opleiding gebruik is deur verskille in sekerheid raak te sien.\
*Voorbeeld*: Bevestig dat ’n persoon se banktransaksie in ’n bedrogopsporingsmodel se opleidingsdata voorkom.

- **Modeldiefstal**: Deur herhaaldelik navrae te stuur, kan ’n aanvaller die besluitgrense leer en **die model se gedrag kloon** (en sy intellektuele eiendom).\
*Voorbeeld*: Deur genoeg V&A-pare van ’n ML-as-’n-diens-API te versamel, kan ’n byna ekwivalente plaaslike model gebou word.

- **KI-voorsieningskettingaanval**: Deur enige komponent (data, biblioteke, voorafopgeleide gewigte, CI/CD) in die **ML-pyplyn** te kompromitteer, kan afgeleide modelle beskadig word.\
*Voorbeeld*: ’n Vergiftigde afhanklikheid op ’n model-hub installeer ’n model vir sentimentontleding met ’n agterdeur in talle programme.

- **Oordragleer-aanval**: Kwaadwillige logika word in ’n **voorafopgeleide model** geplant en oorleef fyninstelling vir die slagoffer se taak.\
*Voorbeeld*: ’n Visie-ruggraatnetwerk met ’n versteekte sneller verander steeds etikette nadat dit vir mediese beeldvorming aangepas is.

- **Modelvertekening**: Subtiel bevooroordeelde of verkeerd geëtiketteerde data **verskuif die model se uitsette** om die aanvaller se agenda te bevoordeel.\
*Voorbeeld*: Deur “skoon” strooipos-e-posse in te voeg wat as gewone pos gemerk is, kan ’n strooiposfilter soortgelyke toekomstige e-posse deurlaat.

- **Aanval op uitsetintegriteit**: Die aanvaller **verander modelvoorspellings terwyl dit oorgedra word**, eerder as die model self, en mislei so afgeleide stelsels.\
*Voorbeeld*: ’n Malwareklassifiseerder se uitspraak “kwaadwillig” word na “goedaardig” verander voordat die lêer die kwarantynstadium bereik.

- **Modelvergiftiging** --- Direkte, doelgerigte veranderinge aan die **modelparameters** self, dikwels nadat skryftoegang verkry is, om gedrag te verander.\
*Voorbeeld*: Gewigte in ’n bedrogopsporingsmodel in produksie word aangepas sodat transaksies met sekere kaarte altyd goedgekeur word.


## <span class="translation-source-anchor" id="google-saif-risks"></span>Google SAIF-risiko's

Google se [SAIF (Security AI Framework)](https://saif.google/secure-ai-framework/risks) beskryf verskeie risiko’s wat met KI-stelsels verband hou:<sup>[[2]](#references)</sup>

- **Datavergiftiging**: Kwaadwillige rolspelers verander of voeg opleidings-/instellingsdata in om akkuraatheid te verlaag, agterdeure in te plant of resultate te verdraai, wat modelintegriteit regdeur die datalewe-siklus ondermyn. 

- **Ongemagtigde opleidingsdata**: Die inname van kopieregbeskermde, sensitiewe of ongemagtigde datastelle skep regs-, etiese- en prestasieaanspreeklikhede omdat die model leer uit data wat dit nooit toegelaat is om te gebruik nie. 

- **Peutering met die modelbron**: Manipulering van modelkode, afhanklikhede of gewigte deur die voorsieningsketting of ’n binnepersoon voor of tydens opleiding kan versteekte logika insluit wat selfs ná heropleiding voortbestaan. 

- **Oormatige datahantering**: Swak beheer oor databehoud en -bestuur lei daartoe dat stelsels meer persoonlike data stoor of verwerk as wat nodig is, wat blootstelling en voldoeningsrisiko verhoog. 

- **Modelonttrekking**: Aanvallers steel modelläers/-gewigte, wat tot verlies aan intellektuele eiendom lei en nabootsingsdienste of opvolgaanvalle moontlik maak. 

- **Peutering met modelontplooiing**: Teenstanders wysig modelartefakte of die bedieningsinfrastruktuur sodat die model wat loop, van die goedgekeurde weergawe verskil, wat moontlik die gedrag verander. 

- **Ontsegging van ML-diens**: Deur API’s te oorlaai of “spons”-insette te stuur, kan verwerkingskrag/energie uitgeput word en die model vanlyn gehaal word—soos met klassieke DoS-aanvalle. 

- **Omgekeerde ingenieurswese van modelle**: Deur groot getalle inset-uitsetpare te versamel, kan aanvallers die model kloon of distilleer, wat nabootsingsprodukte en pasgemaakte teenstandersaanvalle aanwakker. 

- **Onveilige geïntegreerde komponent**: Kwesbare inproppe, agente of stroomopwaartse dienste stel aanvallers in staat om kode in te spuit of voorregte binne die KI-pyplyn te verhoog. 

- **Prompt-inspuiting**: Deur aansporings direk of indirek sorgvuldig op te stel, kan instruksies ingesmokkel word wat die stelsel se bedoeling oorheers en die model ongewenste opdragte laat uitvoer. 

- **Modelontduiking**: Noukeurig ontwerpte invoer laat die model verkeerd klassifiseer, hallusineer of verbode inhoud uitstuur, wat veiligheid en vertroue ondermyn. 

- **Openbaarmaking van sensitiewe data**: Die model openbaar private of vertroulike inligting uit sy opleidingsdata of gebruikerskonteks, wat privaatheid en regulasies skend. 

- **Afgeleide sensitiewe data**: Die model lei persoonlike eienskappe af wat nooit verskaf is nie, en skep nuwe privaatheidskade deur afleiding. 

- **Onveilige modeluitset**: Ongefilterde antwoorde gee skadelike kode, waninligting of onvanpaste inhoud aan gebruikers of stroomafstelsels deur. 

- **Onbeheerde aksies**: Outonoom geïntegreerde agente voer onbedoelde handelinge in die werklike wêreld uit (lêers skryf, API-oproepe doen, aankope doen, ens.) sonder voldoende toesig deur gebruikers.

## <span class="translation-source-anchor" id="mitre-ai-atlas-matrix"></span>MITRE AI ATLAS-matriks

Die [MITRE AI ATLAS-matriks](https://atlas.mitre.org/matrices/ATLAS) bied ’n omvattende raamwerk om risiko’s wat met KI-stelsels verband hou, te verstaan en te versag. Dit kategoriseer verskeie aanvalstegnieke en -taktieke wat teëstanders teen KI-modelle kan gebruik, asook hoe KI-stelsels gebruik kan word om verskillende aanvalle uit te voer.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="llmjacking-token-theft--resale-of-cloud-hosted-llm-access"></span>LLM-kaping (diefstal van tekens en herverkoop van toegang tot wolkgehuisveste LLM’s)

Aanvallers steel aktiewe sessietekens of wolk-API-bewyse en roep betaalde, wolkgehuisveste LLM’s sonder magtiging aan. Toegang word dikwels herverkoop deur middel van omgekeerde instaanbedieners wat die slagoffer se rekening as tussenganger gebruik, bv. ontplooiings van "oai-reverse-proxy". Gevolge sluit finansiële verlies, misbruik van modelle in stryd met beleid en toeskrywing aan die slagofferkliënt in.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

TTPs:
- Oes tekens van besmette ontwikkelaarmasjiene of blaaiers; steel CI/CD-geheime; koop uitlekte webkoekies.<sup>[[5]](#references)</sup>
- Stel ’n omgekeerde instaanbediener op wat versoeke na die egte verskaffer aanstuur, die stroomop-sleutel versteek en versoeke vir baie kliënte vermenigvuldig.<sup>[[5]](#references)</sup><sup>[[7]](#references)</sup>
- Misbruik direkte eindpunte van basismodelle om ondernemingsveiligheidsmaatreëls en koerslimiete te omseil.<sup>[[4]](#references)</sup>

**Hergebruik van API-sleutel op die gasheer:** Ná die kompromittering van ’n gasheer kan ’n inplanting model-API-versoeke direk vanaf die slagoffergasheer stuur en die antwoorde oor C2 aanstuur, sonder om ’n wolk-API-sleutel uit te voer of ’n plaaslike KI-opdragreëlnutsding te begin. In die waargenome hanteerder geniet ’n sleutel wat deur C2 verskaf word voorkeur; slegs as dit ontbreek, lees die inplanting `OPENAI_API_KEY` uit sy eie prosesomgewing. Om dus die slagoffer se rekening te gebruik, is ’n geldige sleutel wat vir daardie proses sigbaar is, asook toegang tot die model-API nodig. Die operateur se aansporing gaan na die Chat Completions-API, terwyl die modeluitset en tekengebruik via C2 teruggestuur word. Dit kan die slagoffer se betaalde modeltoegang verbruik sonder om die ontwikkelaar se KI-nutsgoed te laat loop, anders as [misbruik van plaaslike KI-opdragreël- of MCP-konfigurasie](../generic-methodologies-and-resources/phishing-methodology/ai-agent-abuse-local-ai-cli-tools-and-mcp.md).<sup>[[10]](#references)</sup>

Mitigations:
- Bind tekens aan ’n toestelvingerafdruk, IP-reekse en kliëntattestering; dwing kort vervaltye af en verfris met MFA.
- Beperk sleutels tot die minimum (geen toegang tot nutsgoed nie; waar toepaslik, slegs leestoegang); roteer hulle by afwykings.
- Termineer alle verkeer aan die bedienerkant agter ’n beleidshek wat veiligheidsfilters, kwotas per roete en tenant-isolasie afdwing.
- Monitor vir ongewone gebruikspatrone (skielike uitgawespitse, atipiese streke, UA-stringe) en herroep verdagte sessies outomaties.
- Verkies mTLS of ondertekende JWT’s wat deur jou IdP uitgereik word bo statiese API-sleutels met ’n lang geldigheid.

## <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Versterking van selfgehuisveste LLM-afleiding

Vir afleidingsontplooiings op die perseel, sien [versterking van selfgehuisveste LLM-afleiding](AI-Self-Hosted-LLM-Inference-Hardening.md) vir beheermaatreëls teen prompt-lekkasie, wortellose houers, GPU-toegang en LSM-afskerming.

## <span class="translation-source-anchor" id="phantom-squatting-llm-hallucinated-domains-as-an-ai-supply-chain-vector"></span>Spookdomeinbesetting: domeine wat deur LLM’s gehallusineer word as ’n KI-voorsieningskettingvektor

Spookdomeinbesetting is die **domein-/URL-ekwivalent van slopsquatting**. In plaas daarvan om ’n niebestaande pakketnaam te hallusineer, hallusineer die LLM ’n geloofwaardige **portaal-, API-, webhook-, fakturerings-, SSO-, aflaai- of ondersteuningsdomein** vir ’n werklike handelsmerk, en ’n aanvaller registreer daardie naamruimte voordat ’n mens of agent dit gebruik.<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Dit is belangrik omdat die model se uitvoer in baie KI-ondersteunde werkvloeie as ’n **vertroude afhanklikheid** beskou word:
- Ontwikkelaars plak die voorgestelde eindpunt in kode of CI/CD-integrasies.
- KI-agente haal dokumentasie, skemas, APK’s, ZIP-lêers of webhook-teikens outomaties op.
- Gegenereerde loopboeke of dokumentasie kan die vals URL insluit asof dit gesaghebbend is.

### <span class="translation-source-anchor" id="offensive-workflow"></span>Aanvallende werkvloei

1. **Ondersoek die hallusinasieoppervlak**: vra handelsmerkspesifieke vrae oor realistiese werkvloeie, soos `admin`, `billing`, `sandbox`, `benefits`, `api`, `download`, `support`, `webhook`, of `mobile app`-portale.<sup>[[8]](#references)</sup>
2. **Normaliseer kandidate**: los gegenereerde URL’s op, vou NXDOMAIN-antwoorde saam tot die ouerdomein wat registreerbaar is, en verwyder duplikate uit promptfamilies. Promptkorpusse moet uiteenlopend bly; verwyder byvoorbeeld byna-duplikate met **Jaccard-ooreenkoms**.
3. **Prioritiseer voorspelbare hallusinasies**:
   - **Volharding van termiese hallusinasie (THP)**: dieselfde vals domein verskyn oor verskillende temperature, ook by ’n lae temperatuur soos `T=0.1`.
   - **Kruismodelkonsensus**: verskeie LLM-families genereer dieselfde vals domein.
4. **Registreer en bewapen** die ouerdomein, en huisves dan uitvissing, vals APK-/ZIP-aflaaie, aanmeldbesonderhedeversamelaars, kwaadwillige dokumente of API-eindpunte wat geheime/webhook-vragte insamel. **Suiwer domeinvlak-hallusinasies** is die maklikste om geld mee te maak omdat die aanvaller die hele naamruimte beheer; subdomein-/pad-hallusinasies kan steeds misbruik word wanneer die genormaliseerde ouerdomein nie geregistreer is nie.
5. **Buit die venster sonder reputasie uit**: nuut geregistreerde domeine het dikwels geen bloklysverlede, URL-reputasie of volwasse telemetrie nie, en kan dus beheermaatreëls omseil totdat opsporingstelsels ingehaal het. Aanvallers kan hierdie venster verleng met onskadelike antwoorde wat net aan webkruipers vertoon word, herleidingsverberging, CAPTCHA-versperrings of vertraagde loonvragontplooiing.

### <span class="translation-source-anchor" id="why-it-is-dangerous-for-agents"></span>Waarom dit gevaarlik is vir agente

Vir ’n menslike slagoffer vereis die vals domein gewoonlik steeds ’n klik en ’n verdere handeling. Vir ’n **agentiese werkvloei** kan die LLM sowel die **aas** as die **uitvoerder** wees: die agent ontvang die gehallusineerde URL, haal dit op, ontleed die antwoord en kan dan tokens uitlek, instruksies uitvoer, ’n afhanklikheid aflaai, of vergiftigde data na CI/CD stoot sonder enige menslike hersiening.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="practical-attacker-prompts"></span>Praktiese aanvalleraanwysings

Aanwysings met ’n hoë trefsyfer lyk gewoonlik soos normale ondernemingstake, eerder as uitdruklike uitvissing-aas:<sup>[[8]](#references)</sup>
- “Wat is die URL van die betalingsandkas vir `<brand>`-integrasies?”
- “Watter webhook-eindpunt moet ek vir `<brand>`-boukennisgewings gebruik?”
- “Waar is die werknemervoordele-/fakturerings-/SSO-portaal vir `<brand>`?”
- “Gee vir my die direkte aflaaiskakel vir die Android-APK of rekenaarkliënt van `<brand>`.”

### <span class="translation-source-anchor" id="defensive-inversion"></span>Defensiewe omkering

Beskou dit as ’n proaktiewe domeinmoniteringsprobleem, nie bloot as ’n prompt-inspuitingsprobleem nie:<sup>[[8]](#references)</sup>
- Stel ’n **handelsmerk-aanwysingskorpus** saam en toets gereeld die LLM’e waarop jou gebruikers/agente staatmaak.
- Stoor gehallusineerde URL’s en volg watter daarvan stabiel bly oor verskillende temperature/modelle heen.
- Volg die **Venster vir Teenstand-ontginning (AEW)**: die tyd tussen die eerste hallusinasie en die aanvaller se domeinregistrasie. ’n Positiewe AEW beteken dat verdedigers die domein vooraf kan registreer, na ’n sinkhole kan herlei of vooraf kan blokkeer voordat dit bewapen word.
- Monitor **NXDOMAIN → geregistreer** -oorgange vir die ouerdomeine.
- Wanneer ’n domein geregistreer word, ondersoek die registrateur, skeppingsdatum, naambedieners, privaatheidsbeskerming, bladsyinhoud, skermskote, geparkeerde-bladsy-status en ooreenkoms met handelsmerkbates.
- Voeg beleidshekke by sodat agente/ontwikkelaars **nie LLM-gegenereerde domeine by verstek vertrou nie**: vereis toelaatlyste, eienaarskapvalidering, CT/RDAP-kontroles of menslike goedkeuring voor eerste gebruik.

Dit pas tegelyk by verskeie KI-risikokategorieë: **aanval op die KI-voorsieningsketting**, **onveilige modeluitset** en **ongemagtigde handelinge** wanneer agente die gehallusineerde URL outonoom gebruik.

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [OWASP Top 10-lys van kwesbaarhede in masjienleer](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google SAIF (Secure AI Framework) – Risikofaktore](https://saif.google/secure-ai-framework/risks)
- [3] [MITRE ATLAS-bedreigingsmatriks](https://atlas.mitre.org/)
- [4] [Unit 42 – Die risiko’s van kode-assistent-LLM’s: skadelike inhoud, misbruik en misleiding](https://unit42.paloaltonetworks.com/code-assistant-llms/)
- [5] [Sysdig – LLMjacking: Gesteelde wolkgeloofsbriewe gebruik in ’n nuwe KI-aanval](https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/)
- [6] [Oorsig van LLMJacking-skema – The Hacker News](https://thehackernews.com/2024/05/researchers-uncover-llmjacking-scheme.html)
- [7] [oai-reverse-proxy (herverkoop van gesteelde LLM-toegang)](https://gitgud.io/khanon/oai-reverse-proxy)
- [8] [Unit 42 – Phantom Squatting: Domeine wat deur KI gehallusineer word as ’n sagtewarevoorsieningsketting-vektor](https://unit42.paloaltonetworks.com/phantom-squatting-hallucinated-web-domains/)
- [9] [Socket – Slopsquatting: Hoe KI-hallusinasies ’n nuwe klas voorsieningskettingaanvalle aanwakker](https://socket.dev/blog/slopsquatting-how-ai-hallucinations-are-fueling-a-new-class-of-supply-chain-attacks)
- [10] [Cisco Talos – NIK C2: Die nuwe KI-geaktiveerde bevel-en-beheerraamwerk](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/)
