# <span class="translation-source-anchor" id="macos-kernel--system-extensions"></span>macOS-kern en stelseluitbreidings

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xnu-kernel"></span>XNU-kern

**XNU is die kern van macOS**. Die naam staan vir “X is Not Unix”. Dit is ’n hibriede kern wat Mach, BSD-komponente en die I/O Kit-raamwerk vir drywers, wat in C++ geskryf is, kombineer. Apple publiseer XNU se bronkodeboom, insluitend die substelsels `osfmk`, `bsd` en `iokit`. <sup>[[1]](#references)</sup><sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>

Vir ’n sekuriteitsnavorser of Unix-ontwikkelaar kan **macOS** heel **soortgelyk** lyk aan ’n **FreeBSD**-stelsel met ’n elegante grafiese koppelvlak en baie eie toepassings. Die meeste toepassings wat vir BSD ontwikkel is, kan sonder wysigings op macOS saamgestel en uitgevoer word, omdat macOS die opdragreëlnutsgoed bevat wat Unix-gebruikers ken. Omdat XNU egter Mach insluit, verskil macOS in belangrike opsigte van ’n tradisionele Unix-agtige stelsel. Dié verskille kan probleme veroorsaak of besondere voordele bied.

Oopbronweergawes van XNU is in Apple se amptelike verspreidingsbewaarplek beskikbaar. <sup>[[1]](#references)</sup>

### Mach

Mach is ’n **mikrokern** wat ontwerp is om **UNIX-versoenbaar** te wees. Een van die vernaamste ontwerpbeginsels was om die hoeveelheid **kode** wat in **kernruimte** loop, **so klein moontlik te maak**. Dit sou tipiese kernfunksies, soos lêerstelsels, netwerke en I/O, in staat stel om **as take in gebruikersruimte te loop**.

In XNU is Mach **verantwoordelik vir baie van die kritieke laevlakbedrywighede** wat ’n kern gewoonlik hanteer, soos verwerkerskedulering, multitaakverwerking en virtuele geheuebestuur.

### BSD

Die XNU-**kern** **bevat** ook ’n aansienlike hoeveelheid kode uit die **FreeBSD**-projek. Dié kode **loop saam met Mach as deel van die kern**, in dieselfde adresruimte. Die FreeBSD-kode in XNU kan aansienlik van die oorspronklike verskil, omdat dit vir versoenbaarheid met Mach aangepas is. FreeBSD dra by tot baie kernfunksies:

- Prosesbestuur
- Seinhantering
- Basiese sekuriteitsmeganismes, insluitend die bestuur van gebruikers en groepe
- Infrastruktuur vir stelseloproepe
- TCP/IP-stapel en sokke
- Brandmuur en pakkiefiltrering

Die interaksie tussen BSD en Mach kan ingewikkeld wees omdat hulle op verskillende modelle berus. BSD gebruik prosesse as sy basiese uitvoeringseenheid, terwyl Mach op drade berus. XNU oorbrug die verskil deur **elke BSD-proses aan ’n Mach-taak te koppel** wat presies een Mach-draad bevat. Wanneer die BSD-stelseloproep fork() gebruik word, roep die BSD-kode binne die kern Mach-funksies aan om ’n taak en ’n draadstruktuur te skep.

Daarby **gebruik Mach en BSD verskillende sekuriteitsmodelle**. Mach se model berus op poortregte, terwyl BSD se model onder meer stawingsinligting en eienaarskap van prosesse insluit. Verskille op die grens tussen die modelle het voorheen geleenthede vir plaaslike voorregverhoging geskep. Gebruikersruimte het deur Mach-traps en BSD-stelseloproepe met hierdie lae te doen. Saam vorm hulle die hibriede argitektuur van die macOS-kern.<sup>[[1]](#references)</sup><sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="io-kit---drivers"></span>I/O Kit en drywers

I/O Kit is XNU se oopbron-, objekgeoriënteerde raamwerk vir toesteldrywers. Kernuitbreidings het dit tradisioneel gebruik om modulêre drywerkode dinamies in die kern te laai. Moderne macOS-weergawes skuif al hoe meer ondersteunde drywers na DriverKit-uitbreidings in gebruikersruimte. I/O Kit bied ook gebruikerkliënt-koppelvlakke waardeur prosesse met drywers kommunikeer. Die afsonderlike bladsy bespreek die register, die ooreenstemmingsmodel, die gebruikerkliënte en die aanvalsoppervlak.<sup>[[1]](#references)</sup><sup>[[3]](#references)</sup>


{{#ref}}
macos-iokit.md
{{#endref}}

### <span class="translation-source-anchor" id="coprocessors-in-macos-architecture"></span><span class="translation-source-anchor" id="coprocessors-and-dedicated-security-hardware"></span>Medeverwerkers en toegewyde sekuriteitshardeware

Macs met ’n Apple silicon- of T2-skyfie bevat ’n **Secure Enclave** met sy eie selflaai-ROM en AES-enjin. Dit ondersteun die veilige generering en berging van sleutels, biometriese verwerking en die sleutelhiërargie wat databeskermingsfunksies gebruik. Apple-platforms gebruik ook ander medeverwerkers om vertragingsensitiewe werk van die hoof-SVE-kerns af te skuif en sekuriteitskritieke funksies te isoleer. Die rolle en koppelvlakke wissel volgens model en bedryfstelselweergawes. Bevestig laevlakbesonderhede oor firmware en boodskapkanale op die betrokke toestel. <sup>[[2]](#references)</sup>

Neem tydens ’n sekuriteitsoorsig in ag dat die macOS-aanvalsoppervlak verder strek as gewone gebruikersprosesse en die XNU-kern. Drywers, firmware-ontleders, gedeeldegeheuekoppelvlakke en gebruikerkliënte van I/O Kit of DriverKit kan toegang tot toegewyde hardeware bemiddel. Bevestig die komponent, hardewaregenerasie en vertrouensgrens voordat jy die uitwerking van moontlike uitbuiting beoordeel.

Die tabel bevat laevlakpunte om na te gaan. Hulle toepaslikheid verskil per Mac-model. Apple dokumenteer die Secure Enclave en die hardewaresekuriteitsgrens. Asahi Linux en `m1n1` bied verwysings oor omgekeerde ingenieurswese vir Apple silicon-toestelle en kommunikasie met hul medeverwerkers. <sup>[[2]](#references)</sup><sup>[[7]](#references)</sup><sup>[[8]](#references)</sup>

| Komponent | Argitektuur en aspekte van die aanvalsoppervlak om op die toestel te verifieer | Moontlike uitwerking van ’n kompromittering |
| --- | --- | --- |
| **Secure Enclave Processor (SEP)** | Toegewyde ARM-verwerker met sy eie mikrokern, selflaai-ROM en veilige selflaaiketting. Dit word gewoonlik beskryf as ’n verwerker wat in ’n afsonderlike veilige omgewing werk. Die presiese uitsonderingsvlakke hang van die SoC af. Gaan SEP-firmware-opdaterings, macOS-drywers wat met boodskapkanale skakel en tussengangers in gebruikersruimte soos `seputil` en `securityd` na. | Blootstelling van langtermyn-sleutelmateriaal, omseiling van biometriese beleid of verswakking van FileVault- en Apple Pay-beskerming. |
| **System Management Controller (SMC)** | Eiendomsfirmware op ’n beheerder buite die toepassingsverwerker se gewone ARM-uitsonderingsvlakmodel. macOS bereik die dienste daarvan via platform- en I/O Kit-drywers. Gaan die USB-C-kragtoevoer, waaier- en batterybestuur, sensorkoppelvlakke en firmware-opdateringsprosesse na. | Omseiling van temperatuurgrense, kragmanipulasie, vervalste sensordata, diensontsegging of volgehoue toegang in firmware of NVRAM. |
| **T1/T2-sekuriteitskyfies** | Afsonderlike Apple-SoC’s wat bridgeOS uitvoer, met hul eie ARM-uitvoeringsomgewings en veilige selflaaiprosesse. Hulle kommunikeer deur toestelkanale met macOS. Dié kanale word gewoonlik as PCIe- of USB-agtig beskryf en word deur I/O Kit-drywers bemiddel. Gaan DFU- en herstelprosesse, IPC rondom `tccd`, mediaverwerkingspaaie deur die brug en invoerdienste na. | Verswakking van veilige selflaai, blootstelling van SSD-sleutels, misbruik van kamera- of mikrofoontoegangsbeheer, of nagebootste HID-invoer. |
| **Display Coprocessor (DCP)** | Omgekeerde ingenieurswese beskryf vertoonfirmware wat in ’n geïsoleerde omgewing loop met gedeelde beskrywingsbuffers, DCP-dienskoppelvlakke en DART IOMMU-beskerming. Soek koppelvlakke wat met `DCPAVService` verband hou en ontleders van firmwarebeelde. Bevestig die SoC voordat jy ’n bepaalde uitsonderingsvlak aanneem. | Inspuiting van willekeurige rame, blootstelling van die raambuffer of diensontsegging in die vertoonpyplyn. |
| **Apple Neural Engine (ANE)** | Toegewyde masjienleerkluster, anders as ’n ARM-kern vir algemene gebruik. macOS kry toegang via Core ML, samestellingsdienste soos `ANECompilerService`, saamgestelde `.ane`-modelle, I/O Kit-koppelvlakke en firmwarelaaiers. | Blootstelling van modelle of verwerkte klank- of beelddata, manipulering van afleidings of voorregverhoging deur ’n fout in ’n ontleder of drywer. |
| **AGX-GPU** | Firmware loop op pasgemaakte GPU-kerns met ’n eie skeduleerder. EL0-toepassings stuur Metal-opdragte en gedeelde buffers deur koppelvlakke wat die kern valideer. Dit sluit AGX-drywer- en firmwarekomponente soos `com.apple.AGXFirmware` in. | Blootstelling van geheue wat via DMA toeganklik is, ontsnapping uit die sandbox via ’n GPU-drywer of ’n volgehoue kompromittering van firmware. |
| **Apple Video Encoder en media-enjins** | Bronne oor omgekeerde ingenieurswese plaas mediafirmware in ’n geïsoleerde omgewing soortgelyk aan EL1. Kodekbisstrome, parameterstelle, buffers onder gebruikersbeheer, VideoToolbox en drywerfamilies soos `AppleAVE2` is belangrike punte vir ontleding van parsers. | Blootstelling van ongekomprimeerde rame, omseiling van DRM of kode-uitvoering met toegang tot DMA-enjins. |
| **Image Signal Processor (ISP)** | Die veilige kameraverwerkingsfirmware word met die kluster van media-enjins verbind, terwyl macOS-kameradrywers op die toepassingsverwerker loop. Gaan kamera-HAL’s, beskrywers van rou rame, ISP-opstellingstoue, I/O Kit-koppelvlakke en firmware-opdaterings na. | Stille vaslegging van rou beelde, omseiling van privaatheidsaanwysers, vervalste beelde of kompromittering van die drywer of firmware. |
| **AMX-matrikseenhede** | Dié medeverwerkeragtige eenhede is toeganklik via argitektuurspesifieke instruksies wat gegenereerde gebruikers- of kernkode kan gebruik. Gaan die kern se virtualisering van die AMX-toestand, kontekswisseling, `thread_set_state` en kodegenerering in gebruikersruimte na. | Uitlek van matriksregisters tussen prosesse, identifisering van werkladings of voorregverhoging deur korrupsie van die kern se toestandbestuur. |

Hierdie medeverwerkers is deel van die platform se vertrouensketting. Apple dokumenteer aparte veilige selflaaiprosesse vir die T2-skyfie en die Secure Enclave, magtiging van sagteware-opdaterings wat Apple onderteken het, en beskerming van die integriteit van medeverwerkerfirmware. Komponente wat deur omgekeerde ingenieurswese bestudeer is, kan ook geverifieerde boodskapkanaal- of drywerprotokolle gebruik. Bevestig enige beweerde uitdaging-en-antwoord-handdruk op die spesifieke hardeware en firmware, want implementerings kan verskil. <sup>[[2]](#references)</sup><sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="ipc---inter-process-communication"></span>IPC en interproseskommunikasie

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/
{{#endref}}

## <span class="translation-source-anchor" id="macos-kernel-extensions"></span>macOS-kernuitbreidings

macOS **beperk die laai van kernuitbreidings streng** (.kext), omdat dié kode met hoë voorregte loop. Onder die verstekopstelling is dit feitlik onmoontlik solank dié beperkings geld.

Die volgende bladsy verduidelik ook hoe om die `.kext`-lêers wat macOS in sy **kernkas** laai, te onttrek:

{{#ref}}
macos-kernel-extensions.md
{{#endref}}

### <span class="translation-source-anchor" id="macos-system-extensions"></span>macOS-stelseluitbreidings

macOS bied stelseluitbreidings en DriverKit sodat baie sekuriteits- en netwerkkomponente en drywers in gebruikersruimte eerder as in die kern kan loop. Apple beveel hierdie meganismes aan wanneer hulle die vereiste funksies dek. <sup>[[3]](#references)</sup>

{{#ref}}
macos-system-extensions.md
{{#endref}}


### <span class="translation-source-anchor" id="rapid-security-response-rsr"></span><span class="translation-source-anchor" id="cryptexes--rsr-rapid-security-response"></span><span class="translation-source-anchor" id="cryptexes-and-rapid-security-responses"></span>Cryptex en vinnige sekuriteitsreaksies

’n **Cryptex** (kriptografies verseëlde uitbreiding) is ’n verseëlde skyfbeeld waarmee Apple uitgesoekte bedryfstelselkomponente afsonderlik van die verseëlde stelselvolume kan versprei en monteer. Vinnige sekuriteitsreaksies (Rapid Security Responses, RSR) het dié meganisme gebruik om belangrike regstellings tussen volledige sagteware-opdaterings op ondersteunde weergawes te versprei. Die cryptex-uitleg, integrasie met selflaai en beskikbaarheid van RSR wissel volgens weergawe. Bevestig dié besonderhede op die betrokke stelsel voordat jy op ’n ou uitleg staatmaak. <sup>[[4]](#references)</sup><sup>[[9]](#references)</sup>

Onder meer die volgende implementeringsbesonderhede is vir Apple-bedryfstelsels met RSR-ondersteuning gedokumenteer:

- Raamwerke, gedeelde biblioteke en toepassings wat vir RSR in aanmerking gekom het, is na geoptimaliseerde, kriptografies verseëlde skyfbeelde op die Preboot-volume geskuif.
- ’n RSR kan die onderliggende cryptex-beeld wysig sonder dat die hele stelselvolume opnuut verseël word.
- Cryptex-inhoud word ná die kern geïnisialiseer. Lêerstelselseëls, metings en vertrouenskaste word in ’n afsonderlike Image4-kaartjie voorgestel.
- Tydens uitvoering word gevalideerde cryptex-inhoud in die bedryfstelsel se naamruimte gemonteer of ingelyf sodat toepassings die weergawes wat cryptex bied, kan vind. Tegniese beskrywings van selflaai dokumenteer ook die validering van die manifes en wortelhash voordat alle stelseldienste beskikbaar is.
- Tydens RSR-installasie versoek die toestel ’n toestelgebonde Cryptex1 Image4-manifes van Apple se ondertekeningsdiens. Die toepassingsverwerker se bestaande selflaaikaartjie bly behoue.
- In macOS kan sommige reggestelde toepassingskomponente, soos dié van Safari, aktief word nadat die toepassing heropen is, sonder ’n volledige herbegin.
- Apple kan ’n problematiese reaksie terugtrek. ’n Gebruiker kan ook op ’n ondersteunde stelsel ’n RSR verwyder en dit later weer toepas.
- Tegniese beskrywings van vroeë RSR-weergawes noem die terugrolkomponent ’n **antipatch**. Dit herstel die cryptex-inhoud na die vorm wat dit in die basisweergawe van die bedryfstelsel gehad het.
- RSR-aflaaie is gewoonlik kleiner as volledige bedryfstelselopdaterings. Histories was die installasievereistes minder beperkend, byvoorbeeld ten opsigte van minimum batterylading. Hierdie vereistes kan verander.


## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Apple Open Source - XNU](https://github.com/apple-oss-distributions/xnu)
- [2] [Apple Platform Security - Hardware security overview](https://support.apple.com/guide/security/hardware-security-overview-secf020d1074/web)
- [3] [Apple Developer - System Extensions](https://developer.apple.com/documentation/systemextensions)
- [4] [Apple Support - Rapid Security Responses](https://support.apple.com/en-us/102657)
- [5] [The Mac Hacker's Handbook](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/)
- [6] [The Art of Mac Malware, Vol. 1 - Analysis](https://taomm.org/)
- [7] [Asahi Linux - Apple-silicon platform documentation](https://asahilinux.org/docs/)
- [8] [Asahi Linux - `m1n1` Apple-silicon experimentation tools](https://github.com/AsahiLinux/m1n1)
- [9] [Apple Platform Security - Rapid Security Responses in Apple operating systems](https://support.apple.com/guide/security/sec87fc038c2/web)
- [10] [Apple Platform Security - Secure software updates](https://support.apple.com/guide/security/secure-software-updates-secf683e0b36/web)
- [11] [Apple Platform Security - Operating system integrity](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
