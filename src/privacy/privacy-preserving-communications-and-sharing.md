# <span class="translation-source-anchor" id="privacy-preserving-communications-and-sharing"></span>Privaatheidsbeskermende kommunikasie en deling

{{#include ../banners/hacktricks-training.md}}

Einde-tot-einde-enkripsie beskerm inhoud. Dit verberg nie outomaties die rekening, telefoonnommer, kontakgrafiek, IP-adres, stootkenmerk, kennisgewingvoorskou, tydsberekening, lêermetadata of ontvangers se gedrag nie. Kies ’n hulpmiddel op grond van die metadata wat dit verwyder en die waarnemers wat dit bybring.

Vir boodskapspesifieke metadatale kkage dek [tydsberekening van afleweringskwitansies](../generic-methodologies-and-resources/side-channel-attacks-on-messaging-protocols.md) kliëntaktiwiteit en liggingafleiding oor WhatsApp, Signal en Threema, terwyl [uitputting van WhatsApp-vooraf-sleutelbundels](../generic-methodologies-and-resources/whatsapp-prekey-bundle-side-channel.md) ’n afsonderlike hervul-orakel aan die bedienerkant is wat nie afgelewerde boodskappe vereis nie.

## <span class="translation-source-anchor" id="compare-communication-models"></span>Vergelyk kommunikasiemodelle

| Tool/model | Nuttige eienskap | Oorblywende waarnemers en beperkings |
|---|---|---|
| Sein | Volwasse E2EE; gebruikersname kan kontak inisieer sonder om ’n nommer te deel; verseëlde sender verminder diensmetadata | Telefoonnommer word vir registrasie vereis; diens, stootkenmerkverskaffer, kontakte en eindpunte behou sekere waarnemings |
| SimpleX | Geen globale gebruikersidentifiseerder nie; rye per kontak; opsionele Tor-vervoer | Aflosbediener se tydsberekening/vervoer, stootdiens, uitnodigings en eindpunte; nuwer/kleiner ekosisteem |
| Briar | Direkte sinchronisasie; Tor wanneer aanlyn; Bluetooth/Wi-Fi wanneer vanlyn; geen sentrale boodskapstoor nie | Kontakte en eindpunte; plaaslike radio-waarnemers; Android-gefokus; albei kante moet beskikbaar wees of Mailbox gebruik |
| OnionShare | Direkte lêerontvangs/klets/werf oor ’n tydelike onion-diens; geen bergingsverskaffer nie | Sender se rekenaar is die diens; wie die skakel het, weet van toegang; tydsberekening en eindpunte bly sigbaar |
| `age`-geënkripteerde lêer | Eenvoudige enkripsie met die ontvanger se sleutel, onafhanklik van vervoer | Vervoer sien sender/ontvanger/tydsberekening/grootte; lêername/argiefmetadata en eindpunte bly sigbaar |
| Gewone e-pos + TLS | Kanaalenkripsie tussen bedieners | Albei e-posverskaffers kan gewoonlik inhoud lees en roetering-/rekeningmetadata behou |

## <span class="translation-source-anchor" id="signal-private-contact-without-number-disclosure"></span>Signal: privaat kontak sonder om die nommer bekend te maak

Signal-gebruikersname kan ’n klets begin sonder om die gebruiker se telefoonnommer aan die nuwe kontak bekend te maak, maar ’n telefoonnommer bly nodig om te registreer.<sup>[[1]](#references)</sup> Sealed Sender bied ’n bykomende laag metadata-beskerming, maar beskerm nie teen alle IP-/tydkorrelasie nie.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="workflow"></span>Werkvloei

1. Installeer Signal vanaf die amptelike toepassingwinkel/projek en dateer eers die bedryfstelsel op.
2. Registreer met ’n nommer wat jy wettiglik mag gebruik. Moenie gehuurde SMS-aktiverings, iemand anders se nommer of ’n verskafferrekening wat met ’n vals identiteit verkry is, gebruik nie.
3. Stel onder **Instellings → Privaatheid → Telefoonnommer** in wie die nommer kan sien en wie die rekening met die nommer kan vind, volgens die bedreigingsmodel.
4. Skep ’n gebruikersnaam sodat nuwe kontakte jou kan vind. Deel die presiese skakel/QR-kode deur ’n reeds geverifieerde kanaal; gebruikersname kan verander en is nie die profielnaam nie.
5. Skakel kontaksinchronisering/-toestemmings af as die gerief nie die koppeling werd is nie, en voeg kontakte handmatig by waar die platform dit ondersteun.
6. Maak die kontakbesonderhede oop en vergelyk die veiligheidsnommer/QR-kode oor ’n tweede kanaal of persoonlik voordat jy sensitiewe inhoud stuur.
7. Gaan gekoppelde toestelle, registrasieslot/PIN, kennisgewingvoorskoue, skermsekuriteit, oproepaansturing, verstekinstellings vir boodskappe wat verdwyn en rugsteungedrag na.
8. Stuur ’n nie-sensitiewe toetsboodskap en maak ’n toetsoproep. Kyk aan albei kante na spore op die sluitskerm, rekenaar, draagbare toestel en in wolkkennisgewings.
9. Behandel ’n veranderde veiligheidsnommer of onverwagte gekoppelde toestel as iets wat ondersoek moet word, nie as ’n kennisgewing wat outomaties afgemaak moet word nie.

Moenie ’n skuilnaamprofiel se foto, biografie, groepdeelname of skedule met ’n identifiseerbare Signal-konteks vermeng nie.

## <span class="translation-source-anchor" id="simplex-per-contact-connections-without-a-global-identifier"></span>SimpleX: verbindings per kontak sonder ’n globale identifiseerder

SimpleX stuur boodskappe deur eenrigtingrye en ken nie ’n netwerkbreë gebruikeridentifiseerder toe nie. Die diens se eie beleid beskryf steeds vervoersessies, tydelike bedienerdata, die afwegings van stootkennisgewings en die verantwoordelikheid van eindpunte.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-1"></span>Werkvloei

1. Laai ’n bygewerkte kliënt van die amptelike projek/winkel af en verifieer die uitgewer. Gebruik ’n toegewyde bedryfstelsel-/toepassingsprofiel wanneer identiteite nie vermeng moet word nie.
2. Skep ’n **plaaslike** profiel met ’n vertoonnaam en beeld wat by die konteks pas. As jy die toepassing sonder ’n rugsteun uitvee, kan jy die profiel en verbindings verloor.
3. Kies jou kennisgewingmodus noukeurig wanneer jy die toepassing die eerste keer oopmaak. Onmiddellike mobiele stootkennisgewings kan bykomende metadata aan Apple-/Google-infrastruktuur blootstel.
4. Skep ’n eenmalige uitnodigingskakel vir een kontak. Dra dit deur ’n geverifieerde kanaal oor; enigiemand wat ’n aktiewe uitnodiging bekom, kan probeer om dit te gebruik.
5. Nadat jy verbind het, maak die kontakbesonderhede oop en vergelyk die sekuriteitskode persoonlik of oor ’n onafhanklike, geverifieerde kanaal.<sup>[[4]](#references)</sup>
6. Gebruik ’n incognito-profiel per groep waar dit ondersteun word, eerder as om dieselfde profiel oor onverwante groepe heen te hergebruik.
7. Stel die kliënt se ondersteunde Tor-vervoer op as die plaaslike netwerk/bediener nie die direkte IP-adres moet sien nie. Bevestig die verbinding ná die verandering; moenie ’n stelselinstaanbediener forseer wat nie ondersteun word nie.
8. Gaan afleweringskwitansies, skakelvoorskoue, oproepe, outomatiese aflaaie en databasisuitvoer/rugsteun na. Elke hiervan verander metadata of blootstelling van eindpunte.
9. Toets herstel op ’n ekstra, geïsoleerde toestel sonder om ’n gedupliseerde aktiewe profieltoestand te laat loop; die projek waarsku dat gelyktydige kopieë gesprekke kan ontwrig.

Die afwesigheid van ’n globale identifiseerder verhoed nie dat ’n kontak die gebruiker deur inhoud, hergebruik van ’n profiel, aflewering van uitnodigings, tydsberekening of die sosiale netwerk kan identifiseer nie.

## <span class="translation-source-anchor" id="briar-direct-and-disruption-resistant-messaging"></span>Briar: direkte boodskappe wat ontwrigting weerstaan

Briar sinkroniseer direk tussen toestelle—via Tor wanneer hulle aanlyn is en via Bluetooth/Wi-Fi tydens plaaslike onderbrekings. Die amptelike bedreigingsmodel gaan slegs uit van beperkte teenstandermonitering van kortafstandradio, dus is plaaslike draadlose kommunikasie nie onsigbaar nie.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-2"></span>Werkvloei

1. Installeer Briar vanaf die amptelike verspreidingskanaal en verifieer die pakketbron. Gebruik ’n ondersteunde Android-toestel met huidige sekuriteitsopdaterings.
2. Skep ’n plaaslike rekening met ’n unieke bynaam wat by die konteks pas en ’n sterk wagwoord. Daar is geen manier om die wagwoord terug te stel nie; toets dat jy die ontsluitsleutel kan herwin.
3. Voeg kontakte van aangesig tot aangesig by deur mekaar se QR-kodes te skandeer waar moontlik. Dit bevestig die kontak se identiteit en voorkom dat ’n skakel deur ’n kanaal gestuur word wat aan jou gekoppel kan word.
4. Aktiveer in die verbindingsinstellings slegs die nodige verbindingsmetodes: Tor/internet, Wi-Fi en/of Bluetooth. Skakel plaaslike radio’s af wanneer dit nie nodig is nie.
5. Vir asinchrone aflewering, oorweeg Briar Mailbox op ’n toegewyde toestel wat aan krag gekoppel is; hou ’n inventaris daarvan en beskerm dit fisies soos ’n boodskapbediener.
6. Stuur ’n onskadelike toetsboodskap terwyl internet beskikbaar is, en toets dan die beplande roete tydens ’n onderbreking, met internet afgeskakel op ’n plek waarvoor die eienaar toestemming gegee het.
7. Gaan Android-rugsteun, kennisgewingvoorskoue, skermskote en uitgevoerde inhoud na. Plaaslike geënkripteerde berging word blootgestel wanneer die eindpunt ontsluit of gekompromitteer is.
8. Verwyder verlore kontakte/toestelle en beëindig die hele konteks indien fisiese beheer of die rekeningwagwoord in die gedrang kom.

## <span class="translation-source-anchor" id="onionshare-direct-temporary-transfer"></span>OnionShare: direkte, tydelike oordrag

OnionShare laat ’n onion-diens op die sender/ontvanger se rekenaar loop; lêers word nie na ’n bergingsverskaffer opgelaai nie, en verkeer word van punt tot punt binne Tor geënkripteer.<sup>[[6]](#references)</sup> Die volledige onion-URL is ’n draertoestemming en moet beskerm word.

### <span class="translation-source-anchor" id="gui-file-sharing-workflow"></span>Lêerdeling deur die grafiese koppelvlak

1. Installeer OnionShare vanaf die amptelike, ondertekende verspreidingskanaal, en Tor Browser aan die ontvanger se kant.
2. Plaas **gesaneerde kopieë** van lêers in ’n toegewyde voorbereidingsgids. Moenie OnionShare na ’n persoonlike tuisgids wys nie.
3. Maak **Deel lêers** oop, voeg slegs die voorbereide lêers by, laat die beskerming met die private sleutel/toegang geaktiveer, en hou **Stop deling nadat lêers gestuur is** geaktiveer vir een ontvanger.
4. Begin deel en stuur die volledige onion-URL deur ’n reeds geverifieerde E2EE-kanaal. Moenie dit in e-pos, foutopsporingstelsels of openbare geselsies plak nie.
5. Die ontvanger maak die URL in Tor Browser oop, bevestig die verwagte lêername/-grootte met die sender en laai die lêers af.
6. Albei kante vergelyk ’n vooraf ooreengekome of afsonderlik afgelewerde SHA-256-kontrolesom om integriteit te bevestig wanneer die lêer self die veiligheidsgrens vorm.
7. Bevestig dat OnionShare ná die aflaai gestop het; andersins, stop dit handmatig en maak die toepassing toe.
8. Verwyder die gefaseerde kopie volgens die bewaringsbeleid en ondersoek OnionShare se geskiedenis-/loginstellings vir onbedoelde bekendmaking van lêername.

### <span class="translation-source-anchor" id="cli-workflow"></span>CLI-werkvloei

Die amptelike CLI aanvaar lêers as posisionele argumente en stop nadat die verstek enkele deling voltooi is. Op ’n gasheer met die amptelike CLI/Tor geïnstalleer:

```bash
# Inspect the installed version and options first
onionshare-cli --help

# Share one sanitized file; stop after one hour even if unused
onionshare-cli --auto-stop-timer 3600 ./staging/report-clean.pdf
```

Lewer die volledige URL wat hieruit voortkom op ’n veilige manier af. Moenie `--public`, `--no-autostop-sharing`, uitgebreide lêernaamregistrasie of volharding byvoeg nie, tensy die bedreigingsmodel die gevolglike blootstelling uitdruklik vereis.<sup>[[7]](#references)</sup>

Behandel ontvangde dokumente as kwaadwillig. Maak hulle in ’n weggooibare VM/Dangerzone-agtige vertoner oop, eerder as op die gasheer wat aan jou identiteit gekoppel is.

## <span class="translation-source-anchor" id="encrypt-a-file-independently-with-age"></span>Enkripteer ’n lêer onafhanklik met `age`

Enkripsie wat nie van die vervoermetode afhanklik is nie, is nuttig wanneer ’n bergings-/e-posverskaffer moontlik die objek kan sien. Dit verberg nie die sender, ontvanger, grootte, tydsberekening of lêernaam nie, tensy dié sake afsonderlik hanteer word.

### <span class="translation-source-anchor" id="recipient-setup"></span>Ontvangeropstelling

```bash
# Creates a secret identity file; protect its permissions and backup
age-keygen -o recipient-identity.txt

# Derive a public recipient file safe to share
age-keygen -y recipient-identity.txt > recipient-public.txt
```

Bevestig die publieke ontvangerstring deur ’n tweede kanaal. Die sender voer dan uit:

```bash
age -R recipient-public.txt -o package.tar.age package.tar
```

Die ontvanger dekripteer na ’n nuwe pad:

```bash
age --decrypt -i recipient-identity.txt -o package-restored.tar package.tar.age
```

Die amptelike CLI waarsku dat `-o` ’n bestaande uitvoerlêer oorskryf; gebruik dus ’n nuwe gids en verifieer die kontrolesom/inhoud voordat jy dit verskuif.<sup>[[8]](#references)</sup> Moet nooit die identiteitslêer saam met die syferteks stuur nie.

## <span class="translation-source-anchor" id="reproducible-file-sanitization-pipeline"></span>Herhaalbare lêersaniteringspyplyn

Metadataverwydering is formaatspesifiek. Bewaar ’n geënkripteerde oorspronklike wanneer egtheid, forensiese ondersoek of bewysketting belangrik is; werk op ’n kopie.

### <span class="translation-source-anchor" id="jpeg-example"></span>JPEG-voorbeeld

```bash
mkdir -p ./clean

# Inventory embedded metadata
exiftool -a -u -g1 ./original/photo.jpg

# Write a new JPEG while retaining color-profile/color-space information
exiftool -all= --icc_profile:all -tagsfromfile @ -colorspacetags \
  -o ./clean/photo.jpg ./original/photo.jpg

# Re-inspect the output
exiftool -a -u -g1 ./clean/photo.jpg
```

Dit volg ExifTool se veiliger JPEG-riglyne: as jy elke merker blindelings verwyder, kan jy ook kleurinligting verwyder.<sup>[[9]](#references)</sup> Inspekteer dan die beeldpieke visueel vir gesigte, weerkaatsings, skerms, landmerke en unieke skade-/geraaspatrone.

### <span class="translation-source-anchor" id="officepdf-workflow"></span>Office-/PDF-werkvloei

1. Hou die redigeerbare oorspronklike geënkripteer en weg van die publikasiekonteks.
2. Verwyder opmerkings, nagespoorde wysigings, versteekte skyfies/werkblaaie, ingebedde lêers, persoonlike sjablone en dokumenteienskappe in die outeurstoepassing.
3. Voer ’n nuwe PDF uit met ’n toegewyde skoon profiel; moenie na ’n wolkdrukker “druk” nie.
4. Inspekteer met beide formaatbewuste nutsmiddels en ’n weggooibare visuele vertoner:

```bash
exiftool -a -u -g1 ./clean/report.pdf
pdfinfo ./clean/report.pdf
```

5. Soek in die weergegewe uitvoer na name, paaie, e-posadresse en teks uit hersienings. Rasterisering kan aktiewe strukture verwyder, maar benadeel toeganklikheid en soekbaarheid, en verwyder nie sigbare inhoud of skryfstyl nie.
6. Bereken die hash van die finale artefak en dra **slegs** daardie kopie deur die publikasiekompartement oor.

## <span class="translation-source-anchor" id="privacy-pass-anonymous-authorization-for-service-designers"></span>Privacy Pass: anonieme magtiging vir diensontwerpers

Privacy Pass skei token **-uitreiking** van **inwisseling**. ’n Oorsprong kan uitvind dat ’n kliënt ’n deur ’n uitreiker goedgekeurde token besit, sonder om van die kliënt se spesifieke uitreikingsinteraksie te weet. Hergebruik van ’n token, unieke metadata, tydsberekening of samespanning kan skakelbaarheid weer moontlik maak.<sup>[[10]](#references)</sup>

Veilige ontplooiingspatroon:

1. Definieer die stelling wat die token bewys (byvoorbeeld, geskiktheid vir koersbeperking), nie ’n versteekte globale identiteit nie.
2. Gebruik die gestandaardiseerde argitektuur en uitreikingsprotokolle; moenie blindhandtekening-kriptografie van nuuts af implementeer nie.
3. Skei die administrasie van die uitreiker/attesteerder en die oorsprong waar die verlangde eienskap dit vereis.
4. Beperk openbare/private tokenmetadata en verseker dat anonimiteitstelle groot genoeg is.
5. Reik bondels uit voordat dit gebruik word, waar dit ondersteun word, sodat die uitreikingstyd nie maklik met die aflossingstyd ooreenstem nie.
6. Los elke token net een keer af, valideer die oorspronggebonde uitdaging en verwyder verstrykte tokenstaat.
7. Sorg dat koekies, IP-registrasie en toepassingrekeninge nie die token se privaatheidseienskap ongemerk verydel nie.
8. Toets of die uitreiker- en oorspronglogboeke ’n beheerde uitreikings- en aflossingsgebeurtenis kan koppel deur tydsberekening, metadata of unieke foute te gebruik.

Privacy Pass is ’n toepassingsfunksie, nie iets wat ’n gebruiker op ’n willekeurige rekening kan aanlas nie.

## <span class="translation-source-anchor" id="communications-verification-checklist"></span>Kontrolelys vir kommunikasieverifikasie

- [ ] Kontak/uitnodiging/sleutel is onafhanklik geverifieer.
- [ ] Blootstelling van telefoonnommer, gebruikersnaam, profiel, groep en opgelaaide kontakte word verstaan.
- [ ] Direkte IP-, aflos-, Tor-, stootkennisgewingverskaffer- en plaaslike radio-waarnemers word gelys.
- [ ] Kennisgewingvoorskoue, draagbare toestelle, gekoppelde rekenaars en rugsteunkopieë is getoets.
- [ ] Lêers is skoongemaak, indien nodig geënkripteer en in ’n weggooibare konteks oopgemaak.
- [ ] Rekeningherstel werk sonder om onverwante identiteite te oorbrug.
- [ ] Logboeke, geskiedenis en tydelike deeldienste het ’n afsluitings-/bewaringsreël.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Signal — Privaatheid van telefoonnommer en gebruikersname](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)
- [2] [Signal — Verseëlde sender](https://signal.org/blog/sealed-sender/)
- [3] [SimpleX — Privaatheidsbeleid en gebruiksvoorwaardes](https://simplex.chat/privacy/) en [Protokolontwerp](https://simplex.chat/docs/simplex.html)
- [4] [SimpleX — Gids vir privaatheid en sekuriteit](https://simplex.chat/docs/guide/privacy-security.html)
- [5] [Briar — Hoe dit werk](https://briarproject.org/how-it-works/) en [Vinnige begin](https://briarproject.org/quick-start/)
- [6] [OnionShare — Sekuriteitsontwerp](https://docs.onionshare.org/2.6/en/security.html)
- [7] [OnionShare 2.6.3 — Gevorderde gebruik en CLI](https://docs.onionshare.org/2.6.3/en/advanced.html)
- [8] [`age` — amptelike CLI en gebruik](https://github.com/FiloSottile/age)
- [9] [ExifTool-FAQ — Metadata veilig verwyder](https://exiftool.org/faq.html#Q32)
- [10] [RFC 9576 — Argitektuur van Privacy Pass](https://www.rfc-editor.org/rfc/rfc9576.html), [RFC 9577 — HTTP-verifikasie](https://www.rfc-editor.org/rfc/rfc9577.html), en [RFC 9578 — Uitreikingsprotokolle](https://www.rfc-editor.org/rfc/rfc9578.html)
{{#include ../banners/hacktricks-training.md}}
