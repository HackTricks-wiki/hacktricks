# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>Bezbednost macOS-a i eskalacija privilegija

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>Osnove macOS-a

Ako niste upoznati sa macOS-om, počnite od osnova i referenci za reagovanje na incidente, analizu zlonamernog softvera i komande navedenih u nastavku.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- Posebne macOS **datoteke i dozvole:**


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- Uobičajeni macOS **korisnici**


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- **Arhitektura** **kernela**


{{#ref}}
mac-os-architecture/
{{#endref}}

- Uobičajeni macOS **mrežni servisi i protokoli**


{{#ref}}
macos-protocols.md
{{#endref}}

- macOS **otvorenog koda** : [https://opensource.apple.com/](https://opensource.apple.com/)
  - Da biste preuzeli datoteku `tar.gz`, promenite URL kao što je [https://opensource.apple.com/**source**/dyld/](https://opensource.apple.com/source/dyld/) u [https://opensource.apple.com/**tarballs**/dyld/**dyld-852.2.tar.gz**](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

### <span class="translation-source-anchor" id="macos-mdm"></span>MDM za macOS

U korporativnim okruženjima, macOS sistemima se često upravlja pomoću upravljanja mobilnim uređajima (MDM). Iz perspektive napadača, zato je korisno razumeti kako MDM funkcioniše:


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS – inspekcija, otklanjanje grešaka i fuzz testiranje


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>Bezbednosne zaštite macOS-a


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>Napadna površina

### <span class="translation-source-anchor" id="file-permissions"></span>Dozvole za datoteke

Ako **proces koji se izvršava kao root upiše** datoteku kojom korisnik može da upravlja, korisnik bi to mogao da iskoristi za **eskalaciju privilegija**.\
To se može dogoditi u sledećim situacijama:

- Datoteku koja se koristi prethodno je kreirao korisnik (u njegovom je vlasništvu)
- Korisnik može da upisuje u datoteku koja se koristi zahvaljujući članstvu u grupi
- Datoteka koja se koristi nalazi se u direktorijumu u vlasništvu korisnika (korisnik bi mogao da je kreira)
- Datoteka koja se koristi nalazi se u direktorijumu u vlasništvu root-a, ali korisnik ima dozvolu za upis u njega preko grupe (korisnik bi mogao da kreira datoteku)

Mogućnost da **kreira datoteku** koju će **koristiti root** omogućava korisniku da **iskoristi njen sadržaj** ili čak da kreira **simboličke/tvrde veze** koje upućuju na drugo mesto.

Kod ove vrste ranjivosti ne zaboravite da **proverite ranjive instalacione programe `.pkg`**:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>Rukovaoci ekstenzijama datoteka i URL šemama aplikacija

Neočekivane aplikacije registrovane za ekstenzije datoteka ili URL šeme mogu predstavljati korisne površine za napad ili prilike za preuzimanje kontrole nad rukovaocem.


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>Eskalacija privilegija macOS TCC / SIP

U macOS-u **aplikacije i binarne datoteke mogu imati dozvole** za pristup fasciklama ili podešavanjima, zbog čega imaju veće privilegije od drugih.

Zato će napadač koji želi uspešno da kompromituje macOS računar morati da **poveća svoje TCC privilegije** (ili čak da **zaobiđe SIP**, u zavisnosti od svojih potreba).

Ove privilegije se obično dodeljuju putem **ovlašćenja** za potpisivanje koda ili putem pristupa koji je odobrio korisnik i koji je zabeležen u **TCC bazama podataka**. Neke privilegije mogu se naslediti i od roditeljskog procesa, u zavisnosti od zaštite i lanca izvršavanja.<sup>[[5]](#references)</sup>

Pratite ove veze da biste saznali kako da [**povećate TCC privilegije**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses), [**zaobiđete TCC**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html), i saznali kako je [**SIP zaobilažen**](macos-security-protections/macos-sip.md#sip-bypasses) u prošlosti.

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>Tradicionalna eskalacija privilegija u macOS-u

Iz perspektive crvenog tima, eskalacija do root-a je još jedan važan cilj. Sledeća stranica obrađuje uobičajene pristupe:


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>Usklađenost macOS-a

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Одговор на инциденте у OS X-у: скриптовање и анализа](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Umetnost Mac malvera, 1. tom – analiza](https://taomm.org/)
- [3] [NicolasGrimonpont/Cheatsheet – komande za macOS/Linux/Windows i bezbednosni alati](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne – Resursi za bezbednost macOS-a](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 – Lokalna bezbednost macOS-a: izlazak iz sandbox-a i zaobilaženje TCC-a (YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)

{{#include ../../banners/hacktricks-training.md}}
