# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>Izlazak iz KIOSK-ova

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>Proverite fizički uređaj

| Komponenta   | Radnja                                                              |
| ------------ | ------------------------------------------------------------------- |
| Dugme za napajanje | Isključivanje i ponovno uključivanje uređaja može otkriti početni ekran |
| Kabl za napajanje | Proverite da li se uređaj ponovo pokreće kada se napajanje nakratko prekine |
| USB portovi  | Povežite fizičku tastaturu sa više prečica                          |
| Ethernet     | Skeniranje mreže ili njuškanje mrežnog saobraćaja mogu omogućiti dalje iskorišćavanje |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>Proverite moguće radnje unutar GUI aplikacije

**Uobičajeni dijalozi** obuhvataju opcije za **čuvanje datoteke**, **otvaranje datoteke**, izbor fonta, boje... Većina njih će **ponuditi punu funkcionalnost Explorer-a**. To znači da ćete moći da pristupite funkcijama Explorer-a ako možete da pristupite ovim opcijama:

- Zatvori/Zatvori kao
- Otvori/Otvori pomoću
- Štampaj
- Izvezi/Uvezi
- Pretraži
- Skeniraj

Proverite da li možete da:

- Izmenite ili kreirate nove datoteke
- Kreirate simboličke veze
- Pristupite ograničenim oblastima
- Pokrenete druge aplikacije

### <span class="translation-source-anchor" id="command-execution"></span>Izvršavanje komandi

Možda možete da otvorite/pokrenete neku vrstu ljuske **pomoću opcije `Open with`**.

#### Windows

Na primer, _cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ više binarnih datoteka koje se mogu koristiti za izvršavanje komandi (i obavljanje neočekivanih radnji) pronađite ovde: [https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ Više informacija ovde: [https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>Zaobilaženje ograničenja putanja

- **Promenljive okruženja**: Mnoge promenljive okruženja upućuju na određene putanje
- **Drugi protokoli**: _about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **Simboličke veze**
- **Prečice**: CTRL+N (otvaranje nove sesije), CTRL+R (izvršavanje komandi), CTRL+SHIFT+ESC (Task Manager), Windows+E (otvaranje explorer-a), CTRL-B, CTRL-I (Omiljene lokacije), CTRL-H (Istorija), CTRL-L, CTRL-O (dijalog File/Open), CTRL-P (dijalog Print), CTRL-S (Save As)
  - Skriveni administratorski meni: CTRL-ALT-F8, CTRL-ESC-F9
- **Shell URI-jevi**: _shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **UNC putanje**: Putanje za povezivanje sa deljenim fasciklama. Pokušajte da se povežete sa C$ lokalne mašine ("\\\127.0.0.1\c$\Windows\System32")
  - **Još UNC putanja:**

| UNC                       | UNC            | UNC                  |
| ------------------------- | -------------- | -------------------- |
| %ALLUSERSPROFILE%         | %APPDATA%      | %CommonProgramFiles% |
| %COMMONPROGRAMFILES(x86)% | %COMPUTERNAME% | %COMSPEC%            |
| %HOMEDRIVE%               | %HOMEPATH%     | %LOCALAPPDATA%       |
| %LOGONSERVER%             | %PATH%         | %PATHEXT%            |
| %ProgramData%             | %ProgramFiles% | %ProgramFiles(x86)%  |
| %PROMPT%                  | %PSModulePath% | %Public%             |
| %SYSTEMDRIVE%             | %SYSTEMROOT%   | %TEMP%               |
| %TMP%                     | %USERDOMAIN%   | %USERNAME%           |
| %USERPROFILE%             | %WINDIR%       |                      |

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>Izlazak iz ograničenog desktop okruženja (Citrix/RDS/VDI)

- **Prebacivanje preko dijaloških okvira**: Koristite dijaloge *Open/Save/Print-to-file* kao pojednostavljeni Explorer. Pokušajte sa `*.*` / `*.exe` u polju za ime datoteke, kliknite desnim tasterom na fascikle i izaberite **Open in new window**, a zatim koristite **Properties → Open file location** da biste proširili navigaciju.<sup>[[1]](#references)</sup>
- **Kreirajte putanje za izvršavanje iz dijaloga**: Kreirajte novu datoteku i preimenujte je u `.CMD` ili `.BAT`, ili kreirajte prečicu koja upućuje na `%WINDIR%\System32` (ili određenu binarnu datoteku, kao što je `%WINDIR%\System32\cmd.exe`).
- **Pokretanje ljuske preko zaobilaznih putanja**: Ako možete da dođete do `cmd.exe`, pokušajte da **prevučete i otpustite** bilo koju datoteku na njega da biste pokrenuli komandnu liniju. Ako je Task Manager dostupan (`CTRL+SHIFT+ESC`), upotrebite **Run new task**.
- **Zaobilaženje Task Scheduler-a**: Ako su interaktivne ljuske blokirane, ali je zakazivanje dozvoljeno, kreirajte zadatak koji pokreće `cmd.exe` (GUI `taskschd.msc` ili `schtasks.exe`).
- **Slabe liste dozvoljenih stavki**: Ako je izvršavanje dozvoljeno na osnovu **imena datoteke/ekstenzije**, preimenujte svoj payload u dozvoljeno ime. Ako je dozvoljeno na osnovu **direktorijuma**, kopirajte payload u dozvoljenu programsku fasciklu i pokrenite ga odatle.
- **Pronađite upisive lokacije za privremeno skladištenje**: Počnite od `%TEMP%` i nabrojte upisive fascikle pomoću alata Sysinternals AccessChk.

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **Sledeći korak**: Ako dobijete shell, pređite na kontrolnu listu za Windows LPE:
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>Preuzmite svoje binarne datoteke

Console: [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
Explorer: [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
Editor registra: [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>Pristupanje sistemu datoteka iz pregledača

| PUTANJA             | PUTANJA           | PUTANJA            | PUTANJA             |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | File:/C:/windows\\ | File:/C:\windows    |
| File:/C:\windows\\  | File:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| File://C:/windows\\ | File://C:\windows | File://C:\windows/ | File://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>Prečice

- Sticky Keys – Pritisnite SHIFT 5 puta
- Mouse Keys – SHIFT+ALT+NUMLOCK
- Visoki kontrast – SHIFT+ALT+PRINTSCN
- Toggle Keys – Držite NUMLOCK 5 sekundi
- Filter Keys – Držite desni SHIFT 12 sekundi
- WINDOWS+F1 – Windows pretraga
- WINDOWS+D – Prikaži radnu površinu
- WINDOWS+E – Pokreni Windows Explorer
- WINDOWS+R – Pokreni
- WINDOWS+U – Centar za olakšani pristup
- WINDOWS+F – Pretraga
- SHIFT+F10 – Kontekstni meni
- CTRL+SHIFT+ESC – Upravljač zadacima
- CTRL+ALT+DEL – Početni ekran u novijim verzijama Windowsa
- F1 – Pomoć F3 – Pretraga
- F6 – Adresna traka
- F11 – Uključi/isključi prikaz preko celog ekrana u programu Internet Explorer
- CTRL+H – Istorija u programu Internet Explorer
- CTRL+T – Internet Explorer – Nova kartica
- CTRL+N – Internet Explorer – Nova stranica
- CTRL+O – Otvori datoteku
- CTRL+S – Sačuvaj CTRL+N – Novi RDP / Citrix

### <span class="translation-source-anchor" id="swipes"></span>Prevlačenja

- Prevucite prstom sleva nadesno da biste videli sve otvorene prozore, čime se aplikacija KIOSK minimizira i omogućava direktan pristup celom OS-u;
- Prevucite prstom zdesna nalevo da biste otvorili Action Center, čime se aplikacija KIOSK minimizira i omogućava direktan pristup celom OS-u;
- Prevucite prstom od gornje ivice da bi se prikazala naslovna traka aplikacije otvorene u režimu celog ekrana;
- Prevucite prstom nagore od donje ivice da biste prikazali traku zadataka u aplikaciji preko celog ekrana.

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Trikovi za Internet Explorer

#### „Image Toolbar“

To je traka sa alatkama koja se pojavljuje u gornjem levom uglu slike kada kliknete na nju. Moći ćete da sačuvate, odštampate, pošaljete poštom i otvorite „My Pictures“ u Exploreru. Kiosk mora da koristi Internet Explorer.

#### <span class="translation-source-anchor" id="shell-protocol"></span>Shell protokol

Unesite ove URL-ove da biste dobili prikaz Explorera:

- `shell:Administrative Tools`
- `shell:DocumentsLibrary`
- `shell:Libraries`
- `shell:UserProfiles`
- `shell:Personal`
- `shell:SearchHomeFolder`
- `shell:NetworkPlacesFolder`
- `shell:SendTo`
- `shell:UserProfiles`
- `shell:Common Administrative Tools`
- `shell:MyComputerFolder`
- `shell:InternetFolder`
- `Shell:Profile`
- `Shell:ProgramFiles`
- `Shell:System`
- `Shell:ControlPanelFolder`
- `Shell:Windows`
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> Kontrolna tabla
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> Moj računar
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> Moja mrežna mesta
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>Prikažite ekstenzije datoteka

Pogledajte ovu stranicu za više informacija: [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>Trikovi za pregledače

Rezervne verzije iKat-a:

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

Napravite uobičajeni dijalog pomoću JavaScripta i pristupite istraživaču datoteka: `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
Izvor: https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>Pokreti i dugmad

- Prevucite nagore sa četiri (ili pet) prsta / Dvaput pritisnite dugme Home: Da biste prikazali prikaz za više zadataka i promenili aplikaciju
- Prevucite prstima u jednom ili drugom smeru sa četiri ili pet prstiju: Da biste prešli na sledeću/prethodnu aplikaciju
- Skupite prste na ekranu sa svih pet prstiju / Dodirnite dugme Home / Brzo prevucite jednim prstom nagore od dna ekrana: Da biste otvorili početni ekran
- Polako prevucite jednim prstom nagore od dna ekrana za 1–2 inča: Pojaviće se dock
- Prevucite jednim prstom nadole od vrha ekrana: Da biste videli obaveštenja
- Prevucite jednim prstom nadole iz gornjeg desnog ugla ekrana: Da biste videli kontrolni centar iPad Pro-a
- Prevucite jednim prstom sleva udesno za 1–2 inča: Da biste videli prikaz Today
- Brzo prevucite jednim prstom od sredine ekrana udesno ili ulevo: Da biste prešli na sledeću/prethodnu aplikaciju
- Pritisnite i držite dugme On/**Off**/Sleep u gornjem desnom uglu uređaja **iPad +** Prevucite klizač Slide to **power off** skroz udesno: Da biste isključili uređaj
- Pritisnite dugme On/**Off**/Sleep u gornjem desnom uglu uređaja **iPad i dugme Home na nekoliko sekundi**: Da biste prinudno potpuno isključili uređaj
- Brzo pritisnite dugme On/**Off**/Sleep u gornjem desnom uglu uređaja **iPad i dugme Home**: Da biste napravili snimak ekrana koji će se pojaviti u donjem levom uglu ekrana. Kratko pritisnite oba dugmeta istovremeno, jer će se, ako ih držite nekoliko sekundi, uređaj prinudno potpuno isključiti.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>Prečice

Potrebna vam je tastatura za iPad ili USB adapter za tastaturu. Ovde će biti prikazane samo prečice koje mogu da pomognu u izlasku iz aplikacije.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| Taster | Naziv        |
| --- | ------------ |
| ⌘   | Command      |
| ⌥   | Option (Alt) |
| ⇧   | Shift        |
| ↩   | Return       |
| ⇥   | Tab          |
| ^   | Control      |
| ←   | Strelica ulevo   |
| →   | Strelica udesno  |
| ↑   | Strelica nagore   |
| ↓   | Strelica nadole |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>Sistemske prečice

Ove prečice služe za podešavanje prikaza i zvuka, u zavisnosti od načina korišćenja iPada.

| Prečica | Radnja                                                                         |
| -------- | ------------------------------------------------------------------------------ |
| F1       | Zatamni ekran                                                                    |
| F2       | Osvetli ekran                                                                |
| F7       | Prethodna pesma                                                                  |
| F8       | Reprodukuj/pauziraj                                                                     |
| F9       | Preskoči pesmu                                                                      |
| F10      | Utišaj                                                                           |
| F11      | Smanji jačinu zvuka                                                                |
| F12      | Povećaj jačinu zvuka                                                                |
| ⌘ Space  | Prikaži listu dostupnih jezika; da biste izabrali neki, ponovo dodirnite razmaknicu. |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>Navigacija na iPadu

| Prečica                                           | Radnja                                                  |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | Idi na početni ekran                                              |
| ⌘⇧H (Command-Shift-H)                              | Idi na početni ekran                                              |
| ⌘ (Space)                                          | Otvori Spotlight                                          |
| ⌘⇥ (Command-Tab)                                   | Prikaži listu poslednjih deset korišćenih aplikacija                                 |
| ⌘\~                                                | Idi na prethodnu aplikaciju                                       |
| ⌘⇧3 (Command-Shift-3)                              | Snimak ekrana (pojavljuje se dole levo, gde možete da ga sačuvate ili izvršite neku radnju nad njim) |
| ⌘⇧4                                                | Napravi snimak ekrana i otvori ga u uređivaču                    |
| Pritisnite i držite ⌘                                   | Lista prečica dostupnih za aplikaciju                 |
| ⌘⌥D (Command-Option/Alt-D)                         | Prikazuje dock                                      |
| ^⌥H (Control-Option-H)                             | Dugme Home                                             |
| ^⌥H H (Control-Option-H-H)                         | Prikaži traku za više zadataka                                      |
| ^⌥I (Control-Option-i)                             | Birač stavki                                            |
| Escape                                             | Dugme za povratak                                             |
| → (strelica udesno)                                    | Sledeća stavka                                               |
| ← (strelica ulevo)                                     | Prethodna stavka                                           |
| ↑↓ (strelica nagore, strelica nadole)                          | Istovremeno dodirnite izabranu stavku                        |
| ⌥ ↓ (Option-strelica nadole)                            | Pomeranje nadole                                             |
| ⌥↑ (Option-strelica nagore)                               | Pomeranje nagore                                               |
| ⌥← ili ⌥→ (Option-strelica ulevo ili Option-strelica udesno) | Pomeranje ulevo ili udesno                                    |
| ^⌥S (Control-Option-S)                             | Uključi ili isključi govor funkcije VoiceOver                         |
| ⌘⇧⇥ (Command-Shift-Tab)                            | Pređi na prethodnu aplikaciju                              |
| ⌘⇥ (Command-Tab)                                   | Vrati se na prvobitnu aplikaciju                         |
| ←+→, zatim Option + ← ili Option+→                   | Kreći se kroz Dock                                   |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Prečice za Safari

| Prečica                | Radnja                                           |
| ----------------------- | ------------------------------------------------ |
| ⌘L (Command-L)          | Otvori lokaciju                                    |
| ⌘T                      | Otvori novu karticu                                   |
| ⌘W                      | Zatvori trenutnu karticu                            |
| ⌘R                      | Osveži trenutnu karticu                          |
| ⌘.                      | Zaustavi učitavanje trenutne kartice                     |
| ^⇥                      | Pređi na sledeću karticu                           |
| ^⇧⇥ (Control-Shift-Tab) | Pređi na prethodnu karticu                         |
| ⌘L                      | Izaberi polje za unos teksta/URL da biste ga izmenili     |
| ⌘⇧T (Command-Shift-T)   | Otvori poslednju zatvorenu karticu (može se koristiti više puta) |
| ⌘\[                     | Vrati se jednu stranicu unazad u istoriji pregledanja      |
| ⌘]                      | Idi jednu stranicu unapred u istoriji pregledanja   |
| ⌘⇧R                     | Aktiviraj režim Reader                             |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>Prečice za Mail

| Prečica                   | Radnja                       |
| -------------------------- | ---------------------------- |
| ⌘L                         | Otvori lokaciju                |
| ⌘T                         | Otvori novu karticu               |
| ⌘W                         | Zatvori trenutnu karticu        |
| ⌘R                         | Osveži trenutnu karticu      |
| ⌘.                         | Zaustavi učitavanje trenutne kartice |
| ⌘⌥F (Command-Option/Alt-F) | Pretraži svoje poštansko sanduče       |

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Izlazak iz Citrix-a i drugih ograničenih okruženja radne površine](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [Dajte mi pregledač, a ja ću vam dati shell](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [6 pokreta za iPad koje treba da znate](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [Vodič za iPad prečice](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [Najbolje prečice na tastaturi za iPad](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [Prečice na tastaturi za iPad](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com - Prikažite ekstenzije datoteka u programu Windows Explorer](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
