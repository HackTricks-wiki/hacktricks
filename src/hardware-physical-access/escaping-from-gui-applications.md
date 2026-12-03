# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>Ontsnapping uit KIOSKs

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>Kontroleer die fisiese toestel

| Komponent    | Aksie                                                             |
| ------------ | ------------------------------------------------------------------ |
| Aan/uit-knoppie | As jy die toestel af- en weer aanskakel, kan die beginskerm verskyn |
| Kragkabel  | Kyk of die toestel herlaai wanneer die krag kortliks afgesny word |
| USB-poorte    | Koppel ’n fisiese sleutelbord met meer kortpaaie                      |
| Ethernet     | Netwerkskandering of -snuffeling kan verdere uitbuiting moontlik maak           |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>Kyk na moontlike aksies binne die GUI-toepassing

**Algemene dialoogvensters** is dié opsies om **’n lêer te stoor**, **’n lêer oop te maak**, ’n lettertipe of kleur te kies... Die meeste daarvan **bied volledige Explorer-funksionaliteit**. Dit beteken dat jy toegang tot Explorer-funksionaliteit sal kan kry as jy toegang tot hierdie opsies kan verkry:

- Sluit/Sluit as
- Maak oop/Maak oop met
- Druk
- Voer uit/Voer in
- Soek
- Skandeer

Jy moet kyk of jy die volgende kan doen:

- Lêers wysig of nuwe lêers skep
- Simboliese skakels skep
- Toegang tot beperkte areas verkry
- Ander programme uitvoer

### <span class="translation-source-anchor" id="command-execution"></span>Opdraguitvoering

Miskien kan jy **met ’n `Open with`-opsie** ’n soort dop oopmaak/uitvoer.

#### Windows

Byvoorbeeld _cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ vind meer binaries wat gebruik kan word om opdragte uit te voer (en onverwagte aksies uit te voer) hier: [https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ Meer hier: [https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>Omseiling van padbeperkings

- **Omgewingsveranderlikes**: Daar is baie omgewingsveranderlikes wat na ’n pad wys
- **Ander protokolle**: _about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **Simboliese skakels**
- **Kortpaaie**: CTRL+N (maak ’n nuwe sessie oop), CTRL+R (Voer opdragte uit), CTRL+SHIFT+ESC (Taakbestuurder), Windows+E (maak Explorer oop), CTRL-B, CTRL-I (Gunstelinge), CTRL-H (Geskiedenis), CTRL-L, CTRL-O (Lêer/Maak oop-dialoog), CTRL-P (Druk-dialoog), CTRL-S (Stoor as)
  - Versteekte administrasiemenu: CTRL-ALT-F8, CTRL-ESC-F9
- **Shell-URI’s**: _shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **UNC-paaie**: Paaie om aan gedeelde vouers te koppel. Jy moet probeer om aan die plaaslike masjien se C$ te koppel ("\\\127.0.0.1\c$\Windows\System32")
  - **Meer UNC-paaie:**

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

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>Ontsnappings uit beperkte werkskerms (Citrix/RDS/VDI)

- **Draai via dialoogvensters**: Gebruik *Maak oop/Stoor/Druk na lêer*-dialoogvensters as ’n liggewig Explorer. Probeer `*.*` / `*.exe` in die lêernaamveld, regskliek op vouers vir **Maak in nuwe venster oop**, en gebruik **Eienskappe → Maak lêerligging oop** om die navigasie uit te brei.<sup>[[1]](#references)</sup>
- **Skep uitvoerpaaie vanuit dialoogvensters**: Skep ’n nuwe lêer en hernoem dit na `.CMD` of `.BAT`, of skep ’n kortpad wat na `%WINDIR%\System32` wys (of na ’n spesifieke binary soos `%WINDIR%\System32\cmd.exe`).
- **Doppielaai-draaie**: As jy na `cmd.exe` kan blaai, probeer om enige lêer daarop te **sleep en los** om ’n opdragprompt te begin. As Taakbestuurder bereikbaar is (`CTRL+SHIFT+ESC`), gebruik **Voer nuwe taak uit**.
- **Omseiling van Taakskeduleerder**: As interaktiewe doppe geblokkeer word, maar skedulering toegelaat word, skep ’n taak om `cmd.exe` uit te voer (GUI `taskschd.msc` of `schtasks.exe`).
- **Swak toegangslyste**: As uitvoering volgens **lêernaam/lêeruitbreiding** toegelaat word, hernoem jou loonvrag na ’n toegelate naam. As dit volgens **gids** toegelaat word, kopieer die loonvrag na ’n toegelate programgids en voer dit daar uit.
- **Vind skryfbare tydelike paaie**: Begin met `%TEMP%` en lys skryfbare vouers met Sysinternals AccessChk.

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **Volgende stap**: As jy ’n shell kry, skakel oor na die Windows LPE-kontrolelys:
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>Laai jou binaries af

Konsole: [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
Verkenner: [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
Registerredigeerder: [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>Toegang tot die lêerstelsel vanaf die blaaier

| PATH                | PATH              | PATH               | PATH                |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | File:/C:/windows\\ | File:/C:\windows    |
| File:/C:\windows\\  | File:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| File://C:/windows\\ | File://C:\windows | File://C:\windows/ | File://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>Kortpaaie

- Kleefsleutels – Druk SHIFT 5 keer
- Muissleutels – SHIFT+ALT+NUMLOCK
- Hoë kontras – SHIFT+ALT+PRINTSCN
- Wisselsleutels – Hou NUMLOCK vir 5 sekondes in
- Filtersleutels – Hou die regter SHIFT vir 12 sekondes in
- WINDOWS+F1 – Windows-soektog
- WINDOWS+D – Wys die werkskerm
- WINDOWS+E – Begin Windows Verkenner
- WINDOWS+R – Uitvoer
- WINDOWS+U – Gemaklikheidsentrum
- WINDOWS+F – Soek
- SHIFT+F10 – Kontekskieslys
- CTRL+SHIFT+ESC – Taakbestuurder
- CTRL+ALT+DEL – Spatskerm in nuwer Windows-weergawes
- F1 – Hulp F3 – Soek
- F6 – Adresbalk
- F11 – Wissel volskerm binne Internet Explorer
- CTRL+H – Internet Explorer-geskiedenis
- CTRL+T – Internet Explorer – Nuwe oortjie
- CTRL+N – Internet Explorer – Nuwe bladsy
- CTRL+O – Maak lêer oop
- CTRL+S – Stoor CTRL+N – Nuwe RDP / Citrix

### <span class="translation-source-anchor" id="swipes"></span>Veeggebare

- Veeg van links na regs om alle oop Windows te sien, die KIOSK-toepassing te minimaliseer en direk toegang tot die hele bedryfstelsel te verkry;
- Veeg van regs na links om Action Center oop te maak, die KIOSK-toepassing te minimaliseer en direk toegang tot die hele bedryfstelsel te verkry;
- Veeg van die boonste rand af in om die titelbalk sigbaar te maak vir ’n toepassing wat in volskermmodus oopgemaak is;
- Veeg van onder af op om die taakbalk in ’n volskermtoepassing te wys.

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Internet Explorer-truuks

#### <span class="translation-source-anchor" id="image-toolbar"></span>'Beeldnutsbalk'

Dit is ’n nutsbalk wat links bo op ’n beeld verskyn wanneer daarop geklik word. Jy sal Stoor, Druk, Mailto en Maak "My Pictures" in Verkenner oop kan gebruik. Die Kiosk moet Internet Explorer gebruik.

#### <span class="translation-source-anchor" id="shell-protocol"></span>Shell-protokol

Tik hierdie URL’s om ’n Verkenner-aansig te kry:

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
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> Beheerpaneel
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> My rekenaar
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> My netwerkliggings
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>Wys lêeruitbreidings

Kyk na hierdie bladsy vir meer inligting: [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>Blaaiertruuks

Rugsteunkopieë van iKat-weergawes:

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

Skep ’n algemene dialoog met JavaScript en kry toegang tot lêerverkenner: `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
Bron: https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>Gebare en knoppies

- Veeg op met vier (of vyf) vingers / Dubbeltik die Tuis-knoppie: Om die multitasking-aansig te sien en van toepassing te verander
- Veeg in enige rigting met vier of vyf vingers: Om na die volgende/vorige toepassing te verander
- Knyp die skerm met vyf vingers / Raak die Tuis-knoppie / Veeg met 1 vinger vinnig van die onderkant van die skerm af op: Om toegang tot Tuis te kry
- Veeg met een vinger net 1-2 duim van die onderkant van die skerm af op (stadig): Die dok sal verskyn
- Veeg met 1 vinger van die bokant van die skerm af af: Om jou kennisgewings te sien
- Veeg met 1 vinger van die regter boonste hoek van die skerm af af: Om die beheersentrum van die iPad Pro te sien
- Veeg met 1 vinger 1-2 duim van die linkerkant van die skerm af: Om Vandag-aansig te sien
- Veeg vinnig met 1 vinger van die middel van die skerm na regs of links: Om na die volgende/vorige toepassing te verander
- Hou die Aan/**Af**/Slaap-knoppie in die regter boonste hoek van die **iPad** in + Beweeg die Skuif om **af te skakel**-skuifknoppie heeltemal na regs: Om af te skakel
- Druk die Aan/**Af**/Slaap-knoppie in die regter boonste hoek van die **iPad en die Tuis-knoppie vir ’n paar sekondes**: Om ’n harde afskakeling af te dwing
- Druk die Aan/**Af**/Slaap-knoppie in die regter boonste hoek van die **iPad en die Tuis-knoppie vinnig**: Om ’n skermskoot te neem wat links onder op die skerm sal verskyn. Druk albei knoppies terselfdertyd baie kortliks; as jy hulle ’n paar sekondes inhou, sal ’n harde afskakeling plaasvind.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>Kortpaaie

Jy moet ’n iPad-sleutelbord of ’n USB-sleutelbordadapter hê. Slegs kortpaaie wat kan help om uit die toepassing te ontsnap, word hier gewys.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| Sleutel | Naam         |
| --- | ------------ |
| ⌘   | Command      |
| ⌥   | Option (Alt) |
| ⇧   | Shift        |
| ↩   | Return       |
| ⇥   | Tab          |
| ^   | Control      |
| ←   | Linkerpyl    |
| →   | Regspyltjie  |
| ↑   | Op-pyltjie   |
| ↓   | Af-pyltjie   |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>Stelselkortpaaie

Hierdie kortpaaie is vir die visuele instellings en klankinstellings, afhangend van hoe die iPad gebruik word.

| Kortpad | Aksie                                                                         |
| -------- | ------------------------------------------------------------------------------ |
| F1       | Verduister skerm                                                               |
| F2       | Maak skerm helderder                                                           |
| F7       | Gaan een liedjie terug                                                         |
| F8       | Speel/pouse                                                                     |
| F9       | Slaan liedjie oor                                                              |
| F10      | Demp                                                                           |
| F11      | Verlaag volume                                                                 |
| F12      | Verhoog volume                                                                 |
| ⌘ Space  | Wys ’n lys van beskikbare tale; tik weer op die spasiebalk om een te kies. |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>iPad-navigasie

| Kortpad                                           | Aksie                                                  |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | Gaan na Tuis                                            |
| ⌘⇧H (Command-Shift-H)                              | Gaan na Tuis                                            |
| ⌘ (Space)                                          | Maak Spotlight oop                                      |
| ⌘⇥ (Command-Tab)                                   | Lys die tien programme wat laaste gebruik is            |
| ⌘\~                                                | Gaan na die laaste toepassing                           |
| ⌘⇧3 (Command-Shift-3)                              | Skermskoot (verskyn links onder om dit te stoor of iets daarmee te doen) |
| ⌘⇧4                                                | Neem ’n skermskoot en maak dit in die redigeerder oop   |
| Hou ⌘ in                                           | Lys van kortpaaie wat vir die toepassing beskikbaar is |
| ⌘⌥D (Command-Option/Alt-D)                         | Bring die dok te voorskyn                               |
| ^⌥H (Control-Option-H)                             | Tuis-knoppie                                            |
| ^⌥H H (Control-Option-H-H)                         | Wys multitaskingbalk                                    |
| ^⌥I (Control-Option-i)                             | Itemkieser                                              |
| Escape                                             | Terug-knoppie                                           |
| → (Regspyltjie)                                    | Volgende item                                           |
| ← (Linkerpyl)                                      | Vorige item                                             |
| ↑↓ (Op-pyltjie, af-pyltjie)                        | Tik gelyktydig op die geselekteerde item                |
| ⌥ ↓ (Option-Down arrow)                            | Rollees af                                             |
| ⌥↑ (Option-Up arrow)                               | Rollees op                                             |
| ⌥← or ⌥→ (Option-Left arrow or Option-Right arrow) | Rollees links of regs                                   |
| ^⌥S (Control-Option-S)                             | Skakel VoiceOver-spraak aan of af                       |
| ⌘⇧⇥ (Command-Shift-Tab)                            | Skakel na die vorige toepassing                         |
| ⌘⇥ (Command-Tab)                                   | Skakel terug na die oorspronklike toepassing            |
| ←+→, then Option + ← or Option+→                   | Navigeer deur die dok                                   |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Safari-kortpaaie

| Kortpad                | Aksie                                           |
| ----------------------- | ------------------------------------------------ |
| ⌘L (Command-L)          | Maak ligging oop                                 |
| ⌘T                      | Maak ’n nuwe oortjie oop                         |
| ⌘W                      | Maak die huidige oortjie toe                     |
| ⌘R                      | Verfris die huidige oortjie                      |
| ⌘.                      | Stop die laai van die huidige oortjie            |
| ^⇥                      | Skakel na die volgende oortjie                   |
| ^⇧⇥ (Control-Shift-Tab) | Gaan na die vorige oortjie                       |
| ⌘L                      | Kies die teksinvoer-/URL-veld om dit te wysig    |
| ⌘⇧T (Command-Shift-T)   | Maak die laaste geslote oortjie oop (kan verskeie kere gebruik word) |
| ⌘\[                     | Gaan een bladsy terug in jou blaaigeskiedenis    |
| ⌘]                      | Gaan een bladsy vorentoe in jou blaaigeskiedenis |
| ⌘⇧R                     | Aktiveer Leesermodus                             |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>Mail-kortpaaie

| Kortpad                   | Aksie                       |
| -------------------------- | ---------------------------- |
| ⌘L                         | Maak ligging oop             |
| ⌘T                         | Maak ’n nuwe oortjie oop      |
| ⌘W                         | Maak die huidige oortjie toe  |
| ⌘R                         | Verfris die huidige oortjie   |
| ⌘.                         | Stop die laai van die huidige oortjie |
| ⌘⌥F (Command-Option/Alt-F) | Soek in jou posbus            |

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Breek uit Citrix en ander beperkte werkskermomgewings](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [Gee my ’n blaaier, ek gee jou ’n shell](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [6 iPad-gebare wat jy moet ken](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [iPad-kortpadgids](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [Beste iPad-sleutelbordkortpaaie](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [iPad-sleutelbordkortpaaie](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com - Wys lêeruitbreidings in Windows Verkenner](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
