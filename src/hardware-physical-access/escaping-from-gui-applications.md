# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>Kukwepa KIOSK

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>Kagua kifaa halisi

| Kipengele   | Kitendo                                                            |
| ----------- | ------------------------------------------------------------------ |
| Kitufe cha kuwasha | Kuzima na kuwasha kifaa tena kunaweza kuonyesha skrini ya mwanzo |
| Kebo ya umeme | Angalia kama kifaa kinawasha upya umeme unapokatwa kwa muda mfupi |
| Milango ya USB | Unganisha kibodi halisi yenye mikato zaidi ya kibodi              |
| Ethernet    | Kuchanganua au kunusa mtandao kunaweza kuwezesha unyonyaji zaidi    |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>Kagua vitendo vinavyowezekana ndani ya programu ya GUI

**Visanduku vya Mazungumzo vya Kawaida** ni chaguo kama **kuhifadhi faili**, **kufungua faili**, kuchagua fonti, rangi... Vingi kati yavyo **vitatoa utendaji kamili wa Explorer**. Hii inamaanisha kwamba utaweza kufikia utendaji wa Explorer ikiwa unaweza kufikia chaguo hizi:

- Funga/Funga kama
- Fungua/Fungua kwa kutumia
- Chapisha
- Hamisha/Leta
- Tafuta
- Changanua

Unapaswa kuangalia kama unaweza:

- Kurekebisha au kuunda faili mpya
- Kuunda viungo vya ishara
- Kupata ufikiaji wa maeneo yaliyowekewa vikwazo
- Kuendesha programu nyingine

### <span class="translation-source-anchor" id="command-execution"></span>Utekelezaji wa Amri

Huenda **kwa kutumia chaguo la `Open with`** unaweza kufungua/kuendesha aina fulani ya ganda.

#### Windows

Kwa mfano _cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ tafuta jozi nyingine zinazoweza kutumika kutekeleza amri (na kufanya vitendo visivyotarajiwa) hapa: [https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ Zaidi hapa: [https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>Kukwepa vizuizi vya njia

- **Vigeu vya mazingira**: Kuna vigeu vingi vya mazingira vinavyoelekeza kwenye njia fulani
- **Itifaki nyingine**: _about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **Viungo vya ishara**
- **Mikato ya kibodi**: CTRL+N (fungua kipindi kipya), CTRL+R (Tekeleza Amri), CTRL+SHIFT+ESC (Kidhibiti cha Kazi), Windows+E (fungua explorer), CTRL-B, CTRL-I (Vipendwa), CTRL-H (Historia), CTRL-L, CTRL-O (Kidirisha cha Faili/Fungua), CTRL-P (Kidirisha cha Kuchapisha), CTRL-S (Hifadhi Kama)
  - Menyu ya Usimamizi Iliyofichwa: CTRL-ALT-F8, CTRL-ESC-F9
- **URI za Shell**: _shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **Njia za UNC**: Njia za kuunganisha kwenye folda zilizoshirikiwa. Unapaswa kujaribu kuunganisha kwenye C$ ya mashine ya ndani ("\\\127.0.0.1\c$\Windows\System32")
  - **Njia zaidi za UNC:**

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

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>Kukwepa vizuizi vya eneo-kazi lililozuiwa (Citrix/RDS/VDI)

- **Kugeuza uelekezaji kupitia visanduku vya mazungumzo**: Tumia visanduku vya mazungumzo vya *Fungua/Hifadhi/Chapisha-kwa-faili* kama Explorer-lite. Jaribu `*.*` / `*.exe` kwenye sehemu ya jina la faili, bofya folda kwa kitufe cha kulia ili kuchagua **Fungua kwenye dirisha jipya**, na utumie **Sifa → Fungua eneo la faili** ili kupanua uelekezaji.<sup>[[1]](#references)</sup>
- **Unda njia za utekelezaji kupitia visanduku vya mazungumzo**: Unda faili mpya na uipe jina jipya lenye kiendelezi `.CMD` au `.BAT`, au unda mkato unaoelekeza kwenye `%WINDIR%\System32` (au jozi maalum kama `%WINDIR%\System32\cmd.exe`).
- **Mikondo ya uzinduzi wa Shell**: Ikiwa unaweza kuelekeza hadi `cmd.exe`, jaribu **kuburuta na kudondosha** faili yoyote juu yake ili kuzindua kidokezo cha amri. Ikiwa Kidhibiti cha Kazi kinaweza kufikiwa (`CTRL+SHIFT+ESC`), tumia **Tekeleza kazi mpya**.
- **Kukwepa Task Scheduler**: Ikiwa maganda shirikishi yamezuiwa lakini kuratibu kunaruhusiwa, tengeneza kazi ya kuendesha `cmd.exe` (GUI `taskschd.msc` au `schtasks.exe`).
- **Orodha dhaifu za kuruhusu**: Ikiwa utekelezaji unaruhusiwa kwa **jina/kiendelezi cha faili**, badilisha jina la payload yako liwe jina linaloruhusiwa. Ikiwa unaruhusiwa kwa **saraka**, nakili payload kwenye folda ya programu iliyoruhusiwa na uiendeshe hapo.
- **Tafuta njia za kuweka faili zinazoweza kuandikika**: Anza na `%TEMP%` na orodhesha folda zinazoweza kuandikika kwa kutumia Sysinternals AccessChk.

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **Hatua inayofuata**: Ukipata shell, nenda kwenye orodha hakiki ya Windows LPE:
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>Pakua Faili Zako za Binary

Console: [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
Explorer: [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
Kihariri cha Registry: [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>Kufikia mfumo wa faili kutoka kwenye kivinjari

| NJIA                | NJIA              | NJIA               | NJIA                |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | File:/C:/windows\\ | File:/C:\windows    |
| File:/C:\windows\\  | File:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| File://C:/windows\\ | File://C:\windows | File://C:\windows/ | File://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>Njia za mkato

- Sticky Keys – Bonyeza SHIFT mara 5
- Mouse Keys – SHIFT+ALT+NUMLOCK
- High Contrast – SHIFT+ALT+PRINTSCN
- Toggle Keys – Shikilia NUMLOCK kwa sekunde 5
- Filter Keys – Shikilia SHIFT ya kulia kwa sekunde 12
- WINDOWS+F1 – Utafutaji wa Windows
- WINDOWS+D – Onyesha Eneo-kazi
- WINDOWS+E – Zindua Windows Explorer
- WINDOWS+R – Endesha
- WINDOWS+U – Kituo cha Urahisi wa Ufikiaji
- WINDOWS+F – Tafuta
- SHIFT+F10 – Menyu ya Muktadha
- CTRL+SHIFT+ESC – Kidhibiti cha Kazi
- CTRL+ALT+DEL – Skrini ya mwanzo kwenye matoleo mapya zaidi ya Windows
- F1 – Usaidizi F3 – Tafuta
- F6 – Upau wa Anwani
- F11 – Washa au zima skrini nzima ndani ya Internet Explorer
- CTRL+H – Historia ya Internet Explorer
- CTRL+T – Internet Explorer – Kichupo Kipya
- CTRL+N – Internet Explorer – Ukurasa Mpya
- CTRL+O – Fungua Faili
- CTRL+S – Hifadhi CTRL+N – RDP / Citrix Mpya

### <span class="translation-source-anchor" id="swipes"></span>Ishara za kutelezesha

- Telezesha kidole kutoka upande wa kushoto kwenda kulia ili kuona madirisha yote yaliyo wazi, na kupunguza ukubwa wa programu ya KIOSK ili kufikia mfumo mzima wa uendeshaji moja kwa moja;
- Telezesha kidole kutoka upande wa kulia kwenda kushoto ili kufungua Action Center, na kupunguza ukubwa wa programu ya KIOSK ili kufikia mfumo mzima wa uendeshaji moja kwa moja;
- Telezesha kidole kuingia kutoka ukingo wa juu ili kufanya upau wa kichwa uonekane kwa programu iliyofunguliwa katika hali ya skrini nzima;
- Telezesha kidole kwenda juu kutoka chini ili kuonyesha upau wa kazi ndani ya programu ya skrini nzima.

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Mbinu za Internet Explorer

#### <span class="translation-source-anchor" id="image-toolbar"></span>'Upau wa Zana wa Picha'

Ni upau wa zana unaoonekana upande wa juu kushoto wa picha inapoibofya. Utaweza kuhifadhi, kuchapisha, kutuma kwa barua pepe, na kufungua "My Pictures" katika Explorer. Kiosk lazima iwe inatumia Internet Explorer.

#### <span class="translation-source-anchor" id="shell-protocol"></span>Itifaki ya Shell

Andika URL hizi ili kupata mwonekano wa Explorer:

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
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> Paneli Dhibiti
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> Kompyuta Yangu
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> Maeneo Yangu ya Mtandao
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>Onyesha Viendelezi vya Faili

Angalia ukurasa huu kwa maelezo zaidi: [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>Mbinu za vivinjari

Matoleo ya akiba ya iKat:

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

Unda kidirisha cha kawaida kwa kutumia JavaScript na ufikie kichunguzi cha faili: `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
Chanzo: https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>Ishara na vitufe

- Telezesha vidole vinne (au vitano) kwenda juu / Gusa kitufe cha Home mara mbili: Kuangalia mwonekano wa kufanya kazi nyingi na kubadilisha programu
- Telezesha vidole vinne au vitano upande mmoja au mwingine: Kubadilisha kwenda programu inayofuata/iliyotangulia
- Bana skrini kwa vidole vitano / Gusa kitufe cha Home / Telezesha kidole kimoja kwenda juu kutoka chini ya skrini kwa mwendo wa haraka: Kufikia Home
- Telezesha kidole kimoja kutoka chini ya skrini umbali wa inchi 1-2 tu (polepole): Gati itaonekana
- Telezesha kidole kimoja kwenda chini kutoka juu ya skrini: Kuangalia arifa zako
- Telezesha kidole kimoja kwenda chini kutoka kona ya juu kulia ya skrini: Kuona kituo cha udhibiti cha iPad Pro
- Telezesha kidole kimoja kutoka upande wa kushoto wa skrini umbali wa inchi 1-2: Kuona mwonekano wa Today
- Telezesha kidole kimoja haraka kutoka katikati ya skrini kwenda kulia au kushoto: Kubadilisha kwenda programu inayofuata/iliyotangulia
- Bonyeza na ushikilie kitufe cha On/**Off**/Sleep kilicho kwenye kona ya juu kulia ya **iPad +** Sogeza kitelezi cha Slide to **power off** hadi mwisho wa kulia: Kuzima
- Bonyeza kitufe cha On/**Off**/Sleep kilicho kwenye kona ya juu kulia ya **iPad pamoja na kitufe cha Home kwa sekunde chache**: Kulazimisha kuzima kabisa
- Bonyeza kitufe cha On/**Off**/Sleep kilicho kwenye kona ya juu kulia ya **iPad pamoja na kitufe cha Home haraka**: Kupiga picha ya skrini itakayoonekana chini kushoto mwa skrini. Bonyeza vitufe vyote viwili kwa wakati mmoja kwa muda mfupi sana, kwa sababu ukivishikilia kwa sekunde chache, kifaa kitazimwa kabisa.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>Njia za mkato

Unapaswa kuwa na kibodi ya iPad au adapta ya kibodi ya USB. Njia za mkato zinazoweza kusaidia kutoka kwenye programu pekee ndizo zitakazoonyeshwa hapa.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| Kitufe | Jina          |
| --- | ------------ |
| ⌘   | Command      |
| ⌥   | Option (Alt) |
| ⇧   | Shift        |
| ↩   | Return       |
| ⇥   | Tab          |
| ^   | Control      |
| ←   | Mshale wa Kushoto |
| →   | Mshale wa Kulia |
| ↑   | Mshale wa Juu |
| ↓   | Mshale wa Chini |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>Njia za mkato za mfumo

Njia hizi za mkato ni za mipangilio ya mwonekano na sauti, kutegemea matumizi ya iPad.

| Njia ya mkato | Kitendo                                                                         |
| -------- | ------------------------------------------------------------------------------ |
| F1       | Punguza mwangaza wa skrini                                                                    |
| F2       | Ongeza mwangaza wa skrini                                                                |
| F7       | Rudi wimbo mmoja nyuma                                                                  |
| F8       | Cheza/sitisha                                                                     |
| F9       | Ruka wimbo                                                                      |
| F10      | Zima sauti                                                                           |
| F11      | Punguza sauti                                                                |
| F12      | Ongeza sauti                                                                |
| ⌘ Space  | Onyesha orodha ya lugha zinazopatikana; ili kuchagua moja, gusa upau wa nafasi tena. |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>Urambazaji wa iPad

| Njia ya mkato                                           | Kitendo                                                  |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | Nenda Home                                              |
| ⌘⇧H (Command-Shift-H)                              | Nenda Home                                              |
| ⌘ (Space)                                          | Fungua Spotlight                                          |
| ⌘⇥ (Command-Tab)                                   | Orodhesha programu kumi zilizotumiwa hivi karibuni                                 |
| ⌘\~                                                | Nenda kwenye programu iliyotumika mwisho                                       |
| ⌘⇧3 (Command-Shift-3)                              | Picha ya skrini (huonekana chini kushoto ili kuihifadhi au kuifanyia jambo) |
| ⌘⇧4                                                | Piga picha ya skrini na uifungue kwenye kihariri                    |
| Bonyeza na ushikilie ⌘                                   | Orodha ya njia za mkato zinazopatikana za programu                 |
| ⌘⌥D (Command-Option/Alt-D)                         | Huonyesha gati                                      |
| ^⌥H (Control-Option-H)                             | Kitufe cha Home                                             |
| ^⌥H H (Control-Option-H-H)                         | Onyesha upau wa kufanya kazi nyingi                                      |
| ^⌥I (Control-Option-i)                             | Kichagua kipengee                                            |
| Escape                                             | Kitufe cha kurudi nyuma                                             |
| → (Right arrow)                                    | Kipengee kinachofuata                                               |
| ← (Left arrow)                                     | Kipengee kilichotangulia                                           |
| ↑↓ (Up arrow, Down arrow)                          | Gusa kipengee kilichochaguliwa kwa wakati mmoja                        |
| ⌥ ↓ (Option-Down arrow)                            | Sogeza chini                                             |
| ⌥↑ (Option-Up arrow)                               | Sogeza juu                                               |
| ⌥← or ⌥→ (Option-Left arrow or Option-Right arrow) | Sogeza kushoto au kulia                                    |
| ^⌥S (Control-Option-S)                             | Washa au zima usemi wa VoiceOver                         |
| ⌘⇧⇥ (Command-Shift-Tab)                            | Badilisha kwenda programu iliyotangulia                              |
| ⌘⇥ (Command-Tab)                                   | Rudi kwenye programu ya awali                         |
| ←+→, then Option + ← or Option+→                   | Abiri kwenye Gati                                   |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Njia za mkato za Safari

| Njia ya mkato                | Kitendo                                           |
| ----------------------- | ------------------------------------------------ |
| ⌘L (Command-L)          | Fungua Mahali                                    |
| ⌘T                      | Fungua kichupo kipya                                   |
| ⌘W                      | Funga kichupo cha sasa                            |
| ⌘R                      | Onyesha upya kichupo cha sasa                          |
| ⌘.                      | Simamisha kupakia kichupo cha sasa                     |
| ^⇥                      | Badilisha kwenda kichupo kinachofuata                           |
| ^⇧⇥ (Control-Shift-Tab) | Nenda kwenye kichupo kilichotangulia                         |
| ⌘L                      | Chagua uga wa maandishi/URL ili kuuhariri     |
| ⌘⇧T (Command-Shift-T)   | Fungua kichupo kilichofungwa hivi karibuni (inaweza kutumiwa mara kadhaa) |
| ⌘\[                     | Rudi nyuma ukurasa mmoja katika historia ya kuvinjari      |
| ⌘]                      | Nenda mbele ukurasa mmoja katika historia ya kuvinjari   |
| ⌘⇧R                     | Washa Hali ya Kusoma                             |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>Njia za mkato za Barua

| Njia ya mkato                   | Kitendo                       |
| -------------------------- | ---------------------------- |
| ⌘L                         | Fungua Mahali                |
| ⌘T                         | Fungua kichupo kipya               |
| ⌘W                         | Funga kichupo cha sasa        |
| ⌘R                         | Onyesha upya kichupo cha sasa      |
| ⌘.                         | Simamisha kupakia kichupo cha sasa |
| ⌘⌥F (Command-Option/Alt-F) | Tafuta kwenye kisanduku chako cha barua       |

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kutoka kwenye Citrix na Mazingira Mengine ya Eneo-kazi Yenye Vizuizi](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [Nipe kivinjari, nami nitakupa shell](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [Ishara 6 za iPad pekee unazohitaji kujua](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [Mwongozo wa njia za mkato za iPad](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [Njia bora za mkato za kibodi ya iPad](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [Njia za mkato za kibodi ya iPad](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com - Onyesha Viendelezi vya Faili katika Windows Explorer](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
