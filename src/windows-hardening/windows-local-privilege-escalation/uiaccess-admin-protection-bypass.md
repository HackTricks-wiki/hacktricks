# <span class="translation-source-anchor" id="admin-protection-omseilings-via-uiaccess"></span><span class="translation-source-anchor" id="admin-protection-bypasses-via-uiaccess"></span>Omseilings van Admin-beskerming via UIAccess

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Oorsig
- Windows AppInfo stel die interne `RAiLaunchAdminProcess`-pad bloot wat gebruik word om UIAccess-toepassings vir toeganklikheid te begin. UIAccess laat sekere interaksie oor User Interface Privilege Isolation (UIPI)-grense toe; dit is nie ’n algemene omseiling van elke proses-sekuriteitsgrens nie.<sup>[[1]](#references)[[3]](#references)</sup>
- Om UIAccess direk te aktiveer, vereis `NtSetInformationToken(TokenUIAccess)` met **SeTcbPrivilege**, daarom maak oproepers met lae voorregte op die diens staat. Die diens voer drie kontroles op die teikenbinêre lêer uit voordat UIAccess ingestel word:
  - Ingebedde manifest bevat `uiAccess="true"`.
  - Onderteken deur enige sertifikaat wat deur die Local Machine-wortelstoor vertrou word (geen EKU-/Microsoft-vereiste nie).
  - Geleë in ’n pad op die stelselskyf wat slegs vir administrateurs toeganklik is (bv. `C:\Windows`, `C:\Windows\System32`, `C:\Program Files`), met uitsluiting van spesifieke skryfbare subpaaie.
- `RAiLaunchAdminProcess` vertoon geen toestemmingsversoek vir UIAccess-beginsessies nie (anders sou toeganklikheidnutsmiddels nie die versoek kon beheer nie).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="token-shaping-en-integrity-levels"></span><span class="translation-source-anchor" id="token-shaping-and-integrity-levels"></span>Tokenvorming en integriteitsvlakke
- As die kontroles slaag, **kopieer** AppInfo die oproeper se token, aktiveer UIAccess en verhoog die Integriteitsvlak (IL):
  - Beperkte administrateurgebruiker (gebruiker is deel van Administrators, maar loop met ’n gefiltreerde token) ➜ **Hoë IL**.
  - Nie-administrateurgebruiker ➜ IL verhoog met **+16 vlakke** tot ’n maksimum van **Hoog** (Stelsel-IL word nooit toegeken nie).
  - As die oproeper se token reeds UIAccess het, bly IL onveranderd.
- “Ratchet”-truuk: ’n UIAccess-proses kan UIAccess op sigself deaktiveer, herbegin via `RAiLaunchAdminProcess` en nog ’n +16 IL-verhoging kry. Medium➜Hoog verg 255 herbeginings (opvallend, maar dit werk).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="waarom-uiaccess-n-admin-protection-ontsnapping-moontlik-maak"></span><span class="translation-source-anchor" id="why-uiaccess-enables-an-admin-protection-escape"></span>Waarom UIAccess ’n ontsnapping uit Admin-beskerming moontlik maak
- UIAccess laat ’n proses met ’n laer IL toe om vensterboodskappe na vensters met ’n hoër IL te stuur (deur UIPI-filters te omseil). Op **dieselfde IL** laat klassieke UI-primitiewe soos `SetWindowsHookEx` **wel kode-inspuiting/DLL-laaiing toe** in enige proses wat ’n venster besit (insluitend **slegs-boodskap-vensters** wat deur COM gebruik word).
- Admin-beskerming begin die UIAccess-proses onder die **beperkte gebruiker se identiteit**, maar met **Hoë IL**, en dit gebeur stilweg. Sodra willekeurige kode binne daardie UIAccess-proses met Hoë IL loop, kan die aanvaller in ander prosesse met Hoë IL op die werkskerm inspuit (selfs dié wat aan ander gebruikers behoort), wat die beoogde skeiding verbreek.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hwnd-to-process-handle-primitive-getprocesshandlefromhwnd--ntusergetwindowprocesshandle"></span>Primitief vir die verkryging van ’n proses-hanteerder vanaf HWND (`GetProcessHandleFromHwnd` / `NtUserGetWindowProcessHandle`)
- Op Windows 10 1803+ is die API na Win32k (`NtUserGetWindowProcessHandle`) verskuif en kan dit ’n proses-hanteerder open met ’n `DesiredAccess` wat deur die oproeper verskaf word. Die kernpad gebruik `ObOpenObjectByPointer(..., KernelMode, ...)`, wat normale gebruikermodus-toegangsbeheer omseil.<sup>[[2]](#references)</sup>
- Voorvereistes in die praktyk: die teikenvenster moet op dieselfde werkskerm wees, en UIPI-kontroles moet slaag. Histories kon ’n oproeper met UIAccess ’n UIPI-mislukking omseil en steeds ’n kernmodus-hanteerder kry (reggestel as CVE-2023-41772).
- Historiese impak: ’n vensterhanteerder het ’n **vermoë** geword om toegang tot ’n proses te verkry, soos `PROCESS_DUP_HANDLE`, `PROCESS_VM_READ`, `PROCESS_VM_WRITE` of `PROCESS_VM_OPERATION`, wat die oproeper normaalweg nie kon verkry nie. Voor die gedokumenteerde regstellings kon dit sandbox- en beskermde-prosesgrense oorsteek wanneer ’n teiken ’n venster blootgestel het, insluitend ’n slegs-boodskap-venster.<sup>[[2]](#references)</sup>
- Praktiese misbruikvloei: tel HWND’s op of vind hulle (bv. `EnumWindows`/`FindWindowEx`), bepaal die eienaars-PID (`GetWindowThreadProcessId`), roep `GetProcessHandleFromHwnd` aan, en gebruik dan die teruggekeerde hanteerder vir geheuelees/-skryf of primitiewe vir kodekaping.
- Gedrag ná die regstelling: UIAccess verleen nie meer kernmodus-openings wanneer UIPI misluk nie, en toegelate toegangsregte is beperk tot die verouderde stel hakies; Windows 11 24H2 voeg prosesbeskermingskontroles en veiliger paaie met kenmerkvlae by. Deur UIPI stelselwyd te deaktiveer (`EnforceUIPI=0`), word hierdie beskermings verswak.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="swakhede-in-secure-directory-validation-appinfo-aichecksecureapplicationdirectory"></span><span class="translation-source-anchor" id="secure-directory-validation-weaknesses-appinfo-aichecksecureapplicationdirectory"></span>Swakhede in die validering van veilige gidse (AppInfo `AiCheckSecureApplicationDirectory`)
AppInfo bepaal die finale pad van die verskafde pad via `GetFinalPathNameByHandle` en pas dan **string-gebaseerde toelaat-/weierkontroles** teen hardgekodeerde wortels/uitsluitings toe. Verskeie klasse omseilings spruit uit hierdie simplistiese validering:
- **Benoemde strome van gidse**: Uitgeslote skryfbare gidse (bv. `C:\Windows\tracing`) kan omseil word met ’n benoemde stroom op die gids self, bv. `C:\Windows\tracing:file.exe`. Die stringkontroles sien `C:\Windows\` en mis die uitgeslote subpad.
- **Skryfbare lêer/gids binne ’n toegelate wortel**: `CreateProcessAsUser` **vereis nie ’n `.exe`-uitbreiding nie**. Deur enige skryfbare lêer onder ’n toegelate wortel met ’n uitvoerbare loonvrag te vervang, werk; of deur ’n ondertekende EXE met `uiAccess="true"` na enige skryfbare subgids te kopieer (bv. oorblyfsels van opdaterings soos `Tasks_Migrated`, wanneer dit teenwoordig is), kan dit die kontrole van die veilige pad slaag.
- **MSIX na `C:\Program Files\WindowsApps` (reggestel)**: Nie-administrateurs kon ondertekende MSIX-pakkette installeer wat in `WindowsApps` beland het, ’n pad wat nie uitgesluit was nie. Deur ’n UIAccess-binêre lêer in die MSIX te verpak en dit dan via `RAiLaunchAdminProcess` te begin, het ’n **UIAccess-proses met Hoë IL sonder ’n toestemmingsversoek** opgelewer. Microsoft het dit versag deur hierdie pad uit te sluit; die beperkte MSIX-vermoë `uiAccess` vereis self reeds ’n administrateurinstallasie.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="aanvalswerkvloei-high-il-sonder-n-prompt"></span><span class="translation-source-anchor" id="attack-workflow-high-il-without-a-prompt"></span>Aanvalswerksvloei (Hoë IL sonder ’n toestemmingsversoek)
1. Verkry/bou ’n **ondertekende UIAccess-binêre lêer** (manifest `uiAccess="true"`). Vir ’n realistiese assessering, toets met vertrouensmateriaal en paaie wat uitdruklik vir die laboratorium goedgekeur is; moenie ’n aanvallersertifikaat by ’n produksiemasjien se Local Machine-wortelstoor voeg nie.
2. Plaas dit waar AppInfo se toelaatlys dit aanvaar (of misbruik ’n randgeval in padvalidering/skryfbare artefak soos hierbo).
3. Roep `RAiLaunchAdminProcess` aan om dit **stilweg** met UIAccess + verhoogde IL te begin.
4. Vanuit daardie vastrapplek met Hoë IL, teiken ’n ander proses met Hoë IL op die werkskerm deur **vensterhakies/DLL-inspuiting** of ander primitiewe wat op dieselfde IL werk, om die administrateurkonteks volledig te kompromitteer.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="enumerating-candidate-writable-paths"></span>Opsomming van kandidaat-skryfbare paaie
Voer die PowerShell-helper uit om skryfbare/oor­skryfbare voorwerpe binne oënskynlik veilige wortels vanuit die perspektief van ’n gekose token te ontdek:<sup>[[1]](#references)</sup>

```powershell
$paths = "C:\\Windows","C:\\Program Files","C:\\Program Files (x86)"
Get-AccessibleFile -Win32Path $paths -Access Execute,WriteData `
  -DirectoryAccess AddFile -Recurse -ProcessId <PID>
```

- Voer as Administrator uit vir wyer sigbaarheid; stel `-ProcessId` op ’n laevoorregte proses om daardie token se toegang na te boots.
- Filter handmatig om bekende verbode subgidse uit te sluit voordat kandidate met `RAiLaunchAdminProcess` gebruik word.

## <span class="translation-source-anchor" id="related"></span>Verwant

Secure Desktop accessibility registry propagation LPE (RegPwn):

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Om Administrator Protection te omseil deur UI Access te misbruik](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [’n Diepgaande ondersoek na GetProcessHandleFromHwnd (GPHFH)](https://projectzero.google/2026/02/gphfh-deep-dive.html)
- [3] [Microsoft Learn — UIAccess-toepassings](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works#uiaccess-applications)

{{#include ../../banners/hacktricks-training.md}}
