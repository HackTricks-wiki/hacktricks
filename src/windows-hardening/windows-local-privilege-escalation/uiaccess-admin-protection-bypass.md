# <span class="translation-source-anchor" id="admin-protection-bypasses-via-uiaccess"></span>Kukwepa Ulinzi wa Msimamizi kupitia UIAccess

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Muhtasari
- AppInfo ya Windows hufichua njia ya ndani ya `RAiLaunchAdminProcess` inayotumika kuanzisha programu za UIAccess kwa ajili ya ufikivu. UIAccess huruhusu mwingiliano uliochaguliwa kuvuka mipaka ya User Interface Privilege Isolation (UIPI); si njia ya jumla ya kukwepa kila mpaka wa usalama wa mchakato.<sup>[[1]](#references)[[3]](#references)</sup>
- Kuwasha UIAccess moja kwa moja kunahitaji `NtSetInformationToken(TokenUIAccess)` pamoja na **SeTcbPrivilege**, hivyo wapigaji walio na haki ndogo hutegemea huduma hiyo. Huduma hukagua faili lengwa mara tatu kabla ya kuweka UIAccess:
  - Manifesti iliyopachikwa ina `uiAccess="true"`.
  - Imesainiwa na cheti chochote kinachoaminika katika hifadhi ya mizizi ya Kompyuta ya Ndani (hakuna sharti la EKU/Microsoft).
  - Iko katika njia ya hifadhi ya mfumo inayoweza kuandikwa na wasimamizi pekee (kwa mfano, `C:\Windows`, `C:\Windows\System32`, `C:\Program Files`, bila kujumuisha njia ndogo maalum zinazoweza kuandikwa).
- `RAiLaunchAdminProcess` haionyeshi kidokezo cha idhini kwa uanzishaji wa UIAccess (vinginevyo zana za ufikivu zisingeweza kuendesha kidokezo hicho).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="token-shaping-and-integrity-levels"></span>Uundaji wa tokeni na viwango vya uadilifu
- Ukaguzi ukifaulu, AppInfo **hunakili tokeni ya mpigaji**, huwasha UIAccess na kuinua Kiwango cha Uadilifu (IL):
  - Mtumiaji msimamizi mwenye haki chache (mtumiaji yuko katika Administrators lakini anaendesha kwa kichujio) ➜ **IL ya Juu**.
  - Mtumiaji asiye msimamizi ➜ IL huongezwa kwa **viwango +16** hadi kikomo cha **Juu** (IL ya Mfumo haikabidhiwi kamwe).
  - Ikiwa tokeni ya mpigaji tayari ina UIAccess, IL hubaki bila kubadilika.
- Mbinu ya “ratchet”: mchakato wa UIAccess unaweza kuzima UIAccess yenyewe, kuanzisha upya kupitia `RAiLaunchAdminProcess`, na kupata ongezeko lingine la IL la +16. Kutoka Kati➜Juu kunahitaji uanzishaji upya mara 255 (kunavuta hisia, lakini hufanya kazi).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-uiaccess-enables-an-admin-protection-escape"></span>Kwa nini UIAccess huwezesha kukwepa Ulinzi wa Msimamizi
- UIAccess huruhusu mchakato wenye IL ya chini kutuma ujumbe wa dirisha kwa madirisha yenye IL ya juu (kwa kukwepa vichujio vya UIPI). Katika **IL sawa**, mbinu za kawaida za kiolesura kama `SetWindowsHookEx` **huruhusu kuingiza msimbo/kupakia DLL** katika mchakato wowote unaomiliki dirisha (ikiwemo **madirisha ya ujumbe pekee** yanayotumiwa na COM). 
- Ulinzi wa Msimamizi huanzisha mchakato wa UIAccess kwa kutumia **utambulisho wa mtumiaji mwenye haki chache** lakini katika **IL ya Juu**, bila taarifa. Mara tu msimbo wowote unapotekelezwa ndani ya mchakato huo wa UIAccess wenye IL ya Juu, mshambuliaji anaweza kuingiza msimbo katika michakato mingine yenye IL ya Juu kwenye eneo-kazi (hata ikiwa ni ya watumiaji tofauti), na kuvunja utenganisho uliokusudiwa.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hwnd-to-process-handle-primitive-getprocesshandlefromhwnd--ntusergetwindowprocesshandle"></span>Mbinu ya kupata kishikio cha mchakato kupitia HWND (`GetProcessHandleFromHwnd` / `NtUserGetWindowProcessHandle`)
- Katika Windows 10 1803 na matoleo mapya zaidi, API ilihamishiwa Win32k (`NtUserGetWindowProcessHandle`) na inaweza kufungua kishikio cha mchakato kwa kutumia `DesiredAccess` iliyotolewa na mpigaji. Njia ya kernel hutumia `ObOpenObjectByPointer(..., KernelMode, ...)`, inayokwepa ukaguzi wa kawaida wa ufikiaji wa hali ya mtumiaji.<sup>[[2]](#references)</sup>
- Masharti ya awali kwa vitendo: dirisha lengwa lazima liwe kwenye eneo-kazi lilelile, na ukaguzi wa UIPI lazima ufaulu. Kihistoria, mpigaji mwenye UIAccess angeweza kukwepa kushindwa kwa ukaguzi wa UIPI na bado kupata kishikio cha hali ya kernel (kasoro iliyorekebishwa kama CVE-2023-41772).
- Athari za kihistoria: kishikio cha dirisha kikawa **uwezo** wa kufikia mchakato, kwa mfano kwa `PROCESS_DUP_HANDLE`, `PROCESS_VM_READ`, `PROCESS_VM_WRITE`, au `PROCESS_VM_OPERATION`, ambao mpigaji hangeweza kuupata kwa kawaida. Kabla ya marekebisho yaliyotangazwa, jambo hili lingeweza kuvuka mipaka ya sandbox na michakato iliyolindwa ikiwa lengwa lilikuwa na dirisha, ikiwemo dirisha la ujumbe pekee.<sup>[[2]](#references)</sup>
- Mtiririko wa vitendo wa unyanyasaji: orodhesha au tafuta HWNDs (kwa mfano, `EnumWindows`/`FindWindowEx`), tambua PID inayomiliki (`GetWindowThreadProcessId`), ita `GetProcessHandleFromHwnd`, kisha tumia kishikio kilichorejeshwa kusoma/kuandika kumbukumbu au kutumia mbinu za kuteka nyara msimbo.
- Tabia baada ya marekebisho: UIAccess haitoi tena ruhusa ya kufungua katika hali ya kernel UIPI inapokataa ufikiaji, na haki za ufikiaji zinazoruhusiwa zimewekewa mipaka ya seti ya hook za zamani; Windows 11 24H2 huongeza ukaguzi wa ulinzi wa michakato na njia salama zaidi zinazowashwa kwa alama za vipengele. Kuzima UIPI katika mfumo mzima (`EnforceUIPI=0`) hudhoofisha ulinzi huu.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="secure-directory-validation-weaknesses-appinfo-aichecksecureapplicationdirectory"></span>Udhaifu wa uthibitishaji wa saraka salama (AppInfo `AiCheckSecureApplicationDirectory`)
AppInfo hutatua njia iliyotolewa kupitia `GetFinalPathNameByHandle` kisha hutumia **ukaguzi wa maandishi wa kuruhusu/kukataa** dhidi ya mizizi/isiyojumuishwa iliyowekwa moja kwa moja. Aina kadhaa za njia za kukwepa hutokana na uthibitishaji huo rahisi kupita kiasi:
- **Mito yenye majina ya saraka**: Saraka za maandishi zinazoweza kuandikwa ambazo haziruhusiwi (kwa mfano, `C:\Windows\tracing`) zinaweza kukwepwa kwa kutumia mtiririko wenye jina kwenye saraka yenyewe, kwa mfano `C:\Windows\tracing:file.exe`. Ukaguzi wa maandishi huona `C:\Windows\` na kukosa njia ndogo isiyoruhusiwa.
- **Faili/saraka inayoweza kuandikwa ndani ya mzizi unaoruhusiwa**: `CreateProcessAsUser` **haihitaji kiendelezi cha `.exe`**. Kufanya kazi kwa kubadilisha faili yoyote inayoweza kuandikwa chini ya mzizi unaoruhusiwa kwa mzigo wa programu inayotekelezeka, au kunakili EXE iliyotiwa sahihi yenye `uiAccess="true"` hadi kwenye saraka ndogo yoyote inayoweza kuandikwa (kwa mfano, mabaki ya masasisho kama `Tasks_Migrated` yanapokuwepo) huiruhusu kupita ukaguzi wa njia salama.
- **MSIX ndani ya `C:\Program Files\WindowsApps` (imerekebishwa)**: Wasio wasimamizi wangeweza kusakinisha vifurushi vya MSIX vilivyotiwa sahihi ambavyo viliwekwa ndani ya `WindowsApps`, eneo ambalo halikuwa limeondolewa kwenye orodha. Kufunga programu inayoweza kutumia UIAccess ndani ya MSIX kisha kuizindua kupitia `RAiLaunchAdminProcess` kulizalisha **mchakato wa UIAccess wenye IL ya Juu bila kidokezo**. Microsoft ilipunguza hatari kwa kuondoa njia hii kwenye orodha; uwezo wenye vikwazo wa MSIX wa `uiAccess` wenyewe tayari unahitaji usakinishaji wa msimamizi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attack-workflow-high-il-without-a-prompt"></span>Mtiririko wa shambulio (IL ya Juu bila kidokezo)
1. Pata/jenga **programu ya UIAccess iliyotiwa sahihi** (manifesto `uiAccess="true"`). Kwa tathmini halisi, jaribu kwa kutumia nyenzo za uaminifu na njia zilizoidhinishwa waziwazi kwa maabara; usiongeze cheti cha mshambuliaji kwenye hifadhi ya mizizi ya Local Machine ya mashine ya uzalishaji.
2. Iweke mahali ambapo orodha ya ruhusa ya AppInfo inakubali (au tumia vibaya kasoro ya ukaguzi wa njia/kitu kilichobaki kinachoweza kuandikwa kama ilivyoelezwa hapo juu).
3. Ita `RAiLaunchAdminProcess` ili kuizindua **bila kuonyesha kidokezo** , ikiwa na UIAccess pamoja na IL iliyoinuliwa.
4. Kutoka kwenye nafasi hiyo ya IL ya Juu, lenga mchakato mwingine wa IL ya Juu kwenye eneo-kazi kwa kutumia **hook za madirisha/uingizaji wa DLL** au mbinu nyingine za IL sawa ili kuhujumu kikamilifu muktadha wa msimamizi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="enumerating-candidate-writable-paths"></span>Kuhesabu njia zinazoweza kuandikwa zinazoweza kuwa wagombea
Endesha zana saidizi ya PowerShell ili kugundua vitu vinavyoweza kuandikwa/kubadilishwa ndani ya mizizi inayodhaniwa kuwa salama, kwa mtazamo wa tokeni iliyochaguliwa:<sup>[[1]](#references)</sup>

```powershell
$paths = "C:\\Windows","C:\\Program Files","C:\\Program Files (x86)"
Get-AccessibleFile -Win32Path $paths -Access Execute,WriteData `
  -DirectoryAccess AddFile -Recurse -ProcessId <PID>
```

- Endesha kama Msimamizi ili kupata mwonekano mpana zaidi; weka `-ProcessId` kuwa mchakato wenye ruhusa ndogo ili kuiga ufikiaji wa tokeni hiyo.
- Chuja mwenyewe ili kuondoa saraka ndogo zinazojulikana kuwa haziruhusiwi kabla ya kutumia wagombea pamoja na `RAiLaunchAdminProcess`.

## <span class="translation-source-anchor" id="related"></span>Vinavyohusiana

LPE ya uenezaji wa sajili ya ufikivu wa Secure Desktop (RegPwn):

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kukwepa Ulinzi wa Msimamizi kwa Kutumia Vibaya UI Access](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [Uchambuzi wa Kina wa GetProcessHandleFromHwnd (GPHFH)](https://projectzero.google/2026/02/gphfh-deep-dive.html)
- [3] [Microsoft Learn — programu za UIAccess](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works#uiaccess-applications)

{{#include ../../banners/hacktricks-training.md}}
