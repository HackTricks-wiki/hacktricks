# <span class="translation-source-anchor" id="access-tokens"></span>Tokeni za Ufikiaji

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="access-tokens-1"></span>Tokeni za Ufikiaji

Kila mchakato una **tokeni msingi ya ufikiaji** inayofafanua muktadha wake wa usalama. Kwa kawaida thread hutumia tokeni hiyo, lakini inaweza pia kuwa na **tokeni ya uigaji** kwa muda. Tokeni zina SID ya mtumiaji, SID za vikundi, mapendeleo, maelezo ya uadilifu na SID ya kuingia kwa kipindi cha kuingia. Kwa jumla, michakato hurithi rejeleo la tokeni msingi ya mzazi; haipokei nakala huru ya yaliyomo ndani yake.<sup>[[4]](#references)</sup>

Unaweza kuona maelezo haya kwa kutekeleza `whoami /all`

```
whoami /all

USER INFORMATION
----------------

User Name             SID
===================== ============================================
desktop-rgfrdxl\cpolo S-1-5-21-3359511372-53430657-2078432294-1001


GROUP INFORMATION
-----------------

Group Name                                                    Type             SID                                                                                                           Attributes
============================================================= ================ ============================================================================================================= ==================================================
Mandatory Label\Medium Mandatory Level                        Label            S-1-16-8192
Everyone                                                      Well-known group S-1-1-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account and member of Administrators group Well-known group S-1-5-114                                                                                                     Group used for deny only
BUILTIN\Administrators                                        Alias            S-1-5-32-544                                                                                                  Group used for deny only
BUILTIN\Users                                                 Alias            S-1-5-32-545                                                                                                  Mandatory group, Enabled by default, Enabled group
BUILTIN\Performance Log Users                                 Alias            S-1-5-32-559                                                                                                  Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\INTERACTIVE                                      Well-known group S-1-5-4                                                                                                       Mandatory group, Enabled by default, Enabled group
CONSOLE LOGON                                                 Well-known group S-1-2-1                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Authenticated Users                              Well-known group S-1-5-11                                                                                                      Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\This Organization                                Well-known group S-1-5-15                                                                                                      Mandatory group, Enabled by default, Enabled group
MicrosoftAccount\cpolop@outlook.com                           User             S-1-11-96-3623454863-58364-18864-2661722203-1597581903-3158937479-2778085403-3651782251-2842230462-2314292098 Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account                                    Well-known group S-1-5-113                                                                                                     Mandatory group, Enabled by default, Enabled group
LOCAL                                                         Well-known group S-1-2-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Cloud Account Authentication                     Well-known group S-1-5-64-36                                                                                                   Mandatory group, Enabled by default, Enabled group


PRIVILEGES INFORMATION
----------------------

Privilege Name                Description                          State
============================= ==================================== ========
SeShutdownPrivilege           Shut down the system                 Disabled
SeChangeNotifyPrivilege       Bypass traverse checking             Enabled
SeUndockPrivilege             Remove computer from docking station Disabled
SeIncreaseWorkingSetPrivilege Increase a process working set       Disabled
SeTimeZonePrivilege           Change the time zone                 Disabled
```

au kwa kutumia _Process Explorer_ kutoka Sysinternals (chagua mchakato kisha ufungue kichupo cha "Security"):

![Tokeni za Ufikiaji - Tokeni za Ufikiaji: au kwa kutumia Process Explorer kutoka Sysinternals (chagua mchakato kisha ufungue kichupo cha "Security")](<../../images/image (772).png>)

### <span class="translation-source-anchor" id="local-administrator"></span>Msimamizi wa ndani

**Hali ya Uidhinishaji wa Msimamizi ya UAC** inapotumika kwa msimamizi, kuingia kwa maingiliano huunda tokeni kamili ya msimamizi na tokeni iliyochujwa. Explorer na michakato ya kawaida ya watoto hutumia tokeni iliyochujwa kwa chaguomsingi. Ombi la kuinua kiwango, kama vile **Run as administrator** , huomba UAC ianzishe programu kwa kutumia tokeni kamili. Tabia halisi hutofautiana kwa akaunti ya msimamizi iliyojengewa ndani na hali ambapo Hali ya Uidhinishaji wa Msimamizi imezimwa.<sup>[[5]](#references)</sup>

Soma [**ukurasa maalum wa UAC**](../authentication-credentials-uac-and-efs/uac-user-account-control.md) kwa mbinu za kukwepa na maelezo ya sera.

Kwa vitendo, hii inamaanisha kuwa **ganda la msimamizi lisiloinuliwa kwa kawaida hutumia tokeni iliyochujwa**. Ndiyo maana `whoami /groups` mara nyingi huonyesha **`BUILTIN\Administrators` kuwa `Deny only`** hadi mchakato uinuliwe. Kwa ndani, Windows huhifadhi **tokeni iliyounganishwa ya kiwango cha juu** (`TokenLinkedToken`) na hufuatilia hali hiyo kwa sehemu kama vile `TokenElevationType`.

### <span class="translation-source-anchor" id="credentials-user-impersonation"></span>Uigaji wa mtumiaji kwa kutumia vitambulisho

Ikiwa una **vitambulisho halali vya mtumiaji mwingine yeyote**, unaweza **kuunda** **kipindi kipya cha kuingia** ukitumia vitambulisho hivyo:

```
runas /user:domain\username cmd.exe
```

**Tokeni ya ufikiaji** pia ina **rejeleo** la vipindi vya kuingia vilivyo ndani ya **LSASS**; hili ni muhimu ikiwa mchakato unahitaji kufikia baadhi ya vipengee vya mtandao.\
Unaweza kuzindua mchakato **unaotumia vitambulisho tofauti kufikia huduma za mtandao** kwa kutumia:

```
runas /user:domain\username /netonly cmd.exe
```

Hili ni muhimu ikiwa una vitambulisho halali vya kufikia vipengee kwenye mtandao, lakini si halali ndani ya mashine ya sasa, kwa kuwa vitatumika kwenye mtandao pekee (kwenye mashine ya sasa, mapendeleo ya mtumiaji wako wa sasa ndiyo yatatumika).

#### <span class="translation-source-anchor" id="runas-netonly-details"></span>Maelezo ya `runas /netonly`

`runas /netonly` (na visaidizi vya C2 kama vile `make_token`) huunda tokeni ya **`LOGON32_LOGON_NEW_CREDENTIALS`** . Hili ni muhimu sana kuelewa wakati wa kusogea pembeni kwa sababu:<sup>[[3]](#references)</sup>

- **Ndani ya kompyuta**, mchakato mpya huhifadhi **utambulisho uleule wa ndani**, vikundi, kiwango cha uadilifu na maamuzi mengi yale yale ya ufikiaji kama tokeni ya sasa.
- **Kwa mbali**, uthibitishaji wa kutoka unaweza kutumia **vitambulisho vilivyotolewa** kwa SMB / WinRM / LDAP / HTTP / Kerberos / NTLM.
- Kwa hiyo `whoami` bado inaweza kuonyesha **mtumiaji wa awali wa ndani** , huku ufikiaji wa mtandao ukifanywa kama **akaunti mbadala**.

Hili ni chaguo zuri sana wakati vitambulisho ni halali katika kikoa au kwenye kompyuta nyingine, lakini mtumiaji **hawezi au hapaswi kuingia ndani ya kompyuta** ya sasa.

### <span class="translation-source-anchor" id="types-of-tokens"></span>Aina za tokeni

Kuna aina mbili za tokeni zinazopatikana:<sup>[[4]](#references)[[6]](#references)</sup>

- **Tokeni ya msingi**: Huakisi muktadha wa usalama wa mchakato. Kwa kawaida, mchakato tanzu hurithi tokeni ya msingi ya mzazi wake, huku API za kuunda mchakato zinazotumia tokeni iliyoainishwa zikiwa na masharti yao ya ufikiaji wa tokeni na mapendeleo ya mwitaji.
- **Tokeni ya uigaji**: Huruhusu uzi wa seva kutumia kwa muda muktadha wa usalama wa mteja kwa ukaguzi wa ufikiaji. Ina viwango vinne:
  - **Isiyojulikana**: Humpa seva ufikiaji unaofanana na ule wa mtumiaji asiyejulikana.
  - **Utambulisho**: Huruhusu seva kuthibitisha utambulisho wa mteja bila kuutumia kufikia vitu.
  - **Uigaji**: Huwezesha seva kufanya kazi kwa kutumia utambulisho wa mteja.
  - **Uwakilishaji**: Huruhusu seva kumwigiza mteja kwenye mifumo ya mbali ikiwa utaratibu wa uthibitishaji na usanidi wa akaunti vinaunga mkono uwakilishaji.

#### <span class="translation-source-anchor" id="triage-a-captured-token-before-using-it"></span>Chunguza tokeni iliyonaswa kabla ya kuitumia

Usichague tokeni kwa kutegemea jina la mtumiaji pekee. Akaunti hiyo hiyo inaweza kuwa na tokeni kadhaa zenye vipindi tofauti vya kuingia, SID za huduma, mapendeleo, viwango vya uadilifu, vizuizi na vitambulisho vya mtandao.<sup>[[9]](#references)</sup> Chunguza angalau **`TokenType`**, **`TokenImpersonationLevel`**, **`TokenElevationType`**, **`TokenLinkedToken`**, **`TokenIntegrityLevel`**, **`TokenSessionId`**, **`TokenIsRestricted`** / **`TokenHasRestrictions`**, na **`TokenStatistics.AuthenticationId`** kwa kutumia `GetTokenInformation`.<sup>[[7]](#references)</sup>

Tokeni iliyozuiwa inaweza kuwa na SID za kukataa pekee, mapendeleo yaliyoondolewa na SID zinazoweka vizuizi. Kunapokuwa na SID zinazoweka vizuizi, Windows hufanya ukaguzi mmoja wa ufikiaji kwa kutumia SID zilizowezeshwa na mwingine kwa kutumia SID zinazoweka vizuizi; **ukaguzi wote wawili lazima uruhusu ufikiaji**. Kwa hiyo, SID ya mtumiaji inayoonekana kuvutia au kikundi kilichowezeshwa kwenye matokeo hakuthibitishi peke yake kwamba tokeni inaweza kufikia kitu lengwa.<sup>[[8]](#references)</sup>

Tumia mtiririko huu wa maamuzi kwa mahitaji yaliyoandikwa ya tokeni na uundaji wa mchakato:<sup>[[6]](#references)[[9]](#references)[[10]](#references)</sup>

1. **Tokeni ya msingi** inahitaji kishikio chenye `TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY` kabla ya kutolewa kwa `CreateProcessWithTokenW` au `CreateProcessAsUserW`.
2. Badilisha **tokeni ya uigaji** kwa kutumia `DuplicateTokenEx(..., SecurityImpersonation, TokenPrimary, ...)`. Tokeni za kiwango cha utambulisho zinaweza kufichua data ya utambulisho lakini haziwezi kufanya ukaguzi wa ufikiaji kwa niaba ya mteja huyo.
3. `CreateProcessWithTokenW` inahitaji `SeImpersonatePrivilege` na huanzisha mchakato tanzu katika kipindi cha mwitaji. Badala yake, `CreateProcessAsUserW` hutumia kipindi cha tokeni lakini kwa kawaida huhitaji `SeIncreaseQuotaPrivilege`, na inaweza kuhitaji `SeAssignPrimaryTokenPrivilege`. Ikiwa vitambulisho vinapatikana na mapendeleo haya hayapo, `CreateProcessWithLogonW` ndiyo njia mbadala iliyoandikwa.

#### <span class="translation-source-anchor" id="hunt-token-handles-not-only-process-owners"></span>Tafuta vishikio vya tokeni, si wamiliki wa michakato pekee

Kufungua tokeni msingi ya kila mchakato kunaweza kukosa **tokeni za kujifanya kuwa mtumiaji mwingine zilizohifadhiwa kama vishikio vya kawaida** ndani ya huduma na michakato ya wakala. Utaratibu unaoweza kutumika tena wa jedwali la vishikio ni kuorodhesha vishikio vya mfumo, kuchuja vitu vya tokeni, kufungua kila mmiliki kwa `PROCESS_DUP_HANDLE`, kunakili kishikio husika hadi kwenye mchakato wa sasa, kisha kuuliza sehemu zilizotajwa hapo juu. Thibitisha kuwa kishikio kilichonakiliwa kina `TOKEN_QUERY` na `TOKEN_DUPLICATE`; kuona kishikio cha tokeni hakumaanishi kuwa kinaweza kunakiliwa na kuwa tokeni msingi inayoweza kutumika. Michakato iliyolindwa na DACL za michakato bado zinaweza kuzuia kishikio cha mchakato mmiliki.<sup>[[11]](#references)[[12]](#references)</sup>

`SharpToken` huweka kiotomatiki uorodheshaji wa tokeni msingi za michakato na vishikio vya tokeni vilivyohifadhiwa. `list_token` huhifadhi mgombea mmoja anayopendelewa kwa kila jina la mtumiaji, ilhali `list_all_token` huchapisha wagombea wote. PID huwekea uorodheshaji mipaka kwa mchakato mmoja mmiliki.<sup>[[12]](#references)</sup>

```cmd
SharpToken.exe list_token
SharpToken.exe list_all_token
SharpToken.exe list_all_token 1234
SharpToken.exe execute "DOMAIN\User" "cmd /c whoami /all"
```

Kwa ukaguzi wa mikono na uthibitishaji wa ufikiaji, **TokenUniverse** inaweza kufungua tokeni za michakato/nyuzi, kutafuta vishikio vya tokeni vilivyopo, kukagua vizuizi na vipindi vya kuingia, kunakili tokeni, na kujaribu mbinu kadhaa za kuunda michakato.<sup>[[13]](#references)</sup> Kwa msingi wa utaratibu wa vishikio kati ya michakato, tazama:

{{#ref}}
leaked-handle-exploitation.md
{{#endref}}

### <span class="translation-source-anchor" id="hunt-live-thread-impersonation-tokens"></span>Tafuta tokeni hai za kujifanya kuwa mtumiaji mwingine za nyuzi

Nyuzi ya huduma inaweza kujifanya kuwa mteja kwa muda hata kama **tokeni msingi ya mchakato** yake ni ya akaunti ya huduma, kwa hiyo utafutaji wa wamiliki wa michakato unaweza kukosa muktadha wa mteja.<sup>[[4]](#references)</sup> TokenUniverse inaweza kuorodhesha tokeni za michakato/nyuzi zinazoweza kufikiwa; katika System Informer, kagua kichupo cha **Threads** cha mchakato na safu yake ya **Impersonation** ili kupata nyuzi zinazoweza kuhusika.<sup>[[13]](#references)[[14]](#references)</sup>

Kwa ukaguzi maalum wa API, piga picha ya `TH32CS_SNAPTHREAD`, chuja `THREADENTRY32.th32OwnerProcessID` ili ilingane na PID ya huduma, kisha piga `OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid)` na `OpenThreadToken(thread, TOKEN_QUERY | TOKEN_DUPLICATE, TRUE, &token)` kwa kila nyuzi inayoweza kufikiwa.<sup>[[15]](#references)[[16]](#references)</sup> `TRUE` hufanya ukaguzi wa ufikiaji wa kufungua tokeni utumie muktadha wa **mchakato** wa mpigaji, jambo muhimu ikiwa kichanganuzi chenyewe kinajifanya kuwa mtumiaji mwingine katika kiwango cha utambulisho.<sup>[[17]](#references)</sup> Uliza mtumiaji, aina, kiwango cha kujifanya kuwa mtumiaji mwingine na kitambulisho cha kuingia cha tokeni kabla ya kujaribu mtiririko wa kunakili/kuunda mchakato ulioelezwa hapo juu.<sup>[[7]](#references)</sup> Nyuzi inaweza kuacha kujifanya kuwa mtumiaji mwingine kati ya kuorodhesha na kufungua; kutokuwepo kwa tokeni, tokeni zisizojulikana, nyuzi zilizolindwa, nyuzi zilizolindwa, DACL za nyuzi na DACL za tokeni zinaweza kuzuia ukusanyaji.<sup>[[16]](#references)[[17]](#references)</sup> Tofauti na kutafuta vishikio vya tokeni vilivyohifadhiwa na huduma, njia hii hupima **tokeni ya nyuzi iliyowekwa kwa sasa**.

Kwa njia ya shambulizi inayopata tokeni ya nyuzi kwa kumfanya mteja mwenye mamlaka aunganishe kwenye bomba lako badala ya kuchanganua nyuzi zilizopo, tazama [kujifanya kuwa mteja wa bomba lenye jina](named-pipe-client-impersonation.md).

#### <span class="translation-source-anchor" id="impersonate-tokens"></span>Jifanye kuwa Mmiliki wa Tokeni

Ukitumia moduli ya _**incognito**_ ya metasploit na una mamlaka ya kutosha, unaweza kwa urahisi **kuorodhesha** na **kujifanya kuwa mmiliki wa** **tokeni** za wengine. Hii inaweza kuwa muhimu kutekeleza **vitendo kana kwamba wewe ni mtumiaji mwingine**. Unaweza pia **kuinua mamlaka** kwa kutumia mbinu hii.

Baadhi ya vidokezo vya kiutendaji ambavyo ni rahisi kusahau unapofanya kazi:<sup>[[1]](#references)</sup>

- **`CreateProcessWithTokenW`** huhitaji mpigaji awe na **`SeImpersonatePrivilege`** , na mchakato mpya utaendeshwa katika **kikao cha mpigaji**.
- **`CreateProcessAsUserW`** ni mbadala unaowezekana wakati `CreateProcessWithTokenW` inaposhindwa kwa `1314`, lakini tu ikiwa mpigaji anakidhi masharti yake ya mamlaka. Pia ndiyo chaguo sahihi mtoto anapopaswa kuendeshwa katika **kikao kinachorejelewa na tokeni**.<sup>[[9]](#references)[[10]](#references)</sup>
- **`LogonUser(LOGON32_LOGON_NETWORK)`** hurejesha **tokeni ya kujifanya kuwa mtumiaji mwingine**. Ibadilishe kwa **`DuplicateTokenEx(..., TokenPrimary, ...)`** kabla ya kuunda mchakato. Hata baada ya kubadilishwa, mchakato unaotokana hauwezi kutumia logoni hiyo ya mtandao kufikia hifadhi za mbali au printa zinazohitaji uthibitishaji: aina hii ya logoni haihifadhi kitambulisho. Tumia logoni ya mwingiliano au ya mtandao yenye maandishi wazi ikiwa una kitambulisho na unahitaji ufikiaji zaidi wa mtandao; usichanganye hili na `LOGON32_LOGON_NEW_CREDENTIALS` (`runas /netonly`), ambayo huhifadhi utambulisho wa ndani huku ikitoa kitambulisho cha miunganisho ya nje.<sup>[[18]](#references)</sup>
- Si tokeni zote za kuiga utambulisho zina manufaa sawa: **`SecurityIdentification`** hukuruhusu kumkagua mtumiaji lakini **si kutenda kwa niaba yake**. Ikiwa mbinu ya kulazimisha au mteja wa bomba/RPC anakupa tokeni ya kiwango cha utambulisho pekee, angalia **`TokenImpersonationLevel`** na utumie mbinu inayotoa **`SecurityImpersonation`** au kiwango cha juu zaidi.

#### <span class="translation-source-anchor" id="token-theft-without-touching-lsass"></span>Kuiba tokeni bila kugusa LSASS

Ikiwa tayari una muktadha wa **huduma** au **SYSTEM** na **mtumiaji mwenye mapendeleo ameingia**, kuiba au kunakili tokeni ya mtumiaji huyo mara nyingi hakuvutii macho kuliko kutupa maudhui ya **LSASS**. Katika mashambulizi mengi halisi, hili linatosha kufanya yafuatayo:<sup>[[2]](#references)</sup>

- kutekeleza vitendo vya ndani kama mtumiaji huyo
- kufikia rasilimali za mbali kama mtumiaji huyo
- kutekeleza shughuli za AD bila kwanza kutoa kitambulisho kinachoweza kutumiwa tena

Kwa mifano ya **kuteka nyara tokeni za kipindi/mtumiaji** kutoka kwa muktadha wenye mapendeleo, angalia [**WTS Impersonator**](../stealing-credentials/wts-impersonator.md). Kumbuka kwamba API kama vile **`WTSQueryUserToken`** zimekusudiwa kwa **huduma zinazoaminika sana** na kwa kawaida huhitaji **`LocalSystem` + `SeTcbPrivilege`**, kwa hiyo zinafaa zaidi mara tu unapokuwa tayari na muktadha wa kiwango cha huduma. Kwa njia mahususi za kupata **SYSTEM** kwanza, angalia kurasa zilizo hapa chini.

### <span class="translation-source-anchor" id="token-privileges"></span>Mapendeleo ya Tokeni

Jifunze ni **mapendeleo gani ya tokeni yanaweza kutumiwa vibaya ili kuongeza mapendeleo:**


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

Angalia [**mapendeleo yote yanayowezekana ya tokeni na baadhi ya ufafanuzi kwenye ukurasa huu wa nje**](https://github.com/gtworek/Priv2Admin).



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kuelewa na Kutumia Vibaya Tokeni za Ufikiaji — Sehemu ya II](https://medium.com/@seemant.bisht24/understanding-and-abusing-access-tokens-part-ii-b9069f432962)
- [2] [Kutumia vibaya tokeni za Windows ili kuhatarisha Active Directory bila kugusa LSASS](https://sensepost.com/blog/2022/abusing-windows-tokens-to-compromise-active-directory-without-touching-lsass/)
- [3] [Kufafanua Amri ya "make_token" ya Cobalt Strike](https://www.fox-it.com/nl-en/demystifying-cobalt-strike-s-make_token-command/)
- [4] [Tokeni za Ufikiaji - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens)
- [5] [Jinsi Udhibiti wa Akaunti ya Mtumiaji unavyofanya kazi - Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works)
- [6] [Viwango vya Kuiga Utambulisho - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels)
- [7] [Uhesabuji wa TOKEN_INFORMATION_CLASS - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-token_information_class)
- [8] [Tokeni Zilizowekewa Vizuizi - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/restricted-tokens)
- [9] [Kitendaji cha CreateProcessWithTokenW - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createprocesswithtokenw)
- [10] [Kitendaji cha CreateProcessAsUserW - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)
- [11] [Kitendaji cha DuplicateHandle - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
- [12] [BeichenDream/SharpToken](https://github.com/BeichenDream/SharpToken)
- [13] [diversenok/TokenUniverse](https://github.com/diversenok/TokenUniverse)
- [14] [Ombi la kipengele cha tokeni ya uzi cha System Informer](https://github.com/winsiderss/systeminformer/issues/1275)
- [15] [Kupitia orodha ya nyuzi - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/toolhelp/traversing-the-thread-list)
- [16] [NtOpenThreadToken - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntopenthreadtoken)
- [17] [OpenThreadToken - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openthreadtoken)
- [18] [LogonUserA - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-logonusera)
{{#include ../../banners/hacktricks-training.md}}
