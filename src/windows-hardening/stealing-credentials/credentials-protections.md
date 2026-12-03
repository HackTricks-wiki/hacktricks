# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Ulinzi wa Kitambulisho cha Windows

{{#include ../../banners/hacktricks-training.md}}

## WDigest

Itifaki ya [WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>), iliyoanzishwa pamoja na Windows XP, imeundwa kwa ajili ya uthibitishaji kupitia Itifaki ya HTTP na **imewezeshwa kwa chaguomsingi katika Windows XP hadi Windows 8.0 na Windows Server 2003 hadi Windows Server 2012**. Mpangilio huu wa chaguomsingi husababisha **manenosiri kuhifadhiwa kama maandishi ya kawaida katika LSASS** (Local Security Authority Subsystem Service). Mshambulizi anaweza kutumia Mimikatz **kutoa vitambulisho hivi** kwa kutekeleza:<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

Ili **kuzima au kuwasha kipengele hiki**, funguo za sajili za _**UseLogonCredential**_ na _**Negotiate**_ ndani ya _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ lazima ziwekwe kuwa "1". Ikiwa funguo hizi **hazipo au zimewekwa kuwa "0"**, WDigest **huzimwa**:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>Ulinzi wa LSA (Michakato iliyolindwa na PP na PPL)

**Mchakato Uliolindwa (PP)** na **Mchakato Mwepesi Uliolindwa (PPL)** ni **ulinzi wa kiwango cha kiini cha Windows** ulioundwa kuzuia ufikiaji usioidhinishwa wa michakato nyeti kama vile **LSASS**. Ilipoanzishwa katika **Windows Vista**, **muundo wa PP** uliundwa awali kwa ajili ya kutekeleza **DRM** na uliruhusu tu programu-tumizi zilizosainiwa kwa **cheti maalum cha midia** kulindwa. Mchakato uliowekwa alama kuwa **PP** unaweza kufikiwa tu na michakato mingine ambayo nayo ni **PP** na ina **kiwango cha ulinzi sawa au cha juu zaidi**; hata hivyo, **ufikiaji wake una haki chache tu** isipokuwa uruhusiwe mahususi.

**PPL**, iliyoanzishwa katika **Windows 8.1**, ni toleo linalonyumbulika zaidi la PP. Huruhusu **matumizi mbalimbali zaidi** (kwa mfano, LSASS, Defender) kwa kuanzisha **"viwango vya ulinzi"** vinavyotegemea uga wa **EKU (Enhanced Key Usage) wa sahihi ya kidijitali** . Kiwango cha ulinzi huhifadhiwa katika uga wa `EPROCESS.Protection`, ambao ni muundo wa `PS_PROTECTION` wenye:
- **Aina** (`Protected` au `ProtectedLight`)
- **Mtia saini** (kwa mfano, `WinTcb`, `Lsa`, `Antimalware`, n.k.)

Muundo huu huwekwa katika baiti moja na huamua **nani anaweza kumfikia nani**:
- **Thamani za juu za mtia saini zinaweza kufikia zile za chini**
- **PPL haziwezi kufikia PP**
- **Michakato isiyolindwa haiwezi kufikia PPL/PP yoyote**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>Mambo unayopaswa kujua kutoka kwa mtazamo wa mashambulizi

- Wakati **LSASS inapoendeshwa kama PPL**, majaribio ya kuifungua kwa kutumia `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)` kutoka kwenye muktadha wa kawaida wa msimamizi **hushindwa kwa hitilafu ya `0x5 (Access Denied)`**, hata kama `SeDebugPrivilege` imewezeshwa.
- Unaweza **kukagua kiwango cha ulinzi cha LSASS** kwa kutumia zana kama Process Hacker au kwa kusoma thamani ya `EPROCESS.Protection` kupitia programu.
- Kwa kawaida LSASS huwa na `PsProtectedSignerLsa-Light` (`0x41`), ambayo inaweza kufikiwa **tu na michakato iliyotiwa saini na mtia-saini wa kiwango cha juu zaidi**, kama vile `WinTcb` (`0x61` au `0x62`).
- PPL ni **kizuizi kinachotumika katika nafasi ya mtumiaji pekee**; **msimbo wa kiwango cha kernel unaweza kukipita kabisa**.
- LSASS kuwa PPL **hakuzuii utupaji wa vitambulisho vya kuingia ikiwa unaweza kutekeleza shellcode ya kernel** au **kutumia mchakato wenye haki za juu na ufikiaji unaofaa**.
- **Kuweka au kuondoa PPL** kunahitaji kuwasha upya au kurekebisha **mipangilio ya Secure Boot/UEFI**, ambayo inaweza kuhifadhi mpangilio wa PPL hata baada ya mabadiliko ya usajili kurejeshwa.
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>Unda mchakato wa PPL wakati wa kuanzisha (API iliyorekodiwa)

Windows hutoa njia iliyorekodiwa ya kuomba kiwango cha Protected Process Light kwa mchakato mtoto wakati wa kuunda, kwa kutumia orodha ya sifa za uanzishaji iliyopanuliwa. Hii haipiti mahitaji ya utiaji saini — picha lengwa lazima iwe imetiwa saini kwa aina ya mtia-saini iliyoombwa.

Mtiririko wa msingi katika C/C++:

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

Vidokezo na vikwazo:
- Tumia `STARTUPINFOEX` pamoja na `InitializeProcThreadAttributeList` na `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)`, kisha pitisha `EXTENDED_STARTUPINFO_PRESENT` kwa `CreateProcess*`.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- `DWORD` ya ulinzi inaweza kuwekwa kuwa thamani zisizobadilika kama vile `PROTECTION_LEVEL_WINTCB_LIGHT`, `PROTECTION_LEVEL_WINDOWS`, `PROTECTION_LEVEL_WINDOWS_LIGHT`, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT`, au `PROTECTION_LEVEL_LSA_LIGHT`.
- Mchakato mtoto huanza tu kama PPL ikiwa picha yake imetiwa saini kwa aina hiyo ya mtia-saini; la sivyo, uundaji wa mchakato hushindwa, kwa kawaida kwa `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)`.
- Huu si upitishaji wa ulinzi — ni API inayotumika iliyokusudiwa kwa picha zilizotiwa saini ipasavyo. Ni muhimu kwa kuimarisha usalama wa zana au kuthibitisha usanidi unaolindwa na PPL.

Mfano wa CLI unaotumia kipakiaji cha msingi:<sup>[[1]](#references)</sup>
- Mtia-saini wa Antimalware: `CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- Mtia-saini wa LSA-light: `CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**Chaguo za kupita ulinzi wa PPL:**

Ikiwa ungependa kutupa kumbukumbu ya LSASS licha ya PPL, una chaguo kuu 3:
1. **Tumia kiendeshi cha kernel kilichotiwa saini (kwa mfano, Mimikatz + mimidrv.sys)** ili **kuondoa alama ya ulinzi ya LSASS**:

![Matokeo ya kiendeshi cha Mimikatz mimidrv yanayoonyesha mwingiliano na ulinzi wa vitambulisho vya kuingia](../../images/mimidrv.png)

2. **Leta Kiendeshi Kilicho Hatarini cha Kwako (BYOVD)** ili kuendesha msimbo maalum wa kernel na kuzima ulinzi. Zana kama **PPLKiller**, **gdrv-loader**, au **kdmapper** hurahisisha hili.
3. **Chukua kishikio cha LSASS kilichopo** kutoka kwa mchakato mwingine ulio nacho wazi (kwa mfano, mchakato wa AV), kisha **kinakili** kwenye mchakato wako. Huu ndio msingi wa mbinu ya `pypykatz live lsa --method handledup`.
4. **Tumia vibaya mchakato fulani wenye haki za juu** ambao utakuruhusu kupakia msimbo wowote katika nafasi yake ya anwani au ndani ya mchakato mwingine wenye haki za juu, na hivyo kupita vikwazo vya PPL. Unaweza kuona mfano wa hili katika [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) au [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump).

**Angalia hali ya sasa ya ulinzi wa LSA (PPL/PP) kwa LSASS**:

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

Unapoendesha **`mimikatz privilege::debug sekurlsa::logonpasswords`**, kuna uwezekano mkubwa ikashindwa kwa msimbo wa hitilafu `0x00000005` kwa sababu ya ulinzi huu.

- Kwa maelezo zaidi kuhusu ukaguzi huu [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## Credential Guard

**Credential Guard**, kipengele kinachopatikana katika **matoleo ya Windows 10 Enterprise na Education** pekee, huimarisha usalama wa vitambulisho vya mashine kwa kutumia **Virtual Secure Mode (VSM)** na **Virtualization Based Security (VBS)**. Hutumia viendelezi vya uboreshaji wa CPU kutenga michakato muhimu ndani ya nafasi ya kumbukumbu iliyolindwa, mbali na ufikiaji wa mfumo mkuu wa uendeshaji. Utengaji huu huhakikisha kwamba hata kernel haiwezi kufikia kumbukumbu katika VSM, na hivyo kulinda vitambulisho dhidi ya mashambulizi kama vile **pass-the-hash**. **Local Security Authority (LSA)** hufanya kazi katika mazingira haya salama kama trustlet, huku mchakato wa **LSASS** katika mfumo mkuu wa uendeshaji ukifanya kazi tu kama kiwasilishi na LSA ya VSM.

Kwa chaguomsingi, **Credential Guard** haijawashwa na inahitaji kuwashwa mwenyewe ndani ya shirika. Ni muhimu kwa kuimarisha usalama dhidi ya zana kama vile **Mimikatz**, ambazo uwezo wake wa kutoa vitambulisho hupunguzwa. Hata hivyo, udhaifu bado unaweza kutumiwa kwa kuongeza **Security Support Providers (SSP)** maalum ili kunasa vitambulisho katika maandishi yasiyosimbwa wakati wa majaribio ya kuingia.

Ili kuthibitisha hali ya kuwashwa kwa **Credential Guard**, ufunguo wa sajili _**LsaCfgFlags**_ chini ya _**HKLM\System\CurrentControlSet\Control\LSA**_ unaweza kukaguliwa. Thamani ya "**1**" huonyesha kuwa imewashwa ikiwa na **kufuli la UEFI**, "**2**" ikiwa haina kufuli, na "**0**" humaanisha kuwa haijawashwa. Ukaguzi huu wa sajili, ingawa ni kiashiria imara, si hatua pekee ya kuwezesha Credential Guard. Mwongozo wa kina na hati ya PowerShell ya kuwezesha kipengele hiki zinapatikana mtandaoni.

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

Kwa ufahamu wa kina na maagizo ya kuwezesha **Credential Guard** katika Windows 10 na kuwashwa kwake kiotomatiki kwenye mifumo inayooana ya **Windows 11 Enterprise na Education (toleo la 22H2)**, tembelea [hati za Microsoft](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage).<sup>[[9]](#references)</sup>

Maelezo zaidi kuhusu kutekeleza SSP maalum kwa ajili ya kunasa vitambulisho yanapatikana katika [mwongozo huu](../active-directory-methodology/custom-ssp.md).

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>Hali ya RDP RestrictedAdmin

**Windows 8.1 na Windows Server 2012 R2** zilianzisha vipengele kadhaa vipya vya usalama, vikiwemo _**hali ya Restricted Admin kwa RDP**_. Hali hii iliundwa ili kuimarisha usalama kwa kupunguza hatari zinazohusishwa na mashambulizi ya [**pass the hash**](https://blog.ahasayen.com/pass-the-hash/).

Kwa kawaida, unapounganisha kwenye kompyuta ya mbali kupitia RDP, vitambulisho vyako huhifadhiwa kwenye mashine lengwa. Hili huleta hatari kubwa ya usalama, hasa unapotumia akaunti zenye mapendeleo yaliyoinuliwa. Hata hivyo, kwa kuanzishwa kwa _**hali ya Restricted Admin**_, hatari hii hupunguzwa kwa kiasi kikubwa.

Unapoanzisha muunganisho wa RDP kwa kutumia amri **mstsc.exe /RestrictedAdmin**, uthibitishaji kwenye kompyuta ya mbali hufanywa bila kuhifadhi vitambulisho vyako humo. Mbinu hii huhakikisha kwamba, iwapo kutatokea maambukizi ya programu hasidi au mtumiaji hasidi akipata ufikiaji wa seva ya mbali, vitambulisho vyako havitaathirika kwa kuwa havihifadhiwi kwenye seva.

Ni muhimu kutambua kwamba katika **hali ya Usimamizi wenye Vizuizi**, majaribio ya kufikia rasilimali za mtandao kutoka kwenye kipindi cha RDP hayatatumia vitambulisho vyako binafsi; badala yake, **utambulisho wa mashine** ndio utatumika.

Kipengele hiki ni hatua muhimu ya kuimarisha usalama wa miunganisho ya kompyuta za mezani za mbali na kulinda taarifa nyeti zisifichuliwe iwapo kutatokea ukiukaji wa usalama.

![Mchoro wa kumbukumbu ya RAM ya Windows unaoonyesha muktadha wa utoaji wa vitambulisho](../../images/RAM.png)

Kwa maelezo zaidi tembelea [rasilimali hii](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/).<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>Vitambulisho Vilivyohifadhiwa Akiba

Windows hulinda **vitambulisho vya kikoa** kupitia **Idara ya Usalama wa Ndani (LSA)**, inayosaidia michakato ya kuingia kwa kutumia itifaki za usalama kama vile **Kerberos** na **NTLM**. Kipengele muhimu cha Windows ni uwezo wake wa kuhifadhi akiba ya **kuingia kumi kwa mwisho kwenye kikoa** ili kuhakikisha kuwa watumiaji bado wanaweza kufikia kompyuta zao hata kama **kidhibiti cha kikoa hakipatikani**—jambo linalowanufaisha watumiaji wa kompyuta mpakato ambao mara nyingi huwa mbali na mtandao wa kampuni yao.

Idadi ya miingio inayohifadhiwa kwenye akiba inaweza kurekebishwa kupitia **ufunguo maalum wa sajili au sera ya kikundi**. Ili kuona au kubadilisha mpangilio huu, tumia amri ifuatayo:

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

Ufikiaji wa vitambulisho hivi vilivyohifadhiwa kwenye akiba unadhibitiwa vikali; ni akaunti ya **SYSTEM** pekee iliyo na ruhusa zinazohitajika ili kuviona. Wasimamizi wanaohitaji kufikia taarifa hii lazima wafanye hivyo kwa kutumia mapendeleo ya mtumiaji wa SYSTEM. Vitambulisho hivi huhifadhiwa kwenye: `HKEY_LOCAL_MACHINE\SECURITY\Cache`

**Mimikatz** inaweza kutumiwa kutoa vitambulisho hivi vilivyohifadhiwa kwenye akiba kwa kutumia amri `lsadump::cache`.

Kwa maelezo zaidi, [chanzo](http://juggernaut.wikidot.com/cached-credentials) asilia kinatoa taarifa za kina.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>Watumiaji Wanaolindwa

Uanachama katika **kikundi cha Watumiaji Wanaolindwa** huongeza maboresho kadhaa ya usalama kwa watumiaji, na kuhakikisha viwango vya juu zaidi vya ulinzi dhidi ya wizi na matumizi mabaya ya vitambulisho:

- **Uwakilishaji wa Vitambulisho (CredSSP)**: Hata kama mpangilio wa Sera ya Kikundi wa **Kuruhusu uwakilishaji wa vitambulisho chaguomsingi** umewashwa, vitambulisho vya maandishi wazi vya Watumiaji Wanaolindwa havitahifadhiwa kwenye akiba.
- **Windows Digest**: Kuanzia **Windows 8.1 na Windows Server 2012 R2**, mfumo hautahifadhi kwenye akiba vitambulisho vya maandishi wazi vya Watumiaji Wanaolindwa, bila kujali hali ya Windows Digest.
- **NTLM**: Mfumo hautahifadhi kwenye akiba vitambulisho vya maandishi wazi vya Watumiaji Wanaolindwa wala vitendaji vya mwelekeo mmoja vya NT (NTOWF).
- **Kerberos**: Kwa Watumiaji Wanaolindwa, uthibitishaji wa Kerberos hautazalisha **funguo za DES** au **RC4**, wala kuhifadhi kwenye akiba vitambulisho vya maandishi wazi au funguo za muda mrefu baada ya kupokea Tiketi ya Awali ya Kutoa Tiketi (TGT).
- **Kuingia Bila Mtandao**: Kwa Watumiaji Wanaolindwa, kithibitishaji kilichohifadhiwa kwenye akiba hakitaundwa wakati wa kuingia au kufungua kifaa, hivyo akaunti hizi haziwezi kuingia bila mtandao.

Ulinzi huu huwashwa mara tu mtumiaji ambaye ni mwanachama wa **kikundi cha Watumiaji Wanaolindwa** anapoingia kwenye kifaa. Hii huhakikisha kuwa hatua muhimu za usalama zipo ili kulinda dhidi ya mbinu mbalimbali za kuhatarishwa kwa vitambulisho.

Kwa maelezo zaidi, rejelea [nyaraka rasmi](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group).<sup>[[10]](#references)</sup>

**Jedwali kutoka** [**kwenye nyaraka**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).<sup>[[11]](#references)</sup>

| Windows Server 2003, toleo lililotolewa kwa utengenezaji (RTM) | Windows Server 2003 SP1 na matoleo mapya zaidi | `Windows Server 2012`<br>`Windows Server 2008 R2`<br>`Windows Server 2008` | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| Waendeshaji wa Akaunti       | Waendeshaji wa Akaunti        | Waendeshaji wa Akaunti                                                             | Waendeshaji wa Akaunti            |
| Msimamizi           | Msimamizi            | Msimamizi                                                                 | Msimamizi                |
| Wasimamizi          | Wasimamizi           | Wasimamizi                                                                | Wasimamizi               |
| Waendeshaji wa Hifadhi Nakala        | Waendeshaji wa Hifadhi Nakala         | Waendeshaji wa Hifadhi Nakala                                                              | Waendeshaji wa Hifadhi Nakala             |
| Wachapishaji wa Vyeti         |                          |                                                                               |                              |
| Wasimamizi wa Kikoa           | Wasimamizi wa Kikoa            | Wasimamizi wa Kikoa                                                                 | Wasimamizi wa Kikoa                |
| Vidhibiti vya Kikoa      | Vidhibiti vya Kikoa       | Vidhibiti vya Kikoa                                                            | Vidhibiti vya Kikoa           |
| Wasimamizi wa Biashara       | Wasimamizi wa Biashara        | Wasimamizi wa Biashara                                                             | Wasimamizi wa Biashara            |
|                         |                          |                                                                               | Wasimamizi wa Funguo za Biashara        |
|                         |                          |                                                                               | Wasimamizi wa Funguo                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| Waendeshaji wa Uchapishaji         | Waendeshaji wa Uchapishaji          | Waendeshaji wa Uchapishaji                                                               | Waendeshaji wa Uchapishaji              |
|                         |                          | Vidhibiti vya Kikoa vya Kusoma Pekee                                                  | Vidhibiti vya Kikoa vya Kusoma Pekee |
| Kinakilishi              | Kinakilishi               | Kinakilishi                                                                    | Kinakilishi                   |
| Wasimamizi wa Schema           | Wasimamizi wa Schema            | Wasimamizi wa Schema                                                                 | Wasimamizi wa Schema                |
| Waendeshaji wa Seva        | Waendeshaji wa Seva         | Waendeshaji wa Seva                                                              | Waendeshaji wa Seva             |

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [CreateProcessAsPPL – kizindua mchakato cha PPL cha kiwango cha chini](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [Muundo wa STARTUPINFOEX (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList (API ya Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute (API ya Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL – usuli na mambo ya ndani](https://itm4n.github.io/lsass-runasppl/)
- [6] [Hali ya Msimamizi Mwenye Vikwazo kwa RDP](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [Vitambulisho Vilivyohifadhiwa - Wiki ya Juggernaut AppSec](http://juggernaut.wikidot.com/cached-credentials)
- [8] [Uthibitishaji wa WDigest (Microsoft TechNet)](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Dhibiti Windows Defender Credential Guard (Microsoft Learn)](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [Kikundi cha Usalama cha Watumiaji Waliolindwa (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [Kiambatisho C: Akaunti na Vikundi Vilivyolindwa katika Active Directory (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
