# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Zaštita Windows akreditiva

{{#include ../../banners/hacktricks-training.md}}

## WDigest

Protokol [WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>), uveden sa operativnim sistemom Windows XP, osmišljen je za autentifikaciju putem HTTP protokola i **podrazumevano je omogućen u operativnim sistemima Windows XP do Windows 8.0, kao i Windows Server 2003 do Windows Server 2012**. Ova podrazumevana postavka dovodi do **čuvanja lozinki u običnom tekstu u LSASS-u** (Local Security Authority Subsystem Service). Napadač može da upotrebi Mimikatz za **izvlačenje ovih akreditiva** izvršavanjem:<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

Da biste **isključili ili uključili ovu funkciju**, ključevi registratora _**UseLogonCredential**_ i _**Negotiate**_ u okviru _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ moraju biti postavljeni na „1“. Ako ovi ključevi **ne postoje ili su postavljeni na „0“**, WDigest je **onemogućen**:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>LSA zaštita (procesi zaštićeni pomoću PP i PPL)

**Zaštićeni proces (PP)** i **zaštićeni proces sa ograničenim nivoom zaštite (PPL)** predstavljaju **zaštite na nivou jezgra operativnog sistema Windows** , osmišljene da spreče neovlašćen pristup osetljivim procesima kao što je **LSASS**. Model **PP** , uveden u **Windows Vista**, prvobitno je napravljen za sprovođenje **DRM-a** i dozvoljavao je zaštitu samo binarnim datotekama potpisanim **posebnim medijskim sertifikatom** . Proces označen kao **PP** mogu da koriste samo drugi procesi koji su **takođe PP** i imaju **jednak ili viši nivo zaštite**; čak i tada, pristup je **ograničen** , osim ako nije izričito dozvoljen.

**PPL**, uveden u **Windows 8.1**, fleksibilnija je verzija modela PP. Omogućava **širu primenu** (npr. za LSASS i Defender) uvođenjem **„nivoa zaštite“** zasnovanih na polju **EKU (Enhanced Key Usage) digitalnog potpisa** . Nivo zaštite se čuva u polju `EPROCESS.Protection`, koje je struktura `PS_PROTECTION` sa sledećim elementima:
- **Tip** (`Protected` ili `ProtectedLight`)
- **Potpisnik** (npr. `WinTcb`, `Lsa`, `Antimalware` itd.)

Ova struktura je upakovana u jedan bajt i određuje **ko može da pristupi kome**:
- **Procesi sa višim vrednostima potpisnika mogu da pristupe procesima sa nižim vrednostima**
- **PPL procesi ne mogu da pristupe PP procesima**
- **Nezaštićeni procesi ne mogu da pristupe nijednom PPL/PP procesu**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>Šta treba da znate iz ofanzivne perspektive

- Kada **LSASS radi kao PPL**, pokušaji da mu se pristupi pomoću `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)` iz uobičajenog administratorskog konteksta **ne uspevaju uz grešku `0x5 (Access Denied)`**, čak i kada je `SeDebugPrivilege` omogućen.
- Možete **proveriti nivo zaštite LSASS-a** pomoću alata kao što je Process Hacker ili programski, čitanjem vrednosti `EPROCESS.Protection`.
- LSASS će obično imati `PsProtectedSignerLsa-Light` (`0x41`), čemu mogu pristupiti **samo procesi potpisani potpisnikom višeg nivoa**, kao što je `WinTcb` (`0x61` ili `0x62`).
- PPL je **ograničenje koje važi samo u korisničkom prostoru**; **kod na nivou jezgra može ga u potpunosti zaobići**.
- To što je LSASS zaštićen pomoću PPL-a **ne sprečava izvlačenje akreditiva ako možete da izvršite šel-kod u jezgru** ili **iskoristite proces sa visokim privilegijama i odgovarajućim pristupom**.
- **Postavljanje ili uklanjanje PPL-a** zahteva ponovno pokretanje ili promenu **postavki Secure Boot/UEFI-ja**, koje mogu sačuvati postavku PPL-a čak i nakon vraćanja izmena u registru.
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>Kreiranje PPL procesa pri pokretanju (dokumentovani API)

Windows nudi dokumentovani način da se zatraži nivo Protected Process Light za podređeni proces tokom kreiranja, pomoću liste proširenih atributa pri pokretanju. Ovo ne zaobilazi zahteve za potpisivanje — ciljna slika mora biti potpisana za traženu klasu potpisnika.

Osnovni tok u C/C++:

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

Napomene i ograničenja:
- Koristite `STARTUPINFOEX` sa `InitializeProcThreadAttributeList` i `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)`, a zatim prosledite `EXTENDED_STARTUPINFO_PRESENT` funkciji `CreateProcess*`.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- Vrednost zaštite `DWORD` može se postaviti na konstante kao što su `PROTECTION_LEVEL_WINTCB_LIGHT`, `PROTECTION_LEVEL_WINDOWS`, `PROTECTION_LEVEL_WINDOWS_LIGHT`, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` ili `PROTECTION_LEVEL_LSA_LIGHT`.
- Podređeni proces se pokreće kao PPL samo ako je njegova slika potpisana za tu klasu potpisnika; u suprotnom, kreiranje procesa ne uspeva, najčešće uz grešku `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)`.
- Ovo nije zaobilaženje — reč je o podržanom API-ju namenjenom ispravno potpisanim slikama. Korisno je za jačanje zaštite alata ili proveru konfiguracija zaštićenih pomoću PPL-a.

Primer komandne linije uz minimalni učitavač:<sup>[[1]](#references)</sup>
- Potpisnik za zaštitu od zlonamernog softvera: `CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- LSA-light potpisnik: `CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**Opcije za zaobilaženje PPL zaštite:**

Ako želite da izvučete podatke iz LSASS-a uprkos PPL-u, imate 3 glavne opcije:
1. **Koristite potpisani upravljački program jezgra (npr. Mimikatz + mimidrv.sys)** da biste **uklonili zastavicu zaštite LSASS-a**:

![Izlaz upravljačkog programa mimidrv za Mimikatz, koji prikazuje interakciju sa zaštitom akreditiva](../../images/mimidrv.png)

2. **Upotrebite sopstveni ranjivi upravljački program (BYOVD)** za izvršavanje prilagođenog koda jezgra i onemogućavanje zaštite. Alati kao što su **PPLKiller**, **gdrv-loader** ili **kdmapper** to omogućavaju.
3. **Ukradite postojeću LSASS ručicu** iz drugog procesa koji je već otvorio (npr. antivirusnog procesa), a zatim je **duplicirajte** u svoj proces. To je osnova tehnike `pypykatz live lsa --method handledup`.
4. **Zloupotrebite neki privilegovani proces** koji vam omogućava da učitate proizvoljan kod u njegov adresni prostor ili unutar drugog privilegovanog procesa i tako efektivno zaobiđete PPL ograničenja. Primer za ovo možete pronaći u članku [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) ili na stranici [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump).

**Проверите тренутни статус LSA заштите (PPL/PP) за LSASS**:

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

При покретању команде **`mimikatz privilege::debug sekurlsa::logonpasswords`**, вероватно ће доћи до грешке са кодом `0x00000005` због ове заштите.

- Више информација о овој провери потражите на [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## Credential Guard

**Credential Guard**, функција доступна искључиво у издањима **Windows 10 Enterprise и Education**, побољшава безбедност акредитива рачунара помоћу **виртуелног безбедног режима (VSM)** и **безбедности засноване на виртуелизацији (VBS)**. Користи проширења процесора за виртуелизацију како би изоловала кључне процесе у заштићеном меморијском простору, недоступном главном оперативном систему. Ова изолација осигурава да чак ни језгро не може да приступи меморији у VSM-у, чиме ефикасно штити акредитиве од напада као што је **pass-the-hash**. **Локални безбедносни ауторитет (LSA)** ради у овом безбедном окружењу као поуздани процес (trustlet), док процес **LSASS** у главном оперативном систему служи само за комуникацију са LSA-ом у VSM-у.

Подразумевано, **Credential Guard** није активан и организација мора ручно да га омогући. Он је кључан за побољшање безбедности од алата као што је **Mimikatz**, који су тиме ограничени у могућности извлачења акредитива. Међутим, рањивости се и даље могу искористити додавањем прилагођених **провајдера безбедносне подршке (SSP)** ради хватања акредитива у отвореном тексту током покушаја пријављивања.

Да бисте проверили да ли је **Credential Guard** активиран, може се прегледати кључ регистратора _**LsaCfgFlags**_ у оквиру _**HKLM\System\CurrentControlSet\Control\LSA**_ . Вредност „**1**“ означава активацију са **UEFI закључавањем**, „**2**“ без закључавања, док „**0**“ означава да није омогућен. Ова провера регистратора је добар показатељ, али није једини корак за омогућавање функције Credential Guard. Детаљна упутства и PowerShell скрипта за омогућавање ове функције доступни су на интернету.

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

За свеобухватно објашњење и упутства за омогућавање функције **Credential Guard** у оперативном систему Windows 10 и њено аутоматско активирање на компатибилним системима са издањима **Windows 11 Enterprise и Education (верзија 22H2)**, посетите [Microsoft-ову документацију](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage).<sup>[[9]](#references)</sup>

Додатне информације о примени прилагођених SSP-ова за хватање акредитива потражите у [овом водичу](../active-directory-methodology/custom-ssp.md).

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>RDP режим RestrictedAdmin

У издањима **Windows 8.1 и Windows Server 2012 R2** уведено је неколико нових безбедносних функција, укључујући _**режим Restricted Admin за RDP**_. Овај режим је осмишљен да побољша безбедност ублажавањем ризика повезаних са [**прослеђивањем хеша**](https://blog.ahasayen.com/pass-the-hash/).

Традиционално, приликом повезивања са удаљеним рачунаром преко RDP-а, ваши акредитиви се чувају на циљном рачунару. То представља значајан безбедносни ризик, нарочито када се користе налози са повишеним привилегијама. Међутим, увођењем _**режима Restricted Admin**_, овај ризик се знатно смањује.

Када покренете RDP везу помоћу команде **mstsc.exe /RestrictedAdmin**, аутентификација на удаљеном рачунару обавља се без чувања ваших акредитива на њему. Ovaj pristup osigurava da, u slučaju infekcije zlonamernim softverom ili ako zlonamerni korisnik dobije pristup udaljenom serveru, vaši akreditivi ne budu kompromitovani, jer nisu sačuvani na serveru.

Važno je napomenuti da se u režimu **Ograničena administracija** pri pokušajima pristupa mrežnim resursima iz RDP sesije neće koristiti vaši lični akreditivi; umesto njih koristi se **identitet računara** .

Ova funkcija predstavlja značajan korak napred u zaštiti veza sa udaljenom radnom površinom i sprečavanju otkrivanja osetljivih informacija u slučaju narušavanja bezbednosti.

![Dijagram RAM memorije u operativnom sistemu Windows u kontekstu izdvajanja akreditiva](../../images/RAM.png)

Detaljnije informacije potražite u [ovom resursu](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/).<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>Кеширани акредитиви

Windows štiti **akreditive domena** putem **lokalnog bezbednosnog autoriteta (LSA)**, koji podržava procese prijavljivanja pomoću bezbednosnih protokola kao što su **Kerberos** i **NTLM**. Jedna od ključnih funkcija operativnog sistema Windows jeste mogućnost čuvanja keširanih podataka za **poslednjih deset prijavljivanja na domen** , kako bi korisnici mogli da pristupe svojim računarima čak i kada je **kontroler domena van mreže** — što je naročito korisno za korisnike laptopova koji su često van mreže svoje kompanije.

Broj prijavljivanja čiji se podaci čuvaju u kešu može da se podesi pomoću određenog **ključa registratora ili smernica grupe**. Za prikaz ili promenu ove postavke koristi se sledeća komanda:

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

Pristup ovim akreditivima sačuvanim u kešu strogo je kontrolisan; samo nalog **SYSTEM** ima potrebne dozvole za njihov prikaz. Administratori kojima je potreban pristup ovim informacijama moraju to da urade sa privilegijama korisnika SYSTEM. Akreditivi su sačuvani na lokaciji: `HKEY_LOCAL_MACHINE\SECURITY\Cache`

**Mimikatz** se može koristiti za izdvajanje ovih akreditiva sačuvanih u kešu pomoću komande `lsadump::cache`.

Za dodatne detalje, u izvornom [materijalu](http://juggernaut.wikidot.com/cached-credentials) možete pronaći sveobuhvatne informacije.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>Zaštićeni korisnici

Članstvo u **grupi Zaštićeni korisnici** donosi nekoliko bezbednosnih poboljšanja za korisnike i pruža viši nivo zaštite od krađe i zloupotrebe akreditiva:

- **Delegiranje akreditiva (CredSSP)**: Čak i ako je omogućena postavka smernica grupe **Dozvoli delegiranje podrazumevanih akreditiva** , akreditivi članova grupe Zaštićeni korisnici u običnom tekstu neće se čuvati u kešu.
- **Windows Digest**: Počevši od verzija **Windows 8.1 i Windows Server 2012 R2**, sistem neće čuvati akreditive članova grupe Zaštićeni korisnici u običnom tekstu u kešu, bez obzira na status funkcije Windows Digest.
- **NTLM**: Sistem neće čuvati akreditive članova grupe Zaštićeni korisnici u običnom tekstu niti jednosmerne NT funkcije (NTOWF) u kešu.
- **Kerberos**: Pri Kerberos autentifikaciji članova grupe Zaštićeni korisnici neće se generisati ključevi **DES** ni **RC4**, niti će se akreditivi u običnom tekstu ili dugoročni ključevi čuvati u kešu nakon početnog pribavljanja karte za dodelu karata (TGT).
- **Prijavljivanje van mreže**: Za članove grupe Zaštićeni korisnici neće se kreirati verifikator sačuvan u kešu prilikom prijavljivanja ili otključavanja, što znači da prijavljivanje van mreže nije podržano za ove naloge.

Ove zaštite se aktiviraju čim se korisnik koji je član **grupe Zaštićeni korisnici** prijavi na uređaj. Time se obezbeđuje primena ključnih bezbednosnih mera za zaštitu od različitih načina kompromitovanja akreditiva.

Detaljnije informacije potražite u zvaničnoj [dokumentaciji](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group).<sup>[[10]](#references)</sup>

**Tabela iz** [**dokumentacije**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).<sup>[[11]](#references)</sup>

| Windows Server 2003 — izdanje za proizvodnju (RTM) | Windows Server 2003 SP1 ili noviji | `Windows Server 2012`<br>`Windows Server 2008 R2`<br>`Windows Server 2008` | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| Оператори налога       | Оператори налога        | Оператори налога                                                             | Оператори налога            |
| Администратор           | Администратор            | Администратор                                                                 | Администратор                |
| Администратори          | Администратори           | Администратори                                                                | Администратори               |
| Оператори резервне копије        | Оператори резервне копије         | Оператори резервне копије                                                              | Оператори резервне копије             |
| Издавачи сертификата         |                          |                                                                               |                              |
| Администратори домена           | Администратори домена            | Администратори домена                                                                 | Администратори домена                |
| Контролори домена      | Контролори домена       | Контролори домена                                                            | Контролори домена           |
| Администратори предузећа       | Администратори предузећа        | Администратори предузећа                                                             | Администратори предузећа            |
|                         |                          |                                                                               | Администратори кључева предузећа        |
|                         |                          |                                                                               | Администратори кључева                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| Оператери штампања         | Оператери штампања          | Оператери штампања                                                               | Оператери штампања              |
|                         |                          | Контролори домена само за читање                                                  | Контролори домена само за читање |
| Репликатор              | Репликатор               | Репликатор                                                                    | Репликатор                   |
| Administratori šeme           | Administratori šeme            | Administratori šeme                                                                 | Administratori šeme                |
| Operateri servera        | Operateri servera         | Operateri servera                                                              | Operateri servera             |

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [CreateProcessAsPPL – minimalni pokretač PPL procesa](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [Struktura STARTUPINFOEX (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL – pozadina i interni detalji](https://itm4n.github.io/lsass-runasppl/)
- [6] [Ograničeni režim administracije za RDP](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [Keširani akreditivi - Juggernaut AppSec Wiki](http://juggernaut.wikidot.com/cached-credentials)
- [8] [WDigest autentifikacija (Microsoft TechNet)](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Upravljanje uslugom Windows Defender Credential Guard (Microsoft Learn)](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [Bezbednosna grupa Protected Users (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [Dodatak C: Zaštićeni nalozi i grupe u usluzi Active Directory (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
