# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>Telephony tapsrv Arbitrêre DWORD-skrywing na RCE (TAPI-bedienermodus)

{{#include ../../banners/hacktricks-training.md}}

Wanneer die Windows-telefoniediens (TapiSrv, `tapisrv.dll`) as ’n **TAPI-bediener** opgestel is, stel dit die **`tapsrv` MSRPC-koppelvlak via die `\pipe\tapsrv`-benoemde pyp** aan geverifieerde SMB-kliënte beskikbaar. CVE-2026-20931 in asinkrone gebeurtenisaflewering stel ’n aanvaller in staat om ’n sogenaamde mailslot-handvatsel te omskep in ’n **beheerde 4-greep-skrywing na ’n bestaande lêer wat deur `NETWORK SERVICE` geskryf kan word**. Die gepubliseerde aanvalsketting skryf oor die telefonie-administrateurlys, bereik daarna ’n DLL-laaiaksie wat slegs vir administrateurs beskikbaar is, en voer kode uit as `NETWORK SERVICE`.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>Aanvalsoppervlak

- **Slegs op afstand blootgestel wanneer dit geaktiveer is**: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing` moet deling toelaat (of via `TapiMgmt.msc` / `tcmsetup /c <server>` opgestel wees). By verstek is `tapsrv` slegs plaaslik beskikbaar.
- Koppelvlak: MS-TRP (`tapsrv`) via ’n **SMB-benoemde pyp**, dus benodig die aanvaller geldige SMB-verifikasie.
- Diensrekening: `NETWORK SERVICE` (handmatige aanvang, op aanvraag).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>Primitief: Verwarring oor die mailslot-pad → Arbitrêre DWORD-skrywing
- `ClientAttach(pszDomainUser, pszMachine, ...)` inisialiseer asinkrone gebeurtenisaflewering. In trekmodus doen die diens die volgende:
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  sonder om te bevestig dat `pszDomainUser` ’n mailslot-pad is (`\\*\MAILSLOT\...`). Enige **bestaande lêerstelselpad** waarop `NETWORK SERVICE` kan skryf, word aanvaar.
- Elke asinkrone gebeurtenisskrywing stoor ’n enkele **`DWORD` = `InitContext`** (wat deur die aanvaller beheer word in die daaropvolgende `Initialize`-versoek) na die oopgemaakte handvatsel, wat **skryf-wat/skryf-waar (4 grepe)** moontlik maak.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>Dwing deterministiese skrywings af
1. **Maak die teikenlêer oop**: `ClientAttach` met `pszDomainUser = <existing writable path>` (bv. `C:\Windows\TAPI\tsec.ini`).
2. Voer vir elke `DWORD` wat geskryf moet word, hierdie RPC-volgorde teen `ClientRequest` uit:
   - `Initialize` (`Req_Func 47`): stel `InitContext = <4-byte value>` en `pszModuleName = DIALER.EXE` in (of ’n ander inskrywing boaan die prioriteitslys per gebruiker).
   - `LRegisterRequestRecipient` (`Req_Func 61`): `dwRequestMode = LINEREQUESTMODE_MAKECALL`, `bEnable = 1` (registreer die lynprogram en herbereken die ontvanger met die hoogste prioriteit).
   - `TRequestMakeCall` (`Req_Func 121`): dwing `NotifyHighestPriorityRequestRecipient` af en genereer die asinkrone gebeurtenis.
   - `GetAsyncEvents` (`Req_Func 0`): haal die skrywing uit die tou en voltooi dit.
   - `LRegisterRequestRecipient` weer, met `bEnable = 0` (deregistreer).
   - `Shutdown` (`Req_Func 86`) om die lynprogram af te sluit.
- Prioriteitsbeheer: die ontvanger met die “hoogste prioriteit” word gekies deur `pszModuleName` met `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` te vergelyk (gelees terwyl die kliënt nageboots word). Indien nodig, voeg jou modulenaam by via `LSetAppPriority` (`Req_Func 69`).
- Die lêer **moet reeds bestaan** , omdat `OPEN_EXISTING` gebruik word. Algemene lêers waarop `NETWORK SERVICE` kan skryf: `C:\Windows\System32\catroot2\dberr.txt`, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`, `...\MpSigStub.log`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>Van DWORD-skrywing tot RCE binne TapiSrv
1. **Gee jouself Telephony-“admin”-regte**: teiken `C:\Windows\TAPI\tsec.ini` en voeg `[TapiAdministrators]\r\n<DOMAIN\\user>=1` by met die 4-greep-skryfbewerkings hierbo. Begin ’n **nuwe** sessie (`ClientAttach`) sodat die diens die INI-lêer weer lees en `ptClient->dwFlags |= 9` vir jou rekening instel.
2. **DLL-laai slegs vir administrateurs**: stuur `GetUIDllName` met `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID` en verskaf ’n pad via `dwProviderFilenameOffset`. Vir administrateurs voer die diens `LoadLibrary(path)` uit en roep dan die uitvoer `TSPI_providerUIIdentify` aan:
   - Werk met UNC-paaie na ’n regte Windows-SMB-lêerdeling; sommige aanvaller-SMB-bedieners misluk met `ERROR_SMB_GUEST_LOGON_BLOCKED`.
   - Alternatief: plaas stadig ’n plaaslike DLL met dieselfde 4-greep-skryfprimitief, en laai dit dan.
3. **Vrag**: die uitvoer word onder `NETWORK SERVICE` uitgevoer. ’n Minimale DLL kan `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt` laat loop en ’n nie-nulwaarde (bv. `0x1337`) teruggee sodat die diens die DLL ontlaai, wat bevestig dat dit uitgevoer is.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>Notas oor verharding / opsporing
- Installeer die Microsoft-sekuriteitsopdatering vir CVE-2026-20931. Skakel TAPI-bedienermodus onafhanklik hiervan af, tensy dit nodig is, en blokkeer afstandtoegang tot `\pipe\tapsrv`.
- Dwing validering van die mailslot-naamruimte af (`\\*\MAILSLOT\`) voordat paaie wat deur kliënte verskaf is, oopgemaak word.
- Beperk ACL’s op `C:\Windows\TAPI\tsec.ini` en monitor veranderinge; waarsku oor `GetUIDllName`-aanroepe wat nie-verstekpaaie laai.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Wie is aan die lyn? Ontginning van RCE in Windows Telephony Service (CVE-2026-20931)](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Microsoft-sekuriteitsreaksiesentrum — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
