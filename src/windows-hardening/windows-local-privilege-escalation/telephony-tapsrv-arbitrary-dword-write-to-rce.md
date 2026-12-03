# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>Uandikaji Holela wa DWORD kupitia tapsrv hadi RCE (Hali ya Seva ya TAPI)

{{#include ../../banners/hacktricks-training.md}}

Huduma ya Windows Telephony (TapiSrv, `tapisrv.dll`) inaposanidiwa kama **seva ya TAPI**, hufichua kiolesura cha MSRPC cha **`tapsrv` kupitia bomba lenye jina la `\pipe\tapsrv`** kwa wateja wa SMB walioidhinishwa. CVE-2026-20931 katika uwasilishaji wa matukio ya kisawazishaji humwezesha mshambulizi kubadilisha kishikio kinachodaiwa kuwa cha mailslot kuwa **uandikaji unaodhibitiwa wa baiti 4 kwenye faili iliyokuwepo awali inayoweza kuandikwa na `NETWORK SERVICE`**. Mlolongo uliochapishwa hubadilisha orodha ya wasimamizi wa Telephony, kisha hufikia upakiaji wa DLL unaohitaji haki za msimamizi na kutekeleza kama `NETWORK SERVICE`.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>Eneo la Mashambulizi

- **Ufichuzi wa mbali hutokea tu ukiwezeshwa**: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing` lazima iruhusu kushiriki (au isanidiwe kupitia `TapiMgmt.msc` / `tcmsetup /c <server>`). Kwa chaguomsingi, `tapsrv` inapatikana kwenye kompyuta ya ndani pekee.
- Kiolesura: MS-TRP (`tapsrv`) kupitia **bomba lenye jina la SMB**, kwa hiyo mshambulizi anahitaji uthibitishaji halali wa SMB.
- Akaunti ya huduma: `NETWORK SERVICE` (huanzishwa mwenyewe, inapohitajika).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>Uwezo wa msingi: Kuchanganya Njia ya Mailslot → Uandikaji Holela wa DWORD
- `ClientAttach(pszDomainUser, pszMachine, ...)` huanzisha uwasilishaji wa matukio ya kisawazishaji. Katika hali ya kuvuta, huduma hufanya hivi:
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  bila kuthibitisha kuwa `pszDomainUser` ni njia ya mailslot (`\\*\MAILSLOT\...`). Njia yoyote **iliyopo katika mfumo wa faili** ambayo inaweza kuandikwa na `NETWORK SERVICE` hukubaliwa.
- Kila uandikaji wa tukio la kisawazishaji huhifadhi **`DWORD` moja = `InitContext`** (inayodhibitiwa na mshambulizi katika ombi linalofuata la `Initialize`) kwenye kishikio kilichofunguliwa, na hivyo kuwezesha **kuandika kitu chochote/mahali popote (baiti 4)**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>Kulazimisha Uandikaji Utabirika
1. **Fungua faili lengwa**: `ClientAttach` pamoja na `pszDomainUser = <existing writable path>` (k.m., `C:\Windows\TAPI\tsec.ini`).
2. Kwa kila `DWORD` ya kuandika, tekeleza mfuatano huu wa RPC dhidi ya `ClientRequest`:
   - `Initialize` (`Req_Func 47`): weka `InitContext = <4-byte value>` na `pszModuleName = DIALER.EXE` (au ingizo jingine lililo juu kwenye orodha ya kipaumbele ya kila mtumiaji).
   - `LRegisterRequestRecipient` (`Req_Func 61`): `dwRequestMode = LINEREQUESTMODE_MAKECALL`, `bEnable = 1` (husajili programu ya laini na kukokotoa upya mpokeaji aliyepewa kipaumbele cha juu zaidi).
   - `TRequestMakeCall` (`Req_Func 121`): hulazimisha `NotifyHighestPriorityRequestRecipient`, na hivyo kuzalisha tukio la kisawazishaji.
   - `GetAsyncEvents` (`Req_Func 0`): ondoa foleni/kamilisha uandikaji.
   - `LRegisterRequestRecipient` tena pamoja na `bEnable = 0` (batilisha usajili).
   - `Shutdown` (`Req_Func 86`) ili kusitisha programu ya laini.
- Udhibiti wa kipaumbele: mpokeaji wa “kipaumbele cha juu zaidi” huchaguliwa kwa kulinganisha `pszModuleName` na `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` (husomwa wakati wa kujifanya mteja). Ikihitajika, ongeza jina la moduli yako kupitia `LSetAppPriority` (`Req_Func 69`).
- Faili **lazima iwe tayari ipo** kwa sababu `OPEN_EXISTING` hutumika. Faili za kawaida zinazoweza kuandikwa na `NETWORK SERVICE`: `C:\Windows\System32\catroot2\dberr.txt`, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`, `...\MpSigStub.log`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>Kutoka Uandikaji wa DWORD hadi RCE ndani ya TapiSrv
1. **Jipe ruhusa za “msimamizi” wa Telephony**: lenga `C:\Windows\TAPI\tsec.ini` na uongeze `[TapiAdministrators]\r\n<DOMAIN\\user>=1` kwa kutumia uandishi wa baiti 4 ulioelezwa hapo juu. Anzisha kipindi **kipya** (`ClientAttach`) ili huduma isome tena INI na kuweka `ptClient->dwFlags |= 9` kwa akaunti yako.
2. **Kupakia DLL kwa wasimamizi pekee**: tuma `GetUIDllName` ukiweka `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID` na utoe njia kupitia `dwProviderFilenameOffset`. Kwa wasimamizi, huduma hutekeleza `LoadLibrary(path)` kisha huita export `TSPI_providerUIIdentify`:
   - Hufanya kazi na njia za UNC zinazoelekeza kwenye sehemu halisi ya kushiriki ya Windows SMB; baadhi ya seva za SMB za washambuliaji hushindwa kwa hitilafu ya `ERROR_SMB_GUEST_LOGON_BLOCKED`.
   - Njia mbadala: weka DLL ya ndani taratibu kwa kutumia primitive ileile ya uandishi wa baiti 4, kisha ipakie.
3. **Mzigo wa malipo**: export hutekelezwa chini ya `NETWORK SERVICE`. DLL ya msingi inaweza kuendesha `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt` na kurudisha thamani isiyo sifuri (kwa mfano, `0x1337`) ili huduma iondoe DLL kwenye kumbukumbu, na hivyo kuthibitisha utekelezaji.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>Vidokezo vya Kuimarisha Usalama / Ugunduzi
- Sakinisha sasisho la usalama la Microsoft la CVE-2026-20931. Kando na hilo, zima hali ya seva ya TAPI isipohitajika na uzuie ufikiaji wa mbali kwa `\pipe\tapsrv`.
- Tekeleza uthibitishaji wa nafasi ya majina ya mailslot (`\\*\MAILSLOT\`) kabla ya kufungua njia zilizotolewa na mteja.
- Weka ACL za `C:\Windows\TAPI\tsec.ini` kuwa na vizuizi vikali na ufuatilie mabadiliko; toa tahadhari kwa miito ya `GetUIDllName` inayopakia njia zisizo chaguomsingi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Nani yuko kwenye simu? Kutumia vibaya RCE katika Huduma ya Telephony ya Windows (CVE-2026-20931)](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Kituo cha Majibu ya Usalama cha Microsoft — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
