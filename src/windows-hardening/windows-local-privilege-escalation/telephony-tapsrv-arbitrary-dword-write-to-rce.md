# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>전화 통신 tapsrv 임의 DWORD 쓰기를 통한 RCE(TAPI 서버 모드)

{{#include ../../banners/hacktricks-training.md}}

Windows 전화 통신 서비스(TapiSrv, `tapisrv.dll`)를 **TAPI 서버**로 구성하면, 인증된 SMB 클라이언트에 **`tapsrv` MSRPC 인터페이스를 `\pipe\tapsrv` 명명된 파이프를 통해** 노출합니다. 비동기 이벤트 전달의 CVE-2026-20931을 악용하면 공격자는 메일슬롯 핸들로 추정되는 것을 **`NETWORK SERVICE`가 쓸 수 있는 기존 파일에 대한 제어 가능한 4바이트 쓰기**로 전환할 수 있습니다. 공개된 공격 체인은 전화 통신 관리자 목록을 덮어쓴 다음, 관리자 전용 DLL 로드를 유도하고 `NETWORK SERVICE` 권한으로 코드를 실행합니다.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>공격 표면

- **원격 노출은 활성화된 경우에만 해당**: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing`에서 공유를 허용해야 합니다(또는 `TapiMgmt.msc` / `tcmsetup /c <server>`를 통해 구성). 기본적으로 `tapsrv`는 로컬에서만 사용할 수 있습니다.
- 인터페이스: SMB **명명된 파이프**를 통한 MS-TRP(`tapsrv`)이므로 공격자에게 유효한 SMB 인증 정보가 필요합니다.
- 서비스 계정: `NETWORK SERVICE`(수동 시작, 요청 시 실행).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>기본 동작: 메일슬롯 경로 혼동 → 임의 DWORD 쓰기
- `ClientAttach(pszDomainUser, pszMachine, ...)`는 비동기 이벤트 전달을 초기화합니다. 풀 모드에서 서비스는 다음을 수행합니다.
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  `pszDomainUser`가 메일슬롯 경로(`\\*\MAILSLOT\...`)인지 확인하지 않습니다. `NETWORK SERVICE`가 쓸 수 있는 **기존 파일 시스템 경로**라면 무엇이든 허용됩니다.
- 각 비동기 이벤트 쓰기는 열린 핸들에 단일 **`DWORD` = `InitContext`** (후속 `Initialize` 요청에서 공격자가 제어)을 저장하여 **쓰기 값/쓰기 위치 제어(4바이트)** 를 가능하게 합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>결정적 쓰기 수행
1. **대상 파일 열기**: `pszDomainUser = <existing writable path>`를 사용해 `ClientAttach`를 호출합니다(예: `C:\Windows\TAPI\tsec.ini`).
2. 쓸 각 `DWORD`에 대해 `ClientRequest`를 대상으로 다음 RPC 시퀀스를 실행합니다.
   - `Initialize`(`Req_Func 47`): `InitContext = <4-byte value>`를 설정하고 `pszModuleName = DIALER.EXE`를 지정합니다(또는 사용자별 우선순위 목록에서 앞쪽에 있는 다른 항목).
   - `LRegisterRequestRecipient`(`Req_Func 61`): `dwRequestMode = LINEREQUESTMODE_MAKECALL`, `bEnable = 1`(회선 앱을 등록하고 최우선 수신자를 다시 계산합니다).
   - `TRequestMakeCall`(`Req_Func 121`): `NotifyHighestPriorityRequestRecipient`를 강제로 호출해 비동기 이벤트를 생성합니다.
   - `GetAsyncEvents`(`Req_Func 0`): 쓰기를 대기열에서 꺼내 완료합니다.
   - `LRegisterRequestRecipient`를 다시 호출하되 `bEnable = 0`으로 설정합니다(등록 해제).
   - 회선 앱을 정리하려면 `Shutdown`(`Req_Func 86`)을 호출합니다.
- 우선순위 제어: “최우선” 수신자는 `pszModuleName`을 `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall`와 비교해 선택됩니다(클라이언트를 가장하는 동안 읽음). 필요한 경우 `LSetAppPriority`(`Req_Func 69`)를 사용해 모듈 이름을 추가합니다.
- **파일이 이미 존재해야 합니다** . `OPEN_EXISTING`을 사용하기 때문입니다. `NETWORK SERVICE`가 쓸 수 있는 일반적인 후보: `C:\Windows\System32\catroot2\dberr.txt`, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`, `...\MpSigStub.log`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>DWORD 쓰기에서 TapiSrv 내부 RCE까지
1. **Telephony “admin” 권한을 자신에게 부여**: `C:\Windows\TAPI\tsec.ini`를 대상으로 위의 4바이트 쓰기를 사용해 `[TapiAdministrators]\r\n<DOMAIN\\user>=1`를 추가합니다. **새** 세션(`ClientAttach`)을 시작하면 서비스가 INI 파일을 다시 읽고 계정에 `ptClient->dwFlags |= 9`를 설정합니다.
2. **관리자 전용 DLL 로드**: `GetUIDllName`을 `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID`와 함께 보내고 `dwProviderFilenameOffset`를 통해 경로를 제공합니다. 관리자 권한일 경우 서비스는 `LoadLibrary(path)`를 실행한 다음 `TSPI_providerUIIdentify` 내보내기 함수를 호출합니다:
   - 실제 Windows SMB 공유에 대한 UNC 경로에서 작동합니다. 일부 공격자 SMB 서버에서는 `ERROR_SMB_GUEST_LOGON_BLOCKED` 오류가 발생합니다.
   - 대안: 동일한 4바이트 쓰기 프리미티브를 사용해 로컬 DLL을 천천히 기록한 다음 로드합니다.
3. **페이로드**: 내보내기 함수는 `NETWORK SERVICE` 권한으로 실행됩니다. 최소한의 DLL은 `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt`를 실행하고 0이 아닌 값(예: `0x1337`)을 반환할 수 있으며, 그러면 서비스가 DLL을 언로드해 코드 실행을 확인할 수 있습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>보안 강화 / 탐지 참고 사항
- CVE-2026-20931에 대한 Microsoft 보안 업데이트를 설치합니다. 별도로, 필요하지 않다면 TAPI 서버 모드를 비활성화하고 `\pipe\tapsrv`에 대한 원격 액세스를 차단합니다.
- 클라이언트가 제공한 경로를 열기 전에 메일슬롯 네임스페이스를 검증합니다(`\\*\MAILSLOT\`).
- `C:\Windows\TAPI\tsec.ini`의 ACL을 엄격히 제한하고 변경 사항을 모니터링합니다. 기본 경로가 아닌 경로를 로드하는 `GetUIDllName` 호출은 경고를 발생시키도록 합니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [누가 전화를 걸고 있는가? Windows Telephony Service의 RCE 취약점 악용(CVE-2026-20931)](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Microsoft 보안 대응 센터 — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
