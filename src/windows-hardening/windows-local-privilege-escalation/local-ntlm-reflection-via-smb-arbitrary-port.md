# <span class="translation-source-anchor" id="local-ntlm-reflection-via-smb-arbitrary-port"></span>SMB 임의 포트를 통한 로컬 NTLM 리플렉션

{{#include ../../banners/hacktricks-training.md}}

최신 Windows 빌드에는 **대체 TCP 포트용 SMB 클라이언트 지원**이 도입되었습니다. 공격자가 다음을 수행할 수 있으면 이 기능을 악용해 **로컬 NTLM 인증**을 **SYSTEM 로컬 권한 상승**으로 이어지게 할 수 있습니다.<sup>[[1]](#references)</sup>

1. 공격자가 제어하는 리스너의 **445가 아닌 포트**에 SMB 연결을 엽니다.
2. 해당 TCP 연결을 유지합니다.
3. **권한이 있는 로컬 클라이언트**가 **동일한 SMB 공유 경로**에 액세스하도록 유도합니다.
4. 그 결과 발생한 **로컬 NTLM 인증**을 시스템의 실제 SMB 서비스로 릴레이합니다.

이는 **CVE-2026-24294**의 기반이 되는 기본 공격 기법으로, **2026년 3월**에 패치되었습니다.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="why-it-works"></span>작동하는 이유

기존 CMTI / 직렬화된 SPN 리플렉션 기법은 여기에서 다룹니다.

{{#ref}}
../ntlm/README.md
{{#endref}}

이 새로운 변형에는 마샬링된 호스트 이름이 **필요하지 않습니다** . 대신 두 가지 SMB 클라이언트 동작을 악용합니다.<sup>[[1]](#references)</sup>

- **대체 포트 지원**은 **Windows 11 24H2** 및 **Windows Server 2025**에서 제공되며, 사용자에게는 다음을 통해 노출됩니다.`net use \\host\share /tcpport:<port>`
- **SMB 연결 재사용 / 멀티플렉싱**: 여러 인증된 세션이 동일한 TCP 연결을 사용할 수 있습니다.

즉, 권한이 낮은 사용자가 먼저 SMB 클라이언트에서 높은 포트의 공격자 SMB 서버로 TCP 연결을 만든 다음, 권한이 있는 서비스가 **정확히 동일한 UNC 경로**에 액세스하도록 유도할 수 있습니다. Windows가 기존 TCP 연결을 재사용하기로 결정하면, 권한 있는 사용자의 NTLM 교환이 공격자가 제어하는 전송 경로를 통해 전송되므로 로컬 SMB 서버로 릴레이할 수 있습니다.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="preconditions"></span>전제 조건

- 대상은 SMB 대체 포트를 지원해야 합니다.<sup>[[2]](#references)</sup>
  - **Windows 11 24H2** 이상
  - **Windows Server 2025** 이상
- 공격자는 지정한 높은 포트에서 로컬 또는 원격 SMB 서버를 실행할 수 있어야 합니다.
- 공격자는 권한이 있는 서비스가 UNC 경로에 액세스하도록 유도할 수 있어야 합니다.
- 권한 있는 인증은 **로컬 NTLM 인증**이어야 합니다.
- 대상은 릴레이 공격이 가능해야 합니다.<sup>[[1]](#references)</sup>
  - Synacktiv은 기본 설정의 **Windows Server 2025**에서 작동한다고 보고했습니다.
  - 해당 공격 체인은 아웃바운드 SMB 서명이 기본적으로 강제되는 **Windows 11 24H2**에서는 작동하**지 않**았습니다

## <span class="translation-source-anchor" id="userland-and-internals"></span>사용자 영역과 내부 동작

명령줄에서는 이 기능이 간단해 보입니다:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

프로그래밍 방식으로는 클라이언트가 문서화되지 않은 `WNetAddConnection4W`의 `lpUseOptions` 데이터를 사용합니다. 관련 옵션은 전송 매개변수를 뜻하는 `TraP`이며, 결국 FSCTL을 통해 커널 SMB 클라이언트에 전달되어 `mrxsmb`에서 구문 분석됩니다.<sup>[[1]](#references)[[3]](#references)</sup>

중요한 실무상 참고 사항:<sup>[[1]](#references)</sup>

- **UNC 구문에는 여전히 포트 필드가 없습니다**
- **`net use`는 로그온 세션별로 적용됩니다**
- 이 우회가 여전히 작동하는 이유는 **TCP 연결과 SMB 세션이 별개의 객체이기 때문입니다**
- 익스플로잇이 SMB 클라이언트의 기존 TCP 연결 재사용에 의존한다면 **동일한 공유 경로**를 재사용해야 합니다

## <span class="translation-source-anchor" id="exploitation-flow"></span>악용 흐름

### <span class="translation-source-anchor" id="1-create-the-attacker-controlled-smb-transport"></span>1. 공격자가 제어하는 SMB 전송 설정

높은 포트에서 SMB 서버를 실행하고 Windows가 해당 서버에 연결하도록 합니다:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

서버는 예를 들어 `user:user`처럼 사용자가 제어하는 임의의 자격 증명 쌍을 허용할 수 있습니다. 이 단계의 목적은 아직 권한을 상승시키는 것이 아니라, Windows SMB 클라이언트가 수신 대기 서버에 재사용 가능한 TCP 연결을 열고 유지하게 하는 것입니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2-coerce-a-privileged-service-to-the-same-unc-path"></span>2. 권한이 있는 서비스를 동일한 UNC 경로로 유도

**PetitPotam**과 같은 유도 기법을 사용해 **동일한** `\\192.168.56.3\share` 경로에 연결하도록 합니다. 유도된 클라이언트에 높은 권한이 있고 대상 이름이 로컬(`localhost` 또는 로컬 IP/호스트 이름)이면 Windows는 **NTLM 로컬 인증**을 수행합니다.

TCP 연결이 재사용되므로, 이 권한 있는 NTLM 교환은 실제 로컬 SMB 서버로 직접 전달되는 대신 공격자의 SMB 서비스로 전송됩니다.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="3-relay-the-privileged-authentication-back-to-local-smb"></span>3. 권한 있는 인증을 로컬 SMB로 릴레이

공격자가 제어하는 SMB 서비스는 권한 있는 NTLM 교환을 `ntlmrelayx.py`로 전달하고, 이 도구는 이를 해당 컴퓨터의 실제 SMB 수신기로 릴레이해 `NT AUTHORITY\SYSTEM` 계정의 세션을 획득합니다.<sup>[[1]](#references)</sup>

공개된 기술 문서에서 사용된 일반적인 도구:<sup>[[1]](#references)</sup>

- 재사용된 TCP 연결을 통해 권한 있는 인증을 받기 위한 사용자 지정 포트의 `smbserver.py`
- 캡처한 NTLM을 로컬 SMB로 릴레이하는 `ntlmrelayx.py`
- 권한 있는 인증을 강제로 유도하는 `PetitPotam.exe` 또는 다른 유도 기법

## <span class="translation-source-anchor" id="operator-notes"></span>실행자 참고 사항

- 이는 **로컬 권한 상승** 기법이지, 일반적인 원격 릴레이 수법이 아닙니다<sup>[[1]](#references)</sup>
- 공격자가 제어하는 SMB 서비스는 공유를 연결하는 데 원래 사용된 **동일한 TCP 연결**에서 권한 있는 인증을 처리해야 합니다<sup>[[1]](#references)</sup>
- 강제로 유도한 액세스가 **다른 공유 경로**에 연결되면 Windows가 다른 연결을 설정할 수 있으며, 체인이 끊어집니다<sup>[[1]](#references)</sup>
- 임의 포트 단계가 작동하더라도 SMB 서명 요구 사항 때문에 릴레이가 실패할 수 있습니다<sup>[[1]](#references)</sup>
- Kerberos 자료만 있거나 로컬 NTLM을 강제로 사용하게 할 수 없다면, 이 특정 변형만으로는 충분하지 않습니다<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="detection-and-hardening"></span>탐지 및 보안 강화

- **2026년 3월 패치 화요일**의 **CVE-2026-24294** 패치를 적용하세요<sup>[[4]](#references)</sup>
- **기본값이 아닌 SMB 포트**를 사용하는 `net use` 또는 `New-SmbMapping`을 감시하세요<sup>[[1]](#references)</sup>
- 워크스테이션이나 서버에서 **높은 TCP 포트**로 나가는 비정상적인 SMB 트래픽에 경고를 설정하세요<sup>[[1]](#references)</sup>
- **EFSRPC / PetitPotam 방식** 트리거와 같은 강제 유도 기회를 검토하세요<sup>[[1]](#references)</sup>
- 가능하면 SMB 서명을 적용하세요. Synacktiv는 이 조치가 Windows 11 24H2에서 릴레이를 차단했다고 구체적으로 언급합니다<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Synacktiv - SYSTEM 셸을 위한 Windows 인증 리플렉션 완화 우회 - 1부](https://www.synacktiv.com/en/publications/bypassing-windows-authentication-reflection-mitigations-for-system-shells-part-1.html)
- [2] [Microsoft Learn - Windows Server 2025의 대체 SMB 포트 구성](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ports)
- [3] [Microsoft Learn - WNetAddConnection4W](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetaddconnection4w)
- [4] [MSRC - CVE-2026-24294](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-24294)

{{#include ../../banners/hacktricks-training.md}}
