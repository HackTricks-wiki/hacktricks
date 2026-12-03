# <span class="translation-source-anchor" id="kerberos-double-hop-problem"></span>Kerberos 더블 홉 문제

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="introduction"></span>소개

공격자가 예를 들어 **PowerShell**/**WinRM**을 사용해 **두 홉**에 걸쳐 **Kerberos 인증**을 시도할 때 Kerberos "더블 홉" 문제가 발생합니다.

**인증**에 **Kerberos**를 사용하면 **자격 증명**이 **메모리**에 캐시되지 **않습니다.** 따라서 mimikatz를 실행해도 사용자가 프로세스를 실행 중인 경우조차 해당 컴퓨터에서 사용자의 **자격 증명을 찾을 수 없습니다.**

Kerberos로 연결할 때는 다음 단계가 진행되기 때문입니다.<sup>[[1]](#references)</sup>

1. User1이 자격 증명을 제공하면 **도메인 컨트롤러**가 User1에게 Kerberos **TGT**를 반환합니다.
2. User1은 **TGT**를 사용해 **연결할** 서버에 대한 **서비스 티켓**을 요청합니다.
3. User1은 **Server1**에 **연결**하고 **서비스 티켓**을 제공합니다.
4. **Server1**에는 User1의 **자격 증명**이나 User1의 **TGT**가 캐시되어 있지 **않습니다.** 따라서 Server1에서 User1이 두 번째 서버에 로그인하려고 하면 **인증할 수 없습니다.**

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>무제약 위임

PC에서 **제약 없는 위임**이 활성화되어 있으면 이런 문제가 발생하지 않습니다. **서버**가 해당 서버에 액세스하는 각 사용자의 **TGT**를 **가져오기** 때문입니다. 또한 제약 없는 위임을 사용하면 이를 통해 **도메인 컨트롤러를 침해할** 수도 있습니다.\
[**제약 없는 위임 페이지에서 자세히 알아보기**](unconstrained-delegation.md).

### CredSSP

이 문제를 해결하는 또 다른 방법은 [**보안상 상당히 취약한**](https://docs.microsoft.com/en-us/powershell/module/microsoft.wsman.management/enable-wsmancredssp?view=powershell-7) **자격 증명 보안 지원 공급자**를 사용하는 것입니다. Microsoft의 설명은 다음과 같습니다.

> CredSSP 인증은 로컬 컴퓨터의 사용자 자격 증명을 원격 컴퓨터에 위임합니다. 이러한 방식은 원격 작업의 보안 위험을 높입니다. 원격 컴퓨터가 침해된 경우 자격 증명이 해당 컴퓨터로 전달되면 이를 사용해 네트워크 세션을 제어할 수 있습니다.

보안상의 이유로 운영 시스템, 민감한 네트워크 및 유사한 환경에서는 **CredSSP**를 비활성화하는 것이 좋습니다. **CredSSP**가 활성화되어 있는지 확인하려면 `Get-WSManCredSSP` 명령을 실행할 수 있습니다. 이 명령을 사용하면 **CredSSP 상태를 확인**할 수 있으며, **WinRM**이 활성화되어 있다면 원격으로도 실행할 수 있습니다.

```bash
Invoke-Command -ComputerName bizintel -Credential ta\redsuit -ScriptBlock {
    Get-WSManCredSSP
}
```

### <span class="translation-source-anchor" id="remote-credential-guard-rcg"></span>원격 자격 증명 보호(RCG)

**원격 자격 증명 보호**는 사용자의 TGT를 최초 워크스테이션에 유지하면서도 RDP 세션이 다음 홉에서 새 Kerberos 서비스 티켓을 요청할 수 있도록 합니다. **컴퓨터 구성 > 관리 템플릿 > 시스템 > 자격 증명 위임 > 원격 서버에 자격 증명 위임 제한**을 사용하도록 설정하고 **원격 자격 증명 보호 필요**를 선택한 다음, CredSSP로 대체하는 대신 `mstsc.exe /remoteGuard /v:server1`를 사용해 연결합니다.

Microsoft는 Windows 11 22H2 이상에서 다중 홉 액세스에 RCG가 작동하지 않는 문제를 **2024년 4월 누적 업데이트** (KB5036896/KB5036899/KB5036894)가 나올 때까지 해결하지 못했습니다. 클라이언트와 중간 서버에 패치를 적용하지 않으면 두 번째 홉도 계속 실패합니다.<sup>[[5]](#references)</sup> 빠른 핫픽스 확인:

```powershell
("KB5036896","KB5036899","KB5036894") | ForEach-Object {
    Get-HotFix -Id $_ -ErrorAction SilentlyContinue
}
```

해당 빌드를 설치하면 RDP 홉에서 첫 번째 서버에 재사용 가능한 암호를 노출하지 않고도 다운스트림 Kerberos 인증 요청을 처리할 수 있습니다.

## <span class="translation-source-anchor" id="workarounds"></span>해결 방법

### <span class="translation-source-anchor" id="invoke-command"></span>명령 호출

이중 홉 문제를 해결하기 위해 중첩된 `Invoke-Command`를 사용하는 방법을 소개합니다. 이 방법은 문제를 직접 해결하지는 않지만 특별한 구성을 할 필요 없이 우회할 수 있게 해줍니다. 이 방법을 사용하면 처음 공격하는 시스템에서 실행한 PowerShell 명령이나 첫 번째 서버에 이미 설정된 PS-Session을 통해 보조 서버에서 명령(`hostname`)을 실행할 수 있습니다. 방법은 다음과 같습니다.<sup>[[2]](#references)</sup>

```bash
$cred = Get-Credential ta\redsuit
Invoke-Command -ComputerName bizintel -Credential $cred -ScriptBlock {
    Invoke-Command -ComputerName secdev -Credential $cred -ScriptBlock {hostname}
}
```

또는 첫 번째 서버와 PS-Session을 설정한 다음 `Invoke-Command`에서 `$cred`를 사용하는 방법도 제안합니다. 이렇게 하면 작업을 중앙에서 관리할 수 있습니다.

### <span class="translation-source-anchor" id="register-pssession-configuration"></span>PSSession 구성 등록

이중 홉 문제를 우회하는 방법으로 `Register-PSSessionConfiguration`과 `Enter-PSSession`을 함께 사용하는 방법이 있습니다. 이 방법은 `evil-winrm`과는 다른 접근 방식이 필요하며 이중 홉 제한의 영향을 받지 않는 세션을 사용할 수 있습니다.<sup>[[3]](#references)[[4]](#references)</sup>

```bash
Register-PSSessionConfiguration -Name doublehopsess -RunAsCredential domain_name\username
Restart-Service WinRM
Enter-PSSession -ConfigurationName doublehopsess -ComputerName TARGET_PC -Credential domain_name\username
klist
```

### <span class="translation-source-anchor" id="portforwarding"></span>포트 포워딩

중간 대상 서버의 로컬 관리자 권한이 있으면 포트 포워딩을 통해 최종 서버로 요청을 보낼 수 있습니다. `netsh`를 사용해 포트 포워딩 규칙을 추가하고, 포워딩된 포트를 허용하는 Windows 방화벽 규칙도 추가할 수 있습니다.<sup>[[2]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenport=5446 listenaddress=10.35.8.17 connectport=5985 connectaddress=10.35.8.23
netsh advfirewall firewall add rule name=fwd dir=in action=allow protocol=TCP localport=5446
```

#### winrs.exe

WinRM 요청을 포워딩할 때 `winrs.exe`를 사용할 수 있습니다. PowerShell 모니터링이 우려되는 경우 탐지 가능성이 더 낮은 선택지일 수 있습니다.<sup>[[2]](#references)</sup> 아래 명령은 사용 방법을 보여줍니다:

```bash
winrs -r:http://bizintel:5446 -u:ta\redsuit -p:2600leet hostname
```

### OpenSSH

첫 번째 서버에 OpenSSH를 설치하면 이중 홉 문제를 우회할 수 있으며, 특히 점프 박스 환경에서 유용합니다. 이 방법을 사용하려면 CLI에서 OpenSSH for Windows를 설치하고 설정해야 합니다. 암호 인증을 사용하도록 구성하면 중간 서버가 사용자를 대신해 TGT를 가져올 수 있습니다.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="openssh-installation-steps"></span>OpenSSH 설치 단계

1. 최신 OpenSSH 릴리스 ZIP 파일을 다운로드해 대상 서버로 옮깁니다.
2. 압축을 풀고 `Install-sshd.ps1` 스크립트를 실행합니다.
3. 포트 22를 열도록 방화벽 규칙을 추가하고 SSH 서비스가 실행 중인지 확인합니다.

`Connection reset` 오류를 해결하려면 OpenSSH 디렉터리에 대한 읽기 및 실행 권한을 모든 사용자에게 허용하도록 권한을 변경해야 할 수 있습니다.

```bash
icacls.exe "C:\Users\redsuit\Documents\ssh\OpenSSH-Win64" /grant Everyone:RX /T
```

### <span class="translation-source-anchor" id="lsa-whisperer-cachelogon-advanced"></span>LSA Whisperer CacheLogon(고급)

**LSA Whisperer** (2024)는 `msv1_0!CacheLogon` 패키지 호출을 노출하여, 새 세션을 `LogonUser`로 만드는 대신 이미 존재하는 *네트워크 로그온*에 알려진 NT 해시를 주입할 수 있게 합니다. WinRM/PowerShell이 홉 #1에서 이미 연 로그온 세션에 해시를 주입하면, 해당 호스트는 명시적 자격 증명을 저장하거나 추가 4624 이벤트를 생성하지 않고도 홉 #2에 인증할 수 있습니다.<sup>[[6]](#references)</sup>

1. LSASS 내부에서 코드 실행 권한을 확보합니다(PPL을 비활성화하거나 악용하거나, 직접 제어하는 실습용 VM에서 실행).
2. 로그온 세션을 열거하고(예: `lsa.exe sessions`), 원격 연결 컨텍스트에 해당하는 LUID를 확보합니다.
3. NT 해시를 미리 계산해 `CacheLogon`에 전달한 뒤, 작업이 끝나면 삭제합니다.

```powershell
lsa.exe cachelogon --session 0x3e4 --domain ta --username redsuit --nthash a7c5480e8c1ef0ffec54e99275e6e0f7
lsa.exe cacheclear --session 0x3e4
```

캐시를 채운 후 홉 #1에서 `Invoke-Command`/`New-PSSession`을 다시 실행합니다. 그러면 LSASS가 주입된 해시를 재사용해 두 번째 홉의 Kerberos/NTLM 챌린지에 응답하므로, 더블 홉 제약을 깔끔하게 우회할 수 있습니다. 단점은 텔레메트리 부담이 커진다는 점(LSASS 내부 코드 실행)입니다. 따라서 CredSSP/RCG가 허용되지 않는 까다로운 환경에서만 사용하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Kerberos 더블 홉 이해하기 - Microsoft Community Hub](https://techcommunity.microsoft.com/t5/ask-the-directory-services-team/understanding-kerberos-double-hop/ba-p/395463?lightbox-message-images-395463=102145i720503211E78AC20)
- [2] [Kerberos 더블 홉 우회 방법](https://posts.slayerlabs.com/double-hop/)
- [3] [PowerShell 원격 다중 홉을 위한 또 다른 해결책](https://learn.microsoft.com/en-gb/archive/blogs/sergey_babkins_blog/another-solution-to-multi-hop-powershell-remoting)
- [4] [CredSSP 없이 PowerShell 다중 홉 문제 해결하기](https://4sysops.com/archives/solve-the-powershell-multi-hop-problem-without-using-credssp/)
- [5] [2024년 4월 9일—KB5036896(OS 빌드 17763.5696)](https://support.microsoft.com/en-au/topic/april-9-2024-kb5036896-os-build-17763-5696-efb580f1-2ce4-4695-b76c-d2068a00fb92)
- [6] [LSA 위스퍼러](https://specterops.io/blog/2024/04/17/lsa-whisperer/)

{{#include ../../banners/hacktricks-training.md}}
