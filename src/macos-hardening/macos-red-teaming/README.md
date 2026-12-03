# <span class="translation-source-anchor" id="macos-red-teaming"></span>macOS 레드 팀 활동

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="abusing-mdms"></span>MDM 악용

- JAMF Pro: `jamf checkJSSConnection`
- Kandji

관리 플랫폼에 액세스할 수 있는 **관리자 자격 증명을 탈취**하면, 악성 코드를 컴퓨터에 배포해 **잠재적으로 모든 컴퓨터를 침해할 수 있습니다** .

macOS 환경에서 레드 팀 활동을 하려면 MDM의 작동 방식에 대해 어느 정도 이해하고 있는 것이 좋습니다.


{{#ref}}
macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="using-mdm-as-a-c2"></span>MDM을 C2로 사용하기

MDM에는 프로파일을 설치, 조회 또는 제거하고, 애플리케이션을 설치하며, 로컬 관리자 계정을 만들고, 펌웨어 암호를 설정하고, FileVault 키를 변경할 권한이 있을 수 있습니다...

자체 MDM을 실행하려면 **공급업체가 서명한 CSR**이 필요합니다. [**https://mdmcert.download/**](https://mdmcert.download/)를 통해 발급받을 수 있는지 시도해 볼 수 있습니다. Apple 기기용 자체 MDM을 실행하려면 [**MicroMDM**](https://github.com/micromdm/micromdm)을 사용할 수 있습니다.

MDM 등록만으로 관리 서버의 TLS 인증서가 신뢰할 수 있는 CA가 되거나 앱 서명용 ID가 부여되지는 **않습니다** . 서버에서 사설 CA를 사용하는 경우, 등록 프로파일이나 별도의 신뢰 프로파일에 루트 및 중간 인증서를 포함해야 합니다. MDM 인증에 사용되는 클라이언트 ID는 별도의 인증서입니다.<sup>[[7]](#references)</sup>

다운로드한 MDM 등록 프로파일(`.mobileconfig`)은 **시스템 설정 → 일반 → 기기 관리**에서 열고 승인해야 합니다. 루트 권한으로 설치한 `.pkg`에 넣거나 Safari에서 연 ZIP 파일에 포함하는 것만으로는 최신 Mac이 자동으로 등록되지 않습니다. [구성 프로파일의 작동 방식](../macos-auto-start-locations.md#configuration-profiles-mobileconfig)을 참조하세요.<sup>[[8]](#references)</sup>

설정 지원 중에 이루어지는 자동 기기 등록은 별도의 절차입니다. 다른 선행 조건은 [다른 조직의 기기를 불법 등록하는 방법](macos-mdm/enrolling-devices-in-other-organisations.md)을 참조하세요.<sup>[[9]](#references)</sup>

**Mythic 에이전트 Orthrus**는 이 기법을 사용합니다.

### <span class="translation-source-anchor" id="deploying-a-package-through-a-controlled-mdm"></span>제어 중인 MDM을 통해 패키지 배포하기

**macOS 26 이상을 실행하는 감독 대상 Mac**에서는 MDM 서비스를 제어하면 시스템 범위에서 `com.apple.configuration.package` 선언을 사용할 수 있습니다.<sup>[[10]](#references)</sup> 패키지에는 기기가 확인할 수 있는 서명이 있어야 합니다. 하지만 해당 앱에는 별도의 Developer ID 서명이 필요하지 않습니다. Gatekeeper는 기기 관리로 설치된 앱을 검사하지 않습니다.<sup>[[11]](#references)</sup> 신뢰할 수 있는 서버 TLS 인증서만으로는 패키지 서명에 필요한 개인 키나 서명 권한을 얻을 수 없습니다. 해당 패키지 서명에 필요한 개인 키나 서명 권한을 운영자에게 제공하지는 않습니다.<sup>[[11]](#references)[[12]](#references)</sup>

서명된 테스트 패키지를 빌드하고, 다이제스트를 계산한 다음, 패키지와 `ManifestURL` plist를 모두 HTTPS를 통해 공개합니다. 매니페스트에는 URL과 SHA-256이 포함된 `software-package` 에셋 하나와, 고유한 `bundle-identifier` 및 `bundle-version`이 필요합니다.<sup>[[11]](#references)</sup> 그런 다음 해당 매니페스트 URL과 `InstallBehavior.Install`을 `Required`로 설정한 패키지 선언을 전송합니다. 설치 여부나 오류를 확인하려면 상태 항목 `package.list`를 확인하세요.<sup>[[10]](#references)[[11]](#references)</sup>

```bash
pkgbuild --component ./Test.app --install-location /Applications --sign "Package Signing Certificate" ./Test.pkg
shasum -a 256 ./Test.pkg
```

최소 필수 설치 선언은 MDM 서비스를 통해 제출되며, 다음과 같은 형태입니다(URL과 두 UUID를 바꾸세요).<sup>[[10]](#references)</sup>

```json
{
  "Type": "com.apple.configuration.package",
  "Identifier": "11111111-1111-4111-8111-111111111111",
  "ServerToken": "22222222-2222-4222-8222-222222222222",
  "Payload": {
    "ManifestURL": "https://mdm.example.org/TestPackage.plist",
    "InstallBehavior": {"Install": "Required"}
  }
}
```

### <span class="translation-source-anchor" id="abusing-jamf-pro"></span>JAMF PRO 악용

JAMF는 **사용자 지정 스크립트** (시스템 관리자가 개발한 스크립트), **네이티브 페이로드** (로컬 계정 생성, EFI 암호 설정, 파일/프로세스 모니터링 등) 및 **MDM** (기기 구성, 기기 인증서 등)을 실행할 수 있습니다.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="jamf-self-enrolment"></span>JAMF 셀프 등록

`https://<company-name>.jamfcloud.com/enroll/` 같은 페이지로 이동하여 **셀프 등록이 활성화되어 있는지** 확인하세요. 활성화되어 있다면 **접근을 위해 자격 증명을 요청할 수 있습니다**.

비밀번호 스프레이 공격을 수행하려면 [**JamfSniper.py**](https://github.com/WithSecureLabs/Jamf-Attack-Toolkit/blob/master/JamfSniper.py) 스크립트를 사용할 수 있습니다.

또한 올바른 자격 증명을 찾은 후 다음 양식을 이용해 다른 사용자 이름을 무차별 대입할 수 있습니다.

![JAMF PRO 악용 - JAMF 셀프 등록: 또한 올바른 자격 증명을 찾은 후 다음 양식을 이용해 다른 사용자 이름을 무차별 대입할 수 있습니다](<../../images/image (107).png>)

#### <span class="translation-source-anchor" id="jamf-device-authentication"></span>JAMF 기기 인증

<figure><img src="../../images/image (167).png" alt=""><figcaption></figcaption></figure>

**`jamf`** 바이너리에는 키체인을 여는 비밀 값이 들어 있었으며, 발견 당시 이 값은 모든 사람이 **공유**하고 있었습니다. 값은 다음과 같았습니다: **`jk23ucnq91jfu9aj`**.<sup>[[5]](#references)</sup>\
또한 jamf는 **`/Library/LaunchAgents/com.jamf.management.agent.plist`** 에서 **LaunchDaemon**으로 **지속 실행**됩니다.

#### <span class="translation-source-anchor" id="jamf-device-takeover"></span>JAMF 기기 탈취

**JSS** (Jamf Software Server) **URL**은 **`jamf`** 가 사용할 주소이며, 위치는 **`/Library/Preferences/com.jamfsoftware.jamf.plist`** 입니다.\
이 파일에는 기본적으로 URL이 들어 있습니다:

```bash
plutil -convert xml1 -o - /Library/Preferences/com.jamfsoftware.jamf.plist

[...]
	<key>is_virtual_machine</key>
	<false/>
	<key>jss_url</key>
	<string>https://subdomain-company.jamfcloud.com/</string>
	<key>last_management_framework_change_id</key>
	<integer>4</integer>
[...]
```

따라서 공격자는 설치 시 이 파일을 **덮어쓰는** 악성 패키지(`pkg`)를 배포해 **URL을 Typhon 에이전트의 Mythic C2 리스너로 설정**하고, 이를 통해 JAMF를 C2로 악용할 수 있습니다.

```bash
# After changing the URL you could wait for it to be reloaded or execute:
sudo jamf policy -id 0

# TODO: There is an ID, maybe it's possible to have the real jamf connection and another one to the C2
```

#### <span class="translation-source-anchor" id="jamf-impersonation"></span>JAMF 사칭

기기와 JMF 간의 **통신을 사칭**하려면 다음이 필요합니다:

- 기기의 **UUID** : `ioreg -d2 -c IOPlatformExpertDevice | awk -F" '/IOPlatformUUID/{print $(NF-1)}'`
- 기기 인증서가 들어 있는 `/Library/Application\ Support/Jamf/JAMF.keychain`의 **JAMF 키체인**

이 정보를 사용해 **도난당한** 하드웨어 **UUID**를 사용하고 **SIP가 비활성화된** **VM을 만드세요** , **JAMF 키체인을** 넣은 다음 Jamf **에이전트**에 **후킹을** 걸어 정보를 탈취합니다.

#### <span class="translation-source-anchor" id="secrets-stealing"></span>비밀 정보 탈취

<figure><img src="../../images/image (1025).png" alt=""><figcaption><p>a</p></figcaption></figure>

Jamf를 통해 관리자가 실행하려는 **사용자 지정 스크립트**가 `/Library/Application Support/Jamf/tmp/`에 **배치되고 실행된 뒤 삭제**되므로, 해당 위치를 모니터링할 수도 있습니다. 이러한 스크립트에는 **자격 증명이 포함되어 있을 수 있습니다**.

그러나 **자격 증명**이 이러한 스크립트에 **매개변수**로 전달될 수 있으므로, (루트 권한이 없어도) `ps aux | grep -i jamf`를 모니터링해야 합니다.

[**JamfExplorer.py**](https://github.com/WithSecureLabs/Jamf-Attack-Toolkit/blob/master/JamfExplorer.py) 스크립트는 새 파일이 추가되는 것과 새 프로세스 인수를 감지할 수 있습니다.

### <span class="translation-source-anchor" id="macos-remote-access"></span>macOS 원격 액세스

또한 **MacOS**의 "특수" **네트워크** **프로토콜**에 관해서는:


{{#ref}}
../macos-security-and-privilege-escalation/macos-protocols.md
{{#endref}}

## Active Directory

경우에 따라 **MacOS 컴퓨터가 AD에 연결되어 있는** 것을 확인할 수 있습니다. 이 경우 평소처럼 Active Directory를 **열거**해야 합니다. 다음 페이지에서 **도움말**을 찾아보세요:


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}


{{#ref}}
../../windows-hardening/active-directory-methodology/
{{#endref}}


{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/
{{#endref}}

도움이 될 수 있는 **로컬 MacOS 도구**로는 `dscl`도 있습니다:

```bash
dscl "/Active Directory/[Domain]/All Domains" ls /
```

또한 AD를 자동으로 열거하고 Kerberos를 다룰 수 있도록 MacOS용으로 준비된 도구도 있습니다:

- [**Machound**](https://github.com/XMCyber/MacHound): MacHound는 Bloodhound 감사 도구의 확장 기능으로, MacOS 호스트에서 Active Directory 관계를 수집하고 데이터베이스에 입력할 수 있습니다.<sup>[[2]](#references)</sup>
- [**Bifrost**](https://github.com/its-a-feature/bifrost): Bifrost는 macOS에서 Heimdal krb5 API와 상호작용하도록 설계된 Objective-C 프로젝트입니다. 이 프로젝트는 대상에 다른 프레임워크나 패키지를 설치할 필요 없이 네이티브 API를 사용하여 macOS 기기의 Kerberos 보안 테스트를 개선하는 것을 목표로 합니다.
- [**Orchard**](https://github.com/its-a-feature/Orchard): Active Directory를 열거하는 JavaScript for Automation(JXA) 도구입니다.

### <span class="translation-source-anchor" id="domain-information"></span>도메인 정보

```bash
echo show com.apple.opendirectoryd.ActiveDirectory | scutil
```

### <span class="translation-source-anchor" id="users"></span>사용자

MacOS 사용자는 세 가지 유형으로 나뉩니다:

- **로컬 사용자** — 로컬 OpenDirectory 서비스에서 관리하며 Active Directory와 어떤 방식으로도 연결되어 있지 않습니다.
- **네트워크 사용자** — 인증을 위해 DC 서버에 연결해야 하는 임시 Active Directory 사용자입니다.
- **모바일 사용자** — 자격 증명과 파일을 로컬에 백업해 두는 Active Directory 사용자입니다.

사용자 및 그룹에 관한 로컬 정보는 _/var/db/dslocal/nodes/Default._ 폴더에 저장됩니다.\
예를 들어 _mark_ 라는 사용자의 정보는 _/var/db/dslocal/nodes/Default/users/mark.plist_ 에 저장되고, _admin_ 그룹의 정보는 _/var/db/dslocal/nodes/Default/groups/admin.plist_ 에 저장됩니다.

HasSession 및 AdminTo 엣지 외에도 **MacHound는 Bloodhound 데이터베이스에 세 가지 새 엣지를 추가합니다** :<sup>[[2]](#references)</sup>

- **CanSSH** - 호스트에 SSH로 접속할 수 있는 엔터티
- **CanVNC** - 호스트에 VNC로 접속할 수 있는 엔터티
- **CanAE** - 호스트에서 AppleEvent 스크립트를 실행할 수 있는 엔터티

```bash
#User enumeration
dscl . ls /Users
dscl . read /Users/[username]
dscl "/Active Directory/TEST/All Domains" ls /Users
dscl "/Active Directory/TEST/All Domains" read /Users/[username]
dscacheutil -q user

#Computer enumeration
dscl "/Active Directory/TEST/All Domains" ls /Computers
dscl "/Active Directory/TEST/All Domains" read "/Computers/[compname]$"

#Group enumeration
dscl . ls /Groups
dscl . read "/Groups/[groupname]"
dscl "/Active Directory/TEST/All Domains" ls /Groups
dscl "/Active Directory/TEST/All Domains" read "/Groups/[groupname]"

#Domain Information
dsconfigad -show
```

자세한 정보: [https://its-a-feature.github.io/posts/2018/01/Active-Directory-Discovery-with-a-Mac/](https://its-a-feature.github.io/posts/2018/01/Active-Directory-Discovery-with-a-Mac/)<sup>[[3]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="computer-password"></span>Computer$ 비밀번호

비밀번호 가져오기:

```bash
bifrost --action askhash --username [name] --password [password] --domain [domain]
```

시스템 키체인에서 **`Computer$`** 비밀번호에 액세스할 수 있습니다.

### <span class="translation-source-anchor" id="over-pass-the-hash"></span>해시 오버패스

특정 사용자 및 서비스에 대한 TGT 가져오기:

```bash
bifrost --action asktgt --username [user] --domain [domain.com] \
       --hash [hash] --enctype [enctype] --keytab [/path/to/keytab]
```

TGT를 가져온 후 다음을 사용해 현재 세션에 주입할 수 있습니다:

```bash
bifrost --action asktgt --username test_lab_admin \
       --hash CF59D3256B62EE655F6430B0F80701EE05A0885B8B52E9C2480154AFA62E78 \
       --enctype aes256 --domain test.lab.local
```

### Kerberoasting

```bash
bifrost --action asktgs --spn [service] --domain [domain.com] \
       --username [user] --hash [hash] --enctype [enctype]
```

획득한 서비스 티켓으로 다른 컴퓨터의 공유에 액세스할 수 있는지 시도할 수 있습니다:

```bash
smbutil view //computer.fqdn
mount -t smbfs //server/folder /local/mount/point
```

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>키체인 액세스

키체인에는 민감한 정보가 들어 있을 가능성이 매우 높으며, 프롬프트를 생성하지 않고 액세스할 수 있다면 레드팀 활동을 진행하는 데 도움이 될 수 있습니다:


{{#ref}}
macos-keychain.md
{{#endref}}

## <span class="translation-source-anchor" id="external-services"></span>외부 서비스

MacOS 레드팀 활동은 일반적인 Windows 레드팀 활동과 다릅니다. 일반적으로 **MacOS는 여러 외부 플랫폼과 직접 통합되어 있기 때문**입니다. 일반적인 MacOS 구성에서는 **OneLogin 동기화 자격 증명으로 컴퓨터에 액세스하고, OneLogin을 통해 여러 외부 서비스** (예: github, aws...)에 액세스합니다.

## <span class="translation-source-anchor" id="misc-red-team-techniques"></span>기타 레드팀 기법

### Safari

Safari에서 파일을 다운로드할 때 "안전한" 파일이면 **자동으로 열립니다**. 예를 들어 **zip 파일을 다운로드하면** 자동으로 압축이 풀립니다:<sup>[[1]](#references)</sup>

<figure><img src="../../images/image (226).png" alt=""><figcaption></figcaption></figure>



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Gone Apple Pickin': 2021년 MacOS 환경 레드팀 활동 - Cedric Owens (DEF CON 29)](https://www.youtube.com/watch?v=IiMladUbL6E)
- [2] [MacHound 소개: macOS Active Directory 기반 공격을 위한 솔루션](https://medium.com/xm-cyber/introducing-machound-a-solution-to-macos-active-directory-based-attacks-2a425f0a22b6)
- [3] [its-a-feature - 도메인 열거 명령(dscl / net / ldapsearch에 해당하는 명령)](https://gist.github.com/its-a-feature/1a34f597fb30985a2742bb16116e74e0)
- [4] [다크 사이드로 오세요. 사과가 있습니다: macOS 관리를 악용하기](https://www.youtube.com/watch?v=pOQOh07eMxY)
- [5] [OBTS v3.0: "Jamf 구성에 대한 공격자 관점" - Luke Roberts / Calum Hall](https://www.youtube.com/watch?v=ju1IYWUv4ZA)
- [6] [Mac에서 Active Directory 검색 - its-a-feature](https://its-a-feature.github.io/posts/2018/01/Active-Directory-Discovery-with-a-Mac/)
- [7] [Apple — 기기 관리 서비스 및 기기의 인증서 관리](https://developer.apple.com/documentation/devicemanagement/managing-certificates-for-device-management-services-and-devices)
- [8] [Apple — Mac에서 구성 프로파일 사용](https://support.apple.com/en-gb/guide/mac-help/mh35561/mac)
- [9] [Apple — 기기 관리 등록 프로파일 배포](https://developer.apple.com/documentation/devicemanagement/deploying-device-management-enrollment-profiles)
- [10] [Apple — 패키지 선언](https://developer.apple.com/documentation/devicemanagement/package)
- [11] [Apple — 패키지 설치](https://developer.apple.com/documentation/devicemanagement/installing-packages)
- [12] [Apple — ID](https://developer.apple.com/documentation/security/identities)
{{#include ../../banners/hacktricks-training.md}}
