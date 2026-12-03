# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>macOS 네트워크 서비스 및 프로토콜

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>원격 액세스 서비스

macOS 시스템에 원격으로 액세스할 때 흔히 사용하는 서비스입니다.<sup>[[11]](#references)</sup>\
이 서비스는 `System Settings` --> `Sharing`<sup>[[1]](#references)</sup>에서 활성화하거나 비활성화할 수 있습니다.

- **VNC**(“화면 공유”라고도 함, tcp:5900)
- **SSH**(“원격 로그인”이라고도 함, tcp:22)
- **Apple Remote Desktop** (ARD, “원격 관리”라고도 함, tcp:3283, tcp:5900)
- **AppleEvent**(“원격 Apple 이벤트”라고도 함, tcp:3031)

다음 명령을 실행해 활성화된 서비스가 있는지 확인합니다.

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>로컬에서 공유 구성 열거하기

Mac에서 이미 로컬 코드 실행 권한을 확보했다면, 수신 대기 중인 소켓만 확인하지 말고 **구성된 상태를 확인**하세요. `systemsetup`과 `launchctl`을 통해 서비스가 관리상 활성화되어 있는지 대체로 확인할 수 있고, `kickstart`와 `system_profiler`는 실제 ARD/공유 구성을 확인하는 데 유용합니다.

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>ARD 침투 테스트

Apple Remote Desktop(ARD)은 macOS에 맞게 조정된 [가상 네트워크 컴퓨팅(VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing)의 확장 버전으로, 추가 기능을 제공합니다. ARD의 주목할 만한 취약점은 제어 화면 암호의 인증 방식으로, 암호의 처음 8자만 사용한다는 점입니다. 따라서 기본 속도 제한이 없어 Hydra나 [GoRedShell](https://github.com/ahhh/GoRedShell/) 같은 도구를 이용한 [무차별 대입 공격](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html)에 취약합니다.<sup>[[2]](#references)</sup>

취약한 인스턴스는 **nmap**의 `vnc-info` 스크립트를 사용해 식별할 수 있습니다. `VNC Authentication (2)`을 지원하는 서비스는 암호가 8자로 잘려 사용되므로 무차별 대입 공격에 특히 취약합니다.

권한 상승, GUI 액세스, 사용자 모니터링 등의 관리 작업을 위해 ARD를 활성화하려면 다음 명령을 사용합니다.

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARD는 관찰, 제어 공유, 전체 제어 등 다양한 제어 수준을 제공하며, 사용자 암호를 변경한 후에도 세션이 유지됩니다. 또한 Unix 명령을 직접 전송할 수 있으며, 관리 사용자 권한으로 명령을 루트 권한에서 실행합니다. 작업 예약 및 원격 Spotlight 검색도 주요 기능으로, 여러 컴퓨터에서 민감한 파일을 원격으로 검색하면서 시스템에 미치는 영향을 줄일 수 있습니다.

운영자 관점에서 **Monterey 12.1 이상에서는 관리되는 기기의 원격 활성화 절차가 변경되었습니다** . 이미 피해자의 MDM을 제어하고 있다면, Apple의 `EnableRemoteDesktop` 명령을 사용하는 것이 최신 시스템에서 원격 데스크톱 기능을 활성화하는 가장 깔끔한 방법인 경우가 많습니다. 이미 호스트에 발판을 마련했다면 명령줄에서 ARD 권한을 검사하거나 재구성하는 데 `kickstart`를 여전히 유용하게 사용할 수 있습니다.

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Apple 화면 공유(RFB 003.889 / 보안 유형 36)의 사전 인증 파일 복사 악용

최근 `screensharingd` 관련 연구에 따르면 Apple 화면 공유는 항상 기존 VNC 인증 방식만 사용하는 것은 아닙니다. 최신 빌드는 **RFB `003.889`** 를 사용하고 **보안 유형 `36`** 을 알립니다. 이 방식에서는 **SRP**로 먼저 인증하며, `ccsrp_server_verify_session`가 성공한 뒤에만 **ChaCha20-Poly1305**가 설정됩니다. 공개된 보고서에는 이 버그가 **macOS Tahoe 26.6** (**2026년 7월 27일**)에서 수정된 것으로 나와 있습니다.<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

기억해 둘 만한 패턴은 **오래된 상태값을 이용한 파서 우회**입니다. 4바이트 길이를 성공적으로 읽은 뒤에는 크기 초과 또는 오류가 발생하는 모든 분기에서 새 오류를 반환해야 합니다. 영향을 받는 빌드에서는 빅엔디안 SRP 프레임 길이 **`>= 32768`** 때문에 거부 경로가 이전 `NetBufferRead` 성공 값(`0`)을 재사용합니다. 따라서 비밀번호 증명이 수행되지 않았고 전송 암호화도 설정되지 않았는데 호출 측에서는 세션을 인증된 것으로 처리합니다. 읽지 않은 바이트가 공유 소켓 버퍼에 남아 있으므로 공격자는 **잘못된 SRP 데이터와 인증 후 RFB 메시지를 하나의 TCP 버스트에 파이프라이닝**하여 이를 **암호화되지 않은 인증 트래픽**으로 파싱하게 만들 수 있습니다.<sup>[[8]](#references)</sup>

우회가 성공하면 Apple의 독점 **파일 복사** 메시지 **`0x22`** 는 `screensharingd`가 루트 권한으로 실행되기 때문에 **루트 권한의 파일 읽기/쓰기 수단**이 됩니다.<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`: 임의 파일 읽기
- `kind=2` / `StartFileReceive`: 임의 파일 쓰기
- 서로 다른 `sid` 값을 사용하면 한 연결에서 여러 트랜잭션을 파이프라이닝할 수 있습니다.
- `kind=101`(`NewItem`)에서 일반 파일을 나타내려면 바이트 `14` / `arg[0]`을 `0x01`로 설정하고, 페이로드 오프셋 `+42`에는 **0이 아닌** 빅엔디안 파일 크기를, 페이로드 오프셋 `+0x5a`에는 원하는 Unix 모드를 설정합니다(crontab을 대상으로 한다면 `0600`).

쓰기 가능한 경로를 이용한 흥미로운 쓰기 후 권한 상승 경로로는 **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`**, **`/var/root/.ssh/authorized_keys`** 가 있습니다. **SIP는 인증 우회나 루트 권한 파일 읽기를 막지 못하지만**, **`/var/at`** 같은 일부 대상에 대한 쓰기는 차단하므로 cron을 이용한 실행은 SIP가 비활성화된 경우에만 가능합니다. SIP가 기본적으로 활성화된 호스트에서는 즉각적인 코드 실행보다 **"권한 있는 프로세스가 자동으로 사용하는 파일에 루트 권한으로 쓰기"** 를 염두에 두세요.<sup>[[8]](#references)</sup>

같은 연구에서 드러난 또 다른 SRP 주의점은 서버가 **`A mod N != 0`** (RFC 5054에 규정됨)을 검증해야 한다는 것입니다. `A > 0`만 검증해서는 안 됩니다. **`A = N`** 을 허용하면 공유 비밀을 0으로 만들 수 있어 비밀번호 검증이 무력화됩니다.<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**탐지 아이디어**

- 첫 SRP 프레임 길이가 **`>= 32768`** 인 보안 유형 `36` 세션
- SRP 증명에 성공하거나 암호가 설정되기 전에 암호화되지 않은 **`0x22`** 파일 복사 트래픽 처리를 시작하는 세션
- **TCP/5900**에 대해 짧은 연결 재시도를 반복하면서 한 버스트에 여러 파일 복사 `sid` 값을 전송하는 경우
- 화면 공유에 노출된 후 **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`** 가 예기치 않게 생성되거나, 화면 공유에 노출된 후 **`/var/root/.ssh/authorized_keys`** 가 예기치 않게 생성되는 경우

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Apple 원격 이벤트(RAE / EPPC) 침투 테스트

Apple은 최신 시스템 설정에서 이 기능을 **원격 응용 프로그램 스크립팅**이라고 부릅니다. 내부적으로는 `com.apple.AEServer` 서비스를 통해 **TCP/3031**에서 **EPPC**를 사용하여 **Apple 이벤트 관리자**를 원격으로 노출합니다. Palo Alto의 Unit 42는 이 기능을 실용적인 **macOS 측면 이동** 수단으로 다시 주목했습니다. 유효한 자격 증명과 활성화된 RAE 서비스만 있으면 공격자가 원격 Mac에서 스크립트로 제어할 수 있는 응용 프로그램을 조작할 수 있기 때문입니다.<sup>[[6]](#references)</sup>

유용한 점검:

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

대상 시스템에서 이미 관리자/root 권한이 있고 이를 활성화하려는 경우:

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

다른 Mac에서 기본 연결 테스트:

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

실제로 악용 사례는 Finder에만 국한되지 않습니다. 필요한 Apple 이벤트를 받아들이는 모든 **스크립트 가능한 앱**이 원격 공격 표면이 되므로, 내부 macOS 네트워크에서 자격 증명을 탈취한 뒤 RAE가 특히 주목할 만합니다.

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>최근 화면 공유/ARD 취약점(2023~2025년)

| 연도 | CVE | 구성 요소 | 영향 | 수정 버전 |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|화면 공유|세션 렌더링 오류로 인해 *잘못된* 데스크톱이나 윈도우가 전송되어 민감한 정보가 유출될 수 있음|macOS Sonoma 14.2.1(2023년 12월) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|화면 공유 서버|상태 관리 문제로 인해 화면 공유 권한이 있는 사용자가 **다른 사용자의 화면**을 볼 수 있음|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1(2024년 10~12월) <sup>[[7]](#references)</sup>|

**보안 강화 팁**

* *화면 공유*/*원격 관리*가 꼭 필요하지 않을 때는 비활성화합니다.
* macOS를 최신 보안 업데이트가 적용된 상태로 유지합니다(Apple은 일반적으로 최신 주요 버전 3개에 대한 보안 수정 사항을 제공합니다).
* 가능하면 **강력한 암호**를 사용하고 *또한* *“VNC 뷰어가 암호로 화면을 제어하도록 허용”* 옵션을 **비활성화**합니다.
* 인터넷에 TCP 5900/3283을 노출하는 대신 VPN 뒤에 서비스를 둡니다.
* 응용 프로그램 방화벽 규칙을 추가해 `ARDAgent`를 로컬 서브넷으로 제한합니다:

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Bonjour 프로토콜

Apple이 설계한 기술인 Bonjour를 사용하면 **같은 네트워크에 있는 기기들이 서로 제공하는 서비스를 감지**할 수 있습니다. Rendezvous, **Zero Configuration** 또는 Zeroconf라고도 하는 이 기술을 사용하면 기기가 TCP/IP 네트워크에 연결하고 **IP 주소를 자동으로 선택**하며 다른 네트워크 기기에 서비스를 브로드캐스트할 수 있습니다.

Bonjour가 제공하는 제로 구성 네트워킹을 통해 기기는 다음을 수행할 수 있습니다:

- DHCP 서버가 없어도 **IP 주소를 자동으로 할당받습니다** .
- DNS 서버 없이 **이름을 주소로 변환**합니다.
- 네트워크에서 사용 가능한 **서비스를 검색**합니다.

Bonjour를 사용하는 기기는 **169.254/16 범위의 IP 주소**를 자체 할당하고, 네트워크에서 주소가 고유한지 확인합니다. Mac은 이 서브넷의 라우팅 테이블 항목을 유지하며, `netstat -rn | grep 169` 명령으로 확인할 수 있습니다.

DNS의 경우 Bonjour는 **Multicast DNS(mDNS) 프로토콜**을 사용합니다. mDNS는 **5353/UDP 포트**에서 작동하며, **표준 DNS 쿼리**를 사용하되 **멀티캐스트 주소 224.0.0.251**를 대상으로 합니다. 이 방식은 네트워크에서 대기 중인 모든 기기가 쿼리를 수신하고 응답할 수 있도록 하여, 해당 기기의 레코드를 업데이트하는 데 도움을 줍니다.

네트워크에 연결되면 각 기기는 일반적으로 **.local**로 끝나는 이름을 직접 선택합니다. 이 이름은 호스트 이름을 바탕으로 하거나 무작위로 생성될 수 있습니다.

네트워크 내 서비스 검색은 **DNS 서비스 검색(DNS-SD)** 을 통해 이루어집니다. DNS-SD는 DNS SRV 레코드 형식을 활용하고 **DNS PTR 레코드**를 사용해 여러 서비스를 나열할 수 있게 합니다. 특정 서비스를 찾는 클라이언트는 `<Service>.<Domain>`에 대한 PTR 레코드를 요청합니다. 해당 서비스를 여러 호스트에서 이용할 수 있는 경우, `<Instance>.<Service>.<Domain>` 형식의 PTR 레코드 목록을 응답으로 받습니다.

`dns-sd` 유틸리티는 **네트워크 서비스를 검색하고 알리는 데** 사용할 수 있습니다. 사용 예시는 다음과 같습니다:

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>SSH 서비스 검색

네트워크에서 SSH 서비스를 검색하려면 다음 명령을 사용합니다:

```bash
dns-sd -B _ssh._tcp
```

이 명령은 \_ssh.\_tcp 서비스의 검색을 시작하고 타임스탬프, 플래그, 인터페이스, 도메인, 서비스 유형 및 인스턴스 이름 등의 세부 정보를 출력합니다.

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>HTTP 서비스 알리기

HTTP 서비스를 알리려면 다음을 사용할 수 있습니다:

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

이 명령은 포트 80에서 경로가 `/index.html`인 "Index"라는 HTTP 서비스를 등록합니다.

이어서 네트워크에서 HTTP 서비스를 검색하려면:

```bash
dns-sd -B _http._tcp
```

서비스가 시작되면 네트워크에 자신의 존재를 멀티캐스트하여 서브넷의 모든 기기에 이용 가능 상태를 알립니다. 이러한 서비스에 관심 있는 기기는 요청을 보낼 필요 없이 알림을 수신하기만 하면 됩니다.

더 사용하기 쉬운 인터페이스를 원한다면, Apple App Store에서 제공되는 **Discovery - DNS-SD Browser** 앱으로 로컬 네트워크에서 제공되는 서비스를 시각화할 수 있습니다.

또는 `python-zeroconf` 라이브러리를 사용해 서비스를 탐색하고 찾는 사용자 지정 스크립트를 작성할 수 있습니다. [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) 스크립트는 `_http._tcp.local.` 서비스를 검색하고 추가되거나 제거된 서비스를 출력하는 서비스 브라우저를 만드는 방법을 보여 줍니다:

```python
from zeroconf import ServiceBrowser, Zeroconf

class MyListener:

    def remove_service(self, zeroconf, type, name):
        print("Service %s removed" % (name,))

    def add_service(self, zeroconf, type, name):
        info = zeroconf.get_service_info(type, name)
        print("Service %s added, service info: %s" % (name, info))

zeroconf = Zeroconf()
listener = MyListener()
browser = ServiceBrowser(zeroconf, "_http._tcp.local.", listener)
try:
    input("Press enter to exit...\n\n")
finally:
    zeroconf.close()
```

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>macOS 전용 Bonjour 탐색

macOS 네트워크에서는 대상에 직접 접근하지 않고 **원격 관리 인터페이스**를 찾을 때 Bonjour가 가장 간편한 방법인 경우가 많습니다. Apple Remote Desktop 자체도 Bonjour를 통해 클라이언트를 검색할 수 있으므로, 동일한 검색 데이터가 공격자에게도 유용합니다.

```bash
# Enumerate every advertised service type first
dns-sd -B _services._dns-sd._udp local

# Then look for common macOS admin surfaces
dns-sd -B _rfb._tcp local      # Screen Sharing / VNC
dns-sd -B _ssh._tcp local      # Remote Login
dns-sd -B _eppc._tcp local     # Remote Apple Events / EPPC

# Resolve a specific instance to hostname, port and TXT data
dns-sd -L "<Instance>" _rfb._tcp local
dns-sd -L "<Instance>" _eppc._tcp local
```

보다 폭넓은 **mDNS 스푸핑, 사칭 및 서브넷 간 검색** 기법은 전용 페이지를 참조하세요:

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>네트워크에서 Bonjour 열거하기

* **Nmap NSE** – 단일 호스트가 광고하는 서비스 검색:

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  `dns-service-discovery` 스크립트는 `_services._dns-sd._udp.local` 쿼리를 보내고 광고된 각 서비스 유형을 열거합니다. 

* **mdns_recon** – 유니캐스트 쿼리에 응답하는 *잘못 구성된* mDNS 응답기를 찾기 위해 전체 주소 범위를 스캔하는 Python 도구입니다(서브넷/WAN을 넘어 연결 가능한 장치를 찾는 데 유용):

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  이 명령은 로컬 링크 외부에서 Bonjour를 통해 SSH를 노출하는 호스트를 반환합니다. 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>보안 고려 사항 및 최근 취약점(2024~2025년)

| 연도 | CVE | 심각도 | 문제 | 패치 적용 버전 |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|보통|*mDNSResponder*의 논리 오류로 인해 조작된 패킷이 **서비스 거부**를 유발할 수 있었습니다.|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0(2024년 9월) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|높음|*mDNSResponder*의 정확성 문제를 악용해 **로컬 권한 상승**을 일으킬 수 있었습니다.|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5(2025년 5월) <sup>[[5]](#references)</sup>|

**완화 지침**

1. UDP 5353을 *링크 로컬* 범위로 제한하세요. 무선 컨트롤러, 라우터 및 호스트 기반 방화벽에서 차단하거나 속도 제한을 적용하세요.
2. 서비스 검색이 필요하지 않은 시스템에서는 Bonjour를 완전히 비활성화하세요:

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. Bonjour를 내부적으로 사용해야 하지만 네트워크 경계를 넘어서는 안 되는 환경에서는 *AirPlay 수신기* 프로파일 제한(MDM)이나 mDNS 프록시를 사용하세요.
4. **시스템 무결성 보호(SIP)** 를 활성화하고 macOS를 최신 상태로 유지하세요. 위의 두 취약점은 신속하게 패치되었지만, 완전한 보호를 위해 SIP가 활성화되어 있어야 했습니다.

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Bonjour 비활성화

보안상의 우려나 기타 이유로 Bonjour를 비활성화해야 하는 경우 다음 명령을 사용하면 됩니다:

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [맥 해커 핸드북](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx - macOS 레드팀 활동 206: ARD(Apple 원격 데스크톱 프로토콜)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - macOS 측면 이동: 고유하고 널리 사용되는 기법 및 실제 사례](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Apple 지원 - macOS Sonoma 14.7.2의 보안 콘텐츠 정보](https://support.apple.com/en-us/121840)
- [8] [Apple 화면 공유 사전 인증 RCE](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Apple 지원 - macOS Tahoe 26.6의 보안 콘텐츠 정보](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - TLS 인증을 위한 보안 원격 암호(SRP) 프로토콜 사용](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [맥 악성코드 분석의 기술, 1권: 분석 - 패트릭 워들](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
