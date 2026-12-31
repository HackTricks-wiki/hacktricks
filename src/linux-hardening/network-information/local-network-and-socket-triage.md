# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>로컬 네트워크 및 소켓 점검

{{#include ../../banners/hacktricks-training.md}}

Linux 호스트에서 셸을 확보한 뒤에는 외부에 노출되지 않은 네트워크 대상이 가장 유용한 경우가 많습니다. 루프백 전용 서비스, veth 네트워크, Unix 소켓, 임시 리스너, 패킷 캡처, 로컬 방화벽 규칙에서 자격 증명이나 로컬 전용 공격 표면이 드러날 수 있습니다.

이 페이지는 일반적인 원격 네트워크 침투 테스트가 아니라 실용적인 로컬 포스트 익스플로잇 기법에 중점을 둡니다. 관련 작업 흐름은 [네트워크 정보](./)를 참조하세요.

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>루프백 및 로컬 서비스 열거

먼저 수신 대기 중인 서비스와 바인딩 주소, 권한이 허용되는 경우 해당 프로세스의 소유자를 확인합니다.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

주요 패턴:

- `127.0.0.1:<port>` 또는 `[::1]:<port>`: 기본적으로 호스트에서만 연결할 수 있습니다.<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`: 필터링되지 않는 한 모든 IPv4 인터페이스에서 연결할 수 있습니다.<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12` 또는 `192.168.0.0/16`이 `veth*`, `docker*`, `br-*`, `cni*`에 있으면 컨테이너 또는 로컬 랩 네트워크일 가능성이 높습니다.<sup>[[23]](#references)[[24]](#references)</sup>
- `/run`, `/var/run`, `/tmp` 또는 애플리케이션 디렉터리 아래의 Unix 소켓은 로컬 IPC 공격 표면입니다.<sup>[[5]](#references)</sup>

과거의 [snapd 소켓 파싱 문제(CVE-2019-7304)](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing)에 대해서는 실행 중인 데몬과 로컬 API 소켓을 확인하고, 설치된 패키지 또는 snap 리비전을 해당 배포판의 수정 버전과 비교하세요. 이 버그는 `snap-confine`이 아니라 피어의 소켓 주소를 검증하는 snapd의 로직에 있었습니다. set-user-ID가 설정된 `snap-confine` 파일이나 업스트림 버전 문자열만으로는 취약한 상태라고 단정할 수 없습니다. Ubuntu는 릴리스별 패키지 버전으로 수정 사항을 배포했으며, snapd는 배포판 패키지와 별개로 snap에서 업데이트되었을 수 있습니다. 권한이 높은 API 경계를 평가하기 전에 실제 실행 중인 빌드와 로컬 소켓의 연결 가능성을 확인하세요. 수동적 열거에서는 조작된 소켓 요청을 보내거나 snap을 설치하지 않아야 합니다.

[`socat`의 `EXEC`를 통해 실행된](https://man7.org/linux/man-pages/man1/socat.1.html) 루프백 리스너는 로컬 클라이언트의 입력을 별도의 프로그램에 전달할 수 있습니다. root 소유의 사용자 지정 서비스를 권한 상승 단서로 간주하기 전에 리스너의 명령, 실행 파일 경로, 하위 프로세스의 유효 사용자 ID, 로컬 연결 가능성 및 인증 여부를 함께 확인하세요. 메모리 안전성 결함이나 안전하지 않은 입력-명령 전달 경로를 확인하려면 해당 바이너리와 빌드에서 나온 증거가 필요합니다. 포트 번호, `socat` 프로세스 또는 root 소유라는 사실만으로는 그런 결함을 입증할 수 없습니다. 수동적 열거는 서비스에 입력을 보내는 대신 프로세스, 소켓 및 파일 메타데이터를 확인하는 선에서 멈춰야 합니다.

로컬 Salt 마스터는 TCP 4505 및 4506에서 수신 대기할 수 있으며, 루프백이나 컨테이너에서 호스트로 공개된 포트에 바인딩될 수도 있습니다. [Salt 3000.2 릴리스 노트](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html)에는 인증 없이 메서드에 접근할 수 있는 취약점이 설명되어 있습니다. CVE-2020-11651은 업스트림 2019.2.4 및 3000.2에서 수정되었습니다. 리스너를 실제 `salt-master` 프로세스, 연결 가능한 인터페이스, 설치된 패키지와 공급업체 패치, 유효한 컨테이너 또는 호스트 사용자 ID와 대조해 확인한 뒤 권한 상승 단서로 간주하세요. 포트나 업스트림 버전만으로는 취약성을 입증할 수 없습니다. 마스터가 컨테이너 내부에서 실행된다면 호스트 root 권한에 미치는 영향은 별개의 경계 문제입니다. 사용할 수 있는 호스트 런타임 API 소켓이 마운트되어 있고 해당 컨테이너에서 접근 가능한지 확인하세요. 노출 여부를 판단하기 위해 수동적 열거 중 Salt 요청 서버에 질의하거나 컨테이너를 만들지 마세요. [Salt의 포트 문서](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html)와 [런타임 API 분류](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md)를 참조하세요.

경량 프로브로 로컬 포트를 매핑합니다.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

사용할 수 있다면 로컬에서 `nmap`을 사용합니다.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>소켓 활성화 서비스 및 상속된 네트워크 액세스

systemd가 소유한 리스너는 첫 연결이 들어올 때 현재 비활성 상태인 서비스를 시작할 수 있습니다. 데몬이 `ps`에 표시되지 않는다는 이유만으로 엔드포인트를 제외하지 마세요.<sup>[[29]](#references)</sup>

소켓 주소를 활성화하는 유닛에 연결해 매핑합니다. `--all`에는 비활성 소켓 유닛도 포함되므로, 목록을 `ActiveState` 및 활성 리스너와 대조하세요. 사용자 관리자 명령은 현재 사용자의 관리자만 대상으로 하며 다른 사용자의 소켓은 모두 포함하지 않습니다.<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

발견한 유닛으로 `app.socket`을 바꾸고 해당 유닛의 `ACTIVATES`/`Triggers` 대상을 확인하세요. `Accept=yes`인 경우, `app.service`라고 단정하지 말고 일치하는 `app@.service` 템플릿과 활성 인스턴스가 있는지 확인하세요.<sup>[[29]](#references)</sup> `cat`으로 두 유닛 파일과 드롭인을 모두 읽고, 그런 다음 `show`로 로드된 속성을 비교하세요. 관리자를 다시 불러오지 않은 채 파일을 수정했다면 로드된 구성과 다를 수 있습니다.<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

잘못된 경계에 적용된 제어 항목을 확인하세요:

- **서비스에 설정된 `PrivateNetwork=yes`:** 활성화 소켓은 일반적으로 호스트 네트워크 네임스페이스에서 생성되며 격리된 서비스에서도 계속 사용할 수 있습니다. 서비스의 전용 루프백이 아니라 소켓의 네임스페이스에서 테스트하고, 소켓 유닛 자체가 다른 네임스페이스를 선택하는지 확인하세요.<sup>[[29]](#references)[[31]](#references)</sup>
- **서비스에 설정된 `RestrictAddressFamilies=AF_UNIX`:** 이는 상속된 TCP 소켓을 금지하지 않습니다. 소켓 활성화 디스크립터의 사용이 아니라 소켓 생성을 제한합니다.<sup>[[31]](#references)[[34]](#references)</sup>
- **서비스에만 설정된 `IPAddressDeny=any`:** 해당 IP 액세스 목록은 소켓 활성화를 통해 전달된 디스크립터를 필터링하지 않습니다. 엔드포인트가 차단되었다고 결론 내리기 전에 소켓 유닛 자체의 허용/거부 목록과 상위 슬라이스를 확인하세요. 이러한 IP 필터는 Unix 소켓에는 적용되지 않습니다.<sup>[[32]](#references)</sup>

HTTP 리스너를 찾은 후에는 유닛이나 방화벽 규칙을 변경하지 말고, 발판 계정으로 연결 가능성을 테스트하세요. 요청으로 서비스가 활성화될 수 있습니다.<sup>[[29]](#references)</sup> 이 직접 테스트에서는 프록시를 사용하지 않도록 하고 실행 시간을 제한하세요.<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

응답이 있으면 연결 가능성은 확인되지만, 권한이 필요한 API 작업을 수행할 권한까지 입증되는 것은 아닙니다. 적절한 경우 [Unix 소켓 상호작용](#unix-socket-interaction-and-command-injection) 또는 [소켓 명령 주입](socket-command-injection.md)을 진행하세요. [쓰기 가능한 서비스/소켓 유닛](../interesting-files-permissions/write-to-root.md#service--socket-files)은 별도의 권한 상승 경로입니다.

Ubuntu 24.04 LTS는 생성된 리스너 구성의 실용적인 예입니다. SSH 소켓 생성기는 SSH 데몬 구성에서 포트/주소 설정을 도출합니다. 데몬 구성 파일에만 의존하지 말고 소켓 드롭인과 로드된 리스너를 확인하세요.<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>숨겨진 veth 및 컨테이너 서브넷

컨테이너 또는 실습 환경에서는 브리지나 veth 서브넷에서만 서비스를 노출하는 경우가 많습니다. 서비스에 연결할 수 없다고 단정하기 전에 인터페이스와 경로를 열거하세요.<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

가능성이 높은 로컬 서브넷을 찾습니다.<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

발견한 서브넷을 신중하게 탐색합니다.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

웹 패널, 디버그 엔드포인트 또는 보조 서비스가 외부 스캔에는 보이지 않지만 침해된 호스트나 컨테이너 네트워크에서는 연결 가능한 경우 이 기법이 유용합니다.

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>사용자 경계를 넘는 노트북 서비스 토큰

루프백 노트북 서비스는 프로세스 출력에 표시되는 시작 토큰으로 인증할 수 있습니다. 해당 출력이 다른 로컬 계정에서도 읽을 수 있는 로그로 리디렉션되면 토큰이 사용자 경계를 넘어 노트북 서버 계정으로 코드 실행을 허용할 수 있습니다. 로그 경로를 권한 상승 단서로 간주하기 전에 수신 대기 프로세스의 소유자, 로그 대상 및 권한, 현재 토큰 구성, 노트북 접근 제어를 함께 확인하세요. 수동 열거 중에는 로그 메타데이터를 확인하세요. 호스트를 분류하려는 목적으로 토큰을 출력하거나 서비스에 연결하지 마세요.

Jupyter Lab 서비스는 시작 로그뿐 아니라 읽을 수 있는 systemd `ExecStart`나 실행 중인 명령줄(`ps auxww`)에도 토큰을 노출할 수 있습니다. 보고된 사례에서 `User=analyst`와 `--ServerApp.token`은 자격 증명과 `127.0.0.1:8888`에서 수신 대기 중인 서비스의 계정을 모두 식별했습니다. 호스트에 접근할 수 있다면 토큰과 `ssh -L 8888:127.0.0.1:8888 user@host`를 사용해 해당 서비스 사용자로 Jupyter Lab의 터미널에 접근할 수 있었습니다. 유효한 유닛 사용자, 프로세스 인수, 수신 대기 주소, 토큰 유효성을 함께 확인하세요. 루프백 바인딩만으로는 권한 경계가 보장되지 않습니다.<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>socat 또는 SSH를 이용한 로컬 피벗

서비스가 루프백에 바인딩되어 있다면 서비스 자체를 변경하는 대신 허용된 채널을 통해 노출하세요.

SSH로 로컬 전용 HTTP 서비스를 포워딩합니다.<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

이미 셸에 접근할 수 있다면 `socat`으로 로컬 포트를 연결합니다.<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

로컬 테스트를 위해 Unix 소켓을 TCP로 포워딩합니다.<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

이것만으로는 어떤 것도 악용되지 않습니다. 로컬 전용 인터페이스에 도구로 접근할 수 있게 해 일반 서비스처럼 상호작용할 수 있도록 합니다.

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>배너 수집 및 단순 프로토콜

모든 서비스가 HTTP를 사용하는 것은 아닙니다. 많은 로컬 서비스는 배너나 한 줄짜리 프로토콜을 통해 충분한 정보를 노출합니다.

기본 프로브.<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

브라우저 없이 HTTP 확인.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

TLS의 경우.<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

프로토콜과 인증 방식, 버전, 그리고 서비스가 로컬 클라이언트를 신뢰하는지 식별하는 것이 목표입니다.

aiohttp 리스너의 경우 버전뿐 아니라 정적 경로 구성도 확인하세요. CVE-2024-23334는 정적 경로에서 `follow_symlinks=True`를 활성화한 경우 3.9.2 이전 aiohttp에 영향을 줍니다. 해당 경로로 요청하면 정적 루트 외부의 파일을 읽을 수 있습니다. 서비스가 root로 실행되고 해당 경로에 접근할 수 있다면 root가 읽을 수 있는 파일이 노출될 수 있습니다. 버전 배너나 루프백 바인딩만으로는 취약한 구성이나 파일 접근이 입증되지 않습니다.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>루프백 트래픽 캡처

로컬 트래픽에는 헤더, 베어러 토큰, 기본 인증 자격 증명 또는 애플리케이션별 비밀 정보가 노출될 수 있습니다.<sup>[[17]](#references)[[25]](#references)</sup> 승인된 환경에서만 캡처하세요.

루프백 HTTP 트래픽을 캡처합니다.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

특정 로컬 서비스를 캡처합니다.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

캡처하거나 로그에 기록된 헤더에서 기본 인증을 디코딩합니다.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

텍스트 캡처에서 찾아볼 만한 문자열:

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>TLS 키 로깅

실습 환경에서 클라이언트 프로세스 환경을 제어할 수 있다면, `SSLKEYLOGFILE`을 사용해 Wireshark 또는 호환 도구에서 TLS 세션을 복호화할 수 있습니다.<sup>[[19]](#references)[[20]](#references)</sup> TLS 자체를 공격하지 않고 로컬 HTTPS 트래픽을 이해하는 데 유용합니다.

키 로깅을 활성화한 상태로 클라이언트를 실행합니다.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

동시에 트래픽을 캡처합니다.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

그런 다음 `/tmp/tls.pcap`과 `/tmp/sslkeys.log`를 Wireshark에 불러옵니다. 이 방법은 클라이언트 라이브러리가 NSS 스타일 키 로깅을 지원하고 연결이 이루어지기 전에 환경 변수를 설정할 수 있는 경우에만 작동합니다.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>유닉스 소켓 상호작용 및 명령어 삽입

유닉스 소켓은 로컬 IPC 엔드포인트입니다.<sup>[[5]](#references)</sup> HTTP API, 사용자 지정 프로토콜 또는 안전하지 않은 명령 처리기를 노출할 수 있습니다.<sup>[[12]](#references)[[14]](#references)</sup>

그룹 쓰기 권한이 있는 루트 소유 소켓은 권한 경계일 뿐, 그 자체로 취약점은 아닙니다. 위험도를 판단하기 전에 소켓의 그룹 및 모드를 현재 계정과 비교하고, 수신 프로세스를 식별한 다음 해당 프로세스가 클라이언트에서 무엇을 받는지 검토하세요. 특히 제출된 PHP를 실행하는 권한 있는 서비스가 호출자가 선택한 `php.ini` 경로도 신뢰하거나 호출자가 `disable_functions` 또는 `open_basedir`를 변경하도록 허용한다면, 두 번째 경계를 넘을 수 있습니다. 유효 구성과 서비스의 검증 경로를 확인하세요. [PHP 구성 가이드](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md)에서 해당 지시어를 설명합니다. 소켓 메타데이터만으로는 코드 실행이 입증되지 않습니다.

소켓을 찾습니다.<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

유닉스 소켓을 통해 HTTP와 상호작용합니다.<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

원시 소켓과 상호작용합니다.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

사용자가 제어하는 소켓 입력이 셸이나 권한 있는 헬퍼에 전달되면 명령어 삽입으로 이어질 수 있습니다.<sup>[[26]](#references)</sup> 구체적인 예시는 [소켓 명령어 삽입](socket-command-injection.md)을 참조하세요.

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>nftables 검토 및 승인된 규칙 변경

로컬 방화벽 규칙은 서비스가 로컬에서는 표시되지만 원격에서는 차단되는 이유나, 높은 포트가 한 인터페이스에서 연결할 수 없는 것으로 나타나는 이유를 설명할 수 있습니다.<sup>[[22]](#references)</sup>

규칙을 검토합니다.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

대상 포트에 영향을 주는 드롭 규칙을 찾습니다.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

권한이 있는 랩 환경에서는 핸들로 특정 차단 규칙을 제거합니다.<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

전체 테이블을 비우는 대신 정확한 핸들을 삭제하는 편이 좋습니다. 동작을 유발하는 필터를 정확히 찾아 해당 규칙만 변경하는 것이 핵심입니다.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>빠른 작업 흐름

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

로컬에서만 사용할 수 있거나, 더 높은 권한의 사용자로 실행되거나, 관리자/디버그 기능을 노출하거나, 루프백/컨테이너 네트워크 클라이언트를 신뢰하는 서비스를 우선적으로 살펴봅니다.



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [ss(8) — Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: IP 버전 6 주소 지정 아키텍처](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [리디렉션 (Bash 참조 매뉴얼)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [timeout 명령어 사용법 (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [포트 스캔 기법 (Nmap 참조 가이드)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [호스트 탐색 (Nmap 참조 가이드)](https://nmap.org/book/man-host-discovery.html)
- [10] [포트 지정 및 스캔 순서 (Nmap 참조 가이드)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — Linux 매뉴얼 페이지](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — OpenBSD 매뉴얼 페이지](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — OpenSSL 문서](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: 'Basic' HTTP 인증 방식](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [base64 명령어 사용법 (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — OpenSSL 문서](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wireshark 위키](https://wiki.wireshark.org/tls)
- [21] [Wireshark 사용자 가이드](https://www.wireshark.org/docs/wsug_html/)
- [22] [nftables 설명서](https://netfilter.org/projects/nftables/manpage.html)
- [23] [사설 인터넷 주소 할당(RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [OAuth 2.0 인증 프레임워크: 전달자 토큰 사용(RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78: OS 명령에서 특수 요소의 부적절한 무력화](https://cwe.mitre.org/data/definitions/78.html)
- [27] [aiohttp 관리자 권고: follow_symlinks를 사용한 정적 경로 탐색](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — systemd 및 프로세스 인수에 노출된 Jupyter 토큰](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — 소켓 단위 구성](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — 단위, 소켓 및 로드된 속성 살펴보기](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — 네트워크 네임스페이스 및 주소 계열 제한](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — 소켓 및 서비스 IP 접근 제어 목록](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu: SSHd가 이제 소켓 기반 활성화를 사용함](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux Audit: RestrictAddressFamilies 설정](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
