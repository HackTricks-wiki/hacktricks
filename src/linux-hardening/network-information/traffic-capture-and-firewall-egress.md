# <span class="translation-source-anchor" id="traffic-capture-firewall-and-egress-triage"></span>트래픽 캡처, 방화벽 및 송신 트래픽 조사

{{#include ../../banners/hacktricks-training.md}}

[로컬 리스너와 Unix 소켓](local-network-and-socket-triage.md)을 찾은 다음, 해당 트래픽이 어떤 인터페이스를 통과하는지, 어떤 방화벽 또는 프록시 규칙이 연결 가능성에 영향을 미치는지 살펴보세요. 루프백 전용 서비스는 다른 호스트에서 접근할 수 없더라도 민감한 HTTP 헤더를 전달할 수 있습니다.

## <span class="translation-source-anchor" id="check-capture-permissions-and-choose-an-interface"></span>캡처 권한을 확인하고 인터페이스 선택하기

```bash
ip -br addr
ip route
getcap "$(command -v dumpcap)" 2>/dev/null
tcpdump -D 2>/dev/null
```

현재 사용자에게 sudo 권한이 없어도 `dumpcap`에 패킷 캡처 기능이 부여되어 있을 수 있습니다. 실행 파일의 실제 기능과 그룹 권한을 확인하세요. 필요한 최소한의 인터페이스, 캡처 시간 및 필터를 선택하세요. 캡처에는 자격 증명이나 개인 데이터가 포함될 수 있습니다.

```bash
sudo tcpdump -i lo -s 0 -w /tmp/loopback.pcap 'tcp port 8080'
tshark -r /tmp/loopback.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
tcpflow -r /tmp/loopback.pcap 2>/dev/null
```

`tcpflow`는 평문 TCP 스트림을 재구성하고, `tshark`는 캡처에서 필터를 적용하고 필드를 추출할 수 있습니다. TLS 트래픽을 복호화하려면 연결 전에 엔드포인트 키를 확보하거나 `SSLKEYLOGFILE`을 사용하도록 설정된 클라이언트가 필요합니다. 이 작업 절차는 [로컬 네트워크 조사 페이지](local-network-and-socket-triage.md#tls-key-logging)에서 확인할 수 있습니다. 암호화된 캡처를 읽을 수 있는 평문으로 취급하지 마세요.

저장된 사고 대응 아티팩트에 따라 판단이 달라질 수 있습니다. [Linux 코어 덤프는 프로세스 메모리의 이미지](https://man7.org/linux/man-pages/man5/core.5.html)이므로 세션 키가 남아 있을 수 있습니다. 읽을 수 있는 덤프와 패킷 캡처가 동일한 프로세스 및 세션에서 생성된 경우, 분석가는 해당 트래픽을 복호화할 수 있습니다. 먼저 아티팩트 경로와 권한을 목록화한 다음, 프로세스 ID, 캡처 시각, 프로토콜, 키 형식을 각각 확인하세요. 복호화된 트래픽이나 복구한 아카이브는 정보 유출 가능성을 보여주는 단서이지, 다른 계정에 접근했다는 증거는 아닙니다. 일부 SSH 키 자료가 복구되더라도 이를 재구성해 해당 공개 키와 대조하고, 그 계정의 SSH 정책에서 인증을 허용하는지 확인해야 합니다. 광범위한 열거 결과에 코어 덤프 내용이나 캡처 페이로드를 노출하지 마세요.

## <span class="translation-source-anchor" id="identify-firewall-layers"></span>방화벽 계층 식별하기

```bash
sudo nft list ruleset 2>/dev/null
sudo iptables-save 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null
```

`nftables`와 `iptables`는 UFW나 firewalld 같은 배포판 래퍼를 통해 노출될 수 있습니다. 활성 규칙과 래퍼에 저장된 구성을 확인하세요. 한 가지 형식으로 보이는 규칙이 다른 도구에서 생성된 것일 수 있습니다. 서비스 차단의 원인을 특정 규칙으로 단정하기 전에 인터페이스, 방향, 출발지, 대상, 프로토콜, 포트, 연결 상태를 살펴보세요. 구체적인 예는 [nftables 규칙 검토](local-network-and-socket-triage.md#nftables-review-and-authorized-rule-changes)를 참조하세요.

규칙 참조는 [iptables 체인, 필터링 및 지속성](iptables-and-suricata.md#iptables)을 확인하세요. IDS/IPS 설치, 인라인 구성 및 시그니처는 [Suricata 설정 및 규칙](iptables-and-suricata.md#suricata)을 참조하세요.

## <span class="translation-source-anchor" id="test-egress-and-proxy-behavior"></span>송신 트래픽 및 프록시 동작 테스트하기

```bash
ip route get 1.1.1.1
getent hosts example.com
curl -I --connect-timeout 3 https://example.com/
printenv http_proxy https_proxy all_proxy no_proxy 2>/dev/null
```

DNS 실패와 TCP, TLS 또는 프록시 실패를 구분하세요. 평가와 관련된 특정 대상 및 프로토콜을 테스트하세요. ICMP 연결 가능 여부가 TCP 또는 UDP 허용을 의미하지는 않습니다. 프록시가 구성된 경우, 의도한 프록시 요청과 해당 `no_proxy` 규칙이 적용되는 동일 대상에 대한 요청을 비교하세요. 로컬 포트 포워딩으로 루프백 서비스가 다른 곳에서 사용 가능해질 수도 있습니다. 따라서 방화벽 상태와 실제 노출이 일치하지 않으면 활성 리스너와 SSH 터널을 확인하세요.
{{#include ../../banners/hacktricks-training.md}}
