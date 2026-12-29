# <span class="translation-source-anchor" id="iptables-firewall-and-suricata-idsips"></span>Iptables 방화벽 및 Suricata IDS/IPS

{{#include ../../banners/hacktricks-training.md}}

Linux 패킷 필터링과 인라인 검사를 수행하려면 아래의 iptables 및 Suricata 섹션을 참조하세요. 호스트 연결 가능성을 확인하려면 먼저 [방화벽 및 송신 트래픽 점검](traffic-capture-and-firewall-egress.md#identify-firewall-layers)을 참조하고, 저장된 캡처 파일을 확인하려면 [오프라인 Suricata PCAP 검사](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md#suricata)를 사용하세요.

## Iptables

### <span class="translation-source-anchor" id="chains"></span>체인

iptables에서 각 체인은 패킷 일치 규칙을 순차적으로 나열한 목록입니다. 기본 `filter` 테이블에는 내장 `INPUT`, `FORWARD`, `OUTPUT` 체인이 있습니다. `nat`와 같은 다른 테이블은 커널 구성 및 로드된 모듈에 따라 사용할 수 있습니다.<sup>[[1]](#references)</sup>

- **Input 체인**: 들어오는 연결의 동작을 관리하는 데 사용됩니다.
- **Forward 체인**: 로컬 시스템을 대상으로 하지 않는 들어오는 연결을 처리하는 데 사용됩니다. 이는 수신한 데이터가 다른 대상으로 전달되는 라우터 역할 장치에서 흔히 볼 수 있습니다. 이 체인은 주로 시스템이 라우팅, NAT 또는 유사한 작업을 수행할 때 관련이 있습니다.
- **Output 체인**: 나가는 연결을 제어하는 데 사용됩니다.

이러한 체인은 네트워크 트래픽을 질서 있게 처리하며, 시스템으로 들어오고 시스템을 통과하여 시스템에서 나가는 데이터 흐름을 제어하는 세부 규칙을 지정할 수 있게 합니다.

문자열 일치 예제에서는 표준 `string` 일치를 사용합니다. `--icase`를 지정하지 않으면 대소문자를 구분하며, `--algo`는 BM 또는 KMP 검색 전략을 선택합니다.<sup>[[2]](#references)</sup>

```bash
# Delete all rules
iptables -F

# List all rules
iptables -L
iptables -S

# Block IP addresses & ports
iptables -I INPUT -s ip1,ip2,ip3 -j DROP
iptables -I INPUT -p tcp --dport 443 -j DROP
iptables -I INPUT -s ip1,ip2 -p tcp --dport 443 -j DROP

# String based drop
## Strings are case sensitive (pretty easy to bypass if you want to check an SQLi for example)
iptables -I INPUT -p tcp --dport <port_listening> -m string --algo bm --string '<payload>' -j DROP
iptables -I OUTPUT -p tcp --sport <port_listening> -m string --algo bm --string 'CTF{' -j DROP
## You can also check for the hex, base64 and double base64 of the expected CTF flag chars

# Drop every input port except some
iptables -P INPUT DROP # Default to drop
iptables -I INPUT -p tcp --dport 8000 -j ACCEPT
iptables -I INPUT -p tcp --dport 443 -j ACCEPT


# Persist Iptables
## Debian/Ubuntu:
apt-get install iptables-persistent
iptables-save > /etc/iptables/rules.v4
ip6tables-save > /etc/iptables/rules.v6
iptables-restore < /etc/iptables/rules.v4
##RHEL/CentOS:
iptables-save > /etc/sysconfig/iptables
ip6tables-save > /etc/sysconfig/ip6tables
iptables-restore < /etc/sysconfig/iptables
```

### <span class="translation-source-anchor" id="loopback-connection-state-and-default-policies"></span>루프백, 연결 상태 및 기본 정책

```bash
#Delete curent rules and chains
iptables --flush
iptables --delete-chain

#allow loopback
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

#drop ICMP
iptables -A INPUT -p icmp -m icmp --icmp-type any -j DROP
iptables -A OUTPUT -p icmp -j DROP

#allow established connections
iptables -A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT

#allow ssh, http, https, dns
iptables -A INPUT -s 10.10.10.10/24 -p tcp -m tcp --dport 22 -j ACCEPT
iptables -A INPUT -p tcp -m state --state NEW -m tcp --dport 80 -j ACCEPT
iptables -A INPUT -p tcp -m state --state NEW -m tcp --dport 443 -j ACCEPT
iptables -A INPUT -p udp -m udp --sport 53 -j ACCEPT
iptables -A INPUT -p tcp -m tcp --sport 53 -j ACCEPT
iptables -A OUTPUT -p udp -m udp --dport 53 -j ACCEPT
iptables -A OUTPUT -p tcp -m tcp --dport 53 -j ACCEPT

#default policies
iptables -P INPUT DROP
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT
```

## Suricata

### <span class="translation-source-anchor" id="install--config"></span>설치 및 구성

아래 패키지 명령은 배포판과 릴리스에 따라 다릅니다. 공식 설치 가이드에는 Ubuntu PPA, Debian 백포트, RPM 패키지 및 systemd 서비스 관리 방법이 설명되어 있습니다.<sup>[[3]](#references)</sup>

```bash
# Package installation details vary by distribution and release; see References.
# Ubuntu
add-apt-repository ppa:oisf/suricata-stable
apt-get update
apt-get install suricata

# Debian
echo "deb http://http.debian.net/debian buster-backports main" > \
    /etc/apt/sources.list.d/backports.list
apt-get update
apt-get install suricata -t buster-backports

# CentOS
yum install epel-release
yum install suricata

# Get rules
suricata-update update-sources
suricata-update list-sources #List sources of the rules
suricata-update enable-source et/open #Add et/open rulesets
suricata-update
## To use the dowloaded rules update the following line in /etc/suricata/suricata.yaml
default-rule-path: /var/lib/suricata/rules
rule-files:
  - suricata.rules

# Run
## Add rules in /etc/suricata/rules/suricata.rules
systemctl start suricata
suricata -c /etc/suricata/suricata.yaml -i eth0


# Reload rules
suricatasc -c ruleset-reload-nonblocking

# Validate suricata config
suricata -T -c /etc/suricata/suricata.yaml -v

# Configure Suricata as an IPS
## Config drop to generate alerts
## Search for the following lines in /etc/suricata/suricata.yaml and remove comments:
- drop:
    alerts: yes
    flows: all

## Forward all packages to the queue where suricata can act as IPS
iptables -I INPUT -j NFQUEUE
iptables -I OUTPUT -j NFQUEUE

## Start suricata in IPS mode
suricata -c /etc/suricata/suricata.yaml  -q 0
### or modify the service config file as:
systemctl edit suricata.service

[Service]
ExecStart=
ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --pidfile /run/suricata.pid -q 0 -vvv
Type=simple

systemctl daemon-reload
```

`suricata-update` 시퀀스는 규칙 소스를 가져오고, 나열하고, 활성화하는 Suricata의 문서화된 워크플로를 따릅니다. 규칙 소스를 로드합니다.<sup>[[4]](#references)</sup> 위의 `suricatasc` 명령은 문서화된 비차단 Unix 소켓 규칙 다시 로드 방법입니다.<sup>[[8]](#references)</sup> NFQUEUE 규칙은 로컬 입력/출력 트래픽을 Suricata로 보내며, `-q 0`은 인라인 처리를 위해 큐 0을 선택합니다.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="rules-definitions"></span>규칙 정의

Suricata 규칙/시그니처는 세 부분으로 구성됩니다.<sup>[[5]](#references)</sup>

- **동작**은 시그니처가 일치할 때 수행할 작업을 지정합니다.
- **헤더**는 프로토콜, IP 주소, 포트 및 방향을 지정합니다.
- **규칙 옵션**은 일치 항목별 세부 정보를 정의합니다.

```bash
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"HTTP GET Request Containing Rule in URI"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"rule"; fast_pattern; classtype:bad-unknown; sid:123; rev:1;)
```

#### <span class="translation-source-anchor" id="valid-actions-are"></span>**유효한 작업**

- alert - 경고 생성
- pass - 패킷에 대한 추가 검사를 중단
- **drop** - 패킷을 삭제하고 경고 생성
- **reject** - 일치하는 패킷의 발신자에게 RST/ICMP 도달 불가 오류 전송.
- rejectsrc - _reject_ 와 동일
- rejectdst - 일치하는 패킷의 수신자에게 RST/ICMP 오류 패킷 전송.
- rejectboth - 통신의 양쪽 모두에 RST/ICMP 오류 패킷 전송.

#### <span class="translation-source-anchor" id="protocols"></span>**프로토콜**

- tcp (TCP 트래픽용)
- udp
- icmp
- ip (ip는 ‘모두’ 또는 ‘임의’를 의미)
- _레이어 7 프로토콜_: http, ftp, tls, smb, dns, ssh 등.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="source-and-destination-addresses"></span>출발지 및 목적지 주소

Suricata는 IP 범위, 부정 및 그룹화된 주소 목록을 지원합니다.<sup>[[5]](#references)</sup>

| 예시                       | 의미                                  |
| ----------------------------- | ---------------------------------------- |
| ! 1.1.1.1                     | 1.1.1.1을 제외한 모든 IP 주소             |
| !\[1.1.1.1, 1.1.1.2]          | 1.1.1.1과 1.1.1.2를 제외한 모든 IP 주소 |
| $HOME_NET                     | yaml에서 설정한 HOME_NET 값         |
| \[$EXTERNAL\_NET, !$HOME_NET] | EXTERNAL_NET 및 HOME_NET 제외            |
| \[10.0.0.0/24, !10.0.0.5]     | 10.0.0.0/24, 단 10.0.0.5 제외          |

#### <span class="translation-source-anchor" id="source-and-destination-ports"></span>출발지 및 목적지 포트

Suricata는 포트 범위, 부정, 포트 목록을 지원합니다.<sup>[[5]](#references)</sup>

| 예시         | 의미                                |
| --------------- | -------------------------------------- |
| 임의             | 임의 주소                            |
| \[80, 81, 82]   | 포트 80, 81 및 82                     |
| \[80: 82]       | 80부터 82까지의 범위                  |
| \[1024: ]       | 1024부터 가장 높은 포트 번호까지 |
| !80             | 80을 제외한 모든 포트                      |
| \[80:100,!99]   | 80부터 100까지의 범위(99 제외) |
| \[1:80,!\[2,4]] | 1~80 범위(포트 2와 4 제외)  |

#### <span class="translation-source-anchor" id="direction"></span>방향

Suricata 규칙은 평가할 통신 방향을 지정할 수 있습니다.<sup>[[5]](#references)</sup>

```
source -> destination
source <> destination  (both directions)
```

#### <span class="translation-source-anchor" id="keywords"></span>키워드

아래 예에서는 메타데이터, IP, ICMP, 페이로드 및 애플리케이션 계층 옵션을 비롯한 Suricata 규칙 키워드를 사용합니다. 공식 규칙 문서에는 이러한 분류와 구문이 정리되어 있습니다.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
# Meta Keywords
msg: "description"; #Set a description to the rule
sid:123 #Set a unique ID to the rule
rev:1 #Rule revision number
config classification: not-suspicious,Not Suspicious Traffic,3 #Classify
reference: url, www.info.com #Reference
priority:1; #Set a priority
metadata: key value, key value; #Extra metadata

# Filter by geolocation
geoip: src,RU;

# ICMP type & Code
itype:<10;
icode:0

# Filter by string
content: "something"
content: |61 61 61| #Hex: AAA
content: "http|3A|//" #Mix string and hex
content: "abc"; nocase; #Case insensitive
reject tcp any any -> any any (msg: "php-rce"; content: "eval"; nocase; metadata: tag php-rce; sid:101; rev: 1;)

# Replaces string
## Content and replace string must have the same length
## The replace modifier is IPS-only and operates on individual packets
content:"abc"; replace: "def"
alert tcp any any -> any any (msg: "flag replace"; content: "CTF{a6st"; replace: "CTF{u798"; nocase; sid:100; rev: 1;)
## The replace works in both input and output packets
## But it only modifies the first match

# Filter by regex
pcre:"/<regex>/opts"
pcre:"/NICK .*USA.*[0-9]{3,}/i"
drop tcp any any -> any any (msg:"regex"; pcre:"/CTF\{[\w]{3}/i"; sid:10001;)

# Other examples
## Drop by port
drop tcp any any -> any 8000 (msg:"8000 port"; sid:1000;)
```

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [iptables(8) — Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man8/iptables.8.html)
- [2] [iptables-extensions(8) — Linux 매뉴얼 페이지](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)
- [3] [3. 설치 — Suricata 7.0.14 문서](https://docs.suricata.io/en/suricata-7.0.14/install.html)
- [4] [9.1. Suricata-Update를 사용한 규칙 관리 — Suricata 8.0.1 문서](https://docs.suricata.io/en/suricata-8.0.1/rule-management/suricata-update.html)
- [5] [8.1. 규칙 형식 — Suricata 8.0.3 문서](https://docs.suricata.io/en/suricata-8.0.3/rules/intro.html)
- [6] [8.7. 페이로드 키워드 — Suricata 8.0.3 문서](https://docs.suricata.io/en/suricata-8.0.3/rules/payload-keywords.html)
- [7] [15. Linux에서 IPS/인라인 설정 — Suricata 7.0.15 문서](https://docs.suricata.io/en/suricata-7.0.15/setting-up-ipsinline-for-linux.html)
- [8] [9.3. 규칙 다시 로드 — Suricata 7.0.14 문서](https://docs.suricata.io/en/suricata-7.0.14/rule-management/rule-reload.html)
- [9] [8. Suricata 규칙 — Suricata 8.0.3 문서](https://docs.suricata.io/en/suricata-8.0.3/rules/index.html)

{{#include ../../banners/hacktricks-training.md}}
