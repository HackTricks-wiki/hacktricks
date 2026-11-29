# <span class="translation-source-anchor" id="suricata--iptables-cheatsheet"></span>Suricata & Iptables 요약표

{{#include ../../../banners/hacktricks-training.md}}

## Iptables

### <span class="translation-source-anchor" id="chains"></span>체인

iptables에서 각 체인은 패킷 일치 규칙의 순차 목록입니다. 기본 `filter` 테이블에는 내장 `INPUT`, `FORWARD`, `OUTPUT` 체인이 있으며, 커널 구성과 로드된 모듈에 따라 `nat` 등의 다른 테이블을 사용할 수 있습니다.<sup>[[1]](#references)</sup>

- **입력 체인**: 들어오는 연결의 동작을 관리하는 데 사용됩니다.
- **포워드 체인**: 로컬 시스템을 대상으로 하지 않는 들어오는 연결을 처리하는 데 사용됩니다. 이는 수신한 데이터가 다른 대상으로 전달되도록 하는 라우터 역할을 하는 장치에서 일반적입니다. 이 체인은 시스템이 라우팅, NAT 또는 이와 유사한 작업에 관여하는 경우에 주로 관련됩니다.
- **출력 체인**: 나가는 연결을 규제하는 역할을 합니다.

이러한 체인은 네트워크 트래픽을 질서 있게 처리하며, 시스템으로 들어오고 시스템을 통과해 시스템 밖으로 나가는 데이터의 흐름을 제어하는 세부 규칙을 지정할 수 있도록 합니다.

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

## Suricata

### <span class="translation-source-anchor" id="설치-및-설정"></span><span class="translation-source-anchor" id="install--config"></span>설치 및 구성

아래 패키지 명령은 배포판 및 릴리스별로 다릅니다. 공식 설치 가이드에는 Ubuntu PPA, Debian 백포트, RPM 패키지 및 systemd 서비스 관리 방법이 안내되어 있습니다.<sup>[[3]](#references)</sup>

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

`suricata-update` 시퀀스는 규칙 소스를 가져오고, 나열하고, 활성화하고, 로드하기 위한 Suricata의 문서화된 워크플로를 따릅니다.<sup>[[4]](#references)</sup> 위의 `suricatasc` 명령은 문서화된 비차단 Unix 소켓 규칙 재로드 방식입니다.<sup>[[8]](#references)</sup> NFQUEUE 규칙은 로컬 입력/출력 트래픽을 Suricata로 보내며, `-q 0`은 인라인 처리를 위해 큐 0을 선택합니다.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="rules-definitions"></span>규칙 정의

Suricata 규칙/시그니처는 세 부분으로 구성됩니다.<sup>[[5]](#references)</sup>

- **동작**은 시그니처가 일치할 때 어떤 일이 발생하는지 지정합니다.
- **헤더**는 프로토콜, IP 주소, 포트 및 방향을 선택합니다.
- **규칙 옵션**은 일치 항목에 해당하는 세부 정보를 정의합니다.

```bash
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"HTTP GET Request Containing Rule in URI"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"rule"; fast_pattern; classtype:bad-unknown; sid:123; rev:1;)
```

#### <span class="translation-source-anchor" id="유효한-action은-다음과-같습니다"></span><span class="translation-source-anchor" id="valid-actions-are"></span>**유효한 동작은 다음과 같습니다**

- alert - 경고 생성
- pass - 패킷에 대한 추가 검사를 중지
- **drop** - 패킷을 삭제하고 경고 생성
- **reject** - 일치하는 패킷의 발신자에게 RST/ICMP 도달 불가 오류 전송.
- rejectsrc - _reject_ 와 동일
- rejectdst - 일치하는 패킷의 수신자에게 RST/ICMP 오류 패킷 전송.
- rejectboth - 대화의 양쪽에 RST/ICMP 오류 패킷 전송.

#### <span class="translation-source-anchor" id="protocols"></span>**프로토콜**

- tcp (tcp 트래픽용)
- udp
- icmp
- ip (ip는 ‘모두’ 또는 ‘임의’를 의미)
- _layer7 프로토콜_: http, ftp, tls, smb, dns, ssh 등.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="source-및-destination-address"></span><span class="translation-source-anchor" id="source-and-destination-addresses"></span>소스 및 대상 주소

Suricata는 IP 범위, 부정, 그룹화된 주소 목록을 지원합니다.<sup>[[5]](#references)</sup>

| 예시                          | 의미                                    |
| ----------------------------- | ---------------------------------------- |
| ! 1.1.1.1                     | 1.1.1.1을 제외한 모든 IP 주소             |
| !\[1.1.1.1, 1.1.1.2]          | 1.1.1.1과 1.1.1.2를 제외한 모든 IP 주소 |
| $HOME_NET                     | yaml에서 설정한 HOME_NET                  |
| \[$EXTERNAL\_NET, !$HOME_NET] | EXTERNAL_NET이며 HOME_NET은 아님          |
| \[10.0.0.0/24, !10.0.0.5]     | 10.0.0.5를 제외한 10.0.0.0/24            |

#### <span class="translation-source-anchor" id="source-및-destination-port"></span><span class="translation-source-anchor" id="source-and-destination-ports"></span>소스 및 대상 포트

Suricata는 포트 범위, 부정, 포트 목록을 지원합니다.<sup>[[5]](#references)</sup>

| 예시            | 의미                                      |
| --------------- | ---------------------------------------- |
| any             | 임의의 주소                              |
| \[80, 81, 82]   | 포트 80, 81 및 82                       |
| \[80: 82]       | 80부터 82까지의 범위                     |
| \[1024: ]       | 1024부터 가장 높은 포트 번호까지         |
| !80             | 80을 제외한 모든 포트                    |
| \[80:100,!99]   | 80부터 100까지의 범위에서 99는 제외      |
| \[1:80,!\[2,4]] | 1부터 80까지의 범위에서 포트 2와 4는 제외 |

#### <span class="translation-source-anchor" id="direction"></span>방향

Suricata 규칙은 평가할 통신 방향을 지정할 수 있습니다.<sup>[[5]](#references)</sup>

```
source -> destination
source <> destination  (both directions)
```

#### <span class="translation-source-anchor" id="keywords"></span>키워드

아래 예제에서는 메타데이터, IP, ICMP, 페이로드 및 애플리케이션 계층 옵션을 비롯한 Suricata의 규칙 키워드를 사용합니다. 공식 규칙 문서에는 이러한 키워드군과 해당 구문이 정리되어 있습니다.<sup>[[6]](#references)[[9]](#references)</sup>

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
- [7] [15. Linux용 IPS/인라인 설정 — Suricata 7.0.15 문서](https://docs.suricata.io/en/suricata-7.0.15/setting-up-ipsinline-for-linux.html)
- [8] [9.3. 규칙 다시 로드 — Suricata 7.0.14 문서](https://docs.suricata.io/en/suricata-7.0.14/rule-management/rule-reload.html)
- [9] [8. Suricata 규칙 — Suricata 8.0.3 문서](https://docs.suricata.io/en/suricata-8.0.3/rules/index.html)

{{#include ../../../banners/hacktricks-training.md}}
