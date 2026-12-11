# <span class="translation-source-anchor" id="pcap-inspection"></span>Pcap 검사

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP**와 **PCAPNG**는 서로 다른 캡처 형식입니다. **PCAPNG는 PCAP의 유연하고 확장 가능한 후속 형식**이지만, 도구마다 지원 여부가 다릅니다. 도구에서 PCAPNG를 읽을 수 없다면 Wireshark 또는 다른 호환 도구를 사용해 PCAP으로 변환하세요.<sup>[[1]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>pcap 온라인 도구

- pcap의 헤더가 **손상되었다면** 다음을 사용해 **수정**해 보세요: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- [**PacketTotal**](https://packettotal.com)에서 pcap 내 **정보**를 추출하고 **악성코드**를 검색하세요.<sup>[[19]](#references)</sup>
- **악성 활동**을 [**www.virustotal.com**](https://www.virustotal.com)에서 검색하고 [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **브라우저에서 전체 pcap 분석** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="extract-information"></span>정보 추출

다음 도구는 통계, 파일 등을 추출하는 데 유용합니다.

### Wireshark

> [!TIP]
> **PCAP을 분석하려면 기본적으로 Wireshark 사용법을 알아야 합니다**

Wireshark 사용 팁은 다음에서 확인할 수 있습니다:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

브라우저에서 pcap 분석하기.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="xplico-framework"></span>Xplico 프레임워크

[**Xplico**](https://github.com/xplico/xplico)는 PCAP 파일을 디코딩하고 POP/IMAP/SMTP를 통한 이메일, HTTP 콘텐츠, SIP VoIP 통화, FTP 데이터 및 TFTP 데이터를 추출할 수 있는 유닉스 계열 네트워크 포렌식 도구입니다.<sup>[[6]](#references)</sup>

**설치**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**실행**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

자격 증명 _**xplico:xplico**_ 을 사용해 _**127.0.0.1:9876**_ 에 접속합니다

그런 다음 **새 케이스**를 만들고, 케이스 안에 **새 세션**을 만든 다음 **pcap 파일을 업로드**합니다.

### NetworkMiner

Xplico와 마찬가지로 [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner)는 PCAP 트래픽을 분석해 파일, 이미지, 이메일, 비밀번호와 같은 아티팩트를 추출하고 호스트 정보를 취합합니다. 무료 버전은 주로 Windows용입니다.<sup>[[7]](#references)</sup>

### NetWitness Investigator

[**NetWitness Investigator는 여기에서 다운로드할 수 있습니다**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(Windows에서 작동합니다)**.\
공급업체는 이 프리웨어를 악성 활동을 분류하기 위한 대화형 네트워크 세션 분석 도구로 설명하며, 현재 문의 양식을 통해 이용할 수 있도록 안내하고 있습니다.<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

BruteShark의 문서화된 모듈은 HTTP, FTP, Telnet, IMAP 및 SMTP에서 자격 증명을 파싱하고, Hashcat용 Kerberos, NTLM, CRAM-MD5 및 HTTP-Digest 인증 해시를 내보내며, 네트워크 노드와 사용자를 매핑하고, DNS 쿼리를 추출하며, TCP/UDP 세션을 재구성하고, 파일을 카빙할 수 있습니다.<sup>[[9]](#references)</sup>

### Capinfos

Wireshark의 `capinfos`는 기본적으로 캡처 파일에 관한 긴 보고서를 출력합니다.<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep`은 정규 표현식으로 패킷 페이로드를 검색하고 BPF 필터를 사용할 수 있습니다. `-I`는 pcap 호환 캡처 파일을 읽습니다.<sup>[[11]](#references)</sup> 예제에서는 이러한 기능을 결합해 선택한 트래픽에서 HTTP 요청을 검색합니다.

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>카빙

일반적인 카빙 기법을 사용하면 pcap에서 파일과 정보를 추출하는 데 유용할 수 있습니다:


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>자격 증명 캡처

[PCredz](https://github.com/lgandx/PCredz)를 사용하면 저장된 PCAP 파일이나 실시간 인터페이스에서 자격 증명을 파싱할 수 있습니다.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>익스플로잇/멀웨어 확인

### Suricata

**설치 및 설정**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**pcap 확인**

Suricata의 `-r` 옵션은 오프라인 모드에서 PCAP을 재생합니다. 이 예제에서 `-k none`은 체크섬 검사를 비활성화하고, `-v`는 로깅을 늘리며, `-l`은 로그 디렉터리를 지정합니다.<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap)은 PCAP 파일에서 HTTP 스트림을 처리하고, 선택적으로 gzip 스트림의 압축을 해제하며, 추출한 파일을 YARA로 검사하고, `report.txt`를 기록하며, 일치하는 파일을 디렉터리에 저장할 수 있습니다.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>악성코드 분석

알려진 멀웨어의 지문을 찾을 수 있는지 확인하세요:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

> [Zeek](https://docs.zeek.org/en/master/about.html)은 네트워크 보안 모니터(NSM)로 사용되는 패시브 오픈 소스 네트워크 트래픽 분석기이며, 성능 측정과 문제 해결을 포함한 폭넓은 트래픽 분석에도 사용됩니다.<sup>[[15]](#references)</sup>

Zeek은 PCAP 파일이 아니라 구조화된 로그를 생성하므로, 로그를 검사할 때는 `zeek-cut`과 같은 로그 분석 도구를 사용하세요.<sup>[[15]](#references)[[16]](#references)</sup>

### <span class="translation-source-anchor" id="connections-info"></span>연결 정보

아래 예제에서는 `zeek-cut`을 사용해 TSV 로그에서 이름이 지정된 필드를 선택한 다음, 표준 Unix 도구로 연결을 순위별로 정렬하고 개수를 셉니다. RITA를 사용해 장시간 연결, 비컨 통신, DNS 터널링을 분석할 수도 있습니다.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
#Get info about longest connections (add "grep udp" to see only udp traffic)
#The longest connection might be of malware (constant reverse shell?)
cat conn.log | zeek-cut id.orig_h id.orig_p id.resp_h id.resp_p proto service duration | sort -nrk 7 | head -n 10

10.55.100.100   49778   65.52.108.225   443     tcp     -       86222.365445
10.55.100.107   56099   111.221.29.113  443     tcp     -       86220.126151
10.55.100.110   60168   40.77.229.82    443     tcp     -       86160.119664


#Improve the metrics by summing up the total duration time for connections that have the same destination IP and Port.
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto duration | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2 FS $3 FS $4] += $5 } END{ for (key in arr) printf "%s%s%s\n", key, FS, arr[key] }' | sort -nrk 5 | head -n 10

10.55.100.100   65.52.108.225   443     tcp     86222.4
10.55.100.107   111.221.29.113  443     tcp     86220.1
10.55.100.110   40.77.229.82    443     tcp     86160.1

#Get the number of connections summed up per each line
cat conn.log | zeek-cut id.orig_h id.resp_h duration | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2] += $3; count[$1 FS $2] += 1 } END{ for (key in arr) printf "%s%s%s%s%s\n", key, FS, count[key], FS, arr[key] }' | sort -nrk 4 | head -n 10

10.55.100.100   65.52.108.225   1       86222.4
10.55.100.107   111.221.29.113  1       86220.1
10.55.100.110   40.77.229.82    134       86160.1

#Check if any IP is connecting to 1.1.1.1
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto service | grep '1.1.1.1' | sort | uniq -c

#Get number of connections per source IP, dest IP and dest Port
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2 FS $3 FS $4] += 1 } END{ for (key in arr) printf "%s%s%s\n", key, FS, arr[key] }' | sort -nrk 5 | head -n 10


# RITA
#Something similar can be done with the tool rita
rita show-long-connections -H --limit 10 zeek_logs

+---------------+----------------+--------------------------+----------------+
|   SOURCE IP   | DESTINATION IP | DSTPORT:PROTOCOL:SERVICE |    DURATION    |
+---------------+----------------+--------------------------+----------------+
| 10.55.100.100 | 65.52.108.225  | 443:tcp:-                | 23h57m2.3655s  |
| 10.55.100.107 | 111.221.29.113 | 443:tcp:-                | 23h57m0.1262s  |
| 10.55.100.110 | 40.77.229.82   | 443:tcp:-                | 23h56m0.1197s  |

#Get connections info from rita
rita show-beacons zeek_logs | head -n 10
Score,Source IP,Destination IP,Connections,Avg Bytes,Intvl Range,Size Range,Top Intvl,Top Size,Top Intvl Count,Top Size Count,Intvl Skew,Size Skew,Intvl Dispersion,Size Dispersion
1,192.168.88.2,165.227.88.15,108858,197,860,182,1,89,53341,108319,0,0,0,0
1,10.55.100.111,165.227.216.194,20054,92,29,52,1,52,7774,20053,0,0,0,0
0.838,10.55.200.10,205.251.194.64,210,69,29398,4,300,70,109,205,0,0,0,0
```

### <span class="translation-source-anchor" id="dns-info"></span>DNS 정보

```bash
#Get info about each DNS request performed
cat dns.log | zeek-cut -c id.orig_h query qtype_name answers

#Get the number of times each domain was requested and get the top 10
cat dns.log | zeek-cut query | sort | uniq | rev | cut -d '.' -f 1-2 | rev | sort | uniq -c | sort -nr | head -n 10

#Get all the IPs
cat dns.log | zeek-cut id.orig_h query | grep 'example\.com' | cut -f 1 | sort | uniq -c

#Sort the most common DNS record request (should be A)
cat dns.log | zeek-cut qtype_name | sort | uniq -c | sort -nr

#See top DNS domain requested with rita
rita show-exploded-dns -H --limit 10 zeek_logs
```

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>그 밖의 pcap 분석 기법

**암호화되지 않은 DNSCat 데이터 유출**이 포함된 캡처는 [DNSCat 쿼리 디코딩 및 스트림 복구](dnscat-exfiltration.md)를 참조하세요. DNSCat 터널 설정은 별도의 작업입니다.

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Wireshark 사용자 가이드: 캡처 파일 열기](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix - 온라인 pcap / pcapng 복구 서비스](https://f00l.de/hacking/pcapfix.php)
- [3] [VirusTotal API v3 개요](https://docs.virustotal.com/reference/overview)
- [4] [Hybrid Analysis](https://www.hybrid-analysis.com/)
- [5] [A-Packets PCAP 분석기](https://apackets.com/)
- [6] [Xplico - 소개](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [NetWitness Investigator 프리웨어](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [BruteShark 저장소](https://github.com/odedshimon/BruteShark)
- [10] [Wireshark `capinfos` 매뉴얼](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [ngrep 문서](https://ngrep.sourceforge.net/usage.html)
- [12] [PCredz 저장소](https://github.com/lgandx/PCredz)
- [13] [Suricata 명령줄 옵션](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [YaraPcap 저장소](https://github.com/kevthehermit/YaraPcap)
- [15] [Zeek이란?](https://docs.zeek.org/en/master/about/what.html)
- [16] [Zeek 로그 튜토리얼](https://docs.zeek.org/en/master/tutorial/logs.html)
- [17] [RITA 저장소](https://github.com/activecm/rita)
- [18] [Wireshark `editcap` 문서](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [19] [PacketTotal 업로드 API 발표](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
