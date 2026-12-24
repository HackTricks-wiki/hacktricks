# <span class="translation-source-anchor" id="network-log-analysis-zeek-and-rita"></span>네트워크 로그 분석(Zeek 및 RITA)

{{#include ../../banners/hacktricks-training.md}}

> [Zeek](https://docs.zeek.org/en/master/about.html)는 네트워크 보안 모니터(NSM)로 사용되는 패시브 오픈 소스 네트워크 트래픽 분석기이며, 성능 측정과 문제 해결을 비롯한 폭넓은 트래픽 분석에도 사용됩니다.<sup>[[1]](#references)</sup>

Zeek는 PCAP 파일 대신 구조화된 로그를 생성하므로, 해당 로그를 검사하려면 `zeek-cut`과 같은 로그 분석 도구를 사용하세요.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="connection-durations-counts-and-beacons"></span>연결 지속 시간, 횟수 및 비컨

아래 예시에서는 `zeek-cut`으로 TSV 로그에서 지정된 필드를 선택한 다음, 표준 Unix 도구로 연결 순위를 매기고 횟수를 셉니다. RITA를 사용해 Zeek 로그를 가져와 장시간 연결, 비컨 활동 및 DNS 터널링을 분석할 수도 있습니다.<sup>[[2]](#references)[[3]](#references)</sup>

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

## <span class="translation-source-anchor" id="dns-queries-record-types-and-domains"></span>DNS 쿼리, 레코드 유형 및 도메인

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

생성된 로그가 아닌 캡처 파일을 검사하려면 [PCAP 검사 및 정보 추출](pcap-inspection/README.md#extract-information)을 참조하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Zeek란?](https://docs.zeek.org/en/master/about/what.html)
- [2] [Zeek 로그 튜토리얼](https://docs.zeek.org/en/master/tutorial/logs.html)
- [3] [RITA 저장소](https://github.com/activecm/rita)

{{#include ../../banners/hacktricks-training.md}}
