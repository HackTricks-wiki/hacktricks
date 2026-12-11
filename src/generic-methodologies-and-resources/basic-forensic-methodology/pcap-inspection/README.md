# <span class="translation-source-anchor" id="pcap-inspection"></span>Pcap 检查

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** 和 **PCAPNG** 是两种不同的捕获格式；**PCAPNG 是 PCAP 的灵活、可扩展的后继格式**，但各工具的支持情况不一。如果某个工具无法读取 PCAPNG，可以使用 Wireshark 或其他兼容工具将其转换为 PCAP。<sup>[[1]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>在线 pcap 工具

- 如果 pcap 文件头**损坏**，你应该尝试使用以下工具**修复**：[http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php)。<sup>[[2]](#references)</sup>
- 使用 [**PacketTotal**](https://packettotal.com) 提取 **信息**，并在 pcap 中搜索 **恶意软件**。<sup>[[19]](#references)</sup>
- 使用 [**www.virustotal.com**](https://www.virustotal.com) 搜索**恶意活动**，以及 [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com)。<sup>[[3]](#references)[[4]](#references)</sup>
- **在浏览器中进行完整的 pcap 分析：** [**https://apackets.com/**](https://apackets.com/)。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="extract-information"></span>提取信息

以下工具可用于提取统计信息、文件等。

### Wireshark

> [!TIP]
> **如果你要分析 PCAP，基本上必须知道如何使用 Wireshark**

你可以在以下位置找到一些 Wireshark 使用技巧：


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

在浏览器中进行 pcap 分析。<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="xplico-framework"></span>Xplico 框架

[**Xplico**](https://github.com/xplico/xplico) 是一款类 Unix 网络取证工具，可以解码 PCAP 文件，并提取 POP/IMAP/SMTP 邮件、HTTP 内容、SIP VoIP 通话、FTP 数据和 TFTP 数据。<sup>[[6]](#references)</sup>

**安装**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**运行**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

使用凭据 _**xplico:xplico**_ 访问 _**127.0.0.1:9876**_

然后**新建一个案件**，在案件中**新建一个会话**，并**上传 pcap** 文件。

### NetworkMiner

与 Xplico 类似，[**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) 会解析 PCAP 流量以提取文件、图像、邮件和密码等数据，并汇总主机信息；其免费版主要面向 Windows。<sup>[[7]](#references)</sup>

### NetWitness Investigator

你可以从[**这里下载 NetWitness Investigator**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **（可在 Windows 上运行）**。\
厂商将这款免费软件描述为一种交互式网络会话分析工具，可用于恶意活动的初步筛查；目前，用户需要通过联系表单申请访问。<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

BruteShark 文档所述的模块可从 HTTP、FTP、Telnet、IMAP 和 SMTP 中解析凭据；导出 Kerberos、NTLM、CRAM-MD5 和 HTTP-Digest 身份验证哈希，供 Hashcat 使用；映射网络节点和用户；提取 DNS 查询；重建 TCP/UDP 会话；以及提取文件。<sup>[[9]](#references)</sup>

### Capinfos

Wireshark 的 `capinfos` 默认会为捕获文件打印一份详细报告。<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep` 使用正则表达式搜索数据包负载，并支持 BPF 过滤器；`-I` 用于读取兼容 pcap 的捕获文件。<sup>[[11]](#references)</sup>此示例结合这些功能，在所选流量中搜索 HTTP 请求。

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>文件提取

使用常见的文件提取技术，可以从 pcap 中提取文件和信息：


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>捕获凭据

你可以使用 [PCredz](https://github.com/lgandx/PCredz) 从已保存的 PCAP 文件或实时网络接口中解析凭据。<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>检查漏洞利用/恶意软件

### Suricata

**安装和设置**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**检查 pcap**

Suricata 的 `-r` 选项可在离线模式下重放 PCAP；在此示例中，`-k none` 用于禁用校验和检查，`-v` 用于增加日志详细程度，`-l` 用于指定日志目录。<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) 可处理 PCAP 文件中的 HTTP 流，可选地解压 gzip 流，使用 YARA 扫描提取的文件，将结果写入 `report.txt`，并可将匹配的文件保存到目录中。<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>恶意软件分析

检查能否找到已知恶意软件的任何特征：


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

> [Zeek](https://docs.zeek.org/en/master/about.html) 是一款被动式开源网络流量分析器，可用作网络安全监控器（NSM），也可用于更广泛的流量分析，包括性能测量和故障排除。<sup>[[15]](#references)</sup>

Zeek 生成的是结构化日志，而不是 PCAP 文件，因此请使用 `zeek-cut` 等日志分析工具检查这些日志。<sup>[[15]](#references)[[16]](#references)</sup>

### <span class="translation-source-anchor" id="connections-info"></span>连接信息

以下示例使用 `zeek-cut` 从 TSV 日志中选取指定字段，然后使用标准 Unix 工具对连接进行排序和计数；RITA 也可以导入 Zeek 日志，用于分析长连接、信标通信和 DNS 隧道。<sup>[[16]](#references)[[17]](#references)</sup>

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

### <span class="translation-source-anchor" id="dns-info"></span>DNS 信息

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

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>其他 pcap 分析技巧

有关包含**未加密 DNSCat 数据外传**的抓包，请参阅[DNSCat 查询解码和流恢复](dnscat-exfiltration.md)。DNSCat 隧道的设置是另一项独立任务。

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Wireshark 用户指南：打开抓包文件](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix - 在线 pcap / pcapng 修复服务](https://f00l.de/hacking/pcapfix.php)
- [3] [VirusTotal API v3 概览](https://docs.virustotal.com/reference/overview)
- [4] [Hybrid Analysis](https://www.hybrid-analysis.com/)
- [5] [A-Packets PCAP 分析器](https://apackets.com/)
- [6] [Xplico - 关于](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [NetWitness Investigator 免费版](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [BruteShark 代码仓库](https://github.com/odedshimon/BruteShark)
- [10] [Wireshark `capinfos` 手册](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [ngrep 文档](https://ngrep.sourceforge.net/usage.html)
- [12] [PCredz 代码仓库](https://github.com/lgandx/PCredz)
- [13] [Suricata 命令行选项](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [YaraPcap 代码仓库](https://github.com/kevthehermit/YaraPcap)
- [15] [什么是 Zeek？](https://docs.zeek.org/en/master/about/what.html)
- [16] [Zeek 日志教程](https://docs.zeek.org/en/master/tutorial/logs.html)
- [17] [RITA 代码仓库](https://github.com/activecm/rita)
- [18] [Wireshark `editcap` 文档](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [19] [PacketTotal 上传 API 公告](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
