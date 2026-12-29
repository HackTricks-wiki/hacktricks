# <span class="translation-source-anchor" id="pcap-inspection"></span>Pcap 检查

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** 和 **PCAPNG** 是两种不同的捕获格式；**PCAPNG 是 PCAP 的灵活、可扩展的后继格式**，但各工具的支持情况不一。如果某个工具无法读取 PCAPNG，请使用 Wireshark 或其他兼容工具将其转换为 PCAP。<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>在线 pcap 工具

- 如果 pcap 文件头**损坏**，你应该尝试使用以下工具**修复**：[http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php)。<sup>[[2]](#references)</sup>
- 在 [**PacketTotal**](https://packettotal.com) 中提取**信息**并搜索 pcap 中的**恶意软件**。<sup>[[16]](#references)</sup>
- 使用 [**www.virustotal.com**](https://www.virustotal.com) 搜索**恶意活动**，以及 [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com)。<sup>[[3]](#references)[[4]](#references)</sup>
- **在浏览器中进行完整的 pcap 分析：** [**https://apackets.com/**](https://apackets.com/)。<sup>[[5]](#references)</sup>
- **通过浏览器进行完整的 pcap/PCAPNG 分析，并在本地解析**，位于 [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/)。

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

有关实时接口设置、内联 IPS 配置和签名语法，请参阅[Suricata 安装与规则](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata)。上面的离线 PCAP 工作流仍保留在此处。

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) 可处理 PCAP 文件中的 HTTP 流，可选地解压 gzip 流，使用 YARA 扫描提取的文件，将结果写入 `report.txt`，并可将匹配的文件保存到目录中。<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>恶意软件分析

检查能否找到已知恶意软件的任何特征：


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

对于结构化日志而非 PCAP，请使用 [Zeek 和 RITA 连接分析](../network-log-analysis.md#connection-durations-counts-and-beacons)以及[DNS 日志分析](../network-log-analysis.md#dns-queries-record-types-and-domains)。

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
- [4] [混合分析](https://www.hybrid-analysis.com/)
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
- [15] [Wireshark `editcap` 文档](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [PacketTotal 上传 API 公告](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
