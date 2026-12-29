# Pcap Inspection

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** and **PCAPNG** are distinct capture formats; **PCAPNG is a flexible, extensible successor to PCAP**, but support varies across tools. If a tool cannot read PCAPNG, convert it to PCAP with Wireshark or another compatible tool.<sup>[[1]](#references)[[15]](#references)</sup>

## Online tools for pcaps

- If the header of your pcap is **broken** you should try to **fix** it using: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Extract **information** and search for **malware** inside a pcap in [**PacketTotal**](https://packettotal.com).<sup>[[16]](#references)</sup>
- Search for **malicious activity** using [**www.virustotal.com**](https://www.virustotal.com) and [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Full pcap analysis from the browser in** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>
- **Full pcap/PCAPNG analysis from the browser with local parsing** in [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/).

## Extract Information

The following tools are useful to extract statistics, files, etc.

### Wireshark

> [!TIP]
> **If you are going to analyze a PCAP you basically must to know how to use Wireshark**

You can find some Wireshark tricks in:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

Pcap analysis from the browser.<sup>[[5]](#references)</sup>

### Xplico Framework

[**Xplico**](https://github.com/xplico/xplico) is a Unix-like network-forensics tool that decodes PCAP files and can extract email over POP/IMAP/SMTP, HTTP contents, SIP VoIP calls, FTP data, and TFTP data.<sup>[[6]](#references)</sup>

**Install**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**Run**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

Access to _**127.0.0.1:9876**_ with credentials _**xplico:xplico**_

Then create a **new case**, create a **new session** inside the case and **upload the pcap** file.

### NetworkMiner

Like Xplico, [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) parses PCAP traffic to extract artifacts such as files, images, email, and passwords, and it aggregates host information; its free edition is primarily for Windows.<sup>[[7]](#references)</sup>

### NetWitness Investigator

You can download [**NetWitness Investigator from here**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(It works in Windows)**.\
The vendor describes the freeware as an interactive network-session analysis tool for malicious-activity triage and currently presents access through a contact form.<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

BruteShark's documented modules can parse credentials from HTTP, FTP, Telnet, IMAP, and SMTP, export Kerberos, NTLM, CRAM-MD5, and HTTP-Digest authentication hashes for Hashcat, map network nodes and users, extract DNS queries, rebuild TCP/UDP sessions, and carve files.<sup>[[9]](#references)</sup>

### Capinfos

Wireshark's `capinfos` prints a long report for a capture file by default.<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep` searches packet payloads with regular expressions and accepts BPF filters; `-I` reads a pcap-compatible capture file.<sup>[[11]](#references)</sup> The example combines those features to search for an HTTP request in selected traffic.

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### Carving

Using common carving techniques can be useful to extract files and information from the pcap:


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### Capturing credentials

You can use [PCredz](https://github.com/lgandx/PCredz) to parse credentials from a stored PCAP file or a live interface.<sup>[[12]](#references)</sup>

## Check Exploits/Malware

### Suricata

**Install and setup**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**Check pcap**

Suricata's `-r` option replays a PCAP in offline mode; in this example, `-k none` disables checksum checks, `-v` increases logging, and `-l` selects the log directory.<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

For live-interface setup, inline IPS configuration, and signature syntax, see [Suricata installation and rules](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata). The offline PCAP workflow above remains here.

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) processes HTTP streams from PCAP files, optionally decompresses gzip streams, scans extracted files with YARA, writes `report.txt`, and can save matching files to a directory.<sup>[[14]](#references)</sup>

### Malware Analysis

Check if you can find any fingerprint of a known malware:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

For structured logs rather than a PCAP, use [Zeek and RITA connection analysis](../network-log-analysis.md#connection-durations-counts-and-beacons) and [DNS log analysis](../network-log-analysis.md#dns-queries-record-types-and-domains).

## Other pcap analysis tricks

For a capture containing **unencrypted DNSCat exfiltration**, see [DNSCat query decoding and stream recovery](dnscat-exfiltration.md). The DNSCat tunnel setup is a separate task.

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## References

- [1] [Wireshark User's Guide: Open Capture Files](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix - online pcap / pcapng repair service](https://f00l.de/hacking/pcapfix.php)
- [3] [VirusTotal API v3 Overview](https://docs.virustotal.com/reference/overview)
- [4] [Hybrid Analysis](https://www.hybrid-analysis.com/)
- [5] [A-Packets PCAP Analyzer](https://apackets.com/)
- [6] [Xplico - About](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [NetWitness Investigator Freeware](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [BruteShark repository](https://github.com/odedshimon/BruteShark)
- [10] [Wireshark `capinfos` manual](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [ngrep documentation](https://ngrep.sourceforge.net/usage.html)
- [12] [PCredz repository](https://github.com/lgandx/PCredz)
- [13] [Suricata command-line options](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [YaraPcap repository](https://github.com/kevthehermit/YaraPcap)
- [15] [Wireshark `editcap` documentation](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [PacketTotal Upload API announcement](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
