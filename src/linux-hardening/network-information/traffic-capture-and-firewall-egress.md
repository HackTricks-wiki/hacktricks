# <span class="translation-source-anchor" id="traffic-capture-firewall-and-egress-triage"></span>流量捕获、防火墙与出口流量排查

{{#include ../../banners/hacktricks-training.md}}

找到[本地监听器和 Unix 套接字](local-network-and-socket-triage.md)后，检查哪些网络接口承载其流量，以及哪些防火墙或代理规则会影响其可访问性。仅绑定到回环接口的服务即使无法从其他主机访问，也可能承载敏感的 HTTP 标头。

## <span class="translation-source-anchor" id="check-capture-permissions-and-choose-an-interface"></span>检查捕获权限并选择网络接口

```bash
ip -br addr
ip route
getcap "$(command -v dumpcap)" 2>/dev/null
tcpdump -D 2>/dev/null
```

即使当前用户没有 sudo 权限，`dumpcap`也可能具有数据包捕获能力。检查该可执行文件的实际能力和组权限。只捕获最少量且有用的网络接口、时长和筛选内容；捕获数据可能包含凭据或个人数据。

```bash
sudo tcpdump -i lo -s 0 -w /tmp/loopback.pcap 'tcp port 8080'
tshark -r /tmp/loopback.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
tcpflow -r /tmp/loopback.pcap 2>/dev/null
```

`tcpflow`可重建明文 TCP 流；`tshark`可以筛选捕获数据并提取字段。对于 TLS 流量，解密需要端点密钥，或需要在建立连接前配置了`SSLKEYLOGFILE`的受支持客户端。[本地网络排查页面](local-network-and-socket-triage.md#tls-key-logging)展示了该工作流程。不要把加密捕获数据当作可读明文。

已存储的事件调查文件可能会改变这一判断。[Linux 核心转储是进程内存的映像](https://man7.org/linux/man-pages/man5/core.5.html)，其中可能保留会话密钥；如果可读的转储文件和数据包捕获来自同一进程和会话，分析人员或许能够解密这些流量。先盘点文件的路径和权限，然后分别核实进程身份、捕获时间、协议和密钥格式。解密后的流量或恢复的归档文件只能作为可能存在信息泄露的线索，并不能证明其他账户曾获得访问权限：任何不完整的 SSH 密钥材料仍需先重建、与对应的公钥匹配，并通过该账户的 SSH 策略验证。避免在广泛枚举输出中转储核心文件内容或捕获载荷。

## <span class="translation-source-anchor" id="identify-firewall-layers"></span>识别防火墙层

```bash
sudo nft list ruleset 2>/dev/null
sudo iptables-save 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null
```

`nftables`和`iptables`可能通过 UFW 或 firewalld 等发行版封装工具提供。读取当前生效的规则和封装工具持久化的配置；某种表示形式中可见的规则可能是由另一种工具生成的。在将服务被阻止归因于特定规则之前，检查网络接口、方向、源地址、目标地址、协议、端口和连接状态。请参阅[nftables 规则审查](local-network-and-socket-triage.md#nftables-review-and-authorized-rule-changes)，了解一个针对性示例。

规则参考请参阅[iptables 链、过滤与持久化](iptables-and-suricata.md#iptables)。有关 IDS/IPS 的安装、内联配置和特征规则，请参阅[Suricata 配置与规则](iptables-and-suricata.md#suricata)。

## <span class="translation-source-anchor" id="test-egress-and-proxy-behavior"></span>测试出口流量和代理行为

```bash
ip route get 1.1.1.1
getent hosts example.com
curl -I --connect-timeout 3 https://example.com/
printenv http_proxy https_proxy all_proxy no_proxy 2>/dev/null
```

区分 DNS 故障与 TCP、TLS 或代理故障。测试评估所涉及的特定目标和协议；能够通过 ICMP 访问，并不意味着 TCP 或 UDP 也获准通过。如果配置了代理，请比较预期的代理请求与针对同一目标、按照适用的`no_proxy`规则发出的请求。本地端口转发也可能让其他位置能够访问回环服务；因此，如果防火墙视图与观测到的暴露情况不一致，请检查活动监听器和 SSH 隧道。
{{#include ../../banners/hacktricks-training.md}}
