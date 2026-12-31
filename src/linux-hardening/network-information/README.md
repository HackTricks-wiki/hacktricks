# <span class="translation-source-anchor" id="network-information"></span>网络信息

{{#include ../../banners/hacktricks-training.md}}

本地监听器、Unix 套接字和面向网络的软件可能暴露出外部扫描无法发现的路径。首先检查主机上的监听服务以及拥有各个端点的进程。

- [流量捕获、防火墙与出口流量排查](traffic-capture-and-firewall-egress.md)涵盖数据包捕获、过滤、代理和连接测试。
- [Iptables 防火墙和 Suricata IDS/IPS](iptables-and-suricata.md)涵盖规则示例、持久化、签名和内联检测。
- [本地网络与套接字排查](local-network-and-socket-triage.md)涵盖回环服务、Unix 套接字和容器网络。
- [套接字命令注入](socket-command-injection.md)涵盖通过暴露的本地套接字接受的命令。
- 对于 Cisco SD-WAN Manager 设备的立足点，请参阅[vManage 本地权限提升](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md)；其 ConfD CLI、REST API 和由 root 所有的导入路径不同于常规套接字排查。

还要梳理[由套接字激活的服务](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access)：即使守护进程处于非活动状态，仍可通过由 systemd 持有的监听器访问。<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [systemd.socket — 套接字单元配置](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
