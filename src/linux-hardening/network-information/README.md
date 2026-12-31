# Network Information

{{#include ../../banners/hacktricks-training.md}}

Local listeners, Unix sockets, and network-facing software may expose paths that are invisible from an external scan. Start with the host's listening services and the process that owns each endpoint.

- [Traffic capture, firewall, and egress triage](traffic-capture-and-firewall-egress.md) covers packet capture, filtering, proxies, and connectivity tests.
- [Iptables firewall and Suricata IDS/IPS](iptables-and-suricata.md) covers rule examples, persistence, signatures, and inline inspection.
- [Local network and socket triage](local-network-and-socket-triage.md) covers loopback services, Unix sockets, and container networks.
- [Socket command injection](socket-command-injection.md) covers commands accepted through exposed local sockets.
- For Cisco SD-WAN Manager appliance footholds, see [vManage local privilege escalation](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md); its ConfD CLI, REST API, and root-owned import paths are distinct from general socket triage.

Also map [socket-activated services](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access): an inactive daemon can still be reachable through a listener held by systemd.<sup>[[1]](#references)</sup>



## References

- [1] [systemd.socket — Socket unit configuration](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
