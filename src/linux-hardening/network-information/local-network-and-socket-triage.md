# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>本地网络与套接字排查

{{#include ../../banners/hacktricks-training.md}}

在 Linux 主机上获得 shell 后，最有价值的网络目标往往并未暴露在外部。仅绑定回环地址的服务、veth 网络、Unix 套接字、临时监听器、数据包捕获以及本地防火墙规则，都可能暴露凭据或仅限本地访问的攻击面。

本页侧重于实用的本地后渗透技术，而非一般的远程网络渗透测试。相关工作流请参阅[网络信息](./)。

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>回环地址与本地服务枚举

首先识别正在监听的服务、其绑定地址，以及权限允许时对应的所属进程。<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

重要模式：

- `127.0.0.1:<port>` 或 `[::1]:<port>`：默认情况下只能从主机本身访问。<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`：除非受到过滤，否则可通过所有 IPv4 接口访问。<sup>[[3]](#references)</sup>
- `10.0.0.0/8`、`172.16.0.0/12` 或 `192.168.0.0/16`，且位于 `veth*`、`docker*`、`br-*`、`cni*` 上：可能是容器网络或本地实验网络。<sup>[[23]](#references)[[24]](#references)</sup>
- 位于 `/run`、`/var/run`、`/tmp` 或应用目录下的 Unix 套接字：本地 IPC 攻击面。<sup>[[5]](#references)</sup>

对于历史上的 [snapd 套接字解析问题（CVE-2019-7304）](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing)，请检查正在运行的守护进程、其本地 API 套接字，以及已安装软件包或 snap 的修订版本，并与该发行版对应的修复版本进行比对。该漏洞出在 snapd 对对端套接字地址的验证中，而不在 `snap-confine`；仅凭一个设置了 set-user-ID 位的 `snap-confine` 文件或上游版本字符串，无法确认是否存在风险。Ubuntu 针对不同发行版提供了对应版本的软件包修复，而 snapd 也可能通过 snap 独立更新，与发行版软件包无关。评估特权 API 边界前，请确认实际运行的构建版本以及本地套接字是否可访问。被动枚举不应发送特制的套接字请求，也不应安装 snap。

通过 [`socat` 配合 `EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html) 启动的回环监听器，可以将本地客户端输入传递给另一个程序。在将 root 所有的自定义服务视为提权线索之前，请结合监听器的命令、可执行文件路径、子进程的有效身份、本地可达性及身份验证进行判断。要认定存在内存安全缺陷或不安全的输入到命令路径，必须有针对特定二进制文件及构建版本的证据；端口号、`socat` 进程或 root 所有者身份本身都不足以证明这一点。被动枚举应止步于进程、套接字和文件元数据，不应向服务发送输入。

本地 Salt master 可以监听 TCP 4505 和 4506 端口，包括回环地址上的端口或映射到主机端口的容器端口。[Salt 3000.2 版发行说明](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html)介绍了一项未经身份验证即可访问方法的漏洞， CVE-2020-11651，该漏洞已在上游 2019.2.4 和 3000.2 版本中修复。在将其视为提权线索之前，请结合实际的 `salt-master` 进程、可访问的接口、已安装的软件包及供应商补丁，以及其在容器或主机上的有效身份进行判断；端口或上游版本本身都不是证据。如果 master 在容器内运行，则影响主机 root 权限属于另一个边界：请确认该容器已挂载可用的主机运行时 API 套接字，且能够访问该套接字。被动枚举不应查询 Salt 请求服务器，也不应为了判断风险而创建容器。请参阅[Salt 的端口文档](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html)和[运行时 API 分流处理](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md)。

使用轻量级探测工具映射本地端口。<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

如果本地有 `nmap`，请使用它。<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>套接字激活服务和继承的网络访问权限

由 systemd 管理的监听器可在首次连接时启动当前未运行的服务。不要仅仅因为在 `ps` 中看不到守护进程，就丢弃相应端点。<sup>[[29]](#references)</sup>

将套接字地址映射到它们激活的单元。`--all` 会包含非活动套接字单元，因此请将列表与 `ActiveState` 和实时监听器进行对照。用户管理器命令只涵盖当前用户的管理器，不会列出所有用户的套接字。<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

将 `app.socket` 替换为发现的单元，并沿着其 `ACTIVATES`/`Triggers` 目标进行追踪。对于 `Accept=yes`，请检查匹配的 `app@.service` 模板和任何活动实例，而不要想当然地认为是 `app.service`。<sup>[[29]](#references)</sup> 使用 `cat` 读取这两个单元文件及其 drop-in 文件， 然后使用 `show` 对比已加载的属性：未重新加载管理器就编辑的文件，可能与已加载的配置不同。<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

留意应用在错误边界上的控制项：

- **服务上的 `PrivateNetwork=yes`：** 激活套接字通常源自主机网络命名空间，并且在隔离服务中仍可使用。请从套接字所在的命名空间进行测试，而不是从服务的专用回环接口测试；还要检查套接字单元本身是否指定了另一个命名空间。<sup>[[29]](#references)[[31]](#references)</sup>
- **服务上的 `RestrictAddressFamilies=AF_UNIX`：** 这不会禁止使用继承的 TCP 套接字。它限制的是创建套接字，而非使用套接字激活描述符。<sup>[[31]](#references)[[34]](#references)</sup>
- **仅在服务上设置 `IPAddressDeny=any`：** 该 IP 访问列表不会过滤通过套接字激活接收的描述符。在断定端点已被阻止之前，请检查套接字单元自身的允许/拒绝列表及其父切片。这些 IP 过滤器不适用于 Unix 套接字。<sup>[[32]](#references)</sup>

识别出 HTTP 监听器后，请以立足点账户测试其可达性，不要更改单元或防火墙规则。该请求可能会激活服务。<sup>[[29]](#references)</sup>进行此直接测试时，请禁用代理并限制测试时长。<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

收到响应只能证明可以访问，并不代表有权限执行特权 API 操作。视情况继续阅读[Unix 套接字交互](#unix-socket-interaction-and-command-injection)或[套接字命令注入](socket-command-injection.md)。[可写的服务/套接字单元](../interesting-files-permissions/write-to-root.md#service--socket-files)是另一条提权途径。

Ubuntu 24.04 LTS 是生成式监听器配置的一个实际示例：其 SSH 套接字生成器会根据 SSH 守护进程配置推导端口/地址设置。请检查套接字 drop-in 文件和已加载的监听器，而不要只依赖守护进程的配置文件。<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>隐藏的 veth 和容器子网

容器化或实验环境通常只会在网桥或 veth 子网上暴露服务。在断定服务不可达之前，请枚举网络接口和路由。<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

查找可能的本地子网。<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

谨慎探测发现的子网。<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

当 Web 面板、调试端点或辅助服务对外部扫描不可见、但可从已攻陷主机或容器网络访问时，这项技术很有用。

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>跨用户边界的 Notebook 服务令牌

回环地址上的 Notebook 服务可能会使用启动令牌进行身份验证，该令牌会打印到进程输出中。如果将该输出重定向到其他本地账户可读取的日志，令牌就可能跨越用户边界，使攻击者能够以 Notebook 服务器账户的身份执行代码。在将日志路径视为提权线索之前，应综合核对监听进程的所有者、日志目标位置及其权限、当前令牌配置，以及 Notebook 的访问控制。被动枚举时列出日志元数据；不要打印令牌，也不要仅为了判断主机类型而连接服务。

Jupyter Lab 服务也可能在可读取的 systemd `ExecStart` 配置项或运行中的命令行（`ps auxww`）中暴露令牌，而不只是将其写入启动日志。在报告的示例中，`User=analyst` 和 `--ServerApp.token` 标明了凭据，以及 `127.0.0.1:8888` 监听服务所使用的账户。拥有主机访问权限后，使用该令牌和 `ssh -L 8888:127.0.0.1:8888 user@host`，即可作为该服务用户访问 Jupyter Lab 的终端。应一并检查生效的单元用户、进程参数、监听器和令牌有效性；仅绑定到回环地址并不构成授权边界。<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>使用 socat 或 SSH 进行本地转发

如果服务绑定到回环地址，应通过允许的通道访问它，而不要更改服务本身。

使用 SSH 转发仅限本地访问的 HTTP 服务。<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

已有 Shell 访问权限时，使用 `socat` 桥接本地端口。<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

将 Unix 套接字转发到 TCP，以便进行本地测试。<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

这本身并不构成利用；它只是让你的工具能够访问仅限本地的服务界面，使你可以像与普通服务交互一样使用它。

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>横幅抓取与简单协议

并非所有服务都是 HTTP。许多本地服务会通过横幅或单行协议泄露足够的信息。

基本探测。<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

无需浏览器即可检查 HTTP。<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

针对 TLS。<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

目标是识别协议、身份验证方案、版本，以及该服务是否信任本地客户端。

对于 aiohttp 监听器，除了版本之外，还应检查其静态路由配置。当静态路由启用了 `follow_symlinks=True` 时，CVE-2024-23334 会影响 3.9.2 之前的 aiohttp 版本：对该路由的请求可能会读取静态根目录之外的文件。如果服务以 root 身份运行，只要该路由可访问，就可能暴露 root 有权读取的文件。仅凭版本横幅或绑定到回环地址，无法证明存在易受攻击的配置或文件访问权限。<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>捕获回环流量

本地流量可能会暴露标头、承载令牌、Basic Auth 凭据或特定于应用程序的机密信息。<sup>[[17]](#references)[[25]](#references)</sup> 仅在获得授权的环境中进行捕获。

捕获回环 HTTP 流量。<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

捕获特定的本地服务。<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

从捕获或记录的标头中解码 Basic Auth。<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

在文本捕获中值得查找的字符串：

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>TLS 密钥日志记录

如果你能在实验环境中控制客户端进程的环境变量，`SSLKEYLOGFILE` 可以让 TLS 会话能够在 Wireshark 或兼容工具中解密。<sup>[[19]](#references)[[20]](#references)</sup> 这有助于了解本地 HTTPS 流量，而无需攻击 TLS 本身。

启用密钥日志记录后运行客户端。<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

同时捕获流量。<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

然后将 `/tmp/tls.pcap` 和 `/tmp/sslkeys.log` 加载到 Wireshark 中。只有客户端库支持 NSS 风格的密钥日志记录，并且你能在建立连接前设置环境变量时，此方法才有效。<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Unix 套接字交互与命令注入

Unix 套接字是本地 IPC 端点。<sup>[[5]](#references)</sup> 它们可能会暴露 HTTP API、自定义协议或不安全的命令处理程序。<sup>[[12]](#references)[[14]](#references)</sup>

由 root 拥有且具有组写入权限的套接字属于授权边界，本身并不构成漏洞。在评估风险前，应将其组和权限模式与当前账户进行比较，确定监听进程，并检查该进程接受客户端发送的哪些内容。特别是，如果特权服务会执行提交的 PHP，同时还信任调用方选择的 `php.ini` 路径，或允许调用方更改 `disable_functions` 或 `open_basedir`，那么它可能越过第二道边界；请检查生效配置和服务验证路径。[PHP 配置指南](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md)介绍了这些指令。仅凭套接字元数据无法证明存在代码执行。

查找套接字。<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

通过 Unix 套接字与 HTTP 交互。<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

与原始套接字交互。<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

如果用户可控的套接字输入被传递给 shell 或特权辅助程序，就可能导致命令注入。<sup>[[26]](#references)</sup> 如需了解具体示例，请参阅 [套接字命令注入](socket-command-injection.md)。

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>nftables 审查与授权规则变更

本地防火墙规则可能解释为什么某项服务在本地可见、但从远程访问时被阻止，或者为什么某个高端口从一个网络接口无法访问。<sup>[[22]](#references)</sup>

查看规则。<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

查找会丢弃目标端口流量的规则。<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

在获准的实验环境中，按句柄删除特定的阻止规则。<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

优先删除确切的句柄，而不是清空整个表。方法是找出导致该行为的确切过滤规则，并且只修改该规则。<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>快速工作流程

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

优先检查仅限本地访问、以更高权限用户身份运行、开放管理/调试功能，或信任环回/容器网络客户端的服务。



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [ss(8) — Linux 手册页](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — Linux 手册页](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — Linux 手册页](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291：IP 版本 6 寻址架构](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — Linux 手册页](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [重定向（Bash 参考手册）](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [timeout 调用方式（GNU Coreutils）](https://www.gnu.org/s/coreutils/timeout)
- [8] [端口扫描技术（Nmap 参考指南）](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [主机发现（Nmap 参考指南）](https://nmap.org/book/man-host-discovery.html)
- [10] [端口指定与扫描顺序（Nmap 参考指南）](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — Linux 手册页](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — Linux 手册页](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — OpenBSD 手册页](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — OpenSSL 文档](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — Linux 手册页](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617：“Basic”HTTP 身份验证方案](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [base64 调用方式（GNU Coreutils）](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — OpenSSL 文档](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wireshark Wiki](https://wiki.wireshark.org/tls)
- [21] [Wireshark 用户指南](https://www.wireshark.org/docs/wsug_html/)
- [22] [nftables 手册](https://netfilter.org/projects/nftables/manpage.html)
- [23] [私有互联网的地址分配 (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — Linux 手册页](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [OAuth 2.0 授权框架：承载令牌的使用 (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78：操作系统命令中特殊元素的不当中和](https://cwe.mitre.org/data/definitions/78.html)
- [27] [aiohttp 维护者安全公告：使用 follow_symlinks 时的静态路由目录遍历](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB：DevHub — 通过 systemd 和进程参数暴露 Jupyter 令牌](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — 套接字单元配置](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — 检查单元、套接字和已加载的属性](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — 网络命名空间和地址族限制](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — 套接字和服务 IP 访问列表](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu：SSHd 现在使用基于套接字的激活](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux Audit：RestrictAddressFamilies 设置](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
