# Local Network and Socket Triage

{{#include ../../banners/hacktricks-training.md}}

After getting a shell on a Linux host, the most useful network targets are often not exposed externally. Loopback-only services, veth networks, Unix sockets, temporary listeners, packet captures, and local firewall rules can expose credentials or local-only attack surfaces.

This page focuses on practical local post-exploitation techniques, not general remote network pentesting. See [Network Information](./) for the related workflows.

## Loopback and Local Service Enumeration

Start by identifying listening services, their bind addresses, and the owning process when permissions allow it.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

Important patterns:

- `127.0.0.1:<port>` or `[::1]:<port>`: reachable only from the host by default.<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`: reachable on all IPv4 interfaces unless filtered.<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16` on `veth*`, `docker*`, `br-*`, `cni*`: likely container or local lab networks.<sup>[[23]](#references)[[24]](#references)</sup>
- Unix sockets under `/run`, `/var/run`, `/tmp`, or application directories: local IPC surfaces.<sup>[[5]](#references)</sup>

For the historical [snapd socket parsing issue, CVE-2019-7304](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing), inspect the running daemon, its local API socket, and the installed package or snap revision against the fix for that distribution. The bug was in snapd's validation of a peer's socket address, not in `snap-confine`; a set-user-ID `snap-confine` file or an upstream version string alone cannot establish exposure. Ubuntu shipped fixes under release-specific package versions, and snapd may have refreshed from a snap independently of the distribution package. Confirm the actual running build and local socket reachability before assessing the privileged API boundary. Passive enumeration should not send a crafted socket request or install a snap.

A loopback listener launched through [`socat` with `EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html) can pass local client input to a separate program. Correlate the listener's command, executable path, effective child identity, local reachability, and authentication before treating a root-owned custom service as a privilege-escalation lead. A memory-safety flaw or unsafe input-to-command path requires evidence from the specific binary and build; the port number, `socat` process, or root owner alone does not establish it. Passive enumeration should stop at process, socket, and file metadata rather than sending input to the service.

A local Salt master can listen on TCP 4505 and 4506, including on loopback or a container-published host port. [Salt's 3000.2 release notes](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html) describe an unauthenticated method-access flaw, CVE-2020-11651, fixed in upstream 2019.2.4 and 3000.2. Correlate the listener with the actual `salt-master` process, reachable interface, installed package and vendor patches, and its effective container or host identity before treating it as an escalation lead; a port or upstream version alone is not proof. If a master runs inside a container, host-root impact is a separate boundary: confirm a usable host runtime API socket is mounted and accessible from that container. Passive enumeration should not query the Salt request server or create a container to decide exposure. See [Salt's port documentation](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) and [runtime API triage](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md).

Map local ports with lightweight probes.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

Use `nmap` locally when available.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## Socket-activated services and inherited network access

A listener owned by systemd can start a currently inactive service on the first connection. Do not discard an endpoint just because its daemon is absent from `ps`.<sup>[[29]](#references)</sup>

Map socket addresses to the units they activate. `--all` includes inactive socket units, so correlate the listing with `ActiveState` and live listeners. The user-manager command covers the current user's manager, not every user's sockets.<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

Replace `app.socket` with a discovered unit and follow its `ACTIVATES`/`Triggers` target. With `Accept=yes`, inspect the matching `app@.service` template and any active instance instead of assuming `app.service`.<sup>[[29]](#references)</sup> Read both unit files and drop-ins with `cat`, then compare loaded properties with `show`: files edited without a manager reload may differ from the loaded configuration.<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

Look for controls applied to the wrong boundary:

- **`PrivateNetwork=yes` on the service:** activation sockets normally originate in the host network namespace and remain usable by the isolated service. Test from the socket's namespace, not the service's private loopback; check whether the socket unit itself selects another namespace.<sup>[[29]](#references)[[31]](#references)</sup>
- **`RestrictAddressFamilies=AF_UNIX` on the service:** this does not prohibit an inherited TCP socket. It restricts socket creation rather than use of socket-activation descriptors.<sup>[[31]](#references)[[34]](#references)</sup>
- **`IPAddressDeny=any` only on the service:** its IP access list does not filter descriptors received through socket activation. Inspect the socket unit's own allow/deny lists and its parent slices before concluding the endpoint is blocked. These IP filters do not cover Unix sockets.<sup>[[32]](#references)</sup>

After identifying an HTTP listener, test its reachability as the foothold account without changing units or firewall rules. The request can activate the service.<sup>[[29]](#references)</sup> Disable proxy use for this direct test and bound its duration.<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

A response establishes reachability, not permission to perform privileged API operations. Continue with [Unix socket interaction](#unix-socket-interaction-and-command-injection) or [socket command injection](socket-command-injection.md) as appropriate. [Writable service/socket units](../interesting-files-permissions/write-to-root.md#service--socket-files) are a separate escalation path.

Ubuntu 24.04 LTS is a practical example of generated listener configuration: its SSH socket generator derives port/address settings from the SSH daemon configuration. Inspect socket drop-ins and loaded listeners rather than relying only on the daemon's config file.<sup>[[33]](#references)</sup>

## Hidden veth and Container Subnets

Containerized or lab environments often expose services only on a bridge or veth subnet. Enumerate interfaces and routes before assuming a service is unreachable.<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

Find likely local subnets.<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

Probe a discovered subnet carefully.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

The technique is useful when a web panel, debug endpoint, or helper service is hidden from external scans but reachable from the compromised host or container network.

## Notebook service tokens across user boundaries

A loopback notebook service may authenticate with a startup token printed to its process output. If that output is redirected to a log readable by another local account, the token can cross a user boundary and permit code execution in the notebook server's account. Correlate the listening process owner, log destination and permissions, current token configuration, and notebook access controls before treating a log path as an escalation lead. List log metadata during passive enumeration; do not print tokens or connect to the service merely to classify the host.

A Jupyter Lab service can also expose its token in a readable systemd `ExecStart` or in the running command line (`ps auxww`), rather than only in startup logs. In the reported example, `User=analyst` and `--ServerApp.token` identified both the credential and the account behind a `127.0.0.1:8888` listener. With host access, the token and `ssh -L 8888:127.0.0.1:8888 user@host` allowed access to Jupyter Lab's Terminal as that service user. Check the effective unit user, process arguments, listener, and token validity together; loopback binding alone is not an authorization boundary.<sup>[[28]](#references)</sup>

## Local Pivot With socat or SSH

If a service is bound to loopback, expose it through an allowed channel instead of changing the service itself.

Forward a local-only HTTP service with SSH.<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

Bridge a local port with `socat` when you already have shell access.<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

Forward a Unix socket to TCP for local testing.<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

This does not exploit anything by itself. It makes a local-only surface reachable from your tooling so you can interact with it like a normal service.

## Banner Grabbing and Simple Protocols

Not every service is HTTP. Many local services leak enough information through a banner or one-line protocol.

Basic probes.<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

HTTP check without a browser.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

For TLS.<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

The goal is to identify the protocol, authentication scheme, version, and whether the service trusts local clients.

For an aiohttp listener, review its static-route configuration as well as its version. CVE-2024-23334 affects aiohttp before 3.9.2 when a static route enables `follow_symlinks=True`: requests to that route can read files outside the static root. If the service runs as root, it may expose files readable by root, provided the route is reachable. A version banner or loopback bind alone does not establish the vulnerable configuration or file access.<sup>[[27]](#references)</sup>

## Capturing Loopback Traffic

Local traffic can expose headers, bearer tokens, Basic Auth credentials, or application-specific secrets.<sup>[[17]](#references)[[25]](#references)</sup> Capture only in authorized environments.

Capture loopback HTTP traffic.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

Capture a specific local service.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

Decode Basic Auth from a captured or logged header.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

Useful strings to look for in text captures:

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## TLS Key Logging

If you can control the client process environment in a lab, `SSLKEYLOGFILE` can make TLS sessions decryptable in Wireshark or compatible tooling.<sup>[[19]](#references)[[20]](#references)</sup> This is useful for understanding local HTTPS traffic without attacking TLS itself.

Run a client with key logging enabled.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

Capture the traffic at the same time.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

Then load `/tmp/tls.pcap` and `/tmp/sslkeys.log` into Wireshark. This only works when the client library supports NSS-style key logging and you can set the environment before the connection is made.<sup>[[20]](#references)[[21]](#references)</sup>

## Unix Socket Interaction and Command Injection

Unix sockets are local IPC endpoints.<sup>[[5]](#references)</sup> They may expose HTTP APIs, custom protocols, or unsafe command handlers.<sup>[[12]](#references)[[14]](#references)</sup>

A root-owned socket with group write permission is an authorization boundary, not a vulnerability by itself. Compare its group and mode with the current account, identify the listening process, and review what that process accepts from clients before assigning risk. In particular, a privileged service that executes submitted PHP may cross a second boundary if it also trusts a caller-selected `php.ini` path or lets a caller change `disable_functions` or `open_basedir`; inspect the effective configuration and service validation path. The [PHP configuration guide](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md) explains those directives. Socket metadata alone does not establish code execution.

Find sockets.<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Interact with HTTP over a Unix socket.<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

Interact with a raw socket.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

If user-controlled socket input is passed to a shell or privileged helper, it can become command injection.<sup>[[26]](#references)</sup> For a focused example, see [Socket Command Injection](socket-command-injection.md).

## nftables Review and Authorized Rule Changes

Local firewall rules may explain why a service is visible locally but blocked remotely, or why a high port appears unreachable from one interface.<sup>[[22]](#references)</sup>

Review rules.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

Look for drops affecting a target port.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

In an authorized lab, remove a specific blocking rule by handle.<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

Prefer deleting the exact handle over flushing full tables. The technique is to identify the precise filter causing the behavior and change only that rule.<sup>[[22]](#references)</sup>

## Quick Workflow

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

Prioritize services that are local-only, run as a more privileged user, expose admin/debug functions, or trust loopback/container-network clients.



## References

- [1] [ss(8) — Linux manual page](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — Linux manual page](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — Linux manual page](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: IP Version 6 Addressing Architecture](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — Linux manual page](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [Redirections (Bash Reference Manual)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [timeout invocation (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [Port Scanning Techniques (Nmap Reference Guide)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [Host Discovery (Nmap Reference Guide)](https://nmap.org/book/man-host-discovery.html)
- [10] [Port Specification and Scan Order (Nmap Reference Guide)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — Linux manual page](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — Linux manual page](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — OpenBSD manual page](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — OpenSSL Documentation](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — Linux manual page](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: The 'Basic' HTTP Authentication Scheme](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [base64 invocation (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — OpenSSL Documentation](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wireshark Wiki](https://wiki.wireshark.org/tls)
- [21] [Wireshark User’s Guide](https://www.wireshark.org/docs/wsug_html/)
- [22] [nftables manual](https://netfilter.org/projects/nftables/manpage.html)
- [23] [Address Allocation for Private Internets (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — Linux manual page](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [The OAuth 2.0 Authorization Framework: Bearer Token Usage (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78: Improper Neutralization of Special Elements used in an OS Command](https://cwe.mitre.org/data/definitions/78.html)
- [27] [aiohttp maintainer advisory: static route traversal with follow_symlinks](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — Jupyter token exposed through systemd and process arguments](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — Socket unit configuration](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — Introspect units, sockets, and loaded properties](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — Network namespaces and address-family restrictions](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — Socket and service IP access lists](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu: SSHd now uses socket-based activation](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux Audit: RestrictAddressFamilies setting](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
