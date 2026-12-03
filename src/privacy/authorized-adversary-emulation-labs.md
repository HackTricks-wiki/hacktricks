# <span class="translation-source-anchor" id="authorized-adversary-emulation-labs"></span>经授权的对手模拟实验室

{{#include ../banners/hacktricks-training.md}}

这些演练复现的是**可观测的架构**，而非未经授权的入侵。请在专用 Linux 实验主机上运行，并确保安装了 Docker、不含敏感凭据且无法连接第三方目标。固定这些名称，以便明确执行清理操作。

{% hint style="danger" %}
请勿将下文所述的自有容器、AP、路由器、账户或合成交易替换为公共代理、邻居的 Wi-Fi、你无权控制的生产 CDN 租户或真实非法资金。书面授权必须涵盖每个系统和无线电环境。
{% endhint %}

## <span class="translation-source-anchor" id="lab-1-owned-orb-and-redirector-chain"></span>实验 1：自有 ORB 与重定向器链

**目标：** 演示目标端只记录出口节点，而每个中继只能看到相邻跃点。此实验模拟 T1090.003/T1584 结构，不涉及被入侵设备。

**要求：** 安装 Docker Engine，并确保容器名称未被占用且以 `ht-orb-` 开头。

### <span class="translation-source-anchor" id="build"></span>构建

```bash
docker network create ht-orb-entry
docker network create ht-orb-transit
docker network create ht-orb-target

docker run -d --name ht-orb-target --network ht-orb-target nginx:alpine

docker run -d --name ht-orb-r2 --network ht-orb-transit \
  alpine/socat -d -d TCP-LISTEN:8080,fork,reuseaddr TCP:ht-orb-target:80
docker network connect ht-orb-target ht-orb-r2

docker run -d --name ht-orb-r1 --network ht-orb-entry \
  alpine/socat -d -d TCP-LISTEN:8080,fork,reuseaddr TCP:ht-orb-r2:8080
docker network connect ht-orb-transit ht-orb-r1

docker run --rm --network ht-orb-entry curlimages/curl:latest \
  -sS http://ht-orb-r1:8080/ >/dev/null
```

### <span class="translation-source-anchor" id="verify-the-visibility-boundaries"></span>验证可见性边界

```bash
docker logs ht-orb-target
docker logs ht-orb-r1
docker logs ht-orb-r2
docker inspect -f '{{range .NetworkSettings.Networks}}{{.NetworkID}} {{.IPAddress}}{{println}}{{end}}' \
  ht-orb-r1 ht-orb-r2 ht-orb-target
```

预期结果：Nginx 在 `ht-orb-target` 上记录的是 `ht-orb-r2` 地址，而非一次性客户端的地址。中继日志只显示来自相邻网络的连接。通过检查 Docker 控制平面，仍可还原完整路径——这类似于服务提供商/控制器侧的证据。

### <span class="translation-source-anchor" id="detection-experiments"></span>检测实验

1. 每隔 60 秒重复发送请求，并绘制到达间隔和字节数图表。
2. 将 `ht-orb-r2` 替换为名称和地址均不同的新容器，但保持相同的请求频率和应用请求；确认仅依赖 IP 的规则无法识别这条链，而行为特征仍能将其关联起来。
3. 在实验主机上使用 `tcpdump` 捕获三个 Docker 网桥上的流量，并比较时间戳。
4. 停止 `ht-orb-r2`；确认入口不会直接回退连接目标。

### <span class="translation-source-anchor" id="teardown"></span>清理

```bash
docker rm -f ht-orb-r1 ht-orb-r2 ht-orb-target
docker network rm ht-orb-entry ht-orb-transit ht-orb-target
```

## <span class="translation-source-anchor" id="lab-2-snihost-mismatch-and-redirector-logging"></span>实验 2：SNI/Host 不匹配与重定向器日志记录

**目标：** 在私有本地边缘环境中复现域名伪装背后的路由机制，并展示其可见位置。此实验不涉及公共 CDN。

### <span class="translation-source-anchor" id="build-a-local-tls-edge"></span>构建本地 TLS 边缘节点

```bash
ht_front_dir="$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=front.lab' \
  -keyout "$ht_front_dir/key.pem" -out "$ht_front_dir/cert.pem"

cat >"$ht_front_dir/default.conf" <<'EOF'
log_format routing '$remote_addr sni=$ssl_server_name host=$host request="$request"';
server {
    listen 443 ssl;
    server_name front.lab;
    ssl_certificate /etc/nginx/tls/cert.pem;
    ssl_certificate_key /etc/nginx/tls/key.pem;
    access_log /var/log/nginx/access.log routing;
    location / {
        if ($host != origin.lab) { return 404; }
        proxy_pass http://ht-front-target:80;
    }
}
EOF

docker network create ht-front-net
docker run -d --name ht-front-target --network ht-front-net nginx:alpine
docker run -d --name ht-front-edge --network ht-front-net -p 127.0.0.1:8443:443 \
  -v "$ht_front_dir/default.conf:/etc/nginx/conf.d/default.conf:ro" \
  -v "$ht_front_dir:/etc/nginx/tls:ro" nginx:alpine
```

### <span class="translation-source-anchor" id="send-and-observe-the-mismatch"></span>发送并观察不匹配情况

```bash
curl -k --resolve front.lab:8443:127.0.0.1 \
  -H 'Host: origin.lab' https://front.lab:8443/
docker logs ht-front-edge
```

预期日志字段包括 `sni=front.lab host=origin.lab`。除非使用 ECH，否则客户端到边缘节点的数据包捕获会暴露 SNI；该链路上的 HTTP Host 则经过加密。终止 TLS 的边缘节点可以同时看到两者。

现在发送正常请求，并确认策略会拒绝该请求：

```bash
curl -k --resolve front.lab:8443:127.0.0.1 https://front.lab:8443/
```

### <span class="translation-source-anchor" id="detection-assertion"></span>检测断言

仅在规范化端口和大小写，并检查已知反向代理例外情况后，才针对 `sni != host` 触发警报。在确定严重级别之前，补充进程以及租户/源站的上下文。

### <span class="translation-source-anchor" id="teardown-1"></span>清理

```bash
docker rm -f ht-front-edge ht-front-target
docker network rm ht-front-net
rm -rf -- "$ht_front_dir"
```

## <span class="translation-source-anchor" id="lab-3-fast-flux-dns-telemetry"></span>实验 3：快通量 DNS 遥测

**目标：** 生成安全的低 TTL／类似多 ASN 的 DNS 数据集，并验证分析规则。返回的 RFC 5737 文档示例地址在此用途下不可路由。

### <span class="translation-source-anchor" id="run-an-authoritative-server"></span>运行权威服务器

```bash
ht_dns_dir="$(mktemp -d)"
cat >"$ht_dns_dir/Corefile" <<'EOF'
.:53 {
    log
    errors
    file /zones/db.lab lab
}
EOF

mkdir -p "$ht_dns_dir/zones"
cat >"$ht_dns_dir/zones/db.lab" <<'EOF'
$ORIGIN lab.
@ 60 IN SOA ns.lab. hostmaster.lab. 1 60 60 60 5
@ 60 IN NS ns.lab.
ns 60 IN A 192.0.2.53
flux 5 IN A 192.0.2.10
flux 5 IN A 198.51.100.20
flux 5 IN A 203.0.113.30
EOF

docker run -d --name ht-flux-dns -p 127.0.0.1:1053:53/udp \
  -v "$ht_dns_dir/Corefile:/Corefile:ro" \
  -v "$ht_dns_dir/zones:/zones:ro" coredns/coredns:latest -conf /Corefile

for query_number in 1 2 3 4 5; do
  dig @127.0.0.1 -p 1053 flux.lab A +noall +answer
done
docker logs ht-flux-dns
```

预期结果：每个应答都包含三个文档示例 IP 和 5 秒 TTL。真实的快通量还会随时间轮换部分地址；更改区域序列号／地址并重启此临时服务器，即可创建多个时间段。

### <span class="translation-source-anchor" id="analytic-validation"></span>分析规则验证

对于五分钟窗口，计算 `median(TTL)`、不同应答数量、不同的合成 ASN／地理位置标签以及应答更替率。至少要求两个可疑维度，并且还要有进程／后续事件。对已知 CDN 样本运行相同的分析规则，以测量误报率。

### <span class="translation-source-anchor" id="teardown-2"></span>拆除

```bash
docker rm -f ht-flux-dns
rm -rf -- "$ht_dns_dir"
```

## <span class="translation-source-anchor" id="lab-4-nearest-neighbor-wireless-pivot"></span>实验 4：近邻无线网络横向跳转

**目标：** 使用两个自有的“组织”重现 APT28 的边界不匹配问题。由于 Wi-Fi 硬件／驱动命令各不相同，本实验明确规定可验证的角色和证据，而不是假设一条 `hostapd` 命令适用于所有无线设备。

### <span class="translation-source-anchor" id="equipment"></span>设备

- 两台自有 AP，位于隔离的实验室信道／SSID `HT-NEIGHBOR` 和 `HT-TARGET`；
- 一项仅能从 `HT-TARGET` 访问的目标服务；
- 一台自有的双无线电 Linux 跳板机，能够关联到两台 AP；
- 一台位于 `HT-NEIGHBOR` 后方的远程控制工作站；
- RADIUS/NAC 或 AP 关联日志、DHCP 日志以及跳板机审计／进程日志。

### <span class="translation-source-anchor" id="procedure"></span>步骤

1. 对设置进行物理隔离或衰减信号，确保两个 SSID 都不会逸出授权区域。通过现场勘测确认。
2. 为 `HT-TARGET` 配置一个演练身份，并在首次运行时故意省略设备证书／安全状态验证。将此记录为待测条件。
3. 将跳板机的第一个接口连接到 `HT-NEIGHBOR`，第二个接口连接到 `HT-TARGET`。**不要**启用通用网桥；仅通过主机防火墙放行目标服务／端口。
4. 从工作站向跳板机建立经过身份验证的隧道，并通过隧道请求目标服务。
5. 记录跳板机进程／接口创建情况、与两台 AP 的关联、目标 RADIUS 事件、DHCP 租约和目标端看到的源地址。
6. 请检测团队在不查看控制器映射的情况下重建这条链路。
7. 在 `HT-TARGET` 上启用 EAP-TLS／受管设备安全状态验证，移除跳板机获准访问目标所用的证书，然后重复操作。接入应在准入阶段失败。
8. 使用首次出现的随机 MAC 地址重复操作。验证证书／设备判定仍然有效，并且没有规则仅将 MAC 地址视为身份。

### <span class="translation-source-anchor" id="success-criteria"></span>成功标准

- 目标最初看到的是本地 Wi-Fi 客户端，而不是工作站。
- 关联后的遥测数据识别出一个跳板，其邻居控制路径和目标无线电路径同时存在。
- 基于证书/设备的准入控制会阻止第二次运行。
- 没有数据包到达隔离实验室以外的网络。

## <span class="translation-source-anchor" id="lab-5-dead-drop-resolver-sequence"></span>实验 5：死信箱解析器序列

**目标：** 检测某个进程读取看似合法的对象、解码指针后立即联系第二个服务的行为。

### <span class="translation-source-anchor" id="build-1"></span>构建

```bash
docker network create ht-ddr-net
docker run -d --name ht-ddr-c2 --network ht-ddr-net nginx:alpine

docker run -d --name ht-ddr-web --network ht-ddr-net python:3-alpine \
  sh -c 'mkdir -p /srv && printf aHR0cDovL2h0LWRkci1jMjo4MC8= > /srv/profile.txt && python -m http.server 8000 -d /srv'

docker run --rm --name ht-ddr-client --network ht-ddr-net python:3-alpine \
  python -c 'import base64,urllib.request; p=urllib.request.urlopen("http://ht-ddr-web:8000/profile.txt").read(); u=base64.b64decode(p).decode(); print(urllib.request.urlopen(u).status)'

docker logs ht-ddr-web
docker logs ht-ddr-c2
```

编码内容为 `http://ht-ddr-c2:80/`。有效的检测会将同一个短生命周期进程/容器在几秒内读取 `/profile.txt`、解码内容并联系 `ht-ddr-c2` 这几项行为关联起来。对对象响应进行哈希并予以保留。

### <span class="translation-source-anchor" id="teardown-3"></span>拆除

```bash
docker rm -f ht-ddr-web ht-ddr-c2
docker network rm ht-ddr-net
```

## <span class="translation-source-anchor" id="lab-6-synthetic-peel-chain-and-bridge-graph"></span>实验 6：合成剥离链与桥接图

**目标：** 练习追踪数值，不涉及真实资产、账户或服务。

### <span class="translation-source-anchor" id="create-and-trace-the-dataset"></span>创建并追踪数据集

```bash
ht_graph_dir="$(mktemp -d)"
cat >"$ht_graph_dir/edges.csv" <<'EOF'
time,chain,source,destination,amount,label
10:00,A,theft,a1,100,source
10:10,A,a1,shop1,3,payment
10:10,A,a1,a2,96.9,change
10:20,A,a2,shop2,4,payment
10:20,A,a2,a3,92.8,change
10:30,A,a3,bridge_in,90,bridge_deposit
10:36,X,bridge_in,bridge_out,89.5,bridge_link_inference
10:36,B,bridge_out,b1,89.5,bridge_withdrawal
10:50,B,b1,exchange,89,service_deposit
EOF

python3 - "$ht_graph_dir/edges.csv" <<'PY'
import csv, sys
edges = list(csv.DictReader(open(sys.argv[1], newline="")))
frontier, seen = {"theft"}, set()
while frontier:
    src = frontier.pop()
    for e in edges:
        if e["source"] == src and (src, e["destination"]) not in seen:
            seen.add((src, e["destination"]))
            print(f'{e["time"]} {e["chain"]}: {src} -> {e["destination"]} {e["amount"]} [{e["label"]}]')
            frontier.add(e["destination"])
PY
```

分析人员应识别剥离/变更模式，将桥接链接视为需要单独佐证的推断，计算费用/价值差异，并将交易标记为链下证据请求。更改一个数值/时间，并记录置信度如何变化。

### <span class="translation-source-anchor" id="teardown-4"></span>拆除

```bash
rm -rf -- "$ht_graph_dir"
```

## <span class="translation-source-anchor" id="lab-7-passive-traffic-signaling-sensor"></span>实验 7：被动流量信号传感器

**目标：** 模拟被动式、由魔术值激活的植入程序的网络特征，但不创建 shell、持久化机制或远程访问。监听器仅绑定到回环地址，并记录无害事件。

```bash
ht_signal_dir="$(mktemp -d)"
cat >"$ht_signal_dir/listener.py" <<'PY'
import hmac, socket

token = b"HT-LAB-ACTIVATE"
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 45679))
for _ in range(2):
    data, peer = sock.recvfrom(1024)
    if hmac.compare_digest(data, token):
        print(f"authorized lab activation from {peer[0]}", flush=True)
PY

python3 "$ht_signal_dir/listener.py" >"$ht_signal_dir/events.log" &
ht_signal_pid=$!
sleep 1

python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"ordinary-traffic", ("127.0.0.1", 45679))
s.sendto(b"HT-LAB-ACTIVATE", ("127.0.0.1", 45679))
PY

wait "$ht_signal_pid"
cat "$ht_signal_dir/events.log"
rm -rf -- "$ht_signal_dir"
```

预期结果：普通流量不会产生应用程序事件；只有指定令牌才会触发事件。在运行期间捕获回环流量，并确认网络传感器仍能看到两个数据报。然后评估主机控制措施，以检测意外的长时间运行数据包监听器或数据包捕获筛选器。真实的 RedPenguin 被动植入程序会检查路由器上的流量，并提供危险功能；本实验刻意不做这两件事。

## <span class="translation-source-anchor" id="exercise-report-template"></span>演练报告模板

每个实验都需记录：

- 授权与隔离范围；
- 假设和 ATT&CK 技术；
- 拓扑和观察者表；
- 准确的开始/结束时间和配置哈希值；
- 每个传感器的预期事件；
- 实际观测到的事件和数据保留缺口；
- 分析逻辑、阈值和误报样本；
- 目标团队是否重建了攻击路径；
- 缓解措施复测结果；以及
- 拆除/恢复证据。

只有在缓解措施实施后重新运行检测并移除所有实验室资源，演练才算完成。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [MITRE ATT&CK — 多跳代理（T1090.003）](https://attack.mitre.org/techniques/T1090/003/)
- [2] [MITRE ATT&CK — 域前置（T1090.004）](https://attack.mitre.org/techniques/T1090/004/)
- [3] [MITRE ATT&CK — 快速变换 DNS（T1568.001）](https://attack.mitre.org/techniques/T1568/001/)
- [4] [Volexity — 最近邻攻击](https://www.volexity.com/blog/2024/11/22/the-nearest-neighbor-attack-how-a-russian-apt-weaponized-nearby-wi-fi-networks-for-covert-access/)
- [5] [MITRE ATT&CK — 死信箱解析器（T1102.001）](https://attack.mitre.org/techniques/T1102/001/)
- [6] [MITRE ATT&CK — 流量信号（T1205）](https://attack.mitre.org/techniques/T1205/)
{{#include ../banners/hacktricks-training.md}}
