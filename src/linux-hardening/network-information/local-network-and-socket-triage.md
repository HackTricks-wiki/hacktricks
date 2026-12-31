# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>Phân loại mạng cục bộ và socket

{{#include ../../banners/hacktricks-training.md}}

Sau khi có được shell trên máy chủ Linux, các mục tiêu mạng hữu ích nhất thường không được công khai ra bên ngoài. Các dịch vụ chỉ lắng nghe trên loopback, mạng veth, socket Unix, trình lắng nghe tạm thời, dữ liệu bắt gói tin và quy tắc tường lửa cục bộ có thể làm lộ thông tin xác thực hoặc bề mặt tấn công chỉ có thể truy cập nội bộ.

Trang này tập trung vào các kỹ thuật hậu khai thác cục bộ mang tính thực tiễn, không phải kiểm thử xâm nhập mạng từ xa nói chung. Xem [Thông tin mạng](./) để biết các quy trình liên quan.

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>Liệt kê dịch vụ loopback và dịch vụ cục bộ

Trước tiên, hãy xác định các dịch vụ đang lắng nghe, địa chỉ bind và tiến trình sở hữu chúng nếu có đủ quyền.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

Các dấu hiệu quan trọng:

- `127.0.0.1:<port>` hoặc `[::1]:<port>`: theo mặc định, chỉ có thể truy cập từ máy chủ.<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`: có thể truy cập trên mọi giao diện IPv4, trừ khi bị lọc.<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12` hoặc `192.168.0.0/16` trên `veth*`, `docker*`, `br-*`, `cni*`: nhiều khả năng là mạng container hoặc mạng lab cục bộ.<sup>[[23]](#references)[[24]](#references)</sup>
- Socket Unix trong `/run`, `/var/run`, `/tmp` hoặc thư mục ứng dụng: bề mặt IPC cục bộ.<sup>[[5]](#references)</sup>

Đối với [lỗi phân tích socket snapd trong quá khứ, CVE-2019-7304](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing), hãy kiểm tra daemon đang chạy, socket API cục bộ và phiên bản gói hoặc bản sửa đổi snap đã cài đặt để đối chiếu với bản vá dành cho bản phân phối đó. Lỗi nằm ở bước snapd xác thực địa chỉ socket của peer, không phải trong `snap-confine`; chỉ riêng việc có tệp `snap-confine` mang bit set-user-ID hoặc chuỗi phiên bản upstream không đủ để xác định hệ thống có bị ảnh hưởng hay không. Ubuntu phát hành bản sửa lỗi theo phiên bản gói cụ thể của từng bản phát hành, và snapd có thể được cập nhật từ một snap độc lập với gói của bản phân phối. Hãy xác nhận bản dựng thực tế đang chạy và khả năng truy cập socket cục bộ trước khi đánh giá ranh giới API có đặc quyền. Việc liệt kê thụ động không nên gửi yêu cầu socket được tạo thủ công hoặc cài đặt snap.

Một trình lắng nghe loopback được khởi chạy qua [`socat` với `EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html) có thể chuyển dữ liệu đầu vào từ máy khách cục bộ cho một chương trình riêng. Trước khi coi một dịch vụ tùy chỉnh thuộc sở hữu của root là manh mối leo thang đặc quyền, hãy đối chiếu lệnh khởi chạy trình lắng nghe, đường dẫn tệp thực thi, danh tính hiệu lực của tiến trình con, khả năng truy cập cục bộ và cơ chế xác thực. Một lỗi an toàn bộ nhớ hoặc đường dẫn không an toàn từ đầu vào đến lệnh cần có bằng chứng từ chính tệp nhị phân và bản dựng cụ thể; chỉ số cổng, tiến trình `socat` hay quyền sở hữu của root không đủ để chứng minh điều đó. Việc liệt kê thụ động nên dừng ở siêu dữ liệu tiến trình, socket và tệp, thay vì gửi dữ liệu đầu vào đến dịch vụ.

Một Salt master cục bộ có thể lắng nghe trên TCP 4505 và 4506, kể cả trên loopback hoặc cổng máy chủ được công bố từ container. [Ghi chú phát hành Salt 3000.2](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html) mô tả một lỗi cho phép truy cập phương thức mà không cần xác thực, CVE-2020-11651, được khắc phục trong các phiên bản upstream 2019.2.4 và 3000.2. Trước khi coi đây là manh mối leo thang đặc quyền, hãy đối chiếu trình lắng nghe với tiến trình `salt-master` thực tế, giao diện có thể truy cập, gói đã cài đặt và các bản vá của nhà cung cấp, cũng như danh tính hiệu lực trong container hoặc trên máy chủ; chỉ riêng cổng hay phiên bản upstream không phải là bằng chứng. Nếu master chạy bên trong container, tác động lên quyền root của máy chủ là một ranh giới riêng: hãy xác nhận rằng socket API của runtime trên máy chủ được gắn kết và có thể truy cập từ container đó. Để đánh giá mức độ phơi nhiễm, không nên truy vấn máy chủ yêu cầu Salt hoặc tạo container trong quá trình liệt kê thụ động. Xem [tài liệu về cổng của Salt](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) và [phân loại sự cố API thời gian chạy](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md).

Ánh xạ các cổng cục bộ bằng những phép thăm dò gọn nhẹ.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

Dùng `nmap` cục bộ nếu có.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>Dịch vụ được kích hoạt bằng socket và quyền truy cập mạng kế thừa

Một trình lắng nghe do systemd quản lý có thể khởi chạy dịch vụ hiện không hoạt động khi nhận kết nối đầu tiên. Đừng loại bỏ một điểm cuối chỉ vì daemon của nó không xuất hiện trong `ps`.<sup>[[29]](#references)</sup>

Ánh xạ địa chỉ socket sang các unit mà chúng kích hoạt. `--all` bao gồm cả các unit socket không hoạt động, vì vậy hãy đối chiếu danh sách với `ActiveState` và các trình lắng nghe đang hoạt động. Lệnh dành cho trình quản lý người dùng chỉ bao quát trình quản lý của người dùng hiện tại, không phải socket của mọi người dùng.<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

Thay `app.socket` bằng unit được phát hiện và theo dõi đích `ACTIVATES`/`Triggers` của nó. Với `Accept=yes`, hãy kiểm tra mẫu `app@.service` tương ứng và mọi phiên bản đang hoạt động, thay vì mặc định cho rằng đó là `app.service`.<sup>[[29]](#references)</sup> Đọc cả hai tệp unit cùng các tệp drop-in bằng `cat`, sau đó so sánh các thuộc tính đã nạp với `show`: các tệp được chỉnh sửa mà không tải lại trình quản lý có thể khác với cấu hình đã nạp.<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

Hãy tìm các biện pháp kiểm soát được áp dụng sai ranh giới:

- **`PrivateNetwork=yes` trên dịch vụ:** các socket kích hoạt thường bắt nguồn từ không gian tên mạng của máy chủ và vẫn có thể được dịch vụ cô lập sử dụng. Kiểm tra từ không gian tên của socket, không phải loopback riêng của dịch vụ; xem unit socket có chọn một không gian tên khác hay không.<sup>[[29]](#references)[[31]](#references)</sup>
- **`RestrictAddressFamilies=AF_UNIX` trên dịch vụ:** thiết lập này không cấm socket TCP được kế thừa. Nó hạn chế việc tạo socket chứ không hạn chế việc sử dụng các descriptor do kích hoạt socket cung cấp.<sup>[[31]](#references)[[34]](#references)</sup>
- **`IPAddressDeny=any` chỉ trên dịch vụ:** danh sách kiểm soát truy cập IP của dịch vụ không lọc các descriptor nhận được qua kích hoạt socket. Hãy kiểm tra danh sách cho phép/từ chối riêng của unit socket và các slice cấp trên trước khi kết luận rằng điểm cuối đã bị chặn. Các bộ lọc IP này không áp dụng cho socket Unix.<sup>[[32]](#references)</sup>

Sau khi xác định được trình lắng nghe HTTP, hãy kiểm tra khả năng kết nối bằng tài khoản làm bàn đạp mà không thay đổi unit hay quy tắc tường lửa. Yêu cầu này có thể kích hoạt dịch vụ.<sup>[[29]](#references)</sup> Tắt việc sử dụng proxy cho phép thử trực tiếp này và giới hạn thời lượng.<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

Phản hồi xác nhận khả năng kết nối, chứ không phải quyền thực hiện các thao tác API đặc quyền. Tiếp tục với [tương tác với socket Unix](#unix-socket-interaction-and-command-injection) hoặc [chèn lệnh qua socket](socket-command-injection.md) tùy trường hợp. [Các unit dịch vụ/socket có thể ghi](../interesting-files-permissions/write-to-root.md#service--socket-files) là một hướng leo thang đặc quyền riêng.

Ubuntu 24.04 LTS là ví dụ thực tế về cấu hình trình lắng nghe được tạo tự động: bộ tạo socket SSH lấy thiết lập cổng/địa chỉ từ cấu hình daemon SSH. Hãy kiểm tra các tệp drop-in của socket và trình lắng nghe đã nạp, thay vì chỉ dựa vào tệp cấu hình của daemon.<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>Các mạng con veth và mạng container ẩn

Các môi trường container hóa hoặc phòng thí nghiệm thường chỉ cung cấp dịch vụ trên mạng con bridge hoặc veth. Hãy liệt kê các giao diện và tuyến mạng trước khi cho rằng dịch vụ không thể truy cập được.<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

Tìm các mạng con cục bộ có khả năng liên quan.<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

Thăm dò mạng con đã phát hiện một cách thận trọng.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

Kỹ thuật này hữu ích khi một bảng điều khiển web, điểm cuối gỡ lỗi hoặc dịch vụ trợ giúp bị ẩn khỏi các lượt quét bên ngoài nhưng vẫn có thể truy cập từ máy chủ hoặc mạng container đã bị xâm nhập.

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>Mã thông báo dịch vụ Notebook vượt qua ranh giới người dùng

Dịch vụ notebook lắng nghe trên loopback có thể xác thực bằng mã thông báo khởi động được in ra đầu ra của tiến trình. Nếu đầu ra đó được chuyển hướng vào tệp nhật ký mà một tài khoản cục bộ khác có thể đọc, mã thông báo có thể vượt qua ranh giới người dùng và cho phép thực thi mã dưới tài khoản của máy chủ notebook. Trước khi xem đường dẫn nhật ký là manh mối leo thang đặc quyền, hãy đối chiếu chủ sở hữu tiến trình đang lắng nghe, đích đến và quyền của nhật ký, cấu hình mã thông báo hiện tại cũng như các biện pháp kiểm soát truy cập notebook. Liệt kê siêu dữ liệu nhật ký trong quá trình trinh sát thụ động; đừng in mã thông báo hoặc kết nối với dịch vụ chỉ để phân loại máy chủ.

Dịch vụ Jupyter Lab cũng có thể để lộ mã thông báo trong `ExecStart` của systemd mà người dùng có thể đọc, hoặc trong dòng lệnh đang chạy (`ps auxww`), chứ không chỉ trong nhật ký khởi động. Trong ví dụ được báo cáo, `User=analyst` và `--ServerApp.token` cho biết cả thông tin xác thực lẫn tài khoản đứng sau tiến trình lắng nghe trên `127.0.0.1:8888`. Khi có quyền truy cập máy chủ, mã thông báo cùng với `ssh -L 8888:127.0.0.1:8888 user@host` cho phép truy cập Terminal của Jupyter Lab dưới danh nghĩa người dùng dịch vụ đó. Hãy kiểm tra đồng thời người dùng hiệu lực của unit, các đối số tiến trình, cổng đang lắng nghe và tính hợp lệ của mã thông báo; chỉ lắng nghe trên loopback không tạo thành ranh giới phân quyền.<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>Chuyển tiếp cục bộ bằng socat hoặc SSH

Nếu một dịch vụ chỉ lắng nghe trên loopback, hãy đưa dịch vụ ra qua một kênh được phép thay vì thay đổi chính dịch vụ đó.

Chuyển tiếp dịch vụ HTTP chỉ dành cho máy cục bộ bằng SSH.<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

Kết nối cầu nối cho một cổng cục bộ bằng `socat` khi bạn đã có quyền truy cập shell.<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

Chuyển tiếp socket Unix sang TCP để kiểm thử cục bộ.<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

Bản thân thao tác này không khai thác gì cả. Nó giúp các công cụ của bạn truy cập được một bề mặt chỉ dành cho máy cục bộ để bạn có thể tương tác với bề mặt đó như với một dịch vụ thông thường.

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>Thu thập banner và các giao thức đơn giản

Không phải dịch vụ nào cũng dùng HTTP. Nhiều dịch vụ cục bộ tiết lộ đủ thông tin qua banner hoặc giao thức một dòng.

Thăm dò cơ bản.<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

Kiểm tra HTTP không cần trình duyệt.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

Đối với TLS.<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

Mục tiêu là xác định giao thức, cơ chế xác thực, phiên bản và liệu dịch vụ có tin cậy các máy khách cục bộ hay không.

Đối với tiến trình lắng nghe aiohttp, hãy xem xét cấu hình tuyến tĩnh bên cạnh phiên bản. CVE-2024-23334 ảnh hưởng đến aiohttp trước phiên bản 3.9.2 khi một tuyến tĩnh bật `follow_symlinks=True`: các yêu cầu đến tuyến đó có thể đọc tệp bên ngoài thư mục gốc tĩnh. Nếu dịch vụ chạy dưới quyền root, nó có thể để lộ các tệp mà root đọc được, miễn là có thể truy cập tuyến đó. Chỉ riêng banner phiên bản hoặc việc bind loopback không chứng minh cấu hình dễ bị tấn công hay khả năng truy cập tệp.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>Ghi lại lưu lượng loopback

Lưu lượng cục bộ có thể làm lộ header, bearer token, thông tin xác thực Basic Auth hoặc bí mật riêng của ứng dụng.<sup>[[17]](#references)[[25]](#references)</sup> Chỉ ghi lại trong môi trường được cấp phép.

Ghi lại lưu lượng HTTP loopback.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

Ghi lại lưu lượng của một dịch vụ cục bộ cụ thể.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

Giải mã Basic Auth từ header đã ghi lại hoặc được ghi nhật ký.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

Các chuỗi hữu ích cần tìm trong bản ghi văn bản:

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>Ghi nhật ký khóa TLS

Nếu có thể kiểm soát môi trường của tiến trình client trong phòng thí nghiệm, `SSLKEYLOGFILE` có thể giúp giải mã các phiên TLS trong Wireshark hoặc công cụ tương thích.<sup>[[19]](#references)[[20]](#references)</sup> Cách này hữu ích để tìm hiểu lưu lượng HTTPS cục bộ mà không tấn công chính TLS.

Chạy client với tính năng ghi nhật ký khóa được bật.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

Đồng thời ghi lại lưu lượng.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

Sau đó tải `/tmp/tls.pcap` và `/tmp/sslkeys.log` vào Wireshark. Cách này chỉ hoạt động khi thư viện client hỗ trợ ghi nhật ký khóa kiểu NSS và bạn có thể thiết lập môi trường trước khi kết nối được tạo.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Tương tác với socket Unix và chèn lệnh

Socket Unix là các điểm cuối IPC cục bộ.<sup>[[5]](#references)</sup> Chúng có thể cung cấp API HTTP, giao thức tùy chỉnh hoặc bộ xử lý lệnh không an toàn.<sup>[[12]](#references)[[14]](#references)</sup>

Socket thuộc sở hữu của root và có quyền ghi cho nhóm là một ranh giới phân quyền, chứ bản thân nó không phải là lỗ hổng. Hãy so sánh nhóm và chế độ quyền của socket với tài khoản hiện tại, xác định tiến trình đang lắng nghe, rồi xem xét những gì tiến trình đó chấp nhận từ client trước khi đánh giá rủi ro. Đặc biệt, một dịch vụ có đặc quyền thực thi PHP do người dùng gửi lên có thể vượt qua thêm một ranh giới nếu nó cũng tin cậy đường dẫn `php.ini` do bên gọi chọn hoặc cho phép bên gọi thay đổi `disable_functions` hay `open_basedir`; hãy kiểm tra cấu hình hiệu lực và quy trình xác thực của dịch vụ. [Hướng dẫn cấu hình PHP](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md) giải thích các chỉ thị đó. Chỉ riêng siêu dữ liệu socket không chứng minh khả năng thực thi mã.

Tìm socket.<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Tương tác với HTTP qua socket Unix.<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

Tương tác với socket thô.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

Nếu đầu vào socket do người dùng kiểm soát được chuyển cho shell hoặc trình trợ giúp có đặc quyền, điều đó có thể dẫn đến chèn lệnh.<sup>[[26]](#references)</sup> Để xem ví dụ cụ thể, hãy xem [Chèn lệnh qua Socket](socket-command-injection.md).

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>Rà soát nftables và thay đổi quy tắc được cấp phép

Các quy tắc tường lửa cục bộ có thể giải thích vì sao một dịch vụ hiển thị được trên máy cục bộ nhưng bị chặn từ xa, hoặc vì sao một cổng cao không thể truy cập được từ một giao diện mạng.<sup>[[22]](#references)</sup>

Xem lại các quy tắc.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

Tìm các quy tắc chặn lưu lượng đến cổng đích.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

Trong phòng lab được cấp quyền, hãy xóa một quy tắc chặn cụ thể bằng handle của nó.<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

Ưu tiên xóa đúng handle thay vì xóa toàn bộ bảng. Cách làm là xác định chính xác bộ lọc gây ra hiện tượng đó rồi chỉ thay đổi quy tắc ấy.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>Quy trình nhanh

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

Ưu tiên kiểm tra các dịch vụ chỉ hoạt động cục bộ, chạy với người dùng có nhiều quyền hơn, cung cấp chức năng quản trị/gỡ lỗi hoặc tin cậy các máy khách trên loopback/mạng container.



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [ss(8) — trang hướng dẫn Linux](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — trang hướng dẫn Linux](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — trang hướng dẫn Linux](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: Kiến trúc đánh địa chỉ IP phiên bản 6](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — trang hướng dẫn Linux](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [Chuyển hướng (Sổ tay tham khảo Bash)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [Lệnh timeout (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [Các kỹ thuật quét cổng (Hướng dẫn tham khảo Nmap)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [Khám phá máy chủ (Hướng dẫn tham khảo Nmap)](https://nmap.org/book/man-host-discovery.html)
- [10] [Đặc tả cổng và thứ tự quét (Hướng dẫn tham khảo Nmap)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — trang hướng dẫn Linux](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — trang hướng dẫn Linux](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — trang hướng dẫn OpenBSD](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — Tài liệu OpenSSL](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — trang hướng dẫn Linux](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: Cơ chế xác thực HTTP 'Basic'](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [Lệnh base64 (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — Tài liệu OpenSSL](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wiki Wireshark](https://wiki.wireshark.org/tls)
- [21] [Hướng dẫn sử dụng Wireshark](https://www.wireshark.org/docs/wsug_html/)
- [22] [Tài liệu hướng dẫn nftables](https://netfilter.org/projects/nftables/manpage.html)
- [23] [Phân bổ địa chỉ cho mạng Internet riêng (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — Trang hướng dẫn sử dụng Linux](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [Khuôn khổ ủy quyền OAuth 2.0: Cách sử dụng mã thông báo Bearer (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78: Xử lý không đúng cách các phần tử đặc biệt trong lệnh hệ điều hành](https://cwe.mitre.org/data/definitions/78.html)
- [27] [Thông báo bảo mật từ nhóm bảo trì aiohttp: duyệt vượt đường dẫn tĩnh với follow_symlinks](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — Lộ token Jupyter qua systemd và đối số tiến trình](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — Cấu hình đơn vị socket](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — Kiểm tra các đơn vị, socket và thuộc tính đã tải](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — Không gian tên mạng và giới hạn họ địa chỉ](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — Danh sách cho phép IP của socket và dịch vụ](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu: SSHd hiện sử dụng kích hoạt dựa trên socket](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux Audit: Thiết lập RestrictAddressFamilies](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
