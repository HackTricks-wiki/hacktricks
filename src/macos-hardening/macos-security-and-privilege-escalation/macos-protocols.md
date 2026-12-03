# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>Dịch vụ mạng & giao thức macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>Dịch vụ truy cập từ xa

Đây là những dịch vụ phổ biến để truy cập từ xa vào các hệ thống macOS.<sup>[[11]](#references)</sup>\
Bạn có thể bật/tắt các dịch vụ này trong `System Settings` --> `Sharing`<sup>[[1]](#references)</sup>

- **VNC**, được gọi là “Chia sẻ màn hình” (tcp:5900)
- **SSH**, được gọi là “Đăng nhập từ xa” (tcp:22)
- **Apple Remote Desktop** (ARD), hay “Quản lý từ xa” (tcp:3283, tcp:5900)
- **AppleEvent**, được gọi là “Sự kiện Apple từ xa” (tcp:3031)

Kiểm tra xem có dịch vụ nào đang được bật bằng cách chạy:

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>Liệt kê cấu hình chia sẻ trên máy cục bộ

Khi đã có khả năng thực thi mã cục bộ trên máy Mac, hãy **kiểm tra trạng thái cấu hình**, chứ không chỉ các socket đang lắng nghe. `systemsetup` và `launchctl` thường cho biết dịch vụ có được bật ở cấp quản trị hay không, trong khi `kickstart` và `system_profiler` giúp xác nhận cấu hình ARD/Chia sẻ đang có hiệu lực:

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>Kiểm thử xâm nhập ARD

Apple Remote Desktop (ARD) là phiên bản nâng cao của [Điện toán mạng ảo (VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing), được thiết kế riêng cho macOS và cung cấp thêm nhiều tính năng. Một lỗ hổng đáng chú ý trong ARD nằm ở phương thức xác thực mật khẩu điều khiển màn hình, vốn chỉ sử dụng 8 ký tự đầu tiên của mật khẩu, khiến hệ thống dễ bị [tấn công vét cạn](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html) bằng các công cụ như Hydra hoặc [GoRedShell](https://github.com/ahhh/GoRedShell/), do mặc định không có giới hạn tốc độ thử.<sup>[[2]](#references)</sup>

Có thể xác định các phiên bản dễ bị tấn công bằng tập lệnh `vnc-info` của **nmap**. Các dịch vụ hỗ trợ `VNC Authentication (2)` đặc biệt dễ bị tấn công vét cạn do mật khẩu bị cắt còn 8 ký tự.

Để bật ARD phục vụ nhiều tác vụ quản trị như nâng quyền, truy cập GUI hoặc giám sát người dùng, hãy dùng lệnh sau:

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARD cung cấp nhiều cấp độ kiểm soát linh hoạt, bao gồm quan sát, điều khiển chung và toàn quyền kiểm soát; các phiên vẫn tiếp tục ngay cả sau khi người dùng đổi mật khẩu. ARD cho phép gửi trực tiếp các lệnh Unix và thực thi chúng với quyền root đối với người dùng quản trị. Các tính năng đáng chú ý gồm lập lịch tác vụ và tìm kiếm Spotlight từ xa, cho phép tìm kiếm từ xa các tệp nhạy cảm trên nhiều máy với mức ảnh hưởng thấp.

Từ góc độ vận hành, **Monterey 12.1 trở lên đã thay đổi quy trình bật tính năng từ xa** trong các hệ thống được quản lý. Nếu đã kiểm soát được MDM của máy mục tiêu, lệnh `EnableRemoteDesktop` của Apple thường là cách gọn gàng nhất để bật chức năng màn hình từ xa trên các hệ thống mới hơn. Nếu đã có quyền truy cập ban đầu vào máy chủ, `kickstart` vẫn hữu ích để kiểm tra hoặc cấu hình lại các quyền ARD từ dòng lệnh.

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Lạm dụng chức năng sao chép tệp trước xác thực của Chia sẻ màn hình Apple (RFB 003.889 / loại bảo mật 36)

Các nghiên cứu gần đây về `screensharingd` cho thấy Chia sẻ màn hình Apple không phải lúc nào cũng chỉ dùng xác thực VNC cổ điển: các bản dựng mới hơn hỗ trợ **RFB `003.889`** và quảng bá **loại bảo mật `36`**, trong đó **SRP** xác thực trước, còn **ChaCha20-Poly1305** chỉ được thiết lập sau khi `ccsrp_server_verify_session` xác thực thành công. Bài viết công khai cho biết lỗi đã được khắc phục trong **macOS Tahoe 26.6** (**ngày 27 tháng 7 năm 2026**).<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Một mẫu hữu ích cần ghi nhớ là **lỗi bỏ qua bộ phân tích cú pháp trạng thái cũ**: sau khi đọc thành công độ dài 4 byte, mọi nhánh lỗi/kích thước quá lớn đều phải trả về một lỗi mới. Trên các bản dựng bị ảnh hưởng, độ dài khung SRP big-endian **`>= 32768`** khiến đường dẫn từ chối sử dụng lại kết quả thành công trước đó của `NetBufferRead` (`0`), vì vậy bên gọi đặt phiên thành đã xác thực dù chưa có bằng chứng mật khẩu nào được kiểm tra và chưa cài đặt mã hóa truyền tải. Vì các byte chưa đọc vẫn nằm trong bộ đệm socket dùng chung, kẻ tấn công có thể **gửi theo lô dữ liệu SRP sai định dạng và các thông điệp RFB sau xác thực trong cùng một đợt TCP** , khiến chúng được phân tích như **lưu lượng đã xác thực dạng văn bản thuần**.<sup>[[8]](#references)</sup>

Sau khi vượt qua cơ chế kiểm tra, thông điệp **sao chép tệp** độc quyền của Apple **`0x22`** trở thành **cơ chế nguyên thủy để đọc/ghi tệp với quyền root** vì `screensharingd` chạy với quyền root:<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`: đọc tệp tùy ý
- `kind=2` / `StartFileReceive`: ghi tệp tùy ý
- Các giá trị `sid` khác nhau cho phép gửi theo lô nhiều giao dịch trong một kết nối
- Trong `kind=101` (`NewItem`), đặt byte `14` / `arg[0]` thành `0x01` cho tệp thông thường, độ lệch tải trọng `+42` thành kích thước tệp big-endian **khác không** , và độ lệch tải trọng `+0x5a` thành chế độ Unix mong muốn (`0600` nếu nhắm đến crontab)

Các hướng khai thác tiếp theo đáng chú ý sau khi ghi vào những đường dẫn có thể ghi gồm **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`** và **`/var/root/.ssh/authorized_keys`**. **SIP không ngăn được việc vượt qua xác thực hay đọc tệp với quyền root**, nhưng nó chặn một số đích ghi như **`/var/at`**, nên chỉ có thể thực thi thông qua cron khi SIP bị tắt. Trên các máy chủ mặc định bật SIP, hãy nghĩ đến **“ghi tệp với quyền root vào các tệp đặc quyền được tự động sử dụng”** thay vì thực thi mã ngay lập tức.<sup>[[8]](#references)</sup>

Một cạm bẫy SRP khác được đề cập trong cùng nghiên cứu: máy chủ phải xác thực **`A mod N != 0`** (theo RFC 5054), chứ không chỉ kiểm tra `A > 0`. Chấp nhận **`A = N`** có thể khiến bí mật dùng chung bằng không và làm suy yếu việc xác minh mật khẩu.<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**Ý tưởng phát hiện**

- Các phiên loại bảo mật `36` trong đó độ dài khung SRP đầu tiên là **`>= 32768`**
- Các phiên bắt đầu xử lý lưu lượng sao chép tệp **`0x22`** dạng văn bản thuần trước khi có bằng chứng SRP thành công / cài đặt mật mã
- Các lần thử lại ngắn liên tục tới **TCP/5900** cùng nhiều giá trị `sid` sao chép tệp trong một đợt
- Phát hiện tạo bất thường **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`**, hoặc **`/var/root/.ssh/authorized_keys`** sau khi bật Chia sẻ màn hình

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Kiểm thử xâm nhập Apple Events từ xa (RAE / EPPC)

Trong Cài đặt hệ thống hiện đại, Apple gọi tính năng này là **Viết tập lệnh ứng dụng từ xa** . Bên dưới, tính năng này cung cấp **Apple Event Manager** từ xa qua **EPPC** trên **TCP/3031** thông qua dịch vụ `com.apple.AEServer`. Palo Alto Unit 42 một lần nữa nhấn mạnh đây là một cơ chế **di chuyển ngang trên macOS** hữu ích trong thực tế, vì thông tin xác thực hợp lệ cùng dịch vụ RAE được bật cho phép người vận hành điều khiển các ứng dụng có thể viết tập lệnh trên máy Mac từ xa.<sup>[[6]](#references)</sup>

Các kiểm tra hữu ích:

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

Nếu bạn đã có quyền quản trị/root trên máy đích và muốn bật tính năng này:

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

Kiểm tra kết nối cơ bản từ một máy Mac khác:

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

Trên thực tế, trường hợp lạm dụng không chỉ giới hạn ở Finder. Bất kỳ **ứng dụng nào có thể viết tập lệnh** chấp nhận các sự kiện Apple cần thiết đều trở thành bề mặt tấn công từ xa, khiến RAE đặc biệt đáng chú ý sau khi thông tin xác thực bị đánh cắp trên các mạng macOS nội bộ.

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>Các lỗ hổng gần đây của Chia sẻ màn hình / ARD (2023-2025)

| Năm | CVE | Thành phần | Tác động | Đã được khắc phục trong |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|Chia sẻ màn hình|Việc hiển thị phiên không chính xác có thể khiến màn hình nền hoặc cửa sổ *không đúng* được truyền đi, dẫn đến rò rỉ thông tin nhạy cảm|macOS Sonoma 14.2.1 (tháng 12 năm 2023) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|Máy chủ Chia sẻ màn hình|Do vấn đề quản lý trạng thái, người dùng có quyền truy cập chia sẻ màn hình có thể xem được **màn hình của người dùng khác**|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1 (tháng 10–12 năm 2024) <sup>[[7]](#references)</sup>|

**Mẹo tăng cường bảo mật**

* Tắt *Chia sẻ màn hình*/*Quản lý từ xa* khi không thực sự cần thiết.
* Luôn cập nhật đầy đủ macOS (Apple thường phát hành bản sửa lỗi bảo mật cho ba phiên bản chính gần đây nhất).
* Sử dụng **Mật khẩu mạnh** *và* nếu có thể, hãy đảm bảo tùy chọn *“Người xem VNC có thể điều khiển màn hình bằng mật khẩu”* được **tắt** .
* Đặt dịch vụ phía sau VPN thay vì để lộ TCP 5900/3283 ra Internet.
* Thêm quy tắc Tường lửa ứng dụng để giới hạn `ARDAgent` trong mạng con cục bộ:

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Giao thức Bonjour

Bonjour, công nghệ do Apple thiết kế, cho phép **các thiết bị trên cùng mạng phát hiện những dịch vụ mà thiết bị khác cung cấp**. Còn được gọi là Rendezvous, **Zero Configuration** hoặc Zeroconf, công nghệ này cho phép thiết bị tham gia mạng TCP/IP, **tự động chọn địa chỉ IP** và phát quảng bá các dịch vụ của mình đến những thiết bị khác trên mạng.

Mạng Zero Configuration do Bonjour cung cấp đảm bảo các thiết bị có thể:

- **Tự động nhận địa chỉ IP** ngay cả khi không có máy chủ DHCP.
- Thực hiện **chuyển đổi tên thành địa chỉ** mà không cần máy chủ DNS.
- **Phát hiện các dịch vụ** có trên mạng.

Các thiết bị sử dụng Bonjour sẽ tự gán cho mình một **địa chỉ IP thuộc dải 169.254/16** và xác minh rằng địa chỉ đó là duy nhất trên mạng. Máy Mac duy trì một mục trong bảng định tuyến cho mạng con này; có thể xác minh bằng `netstat -rn | grep 169`.

Đối với DNS, Bonjour sử dụng **giao thức DNS đa hướng (mDNS)**. mDNS hoạt động qua **cổng 5353/UDP**, sử dụng **các truy vấn DNS tiêu chuẩn** nhưng gửi đến **địa chỉ đa hướng 224.0.0.251**. Cách tiếp cận này đảm bảo rằng mọi thiết bị đang lắng nghe trên mạng đều có thể nhận và phản hồi các truy vấn, qua đó hỗ trợ cập nhật bản ghi của chúng.

Khi tham gia mạng, mỗi thiết bị tự chọn một tên, thường kết thúc bằng **.local**; tên này có thể bắt nguồn từ tên máy chủ hoặc được tạo ngẫu nhiên.

Việc khám phá dịch vụ trong mạng được hỗ trợ bởi **DNS Service Discovery (DNS-SD)**. Tận dụng định dạng bản ghi SRV của DNS, DNS-SD sử dụng **bản ghi PTR của DNS** để cho phép liệt kê nhiều dịch vụ. Máy khách tìm kiếm một dịch vụ cụ thể sẽ yêu cầu bản ghi PTR cho `<Service>.<Domain>`, và nhận lại danh sách bản ghi PTR có định dạng `<Instance>.<Service>.<Domain>` nếu dịch vụ đó được cung cấp từ nhiều máy chủ.

Có thể sử dụng tiện ích `dns-sd` để **khám phá và quảng bá các dịch vụ mạng**. Sau đây là một số ví dụ về cách sử dụng:

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>Tìm kiếm dịch vụ SSH

Để tìm kiếm dịch vụ SSH trên mạng, hãy sử dụng lệnh sau:

```bash
dns-sd -B _ssh._tcp
```

Lệnh này bắt đầu duyệt các dịch vụ \_ssh.\_tcp và xuất thông tin như dấu thời gian, cờ, giao diện, miền, loại dịch vụ và tên phiên bản.

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>Quảng bá dịch vụ HTTP

Để quảng bá dịch vụ HTTP, bạn có thể dùng:

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

Lệnh này đăng ký một dịch vụ HTTP có tên “Index” trên cổng 80 với đường dẫn `/index.html`.

Sau đó, để tìm kiếm dịch vụ HTTP trên mạng:

```bash
dns-sd -B _http._tcp
```

Khi một dịch vụ khởi chạy, dịch vụ đó sẽ thông báo khả dụng cho mọi thiết bị trong mạng con bằng cách phát đa hướng sự hiện diện của mình. Các thiết bị quan tâm đến những dịch vụ này không cần gửi yêu cầu mà chỉ cần lắng nghe các thông báo đó.

Để có giao diện thân thiện hơn, ứng dụng **Discovery - DNS-SD Browser** có trên Apple App Store có thể hiển thị trực quan các dịch vụ được cung cấp trên mạng cục bộ của bạn.

Ngoài ra, có thể viết các tập lệnh tùy chỉnh để duyệt và tìm các dịch vụ bằng thư viện `python-zeroconf`. Tập lệnh [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) minh họa cách tạo trình duyệt dịch vụ cho các dịch vụ `_http._tcp.local.`, đồng thời in ra các dịch vụ được thêm hoặc xóa:

```python
from zeroconf import ServiceBrowser, Zeroconf

class MyListener:

    def remove_service(self, zeroconf, type, name):
        print("Service %s removed" % (name,))

    def add_service(self, zeroconf, type, name):
        info = zeroconf.get_service_info(type, name)
        print("Service %s added, service info: %s" % (name, info))

zeroconf = Zeroconf()
listener = MyListener()
browser = ServiceBrowser(zeroconf, "_http._tcp.local.", listener)
try:
    input("Press enter to exit...\n\n")
finally:
    zeroconf.close()
```

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>Dò tìm Bonjour dành riêng cho macOS

Trên các mạng macOS, Bonjour thường là cách dễ nhất để tìm **các bề mặt quản trị từ xa** mà không cần chạm trực tiếp vào mục tiêu. Bản thân Apple Remote Desktop có thể phát hiện máy khách thông qua Bonjour, vì vậy cùng dữ liệu khám phá đó cũng hữu ích cho kẻ tấn công.

```bash
# Enumerate every advertised service type first
dns-sd -B _services._dns-sd._udp local

# Then look for common macOS admin surfaces
dns-sd -B _rfb._tcp local      # Screen Sharing / VNC
dns-sd -B _ssh._tcp local      # Remote Login
dns-sd -B _eppc._tcp local     # Remote Apple Events / EPPC

# Resolve a specific instance to hostname, port and TXT data
dns-sd -L "<Instance>" _rfb._tcp local
dns-sd -L "<Instance>" _eppc._tcp local
```

Để tìm hiểu thêm về các kỹ thuật **giả mạo mDNS, mạo danh và khám phá liên mạng con** , hãy xem trang chuyên biệt:

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>Liệt kê Bonjour qua mạng

* **Nmap NSE** – phát hiện các dịch vụ được một máy chủ duy nhất quảng bá:

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  Tập lệnh `dns-service-discovery` gửi truy vấn `_services._dns-sd._udp.local`, sau đó liệt kê từng loại dịch vụ được quảng bá. 

* **mdns_recon** – công cụ Python quét toàn bộ dải địa chỉ để tìm các bộ phản hồi mDNS *được cấu hình sai* trả lời truy vấn unicast (hữu ích để tìm thiết bị có thể truy cập qua các mạng con/WAN):

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  Lệnh này sẽ trả về các máy chủ cung cấp SSH qua Bonjour bên ngoài liên kết cục bộ. 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>Các cân nhắc về bảo mật và lỗ hổng gần đây (2024-2025)

| Năm | CVE | Mức độ nghiêm trọng | Sự cố | Đã vá trong |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|Trung bình|Lỗi logic trong *mDNSResponder* cho phép một gói tin được tạo thủ công kích hoạt **tấn công từ chối dịch vụ**|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0 (Tháng 9 năm 2024) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|Cao|Lỗi về tính chính xác trong *mDNSResponder* có thể bị khai thác để **leo thang đặc quyền cục bộ**|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5 (Tháng 5 năm 2025) <sup>[[5]](#references)</sup>|

**Hướng dẫn giảm thiểu**

1. Giới hạn UDP 5353 trong phạm vi *liên kết cục bộ* – chặn hoặc giới hạn tốc độ trên bộ điều khiển mạng không dây, bộ định tuyến và tường lửa trên máy chủ.
2. Tắt hoàn toàn Bonjour trên các hệ thống không cần khám phá dịch vụ:

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. Trong môi trường cần Bonjour cho hoạt động nội bộ nhưng không được phép vượt qua ranh giới mạng, hãy dùng các hạn chế cấu hình *AirPlay Receiver* (MDM) hoặc proxy mDNS.
4. Bật **Bảo vệ toàn vẹn hệ thống (SIP)** và luôn cập nhật macOS – cả hai lỗ hổng trên đều được vá nhanh chóng, nhưng cần bật SIP để bảo vệ đầy đủ.

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Tắt Bonjour

Nếu lo ngại về bảo mật hoặc có lý do khác để tắt Bonjour, bạn có thể tắt bằng lệnh sau:

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Cẩm nang của tin tặc Mac](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx - Đội đỏ macOS 206: ARD (Giao thức máy tính từ xa của Apple)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - Di chuyển ngang trên macOS: Các kỹ thuật độc đáo và phổ biến cùng ví dụ thực tế](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Bộ phận hỗ trợ Apple - Về nội dung bảo mật của macOS Sonoma 14.7.2](https://support.apple.com/en-us/121840)
- [8] [Lỗ hổng thực thi mã từ xa trước xác thực của Chia sẻ màn hình Apple](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Bộ phận hỗ trợ Apple - Về nội dung bảo mật của macOS Tahoe 26.6](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - Sử dụng giao thức Mật khẩu từ xa an toàn (SRP) để xác thực TLS](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [Nghệ thuật mã độc Mac, Tập I: Phân tích - Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
