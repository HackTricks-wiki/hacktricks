# <span class="translation-source-anchor" id="macos-macf"></span>MACF của macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Thông tin cơ bản

**MACF** là viết tắt của **Khung kiểm soát truy cập bắt buộc**, một hệ thống bảo mật được tích hợp trong hệ điều hành để giúp bảo vệ máy tính của bạn. Hệ thống này hoạt động bằng cách đặt ra **các quy tắc nghiêm ngặt về việc ai hoặc thành phần nào có thể truy cập một số phần nhất định của hệ thống**, chẳng hạn như tệp, ứng dụng và tài nguyên hệ thống. Bằng cách tự động thực thi các quy tắc này, MACF đảm bảo chỉ người dùng và tiến trình được cấp quyền mới có thể thực hiện những hành động cụ thể, qua đó giảm nguy cơ truy cập trái phép hoặc hoạt động độc hại.

Lưu ý rằng MACF thực sự không đưa ra quyết định nào; nó chỉ **chặn bắt** các hành động, còn việc quyết định được giao cho các **mô-đun chính sách** (phần mở rộng nhân) mà nó gọi, chẳng hạn như `AppleMobileFileIntegrity.kext`, `Quarantine.kext`, `Sandbox.kext`, `TMSafetyNet.kext` và `mcxalr.kext`.

- Một chính sách có thể thực thi (trả về giá trị khác 0 đối với một số thao tác)
- Một chính sách có thể giám sát (trả về 0 để không phản đối, nhưng tận dụng hook để thực hiện việc khác)
- Chính sách MACF tĩnh được cài đặt khi khởi động và sẽ KHÔNG BAO GIỜ bị gỡ bỏ
- Chính sách MACF động được cài đặt bởi KEXT (kextload) và về lý thuyết có thể được gỡ bằng kextunload
- Trên iOS chỉ cho phép các chính sách tĩnh, còn trên macOS cho phép cả chính sách tĩnh lẫn động.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="flow"></span>Luồng xử lý

1. Tiến trình thực hiện một syscall/mach trap
2. Hàm liên quan được gọi bên trong nhân
3. Hàm gọi MACF
4. MACF kiểm tra các mô-đun chính sách đã yêu cầu hook hàm đó trong chính sách của chúng
5. MACF gọi các chính sách liên quan
6. Các chính sách cho biết chúng cho phép hay từ chối hành động

> [!CAUTION]
> Chỉ Apple mới có thể sử dụng KPI của MAC Framework.

Thông thường, các hàm kiểm tra quyền bằng MACF sẽ gọi macro `MAC_CHECK`. Ví dụ, trong trường hợp syscall tạo socket, syscall này sẽ gọi hàm `mac_socket_check_create`, hàm này gọi `MAC_CHECK(socket_check_create, cred, domain, type, protocol);`. Ngoài ra, macro `MAC_CHECK` được định nghĩa trong security/mac_internal.h như sau:<sup>[[3]](#references)</sup>
```c
Resolver tambien MAC_POLICY_ITERATE, MAC_CHECK_CALL, MAC_CHECK_RSLT


#define MAC_CHECK(check, args...) do {                                   \
    error = 0;                                                           \
    MAC_POLICY_ITERATE({                                                 \
	    if (mpc->mpc_ops->mpo_ ## check != NULL) {                   \
	            MAC_CHECK_CALL(check, mpc);                          \
	            int __step_err = mpc->mpc_ops->mpo_ ## check (args); \
	            MAC_CHECK_RSLT(check, mpc);                          \
	            error = mac_error_select(__step_err, error);         \
	    }                                                            \
    });                                                                  \
} while (0)
```

Lưu ý rằng khi chuyển `check` thành `socket_check_create` và `args...` thành `(cred, domain, type, protocol)`, ta được:

```c
// Note the "##" just get the param name and append it to the prefix
#define MAC_CHECK(socket_check_create, args...) do {                                   \
    error = 0;                                                           \
    MAC_POLICY_ITERATE({                                                 \
	    if (mpc->mpc_ops->mpo_socket_check_create != NULL) {                   \
	            MAC_CHECK_CALL(socket_check_create, mpc);                          \
	            int __step_err = mpc->mpc_ops->mpo_socket_check_create (args); \
	            MAC_CHECK_RSLT(socket_check_create, mpc);                          \
	            error = mac_error_select(__step_err, error);         \
	    }                                                            \
    });                                                                  \
} while (0)
```

Khai triển các macro trợ giúp cho thấy luồng điều khiển cụ thể:

```c
do {                                                // MAC_CHECK
    error = 0;
    do {                                            // MAC_POLICY_ITERATE
        struct mac_policy_conf *mpc;
        u_int i;
        for (i = 0; i < mac_policy_list.staticmax; i++) {
            mpc = mac_policy_list.entries[i].mpc;
            if (mpc == NULL) {
                continue;
            }
            if (mpc->mpc_ops->mpo_socket_check_create != NULL) {
                DTRACE_MACF3(mac__call__socket_check_create,
                    void *, mpc, int, error, int, MAC_ITERATE_CHECK); // MAC_CHECK_CALL
                int __step_err = mpc->mpc_ops->mpo_socket_check_create(args);
                DTRACE_MACF2(mac__rslt__socket_check_create,
                    void *, mpc, int, __step_err);                    // MAC_CHECK_RSLT
                error = mac_error_select(__step_err, error);
            }
        }
        if (mac_policy_list_conditional_busy() != 0) {
            for (; i <= mac_policy_list.maxindex; i++) {
                mpc = mac_policy_list.entries[i].mpc;
                if (mpc == NULL) {
                    continue;
                }
                if (mpc->mpc_ops->mpo_socket_check_create != NULL) {
                    DTRACE_MACF3(mac__call__socket_check_create,
                        void *, mpc, int, error, int, MAC_ITERATE_CHECK);
                    int __step_err = mpc->mpc_ops->mpo_socket_check_create(args);
                    DTRACE_MACF2(mac__rslt__socket_check_create,
                        void *, mpc, int, __step_err);
                    error = mac_error_select(__step_err, error);
                }
            }
            mac_policy_list_unbusy();
        }
    } while (0);
} while (0);
```

Nói cách khác, `MAC_CHECK(socket_check_create, ...)` duyệt qua các chính sách tĩnh trước, khóa có điều kiện rồi lặp qua các chính sách động, phát các probe DTrace quanh mỗi hook và gộp mã trả về của mọi hook thành một kết quả `error` duy nhất thông qua `mac_error_select()`.


### <span class="translation-source-anchor" id="labels"></span>Nhãn

MACF sử dụng **nhãn** , sau đó các chính sách sẽ dùng chúng để kiểm tra xem có nên cấp quyền truy cập nào đó hay không. Bạn có thể [tìm thấy ở đây](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/_label.h) mã khai báo cấu trúc nhãn, sau đó cấu trúc này được dùng bên trong **`struct ucred`** , tại [**đây**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/ucred.h#L86), trong phần **`cr_label`** . Nhãn chứa các cờ và một số lượng **slot** có thể được **các chính sách MACF dùng để cấp phát con trỏ**. Ví dụ, Sandbox sẽ trỏ đến hồ sơ vùng chứa.

## <span class="translation-source-anchor" id="macf-policies"></span>Chính sách MACF

Một chính sách MACF định nghĩa **quy tắc và điều kiện cần áp dụng trong một số thao tác nhất định của kernel**.

Phần mở rộng kernel có thể cấu hình một cấu trúc `mac_policy_conf`, rồi đăng ký cấu trúc đó bằng cách gọi `mac_policy_register`. Từ [đây](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html):<sup>[[1]](#references)</sup>

```c
 #define mpc_t	struct mac_policy_conf *

/**
  @brief Mac policy configuration

  This structure specifies the configuration information for a
  MAC policy module.  A policy module developer must supply
  a short unique policy name, a more descriptive full name, a list of label
  namespaces and count, a pointer to the registered entry-point operations,
  any load time flags, and optionally, a pointer to a label slot identifier.

  The Framework will update the runtime flags (mpc_runtime_flags) to
  indicate that the module has been registered.

  If the label slot identifier (mpc_field_off) is NULL, the Framework
  will not provide label storage for the policy.  Otherwise, the
  Framework will store the label location (slot) in this field.

  The mpc_list field is used by the Framework and should not be
  modified by policies.
*/
/* XXX - reorder these for better alignment on 64bit platforms */
struct mac_policy_conf {
	const char		*mpc_name;		/** policy name */
	const char		*mpc_fullname;		/** full name */
	const char		**mpc_labelnames;	/** managed label namespaces */
	unsigned int		 mpc_labelname_count;	/** number of managed label namespaces */
	struct mac_policy_ops	*mpc_ops;		/** operation vector */
	int			 mpc_loadtime_flags;	/** load time flags */
	int			*mpc_field_off;		/** label slot */
	int			 mpc_runtime_flags;	/** run time flags */
	mpc_t			 mpc_list;		/** List reference */
	void			*mpc_data;		/** module data */
};
```

Có thể dễ dàng xác định các phần mở rộng kernel cấu hình những chính sách này bằng cách kiểm tra các lệnh gọi `mac_policy_register`. Ngoài ra, cũng có thể tìm ra cấu trúc `mac_policy_conf` được sử dụng bằng cách kiểm tra mã hợp ngữ của phần mở rộng.

Lưu ý rằng các chính sách MACF cũng có thể được đăng ký và hủy đăng ký một cách **động**.

Một trong những trường chính của `mac_policy_conf` là **`mpc_ops`**. Trường này chỉ định những thao tác nào mà chính sách quan tâm. Có hàng trăm thao tác, vì vậy có thể đặt tất cả mục thành 0 rồi chỉ chọn những mục mà chính sách cần. Từ [đây](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html):<sup>[[1]](#references)</sup>

```c
struct mac_policy_ops {
	mpo_audit_check_postselect_t		*mpo_audit_check_postselect;
	mpo_audit_check_preselect_t		*mpo_audit_check_preselect;
	mpo_bpfdesc_label_associate_t		*mpo_bpfdesc_label_associate;
	mpo_bpfdesc_label_destroy_t		*mpo_bpfdesc_label_destroy;
	mpo_bpfdesc_label_init_t		*mpo_bpfdesc_label_init;
	mpo_bpfdesc_check_receive_t		*mpo_bpfdesc_check_receive;
	mpo_cred_check_label_update_execve_t	*mpo_cred_check_label_update_execve;
	mpo_cred_check_label_update_t		*mpo_cred_check_label_update;
[...]
```

MACF sẽ gọi lại gần như tất cả các hook khi một trong những thao tác đó bị chặn. Tuy nhiên, các hook **`mpo_policy_*`** là ngoại lệ vì `mpo_hook_policy_init()` là callback được gọi khi đăng ký (tức là sau `mac_policy_register()`), còn `mpo_hook_policy_initbsd()` được gọi trong giai đoạn đăng ký muộn, sau khi hệ thống con BSD đã khởi tạo hoàn tất.

Ngoài ra, bất kỳ kext nào cũng có thể đăng ký hook **`mpo_policy_syscall`** để cung cấp một **giao diện** gọi kiểu **ioctl** riêng. Sau đó, một ứng dụng khách có thể gọi `mac_syscall` (#381), chỉ định **tên chính sách** cùng với một **mã** số nguyên và các **đối số** tùy chọn.\
Ví dụ, **`Sandbox.kext`** sử dụng cách này rất nhiều.

Bằng cách kiểm tra **`__DATA.__const*`** của kext, có thể xác định cấu trúc `mac_policy_ops` được dùng khi đăng ký chính sách. Có thể tìm ra cấu trúc này vì con trỏ của nó nằm tại một độ lệch bên trong `mpo_policy_conf`, đồng thời khu vực đó cũng có nhiều con trỏ NULL.

Ngoài ra, cũng có thể lấy danh sách các kext đã cấu hình chính sách bằng cách kết xuất cấu trúc **`_mac_policy_list`** từ bộ nhớ; cấu trúc này được cập nhật mỗi khi có chính sách được đăng ký.

Bạn cũng có thể dùng công cụ `xnoop` để kết xuất tất cả chính sách đã đăng ký trong hệ thống:

```bash
xnoop offline .

Xn👀p> macp
mac_policy_list(@0xfffffff0447159b8): 3 Mac Policies@0xfffffff0447153f0
	0: 0xfffffff044886f18:
		mpc_name: AppleImage4
		mpc_fullName: AppleImage4 hooks
		mpc_ops: mac_policy_ops@0xfffffff044886f68
	1: 0xfffffff0448d7d40:
		mpc_name: AMFI
		mpc_fullName: Apple Mobile File Integrity
		mpc_ops: mac_policy_ops@0xfffffff0448d72c8
	2: 0xfffffff044b0b950:
		mpc_name: Sandbox
		mpc_fullName: Seatbelt sandbox policy
		mpc_ops: mac_policy_ops@0xfffffff044b0b9b0
Xn👀p> dump mac_policy_opns@0xfffffff0448d72c8
Type 'struct mac_policy_opns' is unrecognized - dumping as raw 64 bytes
Dumping 64 bytes from 0xfffffff0448d72c8 
```

Sau đó, kết xuất tất cả các bước kiểm tra của chính sách kiểm tra bằng lệnh:

```bash
Xn👀p> dump mac_policy_ops@0xfffffff044b0b9b0
Dumping 2696 bytes from 0xfffffff044b0b9b0 (as struct mac_policy_ops)

mpo_cred_check_label_update_execve(@0x30): 0xfffffff046d7fb54(PACed)
mpo_cred_check_label_update(@0x38): 0xfffffff046d7348c(PACed)
mpo_cred_label_associate(@0x58): 0xfffffff046d733f0(PACed)
mpo_cred_label_destroy(@0x68): 0xfffffff046d733e4(PACed)
mpo_cred_label_update_execve(@0x90): 0xfffffff046d7fb60(PACed)
mpo_cred_label_update(@0x98): 0xfffffff046d73370(PACed)
mpo_file_check_fcntl(@0xe8): 0xfffffff046d73164(PACed)
mpo_file_check_lock(@0x110): 0xfffffff046d7309c(PACed)
mpo_file_check_mmap(@0x120): 0xfffffff046d72fc4(PACed)
mpo_file_check_set(@0x130): 0xfffffff046d72f2c(PACed)
mpo_reserved08(@0x168): 0xfffffff046d72e3c(PACed)
mpo_reserved09(@0x170): 0xfffffff046d72e34(PACed)
mpo_necp_check_open(@0x1f0): 0xfffffff046d72d9c(PACed)
mpo_necp_check_client_action(@0x1f8): 0xfffffff046d72cf8(PACed)
mpo_vnode_notify_setextattr(@0x218): 0xfffffff046d72ca4(PACed)
mpo_vnode_notify_setflags(@0x220): 0xfffffff046d72c84(PACed)
mpo_proc_check_get_task_special_port(@0x250): 0xfffffff046d72b98(PACed)
mpo_proc_check_set_task_special_port(@0x258): 0xfffffff046d72ab4(PACed)
mpo_vnode_notify_unlink(@0x268): 0xfffffff046d72958(PACed)
mpo_vnode_check_copyfile(@0x290): 0xfffffff046d726c0(PACed)
mpo_mount_check_quotactl(@0x298): 0xfffffff046d725c4(PACed)
...
```

## <span class="translation-source-anchor" id="macf-initialization-in-xnu"></span>Khởi tạo MACF trong XNU

### <span class="translation-source-anchor" id="early-bootstrap-and-mac_policy_init"></span>Khởi động ban đầu và mac_policy_init()

- MACF được khởi tạo từ rất sớm. Trong `bootstrap_thread` (thuộc mã khởi động XNU), sau `ipc_bootstrap`, XNU gọi `mac_policy_init()` (trong `mac_base.c`).  
- `mac_policy_init()` khởi tạo `mac_policy_list` toàn cục (một mảng hoặc danh sách các vị trí chính sách) và thiết lập cơ sở hạ tầng cho MAC (Kiểm soát truy cập bắt buộc) trong XNU.  
- Sau đó, `mac_policy_initmach()` được gọi để xử lý việc đăng ký chính sách ở phía kernel đối với các chính sách tích hợp sẵn hoặc được đóng gói kèm.

### <span class="translation-source-anchor" id="mac_policy_initmach-and-loading-security-extensions"></span>`mac_policy_initmach()` và việc tải “tiện ích mở rộng bảo mật”

- `mac_policy_initmach()` kiểm tra các tiện ích mở rộng kernel (kext) được tải trước (hoặc nằm trong danh sách “tiêm chính sách”) và xem xét Info.plist của chúng để tìm khóa `AppleSecurityExtension`.  
- Các kext khai báo `<key>AppleSecurityExtension</key>` (hoặc `true`) trong Info.plist được xem là “tiện ích mở rộng bảo mật” — tức là những tiện ích triển khai chính sách MAC hoặc kết nối với cơ sở hạ tầng MACF.  
- Ví dụ về các kext của Apple có khóa đó gồm **ALF.kext**, **AppleMobileFileIntegrity.kext (AMFI)**, **Sandbox.kext**, **Quarantine.kext**, **TMSafetyNet.kext**, **CoreTrust.kext**, **AppleSystemPolicy.kext**, cùng những kext khác (như bạn đã liệt kê).  
- Kernel đảm bảo các kext đó được tải từ sớm, sau đó gọi các thủ tục đăng ký của chúng (thông qua `mac_policy_register`) trong quá trình khởi động, đưa chúng vào `mac_policy_list`.

  - Mỗi mô-đun chính sách (kext) cung cấp một cấu trúc `mac_policy_conf`, với các hook (`mpc_ops`) cho nhiều thao tác MAC khác nhau (kiểm tra vnode, kiểm tra thực thi, cập nhật nhãn, v.v.).  
  - Các cờ thời điểm tải có thể bao gồm `MPC_LOADTIME_FLAG_NOTLATE`, nghĩa là “phải được tải sớm” (do đó các yêu cầu đăng ký muộn sẽ bị từ chối).  
  - Sau khi đăng ký, mỗi mô-đun sẽ nhận được một handle và chiếm một vị trí trong `mac_policy_list`.  
  - Khi một hook MAC được gọi về sau (chẳng hạn như truy cập vnode, thực thi, v.v.), MACF sẽ lặp qua tất cả chính sách đã đăng ký để đưa ra quyết định chung.

- Cụ thể, **AMFI** (Apple Mobile File Integrity) là một tiện ích mở rộng bảo mật như vậy. Info.plist của nó có khóa `AppleSecurityExtension`, đánh dấu nó là một chính sách bảo mật. 
- Trong quá trình khởi động kernel, logic tải của kernel đảm bảo “chính sách bảo mật” (AMFI, v.v.) đã hoạt động trước khi nhiều hệ thống con phụ thuộc vào nó. Ví dụ, kernel “chuẩn bị cho các tác vụ sắp tới bằng cách tải … chính sách bảo mật, bao gồm AppleMobileFileIntegrity (AMFI), Sandbox và chính sách Quarantine.” 

```bash
cd /System/Library/Extensions
find . -name Info.plist | xargs grep AppleSecurityExtension 2>/dev/null

./AppleImage4.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./ALF.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./CoreTrust.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./AppleMobileFileIntegrity.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./Quarantine.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./Sandbox.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./AppleSystemPolicy.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
```

## <span class="translation-source-anchor" id="kpi-dependency--comapplekpidsep-in-mac-policy-kexts"></span>Phụ thuộc KPI và com.apple.kpi.dsep trong các kext chính sách MAC

Khi viết một kext sử dụng framework MAC (tức là gọi `mac_policy_register()`, v.v.), bạn phải khai báo các phụ thuộc vào KPI (Giao diện lập trình kernel) để trình liên kết kext (kxld) có thể phân giải các ký hiệu đó. VÌ VẬY, để khai báo một `kext` phụ thuộc vào MACF, bạn cần ghi rõ điều đó trong `Info.plist` bằng `com.apple.kpi.dsep` (`find . Info.plist | grep AppleSecurityExtension`), sau đó kext sẽ tham chiếu đến các ký hiệu như `mac_policy_register`, `mac_policy_unregister` và các con trỏ hàm hook MAC. Để phân giải các ký hiệu đó, bạn phải liệt kê `com.apple.kpi.dsep` làm một phụ thuộc.

Ví dụ đoạn Info.plist (bên trong .kext của bạn):

```xml
<key>OSBundleLibraries</key>
<dict>
  <key>com.apple.kpi.dsep</key>
  <string>18.0</string>
  <key>com.apple.kpi.libkern</key>
  <string>18.0</string>
  <key>com.apple.kpi.bsd</key>
  <string>18.0</string>
  <key>com.apple.kpi.mach</key>
  <string>18.0</string>
  … (other kpi dependencies as needed)
</dict>
```



## <span class="translation-source-anchor" id="macf-on-modern-macos-releases"></span>MACF trên các bản phát hành macOS hiện đại

Trên các phiên bản macOS hiện đại, thường không nên tiếp cận các chính sách bảo mật của Apple như những gói `.kext` độc lập rời rạc. Kể từ **macOS 11**, các phần mở rộng kernel được liên kết vào **bộ sưu tập kernel**; trên **Apple Silicon** không có **SystemKC** riêng, và kext của bên thứ ba chỉ có thể được tải sau khi được tích hợp vào **Bộ sưu tập kernel phụ trợ (AuxKC)** và khởi động lại. Với nghiên cứu MACF, điều này có nghĩa là các chính sách tích hợp sẵn như **Sandbox**, **AMFI**, **AppleSystemPolicy**, **CoreTrust** hoặc **Quarantine** thường dễ liệt kê bằng `kmutil` hơn là bằng các công cụ đã lỗi thời như `kextstat`.

```bash
# Loaded policies from the running kernel
kmutil showloaded --collection boot | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
kmutil showloaded --collection aux  | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'

# Policies present in the on-disk BootKC
kmutil inspect --show-fileset-entries   -B /System/Library/KernelCollections/BootKernelExtensions.kc   | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
```

> [!TIP]
> Trên Apple Silicon, nếu một kext bảo mật không nằm trong BootKC, hãy kiểm tra AuxKC tiếp theo. Cách này thường hữu ích hơn việc tìm một gói độc lập trong `/System/Library/Extensions`.

## <span class="translation-source-anchor" id="macf-callouts"></span>Các điểm gọi MACF

Thường có thể tìm thấy các điểm gọi MACF được định nghĩa trong mã, chẳng hạn như các khối điều kiện **`#if CONFIG_MAC`** . Ngoài ra, bên trong các khối này có thể tìm thấy các lời gọi đến `mac_proc_check*`, hàm này gọi MACF để **kiểm tra quyền** thực hiện một số hành động nhất định. Ngoài ra, định dạng của các điểm gọi MACF là: **`mac_<object>_<opType>_opName`**.

Đối tượng là một trong những loại sau: `bpfdesc`, `cred`, `file`, `proc`, `vnode`, `mount`, `devfs`, `ifnet`, `inpcb`, `mbuf`, `ipq`, `pipe`, `sysv[msg/msq/shm/sem]`, `posix[shm/sem]`, `socket`, `kext`.\
`opType` thường là check, được dùng để cho phép hoặc từ chối hành động. Tuy nhiên, cũng có thể gặp `notify`, cho phép kext phản ứng với hành động tương ứng.

Bạn có thể xem ví dụ tại [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621):

<pre class="language-c"><code class="lang-c">int
mmap(proc_t p, struct mmap_args *uap, user_addr_t *retval)
{
[...]
#if CONFIG_MACF
<strong>			error = mac_file_check_mmap(vfs_context_ucred(ctx),
</strong>			    fp->fp_glob, prot, flags, file_pos + pageoff,
			    &maxprot);
			if (error) {
				(void)vnode_put(vp);
				goto bad;
			}
#endif /* MAC */
[...]
</code></pre>

Sau đó, có thể tìm mã của `mac_file_check_mmap` tại [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174)

```c
mac_file_check_mmap(struct ucred *cred, struct fileglob *fg, int prot,
    int flags, uint64_t offset, int *maxprot)
{
	int error;
	int maxp;

	maxp = *maxprot;
	MAC_CHECK(file_check_mmap, cred, fg, NULL, prot, flags, offset, &maxp);
	if ((maxp | *maxprot) != *maxprot) {
		panic("file_check_mmap increased max protections");
	}
	*maxprot = maxp;
	return error;
}
```

Hàm này gọi macro `MAC_CHECK`, có thể tìm thấy mã của macro này tại [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261)<sup>[[3]](#references)</sup>

```c
/*
 * MAC_CHECK performs the designated check by walking the policy
 * module list and checking with each as to how it feels about the
 * request.  Note that it returns its value via 'error' in the scope
 * of the caller.
 */
#define MAC_CHECK(check, args...) do {                              \
    error = 0;                                                      \
    MAC_POLICY_ITERATE({                                            \
	    if (mpc->mpc_ops->mpo_ ## check != NULL) {              \
	            DTRACE_MACF3(mac__call__ ## check, void *, mpc, int, error, int, MAC_ITERATE_CHECK); \
	            int __step_err = mpc->mpc_ops->mpo_ ## check (args); \
	            DTRACE_MACF2(mac__rslt__ ## check, void *, mpc, int, __step_err); \
	            error = mac_error_select(__step_err, error);         \
	    }                                                           \
    });                                                             \
} while (0)
```

Hàm này duyệt qua các chính sách đã đăng ký và kết hợp kết quả của chúng bằng `mac_error_select()`. Giá trị trả về bằng 0 từ một lần kiểm tra sau không thể ghi đè một lần từ chối trước đó; nếu nhiều chính sách từ chối, hàm sẽ chọn lỗi theo thứ tự ưu tiên (ví dụ: `EACCES` trước `EPERM`).<sup>[[2]](#references)</sup>

> [!TIP]
> Tuy nhiên, hãy nhớ rằng không phải mọi điểm gọi MACF đều chỉ được dùng để từ chối hành động. Ví dụ, `mac_priv_grant` gọi macro [**MAC_GRANT**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L274), macro này sẽ cấp đặc quyền được yêu cầu nếu bất kỳ chính sách nào trả lời bằng 0:
>
> ```c
> /*
> * MAC_GRANT performs the designated check by walking the policy
> * module list and checking with each as to how it feels about the
> * request.  Unlike MAC_CHECK, it grants if any policies return '0',
> * and otherwise returns EPERM.  Note that it returns its value via
> * 'error' in the scope of the caller.
> */
> #define MAC_GRANT(check, args...) do {                              \
>    error = EPERM;                                                  \
>    MAC_POLICY_ITERATE({                                            \
> 	if (mpc->mpc_ops->mpo_ ## check != NULL) {                  \
> 	        DTRACE_MACF3(mac__call__ ## check, void *, mpc, int, error, int, MAC_ITERATE_GRANT); \
> 	        int __step_res = mpc->mpc_ops->mpo_ ## check (args); \
> 	        if (__step_res == 0) {                              \
> 	                error = 0;                                  \
> 	        }                                                   \
> 	        DTRACE_MACF2(mac__rslt__ ## check, void *, mpc, int, __step_res); \
> 	    }                                                           \
>    });                                                             \
> } while (0)
> ```

### <span class="translation-source-anchor" id="priv_check--priv_grant"></span>priv_check và priv_grant

Các lời gọi này được dùng để kiểm tra và cấp hàng chục **đặc quyền** được định nghĩa trong [**bsd/sys/priv.h**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/priv.h).\
Một số mã kernel sẽ gọi `priv_check_cred()` từ [**bsd/kern/kern_priv.c**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_priv.c) với thông tin xác thực KAuth của tiến trình và một trong các mã đặc quyền, mã này sẽ gọi `mac_priv_check` để xem có chính sách nào **từ chối** cấp đặc quyền hay không, sau đó gọi `mac_priv_grant` để xem có chính sách nào cấp `privilege` đó hay không.<sup>[[4]](#references)</sup>

### proc_check_syscall_unix

Hook này cho phép chặn tất cả các lệnh gọi hệ thống. Trong `bsd/dev/[i386|arm]/systemcalls.c`, có thể thấy hàm được khai báo là [`unix_syscall`](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/dev/arm/systemcalls.c#L160C1-L167C25), chứa đoạn mã sau:

```c
#if CONFIG_MACF
	if (__improbable(proc_syscall_filter_mask(proc) != NULL && !bitstr_test(proc_syscall_filter_mask(proc), syscode))) {
		error = mac_proc_check_syscall_unix(proc, syscode);
		if (error) {
			goto skip_syscall;
		}
	}
#endif /* CONFIG_MACF */
```

Đoạn mã này kiểm tra **bitmask** trong tiến trình gọi để xác định liệu syscall hiện tại có nên gọi `mac_proc_check_syscall_unix` hay không. Điều này là do syscall được gọi rất thường xuyên, nên việc tránh gọi `mac_proc_check_syscall_unix` mỗi lần là hữu ích.

Lưu ý rằng hàm `proc_set_syscall_filter_mask()`, hàm đặt mặt nạ bit cho các syscall trong một tiến trình, được Sandbox gọi để đặt mặt nạ cho các tiến trình bị sandbox hạn chế.

## <span class="translation-source-anchor" id="exposed-macf-syscalls"></span>Các syscall MACF được công khai

Có thể tương tác với MACF thông qua một số syscall được định nghĩa trong [security/mac.h](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac.h#L151):

```c
/*
 * Extended non-POSIX.1e interfaces that offer additional services
 * available from the userland and kernel MAC frameworks.
 */
#ifdef __APPLE_API_PRIVATE
__BEGIN_DECLS
int      __mac_execve(char *fname, char **argv, char **envv, mac_t _label);
int      __mac_get_fd(int _fd, mac_t _label);
int      __mac_get_file(const char *_path, mac_t _label);
int      __mac_get_link(const char *_path, mac_t _label);
int      __mac_get_pid(pid_t _pid, mac_t _label);
int      __mac_get_proc(mac_t _label);
int      __mac_set_fd(int _fildes, const mac_t _label);
int      __mac_set_file(const char *_path, mac_t _label);
int      __mac_set_link(const char *_path, mac_t _label);
int      __mac_mount(const char *type, const char *path, int flags, void *data,
    struct mac *label);
int      __mac_get_mount(const char *path, struct mac *label);
int      __mac_set_proc(const mac_t _label);
int      __mac_syscall(const char *_policyname, int _call, void *_arg);
__END_DECLS
#endif /*__APPLE_API_PRIVATE*/
```

Để phân tích ngược theo hướng khai thác, **`__mac_syscall`** vẫn là một trong những điểm nghẽn tốt nhất ở userland. Nó mang theo một **tên chính sách** (ví dụ `"Sandbox"` hoặc `"AMFI"`), một **bộ chọn/mã dành riêng cho chính sách** và một con trỏ đến **khối đối số không trong suốt** sẽ được xử lý bởi `mpo_policy_syscall`. Điều này rất hữu ích khi phân tích ngược các thao tác chưa được tài liệu hóa từ userland trước, rồi sau đó mới chuyển sang triển khai trong kernel. Sandbox thường gọi hàm này thông qua `__sandbox_ms`, còn AMFI dùng cùng cơ chế cho các quyết định chính sách của dyld.<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="practical-offensive-research-notes"></span>Ghi chú nghiên cứu khai thác thực tế

Các lỗi macOS gần đây hiếm khi trực tiếp “phá vỡ MACF”. Thay vào đó, chúng thường khai thác **sự mất đồng bộ giữa quyết định của MACF / Sandbox / TCC và hành động đặc quyền diễn ra sau đó**.

### <span class="translation-source-anchor" id="policy-specific-spawn-attributes-as-a-macf-input"></span>Thuộc tính khởi chạy dành riêng cho chính sách làm đầu vào MACF

`posix_spawnattr_setmacpolicyinfo_np()` gắn tên chính sách và các byte không trong suốt vào một yêu cầu `posix_spawn()`. XNU tra cứu các byte đó theo `mpc_name` của từng chính sách đã đăng ký và chuyển chúng đến hook nhãn thực thi của chính sách đó; hook ràng buộc khởi chạy cũng đọc các byte tương ứng. Đây là một đường dẫn đầu vào MACF riêng biệt, do kẻ tấn công kiểm soát, khác với `__mac_syscall`. Kiểm tra xem chính sách coi các byte đó là *hạn chế bổ sung* hay cho phép chúng thay thế chính sách hiện có của tiến trình cha hoặc tệp thực thi.<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

Để thử nghiệm có kiểm soát, hãy bắt đầu với một tiến trình cha bị hạn chế rồi khởi chạy cùng một tiến trình con **không có** và **có** thuộc tính dành riêng cho chính sách. So sánh quyền truy cập hiệu lực của tiến trình con vào tài nguyên mà tiến trình cha không thể sử dụng; chỉ riêng việc khởi chạy thành công không chứng minh rằng ranh giới đã bị vượt qua.<sup>[[12]](#references)[[13]](#references)</sup>

Khi phân tích ngược chính sách, hãy lần theo `mpo_cred_label_update_execve` và `mpo_proc_check_launch_constraints`, rồi kiểm tra xem bên gọi có thể cung cấp thuộc tính này hay không.<sup>[[10]](#references)[[11]](#references)</sup> Trước đây, AMFI chấp nhận các ràng buộc khởi chạy do bên gọi cung cấp thay vì các ràng buộc tích hợp sẵn; Sandbox có thể áp dụng một hồ sơ tích hợp sẵn được chỉ định tên cho tiến trình con thay vì giữ nguyên các hạn chế của tiến trình cha.<sup>[[13]](#references)[[12]](#references)</sup> Cả hai hành vi này đều đã được vá, vì vậy đừng cho rằng chúng còn tồn tại trên các hệ thống hiện tại.<sup>[[13]](#references)[[12]](#references)</sup>

Xem [phân tích về ràng buộc khởi chạy](macos-launch-environment-constraints.md) để biết trường hợp AMFI và [gỡ lỗi Sandbox](macos-sandbox/macos-sandbox-debug-and-bypass/) để kiểm tra chính sách hiệu lực của tiến trình con.

### <span class="translation-source-anchor" id="broker-path-checks-vs-real-privileged-action"></span>Kiểm tra đường dẫn của broker so với hành động đặc quyền thực tế

Một dạng thường gặp là daemon có đặc quyền thực hiện **kiểm tra sơ bộ ở userland** (ví dụ `sandbox_check_by_audit_token()`) trên một phiên bản của đường dẫn, rồi sau đó gọi điểm thực hiện đặc quyền thực sự bằng **một đường dẫn khác hoặc không chuẩn do kẻ tấn công kiểm soát**. Nghiên cứu gần đây về `diskarbitrationd` / `storagekitd` là một ví dụ điển hình: **duyệt vượt thư mục** kết hợp với **hoán đổi liên kết tượng trưng** cho phép kẻ tấn công vượt qua bước xác thực sandbox của daemon rồi gắn đè lên các vị trí nhạy cảm như `~/Library/Application Support/com.apple.TCC`, biến lỗi này thành **thoát khỏi sandbox**, **leo thang đặc quyền cục bộ** hoặc **vượt qua TCC** , tùy thuộc vào điểm gắn được chọn.<sup>[[6]](#references)</sup>

Khi kiểm tra các broker có quyền root có thể truy cập từ sandbox, trước tiên hãy tìm bằng grep:

- `sandbox_check`, `sandbox_check_by_audit_token`
- `realpath`, `CFURL*`, các hàm trợ giúp chuẩn hóa đường dẫn
- các điểm tiếp nhận đặc quyền như `mount`, `rename`, `copyfile`, các phương thức XPC của công cụ trợ giúp hoặc bất cứ thứ gì sau đó truy cập các đường dẫn do kẻ tấn công kiểm soát với quyền root

### <span class="translation-source-anchor" id="trusted-deputies-with-private-entitlements"></span>Các tiến trình trung gian đáng tin cậy có entitlement riêng tư

Một phương thức thực tế khác là tránh tấn công trực tiếp vào các hook MACF, thay vào đó khai thác một **tiến trình đáng tin cậy** vốn đã có các quyền cần thiết để vượt qua ranh giới. Nghiên cứu gần đây về Safari/TCC là một ví dụ điển hình: primitive đáng chú ý không phải là "vô hiệu hóa TCC trong kernel", mà là sửa đổi chính sách/cấu hình cục bộ để một tiến trình do Apple ký, có **`com.apple.private.tcc.allow`** , thực hiện hành động nhạy cảm thay cho bạn.<sup>[[8]](#references)</sup> Trên thực tế, các mục tiêu kiểm tra có giá trị cao là những daemon/ứng dụng của Apple kết hợp:

- **entitlement riêng tư** hoặc phạm vi truy cập tương tự FDA
- một tệp cấu hình / cơ sở dữ liệu / điểm gắn kết / tệp chính sách có thể ghi
- một thao tác nhạy cảm diễn ra sau đó, được **Sandbox**, **AMFI**, **TCC** hoặc một chính sách MACF khác kiểm soát

Để phân tích ngược sâu hơn theo từng sản phẩm, hãy xem các trang chuyên biệt về [Sandbox trên macOS](macos-sandbox/README.md) và [TCC trên macOS](macos-tcc/README.md).



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [XNU — `security/mac_policy.h` (vector thao tác chính sách MACF đầy đủ)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`mac_policy_register`, `__mac_syscall`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [XNU — `security/mac_internal.h` (các macro `MAC_CHECK` / `MAC_GRANT` / `MAC_POLICY_ITERATE`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_internal.h)
- [4] [XNU — `bsd/sys/priv.h` (các mã đặc quyền được dùng bởi `priv_check`/`priv_grant`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/priv.h)
- [5] [Lời gọi hệ thống AMFI (Offensive Security)](https://www.offsec.com/blog/amfi-syscall/)
- [6] [Khám phá các lỗ hổng của Apple: Kiểm tra diskarbitrationd và storagekitd, Phần 2](https://blog.kandji.io/macos-audit-story-part2)
- [7] [XXR — Công cụ tham chiếu chéo XNU](https://newosxbook.com/xxr/index.php)
- [8] [Lỗ hổng macOS mới, "HM Surf", có thể dẫn đến truy cập dữ liệu trái phép (Blog Bảo mật Microsoft)](https://www.microsoft.com/en-us/security/blog/2024/10/17/new-macos-vulnerability-hm-surf-could-lead-to-unauthorized-data-access/)
- [9] [XNU — hàm thiết lập thuộc tính chính sách posix_spawn](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/spawn/posix_spawn.c)
- [10] [XNU — điều phối thuộc tính nhãn thực thi theo chính sách](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_vfs.c)
- [11] [XNU — điều phối chính sách ràng buộc khởi chạy](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_process.c)
- [12] [Thoát khỏi Apple Sandbox bằng cách tạo tiến trình thực thi](https://wts.dev/posts/sandbox-spawnattrs-escape/)
- [13] [Vượt qua các ràng buộc khởi chạy trên macOS](https://wts.dev/posts/bypassing-launch-constraints/)
{{#include ../../../banners/hacktricks-training.md}}
