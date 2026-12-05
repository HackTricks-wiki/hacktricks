# <span class="translation-source-anchor" id="macos-universal-binaries--mach-o-format"></span>Tệp nhị phân Universal của macOS & định dạng Mach-O

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Thông tin cơ bản

macOS sử dụng định dạng tệp thực thi **Mach-O** . Một tệp nhị phân **universal**, hay fat, chứa nhiều lát Mach-O dành riêng cho từng kiến trúc trong cùng một tệp. Các tiêu đề mã nguồn mở `fat.h` và `loader.h` của Apple định nghĩa các cấu trúc và hằng số được mô tả trên trang này. <sup>[[5]](#references)</sup>

Một ảnh Mach-O gồm có:

- Tiêu đề
- Lệnh nạp
- Dữ liệu

![https://alexdremov.me/content/images/2022/10/6XLCD.gif](<../../../images/image (470).png>)

## <span class="translation-source-anchor" id="fat-header"></span>Tiêu đề Fat

Tìm tệp bằng lệnh: `mdfind fat.h | grep -i mach-o | grep -E "fat.h$"`

<pre class="language-c"><code class="lang-c"><strong>#define FAT_MAGIC	0xcafebabe
</strong><strong>#define FAT_CIGAM	0xbebafeca	/* NXSwapLong(FAT_MAGIC) */
</strong>
struct fat_header {
<strong>	uint32_t	magic;		/* FAT_MAGIC or FAT_MAGIC_64 */
</strong><strong>	uint32_t	nfat_arch;	/* number of structs that follow */
</strong>};

struct fat_arch {
	cpu_type_t	cputype;	/* cpu specifier (int) */
	cpu_subtype_t	cpusubtype;	/* machine specifier (int) */
	uint32_t	offset;		/* file offset to this object file */
	uint32_t	size;		/* size of this object file */
	uint32_t	align;		/* alignment as a power of 2 */
};
</code></pre>

Tiêu đề có các byte **magic** , theo sau là **số** **kiến trúc** mà tệp **chứa** (`nfat_arch`); mỗi kiến trúc sẽ có một cấu trúc `fat_arch`.

Kiểm tra bằng lệnh:

<pre class="language-shell-session"><code class="lang-shell-session">% file /bin/ls
/bin/ls: Mach-O universal binary with 2 architectures: [x86_64:Mach-O 64-bit executable x86_64] [arm64e:Mach-O 64-bit executable arm64e]
/bin/ls (for architecture x86_64):	Mach-O 64-bit executable x86_64
/bin/ls (for architecture arm64e):	Mach-O 64-bit executable arm64e

% otool -f -v /bin/ls
Fat headers
fat_magic FAT_MAGIC
<strong>nfat_arch 2
</strong><strong>architecture x86_64
</strong>    cputype CPU_TYPE_X86_64
    cpusubtype CPU_SUBTYPE_X86_64_ALL
    capabilities 0x0
<strong>    offset 16384
</strong><strong>    size 72896
</strong>    align 2^14 (16384)
<strong>architecture arm64e
</strong>    cputype CPU_TYPE_ARM64
    cpusubtype CPU_SUBTYPE_ARM64E
    capabilities PTR_AUTH_VERSION USERSPACE 0
<strong>    offset 98304
</strong><strong>    size 88816
</strong>    align 2^14 (16384)
</code></pre>

hoặc dùng công cụ [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1094).png" alt=""><figcaption></figcaption></figure>

Như bạn có thể hình dung, một tệp nhị phân universal thường được biên dịch cho 2 kiến trúc sẽ **có kích thước gấp đôi** tệp chỉ được biên dịch cho 1 kiến trúc.

> [!TIP]
> Khi phân loại phần mềm độc hại hoặc ứng dụng đáng ngờ, đừng dừng lại sau khi `file` báo cáo kiến trúc “tốt nhất”. Một tệp nhị phân universal có thể chứa các mục nhập, lệnh nạp hoặc siêu dữ liệu trình biên dịch khác nhau trong từng lát, vì vậy trước tiên hãy liệt kê **tất cả** các lát rồi kiểm tra từng lát riêng biệt:

```bash
BIN=/path/to/bin
lipo -archs "$BIN"
for A in $(lipo -archs "$BIN"); do
  lipo -thin "$A" "$BIN" -output "/tmp/$(basename "$BIN").$A"
  otool -hv "/tmp/$(basename "$BIN").$A"
  otool -l "/tmp/$(basename "$BIN").$A" | egrep 'LC_BUILD_VERSION|LC_LOAD_DYLIB|LC_RPATH|LC_DYLD_CHAINED_FIXUPS|LC_CODE_SIGNATURE'
done
```

Các SDK macOS gần đây cũng cung cấp `macho_for_each_slice()` và `macho_best_slice()` trong `<mach-o/utils.h>`. Trên Apple Silicon, trước macOS 15, `macho_best_slice()` có thể trả về `EBADARCH` không chính xác đối với tệp nhị phân `arm64` của bên thứ ba có thể chạy được; API này đã được sửa trong macOS 15. Dùng `macho_for_each_slice()` hoặc `lipo -archs` để kiểm kê mọi lát, thay vì xem việc tra cứu lát tốt nhất thất bại là bằng chứng cho thấy không lát nào có thể chạy.<sup>[[1]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="compare-code-signatures-across-slices"></span>So sánh chữ ký mã giữa các lát

Mỗi kiến trúc trong tệp nhị phân universal có CodeDirectory và CDHash riêng. Khi kiểm tra một tệp thực thi đã ký hoặc trình trợ giúp có quyền đặc biệt, hãy xem **chữ ký của từng lát**. CDHash khác nhau là bình thường; thay vào đó, hãy so sánh danh tính ký, cờ CodeDirectory và quyền entitlements.<sup>[[8]](#references)</sup>

Đối với các chính sách khớp theo CDHash, một mã băm chỉ nhận diện một đường dẫn thực thi dành riêng cho một kiến trúc. Apple khuyến nghị liệt kê các lát và dùng `codesign --arch` để kiểm tra từng lát.<sup>[[9]](#references)</sup>

```bash
BIN=/path/to/executable
for A in $(lipo -archs "$BIN"); do
  printf "\n== %s ==\n" "$A"
  codesign -dvvv --arch "$A" "$BIN" 2>&1
  codesign -d --entitlements - --arch "$A" "$BIN"
done
```

Để biết chi tiết về cấu trúc chữ ký và quy trình xác thực, xem [Ký mã trên macOS](../macos-security-protections/macos-code-signing.md).

## <span class="translation-source-anchor" id="mach-o-header"></span>**Tiêu đề Mach-O**

Tiêu đề chứa thông tin cơ bản về tệp, chẳng hạn như byte magic để nhận diện tệp Mach-O và thông tin về kiến trúc đích. Bạn có thể tìm thấy tiêu đề này bằng lệnh: `mdfind loader.h | grep -i mach-o | grep -E "loader.h$"`

```c
#define	MH_MAGIC	0xfeedface	/* the mach magic number */
#define MH_CIGAM	0xcefaedfe	/* NXSwapInt(MH_MAGIC) */
struct mach_header {
	uint32_t	magic;		/* mach magic number identifier */
	cpu_type_t	cputype;	/* cpu specifier (e.g. I386) */
	cpu_subtype_t	cpusubtype;	/* machine specifier */
	uint32_t	filetype;	/* type of file (usage and alignment for the file) */
	uint32_t	ncmds;		/* number of load commands */
	uint32_t	sizeofcmds;	/* the size of all the load commands */
	uint32_t	flags;		/* flags */
};

#define MH_MAGIC_64 0xfeedfacf /* the 64-bit mach magic number */
#define MH_CIGAM_64 0xcffaedfe /* NXSwapInt(MH_MAGIC_64) */
struct mach_header_64 {
	uint32_t	magic;		/* mach magic number identifier */
	int32_t		cputype;	/* cpu specifier */
	int32_t		cpusubtype;	/* machine specifier */
	uint32_t	filetype;	/* type of file */
	uint32_t	ncmds;		/* number of load commands */
	uint32_t	sizeofcmds;	/* the size of all the load commands */
	uint32_t	flags;		/* flags */
	uint32_t	reserved;	/* reserved */
};
```

### <span class="translation-source-anchor" id="mach-o-file-types"></span>Các loại tệp Mach-O

Có nhiều loại tệp khác nhau, bạn có thể tìm thấy định nghĩa của chúng trong [**mã nguồn, chẳng hạn như ở đây**](https://opensource.apple.com/source/xnu/xnu-2050.18.24/EXTERNAL_HEADERS/mach-o/loader.h). Những loại quan trọng nhất là:

- `MH_OBJECT`: Tệp đối tượng có thể tái định vị (sản phẩm trung gian của quá trình biên dịch, chưa phải tệp thực thi).
- `MH_EXECUTE`: Tệp thực thi.
- `MH_FVMLIB`: Tệp thư viện VM cố định.
- `MH_CORE`: Bản kết xuất mã
- `MH_PRELOAD`: Tệp thực thi được nạp trước (không còn được hỗ trợ trong XNU)
- `MH_DYLIB`: Thư viện động
- `MH_DYLINKER`: Bộ liên kết động
- `MH_BUNDLE`: “Tệp plugin”. Được tạo bằng tùy chọn -bundle trong gcc và được `NSBundle` hoặc `dlopen` nạp một cách tường minh.
- `MH_DSYM`: Tệp `.dSYM` đi kèm (tệp chứa ký hiệu dùng để gỡ lỗi).
- `MH_KEXT_BUNDLE`: Phần mở rộng kernel.

```bash
# Checking the mac header of a binary
otool -arch arm64e -hv /bin/ls
Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64          E USR00     EXECUTE    19       1728   NOUNDEFS DYLDLINK TWOLEVEL PIE
```

Hoặc sử dụng [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1133).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="mach-o-flags"></span>**Các cờ Mach-O**

Mã nguồn cũng định nghĩa một số cờ hữu ích cho việc nạp thư viện:

- `MH_NOUNDEFS`: Không có tham chiếu chưa được định nghĩa (đã liên kết hoàn toàn)
- `MH_DYLDLINK`: Liên kết Dyld
- `MH_PREBOUND`: Các tham chiếu động được liên kết trước.
- `MH_SPLIT_SEGS`: Tệp chia thành các phân đoạn chỉ đọc và đọc/ghi.
- `MH_WEAK_DEFINES`: Tệp nhị phân có các ký hiệu được định nghĩa yếu
- `MH_BINDS_TO_WEAK`: Tệp nhị phân sử dụng các ký hiệu yếu
- `MH_ALLOW_STACK_EXECUTION`: Cho phép ngăn xếp thực thi
- `MH_NO_REEXPORTED_DYLIBS`: Thư viện không có lệnh LC_REEXPORT
- `MH_PIE`: Tệp thực thi độc lập vị trí
- `MH_HAS_TLV_DESCRIPTORS`: Có một phân đoạn chứa các biến cục bộ theo luồng
- `MH_NO_HEAP_EXECUTION`: Không thực thi các trang heap/dữ liệu
- `MH_HAS_OBJC`: Tệp nhị phân có các phân đoạn oBject-C
- `MH_SIM_SUPPORT`: Hỗ trợ trình mô phỏng
- `MH_DYLIB_IN_CACHE`: Được dùng cho dylib/framework trong bộ nhớ đệm thư viện dùng chung.

## <span class="translation-source-anchor" id="mach-o-load-commands"></span>**Các lệnh tải Mach-O**

**Bố cục của tệp trong bộ nhớ** được chỉ định tại đây, nêu chi tiết **vị trí của bảng ký hiệu**, ngữ cảnh của luồng chính khi bắt đầu thực thi và các **thư viện dùng chung** cần thiết. Các chỉ thị được gửi đến trình tải động **(dyld)** về quá trình nạp tệp nhị phân vào bộ nhớ.

Cấu trúc **load_command** được dùng ở đây, định nghĩa trong **`loader.h`** đã đề cập:

```objectivec
struct load_command {
        uint32_t cmd;           /* type of load command */
        uint32_t cmdsize;       /* total size of command in bytes */
};
```

Có khoảng **50 loại lệnh tải khác nhau** được hệ thống xử lý theo những cách khác nhau. Các loại phổ biến nhất là: `LC_SEGMENT_64`, `LC_LOAD_DYLINKER`, `LC_MAIN`, `LC_LOAD_DYLIB` và `LC_CODE_SIGNATURE`.

### **LC_SEGMENT/LC_SEGMENT_64**

> [!TIP]
> Về cơ bản, loại Lệnh tải này xác định **cách nạp \_\_TEXT** (mã thực thi) **và \_\_DATA** (dữ liệu cho tiến trình) **các phân đoạn** theo **các độ lệch được chỉ định trong phần Dữ liệu** khi tệp nhị phân được thực thi.

Các lệnh này **xác định các phân đoạn** được **ánh xạ** vào **không gian bộ nhớ ảo** của một tiến trình khi tiến trình đó được thực thi.

Có **nhiều loại** phân đoạn, chẳng hạn như phân đoạn **\_\_TEXT** , chứa mã thực thi của chương trình, và phân đoạn **\_\_DATA** , chứa dữ liệu được tiến trình sử dụng. Các **phân đoạn này nằm trong phần dữ liệu** của tệp Mach-O.

**Mỗi phân đoạn** có thể được **chia** thành nhiều **phần**. **Cấu trúc lệnh tải** chứa **thông tin** về **các phần này** trong phân đoạn tương ứng.

Trước tiên, trong phần đầu, bạn sẽ thấy **phần đầu phân đoạn**:

<pre class="language-c"><code class="lang-c">struct segment_command_64 { /* for 64-bit architectures */
	uint32_t	cmd;		/* LC_SEGMENT_64 */
	uint32_t	cmdsize;	/* includes sizeof section_64 structs */
	char		segname[16];	/* segment name */
	uint64_t	vmaddr;		/* memory address of this segment */
	uint64_t	vmsize;		/* memory size of this segment */
	uint64_t	fileoff;	/* file offset of this segment */
	uint64_t	filesize;	/* amount to map from the file */
	int32_t		maxprot;	/* maximum VM protection */
	int32_t		initprot;	/* initial VM protection */
<strong>	uint32_t	nsects;		/* number of sections in segment */
</strong>	uint32_t	flags;		/* flags */
};
</code></pre>

Ví dụ về phần đầu phân đoạn:

<figure><img src="../../../images/image (1126).png" alt=""><figcaption></figcaption></figure>

Phần đầu này xác định **số lượng phần có phần đầu xuất hiện phía sau** nó:

```c
struct section_64 { /* for 64-bit architectures */
	char		sectname[16];	/* name of this section */
	char		segname[16];	/* segment this section goes in */
	uint64_t	addr;		/* memory address of this section */
	uint64_t	size;		/* size in bytes of this section */
	uint32_t	offset;		/* file offset of this section */
	uint32_t	align;		/* section alignment (power of 2) */
	uint32_t	reloff;		/* file offset of relocation entries */
	uint32_t	nreloc;		/* number of relocation entries */
	uint32_t	flags;		/* flags (section type and attributes)*/
	uint32_t	reserved1;	/* reserved (for offset or index) */
	uint32_t	reserved2;	/* reserved (for count or sizeof) */
	uint32_t	reserved3;	/* reserved */
};
```

Ví dụ về **phần đầu của phần**:

<figure><img src="../../../images/image (1108).png" alt=""><figcaption></figcaption></figure>

Nếu bạn **cộng** **độ lệch của phần** (0x37DC) với **độ lệch** tại đó **kiến trúc bắt đầu**, trong trường hợp này là `0x18000` --> `0x37DC + 0x18000 = 0x1B7DC`

<figure><img src="../../../images/image (701).png" alt=""><figcaption></figcaption></figure>

Cũng có thể lấy **thông tin phần đầu** từ **dòng lệnh** bằng:

```bash
otool -lv /bin/ls
```

Các phân đoạn thường được tải bởi lệnh này:

- **`__PAGEZERO`:** Lệnh này chỉ thị cho nhân **ánh xạ** **địa chỉ 0** để địa chỉ đó **không thể bị đọc, ghi hoặc thực thi**. Các biến maxprot và minprot trong cấu trúc được đặt thành 0 để cho biết trang này **không có quyền đọc-ghi-thực thi**.
  - Việc cấp phát này rất quan trọng để **giảm thiểu các lỗ hổng giải tham chiếu con trỏ NULL**. Đó là vì XNU áp dụng một trang số 0 cứng, bảo đảm trang bộ nhớ đầu tiên (chỉ trang đầu tiên) không thể truy cập được (ngoại trừ trên i386). Một tệp nhị phân có thể đáp ứng yêu cầu này bằng cách tạo một \_\_PAGEZERO nhỏ (dùng `-pagezero_size`) để bao phủ 4k đầu tiên và cho phép truy cập phần còn lại của bộ nhớ 32 bit ở cả chế độ người dùng lẫn chế độ nhân.
- **`__TEXT`**: Chứa **mã** **thực thi được** với quyền **đọc** và **thực thi** (không có quyền ghi). Các section phổ biến của phân đoạn này:
  - `__text`: Mã nhị phân đã biên dịch
  - `__const`: Dữ liệu hằng (chỉ đọc)
  - `__[c/u/os_log]string`: Các chuỗi hằng C, Unicode hoặc chuỗi nhật ký os
  - `__stubs` và `__stubs_helper`: Tham gia vào quá trình nạp thư viện động
  - `__unwind_info`: Dữ liệu tháo ngăn xếp.
  - Lưu ý rằng toàn bộ nội dung này đều được ký nhưng cũng được đánh dấu là có thể thực thi (tạo thêm cơ hội khai thác các section vốn không nhất thiết cần quyền này, chẳng hạn các section chỉ dành cho chuỗi).
- **`__DATA`**: Chứa dữ liệu có thể **đọc** và **ghi** (không thể thực thi).
  - `__got:` Bảng độ lệch toàn cục
  - `__nl_symbol_ptr`: Con trỏ ký hiệu không lười (liên kết khi nạp)
  - `__la_symbol_ptr`: Con trỏ ký hiệu lười (liên kết khi sử dụng)
  - `__const`: Đáng lẽ là dữ liệu chỉ đọc (nhưng thực tế không hẳn vậy)
  - `__cfstring`: Các chuỗi CoreFoundation
  - `__data`: Các biến toàn cục (đã được khởi tạo)
  - `__bss`: Các biến tĩnh (chưa được khởi tạo)
  - `__objc_*` (\_\_objc_classlist, \_\_objc_protolist, v.v.): Thông tin được runtime Objective-C sử dụng
- **`__DATA_CONST`**: \_\_DATA.\_\_const không được đảm bảo là hằng (có quyền ghi), và các con trỏ khác cũng như GOT cũng vậy. Section này đặt `__const`, một số hàm khởi tạo và bảng GOT (sau khi được phân giải) ở chế độ **chỉ đọc** bằng cách dùng `mprotect`.
- **`__AUTH` / `__AUTH_CONST`**: Thường gặp trong các tệp nhị phân Apple Silicon gần đây. Các phân đoạn này chứa những con trỏ phải được xác thực khi tải hoặc khi sử dụng (ví dụ `__auth_got`). Nếu một thủ thuật liên kết lại, móc nối hoặc vá bản nhập chỉ kiểm tra các phân đoạn cũ `__got` / `__la_symbol_ptr`, thì có thể bỏ sót các vị trí gọi thực sự trong các tệp nhị phân `arm64e` hiện đại. Để biết thêm chi tiết về các phân đoạn này, hãy xem [trang này](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).
- **`__LINKEDIT`**: Chứa thông tin dành cho trình liên kết (dyld), chẳng hạn như các mục trong bảng ký hiệu, chuỗi và tái định vị. Đây là vùng chứa tổng quát cho những nội dung không nằm trong `__TEXT` hoặc `__DATA`; nội dung của nó được mô tả trong các lệnh tải khác.
  - Thông tin dyld: Rebase, opcode liên kết không lười/lười/yếu và thông tin xuất
  - Điểm bắt đầu hàm: Bảng địa chỉ bắt đầu của các hàm
  - Dữ liệu trong mã: Các vùng dữ liệu xen kẽ trong \_\_text
  - Bảng ký hiệu: Các ký hiệu trong tệp nhị phân
  - Bảng ký hiệu gián tiếp: Các ký hiệu con trỏ/stub
  - Bảng chuỗi
  - Chữ ký mã
- **`__OBJC`**: Chứa thông tin được môi trường thời gian chạy Objective-C sử dụng. Mặc dù thông tin này cũng có thể nằm trong phân đoạn \_\_DATA, bên trong nhiều phân đoạn \_\_objc\_\* khác nhau.
- **`__RESTRICT`**: Một phân đoạn không có nội dung, với một phân đoạn con duy nhất tên là **`__restrict`** (cũng rỗng), đảm bảo rằng khi chạy tệp nhị phân, các biến môi trường DYLD sẽ bị bỏ qua.

Như có thể thấy trong mã, **các phân đoạn cũng hỗ trợ cờ** (dù chúng không được dùng nhiều):

- `SG_HIGHVM`: Chỉ dành cho core (không dùng)
- `SG_FVMLIB`: Không dùng
- `SG_NORELOC`: Phân đoạn không có thông tin tái định vị
- `SG_PROTECTED_VERSION_1`: Mã hóa. Ví dụ, Finder dùng cờ này để mã hóa phân đoạn văn bản `__TEXT`.

### **`LC_UNIXTHREAD/LC_MAIN`**

**`LC_MAIN`** chứa điểm vào trong **thuộc tính entryoff.** Khi tải, **dyld** chỉ cần **cộng** giá trị này vào **địa chỉ cơ sở của tệp nhị phân** (trong bộ nhớ), sau đó **nhảy** đến lệnh này để bắt đầu thực thi mã của tệp nhị phân.

**`LC_UNIXTHREAD`** chứa các giá trị mà các thanh ghi phải có khi bắt đầu luồng chính. Tính năng này đã lỗi thời, nhưng **`dyld`** vẫn sử dụng nó. Có thể xem các giá trị thanh ghi được thiết lập bằng cách này như sau:

```bash
otool -l /usr/lib/dyld
[...]
Load command 13
        cmd LC_UNIXTHREAD
    cmdsize 288
     flavor ARM_THREAD_STATE64
      count ARM_THREAD_STATE64_COUNT
	    x0  0x0000000000000000 x1  0x0000000000000000 x2  0x0000000000000000
	    x3  0x0000000000000000 x4  0x0000000000000000 x5  0x0000000000000000
	    x6  0x0000000000000000 x7  0x0000000000000000 x8  0x0000000000000000
	    x9  0x0000000000000000 x10 0x0000000000000000 x11 0x0000000000000000
	    x12 0x0000000000000000 x13 0x0000000000000000 x14 0x0000000000000000
	    x15 0x0000000000000000 x16 0x0000000000000000 x17 0x0000000000000000
	    x18 0x0000000000000000 x19 0x0000000000000000 x20 0x0000000000000000
	    x21 0x0000000000000000 x22 0x0000000000000000 x23 0x0000000000000000
	    x24 0x0000000000000000 x25 0x0000000000000000 x26 0x0000000000000000
	    x27 0x0000000000000000 x28 0x0000000000000000  fp 0x0000000000000000
	     lr 0x0000000000000000 sp  0x0000000000000000  pc 0x0000000000004b70
	   cpsr 0x00000000

[...]
```

### **`LC_CODE_SIGNATURE`**

{{#ref}}
../../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/mach-o-entitlements-and-ipsw-indexing.md
{{#endref}}


Chứa thông tin về **chữ ký mã của tệp Mach-O**. Nó chỉ chứa một **độ lệch** **trỏ** đến **khối dữ liệu chữ ký**. Thông thường, mục này nằm ở cuối tệp.\
Bạn có thể tìm thêm thông tin về phần này trong [**bài đăng blog này**](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/) và [**gist này**](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4).<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

### **`LC_ENCRYPTION_INFO[_64]`**

Hỗ trợ mã hóa nhị phân. Tuy nhiên, tất nhiên, nếu kẻ tấn công xâm phạm được tiến trình, hắn có thể trích xuất bộ nhớ ở dạng không mã hóa.

### **`LC_LOAD_DYLINKER`**

Chứa **đường dẫn đến tệp thực thi trình liên kết động** , dùng để ánh xạ các thư viện dùng chung vào không gian địa chỉ của tiến trình. **Giá trị luôn được đặt thành `/usr/lib/dyld`**. Điều quan trọng cần lưu ý là trong macOS, việc ánh xạ dylib diễn ra ở **chế độ người dùng**, không phải ở chế độ nhân.

### **`LC_IDENT`**

Đã lỗi thời, nhưng khi được cấu hình để tạo bản kết xuất khi xảy ra panic, một bản kết xuất lõi Mach-O sẽ được tạo và phiên bản kernel được đặt trong lệnh `LC_IDENT`.

### **`LC_UUID`**

UUID ngẫu nhiên. Bản thân nó không hữu ích cho mục đích nào, nhưng XNU lưu vào bộ nhớ đệm cùng với phần thông tin còn lại của tiến trình. Có thể dùng nó trong báo cáo sự cố.

### **`LC_BUILD_VERSION`**

Các tệp nhị phân hiện đại thường có lệnh này để khai báo **nền tảng đích**, **phiên bản hệ điều hành tối thiểu**, **phiên bản SDK** và, tùy chọn, **phiên bản công cụ** được dùng để biên dịch lát cắt đó. Từ góc độ tấn công/phân tích ngược, thông tin này rất hữu ích để xác định cách một mẫu được tạo ra và nhanh chóng phát hiện các tệp nhị phân universal bất thường, trong đó một lát cắt được biên dịch bằng SDK hoặc mục tiêu triển khai khác. Các tệp nhị phân cũ hơn có thể vẫn dùng `LC_VERSION_MIN_*` thay thế.

```bash
vtool -show-build /bin/ls
otool -l /bin/ls | grep -A 8 LC_BUILD_VERSION
```

### **`LC_DYLD_ENVIRONMENT`**

Cho phép chỉ định các biến môi trường cho dyld trước khi tiến trình được thực thi. Điều này có thể rất nguy hiểm vì cho phép thực thi mã tùy ý bên trong tiến trình. Vì vậy, lệnh tải này chỉ được dùng trong bản dựng dyld có `#define SUPPORT_LC_DYLD_ENVIRONMENT` và còn giới hạn việc xử lý chỉ ở các biến có dạng `DYLD_..._PATH` để chỉ định đường dẫn tải.

### <span class="translation-source-anchor" id="lc_dyld_exports_trie-and-lc_dyld_chained_fixups"></span>**`LC_DYLD_EXPORTS_TRIE` và `LC_DYLD_CHAINED_FIXUPS`**

Các bộ công cụ gần đây thường lưu siêu dữ liệu export/bind/rebase trong những lệnh này thay vì chỉ dựa vào các opcode `LC_DYLD_INFO[_ONLY]` cũ hơn. Cả hai đều là mục `linkedit_data_command` trỏ đến bên trong **`__LINKEDIT`**:

- **`LC_DYLD_EXPORTS_TRIE`**: Cây trie gọn chứa các ký hiệu được ảnh xuất ra.
- **`LC_DYLD_CHAINED_FIXUPS`**: Các chuỗi fixup theo từng phân đoạn được dyld dùng để áp dụng rebase và bind. Trên Apple Silicon, đây cũng là nơi bạn sẽ gặp nhiều fixup con trỏ được xác thực hiện đại.

Siêu dữ liệu này rất hữu ích khi tái dựng các mục nhập/xuất, tìm hiểu vì sao một phụ thuộc được tải qua `@rpath` lại được phân giải theo cách đó, hoặc xác định lý do một lần hook/rebinding thất bại trên mục tiêu `arm64e` hiện đại. Bạn cũng có thể dùng `dyld_info` với **đường dẫn dylib chỉ có trong bộ nhớ đệm** , vốn không tồn tại dưới dạng tệp độc lập trên đĩa. Điều này rất hữu ích trên macOS hiện đại, nơi nhiều thư viện hệ thống chỉ nằm trong bộ nhớ đệm dùng chung.<sup>[[2]](#references)</sup>

```bash
dyld_info -arch arm64e -exports -fixup_chains -fixup_chain_details /bin/ls
```

### **`LC_FILESET_ENTRY`**

Lệnh tải hiện đại này chủ yếu có liên quan khi kiểm tra **các tập hợp kernel / fileset kiểu kernelcache**. Thay vì biểu thị một ảnh độc lập duy nhất, Mach-O bên ngoài đóng vai trò như một vùng chứa và mỗi `LC_FILESET_ENTRY` trỏ đến một Mach-O nhúng có **entry id** dạng đường dẫn riêng, địa chỉ VM và độ lệch tệp. Nếu bạn đang phân tích ngược các thành phần kernel của macOS/iOS hiện đại, lệnh này thường là cầu nối giữa vùng chứa cấp cao nhất và ảnh thực tế mà bạn muốn trích xuất hoặc tháo mã.

```bash
otool -l /System/Library/KernelCollections/BootKernelExtensions.kc | grep -A 6 LC_FILESET_ENTRY
```

Để tìm hiểu quy trình trích xuất thực tế, hãy xem [trang khác này về phần mở rộng kernel và kernelcache của macOS](../mac-os-architecture/macos-kernel-extensions.md).

### **`LC_LOAD_DYLIB`**

Lệnh tải này mô tả một phần phụ thuộc **động** **thư viện** , **chỉ thị** cho **trình tải** (dyld) **tải và liên kết thư viện đó**. Có một lệnh tải `LC_LOAD_DYLIB` **cho mỗi thư viện** mà tệp nhị phân Mach-O cần đến.

- Lệnh tải này là một cấu trúc kiểu **`dylib_command`** (chứa một struct dylib mô tả thư viện động phụ thuộc thực tế):

```objectivec
struct dylib_command {
        uint32_t        cmd;            /* LC_LOAD_{,WEAK_}DYLIB */
        uint32_t        cmdsize;        /* includes pathname string */
        struct dylib    dylib;          /* the library identification */
};

struct dylib {
    union lc_str  name;                 /* library's path name */
    uint32_t timestamp;                 /* library's build time stamp */
    uint32_t current_version;           /* library's current version number */
    uint32_t compatibility_version;     /* library's compatibility vers number*/
};
```

![LC DYLD ENVIRONMENT - LC LOAD DYLIB: uint32 t phiên bản tương thích; / số phiên bản tương thích của thư viện /](<../../../images/image (486).png>)

Bạn cũng có thể lấy thông tin này từ CLI bằng lệnh:

```bash
otool -L /bin/ls
/bin/ls:
	/usr/lib/libutil.dylib (compatibility version 1.0.0, current version 1.0.0)
	/usr/lib/libncurses.5.4.dylib (compatibility version 5.4.0, current version 5.4.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1319.0.0)
```

Một số thư viện có khả năng liên quan đến phần mềm độc hại là:

- **DiskArbitration**: Giám sát ổ USB
- **AVFoundation:** Thu âm thanh và video
- **CoreWLAN**: Quét Wi-Fi.

> [!TIP]
> Một tệp nhị phân Mach-O có thể chứa **một hoặc nhiều** **hàm khởi tạo**, các hàm này sẽ được **thực thi** **trước** địa chỉ được chỉ định trong **LC_MAIN**.\
> Các offset của mọi hàm khởi tạo được lưu trong phân đoạn **\_\_mod_init_func** thuộc phân đoạn **\_\_DATA_CONST** .

## <span class="translation-source-anchor" id="mach-o-data"></span>**Dữ liệu Mach-O**

Ở trung tâm tệp là vùng dữ liệu, gồm nhiều phân đoạn được xác định trong vùng lệnh tải. **Mỗi phân đoạn có thể chứa nhiều loại phần dữ liệu**, trong đó mỗi phần **chứa mã hoặc dữ liệu** dành riêng cho một loại.

> [!TIP]
> Về cơ bản, dữ liệu là phần chứa toàn bộ **thông tin** được các lệnh tải **LC_SEGMENTS_64** nạp

![https://www.oreilly.com/api/v2/epubs/9781785883378/files/graphics/B05055_02_38.jpg](<../../../images/image (507) (3).png>)

Phần này bao gồm:

- **Bảng hàm:** Chứa thông tin về các hàm của chương trình.
- **Bảng ký hiệu**: Chứa thông tin về các hàm bên ngoài được tệp nhị phân sử dụng
- Bảng này cũng có thể chứa tên các hàm nội bộ, biến và nhiều thông tin khác.

Để kiểm tra, bạn có thể dùng công cụ [**Mach-O View**](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1120).png" alt=""><figcaption></figcaption></figure>

Hoặc dùng CLI:

```bash
size -m /bin/ls
```

### <span class="translation-source-anchor" id="appended-data-and-reverse-parsed-overlays"></span>Dữ liệu nối thêm và các lớp phủ được phân tích ngược

Bộ nạp có thể lưu cấu hình trong dữ liệu nối thêm thay vì trong một phần Mach-O có tên. Sau đó, trình phân tích ngược xác định vị trí dựa trên một dấu đánh dấu ở cuối, đọc kích thước được lưu ngay trước dấu đó, rồi dùng giá trị này để tìm và giải mã khối dữ liệu đứng trước. Một bộ nạp đa kiến trúc từng được quan sát sử dụng bố cục này cho URL của trình tải xuống được mã hóa XOR:<sup>[[6]](#references)</sup>

```text
[XOR-encrypted URL][8-byte ciphertext length][SONOMAC1]
```

Khi phân tích ngược một tệp nhị phân chưa quen thuộc, hãy kiểm tra các byte xung quanh những dấu đánh dấu cuối có thể nhận diện được và lần theo mọi phép tính kích thước ngược trước khi cho rằng chuỗi hoặc cấu hình nhất thiết phải thuộc về một phần lệnh tải. Dấu đánh dấu và khóa XOR phụ thuộc vào từng mẫu; kỹ thuật có thể tái sử dụng là phần cuối tự mô tả.

## <span class="translation-source-anchor" id="objective-c-common-sections"></span>Các phần phổ biến của Objective-C

Trong phân đoạn `__TEXT` (r-x):

- `__objc_classname`: Tên lớp (chuỗi)
- `__objc_methname`: Tên phương thức (chuỗi)
- `__objc_methtype`: Kiểu phương thức (chuỗi)

Trong phân đoạn `__DATA` (rw-):

- `__objc_classlist`: Con trỏ đến tất cả các lớp Objective-C
- `__objc_nlclslist`: Con trỏ đến các lớp Objective-C không lười tải
- `__objc_catlist`: Con trỏ đến các danh mục
- `__objc_nlcatlist`: Con trỏ đến các danh mục không lười tải
- `__objc_protolist`: Danh sách giao thức
- `__objc_const`: Dữ liệu hằng
- `__objc_imageinfo`, `__objc_selrefs`, `objc__protorefs`...

Xem thêm: [Phân tích Mach-O theo phương pháp phản chiếu](../macos-proces-abuse/reflective-mach-o-loading.md#activating-objective-c-metadata).

## Swift

- `_swift_typeref`, `_swift3_capture`, `_swift3_assocty`, `_swift3_types, _swift3_proto`, `_swift3_fieldmd`, `_swift3_builtin`, `_swift3_reflstr`



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Các lát cắt Mach-O không đơn giản như bạn nghĩ](https://objective-see.org/blog/blog_0x80.html)
- [2] [Trang hướng dẫn man dyld_info(1)](https://keith.github.io/xcode-man-pages/dyld_info.1.html)
- [3] [Đọc các quyền của chính bạn](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/)
- [4] [carlospolop/machoreader.py (gist)](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4)
- [5] [Nguồn mở Apple - Mach-O `fat.h` và `loader.h`](https://github.com/apple-oss-distributions/xnu/tree/main/EXTERNAL_HEADERS/mach-o)
- [6] [Kaspersky Securelist - Phiên bản mới của mã độc đánh cắp dữ liệu MacSync nhắm đến những người đam mê tiền mã hóa và nhà phát triển](https://securelist.com/macsync-new-version/121383/)
- [7] [Nghệ thuật mã độc Mac, Tập 2 — Phân tích tệp nhị phân](https://taomm.org/vol2/pdfs/CH%202%20Parsing%20Binaries.pdf)
- [8] [Apple Developer — TN3126: Bên trong quy trình ký mã: Hàm băm](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes.md)
- [9] [Apple Developer — Cho phép và từ chối ứng dụng cùng tệp nhị phân](https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries.md)
{{#include ../../../banners/hacktricks-training.md}}
