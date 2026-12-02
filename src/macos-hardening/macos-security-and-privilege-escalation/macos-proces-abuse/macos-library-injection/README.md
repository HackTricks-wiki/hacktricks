# <span class="translation-source-anchor" id="macos-library-injection"></span>Tiêm thư viện macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Mã nguồn của **dyld được công khai** và có thể tìm thấy tại [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) và cũng có thể tải xuống dưới dạng tệp tar bằng một **URL như** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Quy trình Dyld**

Hãy xem cách Dyld nạp các thư viện vào bên trong tệp nhị phân tại:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Xem thêm: [Nạp Mach-O theo phương thức phản chiếu](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Cơ chế này tương tự [**LD_PRELOAD trên Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Nó cho phép chỉ định một thư viện tại một đường dẫn để tiến trình sắp chạy nạp vào (nếu biến môi trường này được bật)<sup>[[4]](#references)</sup>

Kỹ thuật này cũng có thể **được dùng như một kỹ thuật ASEP** vì mỗi ứng dụng được cài đặt đều có một plist tên là "Info.plist", cho phép **gán các biến môi trường** bằng một khóa tên là `LSEnvironmental`.

> [!TIP]
> Kể từ năm 2012, **Apple đã giảm đáng kể hiệu lực** của **`DYLD_INSERT_LIBRARIES`**. Một tiến trình được coi là **bị hạn chế** — khi đó `dyld` xóa mọi biến `DYLD_*` khỏi môi trường của tiến trình — nếu có bất kỳ điều kiện nào sau đây:
>
> - Tệp nhị phân là `setuid/setgid`
> - Mach-O có một phần **`__RESTRICT/__restrict`**
> - Tệp nhị phân được ký với hardened runtime và AMFI không cấp cho nó quyền đối với các biến "path/print", tức là nó thiếu [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Kiểm tra **entitlements** của một tệp nhị phân bằng: `codesign -dv --entitlements :- </path/to/bin>`
>
> Trong `dyld` hiện nay, việc này không còn chỉ do `dyld` quyết định: `ProcessConfig::Security::Security()` truy vấn **AMFI** qua `amfi_check_dyld_policy_self()` rồi gọi `pruneEnvVars()`. Đoạn mã chính xác được phân tích trong [Loại bỏ các biến môi trường `DYLD_*`](#prune-dyld_-env-variables) bên dưới.

### <span class="translation-source-anchor" id="library-validation"></span>Xác thực thư viện

Ngay cả khi tệp nhị phân cho phép biến môi trường **`DYLD_INSERT_LIBRARIES`**, nó vẫn sẽ không nạp thư viện tùy chỉnh nếu xác thực chữ ký của thư viện đó.

Để nạp một thư viện tùy chỉnh, tệp nhị phân cần có **một trong các entitlements sau**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

hoặc binary **không được** có **cờ hardened runtime** hay **cờ library validation**.

Bạn có thể kiểm tra một binary có bật **hardened runtime** hay không bằng `codesign --display --verbose <bin>`, kiểm tra cờ runtime trong **`CodeDirectory`**, như sau: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Bạn cũng có thể nạp một thư viện nếu thư viện đó **được ký bằng cùng chứng chỉ với binary**.

Xem ví dụ về cách (lạm) dụng điều này và kiểm tra các hạn chế tại:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Chiếm quyền nạp Dylib

> [!CAUTION]
> Hãy nhớ rằng **các hạn chế Library Validation đã nêu trước đó cũng áp dụng** khi thực hiện các cuộc tấn công chiếm quyền nạp Dylib.

Giống như trên Windows, trên macOS, bạn có thể **chiếm quyền nạp dylib** để khiến **ứng dụng thực thi mã tùy ý**. Điều này có thể không thực hiện được từ tài khoản người dùng thông thường, vì việc ghi vào bên trong một bundle `.app` để chiếm quyền nạp thư viện có thể yêu cầu quyền TCC.\
Tuy nhiên, cách các ứng dụng **macOS** **nạp** thư viện **bị hạn chế hơn** so với trên Windows. Các tác giả mã độc vẫn có thể dùng kỹ thuật này để **ẩn mình**, nhưng khả năng lạm dụng nó để leo thang đặc quyền thấp hơn nhiều.

Trước hết, **phổ biến hơn** là các binary **MacOS chỉ định đường dẫn đầy đủ** đến thư viện cần nạp. Thứ hai, **MacOS không bao giờ tìm kiếm** thư viện trong các thư mục thuộc **$PATH**.

Phần **chính** của **mã** liên quan đến chức năng này nằm trong **`ImageLoader::recursiveLoadLibraries`** tại `ImageLoader.cpp`.

Một binary Mach-O có thể dùng **4 lệnh header khác nhau** để nạp thư viện:

- Lệnh **`LC_LOAD_DYLIB`** là lệnh thông thường để nạp dylib.
- Lệnh **`LC_LOAD_WEAK_DYLIB`** hoạt động như lệnh trước đó, nhưng nếu không tìm thấy dylib, quá trình thực thi vẫn tiếp tục mà không báo lỗi.
- Lệnh **`LC_REEXPORT_DYLIB`** chuyển tiếp (hoặc tái xuất) các symbol từ một thư viện khác.
- Lệnh **`LC_LOAD_UPWARD_DYLIB`** được dùng khi hai thư viện phụ thuộc lẫn nhau (đây được gọi là một _phụ thuộc ngược_).

Tuy nhiên, có **2 kiểu chiếm quyền nạp dylib**:

- **Thiếu thư viện liên kết yếu**: Điều này có nghĩa là ứng dụng sẽ cố tải một thư viện không tồn tại được cấu hình bằng **LC_LOAD_WEAK_DYLIB**. Khi đó, **nếu kẻ tấn công đặt một dylib vào vị trí được mong đợi, dylib đó sẽ được tải**.
  - Việc liên kết là "yếu" có nghĩa là ứng dụng vẫn tiếp tục chạy ngay cả khi không tìm thấy thư viện.
  - **Phần mã liên quan** nằm trong hàm `ImageLoaderMachO::doGetDependentLibraries` của `ImageLoaderMachO.cpp`; tại đó, `lib->required` chỉ là `false` khi `LC_LOAD_WEAK_DYLIB` là true.
  - **Tìm các thư viện liên kết yếu** trong các tệp nhị phân bằng cách sau (phần sau có ví dụ về cách tạo thư viện để hijacking):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Được cấu hình với @rpath**: Các tệp nhị phân Mach-O có thể có các lệnh **`LC_RPATH`** và **`LC_LOAD_DYLIB`**. Dựa trên **giá trị** của các lệnh đó, **thư viện** sẽ được **nạp** từ **những thư mục khác nhau**.
  - **`LC_RPATH`** chứa đường dẫn đến một số thư mục mà tệp nhị phân dùng để nạp thư viện.
  - **`LC_LOAD_DYLIB`** chứa đường dẫn đến những thư viện cụ thể cần nạp. Các đường dẫn này có thể chứa **`@rpath`**, và thành phần đó sẽ được **thay thế** bằng các giá trị trong **`LC_RPATH`**. Nếu **`LC_RPATH`** có nhiều đường dẫn, tất cả sẽ được dùng để tìm thư viện cần nạp. Ví dụ:
    - Nếu **`LC_LOAD_DYLIB`** chứa `@rpath/library.dylib` và **`LC_RPATH`** chứa `/application/app.app/Contents/Framework/v1/` và `/application/app.app/Contents/Framework/v2/`, cả hai thư mục sẽ được dùng để nạp `library.dylib`. Nếu thư viện không tồn tại trong `[...]/v1/` và kẻ tấn công có thể đặt nó ở đó, kẻ tấn công có thể chiếm quyền điều khiển việc nạp thư viện trong `[...]/v2/`, vì thứ tự các đường dẫn trong **`LC_LOAD_DYLIB`** được tuân theo.
  - **Tìm các đường dẫn rpath và thư viện** trong các tệp nhị phân bằng: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: Là **đường dẫn** đến thư mục chứa **tệp thực thi chính**.
>
> **`@loader_path`**: Là **đường dẫn** đến **thư mục** chứa **tệp nhị phân Mach-O** có lệnh nạp.
>
> - Khi được dùng trong một tệp thực thi, **`@loader_path`** về cơ bản **giống** **`@executable_path`**.
> - Khi được dùng trong một **dylib**, **`@loader_path`** cung cấp **đường dẫn** đến **dylib** đó.

Cách **leo thang đặc quyền** bằng cách lạm dụng chức năng này chỉ khả thi trong trường hợp hiếm gặp: một **ứng dụng** được thực thi **bởi** **root** đang **tìm kiếm** một **thư viện trong một thư mục mà kẻ tấn công có quyền ghi.**

> [!TIP]
> Một **công cụ quét** hữu ích để tìm **các thư viện bị thiếu** trong ứng dụng là [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) hoặc một [**phiên bản CLI**](https://github.com/pandazheng/DylibHijack).\
> Có thể tìm thấy một **báo cáo với các chi tiết kỹ thuật** về kỹ thuật này [**tại đây**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Ví dụ**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Chiếm quyền điều khiển Dlopen

> [!CAUTION]
> Hãy nhớ rằng **các hạn chế Library Validation đã nêu trước đó cũng được áp dụng** khi thực hiện các cuộc tấn công chiếm quyền điều khiển Dlopen.

Từ **`man dlopen`**:

- Khi đường dẫn **không chứa dấu gạch chéo** (tức là chỉ có tên tệp, không có phần thư mục), **dlopen() sẽ tìm kiếm**. Nếu **`$DYLD_LIBRARY_PATH`** được thiết lập khi khởi chạy, dyld trước tiên sẽ **tìm trong thư mục đó**. Tiếp theo, nếu tệp mach-o gọi hàm hoặc tệp thực thi chính chỉ định một **`LC_RPATH`**, dyld sẽ **tìm trong các thư mục đó**. Sau đó, nếu tiến trình **không bị hạn chế**, dyld sẽ tìm trong **thư mục làm việc hiện tại**. Cuối cùng, đối với các tệp nhị phân cũ, dyld sẽ thử một số phương án dự phòng. Nếu **`$DYLD_FALLBACK_LIBRARY_PATH`** được thiết lập khi khởi chạy, dyld sẽ tìm trong **các thư mục đó**; nếu không, dyld sẽ tìm trong **`/usr/local/lib/`** (nếu tiến trình không bị hạn chế), rồi trong **`/usr/lib/`** (thông tin này được lấy từ **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(nếu không bị hạn chế)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (nếu không bị hạn chế)
  6. `/usr/lib/`

> [!CAUTION]
> Nếu tên không có dấu gạch chéo, có 2 cách để thực hiện hijacking:
>
> - Nếu có bất kỳ **`LC_RPATH`** nào **có thể ghi** (nhưng chữ ký sẽ được kiểm tra, nên để thực hiện cách này, tệp nhị phân cũng phải không bị hạn chế)
> - Nếu tệp nhị phân **không bị hạn chế**, có thể tải thứ gì đó từ CWD (hoặc lợi dụng một trong các biến môi trường đã đề cập)

- Khi đường dẫn **trông giống đường dẫn framework** (ví dụ: `/stuff/foo.framework/foo`), nếu **`$DYLD_FRAMEWORK_PATH`** được thiết lập khi khởi chạy, dyld trước tiên sẽ tìm trong thư mục đó theo **đường dẫn framework rút gọn** (ví dụ: `foo.framework/foo`). Tiếp theo, dyld sẽ thử **đường dẫn được cung cấp ở dạng nguyên gốc** (dùng thư mục làm việc hiện tại cho các đường dẫn tương đối). Cuối cùng, đối với các tệp nhị phân cũ, dyld sẽ thử một số phương án dự phòng. Nếu **`$DYLD_FALLBACK_FRAMEWORK_PATH`** được thiết lập khi khởi chạy, dyld sẽ tìm trong các thư mục đó. Nếu không, dyld sẽ tìm trong **`/Library/Frameworks`** (trên macOS, nếu tiến trình không bị hạn chế), rồi trong **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. đường dẫn được cung cấp (dùng thư mục làm việc hiện tại cho các đường dẫn tương đối nếu không bị hạn chế)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (nếu không bị hạn chế)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Nếu đó là đường dẫn framework, cách hijack sẽ là:
>
> - Nếu tiến trình **không bị hạn chế**, lợi dụng **đường dẫn tương đối tính từ CWD** hoặc các biến môi trường đã đề cập (dù tài liệu không nói rõ, các biến môi trường DYLD\_\* sẽ bị loại bỏ nếu tiến trình bị hạn chế)

- Khi đường dẫn **chứa dấu gạch chéo nhưng không phải đường dẫn framework** (tức là đường dẫn đầy đủ hoặc đường dẫn một phần tới một dylib), dlopen() trước tiên tìm trong **`$DYLD_LIBRARY_PATH`** (nếu được thiết lập, với phần tên cuối lấy từ đường dẫn). Tiếp theo, dyld **thử đường dẫn được cung cấp** (dùng thư mục làm việc hiện tại cho đường dẫn tương đối, nhưng chỉ đối với tiến trình không bị hạn chế). Cuối cùng, đối với các binary cũ hơn, dyld sẽ thử các đường dẫn dự phòng. Nếu **`$DYLD_FALLBACK_LIBRARY_PATH`** đã được thiết lập khi khởi chạy, dyld sẽ tìm trong các thư mục đó; nếu không, dyld sẽ tìm trong **`/usr/local/lib/`** (nếu tiến trình không bị hạn chế), rồi trong **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. đường dẫn được cung cấp (dùng thư mục làm việc hiện tại cho đường dẫn tương đối nếu tiến trình không bị hạn chế)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (nếu tiến trình không bị hạn chế)
  5. `/usr/lib/`

> [!CAUTION]
> Nếu tên có dấu gạch chéo và không phải là framework, cách chiếm quyền tải thư viện sẽ là:
>
> - Nếu binary **không bị hạn chế**, có thể tải một thứ gì đó từ CWD hoặc `/usr/local/lib` (hoặc lợi dụng một trong các biến môi trường đã nêu)

> [!TIP]
> Lưu ý: **Không có** tệp cấu hình nào để **kiểm soát việc tìm kiếm của dlopen**.
>
> Lưu ý: Nếu tệp thực thi chính là một **binary set\[ug]id hoặc được ký mã với entitlements**, thì **mọi biến môi trường đều bị bỏ qua** và chỉ có thể dùng đường dẫn đầy đủ ([xem các hạn chế của DYLD_INSERT_LIBRARIES](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions) để biết thêm chi tiết)
>
> Lưu ý: Các nền tảng Apple dùng tệp "universal" để kết hợp thư viện 32-bit và 64-bit. Điều này có nghĩa là **không có đường dẫn tìm kiếm riêng cho 32-bit và 64-bit**.
>
> Lưu ý: Trên các nền tảng Apple, hầu hết dylib của OS được **gộp vào dyld cache** và không tồn tại trên đĩa. Vì vậy, gọi **`stat()`** để kiểm tra trước xem một dylib của OS có tồn tại hay không **sẽ không hiệu quả**. Tuy nhiên, **`dlopen_preflight()`** dùng các bước giống **`dlopen()`** để tìm một tệp mach-o tương thích.

**Kiểm tra đường dẫn**

Hãy kiểm tra tất cả các tùy chọn bằng đoạn mã sau:

```c
// gcc dlopentest.c -o dlopentest -Wl,-rpath,/tmp/test
#include <dlfcn.h>
#include <stdio.h>

int main(void)
{
    void* handle;

    fprintf("--- No slash ---\n");
    handle = dlopen("just_name_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative framework ---\n");
    handle = dlopen("a/framework/rel_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs framework ---\n");
    handle = dlopen("/a/abs/framework/abs_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative Path ---\n");
    handle = dlopen("a/folder/rel_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs Path ---\n");
    handle = dlopen("/a/abs/folder/abs_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    return 0;
}
```

Nếu biên dịch và thực thi nó, bạn có thể thấy **những vị trí đã tìm kiếm từng thư viện nhưng không thành công**. Ngoài ra, bạn có thể **lọc các bản ghi FS**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Chiếm quyền đường dẫn tương đối

Nếu một **binary/ứng dụng có đặc quyền** (chẳng hạn như binary SUID hoặc một binary có entitlement mạnh) **đang tải thư viện bằng đường dẫn tương đối** (ví dụ, sử dụng `@executable_path` hoặc `@loader_path`) và **đã tắt Library Validation**, kẻ tấn công có thể di chuyển binary đến một vị trí cho phép họ **sửa đổi thư viện được tải qua đường dẫn tương đối**, rồi lợi dụng điều đó để chèn mã vào tiến trình.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Loại bỏ các biến môi trường `DYLD_*`

Các bản phát hành `dyld` cũ hơn (`dyld2.cpp`) đưa ra quyết định này ngay trong tiến trình bằng `issetugid()`, `hasRestrictedSegment()` và `csops(CS_OPS_STATUS)`. Trong **`dyld` hiện tại, quyết định được giao cho AMFI**, và mã nằm trong `ProcessConfig::Security::Security()` thuộc `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

```cpp
    const uint64_t amfiFlags = getAMFI(process, syscall);
    this->allowAtPaths              = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
    this->allowEnvVarsPrint         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PRINT_VARS);
    this->allowEnvVarsPath          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PATH_VARS);
    this->allowEnvVarsSharedCache   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_CUSTOM_SHARED_CACHE);
    this->allowClassicFallbackPaths = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FALLBACK_PATHS);
    this->allowInsertFailures       = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION);
    this->allowInterposing          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING);
    this->allowEmbeddedVars         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_EMBEDDED_VARS);
    this->allowDevelopmentVars      = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_DEVELOPMENT_VARS);
    this->allowLibSystemOverrides   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBSYSTEM_OVERRIDE);
    ...
    // env vars are only pruned on macOS
    switch ( process.platform.value() ) {
        case PLATFORM_MACOS:
        case PLATFORM_IOSMAC:
        case PLATFORM_DRIVERKIT:
            break;
        default:
            return;
    }

    // env vars are only pruned when process is restricted
    if ( this->allowEnvVarsPrint || this->allowEnvVarsPath || this->allowEnvVarsSharedCache )
        return;

    this->pruneEnvVars(process);
```

Có hai điểm đáng chú ý từ nội dung này:

- Việc loại bỏ chỉ xảy ra trên **macOS / Mac Catalyst / DriverKit** — và chỉ khi AMFI không cấp **bất kỳ quyền nào** trong số `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- Truy vấn AMFI sử dụng các thuộc tính của chính tệp thực thi:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

trong đó `isRestricted()` chính là phép kiểm tra phân đoạn `__RESTRICT` (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` sau đó loại bỏ **mọi** biến có tên bắt đầu bằng `DYLD_` và đẩy các tham số `apple[]` xuống dưới, nên các tiến trình con của một tiến trình bị hạn chế cũng không kế thừa những biến đó:

```cpp
    // For security, setuid programs ignore DYLD_* environment variables.
    // Additionally, the DYLD_* environment variables are removed
    // from the environment, so that any child processes doesn't see them.
    for ( const char* const* s = proc.envp; *s != NULL; s++ ) {
        if ( strncmp(*s, "DYLD_", 5) != 0 ) {
            *d++ = *s;
        }
        ...
```

> [!TIP]
> Hệ quả thực tế: **`DYLD_*` bị loại bỏ khi tiến trình bị hạn chế** — do setuid/setgid, một section `__RESTRICT/__restrict`, hoặc các binary dùng hardened runtime/có entitlement mà AMFI từ chối cấp các cờ path/print. Nếu tiến trình chỉ có **library validation** (`CS_REQUIRE_LV`), các biến vẫn tồn tại, nhưng dylib được chèn vào phải được ký bằng **cùng Team ID** (hoặc bởi Apple), vì vậy bạn cần một trong các entitlement vô hiệu hóa library validation để thực sự đưa được mã vào.

Vì quyết định hiện do AMFI đưa ra, cách nhanh nhất để biết một binary cụ thể sẽ được cấp những gì là xem AMFI dựa vào đâu — các entitlement và cờ ký mã — thay vì xem chính `dyld`:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Kiểm tra các hạn chế

### SUID & SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Mục `__RESTRICT` với đoạn `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Runtime được tăng cường

Tạo một chứng chỉ mới trong Keychain và dùng chứng chỉ đó để ký tệp nhị phân:

```bash
# Apply runtime protection
codesign -s <cert-name> --option=runtime ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello #Library won't be injected

# Apply library validation
codesign -f -s <cert-name> --option=library ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed #Will throw an error because signature of binary and library aren't signed by same cert (signs must be from a valid Apple-signed developer certificate)

# Sign it
## If the signature is from an unverified developer the injection will still work
## If it's from a verified developer, it won't
codesign -f -s <cert-name> inject.dylib
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed

# Apply CS_RESTRICT protection
codesign -f -s <cert-name> --option=restrict hello-signed
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed # Won't work
```

> [!CAUTION]
> Lưu ý rằng ngay cả khi các tệp nhị phân được ký với các cờ **`0x0(none)`**, chúng vẫn có thể nhận cờ **`CS_RESTRICT`** một cách động khi được thực thi, và do đó kỹ thuật này sẽ không hiệu quả với chúng.
>
> Bạn có thể kiểm tra xem một proc có cờ này hay không bằng (lấy [**csops tại đây**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> rồi kiểm tra xem cờ 0x800 có được bật hay không.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (kiểm tra `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (khởi động tiến trình và chèn thư viện)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
