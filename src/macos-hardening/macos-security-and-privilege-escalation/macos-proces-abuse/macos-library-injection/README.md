# <span class="translation-source-anchor" id="macos-library-injection"></span>Chèn thư viện vào macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Mã nguồn của **dyld là mã nguồn mở** và có thể tìm thấy tại [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/); bạn cũng có thể tải xuống dưới dạng tar bằng một **URL chẳng hạn như** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Tiến trình Dyld**

Hãy xem cách Dyld tải thư viện bên trong các tệp nhị phân tại:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Xem thêm: [Phân tích Mach-O theo phương pháp phản chiếu](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Cơ chế này tương tự như [**LD_PRELOAD trên Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Nó cho phép chỉ định một tiến trình sắp chạy để tải một thư viện cụ thể từ một đường dẫn (nếu biến môi trường được bật)<sup>[[4]](#references)</sup>

Kỹ thuật này cũng có thể được **dùng như một kỹ thuật ASEP** , vì mọi ứng dụng đã cài đặt đều có một plist tên là "Info.plist", cho phép **gán các biến môi trường** bằng khóa có tên `LSEnvironmental`.

> [!TIP]
> Kể từ năm 2012, **Apple đã giảm đáng kể quyền hạn** của **`DYLD_INSERT_LIBRARIES`**. Một tiến trình được xem là **bị hạn chế** — và khi đó `dyld` xóa mọi biến `DYLD_*` khỏi môi trường của tiến trình — nếu có bất kỳ điều kiện nào sau đây:
>
> - Tệp nhị phân có thuộc tính `setuid/setgid`
> - Mach-O có phần **`__RESTRICT/__restrict`**
> - Tệp nhị phân được ký bằng hardened runtime và AMFI không cấp cho nó quyền "path/print variables", tức là nó thiếu [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Kiểm tra **entitlements** của tệp nhị phân bằng lệnh: `codesign -dv --entitlements :- </path/to/bin>`
>
> Trong `dyld` hiện tại, việc này không còn do riêng `dyld` quyết định: `ProcessConfig::Security::Security()` hỏi **AMFI** thông qua `amfi_check_dyld_policy_self()`, rồi gọi `pruneEnvVars()`. Mã nguồn chính xác được phân tích từng bước trong mục [Loại bỏ các biến môi trường `DYLD_*`](#prune-dyld_-env-variables) bên dưới.

### <span class="translation-source-anchor" id="library-validation"></span>Xác thực thư viện

Ngay cả khi tệp nhị phân cho phép biến môi trường **`DYLD_INSERT_LIBRARIES`** , nó sẽ không tải thư viện tùy chỉnh nếu xác thực chữ ký của thư viện đó.

Để tải một thư viện tùy chỉnh, tệp nhị phân cần có **một trong các quyền sau**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

hoặc tệp nhị phân **không được** có **cờ hardened runtime** hoặc **cờ xác thực thư viện**.

Bạn có thể kiểm tra xem tệp nhị phân có **hardened runtime** hay không bằng `codesign --display --verbose <bin>`, kiểm tra cờ runtime trong **`CodeDirectory`** , chẳng hạn như: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Bạn cũng có thể tải thư viện nếu nó được **ký bằng cùng chứng chỉ với tệp nhị phân**.

Xem ví dụ về cách (lạm dụng) cơ chế này và kiểm tra các hạn chế tại:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Chiếm quyền Dylib

> [!CAUTION]
> Hãy nhớ rằng **các hạn chế về Xác thực thư viện trước đây cũng áp dụng** khi thực hiện các cuộc tấn công chiếm quyền Dylib.

Tương tự như trên Windows, trên macOS, bạn có thể **chiếm quyền dylib** để khiến **các ứng dụng thực thi mã tùy ý**. Việc này có thể không thực hiện được từ tài khoản người dùng thông thường, vì ghi vào bên trong gói `.app` để chiếm quyền thư viện có thể cần quyền TCC.\
Tuy nhiên, cách các ứng dụng **macOS** **tải** thư viện **bị hạn chế hơn** so với trên Windows. Nhà phát triển phần mềm độc hại vẫn có thể sử dụng kỹ thuật này để **ẩn mình**, nhưng khó có khả năng lạm dụng nó để leo thang đặc quyền.

Trước hết, việc **tìm thấy** **các tệp nhị phân MacOS chỉ rõ đường dẫn đầy đủ** đến các thư viện cần tải phổ biến hơn. Thứ hai, **MacOS không bao giờ tìm kiếm** thư viện trong các thư mục thuộc **$PATH** .

Phần **chính** của **mã** liên quan đến chức năng này nằm trong **`ImageLoader::recursiveLoadLibraries`** ở `ImageLoader.cpp`.

Có **4 lệnh Header khác nhau** mà tệp nhị phân macho có thể sử dụng để tải thư viện:

- Lệnh **`LC_LOAD_DYLIB`** là lệnh thông dụng để tải một dylib.
- Lệnh **`LC_LOAD_WEAK_DYLIB`** hoạt động giống lệnh trước, nhưng nếu không tìm thấy dylib thì quá trình thực thi vẫn tiếp tục mà không báo lỗi.
- Lệnh **`LC_REEXPORT_DYLIB`** làm nhiệm vụ chuyển tiếp (hoặc tái xuất) các ký hiệu từ một thư viện khác.
- Lệnh **`LC_LOAD_UPWARD_DYLIB`** được dùng khi hai thư viện phụ thuộc lẫn nhau (đây được gọi là _phụ thuộc hướng lên_).

Tuy nhiên, có **2 kiểu chiếm quyền dylib**:

- **Thư viện liên kết yếu bị thiếu**: Điều này có nghĩa là ứng dụng sẽ cố tải một thư viện không tồn tại, được cấu hình bằng **LC_LOAD_WEAK_DYLIB**. Sau đó, **nếu kẻ tấn công đặt một dylib vào vị trí dự kiến, thư viện đó sẽ được tải**.
  - Việc liên kết là "yếu" có nghĩa là ứng dụng vẫn tiếp tục chạy ngay cả khi không tìm thấy thư viện.
  - **Mã liên quan** nằm trong hàm `ImageLoaderMachO::doGetDependentLibraries` của `ImageLoaderMachO.cpp`, trong đó `lib->required` chỉ là `false` khi `LC_LOAD_WEAK_DYLIB` là true.
  - **Tìm các thư viện liên kết yếu** trong tệp nhị phân bằng (phía sau có ví dụ về cách tạo thư viện chiếm quyền):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Được cấu hình bằng @rpath**: Tệp nhị phân Mach-O có thể chứa các lệnh **`LC_RPATH`** và **`LC_LOAD_DYLIB`**. Dựa trên **giá trị** của các lệnh này, **thư viện** sẽ được **tải** từ **các thư mục khác nhau**.
  - **`LC_RPATH`** chứa đường dẫn đến một số thư mục mà tệp nhị phân dùng để tải thư viện.
  - **`LC_LOAD_DYLIB`** chứa đường dẫn đến các thư viện cụ thể cần tải. Các đường dẫn này có thể chứa **`@rpath`**, giá trị này sẽ được **thay thế** bằng các giá trị trong **`LC_RPATH`**. Nếu có nhiều đường dẫn trong **`LC_RPATH`** , tất cả đều sẽ được dùng để tìm thư viện cần tải. Ví dụ:
    - Nếu **`LC_LOAD_DYLIB`** chứa `@rpath/library.dylib` và **`LC_RPATH`** chứa `/application/app.app/Contents/Framework/v1/` và `/application/app.app/Contents/Framework/v2/`. Cả hai thư mục đều sẽ được dùng để tải `library.dylib`. Nếu thư viện không tồn tại trong `[...]/v1/` và kẻ tấn công có thể đặt nó vào đó để chiếm quyền tải thư viện trong `[...]/v2/`, vì thứ tự các đường dẫn trong **`LC_LOAD_DYLIB`** sẽ được tuân theo.
  - **Tìm các đường dẫn rpath và thư viện** trong tệp nhị phân bằng: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: Là **đường dẫn** đến thư mục chứa **tệp thực thi chính**.
>
> **`@loader_path`**: Là **đường dẫn** đến **thư mục** chứa **tệp nhị phân Mach-O** có lệnh tải.
>
> - Khi được dùng trong tệp thực thi, **`@loader_path`** thực chất **giống** với **`@executable_path`**.
> - Khi được dùng trong một **dylib**, **`@loader_path`** cung cấp **đường dẫn** đến **dylib**.

Cách **leo thang đặc quyền** bằng cách lạm dụng chức năng này chỉ có thể xảy ra trong trường hợp hiếm hoi là một **ứng dụng** đang được thực thi **bởi** **root** đang **tìm kiếm** một **thư viện trong một thư mục mà kẻ tấn công có quyền ghi.**

> [!TIP]
> Một **công cụ quét** hữu ích để tìm **các thư viện bị thiếu** trong ứng dụng là [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) hoặc [**phiên bản CLI**](https://github.com/pandazheng/DylibHijack).\
> Có thể tìm thấy **báo cáo với các chi tiết kỹ thuật** về kỹ thuật này [**tại đây**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Ví dụ**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>Tệp thực thi được liên kết tượng trưng và App Translocation

Khi lần đầu khởi chạy từ ảnh đĩa hoặc tệp ZIP đã tải xuống, [App Translocation](../../macos-security-protections/macos-gatekeeper.md) thường chạy ứng dụng từ một vị trí chỉ đọc được chọn ngẫu nhiên. Do đó, các tệp bên ngoài được tham chiếu theo đường dẫn tương đối so với gói ứng dụng ban đầu sẽ không khả dụng.<sup>[[6]](#references)</sup> Trong một bản minh họa trên macOS 26, mở **liên kết tượng trưng đến tệp thực thi của ứng dụng** thay vì tệp `.app` đã khởi chạy ứng dụng từ đường dẫn ban đầu trên ảnh đĩa. Điều này giúp vị trí dylib bên ngoài theo đường dẫn tương đối vẫn có thể truy cập, cho phép thực hiện một vụ chiếm quyền hợp lệ trong trường hợp khác.<sup>[[5]](#references)</sup>

Để thử biến thể này, trước tiên hãy xác định một ứng dụng đáng tin cậy có tra cứu dylib bên ngoài theo đường dẫn tương đối và kiểm tra các điều kiện [library-validation](#library-validation). Giữ nguyên ứng dụng đã ký. Đặt dylib cần thử tại đường dẫn đứng trước mà trình tải sẽ tìm kiếm, sau đó tạo liên kết tượng trưng tương đối đến tệp thực thi trong `Contents/MacOS` của ứng dụng trước khi đóng gói vùng chứa thử nghiệm. Sau khi tải xuống và gắn vùng chứa, hãy mở liên kết tượng trưng đó trong Finder rồi kiểm tra đường dẫn tiến trình và các ảnh đã tải; đường dẫn nằm dưới `AppTranslocation` nghĩa là thủ thuật vượt qua không thành công. Dùng [ví dụ về cách tạo hijacker](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example) để khớp phiên bản thư viện và các hàm được export.<sup>[[5]](#references)</sup>

```bash
STAGE=/path/to/staging-directory
BIN="$STAGE/Trusted.app/Contents/MacOS/Trusted"
otool -l "$BIN" | grep -A3 -E 'LC_RPATH|LC_LOAD_(WEAK_)?DYLIB'
codesign -dv --verbose=4 "$BIN" 2>&1 | grep -E 'flags=|TeamIdentifier='
codesign -d --entitlements :- "$BIN" 2>/dev/null | grep 'disable-library-validation'
ln -s 'Trusted.app/Contents/MacOS/Trusted' "$STAGE/Launch Trusted"
# After packaging/download, open the symlink in Finder and inspect its PID:
ps -p <pid> -o command=
lsof -p <pid> | grep '\.dylib'
```

Điều này chỉ xử lý vấn đề chuyển vị. Gatekeeper, công chứng và xác thực thư viện vẫn có thể từ chối ứng dụng hoặc dylib; việc không thấy `AppTranslocation` trong `ps` không chứng minh rằng hijacker đã được tải.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Chiếm quyền Dlopen

> [!CAUTION]
> Hãy nhớ rằng **các hạn chế Library Validation đã nêu trước đó cũng áp dụng** khi thực hiện các cuộc tấn công chiếm quyền Dlopen.

Từ **`man dlopen`**:

- Khi đường dẫn **không chứa dấu gạch chéo** (tức là chỉ có tên tệp), **dlopen() sẽ tìm kiếm**. Nếu **`$DYLD_LIBRARY_PATH`** được thiết lập khi khởi chạy, dyld trước tiên sẽ **tìm trong thư mục đó**. Tiếp theo, nếu tệp mach-o gọi hàm hoặc tệp thực thi chính chỉ định một **`LC_RPATH`**, dyld sẽ **tìm trong các** thư mục đó. Tiếp theo, nếu tiến trình **không bị giới hạn**, dyld sẽ tìm kiếm trong **thư mục làm việc hiện tại**. Cuối cùng, với các tệp nhị phân cũ, dyld sẽ thử một số đường dẫn dự phòng. Nếu **`$DYLD_FALLBACK_LIBRARY_PATH`** được thiết lập khi khởi chạy, dyld sẽ tìm trong **các thư mục đó**; nếu không, dyld sẽ tìm trong **`/usr/local/lib/`** (nếu tiến trình không bị giới hạn), rồi trong **`/usr/lib/`** (thông tin này lấy từ **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(nếu không bị giới hạn)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (nếu không bị giới hạn)
  6. `/usr/lib/`

> [!CAUTION]
> Nếu tên không có dấu gạch chéo, có 2 cách để chiếm quyền:
>
> - Nếu bất kỳ **`LC_RPATH`** nào **có quyền ghi** (nhưng chữ ký sẽ được kiểm tra, nên trong trường hợp này tệp nhị phân cũng phải không bị giới hạn)
> - Nếu tệp nhị phân **không bị giới hạn** , thì có thể tải thứ gì đó từ CWD (hoặc lạm dụng một trong các biến môi trường đã nêu)

- Khi đường dẫn **trông giống đường dẫn framework** (ví dụ: `/stuff/foo.framework/foo`), nếu **`$DYLD_FRAMEWORK_PATH`** được thiết lập khi khởi chạy, dyld trước tiên sẽ tìm trong thư mục đó theo **đường dẫn một phần của framework** (ví dụ: `foo.framework/foo`). Tiếp theo, dyld sẽ thử **đường dẫn được cung cấp nguyên trạng** (dùng thư mục làm việc hiện tại cho các đường dẫn tương đối). Cuối cùng, với các tệp nhị phân cũ, dyld sẽ thử một số đường dẫn dự phòng. Nếu **`$DYLD_FALLBACK_FRAMEWORK_PATH`** được thiết lập khi khởi chạy, dyld sẽ tìm trong các thư mục đó. Nếu không, nó sẽ tìm trong **`/Library/Frameworks`** (trên macOS nếu tiến trình không bị giới hạn), rồi đến **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. đường dẫn được cung cấp (dùng thư mục làm việc hiện tại cho các đường dẫn tương đối nếu không bị giới hạn)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (nếu không bị giới hạn)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Nếu là đường dẫn framework, cách chiếm quyền sẽ là:
>
> - Nếu tiến trình **không bị giới hạn**, lạm dụng **đường dẫn tương đối từ CWD** và các biến môi trường đã nêu (dù tài liệu không nói rõ, nếu tiến trình bị giới hạn thì các biến môi trường DYLD\_\* sẽ bị loại bỏ)

- Khi đường dẫn **có dấu gạch chéo nhưng không phải đường dẫn framework** (tức là đường dẫn đầy đủ hoặc đường dẫn một phần đến dylib), dlopen() trước tiên sẽ tìm (nếu được thiết lập) trong **`$DYLD_LIBRARY_PATH`** (với phần tên tệp lấy từ đường dẫn). Tiếp theo, dyld **thử đường dẫn được cung cấp** (dùng thư mục làm việc hiện tại cho các đường dẫn tương đối, nhưng chỉ với tiến trình không bị giới hạn). Cuối cùng, với các tệp nhị phân cũ, dyld sẽ thử các đường dẫn dự phòng. Nếu **`$DYLD_FALLBACK_LIBRARY_PATH`** được thiết lập khi khởi chạy, dyld sẽ tìm trong các thư mục đó; nếu không, dyld sẽ tìm trong **`/usr/local/lib/`** (nếu tiến trình không bị giới hạn), rồi đến **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. đường dẫn được cung cấp (dùng thư mục làm việc hiện tại cho các đường dẫn tương đối nếu không bị giới hạn)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (nếu không bị hạn chế)
  5. `/usr/lib/`

> [!CAUTION]
> Nếu tên có dấu gạch chéo và không phải framework, cách chiếm quyền sẽ là:
>
> - Nếu tệp nhị phân **không bị hạn chế** thì có thể tải thứ gì đó từ CWD hoặc `/usr/local/lib` (hoặc lạm dụng một trong các biến môi trường đã nêu)

> [!TIP]
> Lưu ý: **Không có** tệp cấu hình nào để **kiểm soát việc tìm kiếm của dlopen**.
>
> Lưu ý: Tệp thực thi setuid/setgid hoặc quy trình khác mà AMFI xem là bị hạn chế sẽ bị **loại bỏ các biến `DYLD_*`**, chứ không phải tất cả biến môi trường. Chỉ riêng entitlement không đồng nghĩa với hạn chế này; hãy kiểm tra riêng [việc AMFI loại bỏ biến](#prune-dyld_-env-variables) và [kiểm định thư viện](#library-validation).<sup>[[1]](#references)</sup>
>
> Lưu ý: Các nền tảng Apple dùng tệp “universal” để kết hợp thư viện 32-bit và 64-bit. Điều này có nghĩa là **không có đường dẫn tìm kiếm 32-bit và 64-bit riêng biệt**.
>
> Lưu ý: Trên các nền tảng Apple, hầu hết dylib của hệ điều hành được **gộp vào bộ nhớ đệm dyld** và không tồn tại trên đĩa. Do đó, gọi **`stat()`** để kiểm tra trước xem dylib của hệ điều hành có tồn tại hay không **sẽ không hiệu quả**. Tuy nhiên, **`dlopen_preflight()`** dùng cùng các bước với **`dlopen()`** để tìm tệp mach-o tương thích.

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

Nếu biên dịch và chạy đoạn mã này, bạn có thể thấy **từng thư viện đã được tìm kiếm ở đâu nhưng không thành công**. Ngoài ra, bạn có thể **lọc nhật ký FS**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Chiếm quyền qua đường dẫn tương đối

Nếu một **ứng dụng/tệp nhị phân có đặc quyền** (chẳng hạn như SUID hoặc tệp nhị phân có entitlement mạnh) đang **tải thư viện bằng đường dẫn tương đối** (ví dụ dùng `@executable_path` hoặc `@loader_path`) và đã **tắt Library Validation**, thì có thể chuyển tệp nhị phân đến một vị trí mà kẻ tấn công có thể **sửa đổi thư viện được tải bằng đường dẫn tương đối**, rồi lợi dụng việc đó để chèn mã vào quy trình.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Loại bỏ các biến môi trường `DYLD_*`

Các bản phát hành `dyld` cũ hơn (`dyld2.cpp`) xác định điều này ngay trong quy trình bằng `issetugid()`, `hasRestrictedSegment()` và `csops(CS_OPS_STATUS)`. Trong **`dyld` hiện nay, quyết định này được giao cho AMFI**, và mã nằm trong `ProcessConfig::Security::Security()` tại `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Có hai điểm đáng lưu ý ở đây:

- Việc loại bỏ chỉ diễn ra trên **macOS / Mac Catalyst / DriverKit** — và chỉ khi AMFI không cấp **bất kỳ** quyền nào trong số `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- Truy vấn AMFI nhận các thuộc tính riêng của tệp thực thi:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

trong đó `isRestricted()` chính là bước kiểm tra phân đoạn `__RESTRICT` (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

Sau đó, `pruneEnvVars()` loại bỏ **mọi** biến có tên bắt đầu bằng `DYLD_` và dịch các tham số `apple[]` xuống, vì vậy các tiến trình con của một tiến trình bị hạn chế cũng không kế thừa chúng:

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
> Hệ quả thực tế: **`DYLD_*` bị loại bỏ khi tiến trình bị hạn chế** — chẳng hạn setuid/setgid, có phần `__RESTRICT/__restrict`, hoặc là tệp nhị phân dùng hardened runtime/được cấp entitlement mà AMFI từ chối cấp các cờ path/print. Ngược lại, nếu tiến trình chỉ có **kiểm định thư viện** (`CS_REQUIRE_LV`), các biến vẫn được giữ lại, nhưng dylib được chèn vào phải được ký bằng **cùng Team ID** (hoặc bởi Apple), vì vậy bạn cần một trong các entitlement vô hiệu hóa kiểm định thư viện để thực sự đưa mã vào.

Vì quyết định giờ đây thuộc về AMFI, cách nhanh nhất để biết một tệp nhị phân cụ thể sẽ nhận được gì là xem AMFI dựa vào những yếu tố nào — entitlement và cờ ký — thay vì bản thân `dyld`:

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

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Phần `__RESTRICT` với segment `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Môi trường chạy được tăng cường bảo mật

Tạo chứng chỉ mới trong Keychain rồi dùng chứng chỉ đó để ký tệp nhị phân:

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
> Lưu ý rằng ngay cả khi có các tệp nhị phân được ký với cờ **`0x0(none)`**, khi thực thi chúng vẫn có thể được gán động cờ **`CS_RESTRICT`** , do đó kỹ thuật này sẽ không hiệu quả với chúng.
>
> Bạn có thể kiểm tra một proc có cờ này hay không bằng cách dùng ([**csops tại đây**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> sau đó kiểm tra xem cờ 0x800 đã được bật chưa.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (kiểm tra `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (khởi động tiến trình và chèn thư viện)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — Chiếm quyền bằng Dylib trên macOS: Đã chết hay vẫn còn?](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — Đóng gói phần mềm Mac để phân phối](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
