# <span class="translation-source-anchor" id="writable-system-path--dll-hijacking-privilege-escalation"></span>Leo thang đặc quyền bằng cách chiếm quyền DLL qua PATH hệ thống có thể ghi

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>Giới thiệu

Nếu bạn có thể **ghi vào một thư mục trong `PATH` trên toàn hệ thống** (không chỉ `PATH` của người dùng), bạn có thể **leo thang đặc quyền** trên hệ thống.

Có thể lợi dụng điều này thông qua **chiếm quyền DLL** khi một dịch vụ hoặc tiến trình có đặc quyền cao hơn cố tải một DLL không tồn tại ở các vị trí tìm kiếm trước đó, rồi cuối cùng tìm trong thư mục `PATH` hệ thống có thể ghi.

Một mục `PATH` Máy có thể ghi chỉ là một **điều kiện nền tảng**, không phải bằng chứng thực thi mã. Đối với ứng dụng không đóng gói sử dụng thứ tự tìm kiếm tiêu chuẩn, `PATH` được xét sau chuyển hướng, API sets, SxS, danh sách mô-đun đã tải, KnownDLLs, các thư mục ứng dụng và Windows, cùng thư mục hiện tại. Đường dẫn đầy đủ hoặc chính sách `LOAD_LIBRARY_SEARCH_*` / `SetDefaultDllDirectories` có thể loại trừ hoàn toàn `PATH`.<sup>[[4]](#references)</sup>

Để biết thêm thông tin về **chiếm quyền DLL**, hãy xem:

{{#ref}}
./
{{#endref}}

## <span class="translation-source-anchor" id="privesc-with-dll-hijacking"></span>Leo thang đặc quyền bằng chiếm quyền DLL

### <span class="translation-source-anchor" id="finding-a-missing-dll"></span>Tìm DLL bị thiếu

Trước tiên, hãy **xác định một tiến trình** chạy với **nhiều đặc quyền hơn** và cố **tải DLL từ một thư mục `PATH` hệ thống có thể ghi**.

Hãy nhớ rằng kỹ thuật này phụ thuộc vào mục **PATH Máy/Hệ thống** , không chỉ **PATH Người dùng** của bạn. Vì vậy, trước khi dành thời gian dùng Procmon, bạn nên liệt kê các mục **PATH Máy** và kiểm tra xem mục nào có thể ghi:<sup>[[1]](#references)</sup>

```powershell
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ }
$machinePath | ForEach-Object {
    $path = $_.Trim()
    if ($path) {
        Write-Host "`n[*] $path"
        icacls $path 2>$null
    }
}
```

Thông tin ACL có thể gây hiểu nhầm vì tư cách thành viên nhóm, ACE từ chối và quyền được kế thừa đều ảnh hưởng đến kết quả. Trong một thử nghiệm được cấp phép, thao tác thử tạo/xóa sẽ kiểm tra **quyền truy cập hiệu lực của mã thông báo hiện tại** (thao tác này có tác động và có thể tạo cảnh báo):<sup>[[1]](#references)</sup>

```powershell
$dirs = [Environment]::GetEnvironmentVariable('Path','Machine') -split ';' |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')) } |
    Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $dirs) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    $probe = Join-Path $dir ('.ht-write-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try { [IO.File]::WriteAllBytes($probe, [byte[]]@()); Remove-Item -LiteralPath $probe -Force; "[WRITABLE] $dir" }
    catch { }
}
```

### <span class="translation-source-anchor" id="confirm-the-targets-effective-path"></span>Xác nhận `PATH` hiệu lực của mục tiêu

`PATH` Máy đọc từ registry là dữ liệu cấu hình; trình tải sử dụng khối môi trường của **tiến trình mục tiêu**. Mỗi tiến trình có một khối môi trường, và tiến trình con thường kế thừa một bản sao môi trường của tiến trình cha. Do đó, một dịch vụ chạy lâu có thể vẫn giữ giá trị cũ, và dịch vụ được khởi chạy với môi trường tùy chỉnh có thể khác với giá trị hiển thị trong shell của bạn. Hãy xem kết quả Procmon ghi nhận việc tiến trình mục tiêu có PID tương ứng truy cập đúng thư mục là dữ liệu xác thực; sau khi thay đổi `PATH` trong môi trường thử nghiệm, hãy khởi động lại cây tiến trình liên quan hoặc khởi động lại máy trước khi kết luận rằng việc tra cứu không diễn ra.<sup>[[5]](#references)</sup>

Vấn đề trong những trường hợp này là các tiến trình đó có thể đã chạy. Để xác định những DLL mà dịch vụ cố tải nhưng không thành công, hãy khởi chạy Procmon sớm nhất có thể (trước khi các tiến trình bắt đầu), rồi:

> [!WARNING]
> Thêm một thư mục mà người dùng có thể ghi vào `PATH` Máy **sẽ tạo ra điều kiện dễ bị tấn công**. Chỉ thực hiện việc này trong máy ảo nghiên cứu biệt lập để phát hiện những tiến trình đặc quyền nào truy cập `PATH`; trên máy đang được đánh giá, hãy theo dõi mục có thể ghi hiện có mà không thay đổi cấu hình hệ thống.<sup>[[1]](#references)</sup>

- **Tạo** thư mục `C:\privesc_hijacking` và thêm đường dẫn `C:\privesc_hijacking` vào **biến môi trường System Path**. Bạn có thể thực hiện việc này **thủ công** hoặc bằng **PS**:

```bash
# Set the folder path to create and check events for
$folderPath = "C:\privesc_hijacking"

# Create the folder if it does not exist
if (!(Test-Path $folderPath -PathType Container)) {
    New-Item -ItemType Directory -Path $folderPath | Out-Null
}

# Set the folder path in the System environment variable PATH
$envPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
if ($envPath -notlike "*$folderPath*") {
    $newPath = "$envPath;$folderPath"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "Machine")
}
```

- Khởi chạy **`procmon`** , rồi vào **`Options`** --> **`Enable boot logging`** và nhấn **`OK`** trong lời nhắc.
- Sau đó, hãy **khởi động lại**. Khi máy tính khởi động lại, **`procmon`** sẽ bắt đầu **ghi lại** sự kiện sớm nhất có thể.
- Sau khi **Windows** **khởi động, hãy chạy lại `procmon`** . Công cụ sẽ cho bạn biết rằng nó đã chạy và sẽ **hỏi bạn có muốn lưu** các sự kiện vào một tệp. Hãy chọn **có** và **lưu các sự kiện vào tệp**.
- **Sau khi** **tệp** được **tạo**, hãy **đóng** cửa sổ **`procmon`** đang mở và **mở tệp sự kiện**.
- Thêm các **bộ lọc** sau để tìm tất cả DLL mà một **tiến trình đã cố tải** từ thư mục System Path có quyền ghi:

<figure><img src="../../../images/image (945).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> **Chỉ cần ghi nhật ký khởi động đối với các dịch vụ khởi chạy quá sớm** nên không thể quan sát theo cách khác. Nếu bạn có thể **kích hoạt dịch vụ/chương trình mục tiêu theo yêu cầu** (ví dụ: tương tác với giao diện COM, khởi động lại dịch vụ hoặc chạy lại tác vụ đã lên lịch), thì thường sẽ nhanh hơn nếu duy trì một phiên ghi Procmon thông thường với các bộ lọc như **`Path contains .dll`**, **`Result is NAME NOT FOUND`** và **`Path begins with <writable_machine_path>`**.

### <span class="translation-source-anchor" id="missed-dlls"></span>Các DLL bị bỏ sót

Khi chạy thử trên một **máy ảo Windows 11 miễn phí (VMware)** , tôi nhận được các kết quả sau:

<figure><img src="../../../images/image (607).png" alt=""><figcaption></figcaption></figure>

Trong trường hợp này, hãy bỏ qua các kết quả `.exe`. Các lần dò tìm DLL bị thiếu đến từ:

| Dịch vụ                         | DLL                | Dòng lệnh CMD                                                             |
| ------------------------------- | ------------------ | -------------------------------------------------------------------- |
| Trình lập lịch tác vụ (Schedule)       | WptsExtensions.dll | `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`          |
| Dịch vụ Chính sách Chẩn đoán (DPS) | Unknown.DLL        | `C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS` |
| ???                             | SharedRes.dll      | `C:\Windows\system32\svchost.exe -k UnistackSvcGroup`                |

Ví dụ sau sử dụng kỹ thuật được mô tả trong bài viết này về [**lạm dụng `WptsExtensions.dll` để leo thang đặc quyền**](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="other-candidates-worth-triaging"></span>Các ứng viên khác đáng xem xét

`WptsExtensions.dll` là một ví dụ điển hình, nhưng không phải là **DLL ảo ảnh** duy nhất thường xuất hiện trong các dịch vụ có đặc quyền. Các quy tắc săn tìm hiện đại và danh mục chiếm quyền công khai vẫn theo dõi những tên như:<sup>[[2]](#references)</sup>

| Dịch vụ / Tình huống | DLL bị thiếu | Ghi chú |
| --- | --- | --- |
| Trình lập lịch tác vụ (`Schedule`) | `WptsExtensions.dll` | Ứng viên **SYSTEM** kinh điển trên các hệ thống máy khách. Phù hợp khi thư mục có quyền ghi nằm trong **PATH của máy** và dịch vụ dò tìm DLL trong quá trình khởi động. |
| NetMan trên Windows Server | `wlanhlp.dll` / `wlanapi.dll` | Đáng chú ý trên **các phiên bản máy chủ** vì dịch vụ chạy dưới quyền **SYSTEM** và trong một số bản dựng, **người dùng thông thường có thể kích hoạt theo yêu cầu** , khiến cách này hữu ích hơn những trường hợp chỉ hoạt động khi khởi động lại. |
| Dịch vụ Nền tảng Thiết bị Đã kết nối (`CDPSvc`) | `cdpsgshims.dll` | Thường trước tiên sẽ trả về **`NT AUTHORITY\LOCAL SERVICE`** . Điều đó thường vẫn đủ vì token có **`SeImpersonatePrivilege`**, nên bạn có thể kết hợp với [RoguePotato / PrintSpoofer](../roguepotato-and-printspoofer.md). |

Hãy xem những tên này là **gợi ý để phân loại**, không phải kết quả chắc chắn: chúng **phụ thuộc vào SKU/bản dựng**, và Microsoft có thể thay đổi hành vi giữa các bản phát hành. Điều quan trọng cần ghi nhớ là hãy tìm **các DLL bị thiếu trong những dịch vụ có đặc quyền vốn duyệt qua Machine PATH**, nhất là khi dịch vụ có thể được **kích hoạt lại mà không cần khởi động lại**.

### <span class="translation-source-anchor" id="validate-a-candidate-before-weaponizing-it"></span>Xác minh mục tiêu tiềm năng trước khi khai thác

Chỉ riêng một sự kiện `NAME NOT FOUND` là chưa đủ. Trước khi đặt payload, hãy xác minh toàn bộ chuỗi:<sup>[[1]](#references)[[4]](#references)</sup>

1. Sự kiện thuộc về đúng **PID, dòng lệnh, tài khoản dịch vụ và cấp độ toàn vẹn**, đồng thời đường dẫn bị thiếu chính là thư mục Machine `PATH` có thể ghi.
2. Với cùng tên cơ sở DLL, không có thư mục nào đứng trước trả về `SUCCESS`, và mô-đun không được tìm thấy trong danh sách mô-đun đã tải, KnownDLLs, cơ chế chuyển hướng hoặc tệp kê khai SxS.
3. Phép thăm dò lặp lại khi người dùng có đặc quyền thấp gọi trình kích hoạt dự kiến. Việc tra cứu chỉ xảy ra lúc khởi động vẫn có thể dùng được, nhưng về mặt vận hành kém thuận tiện hơn nhiều so với kích hoạt theo yêu cầu.
4. Kiến trúc của payload phải khớp với tiến trình. Nếu ứng dụng sau đó phân giải các hàm xuất, hãy tạo proxy cho DLL hợp lệ hoặc xuất các ký hiệu cần thiết; xem [Tạo và biên dịch DLL](README.md#creating-and-compiling-dlls).
5. Trước tiên, hãy dùng một DLL canary vô hại để ghi lại PID, danh tính và dấu thời gian. Trong Procmon, cần xác nhận sự kiện **`Load Image`** thành công từ đường dẫn đã đặt, thay vì cho rằng thao tác thăm dò tệp trước đó đã khiến mã được thực thi.

### <span class="translation-source-anchor" id="exploitation"></span>Khai thác

Để **leo thang đặc quyền**, hãy chiếm quyền nạp **`WptsExtensions.dll`**. Khi đã biết **đường dẫn** và **tên** , hãy tạo DLL độc hại.

Bạn có thể [**thử dùng bất kỳ ví dụ nào sau đây**](README.md#creating-and-compiling-dlls). Bạn có thể chạy các payload như: lấy shell ngược, thêm người dùng, thực thi beacon...

> [!WARNING]
> Lưu ý rằng **không phải dịch vụ nào cũng chạy** dưới quyền **`NT AUTHORITY\SYSTEM`**. Một số chạy dưới quyền **`NT AUTHORITY\LOCAL SERVICE`**, vốn có **ít đặc quyền hơn**, vì vậy lạm dụng một trong những dịch vụ này có thể không cho phép bạn tạo người dùng mới.\
> Tuy nhiên, tài khoản đó có quyền người dùng **`SeImpersonatePrivilege`** , nên bạn có thể dùng [**bộ công cụ Potato để leo thang đặc quyền**](../roguepotato-and-printspoofer.md). Trong trường hợp này, shell ngược là lựa chọn tốt hơn so với việc cố tạo người dùng.

Dịch vụ **Bộ lập lịch tác vụ** thường chạy dưới quyền **`NT AUTHORITY\SYSTEM`**, nhưng hãy xác minh cấu hình triển khai thực tế và đừng suy đoán danh tính thực thi chỉ từ tên dịch vụ:<sup>[[3]](#references)</sup>

```powershell
Get-CimInstance Win32_Service -Filter "Name='Schedule'" | Select-Object Name, StartName, State, PathName
```

Sau khi **tạo DLL độc hại** (_trong trường hợp của tôi, tôi dùng shell ngược x64 và nhận được shell, nhưng Defender đã diệt nó vì được tạo bằng msfvenom_), hãy lưu nó vào System Path có thể ghi với tên **WptsExtensions.dll** rồi **khởi động lại** máy tính (hoặc khởi động lại dịch vụ hay làm bất cứ điều gì cần thiết để chạy lại dịch vụ/chương trình bị ảnh hưởng).

Khi dịch vụ được khởi động lại, **DLL sẽ được nạp và thực thi** (bạn có thể **dùng lại** thủ thuật **Procmon** để kiểm tra xem **thư viện đã được nạp như mong đợi hay chưa**).

> [!NOTE]
> Lên kế hoạch dọn dẹp trước khi kích hoạt. Một dịch vụ có thể giữ DLL được ánh xạ và khóa tệp cho đến khi dịch vụ dừng; với `WptsExtensions.dll`, cần quyền nâng cao để dừng Task Scheduler. Sau khi có được ngữ cảnh mong muốn, hãy dừng mục tiêu một cách an toàn, xóa tải trọng và khôi phục mọi thay đổi `PATH` chỉ dùng trong phòng thí nghiệm.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="remediation--detection"></span>Khắc phục / phát hiện

Xóa các quyền ghi không an toàn khỏi mọi thư mục Machine `PATH` và loại bỏ các mục đã lỗi thời. Nhà phát triển nên tải các thư viện đáng tin cậy bằng đường dẫn đầy đủ hoặc giới hạn quá trình phân giải bằng các cờ tìm kiếm `SetDefaultDllDirectories` / `LoadLibraryEx`. Đội ngũ phòng thủ có thể đối chiếu các thay đổi đối với Machine `PATH` với việc các tiến trình có đặc quyền tải DLL từ những thư mục không thuộc hệ thống và cho phép người dùng ghi.<sup>[[2]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Giải thích rõ ràng (hy vọng vậy) về chiếm quyền DLL trên Windows](https://itm4n.github.io/windows-dll-hijacking-clarified/)
- [2] [DLL đáng ngờ được tải để duy trì hiện diện hoặc leo thang đặc quyền](https://www.elastic.co/guide/en/security/current/suspicious-dll-loaded-for-persistence-or-privilege-escalation.html)
- [3] [Chiếm quyền DLL – Leo thang đặc quyền trên Windows](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)
- [4] [Thứ tự tìm kiếm thư viện liên kết động](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [5] [Biến môi trường](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)
{{#include ../../../banners/hacktricks-training.md}}
