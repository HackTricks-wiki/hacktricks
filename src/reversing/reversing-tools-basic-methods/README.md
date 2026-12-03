# <span class="translation-source-anchor" id="reversing-tools--basic-methods"></span>Công cụ đảo ngược và các phương pháp cơ bản

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="imgui-based-reversing-tools"></span>Công cụ đảo ngược dựa trên ImGui

Phần mềm:

- ReverseKit: [https://github.com/zer0condition/ReverseKit](https://github.com/zer0condition/ReverseKit)

## <span class="translation-source-anchor" id="windbg-user-mode-automation"></span>Tự động hóa WinDbg ở chế độ người dùng

{{#ref}}
windbg-automation.md
{{#endref}}

## <span class="translation-source-anchor" id="office-document-macro-analysis"></span>Phân tích macro trong tài liệu Office

Với các tài liệu Office đáng ngờ, hãy kiểm tra [mã rác trong macro VBA và các điều khiển UserForm bị ẩn](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms).

## <span class="translation-source-anchor" id="windows-exception-driven-control-flow"></span>Luồng điều khiển dựa trên ngoại lệ trong Windows

{{#ref}}
../windows-exception-driven-control-flow.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-kernel-debugging"></span>Gỡ lỗi kernel Windows

{{#ref}}
windows-kernel-debugging-kernelflirt.md
{{#endref}}

## <span class="translation-source-anchor" id="wasm-decompiler--wat-compiler"></span>Trình dịch ngược Wasm / trình biên dịch Wat

Trực tuyến:

- Dùng [https://webassembly.github.io/wabt/demo/wasm2wat/index.html](https://webassembly.github.io/wabt/demo/wasm2wat/index.html) để **dịch ngược** từ wasm (dạng nhị phân) sang wat (văn bản dễ đọc)
- Dùng [https://webassembly.github.io/wabt/demo/wat2wasm/](https://webassembly.github.io/wabt/demo/wat2wasm/) để **biên dịch** từ wat sang wasm
- Bạn cũng có thể thử [web-wasmdec](https://wwwg.github.io/web-wasmdec/) để dịch ngược.

Phần mềm:

- [https://www.pnfsoftware.com/jeb/demo](https://www.pnfsoftware.com/jeb/demo)
- [https://github.com/wwwg/wasmdec](https://github.com/wwwg/wasmdec)

## <span class="translation-source-anchor" id="nodejs--v8-cached-bytecode"></span>Bytecode được lưu đệm của Node.js / V8

{{#ref}}
nodejs-v8-cached-bytecode.md
{{#endref}}

## <span class="translation-source-anchor" id="virtualized-payloads-and-custom-vms"></span>Payload ảo hóa và VM tùy chỉnh

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

## <span class="translation-source-anchor" id="net-decompiler"></span>Trình dịch ngược .NET

### [dotPeek](https://www.jetbrains.com/decompiler/)

dotPeek là trình dịch ngược có thể **dịch ngược và kiểm tra nhiều định dạng**, bao gồm **thư viện** (.dll), **tệp siêu dữ liệu Windows** (.winmd) và **tệp thực thi** (.exe). Sau khi dịch ngược, có thể lưu một assembly dưới dạng dự án Visual Studio (.csproj).

Điểm hữu ích ở đây là nếu cần khôi phục mã nguồn bị thất lạc từ một assembly cũ, thao tác này có thể giúp tiết kiệm thời gian. Ngoài ra, dotPeek còn cung cấp khả năng điều hướng thuận tiện trong mã đã dịch ngược, khiến đây trở thành một trong những công cụ hoàn hảo để **phân tích thuật toán Xamarin.**

### [.NET Reflector](https://www.red-gate.com/products/reflector/)

Với mô hình add-in toàn diện và API cho phép mở rộng công cụ để đáp ứng chính xác nhu cầu của bạn, .NET Reflector giúp tiết kiệm thời gian và đơn giản hóa quá trình phát triển. Hãy cùng xem qua vô số dịch vụ kỹ thuật đảo ngược mà công cụ này cung cấp:

- Cho biết dữ liệu di chuyển qua thư viện hoặc thành phần như thế nào
- Cung cấp thông tin chuyên sâu về cách triển khai và cách sử dụng các ngôn ngữ và framework .NET
- Tìm các chức năng chưa được tài liệu hóa và chưa được công khai để khai thác tốt hơn các API và công nghệ đang dùng.
- Tìm các phần phụ thuộc và những assembly khác nhau
- Xác định chính xác vị trí xảy ra lỗi trong mã của bạn, các thành phần bên thứ ba và thư viện.
- Gỡ lỗi vào mã nguồn của toàn bộ mã .NET mà bạn làm việc cùng.

### [ILSpy](https://github.com/icsharpcode/ILSpy) & [dnSpy](https://github.com/dnSpy/dnSpy/releases)

[Plugin ILSpy cho Visual Studio Code](https://github.com/icsharpcode/ilspy-vscode): Bạn có thể dùng plugin này trên bất kỳ hệ điều hành nào (có thể cài trực tiếp từ VSCode, không cần tải git. Nhấp vào **Tiện ích mở rộng** và **tìm kiếm ILSpy**).\
Nếu cần **dịch ngược**, **sửa đổi** rồi **biên dịch lại**, bạn có thể dùng [**dnSpy**](https://github.com/dnSpy/dnSpy/releases) hoặc một nhánh fork đang được duy trì tích cực của công cụ này, [**dnSpyEx**](https://github.com/dnSpyEx/dnSpy/releases). (**Nhấp chuột phải -> Sửa phương thức** để thay đổi nội dung bên trong một hàm).

### <span class="translation-source-anchor" id="execution-free-managed-inspection-with-rea"></span>Kiểm tra mã được quản lý mà không thực thi bằng REA

**REA** có thể kiểm tra siêu dữ liệu PE/CLI và CIL mà không tải assembly. Hãy bắt đầu bằng cách xác định danh tính của hiện vật, sau đó kiểm tra các thành viên và ranh giới native đã khai báo; cách này hữu ích khi xem xét các lệnh gọi đáng ngờ trước khi dùng trình dịch ngược hoặc chạy chương trình.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
rea inspect-managed-artifact /absolute/path/Assembly.dll --json
rea inspect-managed-members /absolute/path/Assembly.dll --json
rea inspect-managed-native-boundaries /absolute/path/Assembly.dll --json
```

Để so sánh khác biệt giữa các phiên bản, `compare_managed_members` sử dụng danh tính CIL/chữ ký thô và dấu vân tay của các lệnh đã giải mã, thay vì coi token siêu dữ liệu là ổn định giữa các bản dựng. Khai báo P/Invoke không phải là bằng chứng cho thấy mã native đã chạy; `verify_managed_native_boundaries` cần có export native hoặc Evidence của hàm tương ứng để kiểm tra ranh giới đó. Hãy giữ lại digest của hiện vật, MVID và các ánh xạ chưa được phân giải cùng với kết quả.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="dnspy-logging"></span>Ghi nhật ký trong DNSpy

Để **DNSpy ghi một số thông tin vào tệp**, bạn có thể dùng đoạn mã sau:

```cs
using System.IO;
path = "C:\\inetpub\\temp\\MyTest2.txt";
File.AppendAllText(path, "Password: " + password + "\n");
```

### <span class="translation-source-anchor" id="dnspy-debugging"></span>Gỡ lỗi bằng DNSpy

Để gỡ lỗi mã bằng DNSpy, bạn cần:

Trước tiên, thay đổi **thuộc tính Assembly** liên quan đến **gỡ lỗi**:

![Ghi nhật ký DNSpy - Gỡ lỗi bằng DNSpy: Trước tiên, thay đổi thuộc tính Assembly liên quan đến gỡ lỗi](<../../images/image (973).png>)

Từ:

```aspnet
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
```

Đến:

```
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.Default |
DebuggableAttribute.DebuggingModes.DisableOptimizations |
DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints |
DebuggableAttribute.DebuggingModes.EnableEditAndContinue)]
```

Và nhấp vào **biên dịch**:

![Ghi nhật ký DNSpy - Gỡ lỗi DNSpy: Và nhấp vào biên dịch](<../../images/image (314) (1).png>)

Sau đó lưu tệp mới bằng _**Tệp >> Lưu mô-đun...**_:

![Ghi nhật ký DNSpy - Gỡ lỗi DNSpy: Sau đó lưu tệp mới bằng Tệp Lưu mô-đun](<../../images/image (602).png>)

Điều này là cần thiết vì nếu bạn không làm vậy, một số **tối ưu hóa** sẽ được áp dụng cho mã khi **chạy** và có thể xảy ra trường hợp **điểm dừng không bao giờ được kích hoạt** hoặc một số **biến không tồn tại** trong khi gỡ lỗi.

Sau đó, nếu ứng dụng .NET của bạn đang được **chạy** bởi **IIS**, bạn có thể **khởi động lại** ứng dụng bằng:

```
iisreset /noforce
```

Sau đó, để bắt đầu gỡ lỗi, bạn nên đóng tất cả các tệp đang mở và trong **Tab Debug** chọn **Attach to Process...**:

![Ghi nhật ký DNSpy - Gỡ lỗi DNSpy: Sau đó, để bắt đầu gỡ lỗi, bạn nên đóng tất cả các tệp đang mở và trong Tab Debug chọn Attach to Process](<../../images/image (318).png>)

Sau đó chọn **w3wp.exe** để gắn vào **máy chủ IIS** và nhấp vào **attach**:

![Ghi nhật ký DNSpy - Gỡ lỗi DNSpy: Sau đó chọn w3wp.exe để gắn vào máy chủ IIS và nhấp vào attach](<../../images/image (113).png>)

Giờ đây chúng ta đang gỡ lỗi tiến trình, đã đến lúc dừng tiến trình và tải tất cả các mô-đun. Trước tiên, nhấp vào _Debug >> Break All_, sau đó nhấp vào _**Debug >> Windows >> Modules**_:

![Ghi nhật ký DNSpy - Gỡ lỗi DNSpy: Giờ đây chúng ta đang gỡ lỗi tiến trình, đã đến lúc dừng tiến trình và tải tất cả các mô-đun. Trước tiên, nhấp vào Debug Break All, sau đó nhấp vào Debug Windows Modules](<../../images/image (132).png>)

![Ghi nhật ký DNSpy - Gỡ lỗi DNSpy: Giờ đây chúng ta đang gỡ lỗi tiến trình, đã đến lúc dừng tiến trình và tải tất cả các mô-đun. Trước tiên, nhấp vào Debug Break All, sau đó nhấp vào Debug Windows Modules](<../../images/image (834).png>)

Nhấp vào bất kỳ mô-đun nào trong **Modules** rồi chọn **Open All Modules**:

![Ghi nhật ký DNSpy - Gỡ lỗi DNSpy: Nhấp vào bất kỳ mô-đun nào trong Modules rồi chọn Open All Modules](<../../images/image (922).png>)

Nhấp chuột phải vào bất kỳ mô-đun nào trong **Assembly Explorer** rồi nhấp vào **Sort Assemblies**:

![Ghi nhật ký DNSpy - Gỡ lỗi DNSpy: Nhấp chuột phải vào bất kỳ mô-đun nào trong Assembly Explorer rồi nhấp vào Sort Assemblies](<../../images/image (339).png>)

## <span class="translation-source-anchor" id="java-decompiler"></span>Trình dịch ngược Java

[https://github.com/skylot/jadx](https://github.com/skylot/jadx)\
[https://github.com/java-decompiler/jd-gui/releases](https://github.com/java-decompiler/jd-gui/releases)

## <span class="translation-source-anchor" id="debugging-dlls"></span>Gỡ lỗi DLL

### <span class="translation-source-anchor" id="using-ida"></span>Sử dụng IDA

- **Tải rundll32** (bản 64 bit ở C:\Windows\System32\rundll32.exe và bản 32 bit ở C:\Windows\SysWOW64\rundll32.exe)
- Chọn trình gỡ lỗi **Windbg**
- Chọn "**Suspend on library load/unload**"

![Gỡ lỗi DLL - Sử dụng IDA: Chọn " Suspend on library load/unload "](<../../images/image (868).png>)

- Cấu hình **các tham số** thực thi bằng cách điền **đường dẫn đến DLL** và hàm bạn muốn gọi:

![Gỡ lỗi DLL - Sử dụng IDA: Cấu hình các tham số thực thi bằng cách điền đường dẫn đến DLL và hàm bạn muốn gọi](<../../images/image (704).png>)

Sau đó, khi bạn bắt đầu gỡ lỗi, **quá trình thực thi sẽ dừng lại mỗi khi tải một DLL**, vì vậy khi rundll32 tải DLL của bạn, quá trình thực thi sẽ dừng lại.

Phương pháp này dừng thực thi khi có sự kiện tải mô-đun, nhưng việc đi đến điểm vào của DLL đã tải không trực tiếp bằng quy trình x64dbg bên dưới.

### <span class="translation-source-anchor" id="using-x64dbgx32dbg"></span>Sử dụng x64dbg/x32dbg

- **Tải rundll32** (bản 64 bit ở C:\Windows\System32\rundll32.exe và bản 32 bit ở C:\Windows\SysWOW64\rundll32.exe)
- **Thay đổi dòng lệnh** ( _File --> Change Command Line_ ) và đặt đường dẫn của dll cùng hàm bạn muốn gọi, ví dụ: "C:\Windows\SysWOW64\rundll32.exe" "Z:\shared\Cybercamp\rev2\\\14.ridii_2.dll",DLLMain
- Thay đổi _Options --> Settings_ và chọn "**DLL Entry**".
- Sau đó **bắt đầu thực thi**, trình gỡ lỗi sẽ dừng tại từng hàm main của dll; đến một lúc nào đó, bạn sẽ **dừng tại Entry của dll bạn**. Từ đó, chỉ cần tìm các vị trí bạn muốn đặt breakpoint.

Lưu ý rằng khi quá trình thực thi dừng vì bất kỳ lý do nào trong win64dbg, bạn có thể xem **đoạn mã nào đang được thực thi** ở **phía trên cùng của cửa sổ win64dbg**:

![Sử dụng IDA - Sử dụng x64dbg/x32dbg: Lưu ý rằng khi quá trình thực thi dừng vì bất kỳ lý do nào trong win64dbg, bạn có thể xem đoạn mã nào đang được thực thi ở phía trên cùng của cửa sổ win64dbg](<../../images/image (842).png>)

Chỉ báo này xác nhận rằng quá trình thực thi đã dừng bên trong DLL bạn muốn gỡ lỗi.

## <span class="translation-source-anchor" id="gui-apps--videogames"></span>Ứng dụng GUI / Trò chơi điện tử

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) là một chương trình hữu ích để tìm vị trí các giá trị quan trọng được lưu trong bộ nhớ của trò chơi đang chạy và thay đổi chúng. Xem thêm thông tin tại:


{{#ref}}
cheat-engine.md
{{#endref}}

[**PiNCE**](https://github.com/korcankaraokcu/PINCE) là một công cụ giao diện người dùng và kỹ thuật đảo ngược dành cho GNU Project Debugger (GDB), tập trung vào trò chơi. Tuy nhiên, công cụ này có thể được dùng cho mọi mục đích liên quan đến kỹ thuật đảo ngược.

[**Decompiler Explorer**](https://dogbolt.org/) là giao diện web cho một số trình dịch ngược. Dịch vụ web này cho phép bạn so sánh đầu ra của các trình dịch ngược khác nhau trên các tệp thực thi nhỏ.

### <span class="translation-source-anchor" id="godot-pck-decryption-and-project-recovery"></span>Giải mã PCK của Godot và khôi phục dự án

Đối với một trò chơi Godot được phân phối, hãy tìm tệp PCK của trò chơi trong tệp `.pck` độc lập, một gói được nối thêm hoặc nhúng trong tệp thực thi, hoặc thư mục `assets` của APK. [gore](https://github.com/figurophobia/gore) có thể kiểm tra và trích xuất gói này, trong khi để tái tạo đầy đủ tập lệnh và tài nguyên cần có GDRE Tools (`gore setup` cài đặt công cụ này, hoặc dùng `--gdre`). Trong quy trình này, công cụ hỗ trợ các định dạng PCK v2–v4 của Godot 4.x; công cụ có thể phát hiện header v1 nhưng cần được cung cấp khóa cho v1.<sup>[[25]](#references)</sup>

Để tự động khôi phục khóa, cần có bảng tệp được mã hóa; nếu chỉ nội dung tệp được mã hóa, hãy cung cấp khóa đã biết. Việc khôi phục không thành công không chứng minh rằng gói không được mã hóa.<sup>[[28]](#references)</sup>

Việc tìm khóa **không phải** là một cuộc tấn công vét cạn không gian khóa AES-256. Bảng tệp được mã hóa để lộ MD5 của văn bản thuần, độ dài văn bản thuần, IV và bản mã AES-256-CFB.<sup>[[27]](#references)</sup> `gore` thử các đoạn 32 byte trong tệp thực thi của trò chơi hoặc các tệp lân cận làm khóa ứng viên. Công cụ lọc ứng viên dựa trên độ dài và tiền tố đường dẫn đã giải mã có vẻ hợp lý, sau đó xác minh các kết quả tìm được khi quét nhị phân bằng cách giải mã toàn bộ bảng và kiểm tra MD5 của bảng.<sup>[[26]](#references)[[28]](#references)</sup> Công cụ tìm trong các phần dữ liệu đã khởi tạo của PE/ELF trước rồi chuyển sang quét toàn bộ tệp; `--scan` bổ sung các tệp ứng viên khác.<sup>[[28]](#references)</sup>

Nếu không tìm thấy khóa được nhúng, công cụ sẽ thử một danh sách mật khẩu tích hợp nhỏ; `--wordlist` dùng để cung cấp các ứng viên khác. Mỗi mật khẩu được thử dưới dạng biểu diễn khóa được tạo từ mật khẩu của engine, một chuỗi ký tự cố định được đệm thêm số 0, hoặc một khóa gồm 64 ký tự hex. Khác với các kết quả tìm thấy khi quét nhị phân, trong cách triển khai này, các kết quả tìm thấy bằng wordlist chỉ vượt qua bước lọc cấu trúc đường dẫn. Hãy xác minh chúng bằng cách mở gói và kiểm tra các tài nguyên đã trích xuất.<sup>[[26]](#references)[[28]](#references)</sup>

Khi có sẵn tệp trò chơi trên máy, hãy chọn giai đoạn cần thiết cho việc phân tích. `recover` gọi GDRE để tái tạo một dự án có thể mở được, trong khi `extract` chỉ giải nén các tệp thô. `key` in ra khóa ứng viên để sử dụng với một công cụ khác.<sup>[[25]](#references)[[28]](#references)</sup>

```bash
gore info game.exe
gore key game.pck --scan game.exe
gore extract game.pck -o ./raw
gore setup
gore recover game.exe -o ./game_project
```

## <span class="translation-source-anchor" id="evidence-backed-native-investigation-with-rea"></span>Điều tra native có bằng chứng với REA

**REA** cung cấp khả năng phân tích Hopper, Ghidra và IDA thông qua CLI và MCP. Công cụ yêu cầu Node.js 22.x (ít nhất là 22.19), 24.x (ít nhất là 24.11) hoặc 26+, cùng với npm. Trước tiên, hãy cấu hình một nhà cung cấp native hiện có; kiểm tra `rea providers --json` và chọn rõ ràng một nhà cung cấp khi có nhiều nhà cung cấp hỗ trợ mục tiêu. Hãy dùng tên hoặc địa chỉ hàm đã quan sát được từ danh mục thay cho `0x1000` bên dưới.<sup>[[16]](#references)[[18]](#references)</sup>

```bash
npm install --global rea-agents
rea providers --json
rea inspect /absolute/path/to/program --provider ghidra --json
rea search /absolute/path/to/program "search" --provider ghidra --json
rea trace /absolute/path/to/program "search" --provider ghidra --json
rea xrefs /absolute/path/to/program 0x1000 --provider ghidra --json
rea function /absolute/path/to/program 0x1000 --provider ghidra --json
```

Bắt đầu từ một chuỗi tính năng hoặc ký hiệu, lần theo các tham chiếu và hàm gọi, sau đó kiểm tra hồ sơ hàm và mã giả đã chọn bằng `rea decompile`. REA gắn phiên làm việc với provider đã chọn thay vì âm thầm thay thế nó sau khi xảy ra lỗi. Để có thể lặp lại truy vấn, `--snapshot PATH` chỉ sử dụng lại các byte hiện vật, provider, cài đặt, thao tác và tham số khớp nhau; snapshot là bộ nhớ đệm cục bộ, không phải cơ sở dữ liệu provider đã lưu. Giữ nguyên Evidence được trả về và các yếu tố chưa biết được nêu rõ, thay vì coi các đường dẫn suy luận hoặc văn bản từ decompiler là mã nguồn gốc.<sup>[[16]](#references)[[18]](#references)</sup>

Để tìm hiểu các điểm vào JavaScript/Electron dẫn đến các add-on native, xem [Ứng dụng máy tính để bàn Electron](../../desktop-application-security/electron-desktop-apps/#static-asar-to-native-boundary-tracing-with-rea).

## <span class="translation-source-anchor" id="scripted-ida-and-ghidra-analysis-with-a-local-tcp-bridge"></span>Phân tích IDA và Ghidra bằng tập lệnh thông qua cầu nối TCP cục bộ

[IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge) chạy bên trong một cơ sở dữ liệu IDA hoặc chương trình Ghidra CodeBrowser **đang mở sẵn**, cho phép một tập lệnh riêng biệt truy vấn và sửa đổi cơ sở dữ liệu phân tích đó. Chạy `ID_Server.py` từ CLI Python của IDA (`import ID_Server`) hoặc `Ghidra_Server.py` từ Script Manager của Ghidra. IDA liên kết với `127.0.0.1`, bắt đầu từ cổng `5073` và quét các cổng cao hơn. Tập lệnh Ghidra hiện tại bắt đầu từ cổng `5093` và thử mười cổng, đến `5102`; socket Java của nó liên kết với địa chỉ wildcard, không chỉ loopback. Kiểm tra cổng được in ra bởi phiên bản đang chạy trước khi kết nối. Khác với trình phân tích headless, cầu nối này hoạt động trên chương trình hiện đang mở trong phiên bản GUI đó.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Gửi **một lệnh kết thúc bằng ký tự xuống dòng cho mỗi kết nối** và đọc phản hồi kết thúc bằng ký tự xuống dòng. Kết quả thường là JSON. Ví dụ: sau khi tìm thấy một API đã import có liên quan đến đường dẫn đầu vào, `IMPORTXREF` tìm các vị trí gọi API đó; tiếp theo, `DECOMP_XREF` dịch ngược hàng loạt các hàm gọi tại một địa chỉ đã chọn. `FUNC` kiểm tra một hàm, còn `PCODE` trả về biểu diễn trung gian của decompiler. Hãy dùng địa chỉ trong cơ sở dữ liệu đang hoạt động, không dùng địa chỉ được sao chép từ một tệp nhị phân đã được rebasing theo cách khác. Ví dụ bên dưới dùng cổng mặc định của IDA; với Ghidra, hãy dùng cổng được in ra bởi tập lệnh của nó.<sup>[[21]](#references)[[22]](#references)[[23]](#references)</sup>

```python
import socket

with socket.create_connection(("127.0.0.1", 5073)) as sock:
    sock.sendall(b"IMPORTXREF memcpy\n")
    print(sock.makefile("r", encoding="utf-8").readline())
```

Cùng kênh này cũng có thể **thay đổi cơ sở dữ liệu phân tích**: `RENAME_FUNC`, `RETYPE`, `SETCONV`, `DEFSTRUCT`/`SETFIELD`, `MAKEFUNC` và `PATCH` thay đổi tên, kiểu, định nghĩa cấu trúc, ranh giới hàm hoặc các byte được lưu trữ. `PATCH` là một chỉnh sửa cơ sở dữ liệu, **không phải** bằng chứng về một bản vá trên tiến trình đang chạy. Không listener nào ghi lại việc xác thực. IDA chỉ lắng nghe trên loopback, nhưng Ghidra có thể truy cập được qua các giao diện mạng; hãy hạn chế quyền truy cập vào listener của Ghidra khi sử dụng nó. `QUIT` dừng một trong hai listener, và IDA cũng cung cấp `ida_bridge_stop()`.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

## ARM & MIPS


{{#ref}}
https://github.com/nongiach/arm_now
{{#endref}}

## <span class="translation-source-anchor" id="shellcodes"></span>Shellcode

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-blobrunner"></span>Gỡ lỗi shellcode bằng blobrunner

[**BlobRunner**](https://github.com/OALabs/BlobRunner) cấp phát **shellcode**, in ra **địa chỉ bộ nhớ** của nó và tạm dừng thực thi.\
Gắn trình gỡ lỗi như IDA hoặc x64dbg, đặt breakpoint tại địa chỉ được in ra, rồi tiếp tục thực thi để gỡ lỗi shellcode.

Trang github chứa các bản phát hành có các tệp zip chứa những bản dựng đã biên dịch: [https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5](https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5)\
Bạn có thể tìm thấy một phiên bản Blobrunner đã được chỉnh sửa đôi chút tại liên kết sau. Để biên dịch, chỉ cần **tạo một dự án C/C++ trong Visual Studio Code, sao chép và dán mã rồi dựng dự án**.


{{#ref}}
blobrunner.md
{{#endref}}

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-jmp2it"></span>Gỡ lỗi shellcode bằng jmp2it

[**jmp2it**](https://github.com/adamkramer/jmp2it/releases/tag/v1.4) tương tự BlobRunner. Công cụ này cấp phát shellcode và đi vào một vòng lặp vô hạn. Gắn trình gỡ lỗi, tiếp tục trong **2–5 giây**, tạm dừng khi đang ở bên trong vòng lặp đó, rồi thực hiện từng bước đến lệnh gọi tiếp theo chuyển quyền thực thi sang shellcode đã cấp phát.

![Trình gỡ lỗi tạm dừng bên trong vòng lặp vô hạn của jmp2it, ngay trước lệnh gọi đến shellcode đã cấp phát](<../../images/image (509).png>)

Bạn có thể tải xuống phiên bản đã biên dịch của [jmp2it tại trang phát hành](https://github.com/adamkramer/jmp2it/releases/).

### <span class="translation-source-anchor" id="debugging-shellcode-using-cutter"></span>Gỡ lỗi shellcode bằng Cutter

[**Cutter**](https://github.com/rizinorg/cutter/releases/tag/v1.12.0) là giao diện GUI của radare. Với cutter, bạn có thể mô phỏng shellcode và kiểm tra nó trong quá trình chạy.

Lưu ý rằng Cutter cho phép bạn "Mở tệp" và "Mở shellcode". Trong trường hợp của tôi, khi mở shellcode dưới dạng tệp, nó dịch ngược chính xác, nhưng khi mở dưới dạng shellcode thì không:

![Cutter hiển thị kết quả phân tích khác nhau khi mở cùng một chuỗi byte dưới dạng tệp hoặc shellcode](<../../images/image (562).png>)

Để bắt đầu mô phỏng tại vị trí bạn muốn, hãy đặt bp ở đó; có vẻ như cutter sẽ tự động bắt đầu mô phỏng từ vị trí đó:

![Đặt breakpoint tại điểm vào shellcode mong muốn trước khi bắt đầu mô phỏng bằng Cutter](<../../images/image (589).png>)

![Trình mô phỏng Cutter tạm dừng tại breakpoint shellcode đã chọn](<../../images/image (387).png>)

Ví dụ, bạn có thể xem ngăn xếp bên trong một kết xuất hex:

![Xem ngăn xếp shellcode được mô phỏng trong kết xuất hex của Cutter](<../../images/image (186).png>)

### <span class="translation-source-anchor" id="deobfuscating-shellcode-and-getting-executed-functions"></span>Gỡ rối shellcode và tìm các hàm được thực thi

Bạn nên thử [**scdbg**](http://sandsprite.com/blogs/index.php?uid=7&pid=152).\
Công cụ này sẽ cho bạn biết những thông tin như shellcode đang sử dụng **những hàm nào** và liệu shellcode có đang **giải mã** chính nó trong bộ nhớ hay không.

```bash
scdbg.exe -f shellcode # Get info
scdbg.exe -f shellcode -r #show analysis report at end of run
scdbg.exe -f shellcode -i -r #enable interactive hooks (file and network) and show analysis report at end of run
scdbg.exe -f shellcode -d #Dump decoded shellcode
scdbg.exe -f shellcode /findsc #Find offset where starts
scdbg.exe -f shellcode /foff 0x0000004D #Start the executing in that offset
```

scDbg cũng đi kèm trình khởi chạy đồ họa, nơi bạn có thể chọn các tùy chọn mong muốn và thực thi shellcode

![Trình khởi chạy đồ họa của scDbg để chọn các tùy chọn mô phỏng và truy vết shellcode](<../../images/image (258).png>)

Tùy chọn **Create Dump** sẽ kết xuất shellcode cuối cùng nếu có bất kỳ thay đổi nào được thực hiện động đối với shellcode trong bộ nhớ (hữu ích để tải xuống shellcode đã giải mã). **start offset** có thể hữu ích để bắt đầu shellcode tại một độ lệch cụ thể. Tùy chọn **Debug Shell** hữu ích để gỡ lỗi shellcode bằng terminal scDbg (tuy nhiên, tôi thấy bất kỳ tùy chọn nào đã giải thích trước đó đều phù hợp hơn cho việc này, vì bạn sẽ có thể sử dụng Ida hoặc x64dbg).

### <span class="translation-source-anchor" id="disassembling-using-cyberchef"></span>Phân rã bằng CyberChef

Tải tệp shellcode của bạn lên làm đầu vào và sử dụng công thức sau để dịch ngược nó: [https://gchq.github.io/CyberChef/#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)](<https://gchq.github.io/CyberChef/index.html#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)>)

## <span class="translation-source-anchor" id="mba-obfuscation-deobfuscation"></span>Giải làm rối mã MBA

Phép làm rối mã **Mixed Boolean-Arithmetic (MBA)** che giấu các biểu thức đơn giản như `x + y` bằng các công thức kết hợp số học (`+`, `-`, `*`) và toán tử bitwise (`&`, `|`, `^`, `~`, dịch bit). Điểm quan trọng là các đẳng thức này thường chỉ đúng trong **phép toán modulo có độ rộng cố định**, vì vậy cần tính đến bit nhớ và tràn số:

```c
(x ^ y) + 2 * (x & y) == x + y
```

Nếu đơn giản hóa loại biểu thức này bằng các công cụ đại số tổng quát, bạn có thể dễ dàng nhận được kết quả sai vì ngữ nghĩa độ rộng bit đã bị bỏ qua.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="practical-workflow"></span>Quy trình thực hành

1. **Giữ nguyên độ rộng bit ban đầu** từ mã/IR/decompiler đã lift (`8/16/32/64` bit).
2. **Phân loại biểu thức** trước khi tìm cách đơn giản hóa:
   - **Tuyến tính**: tổng có trọng số của các thành phần bitwise
   - **Bán tuyến tính**: biểu thức tuyến tính cộng với các mặt nạ hằng số như `x & 0xFF`
   - **Đa thức**: xuất hiện phép nhân
   - **Hỗn hợp**: phép nhân và logic bitwise đan xen, thường có các biểu thức con lặp lại
3. **Xác minh mọi phép biến đổi ứng viên** bằng kiểm thử ngẫu nhiên hoặc chứng minh SMT. Nếu không thể chứng minh tính tương đương, hãy giữ nguyên biểu thức ban đầu thay vì phỏng đoán.

### <span class="translation-source-anchor" id="bypass-flattened-control-flow-with-a-narrow-execution-slice"></span>Vượt qua luồng điều khiển bị làm phẳng bằng một lát thực thi hẹp

Việc khôi phục toàn bộ đồ thị luồng điều khiển thường không cần thiết. Với hiện tượng làm phẳng luồng điều khiển, các vị từ mờ đục, bộ điều phối lớn hoặc mã nặng MBA, hãy lần theo các tham chiếu từ blob được mã hóa và bộ đệm đầu ra đến quy trình nhỏ nhất biến đổi chúng. Sau đó chỉ tái tạo lát luồng dữ liệu đó, hoặc thực thi riêng nó; bộ điều phối không phải là một phần của giải pháp cần thiết nếu có thể khởi tạo trực tiếp trạng thái liên quan.<sup>[[7]](#references)</sup>

Quy trình thực hành:<sup>[[7]](#references)</sup>

1. Kiểm kê các section chứa mã thực thi và dữ liệu, các mục relocation và tham chiếu chéo. Trích xuất các bảng ứng viên từ `.rodata`, đồng thời giữ nguyên thứ tự byte và độ rộng phần tử.
2. Xác định quy trình cuối cùng ghi plaintext hoặc bộ đệm đầu ra. Ghi lại đầu vào, các bảng được tham chiếu, các lệnh gọi đã import và trạng thái toàn cục cần thiết.
3. Chỉ lift các phép toán đó thành một mô hình Python có độ rộng cố định. Nếu lát này vẫn phụ thuộc vào quá nhiều trạng thái, hãy gọi quy trình bằng Unicorn, QEMU hoặc trình gỡ lỗi và hook các lệnh import không liên quan thay vì mô phỏng toàn bộ chương trình.
4. Xác thực rằng trình trích xuất thực sự suy ra đầu ra từ binary được cung cấp: loại bỏ các phương án dự phòng im lặng, tìm kiếm câu trả lời được nhúng trong binary, và chạy trình trích xuất trên các bản dựng chưa từng thấy với chuỗi, khóa, mã định danh, bố cục và seed làm rối đã thay đổi.

Các lệnh hữu ích để kiểm tra ban đầu là:<sup>[[7]](#references)</sup>

```bash
readelf -SW target
objdump -s -j .rodata target > rodata.txt
objdump -d target | rg 'adrp|add|ldr|str'
```

#### <span class="translation-source-anchor" id="detect-mba-expressions-that-are-disguised-constants"></span>Phát hiện các biểu thức MBA ngụy trang hằng số

Một biểu thức byte có vẻ phụ thuộc vào đầu vào có thể triệt tiêu hoàn toàn đầu vào đó. Sau khi trích xuất các bảng của nó, hãy đánh giá biểu thức trên toàn bộ miền 8 bit; một tập đầu ra chỉ có một giá trị chứng minh byte đó là hằng số mà không cần khôi phục máy trạng thái bao quanh nó.<sup>[[7]](#references)</sup>

```python
def mba(a, b, c, d, e, x):
    return ((((a | (~x & 0xff)) & c) +
             ((x | b) & d)) ^ e) & 0xff

decoded = bytearray()
for row in zip(A, B, C, D, E):
    outputs = {mba(*row, x) for x in range(256)}
    if len(outputs) != 1:
        raise ValueError("expression depends on x")
    decoded.append(outputs.pop())
print(decoded)
```

Giữ mặt nạ cuối cùng vì phép cộng ban đầu có hiện tượng tràn vòng theo độ rộng byte. Với miền rộng hơn, hãy hỏi một SMT solver xem `f(x1) != f(x2)` có thỏa mãn được hay không đối với hai đầu vào ký hiệu có cùng độ rộng: `unsat` chứng minh tính bất biến, còn `sat` đưa ra một phản ví dụ và nghĩa là không thể loại bỏ đầu vào.<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="recognize-environment-bound-decoding"></span>Nhận diện giải mã gắn với môi trường

Các bước kiểm tra chống phân tích không nhất thiết phải rẽ nhánh hoặc làm chương trình gặp sự cố. Một bộ giải mã có thể trộn kết quả cảm biến vào một bit của khóa, một hằng số trong opaque predicate hoặc trạng thái của flattened dispatcher, tiếp tục chạy bình thường và tạo ra bản rõ trông có vẻ hợp lý nhưng sai trong emulator. Vì vậy, chỉ vá các nhánh lỗi hiển thị là chưa đủ; hãy truy vết các phụ thuộc dữ liệu từ các phép dò môi trường đến trạng thái bộ giải mã, so sánh cùng một đoạn trên thiết bị thật và emulator, đồng thời kiểm tra cách việc ép mỗi kết quả cảm biến làm thay đổi buffer cuối cùng.<sup>[[7]](#references)</sup>

### CoBRA

[**CoBRA**](https://github.com/trailofbits/CoBRA) là một công cụ đơn giản hóa MBA thiết thực để phân tích malware và reverse các binary được bảo vệ. Công cụ này phân loại biểu thức rồi định tuyến nó qua các pipeline chuyên biệt, thay vì áp dụng một lượt viết lại tổng quát cho mọi thứ.<sup>[[2]](#references)</sup>

Cách sử dụng nhanh:

```bash
# Recover arithmetic from a logic-heavy MBA
cobra-cli --mba "(x&y)+(x|y)"
# x + y

# Preserve fixed-width wraparound semantics
cobra-cli --mba "(x&0xFF)+(x&0xFF00)" --bitwidth 16
# x

# Ask CoBRA to prove the rewrite with Z3
cobra-cli --mba "(a^b)+(a&b)+(a&b)" --verify
```

Các trường hợp hữu ích:

- **MBA tuyến tính**: CoBRA đánh giá biểu thức trên các đầu vào Boolean, suy ra chữ ký và chạy đua giữa một số phương pháp khôi phục như so khớp mẫu, chuyển đổi ANF và nội suy hệ số.
- **MBA bán tuyến tính**: Các nguyên tử được che bằng hằng số được dựng lại bằng phương pháp tái cấu trúc phân vùng bit để các vùng được che vẫn chính xác.
- **MBA đa thức/hỗn hợp**: Các tích được phân rã thành những lõi và các biểu thức con lặp lại có thể được đưa vào các biến tạm trước khi đơn giản hóa quan hệ bên ngoài.

Ví dụ về một đồng nhất thức hỗn hợp thường đáng thử khôi phục:

```c
(x & y) * (x | y) + (x & ~y) * (~x & y)
```

Điều này có thể được rút gọn thành:

```c
x * y
```

### <span class="translation-source-anchor" id="reversing-notes"></span>Ghi chú về dịch ngược

- Ưu tiên chạy CoBRA trên **các biểu thức IR đã nâng** hoặc đầu ra của decompiler sau khi bạn đã cô lập phép tính chính xác.
- Dùng `--bitwidth` một cách tường minh khi biểu thức bắt nguồn từ phép toán có mask hoặc các thanh ghi hẹp.
- Nếu cần một bước chứng minh mạnh hơn, hãy xem ghi chú Z3 tại đây:


{{#ref}}
satisfiability-modulo-theories-smt-z3.md
{{#endref}}

- CoBRA cũng được cung cấp dưới dạng **plugin LLVM pass** (`libCobraPass.so`), hữu ích khi bạn muốn chuẩn hóa LLVM IR chứa nhiều MBA trước các pass phân tích tiếp theo.
- Các phần dư hỗn hợp miền nhạy với carry nhưng không được hỗ trợ nên được xem là tín hiệu để giữ nguyên biểu thức ban đầu và tự phân tích đường carry.

## <span class="translation-source-anchor" id="recovering-xor-state-control-flow-flattening"></span>Khôi phục làm phẳng luồng điều khiển bằng trạng thái XOR

Một bộ làm phẳng kiểu OLLVM có thể giữ trạng thái basic block hiện tại trong hai thanh ghi 64 bit và dựng lại trạng thái đó bằng XOR tại một dispatcher. Mỗi block gốc ghi cặp giá trị cho trạng thái tiếp theo rồi nhảy trở lại dispatcher. Một block có điều kiện có thể dùng `CMOVcc` để thay thế một nửa của cặp dựa trên các cờ CPU, vì vậy chỉ lần theo các lệnh nhánh hiển thị sẽ bỏ sót hai successor. Không giống dispatcher dùng indirect jump, dạng này có thể chỉ dùng các nhánh ngược trực tiếp.<sup>[[19]](#references)[[20]](#references)</sup>

Để khôi phục đồ thị, hãy xác định cây so sánh của dispatcher và hai thanh ghi trạng thái, ánh xạ từng trạng thái XOR được so sánh tới block đích tương ứng, rồi lần theo các phép ghi có thể đi tới cặp thanh ghi trong từng block gốc. Với các phép ghi có điều kiện, hãy tính cả lệnh thiết lập cờ và cả hai kết quả `CMOVcc`. Viết lại lối ra dispatcher của mỗi block thành successor trực tiếp đã phân giải hoặc nhánh có điều kiện tương ứng; dispatcher khi đó sẽ không thể tới được mà không cần vá binary. Đây là cách tiếp cận toàn bộ CFG; nếu chỉ một decoder quan trọng, quy trình [trích lát thực thi hẹp để vượt qua luồng điều khiển đã làm phẳng](#bypass-flattened-control-flow-with-a-narrow-execution-slice) ở trên có thể nhanh hơn.<sup>[[19]](#references)[[20]](#references)</sup>

[DispatchThis](https://github.com/YungBinary/DispatchThis) tự động hóa dạng này trong Binary Ninja. Sao chép `plugins/DispatchThis` vào thư mục plugin người dùng của Binary Ninja rồi khởi động lại. Với hàm bị ảnh hưởng, mở **Cài đặt hàm** và chọn `OLLVM_XOR_64`; nếu quá trình phân tích không bắt đầu, hãy dùng **Phân tích → Phân tích lại tất cả hàm**. Chế độ này viết lại các cạnh luồng điều khiển của MLIL, không sửa byte trong tệp và không cần Z3 hay bộ phân giải indirect jump. Chế độ này đã được thử nghiệm trên Binary Ninja 5.3.9757+; nó không loại bỏ các phép ghi trạng thái theo từng block đã chết, vì vậy đừng nhầm chúng với các chuyển trạng thái còn hoạt động.<sup>[[19]](#references)</sup>

## [Movfuscator](https://github.com/xoreaxeaxeax/movfuscator)

Trình làm rối này thay thế các thao tác của chương trình bằng các chuỗi lệnh dựa trên `mov` và dùng cơ chế xử lý tín hiệu/ngoại lệ để thay đổi luồng điều khiển. Để biết chi tiết:

- [https://www.youtube.com/watch?v=2VF_wPkiBJY](https://www.youtube.com/watch?v=2VF_wPkiBJY)
- [https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf](https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf)

Với các binary được hỗ trợ, [demovfuscator](https://github.com/kirschju/demovfuscator) có thể gỡ rối kết quả. Công cụ này có một số dependency.

```
apt-get install libcapstone-dev
apt-get install libz3-dev
```

Và [cài đặt keystone](https://github.com/keystone-engine/keystone/blob/master/docs/COMPILE-NIX.md) (`apt-get install cmake; mkdir build; cd build; ../make-share.sh; make install`)

Nếu bạn đang chơi **CTF, cách giải quyết này để tìm flag** có thể rất hữu ích: [https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

## Rust

Để tìm **điểm vào**, hãy tìm các hàm có `::main`, như trong hình:

![Tìm điểm vào của Rust trong Ghidra bằng cách tìm tên hàm có hai dấu hai chấm theo sau là main](<../../images/image (1080).png>)

Trong trường hợp này, binary có tên là authenticator, nên khá rõ ràng đây là hàm main đáng chú ý.\
Khi đã biết **tên** các **hàm** được gọi, hãy tìm chúng trên **Internet** để tìm hiểu về **đầu vào** và **đầu ra** của chúng.

### <span class="translation-source-anchor" id="recovering-rust-strings-from-elf-firmware"></span>Khôi phục chuỗi Rust từ firmware ELF

Trong các binary **ELF của Rust**, nhiều chuỗi tĩnh không được tham chiếu bằng con trỏ kiểu C kết thúc bằng NUL. Một cách bố trí `rustc` phổ biến là một **bộ đôi con trỏ/độ dài** bên trong **`.data.rel.ro`** trỏ đến vùng dữ liệu chuỗi thực được lưu trong **`.rodata`**:

```text
[8-byte little-endian pointer][8-byte little-endian length]
```

Điều này có nghĩa là `strings` hoặc phân tích mặc định của Ghidra có thể gộp các chuỗi liền kề hoặc hoàn toàn bỏ sót các tham chiếu chéo.<sup>[[3]](#references)</sup>

Quy trình nhanh:

```bash
readelf -S <bin>
objdump -h <bin>
```

1. Lấy địa chỉ ảo và kích thước của **`.rodata`**.
2. Liệt kê **`.data.rel.ro`** từng word một.
3. Coi mọi giá trị nằm trong phạm vi địa chỉ của `.rodata` là một con trỏ chuỗi tiềm năng.
4. Coi word tiếp theo là độ dài tiềm năng.
5. Áp dụng các bộ lọc hợp lý (ví dụ: giữ độ dài từ **4** đến **100** byte).
6. Đọc chính xác `length` byte từ `.rodata` thay vì quét cho đến `0x00`.

Logic trích xuất tối thiểu:

```python
for off in range(0, len(data_rel_ro), 8):
    ptr = u64(data_rel_ro[off:off+8])
    length = u64(data_rel_ro[off+8:off+16])
    if rodata_start <= ptr < rodata_end and 4 <= length <= 100:
        start = ptr - rodata_start
        print(rodata[start:start+length])
```

Điều này đặc biệt hữu ích khi phân tích ngược firmware vì các chuỗi Rust được khôi phục thường tiết lộ **các route HTTP, tên RPC, thông báo log, câu lệnh assertion, tên tệp, khóa cấu hình, trình xử lý lệnh và logic liên quan đến xác thực**.

Nếu Ghidra bỏ sót các chuỗi đó, hãy chạy một script/plugin tùy chỉnh áp dụng cùng heuristic và tạo dữ liệu chuỗi tại các offset `.rodata` được tham chiếu. Các công cụ `rust-strings` và `RustStrings.py` đã được công bố của Pen Test Partners là tài liệu tham khảo hữu ích để điều chỉnh ý tưởng này cho các **kích thước từ, thứ tự byte và bố cục section** khác.<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

## **Delphi**

Đối với các tệp nhị phân được biên dịch bằng Delphi, bạn có thể sử dụng [https://github.com/crypto2011/IDR](https://github.com/crypto2011/IDR)

Nếu cần phân tích ngược một tệp nhị phân Delphi, tôi khuyên bạn nên sử dụng plugin IDA [https://github.com/Coldzer0/IDA-For-Delphi](https://github.com/Coldzer0/IDA-For-Delphi)

Nhấn **Alt+F7** trong IDA để tải plugin Python, sau đó chọn tệp plugin.

Plugin này sẽ thực thi tệp nhị phân và phân giải động tên hàm khi bắt đầu gỡ lỗi. Sau khi bắt đầu gỡ lỗi, hãy nhấn nút Start lần nữa (nút màu xanh lá hoặc f9) và một breakpoint sẽ được kích hoạt ở đầu mã thực.

Nếu bạn nhấn một nút trong ứng dụng đồ họa, trình gỡ lỗi có thể dừng tại hàm được nút đó gọi.

## Golang

Đối với các tệp nhị phân Go thông thường, [IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) có thể khôi phục các cấu trúc runtime và cải thiện tên hàm trong IDA. Tải plugin Python này bằng **Alt+F7**.

Nếu cần phân tích ngược một tệp nhị phân Golang, tôi khuyên bạn nên sử dụng plugin IDA [https://github.com/sibears/IDAGolangHelper](https://github.com/sibears/IDAGolangHelper)

Nhấn **Alt+F7** trong IDA để tải plugin Python, sau đó chọn tệp plugin.

Plugin này sẽ phân giải tên các hàm.

### <span class="translation-source-anchor" id="recover-metadata-without-the-symbol-table"></span>Khôi phục metadata mà không cần bảng symbol

Một tệp thực thi Go đã bị loại bỏ symbol vẫn cần metadata runtime để ánh xạ program counter tới các hàm. [GoReSym](https://github.com/mandiant/GoReSym) định vị và phân tích cú pháp các cấu trúc như `pclntab` và `moduledata` bằng mã được phát triển từ runtime Go. Công cụ này có thể khôi phục ranh giới hàm, tên, đường dẫn mã nguồn, kiểu dữ liệu và thông tin bản dựng mà không cần dựa vào bảng symbol thông thường.<sup>[[9]](#references)[[13]](#references)</sup>

```bash
GoReSym.exe -t -d -p /path/to/sample.exe > goresym.json
```

Một trình làm rối mã có thể giữ cho các cấu trúc đó vẫn sử dụng được trong khi thay thế các tên đã khôi phục. Chẳng hạn, Garble băm các định danh và đường dẫn gói, đồng thời loại bỏ thông tin build, module và debug.<sup>[[12]](#references)</sup> Token gói đã bị làm rối phải nhất quán giữa các hàm thuộc gói đó. Nhóm các hàm theo token lặp lại, suy luận một gói từ các hàm được gọi, chuỗi và API của nó, rồi áp dụng nhãn gói đó cho toàn bộ nhóm.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recover-garble-names-with-goresolver"></span>Khôi phục tên Garble bằng GoResolver

[GoResolver](https://github.com/volexity/GoResolver) kết hợp trích xuất ký hiệu runtime với việc tạo tham chiếu sạch và đối chiếu đồ thị luồng điều khiển (CFG). Hãy làm theo trình tự này:<sup>[[10]](#references)[[13]](#references)</sup>

1. **Xác định phiên bản trình biên dịch.** Trước tiên, hãy thử `BuildInfo` và các chuỗi phiên bản được nhúng. Nếu trình làm rối mã đã xóa chúng, hãy so sánh các phần của runtime Go đi kèm với các runtime tham chiếu có phiên bản. Trong các thử nghiệm của Volexity, khoảng `2%` runtime là đủ để phân biệt các phiên bản Go chính. Hãy xem đây là một tối ưu hóa dựa trên thực nghiệm, không phải ngưỡng phổ quát.<sup>[[13]](#references)</sup>
2. **Tạo các bản tham chiếu phù hợp.** Tạo các binary sạch cho phiên bản Go đã xác định, kiến trúc đích và các thư viện có khả năng được sử dụng. Việc khớp toolchain giúp giảm khác biệt CFG do trình biên dịch tạo ra.<sup>[[10]](#references)[[13]](#references)</sup>
3. **So sánh các hàm.** GoGrapher đối chiếu CFG của các hàm và xuất điểm số đã chuẩn hóa từ `0.0` đến `1.0`. Việc đối chiếu khối cơ bản dựa trên phép so sánh có trọng số giữa các lệnh tương tự. Các kết quả khớp có độ tin cậy cao ánh xạ các hàm đã được ngẫu nhiên hóa sang phần triển khai sạch. Các kết quả khớp yếu hơn vẫn có thể xác định gói hoặc module.<sup>[[8]](#references)[[11]](#references)[[13]](#references)</sup>
4. **Xác thực và nhập.** Xác nhận các tên được đề xuất bằng quan hệ gọi hàm, hằng số, chuỗi và tác dụng phụ, sau đó nhập báo cáo JSON bằng plugin GoResolver cho IDA hoặc Ghidra.<sup>[[10]](#references)[[13]](#references)</sup>

Cài đặt toolchain và chạy trình trích xuất kết hợp với bộ đối chiếu đồ thị:<sup>[[10]](#references)</sup>

```bash
python3 -m venv goresolver-env
source goresolver-env/bin/activate
pip install goresolver

# Automatic Go-version detection and reference selection
goresolver resolve -o report.json /path/to/sample.exe

# Override the version/libraries and confidence threshold when known
goresolver resolve -v go1.23.4 -l os/exec net/http \
  -t 0.9 -o report.json /path/to/sample.exe
```

Ngưỡng khớp đáng kể mặc định là `0.9`. Các tùy chọn `--extract` và `--graph` có thể tách riêng từng giai đoạn, trong khi mặc định chạy cả hai vì metadata runtime được khôi phục và bằng chứng CFG bổ trợ cho nhau.<sup>[[10]](#references)</sup> Điểm CFG mang tính heuristic: nội tuyến hóa, cờ build, kiến trúc và khác biệt phiên bản thư viện có thể làm thay đổi hình dạng đồ thị, vì vậy hãy giữ nguyên các hàm chưa phân giải thay vì gán tên với độ tin cậy thấp.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-the-go-string-table"></span>Khôi phục bảng chuỗi Go

Các binary Go đặt byte chuỗi từ mọi package được liên kết vào một bảng liên tục. Các mục không được kết thúc bằng NUL và cấu trúc runtime không cung cấp địa chỉ cơ sở hoặc kích thước của bảng. Tuy nhiên, trình biên dịch sắp xếp các mục trước tiên theo độ dài rồi theo thứ tự bảng chữ cái trên các hệ điều hành và kiến trúc. Vì vậy, sau khi tìm được một mục, nhà phân tích có thể lần theo các mục liền kề và dùng các tham chiếu chéo dữ liệu để liên kết chuỗi với mã.<sup>[[15]](#references)</sup>

[GoStringExtractor](https://github.com/volexity/GoStringExtractor) tự động hóa quy trình này trong IDA Pro và Ghidra. Trước tiên, hãy để quá trình phân tích tự động hoàn tất vì plugin dựa vào các tham chiếu chéo đến phân đoạn dữ liệu. Điểm neo mặc định là chuỗi runtime `entersyscall`, sau đó công cụ có thể quét theo một trong hai hướng, xác định các chuỗi được khôi phục trong cơ sở dữ liệu và xuất ánh xạ JSON từ chuỗi đến các hàm tham chiếu đến chuỗi đó.<sup>[[14]](#references)</sup>

Lọc báo cáo theo package của hàm tham chiếu để tách mã ứng dụng hoặc mã malware khỏi phần nhiễu của thư viện được liên kết. Kỹ thuật này không thể khôi phục các literal bị phá hủy bởi quá trình làm rối như phép biến đổi `-literals` của Garble. Tuy nhiên, kỹ thuật vẫn có thể sắp xếp các chuỗi runtime còn không bị làm rối.<sup>[[14]](#references)[[15]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-go-runtime-types"></span>Khôi phục kiểu dữ liệu runtime của Go

Go nhúng thông tin kiểu runtime được các tính năng như thu gom rác sử dụng. Khi thông tin build bị loại bỏ hoặc trình dịch ngược không phân tích metadata này, các lệnh có thể trông như đang tải các địa chỉ dữ liệu tùy ý và vùng đích vẫn không có kiểu. Khôi phục metadata sẽ biến các địa chỉ đó thành tham chiếu kiểu dễ đọc và giúp hiểu rõ hơn về các khả năng của package.<sup>[[15]](#references)</sup>

[GoResolver](https://github.com/volexity/GoResolver) có thể trích xuất symbol và phân tích kiểu runtime thành báo cáo JSON. CLI hiện tại sử dụng lệnh con `resolve`:<sup>[[10]](#references)</sup>

```bash
pip install goresolver
goresolver resolve -x -y -o report.json sample_bin.exe
```

Tùy chọn `-y`/`--types` bật tính năng phân tích kiểu. Nhập báo cáo bằng plugin IDA Pro hoặc Ghidra của GoResolver để định nghĩa các kiểu đã khôi phục và áp dụng các tham chiếu của chúng trong cơ sở dữ liệu phân tích. Trong định dạng báo cáo được giới thiệu cùng tính năng này, nếu bỏ qua `-y`, các trường địa chỉ RTTI và kiểu đã khôi phục sẽ có giá trị null.<sup>[[10]](#references)[[15]](#references)</sup>

GoResolver hỗ trợ các mẫu PE, ELF và Mach-O cho x86, AMD64, ARM và ARM64, vì vậy có thể áp dụng cùng quy trình cho các tệp nhị phân Go trên Windows, Linux và macOS.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="compiled-python"></span>Python đã biên dịch

Trong trang này, bạn có thể tìm hiểu cách lấy mã Python từ một tệp nhị phân Python ELF/EXE đã biên dịch:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## GBA - Game Boy Advance

Nếu bạn có được **tệp nhị phân** của một trò chơi GBA, bạn có thể dùng các công cụ khác nhau để **giả lập** và **gỡ lỗi** trò chơi:

- [**no$gba**](https://problemkaputt.de/gba.htm) (_Tải xuống phiên bản debug_) - Có trình gỡ lỗi với giao diện
- [**mgba** ](https://mgba.io)- Có trình gỡ lỗi CLI
- [**gba-ghidra-loader**](https://github.com/pudii/gba-ghidra-loader) - Plugin Ghidra
- [**GhidraGBA**](https://github.com/SiD3W4y/GhidraGBA) - Plugin Ghidra

Trong [**no$gba**](https://problemkaputt.de/gba.htm), tại _**Options --> Emulation Setup --> Controls**_, bạn có thể xem cách nhấn các **nút** của Game Boy Advance

![cấu hình điều khiển no$gba hiển thị các phím tương ứng với nút Game Boy Advance](<../../images/image (581).png>)

Khi được nhấn, mỗi **phím có một giá trị** để nhận diện:

```
A = 1
B = 2
SELECT = 4
START = 8
RIGHT = 16
LEFT = 32
UP = 64
DOWN = 128
R = 256
L = 256
```

Vì vậy, trong loại chương trình này, phần đáng chú ý sẽ là **cách chương trình xử lý dữ liệu đầu vào của người dùng**. Tại địa chỉ **0x4000130**, bạn sẽ tìm thấy hàm thường gặp: **KEYINPUT**.

![Ghidra hiển thị tệp nhị phân GBA tham chiếu đến KEYINPUT tại địa chỉ 0x4000130](<../../images/image (447).png>)

Trong hình trước, bạn có thể thấy hàm được gọi từ **FUN_080015a8** (các địa chỉ: _0x080015fa_ và _0x080017ac_).

Trong hàm đó, sau một số thao tác khởi tạo (không quan trọng):

```c
void FUN_080015a8(void)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  ushort uVar4;
  int iVar5;
  ushort *puVar6;
  undefined *local_2c;

  DISPCNT = 0x1140;
  FUN_08000a74();
  FUN_08000ce4(1);
  DISPCNT = 0x404;
  FUN_08000dd0(&DAT_02009584,0x6000000,&DAT_030000dc);
  FUN_08000354(&DAT_030000dc,0x3c);
  uVar4 = DAT_030004d8;
```

Tìm thấy đoạn mã này:

```c
  do {
    DAT_030004da = uVar4; //This is the last key pressed
    DAT_030004d8 = KEYINPUT | 0xfc00;
    puVar6 = &DAT_0200b03c;
    uVar4 = DAT_030004d8;
    do {
      uVar2 = DAT_030004dc;
      uVar1 = *puVar6;
      if ((uVar1 & DAT_030004da & ~uVar4) != 0) {
```

Điều kiện if cuối cùng kiểm tra xem **`uVar4`** có nằm trong **last Keys** và không phải là phím hiện tại hay không; đây cũng được gọi là nhả một nút (phím hiện tại được lưu trong **`uVar1`**).

```c
        if (uVar1 == 4) {
          DAT_030000d4 = 0;
          uVar3 = FUN_08001c24(DAT_030004dc);
          FUN_08001868(uVar2,0,uVar3);
          DAT_05000000 = 0x1483;
          FUN_08001844(&DAT_0200ba18);
          FUN_08001844(&DAT_0200ba20,&DAT_0200ba40);
          DAT_030000d8 = 0;
          uVar4 = DAT_030004d8;
        }
        else {
          if (uVar1 == 8) {
            if (DAT_030000d8 == 0xf3) {
              DISPCNT = 0x404;
              FUN_08000dd0(&DAT_02008aac,0x6000000,&DAT_030000dc);
              FUN_08000354(&DAT_030000dc,0x3c);
              uVar4 = DAT_030004d8;
            }
          }
          else {
            if (DAT_030000d4 < 8) {
              DAT_030000d4 = DAT_030000d4 + 1;
              FUN_08000864();
              if (uVar1 == 0x10) {
                DAT_030000d8 = DAT_030000d8 + 0x3a;
```

Trong đoạn mã trước, bạn có thể thấy chúng ta đang so sánh **uVar1** (vị trí chứa **giá trị của nút được nhấn**) với một số giá trị:

- Đầu tiên, nó được so sánh với **giá trị 4** (nút **SELECT**): Trong thử thách, nút này xóa màn hình
- Sau đó, giá trị được so sánh với **8** (nút **START**); trong thử thách này, nhánh đó kiểm tra xem mã đã nhập có hợp lệ hay không.
  - Trong trường hợp này, biến **`DAT_030000d8`** được so sánh với 0xf3 và nếu giá trị bằng nhau thì một số mã sẽ được thực thi.
- Trong mọi trường hợp khác, một bộ đếm (`DAT_030000d4`) được kiểm tra và tăng lên.\
  Khi bộ đếm nhỏ hơn 8, các giá trị của những phím được nhấn sẽ được cộng dồn vào `DAT_030000d8`.

Vì vậy, trong thử thách này, khi biết giá trị của các nút, bạn cần **nhấn một tổ hợp có độ dài nhỏ hơn 8 sao cho tổng của các giá trị đó bằng 0xf3.**

**Tài liệu tham khảo cho hướng dẫn này:** [bài viết hướng dẫn giải thử thách Nostalgia đã lưu trữ](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/).<sup>[[6]](#references)</sup>

## Game Boy


{{#ref}}
https://www.youtube.com/watch?v=VVbRe7wr3G4
{{#endref}}

## <span class="translation-source-anchor" id="courses"></span>Các khóa học

- [https://github.com/0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering)
- [https://github.com/malrev/ABD](https://github.com/malrev/ABD) (Khử làm rối nhị phân)

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Đơn giản hóa việc làm rối MBA bằng CoBRA](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/)
- [2] [Kho lưu trữ CoBRA của Trail of Bits](https://github.com/trailofbits/CoBRA)
- [3] [Giải mã chuỗi Rust - Pen Test Partners](https://www.pentestpartners.com/security-blog/decoding-rust-strings/)
- [4] [pentestpartners/reverse-engineering - rust-strings](https://github.com/pentestpartners/reverse-engineering/blob/main/rust-strings)
- [5] [pentestpartners/reverse-engineering - RustStrings.py](https://github.com/pentestpartners/reverse-engineering/blob/main/RustStrings.py)
- [6] [Nostalgia - hướng dẫn dịch ngược GBA (đã lưu trữ)](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)
- [7] [Đánh bại kỹ thuật dịch ngược có hỗ trợ AI, hoặc ít nhất là cố gắng](http://blog.quarkslab.com/defeating-ai-assisted-reverse-engineering-or-at-least-trying-to.html)
- [8] [Phương pháp so sánh đồ thị luồng điều khiển dựa trên việc so khớp các khối cơ bản](https://www.ijcse.com/docs/INDJCSE20-11-03-237.pdf)
- [9] [Mandiant GoReSym](https://github.com/mandiant/GoReSym)
- [10] [Kho lưu trữ GoResolver của Volexity](https://github.com/volexity/GoResolver)
- [11] [Volexity GoGrapher](https://github.com/volexity/GoGrapher)
- [12] [Cơ chế làm rối Garble](https://github.com/burrowers/garble#mechanism)
- [13] [GoResolver: Sử dụng độ tương đồng của đồ thị luồng điều khiển để tự động khử làm rối các tệp nhị phân Golang](https://volexity.com/blog/2025/04/01/goresolver-using-control-flow-graph-similarity-to-deobfuscate-golang-binaries-automatically)
- [14] [Kho lưu trữ GoStringExtractor của Volexity](https://github.com/volexity/GoStringExtractor)
- [15] [Go Get 'Em: Các bản cập nhật cho bộ công cụ Golang của Volexity](https://www.volexity.com/blog/2025/08/11/go-get-em-updates-to-volexity-golang-tooling/)
- [16] [REA: Dịch ngược mọi thứ](https://github.com/morluto/rea)
- [17] [Phân tích mã được quản lý của REA](https://github.com/morluto/rea/blob/main/docs/managed-code-analysis.md)
- [18] [Hướng dẫn về CLI và bằng chứng của REA](https://github.com/morluto/rea/blob/main/docs/cli.md)
- [19] [DispatchThis: Quy trình làm phẳng luồng điều khiển trong Binary Ninja](https://github.com/YungBinary/DispatchThis)
- [20] [eSentire: Xâm nhập PaperCut MF Zero-Day, Java Loader, Web Shell và AdaptixC2](https://esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578)
- [21] [README của IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)
- [22] [Triển khai máy chủ bridge của IDA](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/ID_Server.py)
- [23] [Triển khai máy chủ bridge của Ghidra](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/Ghidra_Server.py)
- [24] [Oracle - InetSocketAddress(int) liên kết với địa chỉ wildcard](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/InetSocketAddress.html)
- [25] [gore: Bộ công cụ dịch ngược Godot](https://github.com/figurophobia/gore)
- [26] [Triển khai khôi phục khóa của gore](https://github.com/figurophobia/gore/blob/master/src/keyfind.rs)
- [27] [Định dạng blob đã mã hóa của gore](https://github.com/figurophobia/gore/blob/master/src/crypto.rs)
- [28] [Triển khai lệnh và khôi phục của gore](https://github.com/figurophobia/gore/blob/master/src/main.rs)

{{#include ../../banners/hacktricks-training.md}}
