# <span class="translation-source-anchor" id="windows-artifacts"></span>Hiện vật Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>Hiện vật Windows chung

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Thông báo Windows 10

Cơ sở dữ liệu thông báo của từng người dùng nằm trong `%LOCALAPPDATA%\Microsoft\Windows\Notifications` (ví dụ: `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`). Các bản phát hành Windows 10 đời đầu sử dụng `appdb.dat`; Bản cập nhật Anniversary (1607) đã giới thiệu `wpndatabase.db`. Cơ sở dữ liệu SQLite có bảng `Notification` chứa tải trọng thông báo và các trường thời gian, mặc dù dữ liệu được lưu giữ và khả dụng thay đổi tùy theo bản phát hành và chính sách dọn dẹp.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>Dòng thời gian

Windows Timeline là tính năng lưu lịch sử hoạt động, có thể chứa bản ghi về các ứng dụng được hỗ trợ, tài liệu và hoạt động khác của người dùng; phạm vi dữ liệu phụ thuộc vào ứng dụng và phiên bản Windows.<sup>[[4]](#references)</sup>

Cơ sở dữ liệu nằm tại `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`. Có thể mở cơ sở dữ liệu này bằng SQLite hoặc phân tích cú pháp bằng [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd), sau đó xem lại kết quả bằng [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Ảnh chụp nhanh Windows Recall (PC Copilot+)

Recall được bật theo lựa chọn trên các PC Copilot+ chạy Windows 11 được hỗ trợ. Các bản dựng hiện tại mã hóa ảnh chụp nhanh và chỉ mục bằng khóa gắn với Windows Hello và vùng bảo mật VBS. Không coi bản sao ngoại tuyến của kho dữ liệu là cơ sở dữ liệu SQLite dạng văn bản thuần; bản xem trước năm 2024 và thiết kế đã phát hành có các đặc tính truy cập khác nhau.<sup>[[77]](#references)</sup>

Trong **phiên Recall đang hoạt động và được bật**, tiến trình kết xuất `AIXHost.exe` của cùng người dùng là một bề mặt truy cập khác. Bằng chứng khái niệm TotalRecall Reloaded chèn một DLL vào tiến trình đó và gọi các giao diện COM của Recall. Việc trích xuất toàn bộ lịch sử vẫn yêu cầu người dùng xác thực bằng Windows Hello; đây không phải là giải mã ngoại tuyến hay cách vượt qua Hello. Nhà nghiên cứu ghi lại công cụ trên Windows 11 ARM64, vì vậy hãy xác minh khả năng tương thích với bản dựng mục tiêu trước khi sử dụng.<sup>[[78]](#references)[[77]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth` dùng `GetRecentCaptureThumbnail` để yêu cầu bản kết xuất lớn của ảnh chụp mới nhất mà không cần Hello. Sau khi được cấp quyền, `--wait` có thể trích xuất ảnh chụp màn hình, văn bản OCR và siêu dữ liệu của từng ảnh chụp, bao gồm ngữ cảnh ứng dụng và cửa sổ. Kết quả được ghi vào thư mục `extraction_*` có tên kèm dấu thời gian. Đây là những phát hiện phụ thuộc vào bản dựng, dựa trên bằng chứng khái niệm, không đảm bảo rằng Recall đã được bật hoặc mọi màn hình đều được chụp lại.<sup>[[78]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Trạng thái phiên Notepad trên Windows 11 (văn bản chưa lưu)

Trên các bản dựng Windows 11 đã bật khôi phục tab/phiên, Notepad dạng gói lưu trạng thái riêng cho từng người dùng tại `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\`. `TabState\{GUID}.bin` có thể chứa văn bản từ tab chưa lưu hoặc các chỉnh sửa chưa lưu trong tab gắn với tệp, ngay cả khi văn bản đó không có trong tệp đã lưu. `WindowState` xác định thứ tự các tab đang mở và tab hiện hoạt. Điều này khiến các tệp trạng thái trở thành nguồn hữu ích sau khi đã truy cập để tìm ghi chú nháp, tập lệnh và bí mật vô tình được dán vào; điều này không giống với [cách trích xuất bộ nhớ Notepad kiểu cũ](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text).<sup>[[79]](#references)</sup>

Sao chép **toàn bộ** các thư mục `TabState` và `WindowState` trước khi mở, đóng hoặc chỉnh sửa Notepad: những thao tác đó có thể ghi đẩy hoặc xóa các đoạn chỉnh sửa chưa lưu.<sup>[[79]](#references)</sup> Sau đó, phân tích các bản sao ngoại tuyến bằng [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library), công cụ này xuất CSV cho trạng thái tab/cửa sổ và, trong bản dựng không tối giản, tạo hình ảnh trực quan của các đoạn chỉnh sửa.<sup>[[80]](#references)</sup> Kiểm tra cả nội dung tab được khôi phục lẫn các đoạn chỉnh sửa: văn bản đã xóa vẫn có thể còn trong các đoạn sau, trong khi tab hiện tại trông vô hại.<sup>[[79]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

Kiểm tra **phiên bản ứng dụng và cài đặt** Notepad trước khi diễn giải việc không tìm thấy dữ liệu: tính năng lưu trạng thái phiên có thể đã bị tắt.<sup>[[79]](#references)</sup> Trong các tab được định dạng Markdown, nội dung hiện tại được lưu mà không có những đoạn chưa lưu ghi lại từng lần nhấn phím trước đó, nên không thể phát lại quá trình chỉnh sửa.<sup>[[82]](#references)</sup> Nghiên cứu về Notepad 11.2508.38.0 cũng cho thấy các tab tệp đã lưu không còn hiển thị các trường `file_content`, hàm băm và thời điểm ghi gần nhất trước đây; đừng cho rằng mọi bản dựng đều giữ lại toàn bộ tệp đã lưu.<sup>[[81]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS (Luồng dữ liệu thay thế)

Các tệp tải xuống từ bên ngoài ranh giới tin cậy cục bộ có thể chứa **luồng dữ liệu thay thế `Zone.Identifier`**, ghi lại thông tin vùng và có thể bao gồm siêu dữ liệu nguồn gốc như URL. Sự hiện diện và các trường dữ liệu phụ thuộc vào chương trình tạo tệp và chính sách hệ thống.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**Bản sao lưu tệp**

### <span class="translation-source-anchor" id="recycle-bin"></span>Thùng rác

Trên Vista trở lên, có thể tìm thấy **Thùng rác** trong thư mục **`$Recycle.bin`** ở thư mục gốc của ổ đĩa (ví dụ: `C:\$Recycle.bin`).\
Khi một tệp bị xóa trong thư mục này, 2 tệp cụ thể sẽ được tạo:

- `$I{id}`: Thông tin tệp, bao gồm thời điểm xóa và đường dẫn ban đầu
- `$R{id}`: Nội dung của tệp

![Bản sao lưu tệp - Thùng rác: $R{id}: Nội dung của tệp](<../../../images/image (1029).png>)

Khi có các tệp này, bạn có thể dùng [**Rifiuti2**](https://github.com/abelcheung/rifiuti2) để trích xuất đường dẫn ban đầu và thời điểm xóa (hãy dùng phiên bản phù hợp với bản phát hành Windows mục tiêu).<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![Bản sao lưu tệp - Thùng rác: rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>Bản sao bóng của ổ đĩa

Dịch vụ Volume Shadow Copy (VSS) có thể tạo các bản sao bóng theo thời điểm của ổ đĩa trong khi tệp đang được sử dụng; bản sao bóng không thay thế được ảnh pháp chứng.<sup>[[8]](#references)</sup>

Siêu dữ liệu của bản sao thường gắn với `\System Volume Information` ở thư mục gốc của ổ đĩa; các mã định danh sẽ khác nhau tùy hệ thống:

![Thùng rác - Bản sao bóng của ổ đĩa: Các bản sao lưu này thường nằm trong System Volume Information ở thư mục gốc của hệ thống tệp và tên được tạo thành từ các UID hiển thị trong...](<../../../images/image (94).png>)

Sau khi gắn ảnh bằng một công cụ gắn ảnh pháp chứng phù hợp, [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html) có thể liệt kê các ảnh chụp nhanh VSS hiện có và duyệt hoặc sao chép tệp từ đó.<sup>[[9]](#references)</sup>

![Thùng rác - Bản sao bóng của ổ đĩa: Sau khi gắn ảnh pháp chứng bằng ArsenalImageMounter, có thể dùng công cụ ShadowCopyView để kiểm tra bản sao bóng và thậm chí trích xuất các tệp...](<../../../images/image (576).png>)

Cấu hình trình ghi registry VSS bao gồm `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore`, có thể chỉ định các tệp và khóa bị loại trừ khỏi bản sao lưu:<sup>[[10]](#references)[[11]](#references)</sup>

![Thùng rác - Bản sao bóng của ổ đĩa: Mục đăng ký HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore chứa các tệp và khóa không cần sao lưu](<../../../images/image (254).png>)

Khóa `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS` cũng chứa cấu hình dịch vụ VSS.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Tệp được Office tự động lưu

Vị trí AutoRecover thay đổi tùy theo ứng dụng Office, phiên bản và cấu hình. Với Word, Microsoft ghi nhận `%APPDATA%\Microsoft\Word` là vị trí mặc định; hãy kiểm tra cài đặt ứng dụng để biết đường dẫn đang hoạt động.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>Shell Item

Shell item là một mục chứa thông tin về cách truy cập một tệp khác.

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>Tài liệu gần đây (LNK)

Windows thường tạo lối tắt cho mục gần đây khi người dùng mở hoặc truy cập một mục theo cách khác:

- Win7-Win10: `%APPDATA%\Microsoft\Windows\Recent\`
- Office: `%APPDATA%\Microsoft\Office\Recent\`

Việc truy cập thư mục cũng có thể tạo liên kết cho thư mục đó và các thư mục cha liên quan.

Các tệp liên kết này có thể chứa loại mục tiêu, thời gian MAC của mục tiêu, thông tin ổ đĩa và đường dẫn mục tiêu. Siêu dữ liệu đó có thể giúp xác định một mục tiêu đã bị xóa, nhưng bản thân dấu vết này không chứng minh rằng một người dùng cụ thể đã mở mục tiêu đó.<sup>[[13]](#references)[[14]](#references)</sup>

Dấu thời gian hệ thống tệp của chính tệp LNK và dấu thời gian mục tiêu được nhúng trong tệp là hai thứ riêng biệt. Không nên coi thời điểm tạo liên kết là lần sử dụng đầu tiên hoặc thời điểm sửa đổi liên kết là lần sử dụng cuối cùng nếu không có dấu vết khác xác nhận; định dạng này lưu dấu thời gian mục tiêu riêng biệt với dấu thời gian của tệp liên kết.<sup>[[13]](#references)[[14]](#references)</sup>

Liên kết [**LinkParser**](http://4discovery.com/our-tools/) hiện có được giữ lại như một tùy chọn lịch sử, nhưng không tìm thấy tài liệu của công cụ này trong quá trình đánh giá. Để dùng trình phân tích cú pháp dòng lệnh có tài liệu hướng dẫn, hãy dùng [**LECmd**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

Các công cụ này thường hiển thị hai nhóm dấu thời gian:

- **Dấu thời gian mục tiêu:**
  1. Ngày sửa đổi tệp
  2. Ngày truy cập tệp
  3. Ngày tạo tệp
- **Dấu thời gian của tệp liên kết:**
  1. Ngày sửa đổi liên kết
  2. Ngày truy cập liên kết
  3. LinkCreationDate.

Bộ đầu tiên đề cập đến mục tiêu; bộ thứ hai đề cập đến chính tệp LNK. Hãy diễn giải cả hai dựa trên tài liệu của trình phân tích cú pháp và ngữ cảnh hệ thống tệp.<sup>[[14]](#references)[[15]](#references)</sup>

Bạn có thể lấy thông tin tương tự bằng cách chạy công cụ CLI của Windows: [**LECmd.exe**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

Trong trường hợp này, thông tin sẽ được lưu trong một tệp CSV.

### <span class="translation-source-anchor" id="jumplists"></span>Danh sách Jump List

Jump List là danh sách theo từng ứng dụng gồm các mục gần đây hoặc dành riêng cho tác vụ, có thể là tự động hoặc tùy chỉnh.<sup>[[13]](#references)</sup>

Jump List tự động được lưu trong `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\` và có tên như `{id}.automaticDestinations-ms`, trong đó ID xác định ứng dụng.

Jump List tùy chỉnh được lưu trong `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\`; ứng dụng kiểm soát các mục tác vụ hoặc mục nhập mà nó tạo.

Thời điểm tạo và sửa đổi của hệ thống tệp mô tả tệp Jump List, không tự động cho biết lần truy cập đầu tiên và cuối cùng vào từng mục tiêu được liệt kê. Hãy đối chiếu các mục đã phân tích với dấu thời gian của tệp và các tạo tác khác.<sup>[[13]](#references)</sup>

Bạn có thể kiểm tra Jump List bằng [**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)</sup>

![Tài liệu gần đây (LNK) - Jump List: Bạn có thể kiểm tra các Jump List bằng JumplistExplorer](<../../../images/image (168).png>)

(_Lưu ý rằng dấu thời gian do JumplistExplorer cung cấp liên quan đến chính tệp Jump List_)

### <span class="translation-source-anchor" id="shellbags"></span>Shellbag

[**Theo liên kết này để tìm hiểu shellbag là gì.**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Việc sử dụng USB trên Windows

Đôi khi có thể kiểm chứng việc sử dụng USB thông qua các tạo tác được tạo khi truy cập tệp từ phương tiện lưu trữ di động, bao gồm:

- Thư mục Tệp gần đây của Windows
- Thư mục Tệp gần đây của Microsoft Office
- Jump List

Các công cụ như [**USBDetective**](https://usbdetective.com) đối chiếu những tạo tác này với bản ghi thiết bị USB, nhưng việc có sẵn tạo tác phụ thuộc vào phiên bản Windows và ứng dụng.<sup>[[18]](#references)</sup>

Trong các thử nghiệm được ghi nhận với quy trình MTP trên Windows XP và Windows 7, một số tệp LNK trỏ đến thư mục `WPDNSE` thay vì đường dẫn ban đầu.<sup>[[16]](#references)</sup>

![Shellbag - Việc sử dụng USB trên Windows: Lưu ý rằng thay vì trỏ đến đường dẫn ban đầu, một số tệp LNK lại trỏ đến thư mục WPDNSE](<../../../images/image (218).png>)

Nghiên cứu đó ghi nhận các bản sao trong `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}`; trong các thử nghiệm, nội dung tạm thời không còn sau khi khởi động lại, và GUID có thể được đối chiếu với dữ liệu shellbag. Hãy xem đây là hành vi phụ thuộc vào hệ điều hành, thiết bị và ứng dụng, chứ không phải quy luật phổ quát.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>Thông tin sổ đăng ký

[Hãy xem trang này để tìm hiểu](interesting-windows-registry-keys.md#usb-information) những khóa registry nào chứa thông tin hữu ích về các thiết bị USB đã kết nối.

### setupapi

Trên Vista trở lên, hãy kiểm tra `C:\Windows\inf\setupapi.dev.log` để tìm hoạt động cài đặt thiết bị. Tiêu đề phần có chứa dấu thời gian `Section start`; chúng ghi lại quá trình xử lý thiết lập và nên được đối chiếu với bằng chứng kết nối khác, thay vì xem là thời điểm cắm thiết bị vật lý chính xác.<sup>[[17]](#references)</sup>

![Thông tin Registry - setupapi: Kiểm tra tệp C: Windows inf setupapi.dev.log để xem dấu thời gian về thời điểm kết nối USB được thực hiện (tìm Section start)](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### USB Detective

Có thể sử dụng [**USBDetective**](https://usbdetective.com) để lấy thông tin về các thiết bị USB đã được kết nối với một ảnh đĩa.<sup>[[18]](#references)</sup>

![setupapi - USB Detective: Có thể sử dụng USBDetective để lấy thông tin về các thiết bị USB đã được kết nối với một ảnh đĩa](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>Dọn dẹp Plug and Play

Tác vụ đã lên lịch có tên `Plug and Play Cleanup` sẽ xóa các phiên bản trình điều khiển lỗi thời. Một định nghĩa tác vụ Windows 10 do Adam Harrison ghi lại cũng nhắm đến các trình điều khiển không hoạt động trong 30 ngày, vì vậy bằng chứng về trình điều khiển thiết bị tháo rời có thể bị dọn dẹp; hãy xác nhận định nghĩa tác vụ trên máy và phiên bản Windows trước khi khái quát hành vi này.<sup>[[1]](#references)</sup>

Tác vụ nằm tại đường dẫn sau: `C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`.

![Định nghĩa XML của tác vụ đã lên lịch Windows Plug and Play Cleanup](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**Các thành phần và cài đặt chính của tác vụ:**

- **pnpclean.dll**: DLL này chịu trách nhiệm thực hiện quá trình dọn dẹp.
- **UseUnifiedSchedulingEngine**: Được đặt thành `TRUE`, cho biết đang sử dụng công cụ lập lịch tác vụ chung.
- **Cài đặt bảo trì**:
  - **Period ('P1M')**: Chỉ thị Trình lập lịch tác vụ khởi chạy tác vụ dọn dẹp hằng tháng trong quá trình bảo trì Tự động thông thường.
  - **Deadline ('P2M')**: Chỉ thị Trình lập lịch tác vụ chạy tác vụ trong quá trình bảo trì Tự động khẩn cấp nếu tác vụ không thành công trong hai tháng liên tiếp.

Cấu hình này lên lịch bảo trì định kỳ và thử lại sau các lần thất bại liên tiếp; XML và hành vi cụ thể tùy thuộc vào phiên bản.<sup>[[1]](#references)</sup>

**Để biết thêm thông tin, hãy xem:** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>Email

Email chứa **2 phần đáng chú ý: tiêu đề và nội dung** . Trong **tiêu đề** , bạn có thể tìm thấy những thông tin như:

- **Ai** đã gửi email (địa chỉ email, IP, máy chủ thư đã chuyển tiếp email)
- **Khi nào** email được gửi

Ngoài ra, các tiêu đề `References` và `In-Reply-To` có thể chứa ID thư được dùng để liên kết các thư trả lời với một cuộc hội thoại.<sup>[[76]](#references)</sup>

![Dọn dẹp Plug and Play - Email: Email được gửi khi nào](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Ứng dụng Thư Windows

Ứng dụng này lưu nội dung email trong các tệp văn bản hoặc HTML phụ theo những đường dẫn như `\Users\<username>\AppData\Local\Comms\Unistore\data\3\`; cấu trúc thư mục và tệp được đánh số chính xác có thể khác nhau tùy hiện vật.<sup>[[75]](#references)</sup>

**Siêu dữ liệu** của email và **danh bạ** có thể được tìm thấy trong **cơ sở dữ liệu ESE** `\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`.<sup>[[75]](#references)</sup>

`store.vol` sử dụng định dạng Extensible Storage Engine (ESE). Hãy thao tác trên một bản sao và dùng trình phân tích ESE như [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html); nếu công cụ yêu cầu phần mở rộng `.edb`, chỉ đổi tên bản sao, và xác minh lược đồ bảng trước khi dựa vào bảng `Message`.<sup>[[19]](#references)[[75]](#references)</sup>

### Microsoft Outlook

Khi kiểm tra các thuộc tính MAPI của Outlook, những thuộc tính chuẩn gồm có:

- `PidTagClientSubmitTime`: thời điểm UTC mà ứng dụng khách gửi thư.
- `PidTagConversationIndex`: vị trí tương đối của thư trong chuỗi hội thoại.
- `PidTagEntryId`: mã định danh của đối tượng thư.
- `PidTagMessageFlags`: các cờ trạng thái như đã gửi, đã đọc, chưa đọc hoặc có tệp đính kèm.
- `PidTagLastVerbExecuted`: thao tác cuối cùng được ghi nhận cho thư, chẳng hạn như mở, trả lời hoặc chuyển tiếp.<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Vị trí tệp dữ liệu Outlook thay đổi tùy theo phiên bản và loại tài khoản. Microsoft ghi lại các vị trí phổ biến sau cho tệp PST/OST:

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook` (WinXP)
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

Đường dẫn registry `HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` có thể cho biết hồ sơ Outlook và cấu hình tệp dữ liệu liên quan.

Tệp PST có thể chứa thư, danh bạ, dữ liệu lịch và các mục Outlook khác. Bạn có thể kiểm tra một bản sao bằng [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html).<sup>[[25]](#references)[[67]](#references)</sup>

![Ứng dụng Thư Windows - Microsoft Outlook: Bạn có thể mở tệp PST bằng công cụ Kernel PST Viewer](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Tệp OST của Microsoft Outlook

**Tệp OST** là bộ nhớ đệm cục bộ cho các tài khoản Exchange hoặc Microsoft 365; Chế độ Exchange được lưu vào bộ đệm không áp dụng cho tài khoản POP hoặc IMAP. Khoảng thời gian ngoại tuyến có thể cấu hình và thường mặc định là 12 tháng, trong khi giới hạn kích thước PST/OST là các cài đặt có thể cấu hình riêng. Có thể sử dụng [**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html) để xem tệp OST.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[68]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>Truy xuất tệp đính kèm

Có thể khôi phục các tệp đính kèm bị mất từ:

- Đối với cấu hình Outlook/IE cũ: `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- Đối với cấu hình Outlook/IE11 mới hơn: `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`.<sup>[[65]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Tệp MBOX của Thunderbird

**Thunderbird** lưu dữ liệu hồ sơ trong `%APPDATA%\Thunderbird\Profiles`; các thư mục thư thường dùng tệp mbox không có phần mở rộng trong các thư mục `Mail` hoặc `ImapMail` riêng cho từng tài khoản.<sup>[[29]](#references)[[30]](#references)</sup>

### <span class="translation-source-anchor" id="image-thumbnails"></span>Hình thu nhỏ

- **Windows XP**: Bản xem trước hình thu nhỏ thường được lưu trong các tệp `thumbs.db` riêng cho từng thư mục.
- **Thư mục mạng**: Tệp `thumbs.db` vẫn có thể được tạo cho thư mục UNC khi bật hành vi hình thu nhỏ tương ứng; đừng cho rằng mọi phiên bản Windows hoặc chính sách đều tạo tệp này.
- **Windows Vista trở lên**: Bộ nhớ đệm hình thu nhỏ của hệ thống được lưu tập trung trong `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer` với các tệp như **thumbcache_xxx.db**. [**Thumbsviewer**](https://thumbsviewer.github.io) có thể phân tích tệp `Thumbs.db` cũ, trong khi [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) có thể phân tích các cơ sở dữ liệu bộ nhớ đệm hình thu nhỏ hiện đại.<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

### <span class="translation-source-anchor" id="windows-registry-information"></span>Thông tin về Windows Registry

Windows Registry, nơi lưu trữ dữ liệu cấu hình hệ thống và người dùng, nằm trong các tệp hive tại:

- `%WINDIR%\System32\Config` dành cho các hive của máy tính hỗ trợ nhiều khóa con `HKEY_LOCAL_MACHINE`.
- `%USERPROFILE%\NTUSER.DAT` dành cho hive `HKEY_CURRENT_USER` của người dùng.
- Một số bản cài đặt Windows cũ có các bản sao trong `%WINDIR%\System32\Config\RegBack\`; Windows 10 phiên bản 1803 trở lên không tự động điền dữ liệu vào thư mục này trừ khi bật sao lưu định kỳ.<sup>[[34]](#references)[[35]](#references)</sup>
- Trên Windows hiện đại, dữ liệu shell và đăng ký lớp theo từng người dùng cũng thường được lưu trong `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat`.<sup>[[34]](#references)[[66]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>Công cụ

Một số công cụ hữu ích để phân tích các hive của registry; hãy xác nhận định dạng hive và phiên bản mà mỗi công cụ hỗ trợ trước khi tin cậy kết quả:

- **Registry Editor**: Công cụ này được cài sẵn trong Windows. Đây là giao diện đồ họa để duyệt Windows Registry của phiên làm việc hiện tại.
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md): Công cụ này cho phép tải tệp registry và duyệt nội dung bằng giao diện đồ họa. Công cụ cũng có các dấu trang làm nổi bật những khóa chứa thông tin đáng chú ý.
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0): Công cụ này cũng có giao diện đồ họa cho phép duyệt registry đã tải, đồng thời có các plugin làm nổi bật thông tin đáng chú ý trong registry đó.
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html): Một ứng dụng giao diện đồ họa khác có khả năng trích xuất thông tin từ hive registry đã tải.<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>Khôi phục phần tử đã xóa

Các ô hive đã xóa có thể vẫn còn cho đến khi vùng lưu trữ của chúng được tái sử dụng, nhưng khả năng khôi phục phụ thuộc vào trạng thái hive và trình phân tích cú pháp; hãy xem các khóa đã xóa được khôi phục là bằng chứng cần xác minh, chứ không phải bản ghi chắc chắn.

### <span class="translation-source-anchor" id="last-write-time"></span>Thời gian ghi lần cuối

Các khóa Registry có dấu thời gian ghi lần cuối; Windows cung cấp dấu thời gian này cho khóa hoặc bất kỳ mục giá trị nào của khóa, vì vậy một giá trị không nhất thiết có dấu thời gian sửa đổi riêng.<sup>[[69]](#references)</sup>

### SAM

Hive **SAM** chứa dữ liệu tài khoản người dùng và nhóm cục bộ, bao gồm các hàm băm mật khẩu được bảo vệ bằng thành phần khóa khởi động của hệ thống.<sup>[[38]](#references)[[39]](#references)</sup>

Trong `SAM\Domains\Account\Users`, bạn có thể lấy mã định danh tài khoản cùng một số trường đăng nhập và chính sách. Việc trích xuất hàm băm ngoại tuyến cũng cần hive `SYSTEM` để khôi phục thành phần khóa khởi động liên quan.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Các mục đáng chú ý trong Windows Registry


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>Các chương trình đã chạy

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Các tiến trình Windows cơ bản

[Bài viết về các tiến trình Windows phổ biến](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d) hiện có được giữ lại để đọc thêm; hãy đối chiếu mọi nhận định về hành vi tiến trình với tài liệu Windows hiện hành và bằng chứng tại máy.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Ứng dụng gần đây của Windows

Trên các phiên bản Windows 10 có cung cấp mục này, `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps` chứa các khóa con theo từng ứng dụng với những trường như thời gian sử dụng gần nhất và số lần khởi chạy; tạo tác này đã bị loại bỏ khỏi các bản phát hành sau, vì vậy hãy xác minh bản dựng mục tiêu.<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM (Bộ điều phối hoạt động nền)

Trên các hệ thống có cung cấp Bộ điều phối hoạt động nền, hãy kiểm tra `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` hoặc đường dẫn mới hơn `...\bam\State\UserSettings\{SID}`. Các giá trị được lập khóa theo SID người dùng và có thể chứa đường dẫn tệp thực thi được theo dõi cùng dữ liệu thực thi dạng FILETIME; tạo tác này phụ thuộc vào phiên bản và cần được đối chiếu với bằng chứng khác.<sup>[[63]](#references)</sup>

### <span class="translation-source-anchor" id="windows-prefetch"></span>Prefetch của Windows

Prefetch lưu bộ nhớ đệm tài nguyên và siêu dữ liệu khởi chạy để chương trình có thể khởi động nhanh hơn.

Các tệp Prefetch được lưu dưới dạng tệp `.pf` trong `C:\Windows\Prefetch`; định dạng, thời gian lưu giữ và giới hạn số lượng tệp thay đổi tùy phiên bản Windows. Microsoft ghi nhận rằng Windows 8 trở lên lưu giữ tám thời điểm thực thi gần nhất và tối đa 1024 tệp, vì vậy không nên áp dụng khái quát các thông tin tóm tắt cũ về giới hạn cố định.<sup>[[13]](#references)</sup>

Tên tệp thường có dạng `{program_name}-{hash}.pf`, trong đó hàm băm được tạo từ ngữ cảnh thực thi như đường dẫn và đối số; Windows 10 trở lên có thể nén tệp. Sự hiện diện của tệp là bằng chứng hữu ích về việc thực thi, nhưng bản thân nó không chứng minh rằng người dùng đã thực thi chương trình và cần được đối chiếu với các tạo tác khác.<sup>[[13]](#references)</sup>

Để kiểm tra các tệp này, bạn có thể dùng [**PECmd.exe**](https://github.com/EricZimmerman/PECmd), công cụ có tài liệu về phân tích thư mục, xuất CSV/HTML và hỗ trợ giải nén các tệp Prefetch Windows 10 phù hợp.<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM (Bộ điều phối hoạt động nền) - Windows Prefetch: PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### Superprefetch

**Superfetch/SysMain** bổ trợ cho Prefetch bằng cách sử dụng các mẫu sử dụng trong quá khứ để cải thiện tốc độ tải. Trên các hệ thống tạo ra chúng, các tệp cơ sở dữ liệu thường được tìm thấy tại `C:\Windows\Prefetch\Ag*.db`; định dạng và sự hiện diện phụ thuộc vào phiên bản.<sup>[[41]](#references)</sup>

Các cơ sở dữ liệu này có thể chứa tên ứng dụng, số lần sử dụng, các tệp hoặc ổ đĩa được truy cập, đường dẫn và khoảng thời gian, nhưng không nên xem chúng là nhật ký thực thi chính xác.<sup>[[41]](#references)</sup>

Liên kết [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/) hiện có được giữ lại như một trình phân tích cú pháp khả thi; hãy xác minh tính khả dụng hiện tại và định dạng đầu ra được hỗ trợ theo tài liệu của công cụ trước khi sử dụng.

### SRUM

**System Resource Usage Monitor** (SRUM) ghi lại mức sử dụng tài nguyên của các ứng dụng và người dùng. Tính năng này được giới thiệu trong Windows 8 và lưu trữ dữ liệu trong cơ sở dữ liệu ESE `C:\Windows\System32\sru\SRUDB.dat`.<sup>[[13]](#references)</sup>

Nó cung cấp các thông tin sau:

- AppID và đường dẫn
- Người dùng/SID liên kết với bản ghi
- Số byte đã gửi
- Số byte đã nhận
- Giao diện mạng
- Thời lượng kết nối
- Thời lượng tiến trình

Tần suất thu thập và thời gian lưu giữ phụ thuộc vào cách triển khai; không nên giả định rằng mỗi bản ghi đều biểu thị chính xác một khoảng thực thi 60 phút.<sup>[[13]](#references)</sup>

Bạn có thể trích xuất và xem xét dữ liệu bằng [**srum_dump**](https://github.com/MarkBaggett/srum-dump), sử dụng các tùy chọn được tài liệu của phiên bản công cụ hiện tại mô tả.<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### AppCompatCache (ShimCache)

**AppCompatCache**, còn được gọi là **ShimCache**, là một phần của hạ tầng tương thích ứng dụng Windows và ghi lại siêu dữ liệu tệp để đưa ra quyết định tương thích. Đường dẫn hive, định dạng bản ghi, dung lượng lưu giữ và các trường thay đổi tùy theo phiên bản Windows; trên các phiên bản Windows hiện đại, chỉ riêng ShimCache không thể chứng minh rằng người dùng đã thực thi một tệp. Phân tích hive `SYSTEM` liên quan bằng công cụ [**AppCompatCacheParser** tool](https://github.com/EricZimmerman/AppCompatCacheParser) và đối chiếu kết quả với các dấu vết thực thi khác.<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM - AppCompatCache (ShimCache): Để phân tích cú pháp thông tin được lưu trữ, nên sử dụng công cụ AppCompatCacheParser](<../../../images/image (75).png>)

### Amcache

Tệp **Amcache.hve** là một hive registry liệt kê các ứng dụng và tệp được Windows ghi nhận. Tệp thường nằm tại `C:\Windows\AppCompat\Programs\Amcache.hve`.

Tệp có thể chứa các mục tệp liên kết hoặc không liên kết, đường dẫn và giá trị SHA1, nhưng sự hiện diện của nó chỉ là bằng chứng về việc kiểm kê và tự nó không chứng minh rằng một tiến trình đã được thực thi.<sup>[[13]](#references)[[44]](#references)</sup>

Để trích xuất và phân tích **Amcache.hve**, hãy dùng công cụ [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser). Lệnh này phân tích hive và ghi kết quả đầu ra ở định dạng CSV.<sup>[[44]](#references)</sup>

Ví dụ:

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

Trong số các tệp CSV được tạo, `Amcache_Unassociated file entries` có thể hữu ích khi điều tra các tệp không liên kết với chương trình đã được nhận diện.<sup>[[44]](#references)</sup>

### RecentFileCache

Trên các hệ thống Windows 7, `C:\Windows\AppCompat\Programs\RecentFileCache.bcf` có thể chứa thông tin về các tệp nhị phân được phát hiện gần đây; tính khả dụng và ý nghĩa của dữ liệu phụ thuộc vào phiên bản.

Bạn có thể dùng [**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser) để phân tích tệp này.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Tác vụ đã lên lịch

Bằng chứng về tác vụ đã lên lịch có thể nằm trong `C:\Windows\System32\Tasks` đối với tác vụ hiện đại và `C:\Windows\Tasks` cùng các tệp `.job` đối với tác vụ cũ; hãy kiểm tra định dạng định nghĩa tác vụ phù hợp với hệ điều hành.<sup>[[73]](#references)[[74]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>Dịch vụ

Cơ sở dữ liệu Service Control Manager nằm trong `SYSTEM\CurrentControlSet\Services` (đối với hive SYSTEM ngoại tuyến, hãy kiểm tra khóa control-set tương ứng); cơ sở dữ liệu này chứa cấu hình dịch vụ và trình điều khiển, chẳng hạn như đường dẫn tệp thực thi và kiểu khởi động.<sup>[[72]](#references)</sup>

### <span class="translation-source-anchor" id="windows-store"></span>**Cửa hàng Windows**

Các ứng dụng Windows Store đã cài đặt có thể được lưu trong `\ProgramData\Microsoft\Windows\AppRepository\`, bao gồm cơ sở dữ liệu **`StateRepository-Machine.srd`**. Lược đồ và đường dẫn thay đổi tùy theo phiên bản Windows.<sup>[[71]](#references)</sup>

Cơ sở dữ liệu có thể chứa mã định danh ứng dụng, số gói và tên hiển thị. Việc mã định danh bị khuyết không tự nó chứng minh rằng một ứng dụng đã bị gỡ cài đặt; hãy đối chiếu với trạng thái gói và registry.

Thông tin đăng ký gói cũng có thể xuất hiện trong `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\`. Microsoft ghi nhận khóa con `Deprovisioned` dành riêng cho một số phiên bản đối với các ứng dụng đã bị loại khỏi cấu hình cung cấp; đừng cho rằng khóa con `Deleted` tồn tại trên mọi bản dựng.<sup>[[70]](#references)</sup>

## <span class="translation-source-anchor" id="windows-events"></span>Sự kiện Windows

Tùy thuộc vào nhà cung cấp, sự kiện Windows có thể chứa:

- Điều gì đã xảy ra
- Dấu thời gian `TimeCreated` cần được diễn giải theo lược đồ sự kiện và bối cảnh thời gian của máy chủ
- Người dùng liên quan
- Máy chủ liên quan (tên máy chủ, IP)
- Tài sản được truy cập (tệp, thư mục, máy in hoặc dịch vụ).<sup>[[49]](#references)</sup>

Trước Windows Vista, nhật ký sự kiện thường sử dụng định dạng nhị phân cũ trong `C:\Windows\System32\config`; Vista trở về sau sử dụng định dạng Windows Event Log, thường nằm trong `C:\Windows\System32\winevt\Logs`, với các tệp `.evtx` chứa dữ liệu sự kiện được hiển thị dưới dạng XML.<sup>[[46]](#references)[[47]](#references)</sup>

Registry SYSTEM lưu cấu hình kênh trong **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, bao gồm đường dẫn tệp được cấu hình và thiết lập lưu giữ.<sup>[[47]](#references)</sup>

Có thể xem chúng bằng Windows Event Viewer (**`eventvwr.msc`**) hoặc các công cụ như [**Event Log Explorer**](https://eventlogxp.com) và [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)[[48]](#references)[[61]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Tìm hiểu về ghi nhật ký sự kiện bảo mật của Windows

Trên Vista trở lên, kênh Security thường được lưu tại `C:\Windows\System32\winevt\Logs\Security.evtx`. Có thể cấu hình kích thước tối đa và chính sách lưu giữ; với chế độ ghi nhật ký vòng tròn, các bản ghi cũ có thể bị ghi đè khi tệp đạt đến giới hạn. Kênh này có thể ghi lại các sự kiện xác thực, đăng xuất, đặc quyền, chính sách kiểm tra và truy cập đối tượng khi bật tính năng kiểm tra tương ứng.<sup>[[46]](#references)[[47]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Các ID sự kiện quan trọng về xác thực người dùng:

- **ID sự kiện 4624**: Đăng nhập tài khoản thành công.<sup>[[50]](#references)</sup>
- **ID sự kiện 4625**: Đăng nhập tài khoản thất bại.<sup>[[51]](#references)</sup>
- **ID sự kiện 4634**: Phiên đăng nhập đã kết thúc.<sup>[[52]](#references)</sup>
- **ID sự kiện 4647**: Người dùng chủ động đăng xuất.<sup>[[53]](#references)</sup>
- **ID sự kiện 4672**: Các đặc quyền đặc biệt được cấp cho một lần đăng nhập mới; điều này thường gặp ở tài khoản hệ thống và quản trị viên, nên tự nó không chứng minh có hoạt động độc hại.<sup>[[54]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Các loại đăng nhập thường được ghi lại trong 4624, 4625, 4634 và 4647:

- **Tương tác (2)**: Đăng nhập tương tác cục bộ.
- **Mạng (3)**: Truy cập tài nguyên dùng chung.
- **Hàng loạt (4)**: Đăng nhập của quy trình xử lý hàng loạt.
- **Dịch vụ (5)**: Đăng nhập dịch vụ.
- **Mở khóa (7)**: Mở khóa máy trạm.
- **Văn bản thuần qua mạng (8)**: Đăng nhập qua mạng, gửi thông tin xác thực ở dạng văn bản thuần cho gói xác thực.
- **Thông tin xác thực mới (9)**: Đăng nhập bằng thông tin xác thực thay thế được cung cấp để kết nối ra ngoài.
- **Tương tác từ xa (10)**: Đăng nhập qua Remote Desktop hoặc Terminal Services.
- **Tương tác được lưu đệm (11)**: Đăng nhập tương tác bằng thông tin xác thực miền được lưu đệm.
- **Tương tác từ xa được lưu đệm (12)**: Đăng nhập tương tác từ xa bằng thông tin xác thực được lưu đệm.
- **Mở khóa được lưu đệm (13)**: Mở khóa bằng thông tin xác thực được lưu đệm.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Mã trạng thái và trạng thái phụ cho EventID 4625:

- **0xC0000064**: Không có người dùng như vậy.
- **0xC000006A**: Tên người dùng chính xác nhưng mật khẩu sai.
- **0xC0000234**: Tài khoản bị khóa.
- **0xC0000072**: Tài khoản bị vô hiệu hóa.
- **0xC000006F**: Đăng nhập ngoài khung giờ được phép.
- **0xC0000070**: Vi phạm giới hạn máy trạm.
- **0xC0000193**: Tài khoản đã hết hạn.
- **0xC0000071**: Mật khẩu đã hết hạn.
- **0xC0000133**: Chênh lệch thời gian giữa máy khách và máy chủ quá lớn.
- **0xC0000224**: Tài khoản phải đổi mật khẩu.
- **0xC0000225**: `STATUS_NOT_FOUND`; riêng mã này không xác định được lỗi hệ thống hay hành vi tấn công.
- **0xC000015B**: Tài khoản không được cấp quyền sử dụng loại đăng nhập được yêu cầu.<sup>[[51]](#references)[[55]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>Mã sự kiện 4616:

- **Thay đổi thời gian**: Thời gian hệ thống đã thay đổi. Nhiều sự kiện phản ánh việc dịch vụ thời gian hiệu chỉnh thông thường, vì vậy hãy đối chiếu tác nhân và nguồn thời gian trước khi xem đây là hành vi giả mạo.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>Mã sự kiện 12, 13, 1074, 6005, 6006, 6008 và 6009:

- **Ngữ cảnh nguồn và dịch vụ**: Sự kiện 12 ghi nhận thời điểm hệ điều hành khởi động, 13 ghi nhận thời điểm hệ điều hành tắt, 1074 ghi nhận việc tắt hoặc khởi động lại theo kế hoạch, 6008 cho biết hệ thống tắt bất ngờ và 6009 ghi nhận phiên bản Windows khi khởi động. Sự kiện 6005 và 6006 lần lượt cho biết dịch vụ Nhật ký sự kiện đã khởi động và dừng; bản thân chúng không chứng minh hệ điều hành đã khởi động hay tắt.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>Mã sự kiện 1102:

- **Xóa nhật ký**: Sự kiện 1102 ghi nhận nhật ký kiểm tra Bảo mật đã bị xóa; hãy điều tra tác nhân và các sự kiện xung quanh thay vì chỉ dựa vào sự kiện này để suy đoán ý định.<sup>[[62]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>EventIDs cho việc theo dõi thiết bị USB:

- **20001 / 20003**: Các sự kiện cài đặt thiết bị `UserPnp` có thể giúp xác định lần sử dụng đầu tiên hoặc hoạt động cài đặt.
- **10000 / 10100**: Các sự kiện `DriverFrameworks-UserMode` có thể đi kèm hoạt động của thiết bị.
- **Event ID 112**: Hoạt động `DeviceSetupManager/Admin` có thể cung cấp dấu thời gian liên quan đến việc cắm thiết bị.
- Nhà cung cấp, kênh và ngữ nghĩa sự kiện khác nhau tùy phiên bản Windows; hãy kiểm tra tên nhà cung cấp và dữ liệu tải trọng của sự kiện trước khi diễn giải.<sup>[[59]](#references)</sup>

Để xem các ví dụ thực tế về loại đăng nhập và thông tin xác thực liên quan, hãy xem [hướng dẫn chi tiết của Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[60]](#references)</sup>

Thông tin chi tiết về sự kiện, bao gồm loại đăng nhập, trạng thái, trạng thái phụ, địa chỉ nguồn và các trường quy trình, cung cấp bối cảnh cho Event ID 4625; mã trạng thái hoặc mẫu lỗi lặp lại là đầu mối điều tra, không phải kết luận.<sup>[[51]](#references)[[55]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Khôi phục sự kiện Windows

Vì nhật ký sự kiện thường được ghi đè theo vòng lặp, các bản ghi bị trình ghi nhật ký ghi đè có thể không khôi phục được. Hãy bảo toàn ảnh pháp chứng hoặc bản sao phục vụ công việc trước khi tương tác với hệ thống đang hoạt động; chỉ sử dụng trình phân tích cú pháp hoặc công cụ khôi phục đã được kiểm định như **Bulk_extractor** sau khi xác nhận phiên bản công cụ hỗ trợ dữ liệu `.evtx` đích, và đừng rút nguồn hệ thống đang chạy chỉ nhằm thử khôi phục sự kiện.<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Nhận diện các cuộc tấn công phổ biến qua sự kiện Windows

Để tham khảo thực tế về ID sự kiện, hãy xem liên kết [Red Team Recipe](https://redteamrecipe.com/event-codes/) hiện có và đối chiếu các ví dụ trong đó với tài liệu của nhà cung cấp ở trên.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Tấn công vét cạn

Đối chiếu các lần đăng nhập thất bại Event ID 4625 lặp lại với một lần đăng nhập thành công 4624 sau đó, loại đăng nhập, trạng thái, nguồn và bối cảnh tài khoản; chuỗi sự kiện này là dấu hiệu cần điều tra, không phải bằng chứng về một cuộc tấn công.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Thay đổi thời gian

Event ID 4616 ghi nhận các thay đổi thời gian hệ thống, điều này có thể làm phức tạp việc phân tích dòng thời gian; hãy đối chiếu sự kiện này với bằng chứng từ dịch vụ thời gian và máy chủ.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Theo dõi thiết bị USB

ID sự kiện USB phụ thuộc vào từng nhà cung cấp; hãy đối chiếu `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 và `DeviceSetupManager/Admin` 112 với các tạo tác SetupAPI và sổ đăng ký.<sup>[[17]](#references)[[59]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Sự kiện nguồn điện hệ thống

Sử dụng 12/13/1074/6008/6009 để xác định bối cảnh khởi động, tắt máy, khởi động lại và mất điện bất ngờ của hệ điều hành; 6005/6006 đánh dấu thời điểm dịch vụ Event Log khởi động/dừng.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Xóa nhật ký

Security Event ID 1102 ghi nhận việc xóa nhật ký kiểm tra bảo mật và cần được đối chiếu với tài khoản cùng quy trình chịu trách nhiệm.<sup>[[62]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Dọn dẹp Windows Plug and Play](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com - Điều tra các quy trình Windows phổ biến](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Góc nhìn pháp chứng số về thông báo Windows 10](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Các công cụ pháp chứng của Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier và Luồng dữ liệu thay thế](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [Dịch vụ Sao chép Bóng Âm lượng](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [Các thao tác sao lưu và khôi phục Registry bằng VSS](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [Các khóa Registry dùng để sao lưu và khôi phục](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [Sự cố hiệu năng Word tại vị trí AutoRecover](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [Sổ tay hướng dẫn ứng phó sự cố](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK: Định dạng tệp nhị phân Shell Link](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [Điều tra pháp chứng USB MTP: Xác định dấu vết rò rỉ dữ liệu](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [Các mục nhật ký cài đặt thiết bị SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID và các kiểu liên quan](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Tìm và chuyển các tệp dữ liệu Outlook](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [Bật Chế độ Exchange được lưu đệm](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [Chỉ một phần mục được đồng bộ hóa](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Định cấu hình giới hạn kích thước cho tệp dữ liệu Outlook](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [Hồ sơ - Nơi Thunderbird lưu trữ dữ liệu người dùng](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Cài đặt tài khoản Thunderbird và thư mục mbox](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [Giao diện IThumbnailCache](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [Trình xem hình thu nhỏ](https://thumbsviewer.github.io)
- [33] [Trình xem bộ nhớ đệm hình thu nhỏ](https://thumbcacheviewer.github.io)
- [34] [Các hive Registry](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [Registry hệ thống không được sao lưu vào RegBack](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Khôi phục Windows Registry](https://www.mitec.cz/wrr.html)
- [38] [Chỉnh sửa Registry từ xa](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [Tổng quan kỹ thuật về mật khẩu](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Bằng chứng Superfetch](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [Định dạng tệp nhật ký sự kiện](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [47] [Khóa Registry Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [48] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [49] [Thuộc tính sự kiện TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [50] [Sự kiện 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [51] [Sự kiện 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [52] [Sự kiện 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [53] [Sự kiện 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [54] [Sự kiện 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [55] [MS-ERREF: Các giá trị NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [56] [Sự kiện 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [57] [Khắc phục sự cố khởi động lại bất ngờ bằng nhật ký sự kiện hệ thống](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [58] [Khắc phục sự cố tắt máy đang diễn ra](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [59] [Điều tra thiết bị lưu trữ USB trên Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [60] [Các kiểu đăng nhập Windows tuyệt vời](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [61] [Trình khám phá nhật ký sự kiện](https://eventlogxp.com)
- [62] [Sự kiện 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- [63] [Bộ điều tiết hoạt động nền](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [64] [Sổ đăng ký - Ứng dụng gần đây](https://artefacts.help/windows_registry_recentapps.html)
- [65] [Quick Print ngừng in tệp đính kèm PDF trong Outlook Desktop](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [66] [Các tệp Registry của Windows](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [67] [Trình xem PST Kernel](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [68] [Trình xem OST Kernel](https://www.nucleustechnologies.com/ost-viewer.html)
- [69] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [70] [Ngăn ứng dụng đã gỡ quay trở lại khi cập nhật](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [71] [NIST CFTT: Kết quả kiểm tra FTK và Registry Viewer](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [72] [Cơ sở dữ liệu các dịch vụ đã cài đặt](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [73] [Tác vụ](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [74] [Tác vụ đã lên lịch không chạy do lỗi Dịch vụ Bộ lập lịch Tác vụ không khả dụng](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [75] [Khám phá cơ sở dữ liệu Windows Mail](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [76] [RFC 5322: Định dạng thư Internet](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [77] [Quản lý Recall cho các máy khách Windows](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [78] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
- [79] [Cửa sổ Notepad của Windows đó thực sự trống sao?](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [80] [Thư viện trạng thái Notepad và WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [81] [Khám phá dấu vết Windows: Tệp Notepad](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [82] [Hỗ trợ Markdown trong Windows Notepad](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
