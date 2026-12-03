# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>Thoát khỏi các KIOSK

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>Kiểm tra thiết bị vật lý

| Thành phần    | Hành động                                                           |
| ------------ | ------------------------------------------------------------------ |
| Nút nguồn | Tắt rồi bật lại thiết bị có thể làm lộ màn hình bắt đầu    |
| Cáp nguồn  | Kiểm tra xem thiết bị có khởi động lại khi ngắt nguồn trong thời gian ngắn hay không |
| Cổng USB    | Kết nối bàn phím vật lý để có thêm phím tắt                      |
| Ethernet     | Quét mạng hoặc nghe lén lưu lượng có thể giúp khai thác sâu hơn           |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>Kiểm tra các hành động có thể thực hiện bên trong ứng dụng GUI

**Hộp thoại thông dụng** là các tùy chọn **lưu tệp**, **mở tệp**, chọn phông chữ, màu sắc... Hầu hết chúng sẽ **cung cấp đầy đủ chức năng của Explorer**. Điều này có nghĩa là bạn sẽ có thể truy cập các chức năng của Explorer nếu có thể dùng những tùy chọn sau:

- Đóng/Đóng với tên khác
- Mở/Mở bằng
- In
- Xuất/Nhập
- Tìm kiếm
- Quét

Bạn nên kiểm tra xem mình có thể:

- Sửa đổi hoặc tạo tệp mới
- Tạo liên kết tượng trưng
- Truy cập các khu vực bị hạn chế
- Thực thi các ứng dụng khác

### <span class="translation-source-anchor" id="command-execution"></span>Thực thi lệnh

Có thể **dùng tùy chọn `Open with`** để mở/thực thi một loại shell nào đó.

#### Windows

Ví dụ _cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ tìm thêm các tệp nhị phân có thể dùng để thực thi lệnh (và thực hiện các hành động bất ngờ) tại đây: [https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ Xem thêm tại đây: [https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>Vượt qua các hạn chế về đường dẫn

- **Biến môi trường**: Có rất nhiều biến môi trường trỏ đến một đường dẫn nào đó
- **Các giao thức khác**: _about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **Liên kết tượng trưng**
- **Phím tắt**: CTRL+N (mở phiên mới), CTRL+R (Thực thi lệnh), CTRL+SHIFT+ESC (Trình quản lý tác vụ), Windows+E (mở Explorer), CTRL-B, CTRL-I (Mục yêu thích), CTRL-H (Lịch sử), CTRL-L, CTRL-O (Hộp thoại Tệp/Mở), CTRL-P (Hộp thoại In), CTRL-S (Lưu thành)
  - Menu quản trị ẩn: CTRL-ALT-F8, CTRL-ESC-F9
- **Shell URI**: _shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **Đường dẫn UNC**: Đường dẫn để kết nối đến các thư mục chia sẻ. Bạn nên thử kết nối đến C$ của máy cục bộ ("\\\127.0.0.1\c$\Windows\System32")
  - **Thêm đường dẫn UNC:**

| UNC                       | UNC            | UNC                  |
| ------------------------- | -------------- | -------------------- |
| %ALLUSERSPROFILE%         | %APPDATA%      | %CommonProgramFiles% |
| %COMMONPROGRAMFILES(x86)% | %COMPUTERNAME% | %COMSPEC%            |
| %HOMEDRIVE%               | %HOMEPATH%     | %LOCALAPPDATA%       |
| %LOGONSERVER%             | %PATH%         | %PATHEXT%            |
| %ProgramData%             | %ProgramFiles% | %ProgramFiles(x86)%  |
| %PROMPT%                  | %PSModulePath% | %Public%             |
| %SYSTEMDRIVE%             | %SYSTEMROOT%   | %TEMP%               |
| %TMP%                     | %USERDOMAIN%   | %USERNAME%           |
| %USERPROFILE%             | %WINDIR%       |                      |

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>Thoát khỏi Desktop bị hạn chế (Citrix/RDS/VDI)

- **Chuyển hướng qua hộp thoại**: Dùng các hộp thoại *Mở/Lưu/In ra tệp* như Explorer rút gọn. Thử `*.*` / `*.exe` trong trường tên tệp, nhấp chuột phải vào thư mục để chọn **Mở trong cửa sổ mới**, và dùng **Thuộc tính → Mở vị trí tệp** để mở rộng điều hướng.<sup>[[1]](#references)</sup>
- **Tạo đường dẫn thực thi từ hộp thoại**: Tạo tệp mới rồi đổi tên thành `.CMD` hoặc `.BAT`, hoặc tạo lối tắt trỏ đến `%WINDIR%\System32` (hoặc một tệp nhị phân cụ thể như `%WINDIR%\System32\cmd.exe`).
- **Các cách chuyển hướng để khởi chạy shell**: Nếu có thể duyệt đến `cmd.exe`, thử **kéo và thả** bất kỳ tệp nào lên đó để mở cửa sổ nhắc lệnh. Nếu có thể truy cập Trình quản lý tác vụ (`CTRL+SHIFT+ESC`), hãy dùng **Chạy tác vụ mới**.
- **Vượt qua Task Scheduler**: Nếu shell tương tác bị chặn nhưng vẫn cho phép lập lịch, hãy tạo tác vụ để chạy `cmd.exe` (GUI `taskschd.msc` hoặc `schtasks.exe`).
- **Danh sách cho phép yếu**: Nếu cho phép thực thi theo **tên tệp/phần mở rộng**, hãy đổi tên payload thành tên được phép. Nếu cho phép theo **thư mục**, hãy sao chép payload vào một thư mục chương trình được phép rồi chạy tại đó.
- **Tìm các đường dẫn ghi tạm**: Bắt đầu với `%TEMP%` và liệt kê các thư mục có thể ghi bằng Sysinternals AccessChk.

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **Bước tiếp theo**: Nếu có được shell, hãy chuyển sang checklist Windows LPE:
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>Tải xuống các tệp nhị phân

Console: [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
Explorer: [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
Trình chỉnh sửa Registry: [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>Truy cập hệ thống tệp từ trình duyệt

| ĐƯỜNG DẪN          | ĐƯỜNG DẪN        | ĐƯỜNG DẪN         | ĐƯỜNG DẪN          |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | File:/C:/windows\\ | File:/C:\windows    |
| File:/C:\windows\\  | File:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| File://C:/windows\\ | File://C:\windows | File://C:\windows/ | File://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>Phím tắt

- Phím Sticky Keys – Nhấn SHIFT 5 lần
- Phím chuột – SHIFT+ALT+NUMLOCK
- Độ tương phản cao – SHIFT+ALT+PRINTSCN
- Phím Toggle Keys – Giữ NUMLOCK trong 5 giây
- Phím Filter Keys – Giữ SHIFT bên phải trong 12 giây
- WINDOWS+F1 – Tìm kiếm Windows
- WINDOWS+D – Hiện Màn hình nền
- WINDOWS+E – Khởi chạy Windows Explorer
- WINDOWS+R – Chạy
- WINDOWS+U – Trung tâm Trợ năng
- WINDOWS+F – Tìm kiếm
- SHIFT+F10 – Menu ngữ cảnh
- CTRL+SHIFT+ESC – Trình quản lý tác vụ
- CTRL+ALT+DEL – Màn hình khởi động trên các phiên bản Windows mới hơn
- F1 – Trợ giúp F3 – Tìm kiếm
- F6 – Thanh địa chỉ
- F11 – Bật/tắt chế độ toàn màn hình trong Internet Explorer
- CTRL+H – Lịch sử Internet Explorer
- CTRL+T – Internet Explorer – Tab mới
- CTRL+N – Internet Explorer – Trang mới
- CTRL+O – Mở tệp
- CTRL+S – Lưu CTRL+N – RDP / Citrix mới

### <span class="translation-source-anchor" id="swipes"></span>Thao tác vuốt

- Vuốt từ trái sang phải để xem tất cả các cửa sổ đang mở, thu nhỏ ứng dụng KIOSK và truy cập trực tiếp toàn bộ hệ điều hành;
- Vuốt từ phải sang trái để mở Trung tâm Hành động, thu nhỏ ứng dụng KIOSK và truy cập trực tiếp toàn bộ hệ điều hành;
- Vuốt vào từ cạnh trên để hiển thị thanh tiêu đề của ứng dụng đang mở ở chế độ toàn màn hình;
- Vuốt lên từ cạnh dưới để hiển thị thanh tác vụ trong ứng dụng toàn màn hình.

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Thủ thuật Internet Explorer

#### <span class="translation-source-anchor" id="image-toolbar"></span>'Thanh công cụ hình ảnh'

Đây là thanh công cụ xuất hiện ở góc trên bên trái của hình ảnh khi bạn nhấp vào hình ảnh đó. Bạn sẽ có thể Lưu, In, Gửi thư, mở "Ảnh của tôi" trong Explorer. Kiosk phải đang sử dụng Internet Explorer.

#### <span class="translation-source-anchor" id="shell-protocol"></span>Giao thức Shell

Nhập các URL này để mở giao diện Explorer:

- `shell:Administrative Tools`
- `shell:DocumentsLibrary`
- `shell:Libraries`
- `shell:UserProfiles`
- `shell:Personal`
- `shell:SearchHomeFolder`
- `shell:NetworkPlacesFolder`
- `shell:SendTo`
- `shell:UserProfiles`
- `shell:Common Administrative Tools`
- `shell:MyComputerFolder`
- `shell:InternetFolder`
- `Shell:Profile`
- `Shell:ProgramFiles`
- `Shell:System`
- `Shell:ControlPanelFolder`
- `Shell:Windows`
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> Bảng điều khiển
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> Máy tính của tôi
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> Địa điểm mạng của tôi
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>Hiển thị phần mở rộng tệp

Xem trang này để biết thêm thông tin: [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>Thủ thuật trình duyệt

Các phiên bản iKat dự phòng:

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

Tạo hộp thoại chung bằng JavaScript và truy cập trình duyệt tệp: `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
Nguồn: https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>Thao tác vuốt và nút

- Vuốt lên bằng bốn (hoặc năm) ngón tay / Nhấn nút Home hai lần: Để xem chế độ đa nhiệm và chuyển đổi ứng dụng
- Vuốt theo hướng này hoặc hướng kia bằng bốn hoặc năm ngón tay: Để chuyển sang ứng dụng kế tiếp/trước đó
- Chụm màn hình bằng năm ngón tay / Chạm nút Home / Vuốt nhanh một ngón tay từ dưới màn hình lên trên: Để truy cập Màn hình chính
- Vuốt một ngón tay từ dưới màn hình lên khoảng 1–2 inch (chậm): Dock sẽ xuất hiện
- Vuốt xuống từ cạnh trên màn hình bằng một ngón tay: Để xem thông báo
- Vuốt xuống từ góc trên bên phải màn hình bằng một ngón tay: Để xem Trung tâm điều khiển của iPad Pro
- Vuốt một ngón tay từ cạnh trái màn hình vào khoảng 1–2 inch: Để xem chế độ xem Hôm nay
- Vuốt nhanh một ngón tay từ giữa màn hình sang phải hoặc trái: Để chuyển sang ứng dụng kế tiếp/trước đó
- Nhấn và giữ nút Bật/**Tắt**/Ngủ ở góc trên bên phải của **iPad +** Di chuyển thanh trượt **trượt để tắt nguồn** hết sang bên phải: Để tắt nguồn
- Nhấn nút Bật/**Tắt**/Ngủ ở góc trên bên phải của **iPad và nút Home trong vài giây**: Để buộc tắt nguồn hoàn toàn
- Nhấn nhanh nút Bật/**Tắt**/Ngủ ở góc trên bên phải của **iPad và nút Home**: Để chụp ảnh màn hình; ảnh sẽ bật lên ở góc dưới bên trái màn hình. Nhấn nhanh cả hai nút cùng lúc; nếu bạn giữ chúng trong vài giây thì thiết bị sẽ bị buộc tắt nguồn hoàn toàn.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>Phím tắt

Bạn cần có bàn phím iPad hoặc bộ chuyển đổi bàn phím USB. Ở đây chỉ liệt kê những phím tắt có thể giúp thoát khỏi ứng dụng.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| Phím | Tên          |
| --- | ------------ |
| ⌘   | Command      |
| ⌥   | Option (Alt) |
| ⇧   | Shift        |
| ↩   | Return       |
| ⇥   | Tab          |
| ^   | Control      |
| ←   | Mũi tên trái |
| →   | Mũi tên phải |
| ↑   | Mũi tên lên  |
| ↓   | Mũi tên xuống |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>Phím tắt hệ thống

Các phím tắt này dùng cho cài đặt hiển thị và âm thanh, tùy theo cách sử dụng iPad.

| Phím tắt | Thao tác                                                                       |
| -------- | ------------------------------------------------------------------------------ |
| F1       | Giảm độ sáng màn hình                                                          |
| F2       | Tăng độ sáng màn hình                                                          |
| F7       | Lùi về bài hát trước                                                           |
| F8       | Phát/tạm dừng                                                                  |
| F9       | Bỏ qua bài hát                                                                 |
| F10      | Tắt tiếng                                                                      |
| F11      | Giảm âm lượng                                                                  |
| F12      | Tăng âm lượng                                                                  |
| ⌘ Space  | Hiển thị danh sách ngôn ngữ khả dụng; để chọn một ngôn ngữ, nhấn phím cách lần nữa. |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>Điều hướng iPad

| Phím tắt                                           | Thao tác                                                |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | Về Màn hình chính                                       |
| ⌘⇧H (Command-Shift-H)                              | Về Màn hình chính                                       |
| ⌘ (Space)                                          | Mở Spotlight                                            |
| ⌘⇥ (Command-Tab)                                   | Liệt kê mười ứng dụng được sử dụng gần đây nhất         |
| ⌘\~                                                | Chuyển đến ứng dụng trước đó                            |
| ⌘⇧3 (Command-Shift-3)                              | Chụp ảnh màn hình (ảnh xuất hiện ở góc dưới bên trái để lưu hoặc thao tác) |
| ⌘⇧4                                                | Chụp ảnh màn hình và mở trong trình chỉnh sửa           |
| Nhấn và giữ ⌘                                      | Danh sách phím tắt khả dụng cho ứng dụng                |
| ⌘⌥D (Command-Option/Alt-D)                         | Hiển thị dock                                            |
| ^⌥H (Control-Option-H)                             | Nút Home                                                 |
| ^⌥H H (Control-Option-H-H)                         | Hiển thị thanh đa nhiệm                                  |
| ^⌥I (Control-Option-i)                             | Bộ chọn mục                                              |
| Escape                                             | Nút quay lại                                             |
| → (Mũi tên phải)                                   | Mục kế tiếp                                              |
| ← (Mũi tên trái)                                   | Mục trước đó                                             |
| ↑↓ (Mũi tên lên, Mũi tên xuống)                    | Chạm đồng thời vào mục đã chọn                           |
| ⌥ ↓ (Option-Mũi tên xuống)                         | Cuộn xuống                                               |
| ⌥↑ (Option-Mũi tên lên)                            | Cuộn lên                                                 |
| ⌥← hoặc ⌥→ (Option-Mũi tên trái hoặc Option-Mũi tên phải) | Cuộn sang trái hoặc phải                              |
| ^⌥S (Control-Option-S)                             | Bật hoặc tắt lời nói VoiceOver                           |
| ⌘⇧⇥ (Command-Shift-Tab)                            | Chuyển sang ứng dụng trước đó                             |
| ⌘⇥ (Command-Tab)                                   | Chuyển lại ứng dụng ban đầu                               |
| ←+→, sau đó Option + ← hoặc Option+→               | Điều hướng qua Dock                                      |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Phím tắt Safari

| Phím tắt                | Thao tác                                          |
| ----------------------- | ------------------------------------------------ |
| ⌘L (Command-L)          | Mở vị trí                                        |
| ⌘T                      | Mở tab mới                                       |
| ⌘W                      | Đóng tab hiện tại                                |
| ⌘R                      | Làm mới tab hiện tại                             |
| ⌘.                      | Dừng tải tab hiện tại                            |
| ^⇥                      | Chuyển sang tab kế tiếp                          |
| ^⇧⇥ (Control-Shift-Tab) | Chuyển về tab trước đó                           |
| ⌘L                      | Chọn trường nhập văn bản/URL để chỉnh sửa        |
| ⌘⇧T (Command-Shift-T)   | Mở tab vừa đóng gần nhất (có thể dùng nhiều lần) |
| ⌘\[                     | Lùi một trang trong lịch sử duyệt web            |
| ⌘]                      | Tiến một trang trong lịch sử duyệt web           |
| ⌘⇧R                     | Bật Chế độ Đọc                                   |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>Phím tắt Mail

| Phím tắt                   | Thao tác                       |
| -------------------------- | ---------------------------- |
| ⌘L                         | Mở vị trí                    |
| ⌘T                         | Mở tab mới                   |
| ⌘W                         | Đóng tab hiện tại             |
| ⌘R                         | Làm mới tab hiện tại          |
| ⌘.                         | Dừng tải tab hiện tại         |
| ⌘⌥F (Command-Option/Alt-F) | Tìm kiếm trong hộp thư        |

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Thoát khỏi Citrix và các môi trường máy tính để bàn bị hạn chế khác](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [Đưa tôi một trình duyệt, tôi sẽ đưa bạn một shell](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [6 thao tác vuốt chỉ dành cho iPad bạn cần biết](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [Hướng dẫn phím tắt iPad](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [Các phím tắt bàn phím iPad tốt nhất](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [Phím tắt bàn phím iPad](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com - Hiển thị phần mở rộng tệp trong Windows Explorer](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
