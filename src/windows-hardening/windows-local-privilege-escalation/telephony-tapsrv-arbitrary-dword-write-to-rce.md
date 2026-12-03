# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>Tapsrv Telephony: Ghi DWORD tùy ý dẫn đến RCE (Chế độ Máy chủ TAPI)

{{#include ../../banners/hacktricks-training.md}}

Khi dịch vụ Windows Telephony (TapiSrv, `tapisrv.dll`) được cấu hình làm **máy chủ TAPI**, dịch vụ này cung cấp **giao diện MSRPC `tapsrv` qua named pipe `\pipe\tapsrv`** cho các máy khách SMB đã xác thực. CVE-2026-20931 trong cơ chế gửi sự kiện bất đồng bộ cho phép kẻ tấn công biến một handle mailslot được cho là như vậy thành **lệnh ghi 4 byte có kiểm soát vào một tệp có sẵn mà `NETWORK SERVICE` có quyền ghi**. Chuỗi khai thác đã công bố ghi đè danh sách quản trị viên Telephony, sau đó dẫn đến việc tải DLL chỉ dành cho quản trị viên và thực thi dưới quyền `NETWORK SERVICE`.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>Bề mặt tấn công

- **Chỉ có thể truy cập từ xa khi được bật**: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing` phải cho phép chia sẻ (hoặc được cấu hình qua `TapiMgmt.msc` / `tcmsetup /c <server>`). Theo mặc định, `tapsrv` chỉ truy cập được cục bộ.
- Giao diện: MS-TRP (`tapsrv`) qua **named pipe SMB**, do đó kẻ tấn công cần thông tin xác thực SMB hợp lệ.
- Tài khoản dịch vụ: `NETWORK SERVICE` (khởi động thủ công, theo yêu cầu).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>Nguyên thủy khai thác: Nhầm lẫn đường dẫn Mailslot → Ghi DWORD tùy ý
- `ClientAttach(pszDomainUser, pszMachine, ...)` khởi tạo cơ chế gửi sự kiện bất đồng bộ. Ở chế độ kéo, dịch vụ thực hiện:
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  mà không xác thực rằng `pszDomainUser` là đường dẫn mailslot (`\\*\MAILSLOT\...`). Chấp nhận mọi **đường dẫn hệ thống tệp hiện có** mà `NETWORK SERVICE` có quyền ghi.
- Mỗi lần ghi sự kiện bất đồng bộ sẽ lưu một **`DWORD` = `InitContext`** (do kẻ tấn công kiểm soát trong yêu cầu `Initialize` tiếp theo) vào handle đã mở, tạo ra khả năng **ghi dữ liệu tùy ý vào vị trí tùy ý (4 byte)**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>Buộc thực hiện các lần ghi xác định
1. **Mở tệp đích**: gọi `ClientAttach` với `pszDomainUser = <existing writable path>` (ví dụ: `C:\Windows\TAPI\tsec.ini`).
2. Với mỗi `DWORD` cần ghi, thực hiện chuỗi RPC sau trên `ClientRequest`:
   - `Initialize` (`Req_Func 47`): đặt `InitContext = <4-byte value>` và `pszModuleName = DIALER.EXE` (hoặc mục đứng đầu khác trong danh sách ưu tiên theo người dùng).
   - `LRegisterRequestRecipient` (`Req_Func 61`): `dwRequestMode = LINEREQUESTMODE_MAKECALL`, `bEnable = 1` (đăng ký ứng dụng đường dây, tính toán lại bên nhận có mức ưu tiên cao nhất).
   - `TRequestMakeCall` (`Req_Func 121`): buộc gọi `NotifyHighestPriorityRequestRecipient`, tạo sự kiện bất đồng bộ.
   - `GetAsyncEvents` (`Req_Func 0`): lấy sự kiện khỏi hàng đợi/hoàn tất thao tác ghi.
   - Gọi lại `LRegisterRequestRecipient` với `bEnable = 0` (hủy đăng ký).
   - Gọi `Shutdown` (`Req_Func 86`) để dọn dẹp ứng dụng đường dây.
- Kiểm soát mức ưu tiên: bên nhận có “mức ưu tiên cao nhất” được chọn bằng cách so sánh `pszModuleName` với `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` (được đọc khi mạo danh máy khách). Nếu cần, hãy thêm tên mô-đun của bạn bằng `LSetAppPriority` (`Req_Func 69`).
- **Tệp phải tồn tại từ trước** vì sử dụng `OPEN_EXISTING`. Một số tệp thường cho phép `NETWORK SERVICE` ghi: `C:\Windows\System32\catroot2\dberr.txt`, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`, `...\MpSigStub.log`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>Từ ghi DWORD đến RCE bên trong TapiSrv
1. **Tự cấp cho mình quyền “admin” Telephony**: nhắm đến `C:\Windows\TAPI\tsec.ini` và nối thêm `[TapiAdministrators]\r\n<DOMAIN\\user>=1` bằng các lần ghi 4 byte ở trên. Bắt đầu một phiên **mới** (`ClientAttach`) để dịch vụ đọc lại INI và thiết lập `ptClient->dwFlags |= 9` cho tài khoản của bạn.
2. **Chỉ quản trị viên mới tải được DLL**: gửi `GetUIDllName` với `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID` và cung cấp đường dẫn qua `dwProviderFilenameOffset`. Với quản trị viên, dịch vụ gọi `LoadLibrary(path)` rồi gọi hàm export `TSPI_providerUIIdentify`:
   - Hoạt động với đường dẫn UNC đến một SMB share Windows thực; một số máy chủ SMB của kẻ tấn công bị lỗi với `ERROR_SMB_GUEST_LOGON_BLOCKED`.
   - Cách khác: từ từ ghi một DLL cục bộ bằng cùng primitive ghi 4 byte, rồi tải DLL đó.
3. **Payload**: hàm export chạy dưới quyền `NETWORK SERVICE`. Một DLL tối giản có thể chạy `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt` và trả về giá trị khác 0 (ví dụ: `0x1337`) để dịch vụ dỡ DLL, qua đó xác nhận mã đã thực thi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>Ghi chú về tăng cường bảo mật / phát hiện
- Cài đặt bản cập nhật bảo mật của Microsoft cho CVE-2026-20931. Ngoài ra, hãy tắt chế độ máy chủ TAPI trừ khi cần thiết và chặn truy cập từ xa vào `\pipe\tapsrv`.
- Thực thi việc xác thực namespace mailslot (`\\*\MAILSLOT\`) trước khi mở các đường dẫn do máy khách cung cấp.
- Khóa chặt ACL của `C:\Windows\TAPI\tsec.ini` và theo dõi các thay đổi; cảnh báo khi có lệnh gọi `GetUIDllName` tải các đường dẫn không mặc định.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Ai đang ở đầu dây? Khai thác RCE trong Dịch vụ Telephony của Windows (CVE-2026-20931)](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Trung tâm Ứng phó Bảo mật của Microsoft — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
