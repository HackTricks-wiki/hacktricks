# <span class="translation-source-anchor" id="macos-keychain"></span>Chuỗi khóa macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>Các chuỗi khóa chính

- **Chuỗi khóa người dùng** (`~/Library/Keychains/login.keychain-db`), được dùng để lưu trữ **thông tin xác thực riêng của người dùng** như mật khẩu ứng dụng, mật khẩu Internet, chứng chỉ do người dùng tạo, mật khẩu mạng và khóa công khai/riêng tư do người dùng tạo.
- **Chuỗi khóa hệ thống** (`/Library/Keychains/System.keychain`), lưu trữ **thông tin xác thực trên toàn hệ thống** như mật khẩu Wi-Fi, chứng chỉ gốc của hệ thống, khóa riêng tư của hệ thống và mật khẩu ứng dụng hệ thống.<sup>[[1]](#references)</sup>
  - Có thể tìm thấy các thành phần khác như chứng chỉ trong `/System/Library/Keychains/*`
- **Chuỗi khóa bảo vệ dữ liệu** riêng cho từng người dùng hiển thị dưới dạng **Mục cục bộ** hoặc **iCloud** trong Truy cập chuỗi khóa. Nó tách biệt với `login.keychain-db` và bao gồm cả mục chỉ lưu cục bộ lẫn mục có thể đồng bộ hóa; `security` chủ yếu là công cụ dành cho chuỗi khóa dựa trên tệp, vì vậy kết quả `dump-keychain` ngắn không có nghĩa là không có thông tin xác thực ở đây.<sup>[[5]](#references)</sup>
- Trong **iOS** chỉ có một **Chuỗi khóa** nằm tại `/private/var/Keychains/`. Thư mục này cũng chứa cơ sở dữ liệu cho `TrustStore`, các tổ chức phát hành chứng chỉ (`caissuercache`) và các mục OSCP (`ocspache`).
  - Các ứng dụng chỉ được phép truy cập khu vực riêng của chúng trong chuỗi khóa, dựa trên mã định danh ứng dụng.

### <span class="translation-source-anchor" id="password-keychain-access"></span>Truy cập chuỗi khóa bằng mật khẩu

Bản sao chuỗi khóa **dựa trên tệp** không phải là văn bản thuần. Để giải mã ngoại tuyến các mục được bảo vệ, cần có mật khẩu chuỗi khóa hoặc vật liệu khóa tương đương; [**Chainbreaker**](https://github.com/n0fate/chainbreaker) nhắm đến định dạng này.<sup>[[1]](#references)</sup> Điều này khác với việc đọc trực tiếp trong một phiên người dùng đã mở khóa, trong đó các quyền kiểm soát truy cập mục có thể cho phép đọc hoặc kích hoạt lời nhắc mà không cần nhập lại mật khẩu đăng nhập. Chuỗi khóa bảo vệ dữ liệu có mô hình bảo vệ và nhóm truy cập khác.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>Cơ chế bảo vệ các mục trong chuỗi khóa

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>ACL của chuỗi khóa dựa trên tệp

Các quy tắc ACL `SecAccess` và danh sách phân vùng bên dưới mô tả chuỗi khóa **dựa trên tệp** . Thay vào đó, các mục trong chuỗi khóa bảo vệ dữ liệu sử dụng nhóm truy cập ký mã và các điều kiện `SecAccessControl` tùy chọn; không suy luận khả năng truy cập của chúng từ bản kết xuất ACL dựa trên tệp.<sup>[[5]](#references)</sup>

Mỗi mục trong chuỗi khóa dựa trên tệp được quản lý bởi **Danh sách kiểm soát truy cập (ACL)** , quy định ai có thể thực hiện các thao tác khác nhau trên mục chuỗi khóa, bao gồm:<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**: Cho phép người có quyền lấy được bí mật dưới dạng văn bản thuần.
- **`kSecACLAuthorizationExportWrapped`**: Cho phép người có quyền lấy được văn bản thuần đã mã hóa bằng một mật khẩu khác được cung cấp.
- **`kSecACLAuthorizationAny`**: Cho phép người có quyền thực hiện mọi thao tác.

ACL còn đi kèm **danh sách các ứng dụng đáng tin cậy** có thể thực hiện những thao tác này mà không cần nhắc. Danh sách này có thể là:<sup>[[1]](#references)</sup>

- **N`il`** (không yêu cầu ủy quyền, **mọi người đều được tin cậy**)
- Danh sách **trống** (**không ai** được tin cậy)
- **Danh sách** các **ứng dụng** cụ thể.

Ngoài ra, mục này có thể chứa khóa **`kSecACLAuthorizationPartitionID`,** dùng để xác định **teamid, apple,** và **cdhash.**<sup>[[1]](#references)[[2]](#references)</sup>

- Nếu chỉ định **teamid** , ứng dụng phải có **teamid giống nhau** để **truy cập giá trị mục** mà **không cần** **nhắc xác nhận**.
- Nếu chỉ định **apple** , ứng dụng cần được **ký** bởi **Apple**.
- Nếu chỉ định **cdhash** , thì **ứng dụng** phải có **cdhash** cụ thể đó.

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>Tạo mục chuỗi khóa dựa trên tệp

Khi tạo **mục** **mới** bằng **`Keychain Access.app`**, các quy tắc sau được áp dụng:<sup>[[1]](#references)</sup>

- Tất cả ứng dụng đều có thể mã hóa.
- **Không ứng dụng nào** có thể xuất/giải mã (mà không nhắc người dùng).
- Tất cả ứng dụng đều có thể xem thông tin kiểm tra tính toàn vẹn.
- Không ứng dụng nào có thể thay đổi ACL.
- **partitionID** được đặt thành **`apple`**.

Khi **một ứng dụng tạo mục trong chuỗi khóa**, các quy tắc hơi khác:<sup>[[1]](#references)</sup>

- Tất cả ứng dụng đều có thể mã hóa.
- Chỉ **ứng dụng tạo mục** (hoặc bất kỳ ứng dụng nào khác được thêm rõ ràng) mới có thể xuất/giải mã (mà không nhắc người dùng).
- Tất cả ứng dụng đều có thể xem thông tin kiểm tra tính toàn vẹn.
- Không ứng dụng nào có thể thay đổi ACL.
- **partitionID** được đặt thành **`teamid:[teamID here]`**.

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Truy cập Chuỗi khóa

### `security`

```bash
# List keychains
security list-keychains

# Dump all metadata and decrypted secrets (a lot of pop-ups)
security dump-keychain -a -d

# Find generic password for the "Slack" account and print the secrets
security find-generic-password -a "Slack" -g

# Change the specified entry's PartitionID value
security set-generic-password-partition-list \
  -s "test service" -a "test account" \
  -S 'apple-tool:,apple:,teamid:TEAMID' \
  -k 'KEYCHAIN_PASSWORD' ~/Library/Keychains/login.keychain-db

# Dump specifically the user keychain
security dump-keychain ~/Library/Keychains/login.keychain-db
```

`-S` thiết lập danh sách phân vùng của mục, còn `-k` cung cấp mật khẩu Chuỗi khóa hiện tại cần thiết để thực hiện thay đổi đó; tùy chọn yêu cầu mật khẩu đã bị loại bỏ.<sup>[[4]](#references)</sup> Việc cập nhật thành công không chứng minh rằng lần đọc sau sẽ không có lời nhắc: một nguyên mẫu đã bị vô hiệu hóa được ghi nhận vẫn kích hoạt lời nhắc xác nhận khi truy vấn mục đó qua `Security.framework`. ID phân vùng khớp chỉ là một phần trong các bước kiểm tra ACL và ứng dụng đáng tin cậy được mô tả ở trên, vì vậy hãy xác minh đường dẫn đọc thực tế.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="apis"></span>API

> [!TIP]
> Có thể dùng công cụ [**LockSmith**](https://github.com/its-a-feature/LockSmith) để **liệt kê và trích xuất chuỗi khóa** các bí mật mà **không kích hoạt lời nhắc**
>
> Có thể tìm thấy các điểm cuối API khác trong mã nguồn [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html).

Liệt kê và lấy **thông tin** về từng mục trong chuỗi khóa bằng **Security Framework** , hoặc bạn cũng có thể xem công cụ CLI mã nguồn mở của Apple [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html). Một số ví dụ về API:<sup>[[1]](#references)</sup>

- API **`SecItemCopyMatching`** cung cấp thông tin về từng mục và có một số thuộc tính bạn có thể đặt khi sử dụng API này:
  - **`kSecReturnData`**: Nếu là true, API sẽ thử giải mã dữ liệu (đặt thành false để tránh các cửa sổ bật lên không mong muốn)
  - **`kSecReturnRef`**: Lấy tham chiếu đối tượng cho khóa, chứng chỉ hoặc danh tính; mục mật khẩu không có dạng biểu diễn đối tượng này. Dùng `kSecReturnPersistentRef` để xác định mật khẩu cho truy vấn có mục tiêu sau này.<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**: Lấy siêu dữ liệu về các mục
  - **`kSecMatchLimit`**: Số lượng kết quả cần trả về
  - **`kSecClass`**: Loại mục trong chuỗi khóa

Lấy **ACL** của từng mục:<sup>[[1]](#references)</sup>

- Với API **`SecAccessCopyACLList`** , bạn có thể lấy **ACL của mục chuỗi khóa**. API này trả về một danh sách ACL (chẳng hạn như `kSecACLAuthorizationExportClear` và các giá trị khác đã đề cập trước đó), trong đó mỗi mục có:<sup>[[1]](#references)[[2]](#references)</sup>
  - Mô tả
  - **Danh sách ứng dụng đáng tin cậy**. Có thể là:
    - Một ứng dụng: /Applications/Slack.app
    - Một tệp nhị phân: /usr/libexec/airportd
    - Một nhóm: group://AirPort

Xuất dữ liệu:<sup>[[1]](#references)</sup>

- API **`SecKeychainItemCopyContent`** lấy văn bản thuần
- API **`SecItemExport`** xuất khóa và chứng chỉ, nhưng có thể cần đặt mật khẩu để xuất nội dung đã mã hóa

Và đây là các **điều kiện** để có thể **xuất bí mật mà không cần lời nhắc**:<sup>[[1]](#references)</sup>

- Nếu có **từ 1 ứng dụng đáng tin cậy trở lên** trong danh sách:
  - Cần có **quyền ủy quyền** phù hợp (**`Nil`**, hoặc là **thành viên** trong danh sách ứng dụng được phép theo quyền ủy quyền truy cập thông tin bí mật)
  - Chữ ký mã phải khớp với **PartitionID**
  - Chữ ký mã phải khớp với chữ ký của một **ứng dụng đáng tin cậy** (hoặc là thành viên của KeychainAccessGroup phù hợp)
- Nếu **tất cả ứng dụng đều được tin cậy**:
  - Cần có **quyền phù hợp**
  - Chữ ký mã phải khớp với **PartitionID**
    - Nếu **không có PartitionID**, thì không cần điều này

> [!CAUTION]
> Vì vậy, nếu có **1 ứng dụng được liệt kê**, bạn cần **chèn mã vào ứng dụng đó**.
>
> Nếu **apple** được chỉ định trong **partitionID**, bạn có thể truy cập bằng **`osascript`** , tức là mọi thứ tin cậy tất cả ứng dụng có apple trong partitionID. Cũng có thể dùng **`Python`** cho việc này.

### <span class="translation-source-anchor" id="two-additional-attributes"></span>Hai thuộc tính bổ sung

- **Invisible**: Đây là cờ boolean dùng để **ẩn** mục này khỏi ứng dụng Keychain trên **giao diện người dùng** <sup>[[1]](#references)</sup>
- **General**: Dùng để lưu trữ **siêu dữ liệu** (vì vậy KHÔNG ĐƯỢC MÃ HÓA)<sup>[[1]](#references)</sup>
  - Microsoft đã lưu trữ ở dạng văn bản thuần tất cả các mã thông báo làm mới để truy cập điểm cuối nhạy cảm.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>Chuỗi khóa bảo vệ dữ liệu: liệt kê, sau đó truy vấn một mục

Chạy `SecItemCopyMatching` từ **ứng dụng đã ký trong ngữ cảnh đăng nhập của người dùng đích** với `kSecUseDataProtectionKeychain: true`; đừng cho rằng `security dump-keychain` hoặc truy vấn SecItem mặc định đã tìm kiếm kho này. Bên gọi chỉ thấy các nhóm truy cập mà họ được cấp quyền.<sup>[[5]](#references)</sup>

Nếu mã kiểm thử chạy bên trong một tiến trình khác, quyền truy cập chuỗi khóa bảo vệ dữ liệu của nó tuân theo các quyền của tệp thực thi máy chủ đó. Kiểm tra các quyền đã ký thực tế bằng `codesign -d --entitlements - /path/to/Target.app` và xem [các quyền ký mã của macOS](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md) để biết các bước kiểm tra liên quan.<sup>[[7]](#references)</sup>

Trước tiên, chỉ yêu cầu **các thuộc tính** cho một lớp mục. `kSecAttrSynchronizableAny` bao gồm cả các kết quả khớp cục bộ và có thể đồng bộ hóa qua iCloud; bỏ qua khóa này sẽ loại trừ các mục có thể đồng bộ hóa.<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip` tránh hiển thị giao diện xác thực trong khi liệt kê trên diện rộng, nhưng phải đánh đổi bằng việc bỏ qua các kết quả khớp được bảo vệ.<sup>[[9]](#references)</sup> Nếu cần, hãy lặp lại với `kSecClassInternetPassword`.

```swift
import Security
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecUseDataProtectionKeychain as String: true,
    kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
    kSecMatchLimit as String: kSecMatchLimitAll,
    kSecReturnAttributes as String: true,
    kSecUseAuthenticationUI as String: kSecUseAuthenticationUISkip
]
var result: CFTypeRef?
let status = SecItemCopyMatching(query as CFDictionary, &result)
print(status)
if status == errSecSuccess, let items = result as? [[String: Any]] {
    for item in items { print(item) }
}
```

Để đọc bí mật được phép, hãy tạo một truy vấn **mới** và có phạm vi hẹp cho mục đã chọn (ví dụ: lớp, dịch vụ và tài khoản), đặt `kSecReturnData: true` và `kSecMatchLimit: kSecMatchLimitOne`, đồng thời dự liệu rằng có thể cần xác thực riêng cho mục đó hoặc sẽ gặp lỗi. **Không** kết hợp `kSecReturnData` với `kSecMatchLimitAll` cho các mục mật khẩu.<sup>[[10]](#references)</sup> Kết quả `errSecItemNotFound` cũng có thể do chọn sai kho, bộ lọc đồng bộ hóa, hoặc thiếu quyền nhóm truy cập, chứ không phải do thông tin xác thực không tồn tại.<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [#OBTS v5.0: "Bẻ khóa Chuỗi khóa macOS" - Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Nhà phát triển Apple — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist - Phiên bản mới của phần mềm đánh cắp dữ liệu MacSync trên macOS nhắm đến những người đam mê tiền mã hóa và nhà phát triển](https://securelist.com/macsync-new-version/121383/)
- [4] [Bản sao trang man của Apple security(1)](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — Về các API và cách triển khai keychain trên máy Mac](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Diễn đàn Nhà phát triển Apple — SecItem: Kiến thức cơ bản](https://developer.apple.com/forums/thread/724023)
- [7] [Diễn đàn Nhà phát triển Apple — SecItem: Những cạm bẫy và phương pháp hay nhất](https://developer.apple.com/forums/thread/724013)
- [8] [Nhà phát triển Apple — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Nhà phát triển Apple — Truy cập các mục trong Keychain bằng Face ID hoặc Touch ID](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Nhà phát triển Apple — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
