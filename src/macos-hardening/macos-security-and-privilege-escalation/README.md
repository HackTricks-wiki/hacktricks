# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>Bảo mật macOS & leo thang đặc quyền

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>macOS cơ bản

Nếu chưa quen với macOS, hãy bắt đầu với những kiến thức cơ bản cùng các tài liệu tham khảo về ứng phó sự cố, phân tích phần mềm độc hại và lệnh được liệt kê bên dưới.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- Các **tệp & quyền đặc biệt của macOS:**


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- Các **người dùng** macOS phổ biến


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- **Kiến trúc** của **kernel**


{{#ref}}
mac-os-architecture/
{{#endref}}

- Các **dịch vụ và giao thức mạng** macOS phổ biến


{{#ref}}
macos-protocols.md
{{#endref}}

- **macOS mã nguồn mở:** [Apple Open Source](https://opensource.apple.com/) liên kết đến các thành phần hệ điều hành đã được phát hành thông qua [danh mục Bản phát hành](https://opensource.apple.com/releases/). Hãy dùng các liên kết GitHub trong danh mục để xem mã nguồn thay vì các URL `/source/...` cũ.<sup>[[6]](#references)</sup>
  - Chọn thẻ bản phát hành macOS trong [distribution-macOS](https://github.com/apple-oss-distributions/distribution-macOS) và theo liên kết đến mô-đun con được ghim của thành phần để kiểm tra mã nguồn đã phát hành cho bản đó, thay vì cho rằng nhánh `main` của thành phần tương ứng với bản phát hành ấy.<sup>[[7]](#references)</sup>
  - Với các thành phần riêng lẻ như [dyld](https://github.com/apple-oss-distributions/dyld), hãy dùng **Thẻ** để chọn phiên bản và tải xuống bản lưu trữ **tar.gz** hoặc **zip** (ví dụ: bản lưu trữ mã nguồn [dyld-852.2](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)).<sup>[[8]](#references)[[9]](#references)</sup> Xem thêm [kiến trúc kernel XNU](mac-os-architecture/).

### <span class="translation-source-anchor" id="macos-mdm"></span>MDM macOS

Trong môi trường doanh nghiệp, các hệ thống macOS thường được quản lý bằng giải pháp quản lý thiết bị di động (MDM). Vì vậy, từ góc độ của kẻ tấn công, việc hiểu cách MDM hoạt động là hữu ích:


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>Kiểm tra, gỡ lỗi và fuzzing macOS


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>Các biện pháp bảo vệ an ninh của macOS


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>Bề mặt tấn công

### <span class="translation-source-anchor" id="file-permissions"></span>Quyền đối với tệp

Nếu một **tiến trình chạy với quyền root ghi** vào một tệp mà người dùng có thể kiểm soát, người dùng có thể lợi dụng điều này để **leo thang đặc quyền**.\
Điều này có thể xảy ra trong các trường hợp sau:

- Tệp được sử dụng đã do người dùng tạo (thuộc sở hữu của người dùng)
- Người dùng có thể ghi vào tệp được sử dụng thông qua quyền của một nhóm
- Tệp được sử dụng nằm trong thư mục thuộc sở hữu của người dùng (người dùng có thể tạo tệp)
- Tệp được sử dụng nằm trong thư mục thuộc sở hữu của root, nhưng người dùng có quyền ghi vào đó thông qua một nhóm (người dùng có thể tạo tệp)

Có thể **tạo một tệp** sẽ được **root sử dụng** cho phép người dùng **lợi dụng nội dung của tệp** , hoặc thậm chí tạo **liên kết tượng trưng/liên kết cứng** để trỏ tệp đó đến một vị trí khác.

Đối với loại lỗ hổng này, đừng quên **kiểm tra các trình cài đặt `.pkg` dễ bị tấn công**:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>Trình xử lý phần mở rộng tệp và lược đồ URL

Các ứng dụng được đăng ký bất thường để xử lý phần mở rộng tệp hoặc lược đồ URL có thể tạo ra bề mặt tấn công hữu ích hoặc cơ hội chiếm quyền trình xử lý.


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>Leo thang đặc quyền TCC / SIP trên macOS

Trên macOS, **ứng dụng và tệp nhị phân có thể có quyền** truy cập vào các thư mục hoặc cài đặt khiến chúng có đặc quyền cao hơn những ứng dụng khác.

Do đó, kẻ tấn công muốn xâm nhập thành công một máy macOS sẽ cần **leo thang đặc quyền TCC** (hoặc thậm chí **bỏ qua SIP**, tùy theo mục đích).

Các đặc quyền này thường được cấp thông qua **entitlements** trong chữ ký mã hoặc thông qua quyền truy cập được người dùng phê duyệt và ghi lại trong **cơ sở dữ liệu TCC**. Một số đặc quyền cũng có thể được kế thừa từ tiến trình cha, tùy thuộc vào chuỗi bảo vệ và thực thi.<sup>[[5]](#references)</sup>

Hãy xem các liên kết này để biết cách [**leo thang đặc quyền TCC**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses), [**bỏ qua TCC**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html), và tìm hiểu cách [**SIP từng bị vượt qua**](macos-security-protections/macos-sip.md#sip-bypasses).

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>Leo thang đặc quyền truyền thống trên macOS

Từ góc độ đội đỏ, leo thang lên root là một mục tiêu quan trọng khác. Trang sau trình bày các phương pháp phổ biến:


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>Tuân thủ macOS

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Ứng phó sự cố trên OS X: Lập trình kịch bản và phân tích](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Nghệ thuật về phần mềm độc hại trên Mac, Tập 1 - Phân tích](https://taomm.org/)
- [3] [NicolasGrimonpont/Cheatsheet - Các lệnh và công cụ bảo mật cho macOS/Linux/Windows](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne - Tài nguyên bảo mật macOS](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 - Bảo mật cục bộ trên macOS: thoát khỏi sandbox và bỏ qua TCC (YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)
- [6] [Nguồn mở của Apple - Các bản phát hành](https://opensource.apple.com/releases/)
- [7] [Nguồn mở của Apple - Bản phân phối macOS](https://github.com/apple-oss-distributions/distribution-macOS)
- [8] [Nguồn mở của Apple - dyld](https://github.com/apple-oss-distributions/dyld)
- [9] [Tài liệu GitHub - Tải xuống các kho lưu trữ mã nguồn](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)

{{#include ../../banners/hacktricks-training.md}}
