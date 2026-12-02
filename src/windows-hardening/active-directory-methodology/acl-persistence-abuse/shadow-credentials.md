# Shadow Credentials

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Giới thiệu <a href="#3f17" id="3f17"></a>

**Xem bài viết gốc để biết [toàn bộ thông tin về kỹ thuật này](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).**<sup>[[1]](#references)</sup>

Tóm lại, quyền kiểm soát **`msDS-KeyCredentialLink`** của người dùng hoặc máy tính có thể cho phép kẻ tấn công thêm thông tin xác thực khóa, xác thực với tư cách đối tượng đó bằng PKINIT và—khi KDC cùng tài khoản hỗ trợ các luồng cần thiết—sử dụng vé thu được với `S4U2Self`/user-to-user để lấy NT hash của đối tượng.<sup>[[1]](#references)</sup>

Trong bài viết, một phương pháp được trình bày để thiết lập **thông tin xác thực xác thực bằng khóa công khai-riêng tư**, nhằm lấy một **Service Ticket** duy nhất có chứa NTLM hash của mục tiêu. Quá trình này liên quan đến NTLM_SUPPLEMENTAL_CREDENTIAL được mã hóa bên trong Privilege Attribute Certificate (PAC), và có thể giải mã giá trị này.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>Yêu cầu

Để áp dụng kỹ thuật này, cần đáp ứng một số điều kiện:<sup>[[1]](#references)</sup>

- Cần có ít nhất một Domain Controller chạy Windows Server 2016.
- Domain Controller phải được cài đặt chứng chỉ số xác thực máy chủ.
- Lược đồ thư mục phải có `msDS-KeyCredentialLink`; DC chạy Windows Server 2016 trở lên và chứng chỉ hỗ trợ PKINIT trên KDC là các yêu cầu thực tế về nền tảng được nghiên cứu mô tả. Hãy xác minh lược đồ và sự kết hợp các DC của miền thay vì cho rằng chỉ riêng nhãn mức chức năng của miền quyết định khả năng khai thác.
- Cần có một tài khoản được ủy quyền chỉnh sửa thuộc tính msDS-KeyCredentialLink của đối tượng mục tiêu.

## <span class="translation-source-anchor" id="abuse"></span>Khai thác

Việc khai thác Key Trust đối với các đối tượng máy tính bao gồm các bước ngoài việc lấy Ticket Granting Ticket (TGT) và NTLM hash. Các lựa chọn bao gồm:<sup>[[1]](#references)</sup>

1. Tạo **RC4 silver ticket** để hoạt động với tư cách người dùng có đặc quyền trên máy chủ dự kiến.
2. Sử dụng TGT với **S4U2Self** để mạo danh **người dùng có đặc quyền**, đòi hỏi phải sửa đổi Service Ticket để thêm một service class vào tên dịch vụ.

Một ưu điểm đáng kể của việc khai thác Key Trust là nó chỉ giới hạn ở khóa riêng do kẻ tấn công tạo ra, tránh ủy quyền cho các tài khoản có khả năng dễ bị tấn công và không cần tạo tài khoản máy tính, vốn có thể khó xóa bỏ.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Công cụ

### [**Whisker**](https://github.com/eladshamir/Whisker)

Whisker sử dụng DSInternals để thao tác với `msDS-KeyCredentialLink` từ C#. Whisker và công cụ tương ứng bằng Python là **pyWhisker** hỗ trợ thêm, liệt kê, xóa từng thông tin xác thực khóa và xóa toàn bộ thông tin này.<sup>[[2]](#references)[[4]](#references)</sup>

Các chức năng của **Whisker** gồm:

- **Add**: Tạo một cặp khóa và thêm thông tin xác thực khóa.
- **List**: Hiển thị tất cả các mục thông tin xác thực khóa.
- **Remove**: Xóa thông tin xác thực khóa được chỉ định.
- **Clear**: Xóa toàn bộ thông tin xác thực khóa, có thể làm gián đoạn việc sử dụng WHfB hợp lệ.

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

pyWhisker mang quy trình này đến **các hệ thống kiểu UNIX** với Impacket và PyDSInternals, bao gồm các thao tác liệt kê/thêm/xóa và nhập/xuất JSON.<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

ShadowSpray liệt kê các đối tượng miền mà người vận hành có quyền như `GenericWrite`/`GenericAll`, cố gắng thêm key credentials trên diện rộng và có các chế độ dọn dẹp/đệ quy. Việc rải rộng gây gián đoạn và dễ bị phát hiện; hãy dùng các mục tiêu cụ thể và lưu lại từng DeviceID được thêm để có thể xóa chính xác.<sup>[[3]](#references)</sup>

ADWS có thể chuyển tiếp thao tác ghi key credential khi LDAP trực tiếp bị lọc. Xem [quy trình làm việc SOAPy ADWS](../adws-enumeration.md#shadow-credentials-over-adws).<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Shadow Credentials: Lạm dụng ánh xạ tài khoản Key Trust để chiếm quyền kiểm soát tài khoản](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker - Công cụ chiếm quyền kiểm soát tài khoản AD bằng cách thao túng msDS-KeyCredentialLink](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray - Công cụ rải Shadow Credentials trên toàn miền](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker - Phiên bản Python của công cụ Shadow Credentials](https://github.com/ShutdownRepo/pywhisker)
- [5] [SOAPy Wiki – Hậu khai thác](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
