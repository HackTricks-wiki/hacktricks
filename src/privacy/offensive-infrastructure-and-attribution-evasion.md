# <span class="translation-source-anchor" id="offensive-infrastructure-and-attribution-evasion"></span>Hạ tầng tấn công và né tránh quy kết

{{#include ../banners/hacktricks-training.md}}

Hiếm khi một tác nhân có được tính ẩn danh đáng kể chỉ nhờ một proxy. Các chiến dịch thực tế xây dựng một **đồ thị phân tách**: tác nhân kết nối tới một nút truy cập, các nút trung chuyển che giấu nút đó khỏi nút thoát, các máy chủ chuyển hướng bảo vệ C2 thực, còn những tên miền dùng một lần trỏ tới biên công khai.

Tham khảo [Danh mục kỹ thuật truy cập Internet ẩn danh](anonymous-internet-access-techniques.md) để xem tổng quan được chuẩn hóa về ưu/nhược điểm, triển khai và phát hiện của từng tuyến. Trang này đi sâu hơn vào cách phối hợp hạ tầng đối kháng.

```text
operator -> access relay -> traversal mesh -> exit/redirector -> target
                |                 |                |
          account/provider   relay operator   target telemetry
```

Do đó, địa chỉ cuối cùng mà mục tiêu nhìn thấy là bằng chứng về một tuyến kết nối, chứ không chứng minh ai là người điều khiển bàn phím. MITRE ánh xạ các thành phần chính với Acquire Infrastructure (T1583), Compromise Infrastructure (T1584), Proxy (T1090), Dynamic Resolution (T1568) và Web Service (T1102).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="infrastructure-classes"></span>Các loại hạ tầng

| Nhóm | Lý do tác nhân sử dụng | Dấu vết phơi lộ lâu dài | Điểm truy vết tốt nhất cho bên phòng thủ |
|---|---|---|---|
| VPS/đám mây thuê | Nhanh, dễ dự đoán, có thể định tuyến, dễ dựng lại | lịch sử khách thuê, thanh toán, bảng điều khiển, đăng nhập nguồn và ảnh hệ thống | sự kiện tài khoản/mặt phẳng điều khiển và dấu vân tay máy chủ lặp lại |
| VPN thương mại/Tor | Tập hợp địa chỉ thoát dùng chung lớn; không cần quản trị máy chủ | khả năng quan sát của nhà cung cấp/nút bảo vệ và tương quan thời gian đầu cuối | hành vi đích, bằng chứng tại điểm cuối và tương quan luồng |
| Proxy dân dụng/di động | ASN dân dụng và tính hợp lý về địa lý | hồ sơ của nhà môi giới/khách hàng; proxyware hoặc hành vi của thiết bị bị nhiễm | di chuyển bất khả thi, giao thức proxy và thay đổi địa chỉ theo phiên |
| Máy chủ/bộ định tuyến/IoT bị xâm nhập | Mượn uy tín và quyền tài phán của nạn nhân | implant, luồng quản lý và bộ điều khiển thượng nguồn lặp lại | dữ liệu đo từ xa của thiết bị và cấu trúc liên kết ORB, không phải một IP thoát duy nhất |
| CDN/redirector | Tách biệt nút biên công khai với C2 phía sau | cú pháp TLS/HTTP, chứng chỉ, định tuyến và dấu vết tài khoản đám mây | tương quan giữa nút biên và máy chủ gốc, cùng phân cụm hình dạng yêu cầu |
| Dịch vụ web hợp pháp | Hòa lẫn vào lưu lượng GitHub/đám mây/mạng xã hội được cho phép | mã thông báo API, mã định danh đối tượng/khách hàng thuê và dòng dõi tiến trình bất thường | tiến trình trên thiết bị đầu cuối cùng ngữ nghĩa dịch vụ/API |
| Đường truyền vật lý/di động/vệ tinh | Thay đổi nguồn gốc vật lý được nhận diện | dữ liệu RF, nhà mạng, thuê bao, thiết bị và vị trí | kết hợp bằng chứng vô tuyến/vật lý và mạng |

## <span class="translation-source-anchor" id="operational-relay-box-networks"></span>Mạng hộp chuyển tiếp vận hành

Một **mạng ORB** là đội proxy được quản lý, dùng làm dịch vụ trung gian. Mandiant chia chúng thành mạng được cung cấp sẵn gồm các máy chủ thuê, mạng không được cung cấp sẵn gồm bộ định tuyến/thiết bị IoT bị xâm nhập, và mạng kết hợp. Một cấu trúc liên kết trưởng thành có bốn vai trò logic:<sup>[[2]](#references)</sup>

1. **Máy chủ quản trị (ACOS):** duy trì danh mục, thông tin xác thực, tình trạng hoạt động và chính sách định tuyến.
2. **Nút truy cập/chuyển tiếp:** xác thực khách hàng hoặc người vận hành; đây là điểm vào ổn định của một mạng lưới luôn thay đổi.
3. **Các nút trung chuyển:** một hoặc nhiều hệ thống thuê hoặc bị xâm nhập chuyển tiếp các kết nối không rõ nội dung.
4. **Nút thoát/dàn dựng:** cung cấp địa chỉ nguồn cuối cùng cho các mục tiêu trinh sát, khai thác hoặc C2.

Mạng lưới có thể chọn nút thoát theo quốc gia, ASN, độ trễ hoặc tình trạng sẵn sàng, đồng thời thay thế các nút không khỏe mạnh. Mạng có thể được nhiều nhóm đe dọa cùng thuê. Mandiant từng ghi nhận một địa chỉ IPv4 chỉ còn liên kết với một số ORB trong tối thiểu 31 ngày; do đó, họ khuyến nghị xem **mạng lưới như một thực thể giống tác nhân đang tiến hóa**, thay vì chặn một danh sách IP đã lỗi thời.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="what-this-buysand-what-it-leaks"></span>Lợi ích đạt được—và dấu vết bị lộ

- Mục tiêu nhìn thấy một nút thoát có thể ở gần về mặt địa lý và trông giống kết nối dân dụng.
- Nút thoát nhìn thấy mục tiêu và nút liền trước, nhưng không nhất thiết thấy người vận hành.
- Dịch vụ truy cập biết khách hàng và yêu cầu định tuyến. Một mạng lưới do bên độc lập quản lý có thể tách khách hàng khỏi các nút thoát, nhưng lại tạo ra hồ sơ đối tác đối ứng có giá trị.
- Các cổng lặp lại, thứ tự bắt tay, biểu ngữ máy chủ, chứng chỉ, khung thời gian hoạt động và mối liên hệ giữa các bộ điều khiển có thể làm lộ toàn bộ mạng lưới, ngay cả khi địa chỉ IP thay đổi luân phiên.
- Bộ định tuyến bị xâm nhập thường thiếu dữ liệu đo từ xa ở thiết bị đầu cuối, nhưng nhà cung cấp dịch vụ Internet của nó vẫn có dữ liệu thuê bao và luồng mạng; việc thu giữ thiết bị sẽ làm lộ dấu vết của mã cấy/cấu hình.

{% hint style="info" %}
Trong một cuộc diễn tập được cho phép, hãy tái tạo cấu trúc mạng bằng máy ảo hoặc bộ định tuyến thuộc sở hữu của tổ chức, đồng thời lưu giữ bản đồ quy kết của bộ điều khiển. Không tuyển mộ proxy mở hoặc thiết bị của bên thứ ba. [Hướng dẫn phòng lab](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain) tạo ra cấu trúc các chặng mà bên phòng thủ có thể quan sát tương tự, nhưng không gây hại cho bên trung gian.
{% endhint %}

## <span class="translation-source-anchor" id="residential-and-mobile-proxy-networks"></span>Mạng proxy dân dụng và di động

Dịch vụ proxy dân dụng gán các phiên cho địa chỉ băng thông rộng của người dùng; proxy di động định tuyến lưu lượng ra ngoài thông qua các cụm NAT của nhà mạng. Nguồn cung có thể đến từ thiết bị được đăng ký rõ ràng, SDK/phần mềm proxy được tích hợp trong ứng dụng tiêu dùng, bên bán lại hoặc phần mềm độc hại. Những nguồn này không tương đương nhau: thiếu sự đồng thuận có hiểu biết sẽ biến dịch vụ bảo vệ quyền riêng tư thành hạ tầng bị xâm phạm.

Các chế độ luân chuyển ảnh hưởng đến việc phát hiện:

- **luân chuyển theo từng yêu cầu** tạo ra sự thay đổi nhanh chóng về IP và ASN/địa lý, trong khi danh tính ở các lớp cao hơn vẫn ổn định;
- **phiên cố định** giữ nguyên một nút thoát trong vài phút hoặc vài giờ, trông giống một thuê bao thông thường;
- **cổng kết nối ngược** chỉ cho khách hàng thấy một điểm cuối của nhà môi giới và tự chọn nút thoát ở phía trong;
- **cụm di động** đặt nhiều thuê bao thực phía sau một nhóm nhỏ địa chỉ NAT của nhà mạng, khiến việc chặn IP trở nên tốn kém.

Bên phòng thủ nên đối chiếu IP với phiên đã xác thực, dấu vân tay TLS/ứng dụng khách, thứ tự HTTP, cookie thiết bị và hành vi. Một lần đăng nhập được cho là từ địa phương, sau đó chuyển sang một quốc gia khác trong khi mọi đặc điểm ở lớp cao hơn vẫn giống hệt nhau, là dấu hiệu mạnh hơn so với chỉ dựa vào danh tiếng. Ngược lại, việc dùng chung địa chỉ và chuyển giao giữa các mạng di động cũng tạo ra những thay đổi hợp lệ, vì vậy đừng bao giờ coi việc phân loại là dân dụng/proxy như một kết luận cuối cùng.

### <span class="translation-source-anchor" id="proxyware-control-planes-and-reseller-overlap"></span>Mặt phẳng điều khiển của phần mềm proxy và sự chồng lấn giữa các bên bán lại

Đừng mô hình hóa một cụm proxy dân dụng như một danh sách các nút thoát đơn thuần. Phân tích hệ sinh thái IPIDEA đã phát hiện một **mặt phẳng điều khiển hai tầng** có thể được tái sử dụng: một SDK được nhúng trước tiên báo cáo siêu dữ liệu thiết bị/đăng ký đến miền Tầng Một và nhận thông tin lập lịch cùng các cặp IP:cổng `connect`/`proxy` của Tầng Hai. Nút này định kỳ thăm dò cổng connect của Tầng Hai để nhận tác vụ được mã hóa, mở kết nối thứ hai đến cổng proxy tương ứng và chuyển tiếp các byte được cung cấp đến đích yêu cầu. Các SDK và thương hiệu proxy về danh nghĩa khác nhau có các miền khám phá riêng, nhưng lại hội tụ về hạ tầng Tầng Hai dùng chung và các cụm nút thoát chồng lấn thông qua mối quan hệ sở hữu chung và bán lại.<sup>[[13]](#references)</sup>

```text
enrolled node -> Tier One domain        -> Tier Two IP:port pairs
enrolled node -> Tier Two connect port  -> destination + connection ID
enrolled node -> Tier Two proxy port   <-> customer bytes -> destination
```

Điều này tạo ra các điểm truy tìm có độ bền cao hơn so với việc chặn một dải IP dân dụng:<sup>[[13]](#references)</sup>

- một tiến trình tiện ích, VPN, trò chơi hoặc thiết bị nhúng bất ngờ gửi ID thiết bị/khóa khách hàng ổn định và nhận về danh sách máy chủ thay đổi;
- điểm cuối thăm dò một IP trực tiếp trên cổng bất thường, rồi ngay trước khi mở một socket đích mới, kết nối đến một cổng khác trên cùng địa chỉ;
- nhiều thương hiệu bề ngoài khác nhau dùng chung địa chỉ Tier Two, cú pháp giao thức, mã SDK hoặc các nút thoát;
- các ứng dụng riêng biệt liên hệ với những miền Tier One khác nhau nhận địa chỉ từ cùng một nhóm Tier Two.

Sự trùng lặp này cũng hạn chế khả năng quy kết: việc thấy một IP trong nhóm được một nhà cung cấp quảng bá không chứng minh được nhà bán lại, khách hàng hay tác nhân đe dọa nào đã sử dụng IP đó vào thời điểm liên quan. Lưu giữ dấu thời gian luồng, chuỗi tiến trình, nội dung phản hồi Tier One và mã định danh tác vụ Tier Two.<sup>[[13]](#references)</sup> Trong một cuộc diễn tập được cấp phép, chỉ mô phỏng cấu trúc phân cấp này bằng các điểm cuối thuộc sở hữu của tổ chức; tuyệt đối không đăng ký thiết bị người tiêu dùng hoặc phần mềm proxy của bên thứ ba.

## <span class="translation-source-anchor" id="multi-hop-proxy-chains"></span>Chuỗi proxy nhiều chặng

MITRE phân biệt proxy bên ngoài với **proxy nhiều chặng (T1090.003)**. Đặc tính quan trọng không phải là số chặng, mà là sự phân tách về thông tin và quyền quản trị.<sup>[[3]](#references)</sup>

```text
operator --encrypted--> entry A --encrypted/relayed--> exit B --> target
              sees source                         sees destination
```

Nếu một bên vận hành cả A và B, nhật ký dùng chung hoặc thời điểm luồng có thể giúp tái dựng mạch kết nối. Thêm các VPN thương mại nối tiếp từ cùng một điểm cuối/tài khoản có thể làm tăng độ trễ nhưng vẫn để lộ bằng chứng chung về danh tính, thanh toán và thời điểm. Tor giảm thiểu vấn đề này bằng cách chọn các relay độc lập và dùng thiết kế máy khách chung, nhưng một mạng tương tác có độ trễ thấp không thể đảm bảo chống lại người quan sát đo lường được cả hai đầu.

Các lỗi thường gặp gồm rò rỉ DNS hoặc IPv6, ứng dụng tự mở socket, lưu lượng quản lý đi thẳng đến relay, hoạt động đồng bộ, tái sử dụng khóa SSH và đăng nhập vào các tài khoản có thể định danh. Cách xác minh đúng là kiểm thử khi xảy ra lỗi: lần lượt dừng từng relay và chứng minh rằng khối lượng công việc không thể chuyển sang đường truyền không mã hóa.

### <span class="translation-source-anchor" id="tunnel-collapse-and-upstream-leakage"></span>Sụp đổ đường hầm và rò rỉ lên hạ tầng phía trên

Kiến trúc relay thường dễ bị quy kết nhất khi gặp sự cố. Unit 42 đã ghi nhận một tuyến gián điệp nhiều tầng sử dụng VPS hướng tới nạn nhân, VPS relay, proxy dân cư, Tor và các dịch vụ proxy khác; khi một đường hầm bị bỏ sót hoặc sụp đổ, hạ tầng ẩn phía trên kết nối trực tiếp với các hệ thống relay và hệ thống hướng tới nạn nhân. Cuộc điều tra tương tự cũng sử dụng một chứng chỉ X.509 từng bị lộ trong thời gian ngắn trên hạ tầng phía trên làm điểm pivot xuyên tầng.<sup>[[14]](#references)</sup>

Tách biệt **mặt phẳng dữ liệu** (`victim <-> exit`) khỏi **mặt phẳng điều khiển** (`operator/upstream -> relay administration`). Lưu giữ nhật ký truy cập và xác thực ở mọi tầng thuộc quyền sở hữu, lịch sử chứng chỉ và các kết nối thất bại ngắn—không chỉ các phiên C2 thành công. Một nguồn chỉ xuất hiện khi relay ngừng hoạt động hoặc trực tiếp quản trị nhiều nút hướng tới nạn nhân là ứng viên hạ tầng phía trên đáng tin cậy hơn một nút thoát thông thường, nhưng ASN/vị trí địa lý của nó vẫn chỉ là giả thuyết, không phải bằng chứng về danh tính của người vận hành.

Phòng thí nghiệm được cấp phép nên cấu hình để khối lượng công việc ngắt kết nối khi không an toàn. Với khối lượng công việc được cô lập trong không gian tên mạng Linux, tuyến đầu tiên phải đi qua đường hầm; sau khi gỡ bỏ tuyến này, cả yêu cầu lẫn tra cứu tuyến đều phải thất bại thay vì chọn đường lên vật lý:

```bash
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: dev wg0
ip -n workload link set wg0 down
ip netns exec workload curl --fail --connect-timeout 3 \
  --resolve "$OWNED_TEST_HOST:443:$OWNED_TEST_IP" "https://$OWNED_TEST_HOST/health"
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: unreachable
```

Lặp lại kiểm thử cho DNS và IPv6, cũng như tại từng ranh giới relay. Nếu bất kỳ phép thăm dò nào thành công, hãy ghi lại giao diện/địa chỉ nguồn thực tế trước khi sửa định tuyến theo chính sách hoặc tường lửa; đó là dấu vết rò rỉ quy kết mà điều tra viên sẽ nhìn thấy.

## <span class="translation-source-anchor" id="redirector-tiers-and-traffic-shaping"></span>Các tầng chuyển hướng và định hình lưu lượng

Một **bộ chuyển hướng** công khai chấp nhận lưu lượng phù hợp với cú pháp riêng của một chiến dịch và chuyển tiếp lưu lượng đó đến máy chủ nhóm được bảo vệ. Mọi thứ khác có thể bị từ chối hoặc được trả về nội dung vô hại.

```text
implant/browser -> CDN or redirector -> relay -> team server
                       |
                 request policy
           host + path + method + header + time
```

Nhiều tầng giúp hạn chế lộ diện: làm lộ một miền công khai không nhất thiết làm lộ máy chủ nhóm. CDN bổ sung năng lực anycast và một tên miền bên ngoài có uy tín, nhưng tài khoản CDN và nhật ký tại edge trở thành các điểm có thể truy vết nguồn gốc. Dấu vân tay TLS, lịch sử chứng chỉ, đường dẫn/thứ tự header đặc trưng, kích thước phản hồi, hành vi chuyển hướng và danh sách cho phép ở máy chủ gốc có thể nhóm các giao diện được cho là không liên quan.

Để phát hiện, hãy ghi lại các trường reverse proxy trước khi chuẩn hóa, so sánh SNI/Host/authority, kiểm tra các tổ hợp header hiếm, nhóm nội dung phản hồi và dấu vân tay TLS, đồng thời tìm kiếm nhật ký kiểm tra của dịch vụ đám mây/CDN để phát hiện cấu hình trùng lặp. Với các đội đỏ được ủy quyền, tránh sao chép thương hiệu thật hoặc đặt hoạt động thu thập thông tin xác thực sau một bên thứ ba không liên quan.

## <span class="translation-source-anchor" id="domain-fronting-and-domainless-fronting"></span>Đánh lạc hướng tên miền và đánh lạc hướng không tên miền

Với **đánh lạc hướng tên miền (T1090.004)** kiểu cổ điển, kết nối TLS quảng bá một tên miền mặt tiền được cho phép trong SNI, trong khi HTTP được mã hóa `Host` hoặc HTTP/2 `:authority` yêu cầu một tên miền máy chủ phụ trợ khác. Một CDN phối hợp sẽ định tuyến theo giá trị bên trong. Người quan sát mạng không giải mã TLS sẽ thấy tên miền mặt tiền; CDN thấy cả hai giá trị và máy chủ gốc. Ở các biến thể không tên miền, SNI có thể để trống trong khi một trường định tuyến khác chọn đích đến.<sup>[[4]](#references)</sup>

Đây không phải trò giả mạo thần kỳ: cách này chỉ hoạt động khi bên trung gian cố ý hoặc vô tình cho phép sự không khớp và biết cách định tuyến theo tên bên trong. Các nhà cung cấp lớn đã hạn chế đánh lạc hướng tên miền xuyên tài khoản. Encrypted ClientHello (ECH) làm thay đổi những gì người quan sát trên đường truyền có thể thấy, nhưng không xóa nhật ký CDN, thiết bị đầu cuối hay ứng dụng.

Các điểm cần kiểm tra để phát hiện gồm:

- quan hệ tiến trình cha-con trên thiết bị đầu cuối và đích đến không phù hợp với ứng dụng đó;
- SNI không khớp với authority HTTP ở nơi việc kiểm tra TLS hợp pháp và khả thi;
- nhật ký CDN cho thấy một tenant/tên miền mặt tiền định tuyến đến authority/máy chủ gốc khác;
- các phiên kéo dài bất thường hoặc diễn ra định kỳ đến một dịch vụ thường dùng tương tác;
- kích thước và nhịp luồng mã hóa ổn định dù tên miền mặt tiền thay đổi.

Phòng thí nghiệm an toàn mô phỏng sự không khớp định tuyến trên reverse proxy thuộc quyền sở hữu; không lạm dụng CDN công cộng.

## <span class="translation-source-anchor" id="dynamic-resolution-ddns-dga-and-fast-flux"></span>Phân giải động: DDNS, DGA và fast flux

Phân giải động tách dịch vụ logic khỏi hạ tầng cố định:

- **DDNS:** một máy khách đã xác thực cập nhật tên ổn định sau khi địa chỉ của nó thay đổi.
- **DGA:** thiết bị đầu cuối tạo tên miền từ một giá trị khởi tạo, thường là thời gian hoặc khóa nhưng đôi khi là nội dung công khai có thể thay đổi; người vận hành thiết lập DNS cho tên đang hoạt động.<sup>[[17]](#references)</sup>
- **Fast flux:** một tên miền trả về tập hợp địa chỉ bị xâm nhập/proxy thay đổi nhanh, thường với TTL thấp.
- **Double flux:** cả địa chỉ dịch vụ lẫn địa chỉ máy chủ tên có thẩm quyền đều luân phiên, qua đó che giấu cả lớp điều khiển.

Fast flux là một mô hình phân phối tải được dùng với mục đích đối kháng, chứ không đơn thuần là “nhiều câu trả lời DNS”. Bằng chứng mạnh hơn kết hợp TTL thấp, số lượng địa chỉ duy nhất cao, độ phân tán rộng về ASN/địa lý, thời gian tồn tại ngắn của nút, hành vi ứng dụng lặp lại và lịch sử đăng ký đáng ngờ. CDN thực sự có chung một số đặc tính đó. MITRE khuyến nghị đối chiếu hành vi DNS với tiến trình và các kết nối tiếp theo.<sup>[[5]](#references)</sup>

Có thể phát hiện DGA thông qua entropy từ vựng, mẫu phụ âm/chữ số, các đợt NXDOMAIN, những tên miền được nhìn thấy lần đầu đồng thời và ngữ cảnh tiến trình. DGA dùng danh sách từ và mô hình sinh đánh bại các quy tắc entropy đơn giản, khiến việc phân cụm theo thời gian trên toàn bộ đội máy và truy vết nguồn gốc tiến trình đầu cuối trở nên quan trọng hơn.

### <span class="translation-source-anchor" id="mutable-image-seed-for-a-wordlist-dga"></span>Hạt giống hình ảnh có thể thay đổi cho DGA dùng danh sách từ

DGA không nhất thiết phải phụ thuộc vào thời gian. Một trình tải lấy trang kênh Telegram công khai, đọc `src` của phần tử `tgme_page_photo_image`, tải ảnh hồ sơ đó xuống rồi băm **50 byte cuối cùng của tệp** thay vì các điểm ảnh đã giải mã. Bốn hạt giống băm chọn một tính từ, danh từ, động từ và số. Thay đổi hình ảnh sẽ làm thay đổi tên DNS được tạo ra mà không cần phát hành ứng dụng khách mới. Hãy giữ nguyên chính xác các byte của ảnh đã tải xuống và thứ tự danh sách từ ở cả hai phía; mã hóa lại ảnh hoặc sắp xếp lại danh sách sẽ tạo ra các tên khác nhau.<sup>[[17]](#references)</sup>

Với các danh sách từ được khôi phục từ ứng dụng khách, cách này tái tạo bước chọn tên. Hàm băm theo từng byte của mã nguồn sử dụng bộ tích lũy 64 bit, hệ số nhân `0x1000193` và các hạt giống riêng cho từng thành phần:<sup>[[17]](#references)</sup>

<details>
<summary>Tái tạo quá trình chọn tên từ danh sách từ với hạt giống là hình ảnh</summary>

```python
def wordlist_domain(image: bytes, adjectives: list[str], nouns: list[str], verbs: list[str], suffix: str) -> str:
    if len(image) < 50:
        raise ValueError("Image must contain at least 50 bytes")
    tail = image[-50:]
    def hashed(seed: int) -> int:
        value = seed
        for byte in tail:
            value = ((value ^ byte) * 0x1000193) & 0xFFFFFFFFFFFFFFFF
        return value
    a = adjectives[hashed(0x811C9DC5) % len(adjectives)]
    n = nouns[hashed(0xAF0154A5) % len(nouns)]
    v = verbs[hashed(0xFE5439E4) % len(verbs)]
    digit = hashed(0xFFA7471A) % 1000
    return f"{a}-{n}-{v}-{digit}.{suffix}"
```

</details>

Khác với [bộ phân giải dead-drop](#web-services-and-dead-drop-resolvers) công bố trực tiếp điểm cuối, đối tượng công khai ở đây chỉ cung cấp một hạt giống có thể thay đổi; ứng dụng khách tự suy ra điểm cuối.

Sau đó, tên được tạo sẽ được dùng để truy vấn bản ghi DNS TXT thông qua `https://dns.google/resolve?name=<domain>&type=TXT`. Ứng dụng khách giải mã Base64 trường `data` trong phản hồi JSON, xác minh chữ ký Ed25519 bằng khóa công khai được nhúng sẵn, rồi mới giải mã lệnh bằng AES-ECB. Văn bản thuần được quan sát bắt đầu bằng bộ chọn phương thức và URL dẫn tới một tải trọng được mã hóa. Việc kiểm tra chữ ký đồng nghĩa với việc chỉ có bản ghi TXT phân giải được thì không thể cung cấp lệnh điều khiển được chấp nhận.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="compromised-domains-and-domain-shadowing"></span>Tên miền bị xâm phạm và chiếm quyền tên miền con

Tác nhân có thể chiếm quyền tài khoản nhà đăng ký/DNS, tiếp quản tên miền con bị bỏ sót hoặc thêm bản ghi bên dưới một tên miền vốn có uy tín. **Chiếm quyền tên miền con** giữ nguyên tên miền gốc hợp pháp, trong khi số lượng lớn tên miền con do kẻ tấn công kiểm soát trỏ đến các máy chủ phát tán hoặc C2 thay đổi liên tục. Cách này tận dụng tuổi đời và uy tín của tên miền, đồng thời có thể né tránh việc chặn toàn bộ tên miền.<sup>[[6]](#references)</sup>

Đội ngũ phòng thủ cần nhật ký kiểm tra của nhà đăng ký và DNS có thẩm quyền, MFA, khóa registry/nhà đăng ký, cảnh báo về các ủy quyền/API token/máy chủ tên miền mới, giám sát Certificate Transparency và danh mục tài nguyên đám mây được DNS tham chiếu. Hãy điều tra riêng lịch sử phân giải và chứng chỉ của tên miền con, không dựa vào uy tín của tên miền gốc.

## <span class="translation-source-anchor" id="web-services-and-dead-drop-resolvers"></span>Dịch vụ web và bộ phân giải dead-drop

Một **bộ phân giải dead-drop (T1102.001)** lưu trữ một con trỏ được mã hóa tới C2 hiện tại bên trong bài đăng, hồ sơ, tài liệu, kho mã, đối tượng đám mây hoặc trường blockchain hợp pháp. Mã độc tải đối tượng công khai xuống, giải mã tên miền/IP rồi kết nối tới giai đoạn tiếp theo. Các biến thể hai chiều trao đổi lệnh hoặc tệp thông qua API dịch vụ.<sup>[[7]](#references)</sup>

Một biến thể bộ phân giải dành riêng cho GitHub chỉ sử dụng API Tìm kiếm Issues khi kênh kho mã đã xác thực gặp sự cố. Ứng dụng khách tìm các vấn đề phù hợp với ngày hiện tại, kho lưu trữ và loại vấn đề, truy cập URL bình luận của từng vấn đề và trích xuất bản mã nằm giữa các dấu `<!--` và `-->`. Sau khi giải mã theo từng máy chủ bằng khóa suy ra từ ngày, các trường như `Owner`, `LicRepo` và `LicToken` thay thế chủ sở hữu, đường dẫn và mã thông báo của kho lưu trữ chính. Nhờ đó, người vận hành có thể xoay vòng thông tin xác thực và điểm cuối mà không cần thay thế ứng dụng khách; bình luận trong vấn đề đóng vai trò bộ phân giải, còn các tệp trong kho lưu trữ vẫn là kênh giao nhiệm vụ.<sup>[[15]](#references)</sup>

Một biến thể Android chọn một trong hai trang Telegram công khai khi khởi động, rồi trích xuất bản mã nằm giữa hai lần xuất hiện của một dấu được nhúng trong APK. Ứng dụng giải mã giá trị bằng Base64URL rồi giải mã nó bằng AES-128-CBC: 16 byte đầu tiên của `SHA-256(marker)` là khóa, còn 16 byte tiếp theo là IV. Văn bản thuần là URL cơ sở C2 thực tế, không phải URL của trang Telegram. Khi tái tạo quá trình phân giải, hãy giữ nguyên nội dung trang và dấu chính xác; thay đổi trang công khai sẽ xoay vòng điểm cuối mà không cần dựng lại APK.<sup>[[16]](#references)</sup>

Cách này tăng khả năng chống chịu và che giấu C2 phía sau khỏi việc phân tích tĩnh nhị phân. Nó cũng tạo ra các mã định danh ổn định cho đối tượng, đối tượng thuê, kho lưu trữ, API và kiểu truy cập. Người phòng thủ nên liên kết:

1. tiến trình đã liên hệ với dịch vụ;
2. đường dẫn/đối tượng API chính xác và hàm băm phản hồi;
3. hoạt động giải mã hoặc xử lý chuỗi;
4. kết nối đi ra mới được thiết lập ngay sau đó; và
5. hành vi giống hệt ở những nơi khác trong toàn bộ hệ thống.

Việc chặn toàn bộ GitHub, dịch vụ lưu trữ đám mây hoặc mạng xã hội hiếm khi khả thi. Chính sách lưu lượng ra ngoài nhận biết dịch vụ và đối chiếu ở cấp tiến trình hiệu quả hơn việc chỉ chặn theo tên miền.

## <span class="translation-source-anchor" id="personas-accounts-and-procurement-compartments"></span>Danh tính giả, tài khoản và các vùng tách biệt trong hoạt động mua sắm

Tính ẩn danh của hạ tầng sẽ thất bại nếu danh tính giả, email khôi phục, số điện thoại, phương thức thanh toán, trình duyệt hoặc IP quản trị tạo cầu nối giữa các vùng tách biệt. Các chiến dịch có liên hệ với nhà nước đã xây dựng hồ sơ mạng xã hội, danh tính email và tài khoản đám mây từ lâu trước khi sử dụng; ATT&CK ghi nhận việc này là Thiết lập tài khoản (T1585), bao gồm các kỹ thuật phụ về mạng xã hội, email và đám mây.<sup>[[8]](#references)</sup>

Người phòng thủ hoặc điều tra viên xây dựng đồ thị dựa trên:

- thời điểm tạo và đăng nhập lần đầu, khu vực, múi giờ và lịch làm việc;
- thông tin khôi phục, thiết bị MFA, giấy tờ tùy thân và phương tiện thanh toán;
- dấu vân tay trình duyệt/TLS và lịch sử mạng nguồn;
- việc tái sử dụng ảnh đại diện, nguồn gốc hình ảnh, văn phong và quá trình phát triển mạng lưới quan hệ xã hội;
- thông tin người đăng ký tên miền, máy chủ tên, chứng chỉ, mã phân tích hoặc bản cam kết trong kho lưu trữ được dùng chung;
- các thao tác trên mặt phẳng quản lý vượt qua kiến trúc chuyển tiếp công khai.

Đối với đội red team được ủy quyền, cần ghi nhận các nhân dạng tổng hợp cho người điều phối cuộc diễn tập, sử dụng các kênh khôi phục/thanh toán do tổ chức sở hữu, tránh mạo danh người thật không liên quan và có kế hoạch ngừng sử dụng. SOC có thể vẫn không hay biết; hoạt động không được phép trở nên thiếu trách nhiệm giải trình.

## <span class="translation-source-anchor" id="emerging-compound-patterns-to-threat-model"></span>Các kiểu kết hợp mới nổi cần lập mô hình mối đe dọa

Sau đây là **các tổ hợp do bên phòng thủ xây dựng**, không phải tuyên bố rằng một tác nhân cụ thể đã triển khai chính xác từng thiết kế này. Chúng kết hợp các thành phần cơ bản đã được quan sát và hữu ích làm giả thuyết cho đội purple team.

### <span class="translation-source-anchor" id="asymmetric-one-way-tasking"></span>Điều khiển tác vụ bất đối xứng một chiều

Lệnh đến thông qua một nguồn công khai, phát quảng bá hoặc chỉ cho phép nối thêm, trong khi kết quả được gửi đi qua một kênh không liên quan sau một khoảng trễ. Các ví dụ về thành phần cơ bản này gồm giao tiếp một chiều qua dịch vụ web và hộp thư chết. Việc tách biệt ngăn một luồng duy nhất trông giống như giao tiếp hai chiều và gây khó khăn cho việc đối chiếu yêu cầu/phản hồi đơn giản.<sup>[[9]](#references)</sup>

**Phát hiện:** lưu giữ dữ liệu đọc ở cấp đối tượng, sau đó đối chiếu các thay đổi trạng thái quy trình với những lần truyền dữ liệu đi sau đó trong một khoảng thời gian rộng hơn. Tìm một quy trình hiếm gặp đọc cùng một đối tượng công khai, ngay cả khi không có phản hồi tức thời.

### <span class="translation-source-anchor" id="multi-stage-channel-promotion"></span>Nâng cấp kênh qua nhiều giai đoạn

Giai đoạn đầu yên lặng kiểm kê và chỉ chuyển một số hệ thống được chọn sang kênh giai đoạn hai không liên quan. Điểm cuối, giao thức và quy trình ở giai đoạn hai có thể không dùng chung hạ tầng nào với giai đoạn đầu. Cách này hạn chế nguy cơ lộ hạ tầng có năng lực và được mô hình hóa rõ ràng trong ATT&CK T1104.<sup>[[10]](#references)</sup>

**Phát hiện:** kết hợp `first network process -> downloaded/configured state -> new process or injection -> unrelated destination`; không kết thúc sự cố sau khi chặn miền đầu tiên.

### <span class="translation-source-anchor" id="cross-protocol-relay-translation"></span>Chuyển đổi khi chuyển tiếp giữa các giao thức

Các bước chuyển tiếp khác nhau chuyển đổi HTTPS, QUIC, WebSocket, DNS, SSH hoặc API hàng đợi thông điệp thay vì chuyển tiếp gói tin một cách minh bạch. Việc chuyển đổi xóa bỏ dấu vân tay giao thức xuyên suốt từ đầu đến cuối, nhưng tạo ra các cổng có đặc điểm riêng về thời gian, đệm dữ liệu và chuyển đổi ngữ nghĩa. Đường hầm giao thức (T1572) có thể kết hợp với proxy và hành vi giả mạo dịch vụ.<sup>[[11]](#references)</sup>

**Phát hiện:** tìm các máy chủ cổng nhận một giao thức rồi khởi tạo giao thức khác với hành vi về số byte/thời gian có tương quan chặt chẽ; so sánh mục đích của điểm cuối với giao thức thực sự được truyền tải.

### <span class="translation-source-anchor" id="passive-activation-on-edge-devices"></span>Kích hoạt thụ động trên thiết bị biên

Thay vì phát tín hiệu định kỳ, một implant giám sát lưu lượng vốn đã đến bộ định tuyến/VPN và chỉ kích hoạt khi gặp giá trị bí mật, mẫu cổng nguồn hoặc mã thông báo đã xác thực. Lưu lượng bình thường vẫn tiếp tục đến dịch vụ thực. ATT&CK gọi đây là Phát tín hiệu lưu lượng (T1205), với các ví dụ đã được ghi nhận trên thiết bị mạng và APT.<sup>[[12]](#references)</sup>

**Phát hiện:** kiểm tra tính toàn vẹn của firmware/tệp, chụp gói tin thô trong quá trình truy tìm được ủy quyền, kiểm tra bộ lọc socket bất thường và hành vi dịch vụ khác biệt. Không có tín hiệu định kỳ không chứng minh rằng thiết bị biên sạch.

### <span class="translation-source-anchor" id="serverless-and-ephemeral-origin-rotation"></span>Luân phiên nguồn gốc không máy chủ và tồn tại ngắn hạn

Một lớp trung gian duy trì danh tính logic ổn định trong khi các hàm/containers tồn tại ngắn xử lý từng giai đoạn riêng lẻ trên nhiều vùng/tài khoản. Cách này rút ngắn thời gian tồn tại trên đĩa và giảm số IP nguồn cố định, nhưng dữ liệu đo từ xa về việc tạo tài nguyên trong mặt phẳng điều khiển, image/layer, vai trò, bí mật, ID yêu cầu và thanh toán trở thành đồ thị bền vững.

**Phát hiện:** lưu giữ nhật ký kiểm toán đám mây và nhật ký gọi hàm bên ngoài khối lượng công việc; phân cụm các mẫu triển khai, vai trò, khóa môi trường và mối quan hệ giữa lớp trung gian với nguồn gốc.

### <span class="translation-source-anchor" id="privacy-layer-diversity"></span>Đa dạng hóa lớp bảo mật quyền riêng tư

Một chiến dịch có thể chủ ý tránh dùng một chuỗi đồng nhất: chẳng hạn, một kênh dùng máy chuyển tiếp thuê, kênh giao nhiệm vụ dùng một đối tượng công khai, đường thoát đi qua liên kết di động của phòng thí nghiệm do đơn vị sở hữu, còn công tác quản trị dùng một mạng riêng của tổ chức. Cách này làm giảm giá trị của việc xâm phạm một nhà cung cấp, nhưng tăng rủi ro tương quan thời gian xuyên lớp và lỗi vận hành.

**Phát hiện:** lập dòng thời gian chiến dịch trên các cảm biến danh tính, DNS, SaaS, mạng và đám mây. Tìm các chuyển đổi trạng thái đồng bộ thay vì những chỉ dấu giống hệt nhau.

### <span class="translation-source-anchor" id="decentralized-or-transparency-log-dead-drops"></span>Điểm thả dữ liệu phi tập trung hoặc dùng nhật ký minh bạch

Một tác nhân có thể đặt một con trỏ mã hóa nhỏ trong bất kỳ hệ thống công khai bền vững nào có cơ chế chỉ ghi nối tiếp, kho lưu trữ định địa chỉ bằng nội dung hoặc luồng tương tự nhật ký minh bạch. Đối tượng công khai có khả năng chống gián đoạn, nhưng chỉ mục/giá trị băm nội dung cụ thể cùng hành vi thăm dò định kỳ của máy khách sẽ trở thành các mã định danh ổn định.

**Phát hiện:** ghi lại đầy đủ mã định danh API/đối tượng và giá trị băm phản hồi; cảnh báo khi các tiến trình bất thường thăm dò những đối tượng bất biến, sau đó giải mã hoặc tạo kết nối mới.

### <span class="translation-source-anchor" id="delayed-store-and-forward-operations"></span>Hoạt động lưu trữ rồi chuyển tiếp có độ trễ

C2 tương tác tạo ra mối tương quan thời gian rõ rệt. Thiết kế lưu trữ rồi chuyển tiếp sẽ gom các tác vụ mã hóa theo lô và trả kết quả sau vài phút hoặc vài giờ qua một hàng đợi khác hoặc phương thức chuyển vật lý. Thiết kế này hy sinh khả năng phản hồi để giảm tương quan thời gian đầu cuối.

**Phát hiện:** kéo dài cửa sổ tương quan, mô hình hóa việc truy cập hàng đợi định kỳ và kiểm tra khâu dàn dựng trên điểm cuối. Việc xử lý theo lô chuyển tín hiệu từ thời điểm gói tin sang hành vi tiến trình/tệp theo lịch; nó không xóa bỏ tín hiệu.

## <span class="translation-source-anchor" id="design-review-think-in-observers"></span>Rà soát thiết kế: hãy suy nghĩ theo góc nhìn của các bên quan sát

Với mỗi đường truyền, hãy điền bảng này trước khi triển khai và sau khi thu thập dữ liệu:

| Lớp | Có thấy nguồn không? | Có thấy đích không? | Có thấy nội dung không? | Mã định danh ổn định | Chủ thể lưu giữ/pháp lý |
|---|---:|---:|---:|---|---|
| mạng cục bộ/nhà mạng | | | | | |
| dịch vụ đầu vào/truy cập | | | | | |
| (các) nhà vận hành chuyển tiếp | | | | | |
| exit/redirector/CDN | | | | | |
| DNS có thẩm quyền/nhà đăng ký tên miền | | | | | |
| mục tiêu | | | | | |
| nhà cung cấp tài khoản/thanh toán | | | | | |

Nếu một nhà cung cấp thông thường có thể điền mọi cột, kiến trúc này giúp che giấu hoạt động khỏi mục tiêu nhưng không tạo được sự phân tách vững chắc. Nếu không có bộ điều khiển nội bộ nào có thể liên kết hoạt động với một đợt diễn tập, thì kiến trúc đó không phù hợp cho hoạt động red team chuyên nghiệp.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [MITRE ATT&CK — Thu thập cơ sở hạ tầng (T1583), xâm phạm cơ sở hạ tầng (T1584) và proxy (T1090)](https://attack.mitre.org/techniques/T1584/)
- [2] [Google Cloud/Mandiant — Các tác nhân gián điệp có liên hệ với Trung Quốc sử dụng mạng ORB](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [3] [MITRE ATT&CK — Proxy nhiều bước (T1090.003)](https://attack.mitre.org/techniques/T1090/003/)
- [4] [MITRE ATT&CK — Ngụy trang tên miền (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [5] [MITRE ATT&CK — DNS luân chuyển nhanh (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [6] [MITRE ATT&CK — Xâm phạm cơ sở hạ tầng: Tên miền (T1584.001)](https://attack.mitre.org/techniques/T1584/001/)
- [7] [MITRE ATT&CK — Dịch vụ web: Bộ phân giải Dead Drop (T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [8] [MITRE ATT&CK — Tạo tài khoản (T1585)](https://attack.mitre.org/techniques/T1585/)
- [9] [MITRE ATT&CK — Dịch vụ web: Giao tiếp một chiều (T1102.003)](https://attack.mitre.org/techniques/T1102/003/)
- [10] [MITRE ATT&CK — Kênh đa giai đoạn (T1104)](https://attack.mitre.org/techniques/T1104/)
- [11] [MITRE ATT&CK — Đường hầm giao thức (T1572)](https://attack.mitre.org/techniques/T1572/)
- [12] [MITRE ATT&CK — Phát tín hiệu lưu lượng (T1205)](https://attack.mitre.org/techniques/T1205/)
- [13] [Google Threat Intelligence Group — Triệt phá mạng proxy dân dụng lớn nhất thế giới](https://cloud.google.com/blog/topics/threat-intelligence/disrupting-largest-residential-proxy-network)
- [14] [Unit 42 — Các chiến dịch bóng tối: Vạch trần hoạt động gián điệp toàn cầu](https://unit42.paloaltonetworks.com/shadow-campaigns-uncovering-global-espionage/)
- [15] [Unit 42 - Chiến dịch Blinder Tunnel nhắm vào cơ sở hạ tầng Iraq](https://unit42.paloaltonetworks.com/blinder-tunnel-targets-critical-infrastructure/)
- [16] [RemControl: AI tạo ra các lớp phủ. Nạn nhân mất mã PIN](https://www.group-ib.com/blog/remcontrol-android-banking-trojan/)
- [17] [Check Point Research — Mánh khóe cũ được triển khai thông qua các tệp nhị phân ChatGPT và Claude đã ký](https://research.checkpoint.com/2026/tricks-from-the-past-deployed-via-signed-chatgpt-and-claude-binaries/)

{{#include ../banners/hacktricks-training.md}}
