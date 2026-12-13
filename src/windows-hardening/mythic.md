# <span class="translation-source-anchor" id="mythic"></span>Thần thoại

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-mythic"></span>Mythic là gì?

Mythic là một khung điều khiển và chỉ huy (C2) mô-đun, cộng tác, mã nguồn mở được thiết kế cho hoạt động red team. Nó cho phép người vận hành quản lý và triển khai các agent (payload) trên nhiều hệ điều hành khác nhau, bao gồm Windows, Linux và macOS. Mythic cung cấp giao diện người dùng trên trình duyệt để nhiều người vận hành giao nhiệm vụ, xử lý tệp, quản lý SOCKS/rpfwd và tạo payload.

Khác với các framework nguyên khối, bản thân kho lưu trữ Mythic **không** đi kèm các loại payload hoặc hồ sơ C2. Agent, wrapper và hồ sơ C2 thường được cài đặt dưới dạng các thành phần bên ngoài và có thể được cập nhật độc lập với lõi Mythic.

### <span class="translation-source-anchor" id="installation"></span>Cài đặt

Để cài đặt Mythic, hãy làm theo hướng dẫn trong **[kho lưu trữ Mythic](https://github.com/its-a-feature/Mythic)** chính thức. Lệnh khởi tạo phổ biến chạy từ thư mục Mythic là:

```bash
sudo make
sudo ./mythic-cli start
```

Nếu Mythic đã chạy, thông thường bạn có thể thêm agent hoặc hồ sơ mới bằng `./mythic-cli install github ...`, sau đó khởi động lại Mythic hoặc chỉ cần khởi chạy trực tiếp thành phần mới.

### <span class="translation-source-anchor" id="agents"></span>Agent

Mythic hỗ trợ nhiều agent, tức là các **payload thực hiện tác vụ trên những hệ thống đã bị xâm nhập**. Mỗi agent có thể được tùy chỉnh theo nhu cầu cụ thể và chạy trên các hệ điều hành khác nhau.

Theo mặc định, Mythic không cài đặt agent nào. Các agent cộng đồng mã nguồn mở có tại [**https://github.com/MythicAgents**](https://github.com/MythicAgents), và [**bảng tính năng của cộng đồng**](https://mythicmeta.github.io/overview/agent_matrix.html) rất hữu ích để nhanh chóng kiểm tra các hệ điều hành, định dạng payload, wrapper và hồ sơ C2 được hỗ trợ.<sup>[[1]](#references)</sup>

Để cài đặt agent từ tổ chức đó, bạn có thể chạy:

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/<agent-name>
sudo ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
sudo -E ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

Dạng `sudo -E` hữu ích khi bạn cài đặt từ môi trường không phải root. Bạn có thể thêm agent mới bằng lệnh trước đó ngay cả khi Mythic đang chạy.

### <span class="translation-source-anchor" id="c2-profiles"></span>Hồ sơ C2

Hồ sơ C2 trong Mythic định nghĩa **cách các agent giao tiếp với máy chủ Mythic**. Chúng xác định giao thức giao tiếp, phương thức mã hóa và các thiết lập khác. Bạn có thể tạo và quản lý hồ sơ C2 thông qua giao diện web của Mythic.

Theo mặc định, Mythic được cài đặt mà không có hồ sơ nào; tuy nhiên, bạn có thể tải một số hồ sơ từ kho lưu trữ [**https://github.com/MythicC2Profiles**](https://github.com/MythicC2Profiles) bằng cách chạy:

```bash
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/<c2-profile>
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http
```

Các hồ sơ cần lưu ý hiện nay đối với người vận hành:

- [`http`](https://github.com/MythicC2Profiles/http): lưu lượng GET/POST không đồng bộ cơ bản.
- [`httpx`](https://github.com/MythicC2Profiles/httpx): lưu lượng HTTP linh hoạt hơn với nhiều miền callback, chuyển đổi dự phòng/luân phiên vòng tròn, tiêu đề/tham số truy vấn tùy chỉnh và các phép biến đổi thông điệp (`base64`, `base64url`, `xor`, `netbios`, `prepend`, `append`) được đặt trong cookie, tiêu đề, tham số truy vấn hoặc nội dung.
- [`dynamichttp`](https://github.com/MythicC2Profiles/dynamichttp): định hình thông điệp HTTP dựa trên JSON/TOML khi hồ sơ `http` tĩnh quá dễ bị nhận diện.

### <span class="translation-source-anchor" id="current-platform-notes"></span>Ghi chú hiện tại về nền tảng

- Nhiều agent và profile công khai hiện được cài đặt bằng các image container từ xa dựng sẵn.
  Nếu bạn fork một thành phần hoặc vá cục bộ mà Mythic vẫn dùng hành vi cũ
  , hãy kiểm tra các mục `.env` được tạo cho `*_REMOTE_IMAGE`,
  `*_USE_BUILD_CONTEXT` và `*_USE_VOLUME`; bật 
  `*_USE_BUILD_CONTEXT="true"` thường là cách khiến Mythic dựng lại từ Docker context cục bộ của bạn
   thay vì âm thầm dùng lại image từ xa.
- Các script trình duyệt là một trong những tính năng cải thiện trải nghiệm có giá trị nhất của Mythic
   đối với người vận hành: chúng có thể biến đầu ra lệnh thô thành bảng, trình xem
   ảnh chụp màn hình, liên kết tải xuống, liên kết tìm kiếm và các nút gửi tác vụ tiếp theo
   trực tiếp từ giao diện người dùng. Các bản dựng Mythic hiện tại cho phép mỗi người vận hành giữ
   script riêng, bật/tắt chúng trên toàn cục hoặc theo từng tác vụ; chúng cho kết quả tốt nhất
   khi agent trả về JSON có cấu trúc thay vì văn bản thuần. Điều này đặc biệt
   hữu ích cho các quy trình lặp lại như `ls`, `ps`, phân loại sự cố và duyệt tệp.<sup>[[4]](#references)[[6]](#references)</sup>
- Các bản dựng Mythic mới hơn cũng hỗ trợ giao tác vụ tương tác và các mẫu Push C2
   giúp giảm nhu cầu thăm dò bằng `sleep 0` trong các hoạt động nặng về PTY/SOCKS/rpfwd
  . Khi agent/profile hỗ trợ, cách này thường tốn ít tài nguyên hơn
   so với việc liên tục gửi yêu cầu đến máy chủ chỉ để duy trì một kênh tương tác
   khả dụng.<sup>[[3]](#references)</sup>
- Các trình dựng Mythic hiện tại thuộc thế hệ 3.4 hiểu ngữ cảnh tốt hơn những gì các bài viết cũ
   ngụ ý: giờ đây có thể nhóm hoặc ẩn các tham số dựng dựa trên hệ điều hành được chọn
   hoặc các tùy chọn dựng khác; các loại payload có thể khai báo liệu chúng có hỗ trợ
  nhiều profile C2 hoặc nhiều instance của cùng một C2 trong một bản dựng hay không, và
   các khác biệt tham số C2 cho phép agent ẩn những trường mà nó thực sự không
   triển khai. Điều này quan trọng khi bạn chuyển đổi giữa `http`, `httpx`, `smb`,
  `tcp` và `websocket`, vì phạm vi cấu hình an toàn/hợp lệ không còn là một biểu mẫu tĩnh
   đơn giản nữa.<sup>[[5]](#references)</sup>
- Nếu bạn đang xây dựng một cặp agent/profile tùy chỉnh và không muốn dùng định dạng thông điệp JSON của Mythic
   hoặc cơ chế mã hóa mặc định trên đường truyền, hãy dùng một
  `translation_container`: Mythic loại bỏ UUID, chuyển blob đã mã hóa cùng
  vật liệu khóa cho bộ chuyển đổi qua gRPC và chờ nhận lại các byte theo định dạng gốc của agent
  . Đây là cách gọn gàng để hỗ trợ các giao thức nhị phân, định khung tùy chỉnh hoặc
   mã hóa phía agent mà không cần viết lại toàn bộ máy chủ.
- Hãy nhớ rằng callback được liên kết/P2P không chỉ chuyển tiếp tác vụ. Luồng
  `get_tasking` của Mythic cũng có thể mang theo phản hồi cùng dữ liệu `delegates`, `socks`,
  `rpfwd` và `interactive`. Trên thực tế, một callback thoát mạng có thể phục vụ
   các callback bên trong và các kênh pivot trong cùng một vòng lặp thăm dò; nếu các agent con
   tự thực hiện các lần kết nối định kỳ, `get_delegate_tasks=false` sẽ ngăn
   agent cha vô tình lấy các tác vụ đang chờ trong hàng đợi của callback bên trong.

### <span class="translation-source-anchor" id="wrapper-payloads"></span>Payload bọc

Payload bọc cho phép bạn giữ nguyên logic agent trong khi thay đổi cách biểu diễn trên đĩa của payload được chuyển giao hoặc lưu trữ.

- `service_wrapper`: chuyển một payload khác thành tệp thực thi dịch vụ Windows, hữu ích khi đường dẫn thực thi yêu cầu một tệp nhị phân dịch vụ hợp lệ.
- `scarecrow_wrapper`: bọc shellcode tương thích bằng trình nạp ScareCrow để tạo đầu ra có trình nạp, chẳng hạn như EXE/DLL/CPL.

## <span class="translation-source-anchor" id="apollo-agent"></span>[Tác tử Apollo](https://github.com/MythicAgents/Apollo)

Apollo là một agent Windows viết bằng C# sử dụng .NET Framework 4.0, được thiết kế để dùng trong các chương trình đào tạo của SpecterOps.<sup>[[2]](#references)</sup>

Cài đặt bằng lệnh:

```bash
./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes"></span>Ghi chú về bản dựng/cấu hình hiện tại

- Apollo hiện có thể tạo payload `WinExe`, `Shellcode`, `Service` và `Source`.
- Các profile Apollo thường được sử dụng là `http`, `httpx`, `smb`, `tcp` và `websocket`.
- `httpx` thường là lựa chọn linh hoạt hơn khi bạn cần xoay vòng tên miền, hỗ trợ proxy, tùy chỉnh vị trí thông điệp và chuyển đổi thông điệp, thay vì dùng profile `http` tĩnh cũ hơn.
- Apollo là một trong những agent cộng đồng có nhiều tính năng hoàn chỉnh nhất, hiện cung cấp các tích hợp phía Mythic như script trình duyệt, giao diện duyệt tệp/quy trình, ảnh chụp màn hình, ghi nhật ký phím, SOCKS, rpfwd, Push C2 và định tuyến P2P.
- Apollo hỗ trợ các payload bọc ngoài như `service_wrapper` và `scarecrow_wrapper`.
- Apollo hỗ trợ nạp lệnh động, nhờ đó bạn có thể giữ payload ban đầu gọn nhẹ rồi nạp thêm lệnh hoặc mô-đun Forge sau này, thay vì biên dịch mọi khả năng hậu khai thác vào bản dựng đầu tiên.
- Khi tạo đầu ra shellcode, trình dựng hiện tại của Apollo cũng cung cấp các lựa chọn định dạng Donut (`Binary`, `Base64`, `C`, `Ruby`, `Python`, `Powershell`, `C#`, `Hex`) và hành vi bỏ qua của Donut (`None`, `Abort on fail`, `Continue on fail`). Điều này hữu ích nếu mục tiêu cuối cùng là bọc lại shellcode bằng `service_wrapper`, `scarecrow_wrapper` hoặc trình nạp tùy chỉnh.
- `register_file` và `register_assembly` là các thành phần trung chuyển cho `execute_assembly`, `execute_pe`, `inline_assembly`, `execute_coff`, `powershell_import` và `powerpick`. Trong các bản dựng Apollo hiện tại, những tạo tác đã trung chuyển này được lưu đệm phía máy khách dưới dạng blob AES256 được bảo vệ bằng DPAPI.
- Kết quả của `ls` và `ps` tích hợp đặc biệt tốt với các script trình duyệt và giao diện duyệt tệp/quy trình của Mythic, giúp người vận hành phân loại tình huống nhanh hơn đáng kể trong các hoạt động cộng tác.
- Các tác vụ fork-and-run của Apollo kế thừa thiết lập quy trình hy sinh từ
  `spawnto_x86` / `spawnto_x64`, kế thừa lựa chọn tiến trình cha từ `ppid`, rồi
  sử dụng kỹ thuật tiêm hiện được chọn. Trên thực tế, điều này có nghĩa là
  việc tinh chỉnh OPSEC cho một lệnh thường ảnh hưởng đồng thời đến `execute_assembly`,
  `powerpick`, `mimikatz`, `pth`, `dcsync`, `execute_pe` và `spawn`.
- Các backend tiêm mã Apollo hiện được tài liệu hóa gồm `CreateRemoteThread`,
  `QueueUserAPC` (kiểu early-bird) và `NtCreateThreadEx` thông qua syscall. Hãy dùng
  `get_injection_techniques` trước các hoạt động hậu khai thác dễ gây chú ý, và dùng
  `set_injection_technique` nếu bạn cần chuyển khỏi kỹ thuật tiêm mã xung đột với mục tiêu hoặc lệnh muốn chạy.
  
- `blockdlls` chỉ ảnh hưởng đến các quy trình hy sinh được tạo cho các tác vụ hậu khai thác
  . Kết hợp với một mục tiêu `spawnto_x64` ít đáng ngờ hơn mặc định
  `rundll32.exe` trần, đây là một trong những thay đổi dễ thực hiện nhất ở phía Apollo
  trước khi chạy các tác vụ nặng về assembly/PowerShell.

### <span class="translation-source-anchor" id="detection-aware-net-agent-build-pipeline"></span>Quy trình xây dựng agent .NET có cân nhắc khả năng phát hiện

Một nhánh Apollo có cân nhắc khả năng phát hiện nên được xem là **vấn đề của toàn bộ hệ thống xây dựng**, chứ không phải chỉ là bước `obfuscate.exe` cuối cùng. Nghiên cứu tình huống này bổ sung cho [phương pháp né tránh AV](av-bypass.md) tổng quát và các [công cụ kiểm tra .NET](../reversing/reversing-tools-basic-methods/README.md): những thay đổi đối với mã định danh trên đường truyền, siêu dữ liệu IL, cách đóng gói phụ thuộc, phản chiếu và các tác vụ được biên dịch động tạo thành một ranh giới tương thích duy nhất.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="yara-aware-protocol-mutation"></span>Thay đổi giao thức có xét đến YARA

Kiểm tra các quy tắc công khai dành cho tệp/bộ nhớ trước khi thay đổi mã. Ví dụ, quy tắc `Multi_Trojan_Mythic_4beb7e17` của Elastic sẽ khớp khi có bất kỳ **7 trong số 11** chuỗi JSON/hành động của Mythic, bao gồm `task_id`, `post_response`, `c2_profile`, `get_tasking` và `get_delegate_tasks`. Đổi tên đủ trường có thể vượt qua ngưỡng đó, nhưng đây là các giá trị giao thức chứ không phải ký hiệu trang trí: agent và phần triển khai máy chủ/profile tương ứng phải được thay đổi đồng bộ.<sup>[[7]](#references)[[8]](#references)</sup>

Việc này chỉ loại bỏ một tập hợp tính năng tĩnh. Nhịp độ check-in, cấu trúc thông điệp, luồng tác vụ/phản hồi và quá trình tái dựng chuỗi lúc chạy vẫn có thể là dấu hiệu hành vi hoặc bộ nhớ; do đó, hãy xác thực cả tạo tác đã dựng lẫn một callback đã chạy thử, thay vì coi kết quả quét chuỗi sạch là thành công.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="merge-before-applying-global-transforms"></span>Gộp trước khi áp dụng các phép biến đổi toàn cục

Nhúng tài nguyên bằng các công cụ như Costura sẽ giữ các assembly đi kèm dưới dạng tài nguyên nén. Do đó, trình làm rối mã chỉ duyệt mô-đun bên ngoài sẽ bỏ sót tên kiểu và siêu dữ liệu của chúng; ngược lại, làm rối riêng từng DLL có thể gán các tên không tương thích cho những hợp đồng giữa các assembly. Trước tiên, hãy gộp đầu ra bản dựng ở cấp IL (ví dụ bằng [ILRepack](https://github.com/gluck/il-repack)), sau đó áp dụng một ánh xạ đổi tên duy nhất cho mô-đun kết quả.<sup>[[8]](#references)</sup>

```text
agent.exe + dependency DLLs
          -> ILRepack -> merged.exe
          -> dnlib IL/metadata transforms
          -> AsmResolver PE/resource patching
          -> final payload
```

Một lượt xử lý tùy chỉnh có thể dùng [dnlib](https://github.com/0xd4d/dnlib) để biến đổi IL/siêu dữ liệu được quản lý và [AsmResolver](https://github.com/Washi1337/AsmResolver) để vá PE/tài nguyên sau khi ghi. Trong nghiên cứu tình huống, các lệnh `ldstr` đủ điều kiện được chuyển thành các lời gọi giải mã/giải mã hóa bằng khóa số nguyên, dựa trên khóa XOR cuộn 16 byte mới; trong khi đó, các ký hiệu và không gian tên được ánh xạ sang những tên kiểu doanh nghiệp có vẻ hợp lý thay vì các định danh tuần tự ngắn. Các lượt xử lý khác xóa một số thuộc tính trình biên dịch/trình gỡ lỗi, loại bỏ tham chiếu đến trình gộp/nhúng, đổi tên tài nguyên và vá thông tin phiên bản. Tạo lại hạt giống cho tên, mã chết và vật liệu mã hóa ở mỗi lần dựng độc lập: thay đổi bản mã sẽ loại bỏ các byte ổn định, nhưng một trình giải mã ổn định hoặc mẫu biến đổi dễ nhận biết tự nó đã là một dấu hiệu nhận diện.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="keep-dynamic-tasks-synchronized-with-the-payload"></span>Đồng bộ các tác vụ động với payload

Apollo có thể biên dịch mã nguồn tác vụ ở phía máy chủ, gửi byte DLL và nạp chúng bằng `Assembly.Load()`. Khi các kiểu công khai của agent cơ sở đã được đổi tên, những tác vụ biên dịch sau đó dựa trên API gốc sẽ không còn phân giải được. Hãy coi ánh xạ đổi tên đã xuất ra là một cấu phần ABI dành riêng cho payload:<sup>[[8]](#references)</sup>

1. Gắn ánh xạ và ngữ cảnh kiểu với đúng mã định danh payload/bản dựng.
2. Với mỗi lần dựng tác vụ, lấy ánh xạ đó và viết lại một cây mã nguồn tạm thời.
3. Chỉ viết lại các tham chiếu không gian tên, kiểu, kiểu lồng nhau/kiểu tổng quát, trường và thuộc tính đã được phân giải, sau đó biên dịch dựa trên assembly đã gộp và làm rối.
4. Từ chối các ánh xạ bị thiếu hoặc không khớp trước khi gửi tác vụ, đồng thời chạy thử nghiệm khởi tạo sau khi biên dịch.

Thay thế toàn cục một cách mù quáng là không an toàn vì một định danh cũng có thể xuất hiện trong chuỗi, khai báo biến cục bộ, truy cập thành viên, kiểu của framework hoặc không gian tên không liên quan. Nếu vẫn giữ lại trình viết lại văn bản/regex, hãy bảo vệ rõ ràng các ngữ cảnh đó và kiểm thử hồi quy mỗi khi lược đồ ánh xạ hoặc lượt đổi tên thay đổi.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="make-reflection-contracts-namespace-independent"></span>Không phụ thuộc vào không gian tên trong các hợp đồng reflection

Mã khám phá kiểm tra `t.FullName.StartsWith("Tasks.")` khiến không gian tên trở thành yếu tố bắt buộc và sẽ lỗi sau khi ánh xạ lại không gian tên. Thay vào đó, hãy khám phá dựa trên một quan hệ kiểu ổn định, đồng thời giữ nguyên tên lớp lệnh nếu cơ chế điều phối vẫn dùng `t.Name`:<sup>[[8]](#references)</sup>

```csharp
foreach (Type t in _tasksAsm.GetExportedTypes())
{
    if (t.IsSubclassOf(typeof(Tasking)) && !t.IsAbstract)
        _loadedTaskTypes[t.Name] = t;
}
```

Duy trì danh sách cho phép tường minh gồm các tên hiển thị qua reflection, trường bộ tuần tự hóa, điểm vào và API giữa các assembly không được đổi tên. Cuối cùng, dịch ngược kết quả bằng ILSpy/dnSpy, quét cả biểu diễn trên tệp lẫn trong bộ nhớ, và kiểm thử mọi đường dẫn lệnh/bộ nạp trong phòng thí nghiệm EDR; một bản dựng khởi chạy thành công vẫn có thể chứa các tác vụ bị hỏng do đổi tên hoặc hành vi chỉ bị phát hiện sau khi thực thi.<sup>[[8]](#references)</sup>

Agent này có rất nhiều lệnh, khiến nó rất giống Beacon của Cobalt Strike nhưng có thêm một số tính năng. Trong số đó, agent hỗ trợ:

### <span class="translation-source-anchor" id="common-actions"></span>Các thao tác thường dùng

- `cat`: In nội dung của một tệp
- `cd`: Thay đổi thư mục làm việc hiện tại
- `cp`: Sao chép tệp từ vị trí này sang vị trí khác
- `ls`: Liệt kê tệp và thư mục trong thư mục hiện tại hoặc đường dẫn được chỉ định
- `ifconfig`: Lấy thông tin về bộ điều hợp và giao diện mạng
- `netstat`: Lấy thông tin về kết nối TCP và UDP
- `pwd`: In thư mục làm việc hiện tại
- `ps`: Liệt kê các tiến trình đang chạy trên hệ thống mục tiêu (kèm thông tin bổ sung)
- `jobs`: Liệt kê tất cả tác vụ đang chạy liên quan đến các tác vụ thực thi kéo dài
- `download`: Tải tệp từ hệ thống mục tiêu về máy cục bộ
- `upload`: Tải tệp từ máy cục bộ lên hệ thống mục tiêu
- `reg_query`: Truy vấn các khóa và giá trị registry trên hệ thống mục tiêu
- `reg_write_value`: Ghi giá trị mới vào khóa registry được chỉ định
- `sleep`: Thay đổi khoảng thời gian ngủ của tác nhân, quyết định tần suất tác nhân liên lạc với máy chủ Mythic
- Và nhiều lệnh khác; dùng `help` để xem danh sách đầy đủ các lệnh hiện có.

### <span class="translation-source-anchor" id="privilege-escalation"></span>Leo thang đặc quyền

- `getprivs`: Bật tối đa các đặc quyền có thể trên mã thông báo của luồng hiện tại
- `getsystem`: Mở một handle đến winlogon và sao chép mã thông báo, qua đó leo thang đặc quyền lên cấp SYSTEM
- `make_token`: Tạo phiên đăng nhập mới và áp dụng phiên đó cho tác nhân, cho phép mạo danh người dùng khác
- `steal_token`: Đánh cắp mã thông báo chính từ một tiến trình khác, cho phép tác nhân mạo danh người dùng của tiến trình đó
- `pth`: Tấn công Pass-the-Hash, cho phép tác nhân xác thực với tư cách người dùng bằng mã băm NTLM của họ mà không cần mật khẩu dạng văn bản thuần
- `mimikatz`: Chạy các lệnh Mimikatz để trích xuất thông tin xác thực, mã băm và các thông tin nhạy cảm khác từ bộ nhớ hoặc cơ sở dữ liệu SAM
- `rev2self`: Hoàn nguyên mã thông báo của tác nhân về mã thông báo chính, qua đó hạ đặc quyền trở lại cấp ban đầu
- `ppid`: Thay đổi tiến trình cha của các tác vụ hậu khai thác bằng cách chỉ định ID tiến trình cha mới, giúp kiểm soát tốt hơn ngữ cảnh thực thi tác vụ
- `printspoofer`: Thực thi các lệnh PrintSpoofer để vượt qua các biện pháp bảo mật của bộ đệm in, cho phép leo thang đặc quyền hoặc thực thi mã
- `dcsync`: Đồng bộ hóa khóa Kerberos của người dùng sang máy cục bộ, cho phép bẻ khóa mật khẩu ngoại tuyến hoặc thực hiện các cuộc tấn công khác
- `ticket_cache_add`: Thêm vé Kerberos vào phiên đăng nhập hiện tại hoặc một phiên được chỉ định, cho phép tái sử dụng vé hoặc mạo danh

### <span class="translation-source-anchor" id="process-execution"></span>Thực thi tiến trình

- `assembly_inject`: Cho phép chèn trình tải assembly .NET vào một tiến trình từ xa
- `blockdlls`: Chặn các DLL không được Microsoft ký tải vào các tác vụ hậu khai thác
- `execute_assembly`: Thực thi assembly .NET trong ngữ cảnh của agent
- `execute_coff`: Thực thi tệp COFF trong bộ nhớ, cho phép chạy mã đã biên dịch trực tiếp trong bộ nhớ
- `execute_pe`: Thực thi tệp thực thi không được quản lý (PE)
- `keylog_inject`: Chèn trình ghi phím vào một tiến trình khác và truyền các lần nhấn phím về chế độ xem ghi phím của Mythic
- `screenshot` / `screenshot_inject`: Chụp trực tiếp màn hình nền hiện tại hoặc
  bằng cách chèn assembly chụp ảnh màn hình vào một tiến trình/phiên mục tiêu
- `get_injection_techniques`: Hiển thị các kỹ thuật chèn hiện có và kỹ thuật đang được chọn
- `inline_assembly`: Thực thi assembly .NET trong AppDomain dùng một lần, cho phép chạy mã tạm thời mà không ảnh hưởng đến tiến trình chính của agent
- `register_assembly`: Đăng ký assembly .NET để thực thi sau này
- `register_file`: Đăng ký tệp trong bộ nhớ đệm của agent để dùng sau này với `execute_*` hoặc tác vụ PowerShell
- `run`: Thực thi tệp nhị phân trên hệ thống mục tiêu, sử dụng PATH của hệ thống để tìm tệp thực thi
- `set_injection_technique`: Thay đổi kỹ thuật chèn được các tác vụ hậu khai thác sử dụng
- `shinject`: Chèn shellcode vào một tiến trình từ xa, cho phép chạy mã tùy ý trực tiếp trong bộ nhớ
- `inject`: Chèn shellcode của agent vào một tiến trình từ xa, cho phép chạy mã của agent trực tiếp trong bộ nhớ
- `spawn`: Tạo một phiên agent mới trong tệp thực thi được chỉ định, cho phép thực thi shellcode trong một tiến trình mới
- `spawnto_x64` và `spawnto_x86`: Thay đổi tệp nhị phân mặc định được dùng trong các tác vụ hậu khai thác thành đường dẫn được chỉ định, thay vì dùng `rundll32.exe` không có tham số, vốn rất dễ bị phát hiện.

### <span class="translation-source-anchor" id="mythic-forge"></span>Lò rèn thần thoại

Tính năng này cho phép **tải các tệp COFF/BOF** từ Mythic Forge, một kho lưu trữ các tải trọng và công cụ được biên dịch sẵn có thể thực thi trên hệ thống mục tiêu. Với tất cả các lệnh có thể tải, bạn có thể thực hiện những thao tác phổ biến bằng cách chạy chúng dưới dạng BOF trong tiến trình agent hiện tại (thường có OPSEC tốt hơn so với việc khởi chạy một tiến trình riêng).

Bắt đầu cài đặt chúng bằng:

```bash
./mythic-cli install github https://github.com/MythicAgents/forge.git
```

Sau đó, dùng `forge_collections` để hiển thị các mô-đun COFF/BOF từ Mythic Forge, giúp bạn chọn và nạp chúng vào bộ nhớ của tác nhân để thực thi. Theo mặc định, Apollo có thêm 2 bộ sưu tập sau:

- `forge_collections {"collectionName":"SharpCollection"}`
- `forge_collections {"collectionName":"SliverArmory"}`

Sau khi một mô-đun được nạp, nó sẽ xuất hiện trong danh sách như một lệnh khác, chẳng hạn `forge_bof_sa-whoami` hoặc `forge_bof_sa-netuser`.

Đối với BOF, hãy nhớ rằng Forge **không** chỉ chuyển một chuỗi đối số phẳng
 cho Apollo. Nó ánh xạ các tham số BOF sang định dạng mảng có kiểu của Mythic rồi
 chuyển tiếp chúng vào luồng `execute_coff` của Apollo. Nếu BOF được nạp từ Forge hoạt động
 bất thường, hãy kiểm tra kiểu đối số BOF hoặc entrypoint dự kiến, thay vì chỉ kiểm tra
 dòng lệnh bạn đã nhập. Cũng lưu ý rằng bộ nạp BOF mới hơn của Apollo đã thay đổi cách xử lý
 đối số so với các bản dựng rất cũ thời 2.3.1, vì vậy BOF lỗi thời hoặc
 bộ sưu tập cũ có thể bị lỗi chỉ vì kỳ vọng về cách đóng gói dữ liệu đã thay đổi.

### <span class="translation-source-anchor" id="powershell--scripting-execution"></span>Thực thi PowerShell và tập lệnh

- `powershell_import`: Nhập tập lệnh PowerShell (.ps1) mới vào bộ nhớ đệm của tác nhân để thực thi sau này
- `powershell`: Thực thi lệnh PowerShell trong ngữ cảnh của tác nhân, hỗ trợ tập lệnh nâng cao và tự động hóa
- `powerpick`: Tiêm một assembly bộ nạp PowerShell vào một tiến trình dùng làm vật hy sinh và thực thi lệnh PowerShell (không ghi nhật ký PowerShell).
- `psinject`: Thực thi PowerShell trong một tiến trình được chỉ định, cho phép chạy tập lệnh có mục tiêu trong ngữ cảnh của tiến trình khác
- `shell`: Thực thi lệnh shell trong ngữ cảnh của tác nhân, tương tự như chạy lệnh trong cmd.exe

### <span class="translation-source-anchor" id="lateral-movement"></span>Di chuyển ngang

- `jump_psexec`: Sử dụng kỹ thuật PsExec để di chuyển ngang sang máy chủ mới bằng cách sao chép tệp thực thi tác nhân Apollo (apollo.exe) sang đó trước rồi chạy tệp.
- `jump_wmi`: Sử dụng kỹ thuật WMI để di chuyển ngang sang máy chủ mới bằng cách sao chép tệp thực thi tác nhân Apollo (apollo.exe) sang đó trước rồi chạy tệp.
- `link` và `unlink`: Tạo và ngắt các liên kết P2P (ví dụ qua SMB/TCP) giữa các callback.
- `wmiexecute`: Thực thi lệnh trên hệ thống cục bộ hoặc hệ thống từ xa được chỉ định bằng WMI, có thể dùng thông tin xác thực để mạo danh.
- `net_dclist`: Lấy danh sách bộ điều khiển miền của miền được chỉ định, hữu ích để xác định các mục tiêu tiềm năng cho việc di chuyển ngang.
- `net_localgroup`: Liệt kê các nhóm cục bộ trên máy tính được chỉ định; mặc định là localhost nếu không chỉ định máy tính.
- `net_localgroup_member`: Lấy danh sách thành viên của nhóm cục bộ được chỉ định trên máy tính cục bộ hoặc từ xa, cho phép liệt kê người dùng trong các nhóm cụ thể.
- `net_shares`: Liệt kê các chia sẻ từ xa và khả năng truy cập của chúng trên máy tính được chỉ định, hữu ích để xác định các mục tiêu tiềm năng cho việc di chuyển ngang.
- `socks`: Bật proxy tương thích SOCKS 5 trên mạng mục tiêu, cho phép tạo đường hầm lưu lượng qua máy chủ bị xâm nhập. Tương thích với các công cụ như proxychains.
- `rpfwd`: Bắt đầu lắng nghe trên một cổng được chỉ định của máy chủ mục tiêu và chuyển tiếp lưu lượng qua Mythic đến IP và cổng từ xa, cho phép truy cập từ xa vào các dịch vụ trên mạng mục tiêu.
- `listpipes`: Liệt kê tất cả các named pipe trên hệ thống cục bộ, có thể hữu ích cho việc di chuyển ngang hoặc leo thang đặc quyền thông qua tương tác với các cơ chế IPC.

Để biết các nguyên hàm thực thi WMI cấp thấp được dùng bên dưới `jump_wmi` hoặc `wmiexecute`, hãy xem [WmiExec](lateral-movement/wmiexec.md). Để biết các kiểu pivot rộng hơn, hãy xem [Tunneling and Port Forwarding](../generic-hacking/tunneling-and-port-forwarding.md).

### <span class="translation-source-anchor" id="miscellaneous-commands"></span>Lệnh khác
- `help`: Hiển thị thông tin chi tiết về các lệnh cụ thể hoặc thông tin chung về tất cả lệnh hiện có trong agent.
- `clear`: Đánh dấu các tác vụ là 'đã xóa' để agent không thể nhận chúng. Bạn có thể chỉ định `all` để xóa tất cả tác vụ hoặc `task Num` để xóa một tác vụ cụ thể.  


## <span class="translation-source-anchor" id="poseidon-agent"></span>[Agent Poseidon](https://github.com/MythicAgents/poseidon)

Poseidon là một agent viết bằng Golang, biên dịch thành tệp thực thi cho **Linux và macOS** .

```bash
./mythic-cli install github https://github.com/MythicAgents/poseidon.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes-1"></span>Ghi chú về bản dựng/cấu hình hiện tại

- Các bản dựng Poseidon hiện tại nhắm đến Linux và macOS trên cả `x86_64` lẫn `arm64`.
- Các định dạng đầu ra được hỗ trợ gồm tệp thực thi gốc và các đầu ra kiểu thư viện dùng chung như `dylib` và `so`.
- Poseidon hỗ trợ `http`, `websocket`, `tcp` và `dynamichttp`; các công cụ dựng hiện tại cung cấp cài đặt đa tuyến ra ngoài như `egress_order` và ngưỡng chuyển đổi dự phòng.
- Siêu dữ liệu năng lực hiện tại của Poseidon cũng quảng bá các script trình duyệt, tích hợp trình duyệt tệp/quy trình, giao tác vụ tương tác, ghi phím, ảnh chụp màn hình, Push C2, SOCKS, rpfwd và P2P, nhờ đó nó có thể hoạt động như một nút pivot Linux/macOS thực thụ thay vì chỉ là một shell từ xa đơn giản.
- Các tùy chọn lúc dựng như `proxy_bypass` và `garble` đáng để kiểm tra khi bạn cần hành vi mạng gọn gàng hơn hoặc muốn tăng cường làm rối mã nhị phân Go.
- `pty` là một trong những lệnh cải thiện trải nghiệm đáng giá nhất gần đây cho các hoạt động Linux/macOS
  vì nó mở một PTY tương tác và có thể cung cấp một
  cổng phía Mythic để tương tác với terminal đầy đủ hơn mà không cần dùng cách khắc phục SOCKS cũ `sleep 0`
  + Giải pháp khắc phục cho SOCKS.
- Tài liệu hiện tại của Poseidon đặc biệt đáng chú ý đối với
  các hoạt động thiên về macOS: `jxa` thực thi JavaScript for Automation trong bộ nhớ,
  `screencapture` chụp màn hình desktop của người dùng đã đăng nhập, `clipboard_monitor` truyền liên tụccác thay đổi trên pasteboard, `execute_library` tải một dylib cục bộ rồi gọi một
  hàm trong đó, còn `libinject` buộc một tiến trình từ xa tải dylib trên đĩa
  .
- Đối với các tác vụ chạy lâu, hãy nhớ rằng Poseidon thực hiện công việc hậu khai thác
  trong các goroutine/luồng hoạt động theo cơ chế hợp tác, thay vì có thể bị buộc dừng ngay lập tức. Tài liệu
  cũng nêu rõ hiện chưa có tính năng làm rối mã agent tích hợp sẵn
  , vì vậy kỹ thuật ở cấp bản dựng/cấu hình quan trọng hơn so với các implant thương mại được
  làm rối mã kỹ lưỡng.

Để tìm hiểu các kỹ thuật đặc thù macOS liên quan đến hoạt động dùng Mythic, lạm dụng JAMF hoặc ý tưởng dùng MDM làm C2, hãy xem [Red Teaming trên macOS](../macos-hardening/macos-red-teaming/README.md).

Khi dùng trên Linux hoặc macOS, nó có một số lệnh thú vị:

### <span class="translation-source-anchor" id="common-actions-1"></span>Các thao tác thường dùng

- `cat`: In nội dung của một tệp
- `cd`: Thay đổi thư mục làm việc hiện tại
- `chmod`: Thay đổi quyền của một tệp
- `config`: Xem cấu hình hiện tại và thông tin máy chủ
- `cp`: Sao chép tệp từ vị trí này sang vị trí khác
- `curl`: Thực hiện một yêu cầu web đơn lẻ với tiêu đề và phương thức tùy chọn
- `upload`: Tải tệp lên mục tiêu
- `download`: Tải tệp từ hệ thống mục tiêu về máy cục bộ
- Và còn nhiều chức năng khác

### <span class="translation-source-anchor" id="search-sensitive-information"></span>Tìm kiếm thông tin nhạy cảm

- `triagedirectory`: Tìm các tệp đáng chú ý trong thư mục trên máy chủ, chẳng hạn như tệp nhạy cảm hoặc thông tin xác thực.
- `getenv`: Lấy tất cả biến môi trường hiện tại.

### <span class="translation-source-anchor" id="macos-specific-tradecraft"></span>Kỹ thuật khai thác hậu xâm nhập dành riêng cho macOS

- `jxa`: Thực thi JavaScript for Automation trong bộ nhớ thông qua `OSAScript`, rất hữu ích cho hoạt động khai thác hậu xâm nhập trên macOS bằng công cụ gốc mà không cần thả các tệp tập lệnh riêng.
- `clipboard_monitor`: Thăm dò bảng nhớ tạm và báo các thay đổi về Mythic,
  rất hữu ích cho các quy trình đánh cắp thông tin xác thực/mã thông báo dựa vào thao tác sao chép/dán.
- `screencapture`: Chụp màn hình máy tính của người dùng trên macOS.
- `execute_library`: Tải một dylib từ đĩa và gọi một hàm được xuất cụ thể.
- `libinject`: Tiêm một đoạn mã shellcode buộc tiến trình macOS khác tải dylib từ đĩa.
- `persist_launchd`: Tạo cơ chế duy trì hiện diện LaunchAgent / LaunchDaemon trực tiếp từ tác tử.

### <span class="translation-source-anchor" id="move-laterally"></span>Di chuyển ngang

- `ssh`: SSH đến máy chủ bằng thông tin xác thực được chỉ định và mở PTY mà không khởi chạy ssh.
- `sshauth`: SSH đến (các) máy chủ được chỉ định bằng thông tin xác thực được chỉ định. Bạn cũng có thể dùng lệnh này để thực thi một lệnh cụ thể trên máy chủ từ xa qua SSH hoặc dùng để truyền tệp bằng SCP.
- `link_tcp`: Kết nối với một tác tử khác qua TCP, cho phép các tác tử giao tiếp trực tiếp với nhau.
- `link_webshell`: Kết nối với một tác tử bằng hồ sơ P2P webshell, cho phép truy cập từ xa vào giao diện web của tác tử.
- `rpfwd`: Khởi động hoặc dừng chuyển tiếp cổng ngược, cho phép truy cập từ xa vào các dịch vụ trên mạng mục tiêu.
- `socks`: Khởi động hoặc dừng proxy SOCKS5 trên mạng mục tiêu, cho phép tạo đường hầm lưu lượng qua máy chủ bị xâm nhập. Tương thích với các công cụ như proxychains.
- `portscan`: Quét (các) máy chủ để tìm cổng đang mở, hữu ích trong việc xác định mục tiêu tiềm năng cho hoạt động di chuyển ngang hoặc các cuộc tấn công tiếp theo.

### <span class="translation-source-anchor" id="process-execution-1"></span>Thực thi tiến trình

- `shell`: Thực thi một lệnh shell duy nhất thông qua /bin/sh, cho phép thực thi trực tiếp các lệnh trên hệ thống đích.
- `run`: Thực thi một lệnh từ đĩa cùng các đối số, cho phép chạy tệp nhị phân hoặc tập lệnh trên hệ thống đích.
- `pty`: Mở một PTY tương tác, cho phép tương tác trực tiếp với shell trên hệ thống đích.

## <span class="translation-source-anchor" id="sage-supervised-tasking-through-mythic"></span>Sage: giao nhiệm vụ có giám sát thông qua Mythic

[Sage](https://github.com/MythicAgents/sage) là một vùng chứa trò chuyện của Mythic, không phải implant hay công cụ truy cập ban đầu. Sage yêu cầu Mythic phiên bản 4.0.15 trở lên và thông tin xác thực của nhà cung cấp mô hình hoặc một điểm cuối tương thích với OpenAI. Các hành động trên mục tiêu cũng yêu cầu một callback payload đang hoạt động. Cài đặt Sage từ thư mục Mythic, tạo kênh trò chuyện với mô hình `Sage` và cấu hình mô hình cùng thông tin xác thực. Bắt đầu ở chế độ `conversation` chỉ đọc; chỉ chuyển sang `supervised` khi sẵn sàng phê duyệt việc giao nhiệm vụ.<sup>[[9]](#references)[[10]](#references)</sup>

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/sage
```

Đối với một chiến dịch AD được ủy quyền và hướng đến mục tiêu cụ thể, hãy sử dụng quy trình sau:<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

1. Xác nhận callback dự kiến đang hoạt động. Kết nối BloodHound nếu Sage cần truy vấn [đường tấn công](active-directory-methodology/bloodhound.md); trò chuyện có giám sát vẫn có thể chạy mà không cần kết nối này. Khả năng `collect-graph` thu thập dữ liệu thư mục thông qua callback rồi nhập dữ liệu vào BloodHound, nhưng hoạt động thu thập tự động cần một cấu hình payload được hỗ trợ. Các cấu hình được ghi nhận là Apollo và Merlin; chỉ Apollo đã được xác nhận hoạt động thực tế.
2. Đặt kênh ở chế độ `supervised` và dùng `/goal <scoped objective>` để duy trì mục tiêu qua nhiều yêu cầu. Đối với một tác vụ trực tiếp, hãy xem lại callback, lệnh và các đối số trên thẻ phê duyệt Mythic của tác vụ đó. Một thẻ khả năng có thể phê duyệt nhiều tác vụ Mythic bên dưới, vì vậy hãy kiểm tra phạm vi trước khi chấp thuận. Chọn Từ chối để bỏ qua hành động đó; chọn Phản hồi để đưa ra hướng dẫn cho một đề xuất mới.
3. Kiểm tra `/state` sau mỗi bước. Sage chỉ ghi nhận một khả năng là đã đạt được khi bộ xác minh có thể liên kết khả năng đó với đầu ra tác vụ Mythic, tệp, thông tin xác thực hoặc bản ghi callback, hay dữ liệu BloodHound do payload thu thập. Một hàng đang chờ không đáp ứng điều kiện tiên quyết của khả năng tiếp theo. Nếu một tác vụ đã được phê duyệt chạm thời hạn chờ mà vẫn chưa xác nhận được đầu ra, hãy kiểm tra ID tác vụ Mythic trước khi phê duyệt thử lại; kết quả vẫn chưa rõ.

Sage phát hiện các tác nhân đã cài đặt và lược đồ lệnh của chúng từ Mythic, thay vì yêu cầu một payload cố định cho các tác vụ trực tiếp. Sage kiểm tra lệnh được đề xuất dựa trên các lệnh đã tải của callback và lược đồ tham số. Các khả năng tự động vẫn phụ thuộc vào bộ điều hợp dành riêng cho từng payload; việc phát hiện một lệnh không chứng minh rằng mọi khả năng đều hoạt động với tác nhân đó.<sup>[[9]](#references)[[10]](#references)</sup> Lược đồ hoặc liên kết tệp đã đăng ký thay đổi sẽ khiến tác vụ trực tiếp phải được phê duyệt lại. Mã thông báo kênh cũng cần có phạm vi Mythic tương ứng (ví dụ: `task.write` để giao tác vụ), nếu không công cụ được bảo vệ đó sẽ bị vô hiệu hóa.<sup>[[9]](#references)[[11]](#references)</sup>

Lớp năng lực của Sage chọn hành động dựa trên trạng thái Mythic và BloodHound đã quan sát, đồng thời chỉ ghi nhận tác động sau khi xác minh. Các năng lực `gpo-controlled-system-exec`, `adcs-esc-certificate-enroll` và `dcsync-account` vẫn yêu cầu quyền truy cập phù hợp; chúng không thay thế các điều kiện tiên quyết của [lạm dụng GPO](active-directory-methodology/acl-persistence-abuse/#sharpgpoabuse---abuse-gpo), [AD CS](active-directory-methodology/ad-certificates.md) hay [DCSync](active-directory-methodology/dcsync.md).<sup>[[9]](#references)[[11]](#references)</sup>

Đối với các hành động được công cụ hỗ trợ, hãy đặt tệp nhị phân đã được phê duyệt vào thư mục thả của Sage tại `Payload_Type/sage/tools/`. `/tools staged` liệt kê các tệp hiện có. Ở chế độ giám sát, Sage có thể đưa một tệp còn thiếu vào kho lưu trữ tệp vận hành của Mythic bằng `file.write` mà không cần thẻ phê duyệt riêng; thao tác này không tải tệp lên một callback hay thực thi tệp trên mục tiêu. Tác vụ callback về sau cần được phê duyệt.<sup>[[9]](#references)[[11]](#references)</sup>

Chế độ `auto` loại bỏ yêu cầu phê duyệt cho từng hành động và mới chỉ được thử nghiệm trong phòng lab GOAD. Mục tiêu kênh ở chế độ `supervised` **không** loại bỏ các yêu cầu phê duyệt.<sup>[[9]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Ma trận tính năng của các agent cộng đồng Mythic](https://mythicmeta.github.io/overview/agent_matrix.html)
- [2] [Tệp README của Apollo](https://github.com/MythicAgents/Apollo/blob/master/README.md)
- [3] [Điểm nổi bật của Mythic v3.2: Giao tác tương tác, C2 đẩy và trình duyệt tệp động](https://posts.specterops.io/mythic-v3-2-highlights-interactive-tasking-push-c2-and-dynamic-file-browser-7035065e2b3d)
- [4] [Tập lệnh trình duyệt - Tài liệu Mythic](https://docs.mythic-c2.net/operational-pieces/browser-scripts)
- [5] [Các bản cập nhật Mythic 3.3->3.4](https://docs.mythic-c2.net/updating/mythic-3.3-greater-than-3.4-updates)
- [6] [Chuyển đổi hoạt động Red Team với những tính năng ẩn của Mythic: Tập lệnh trình duyệt](https://specterops.io/blog/2025/08/21/transforming-red-team-ops-with-mythics-hidden-gems-browser-scripting/)
- [7] [Elastic protections-artifacts: Quy tắc YARA Multi_Trojan_Mythic](https://github.com/elastic/protections-artifacts/blob/main/yara/rules/Multi_Trojan_Mythic.yar)
- [8] [Từ bản fork đến framework: Những gì chúng tôi học được về xâm nhập agent khi chỉnh sửa Apollo](https://bishopfox.com/blog/from-fork-to-framework-what-modifying-apollo-taught-us-about-agent-invasion)
- [9] [Tệp README của Sage](https://github.com/MythicAgents/sage)
- [10] [Sage: AI cho hoạt động giả định bị xâm nhập, tích hợp trong Mythic](https://specterops.io/blog/2026/11/10/sage-ai-for-assumed-breach-operations-built-into-mythic/)
- [11] [Tài liệu tham khảo về công cụ và năng lực của Sage](https://github.com/MythicAgents/sage/blob/main/docs/reference/TOOLS_AND_CAPABILITIES.md)
