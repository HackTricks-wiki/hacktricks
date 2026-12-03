# <span class="translation-source-anchor" id="ai-risks"></span>Rủi ro AI

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="owasp-top-10-machine-learning-vulnerabilities"></span>10 lỗ hổng hàng đầu trong học máy của OWASP

OWASP đã xác định 10 lỗ hổng hàng đầu trong học máy có thể ảnh hưởng đến các hệ thống AI. Những lỗ hổng này có thể dẫn đến nhiều vấn đề bảo mật, bao gồm đầu độc dữ liệu, đảo ngược mô hình và các cuộc tấn công đối kháng. Hiểu rõ những lỗ hổng này là điều thiết yếu để xây dựng các hệ thống AI an toàn.

Để xem danh sách 10 lỗ hổng hàng đầu trong học máy được cập nhật và trình bày chi tiết, hãy tham khảo dự án [10 lỗ hổng hàng đầu trong học máy của OWASP](https://owasp.org/www-project-machine-learning-security-top-10/).<sup>[[1]](#references)</sup>

- **Tấn công thao túng đầu vào**: Kẻ tấn công thêm những thay đổi nhỏ, thường không thể nhìn thấy, vào **dữ liệu đầu vào** khiến mô hình đưa ra quyết định sai.\
    *Ví dụ*: Một vài vệt sơn trên biển báo dừng khiến ô tô tự lái “nhìn thấy” biển báo giới hạn tốc độ.

- **Tấn công đầu độc dữ liệu**: **Tập dữ liệu huấn luyện** bị cố tình làm nhiễm bẩn bằng các mẫu xấu, khiến mô hình học theo những quy tắc có hại.\
*Ví dụ*: Các tệp nhị phân chứa phần mềm độc hại bị gán nhãn sai là “lành tính” trong bộ dữ liệu huấn luyện phần mềm diệt vi-rút, khiến các phần mềm độc hại tương tự lọt qua hệ thống về sau.

- **Tấn công đảo ngược mô hình**: Bằng cách thăm dò đầu ra, kẻ tấn công xây dựng một **mô hình đảo ngược** để tái tạo các đặc trưng nhạy cảm của dữ liệu đầu vào ban đầu.\
*Ví dụ*: Tái tạo ảnh MRI của bệnh nhân từ các dự đoán của mô hình phát hiện ung thư.

- **Tấn công suy luận tư cách thành viên**: Kẻ tấn công kiểm tra xem **bản ghi cụ thể** có được dùng trong quá trình huấn luyện hay không bằng cách phát hiện sự khác biệt về độ tin cậy.\
*Ví dụ*: Xác nhận rằng giao dịch ngân hàng của một người xuất hiện trong dữ liệu huấn luyện của mô hình phát hiện gian lận.

- **Đánh cắp mô hình**: Việc truy vấn lặp đi lặp lại cho phép kẻ tấn công tìm hiểu các ranh giới quyết định và **sao chép hành vi của mô hình** (cũng như tài sản trí tuệ).\
*Ví dụ*: Thu thập đủ cặp hỏi đáp từ một API ML-as-a-Service để xây dựng một mô hình cục bộ gần tương đương.

- **Tấn công chuỗi cung ứng AI**: Xâm phạm bất kỳ thành phần nào (dữ liệu, thư viện, trọng số tiền huấn luyện, CI/CD) trong **quy trình ML** để làm hỏng các mô hình ở những bước tiếp theo.\
*Ví dụ*: Một phần phụ thuộc bị đầu độc trên kho mô hình khiến mô hình phân tích cảm xúc có cửa hậu được cài đặt trên nhiều ứng dụng.

- **Tấn công học chuyển giao**: Logic độc hại được cấy vào một **mô hình tiền huấn luyện** và vẫn tồn tại sau khi tinh chỉnh theo tác vụ của nạn nhân.\
*Ví dụ*: Một mạng trục thị giác có dấu kích hoạt ẩn vẫn làm đảo nhãn sau khi được điều chỉnh cho mục đích chẩn đoán hình ảnh y khoa.

- **Làm lệch mô hình**: Dữ liệu bị thiên lệch hoặc gán nhãn sai một cách tinh vi **làm lệch đầu ra của mô hình** để phục vụ mục tiêu của kẻ tấn công.\
*Ví dụ*: Chèn email rác “sạch” được gán nhãn là thư thường để bộ lọc thư rác cho phép các email tương tự lọt qua trong tương lai.

- **Tấn công tính toàn vẹn đầu ra**: Kẻ tấn công **thay đổi dự đoán của mô hình khi đang truyền**, chứ không sửa đổi chính mô hình, nhằm đánh lừa các hệ thống phía sau.\
*Ví dụ*: Đổi kết quả “độc hại” của bộ phân loại phần mềm độc hại thành “lành tính” trước khi tệp đến bước cách ly.

- **Đầu độc mô hình** --- Thay đổi trực tiếp, có chủ đích đối với chính **các tham số mô hình** , thường là sau khi giành được quyền ghi, nhằm làm thay đổi hành vi.\
*Ví dụ*: Điều chỉnh trọng số của mô hình phát hiện gian lận đang hoạt động để các giao dịch từ một số thẻ nhất định luôn được chấp thuận.


## <span class="translation-source-anchor" id="google-saif-risks"></span>Rủi ro theo Google SAIF

[SAIF (Khung bảo mật AI)](https://saif.google/secure-ai-framework/risks) của Google nêu ra nhiều rủi ro liên quan đến các hệ thống AI:<sup>[[2]](#references)</sup>

- **Đầu độc dữ liệu**: Các tác nhân độc hại thay đổi hoặc chèn dữ liệu huấn luyện/tinh chỉnh nhằm làm giảm độ chính xác, cài cửa hậu hoặc làm sai lệch kết quả, từ đó làm suy yếu tính toàn vẹn của mô hình trong toàn bộ vòng đời dữ liệu. 

- **Dữ liệu huấn luyện không được phép**: Việc đưa vào các bộ dữ liệu có bản quyền, nhạy cảm hoặc chưa được cấp phép sẽ tạo ra rủi ro pháp lý, đạo đức và hiệu năng vì mô hình học từ dữ liệu mà nó không được phép sử dụng. 

- **Can thiệp vào mã nguồn mô hình**: Các đối tượng trong chuỗi cung ứng hoặc người nội bộ can thiệp vào mã, phần phụ thuộc hoặc trọng số của mô hình trước hoặc trong khi huấn luyện có thể cấy logic ẩn vẫn tồn tại ngay cả sau khi huấn luyện lại. 

- **Xử lý dữ liệu quá mức**: Các biện pháp kiểm soát lưu giữ và quản trị dữ liệu yếu kém khiến hệ thống lưu trữ hoặc xử lý nhiều dữ liệu cá nhân hơn mức cần thiết, làm tăng nguy cơ lộ lọt và rủi ro tuân thủ. 

- **Đánh cắp mô hình**: Kẻ tấn công đánh cắp tệp/trọng số mô hình, gây mất tài sản trí tuệ và tạo điều kiện cho các dịch vụ sao chép hoặc những cuộc tấn công tiếp theo. 

- **Can thiệp vào quá trình triển khai mô hình**: Đối thủ sửa đổi các tạo tác mô hình hoặc hạ tầng phục vụ để mô hình đang chạy khác với phiên bản đã được thẩm định, có khả năng làm thay đổi hành vi. 

- **Tấn công từ chối dịch vụ ML**: Làm ngập API hoặc gửi đầu vào “miếng bọt biển” có thể tiêu hao tài nguyên tính toán/năng lượng và khiến mô hình ngừng hoạt động, tương tự các cuộc tấn công DoS truyền thống. 

- **Thiết kế ngược mô hình**: Bằng cách thu thập số lượng lớn cặp đầu vào-đầu ra, kẻ tấn công có thể sao chép hoặc chưng cất mô hình, thúc đẩy các sản phẩm bắt chước và các cuộc tấn công đối kháng được tùy chỉnh. 

- **Thành phần tích hợp không an toàn**: Các plugin, tác nhân hoặc dịch vụ nguồn dễ bị tấn công cho phép kẻ tấn công chèn mã hoặc leo thang đặc quyền trong quy trình AI. 

- **Chèn lệnh nhắc**: Tạo lệnh nhắc (trực tiếp hoặc gián tiếp) để lén đưa vào các chỉ thị ghi đè ý định của hệ thống, khiến mô hình thực hiện những lệnh ngoài dự kiến. 

- **Né tránh mô hình**: Các đầu vào được thiết kế kỹ lưỡng khiến mô hình phân loại sai, tạo thông tin ảo hoặc xuất nội dung bị cấm, làm suy giảm độ an toàn và niềm tin. 

- **Tiết lộ dữ liệu nhạy cảm**: Mô hình tiết lộ thông tin riêng tư hoặc bí mật từ dữ liệu huấn luyện hay ngữ cảnh người dùng, vi phạm quyền riêng tư và quy định. 

- **Dữ liệu nhạy cảm suy luận**: Mô hình suy đoán các thuộc tính cá nhân chưa từng được cung cấp, gây ra những tổn hại mới về quyền riêng tư thông qua suy luận. 

- **Đầu ra mô hình không an toàn**: Các phản hồi chưa được làm sạch chuyển mã độc hại, thông tin sai lệch hoặc nội dung không phù hợp đến người dùng hay hệ thống phía sau. 

- **Hành động trái phép**: Các tác nhân được tích hợp khả năng tự chủ thực hiện những thao tác ngoài dự kiến trong thế giới thực (ghi tệp, gọi API, mua hàng, v.v.) mà không có sự giám sát đầy đủ của người dùng.

## <span class="translation-source-anchor" id="mitre-ai-atlas-matrix"></span>Ma trận MITRE AI ATLAS

[Ma trận MITRE AI ATLAS](https://atlas.mitre.org/matrices/ATLAS) cung cấp một khuôn khổ toàn diện để hiểu và giảm thiểu các rủi ro liên quan đến hệ thống AI. Ma trận này phân loại nhiều kỹ thuật và chiến thuật tấn công mà đối thủ có thể sử dụng nhằm vào các mô hình AI, đồng thời chỉ ra cách sử dụng hệ thống AI để thực hiện nhiều kiểu tấn công khác nhau.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="llmjacking-token-theft--resale-of-cloud-hosted-llm-access"></span>LLMJacking (Đánh cắp token và bán lại quyền truy cập LLM lưu trữ trên đám mây)

Kẻ tấn công đánh cắp token phiên đang hoạt động hoặc thông tin xác thực API đám mây, rồi sử dụng trái phép các LLM trả phí được lưu trữ trên đám mây. Quyền truy cập thường được bán lại thông qua các proxy ngược đứng trước tài khoản của nạn nhân, chẳng hạn như các bản triển khai "oai-reverse-proxy". Hậu quả bao gồm tổn thất tài chính, việc sử dụng mô hình sai chính sách và bị quy trách nhiệm cho tổ chức của nạn nhân.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

TTPs:
- Thu thập token từ máy tính hoặc trình duyệt của nhà phát triển bị nhiễm; đánh cắp bí mật CI/CD; mua cookie bị rò rỉ.<sup>[[5]](#references)</sup>
- Thiết lập proxy ngược để chuyển tiếp yêu cầu đến nhà cung cấp chính thức, che giấu khóa phía máy chủ và phân phối yêu cầu cho nhiều khách hàng.<sup>[[5]](#references)</sup><sup>[[7]](#references)</sup>
- Lạm dụng các điểm cuối mô hình nền tảng trực tiếp để né tránh các biện pháp bảo vệ và giới hạn tốc độ của doanh nghiệp.<sup>[[4]](#references)</sup>

**Tái sử dụng khóa API trên máy chủ bị xâm nhập:** Sau khi máy chủ bị xâm nhập, mã cấy có thể gửi yêu cầu API mô hình trực tiếp từ máy chủ của nạn nhân rồi chuyển tiếp phản hồi qua C2, mà không cần xuất khóa API đám mây hoặc khởi chạy CLI AI cục bộ. Trong trình xử lý được quan sát, khóa do C2 cung cấp được ưu tiên; chỉ khi không có khóa này, mã cấy mới đọc `OPENAI_API_KEY` từ môi trường tiến trình của chính nó. Do đó, để sử dụng tài khoản của nạn nhân, cần có khóa hợp lệ mà tiến trình đó có thể truy cập và quyền truy cập vào API mô hình. Lệnh nhắc của kẻ vận hành được gửi đến API Chat Completions, còn đầu ra của mô hình và lượng token sử dụng được trả về qua C2. Điều này có thể tiêu tốn quyền truy cập mô hình trả phí của nạn nhân mà không cần chạy các công cụ AI của nhà phát triển, khác với [việc lạm dụng CLI AI cục bộ hoặc cấu hình MCP](../generic-methodologies-and-resources/phishing-methodology/ai-agent-abuse-local-ai-cli-tools-and-mcp.md).<sup>[[14]](#references)</sup>

Mitigations:
- Ràng buộc token với dấu vân tay thiết bị, dải IP và xác thực chứng thực ứng dụng; đặt thời hạn ngắn và yêu cầu làm mới bằng MFA.
- Giới hạn phạm vi khóa ở mức tối thiểu (không cấp quyền truy cập công cụ, chỉ đọc nếu phù hợp); luân chuyển khóa khi phát hiện bất thường.
- Chuyển toàn bộ lưu lượng qua máy chủ trung gian phía máy chủ, phía sau một cổng chính sách áp dụng bộ lọc an toàn, hạn mức theo tuyến và cô lập tenant.
- Theo dõi các kiểu sử dụng bất thường (chi tiêu tăng đột biến, khu vực khác thường, chuỗi UA) và tự động thu hồi các phiên đáng ngờ.
- Ưu tiên mTLS hoặc JWT được ký do IdP của bạn cấp thay vì khóa API tĩnh có thời hạn dài.

## <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Tăng cường bảo mật cho suy luận LLM tự lưu trữ

Chạy máy chủ LLM cục bộ để xử lý dữ liệu mật tạo ra bề mặt tấn công khác với các API được lưu trữ trên đám mây: các điểm cuối suy luận/gỡ lỗi có thể làm lộ prompt, ngăn xếp phục vụ thường để lộ một reverse proxy, còn các nút thiết bị GPU cho phép truy cập vào nhiều bề mặt `ioctl()`. Nếu bạn đang đánh giá hoặc triển khai dịch vụ suy luận tại chỗ, hãy xem xét ít nhất các điểm sau.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Rò rỉ prompt qua các điểm cuối gỡ lỗi và giám sát

Hãy xem API suy luận là một **dịch vụ nhạy cảm nhiều người dùng**. Các tuyến gỡ lỗi hoặc giám sát có thể làm lộ nội dung prompt, trạng thái slot, siêu dữ liệu mô hình hoặc thông tin hàng đợi nội bộ. Trong `llama.cpp`, endpoint `/slots` đặc biệt nhạy cảm vì nó hiển thị trạng thái của từng slot và chỉ nhằm phục vụ việc kiểm tra/quản lý slot.<sup>[[8]](#references)</sup>

Để nhận dạng dấu vân tay hộp đen và kiểm thử các trình chạy mô hình bị lộ cũng như các dịch vụ AI liên quan, hãy xem [Các dịch vụ AI tự lưu trữ bị lộ](AI-Exposed-Self-Hosted-AI-Services.md).

- Đặt một reverse proxy trước máy chủ suy luận và **mặc định từ chối**.
- Chỉ đưa vào danh sách cho phép những tổ hợp phương thức HTTP + đường dẫn chính xác mà máy khách/giao diện người dùng cần.
- Khi có thể, hãy tắt các điểm cuối tự kiểm tra ngay trong phần phụ trợ, chẳng hạn `llama-server --no-slots`.<sup>[[9]](#references)</sup>
- Liên kết reverse proxy với `127.0.0.1` và cho phép truy cập thông qua một phương thức truyền tải có xác thực, chẳng hạn chuyển tiếp cổng cục bộ SSH, thay vì công khai nó trên mạng LAN.

Ví dụ danh sách cho phép với nginx:

```nginx
map "$request_method:$uri" $llm_whitelist {
    default 0;

    "GET:/health"              1;
    "GET:/v1/models"           1;
    "POST:/v1/completions"     1;
    "POST:/v1/chat/completions" 1;
}

server {
    listen 127.0.0.1:80;

    location / {
        if ($llm_whitelist = 0) { return 403; }
        proxy_pass http://unix:/run/llama-cpp/llama-cpp.sock:;
    }
}
```

### <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>Container không đặc quyền, không mạng và dùng socket UNIX

Nếu trình nền suy luận hỗ trợ lắng nghe trên socket UNIX, hãy ưu tiên cách đó thay cho TCP và chạy container với **không có ngăn xếp mạng**:<sup>[[8]](#references)</sup>

```bash
podman run --rm -d \
  --network none \
  --user 1000:1000 \
  --userns=keep-id \
  --umask=007 \
  --volume /var/lib/models:/models:ro \
  --volume /srv/llm/socks:/run/llama-cpp \
  ghcr.io/ggml-org/llama.cpp:server-cuda13 \
    --host /run/llama-cpp/llama-cpp.sock \
    --model /models/model.gguf \
    --parallel 4 \
    --no-slots
```

Benefits:
- `--network none` loại bỏ khả năng tiếp xúc TCP/IP đến/đi và tránh các trình trợ giúp chế độ người dùng mà container không đặc quyền nếu không thì sẽ cần.
- Socket UNIX cho phép bạn dùng quyền POSIX/ACL trên đường dẫn socket làm lớp kiểm soát truy cập đầu tiên.
- `--userns=keep-id` và Podman không đặc quyền giúp giảm tác động của việc thoát khỏi container vì quyền root trong container không phải là root trên máy chủ.
- Các điểm gắn mô hình chỉ đọc làm giảm nguy cơ mô hình bị can thiệp từ bên trong container.

Đối với triển khai bền vững, có thể biểu diễn các hạn chế tương tự bằng các đơn vị Podman Quadlet. Nếu quyền truy cập GPU được ủy quyền thông qua Container Device Interface, hãy giữ cấu hình thiết bị CDI càng giới hạn càng tốt thay vì để lộ mọi nút bộ tăng tốc.<sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>Giảm thiểu số nút thiết bị GPU

Đối với suy luận dùng GPU, các tệp `/dev/nvidia*` là bề mặt tấn công cục bộ có giá trị cao vì chúng để lộ các trình xử lý `ioctl()` lớn của trình điều khiển và có khả năng cả các đường xử lý bộ nhớ GPU dùng chung.<sup>[[8]](#references)</sup>

- Không để các tệp `/dev/nvidia*` cho phép mọi người dùng ghi.
- Hạn chế quyền truy cập vào `nvidia`, `nvidiactl` và `nvidia-uvm` bằng `NVreg_DeviceFileUID/GID/Mode`, quy tắc udev và ACL, để chỉ UID container được ánh xạ mới có thể mở chúng.
- Đưa các mô-đun không cần thiết như `nvidia_drm`, `nvidia_modeset` và `nvidia_peermem` vào danh sách chặn trên các máy chủ suy luận không có màn hình.
- Chỉ nạp trước các mô-đun cần thiết khi khởi động, thay vì để môi trường chạy tùy tiện dùng `modprobe` để nạp chúng trong lúc khởi chạy suy luận.

Example:

```bash
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Một điểm quan trọng cần rà soát là **`/dev/nvidia-uvm`**. Ngay cả khi khối lượng công việc không dùng rõ ràng `cudaMallocManaged()`, các môi trường chạy CUDA gần đây vẫn có thể cần `nvidia-uvm`. Vì thiết bị này được dùng chung và xử lý việc quản lý bộ nhớ ảo GPU, hãy xem nó là một bề mặt có nguy cơ làm lộ dữ liệu giữa các đối tượng thuê. Nếu hệ thống phụ trợ suy luận hỗ trợ, hệ thống phụ trợ Vulkan có thể là một lựa chọn đánh đổi đáng cân nhắc, vì có thể không cần để lộ `nvidia-uvm` cho container.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>Cô lập bằng LSM cho các tiến trình suy luận

Nên dùng AppArmor/SELinux/seccomp để tăng cường phòng thủ cho tiến trình suy luận:<sup>[[8]](#references)</sup>

- Chỉ cho phép các thư viện dùng chung, đường dẫn mô hình, thư mục socket và nút thiết bị GPU thực sự cần thiết.
- Từ chối rõ ràng các quyền năng có rủi ro cao như `sys_admin`, `sys_module`, `sys_rawio` và `sys_ptrace`.
- Giữ thư mục mô hình ở chế độ chỉ đọc và chỉ giới hạn các đường dẫn có thể ghi trong những thư mục socket/bộ nhớ đệm của môi trường chạy.
- Theo dõi nhật ký từ chối, vì chúng cung cấp dữ liệu đo từ xa hữu ích để phát hiện khi máy chủ mô hình hoặc tải trọng sau khai thác tìm cách thoát khỏi hành vi được kỳ vọng.

Ví dụ về các quy tắc AppArmor cho một tiến trình chạy GPU:

```text
deny capability sys_admin,
deny capability sys_module,
deny capability sys_rawio,
deny capability sys_ptrace,

/usr/lib/x86_64-linux-gnu/** mr,
/dev/nvidiactl rw,
/dev/nvidia0 rw,
/var/lib/models/** r,
owner /srv/llm/** rw,
```

## <span class="translation-source-anchor" id="phantom-squatting-llm-hallucinated-domains-as-an-ai-supply-chain-vector"></span>Chiếm chỗ tên miền ảo: Tên miền do LLM tạo ảo giác như một vectơ tấn công chuỗi cung ứng AI

Chiếm chỗ tên miền ảo là **phiên bản tên miền/URL của việc chiếm chỗ tên gói ảo giác**. Thay vì tạo ảo giác về một tên gói không tồn tại, LLM tạo ảo giác về một **tên miền cổng thông tin, API, webhook, thanh toán, SSO, tải xuống hoặc hỗ trợ có vẻ hợp lý** cho một thương hiệu có thật, và kẻ tấn công đăng ký không gian tên đó trước khi con người hoặc tác nhân sử dụng.<sup>[[12]](#references)</sup><sup>[[13]](#references)</sup>

Điều này đáng lưu ý vì trong nhiều quy trình có AI hỗ trợ, đầu ra của mô hình được xem là một **phụ thuộc đáng tin cậy**:
- Nhà phát triển dán điểm cuối được đề xuất vào mã hoặc tích hợp CI/CD.
- Tác nhân AI tự động tải tài liệu, lược đồ, APK, tệp ZIP hoặc đích webhook.
- Các quy trình vận hành hoặc tài liệu được tạo có thể nhúng URL giả như thể đó là nguồn đáng tin cậy.

### <span class="translation-source-anchor" id="offensive-workflow"></span>Quy trình tấn công

1. **Dò tìm bề mặt ảo giác**: đặt câu hỏi gắn với thương hiệu về các quy trình làm việc thực tế như `admin`, `billing`, `sandbox`, `benefits`, `api`, `download`, `support`, `webhook`, hoặc cổng `mobile app`.<sup>[[12]](#references)</sup>
2. **Chuẩn hóa các ứng viên**: phân giải URL được tạo, gộp các phản hồi NXDOMAIN về tên miền đăng ký được cấp cao nhất, rồi loại bỏ mục trùng lặp trong các nhóm câu lệnh. Tập hợp câu lệnh nên đa dạng, chẳng hạn bằng cách loại bỏ các mục gần trùng lặp có **độ tương đồng Jaccard**.
3. **Ưu tiên các ảo giác có thể dự đoán**:
   - **Độ bền vững của ảo giác nhiệt (THP)**: cùng một tên miền giả xuất hiện ở nhiều mức nhiệt độ, kể cả mức thấp như `T=0.1`.
   - **Đồng thuận giữa các mô hình**: nhiều họ LLM tạo ra cùng một tên miền giả.
4. **Đăng ký và biến tên miền thành vũ khí** , sau đó lưu trữ các trang lừa đảo, tệp tải xuống APK/ZIP giả, công cụ đánh cắp thông tin đăng nhập, tài liệu độc hại hoặc các điểm cuối API thu thập bí mật/dữ liệu tải lên qua webhook. **Ảo giác chỉ ở cấp tên miền** dễ kiếm tiền nhất vì kẻ tấn công kiểm soát toàn bộ không gian tên; ảo giác về tên miền phụ/đường dẫn vẫn có thể bị lợi dụng khi tên miền cấp cao nhất đã chuẩn hóa chưa được đăng ký.
5. **Khai thác khoảng thời gian chưa có danh tiếng**: các tên miền mới đăng ký thường chưa có lịch sử trong danh sách chặn, danh tiếng URL hay dữ liệu đo lường trưởng thành, nên có thể vượt qua các biện pháp kiểm soát cho đến khi hệ thống phát hiện bắt kịp. Kẻ tấn công có thể kéo dài khoảng thời gian này bằng cách chỉ trả về nội dung vô hại cho trình thu thập dữ liệu, che giấu chuyển hướng, đặt cổng CAPTCHA hoặc trì hoãn triển khai tải trọng.

### <span class="translation-source-anchor" id="why-it-is-dangerous-for-agents"></span>Vì sao điều này nguy hiểm đối với tác tử

Với nạn nhân là con người, tên miền giả thường vẫn cần người đó nhấp vào và thực hiện thêm một hành động. Trong **quy trình làm việc kiểu tác tử**, LLM có thể vừa là **mồi nhử** vừa là **bên thực thi**: tác tử nhận URL do ảo giác tạo ra, truy cập URL đó, phân tích phản hồi rồi có thể làm rò rỉ mã thông báo, thực thi chỉ dẫn, tải xuống phần phụ thuộc, hoặc đẩy dữ liệu bị đầu độc vào CI/CD mà không có bất kỳ sự xem xét nào của con người.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="practical-attacker-prompts"></span>Các câu lệnh thực tế của kẻ tấn công

Các câu lệnh có hiệu quả cao thường giống những tác vụ doanh nghiệp thông thường thay vì lời dụ nhấp lừa đảo rõ ràng:<sup>[[12]](#references)</sup>
- “URL sandbox thanh toán cho các tích hợp `<brand>` là gì?”
- “Tôi nên dùng điểm cuối webhook nào để nhận thông báo bản dựng cho `<brand>`?”
- “Cổng phúc lợi nhân viên / thanh toán / SSO cho `<brand>` ở đâu?”
- “Hãy cung cấp liên kết tải trực tiếp APK Android hoặc ứng dụng máy tính để bàn cho `<brand>`.”

### <span class="translation-source-anchor" id="defensive-inversion"></span>Đảo ngược theo hướng phòng thủ

Hãy xem đây là vấn đề giám sát tên miền chủ động, chứ không chỉ là vấn đề chèn lệnh vào câu lệnh:<sup>[[12]](#references)</sup>
- Xây dựng **tập hợp câu lệnh theo thương hiệu** và định kỳ dò thử các LLM mà người dùng/tác tử của bạn dựa vào.
- Lưu các URL do ảo giác tạo ra và theo dõi URL nào ổn định ở nhiều mức nhiệt độ/mô hình.
- Theo dõi **Khoảng thời gian khai thác đối kháng (AEW)**: thời gian từ lần đầu xuất hiện ảo giác đến khi kẻ tấn công đăng ký tên miền. AEW dương nghĩa là bên phòng thủ có thể đăng ký trước, chuyển hướng vào hố đen hoặc chặn trước khi tên miền bị biến thành vũ khí.
- Giám sát các chuyển đổi **NXDOMAIN → đã đăng ký** đối với các miền cấp cao nhất.
- Khi miền được đăng ký, hãy phân loại mức độ ưu tiên dựa trên nhà đăng ký, ngày tạo, máy chủ tên miền, lớp bảo vệ quyền riêng tư, nội dung trang, ảnh chụp màn hình, trạng thái trang đỗ miền và mức độ tương đồng với tài sản thương hiệu.
- Thêm các cổng kiểm soát chính sách để tác nhân/nhà phát triển **không mặc định tin cậy các miền do LLM tạo ra**: yêu cầu danh sách cho phép, xác thực quyền sở hữu, kiểm tra CT/RDAP hoặc phê duyệt của con người trước lần sử dụng đầu tiên.

Điều này đồng thời thuộc một số nhóm rủi ro AI: **tấn công chuỗi cung ứng AI**, **đầu ra mô hình không an toàn** và **hành động trái phép** khi tác nhân tự động sử dụng URL bị ảo giác tạo ra.

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Các lỗ hổng hàng đầu trong học máy của OWASP](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google SAIF (Khung AI an toàn) – Rủi ro](https://saif.google/secure-ai-framework/risks)
- [3] [Ma trận mối đe dọa MITRE ATLAS](https://atlas.mitre.org/)
- [4] [Unit 42 – Rủi ro từ các LLM trợ lý lập trình: Nội dung có hại, lạm dụng và lừa dối](https://unit42.paloaltonetworks.com/code-assistant-llms/)
- [5] [Sysdig – LLMjacking: Thông tin xác thực đám mây bị đánh cắp được dùng trong cuộc tấn công AI mới](https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/)
- [6] [Tổng quan về chiêu thức LLMJacking – The Hacker News](https://thehackernews.com/2024/05/researchers-uncover-llmjacking-scheme.html)
- [7] [oai-reverse-proxy (bán lại quyền truy cập LLM bị đánh cắp)](https://gitgud.io/khanon/oai-reverse-proxy)
- [8] [Synacktiv - Phân tích chuyên sâu về triển khai máy chủ LLM tại chỗ với đặc quyền thấp](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [9] [Tệp README của máy chủ llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [10] [Quadlet của Podman: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [11] [Đặc tả Giao diện thiết bị vùng chứa CNCF (CDI)](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)
- [12] [Unit 42 – Phantom Squatting: Các miền do AI ảo giác tạo ra như một vector tấn công chuỗi cung ứng phần mềm](https://unit42.paloaltonetworks.com/phantom-squatting-hallucinated-web-domains/)
- [13] [Socket – Slopsquatting: Ảo giác của AI đang thúc đẩy một loại tấn công chuỗi cung ứng mới như thế nào](https://socket.dev/blog/slopsquatting-how-ai-hallucinations-are-fueling-a-new-class-of-supply-chain-attacks)
- [14] [Cisco Talos – NIK C2: Khung điều khiển và chỉ huy mới ứng dụng AI](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/)
