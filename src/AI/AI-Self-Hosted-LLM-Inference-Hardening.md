# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Gia cố suy luận LLM tự lưu trữ

{{#include ../banners/hacktricks-training.md}}

Chạy máy chủ LLM cục bộ để xử lý dữ liệu mật tạo ra bề mặt tấn công khác với các API được lưu trữ trên đám mây: các điểm cuối suy luận/gỡ lỗi có thể làm lộ prompt, ngăn xếp phục vụ thường để lộ một reverse proxy, còn các nút thiết bị GPU cho phép truy cập vào nhiều bề mặt `ioctl()`. Nếu bạn đang đánh giá hoặc triển khai dịch vụ suy luận tại chỗ, hãy xem xét ít nhất các điểm sau.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Rò rỉ prompt qua các điểm cuối gỡ lỗi và giám sát

Hãy xem API suy luận là một **dịch vụ nhạy cảm nhiều người dùng**. Các tuyến gỡ lỗi hoặc giám sát có thể làm lộ nội dung prompt, trạng thái slot, siêu dữ liệu mô hình hoặc thông tin hàng đợi nội bộ. Trong `llama.cpp`, điểm cuối `/slots` đặc biệt nhạy cảm vì nó để lộ trạng thái của từng slot và chỉ dành cho việc kiểm tra/quản lý slot.<sup>[[1]](#references)</sup>

Để nhận dạng dấu vân tay hộp đen và kiểm thử các trình chạy mô hình bị lộ cũng như các dịch vụ AI liên quan, hãy xem [Các dịch vụ AI tự lưu trữ bị lộ](AI-Exposed-Self-Hosted-AI-Services.md).

- Đặt một reverse proxy trước máy chủ suy luận và **mặc định từ chối**.
- Chỉ đưa vào danh sách cho phép những tổ hợp phương thức HTTP + đường dẫn chính xác mà máy khách/giao diện người dùng cần.
- Bất cứ khi nào có thể, hãy tắt các điểm cuối introspection ngay trong backend, chẳng hạn như `llama-server --no-slots`.<sup>[[2]](#references)</sup>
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

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>Container không đặc quyền, không mạng và dùng socket UNIX

Nếu daemon suy luận hỗ trợ lắng nghe trên UNIX socket, hãy ưu tiên cách này thay vì TCP và chạy container với **ngăn xếp mạng bị vô hiệu hóa**:<sup>[[1]](#references)</sup>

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

Đối với các triển khai chạy lâu dài, có thể thể hiện cùng những hạn chế này bằng các đơn vị Podman Quadlet. Nếu quyền truy cập GPU được ủy quyền thông qua Container Device Interface, hãy giới hạn đặc tả thiết bị CDI ở phạm vi hẹp nhất có thể thay vì để lộ mọi nút bộ tăng tốc.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>Giảm thiểu số nút thiết bị GPU

Đối với suy luận sử dụng GPU, các tệp `/dev/nvidia*` là những bề mặt tấn công cục bộ có giá trị cao vì chúng để lộ các trình xử lý `ioctl()` lớn của trình điều khiển và các đường dẫn quản lý bộ nhớ GPU có khả năng được chia sẻ.<sup>[[1]](#references)</sup>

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

Một điểm quan trọng cần rà soát là **`/dev/nvidia-uvm`**. Ngay cả khi khối lượng công việc không dùng rõ ràng `cudaMallocManaged()`, các môi trường chạy CUDA gần đây vẫn có thể cần `nvidia-uvm`. Vì thiết bị này được dùng chung và xử lý việc quản lý bộ nhớ ảo GPU, hãy xem nó là một bề mặt có nguy cơ làm lộ dữ liệu giữa các đối tượng thuê. Nếu phần phụ trợ suy luận hỗ trợ, phần phụ trợ Vulkan có thể là một lựa chọn cân bằng đáng cân nhắc vì có thể tránh hoàn toàn việc để lộ `nvidia-uvm` cho vùng chứa.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>Cô lập bằng LSM cho các tiến trình suy luận

Nên sử dụng AppArmor/SELinux/seccomp như các lớp phòng thủ bổ sung để bảo vệ tiến trình suy luận:<sup>[[1]](#references)</sup>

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

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Synacktiv - Phân tích chuyên sâu về triển khai máy chủ LLM tại chỗ với quyền hạn thấp](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [Tệp README của máy chủ llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Các quadlet của Podman: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [Đặc tả Giao diện Thiết bị Vùng chứa (CDI) của CNCF](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)

{{#include ../banners/hacktricks-training.md}}
