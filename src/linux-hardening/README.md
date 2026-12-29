# <span class="translation-source-anchor" id="linux-hardening"></span>Gia cố Linux

{{#include ../banners/hacktricks-training.md}}

Sử dụng phần này để điều tra máy chủ Linux, hiểu ranh giới đặc quyền và xem xét các biện pháp kiểm soát giới hạn quyền truy cập cục bộ. Bắt đầu với [kiến thức cơ bản về Linux](linux-basics/README.md) và [danh sách kiểm tra leo thang đặc quyền](main-system-information/linux-privilege-escalation-checklist.md) để đánh giá tổng quát, sau đó xem chủ đề liên quan bên dưới.

- [Kiến thức cơ bản về Linux](linux-basics/README.md): phương pháp leo thang đặc quyền, các lệnh hữu ích, biến môi trường và cách vượt qua các hạn chế.
- [Thông tin hệ thống chính](main-system-information/README.md): kernel, mô-đun, sudo, cách hệ thống tệp hoạt động, jail và danh sách kiểm tra leo thang đặc quyền.
- [Thông tin người dùng](user-information/README.md): danh tính Linux, nhóm, chuyển tiếp SSH agent và tích hợp Active Directory.
- [Tệp và quyền truy cập đáng chú ý](interesting-files-permissions/README.md): đường dẫn có thể ghi, capability, cách SUID hoạt động, NFS, mở rộng ký tự đại diện và SELinux.
- [Thông tin mạng](network-information/README.md): dịch vụ cục bộ, socket và các ví dụ khai thác liên quan đến mạng.
- [Thông tin phần mềm](software-information/README.md): mô-đun xác thực và bề mặt tấn công riêng của ứng dụng.
- [Tiến trình, crontab, systemd và D-Bus](processes-crontab-systemd-dbus/README.md): thực thi theo lịch và giao tiếp liên tiến trình.
- [Container và namespace](containers-namespaces/README.md): runtime, ranh giới cô lập và gia cố container.
- [Lạm dụng tệp kiểm soát chính sách AppArmor](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive): đánh giá xem một trình trợ giúp có đặc quyền có thể ghi vào tệp kiểm soát AppArmor mà người dùng cục bộ đã mở hay không.
- [Hậu khai thác](post-exploitation/README.md): tìm kiếm thông tin xác thực, duy trì quyền truy cập và các kỹ thuật xử lý tiếp theo ở cấp máy chủ.

Trên các kernel bị ảnh hưởng, người dùng không có đặc quyền có thể mở tệp kiểm soát chính sách của AppArmor securityfs, dù thao tác ghi trực tiếp bị từ chối. Nếu một trình trợ giúp có đặc quyền kế thừa tệp đó làm stdout, thao tác ghi của nó có thể thay đổi chính sách đã nạp; đây là một đường tấn công cục bộ riêng biệt, không chỉ đơn thuần là tìm thấy hồ sơ container yếu. Kiểm tra các bản vá cho kernel và trình trợ giúp của nhà cung cấp trước khi thử nghiệm.<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>Ứng phó sự cố

Để thu thập dữ liệu trên máy chủ đang hoạt động, chứng cứ hệ thống tệp và phân loại dấu vết syscall, hãy dùng [Linux Forensics](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task). Phần [đo từ xa eBPF và săn tìm rootkit](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting) đề cập đến các chương trình và map BPF. Để phân tích syslog, nhật ký hệ thống, auditd, lịch sử lệnh và lịch sử sự kiện USB, hãy dùng [phân tích nhật ký Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Tư vấn kỹ thuật Qualys CrackArmor](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Cơ sở kiến thức về lỗ hổng CrackArmor của Ubuntu](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
