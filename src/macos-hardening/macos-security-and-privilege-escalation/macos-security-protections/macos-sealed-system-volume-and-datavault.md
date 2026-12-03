# <span class="translation-source-anchor" id="macos-sealed-system-volume--datavault"></span>Ổ đĩa hệ thống được niêm phong của macOS & DataVault

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="sealed-system-volume-ssv"></span>Ổ đĩa hệ thống được niêm phong (SSV)

### <span class="translation-source-anchor" id="basic-information"></span>Thông tin cơ bản

Kể từ **macOS Big Sur (11.0)**, phân vùng hệ thống được niêm phong bằng mật mã thông qua **cây băm snapshot APFS**. Cơ chế này được gọi là **Sealed System Volume (SSV)**. Phân vùng hệ thống được gắn ở chế độ **chỉ đọc** ; mọi sửa đổi đều phá vỡ niêm phong, vốn được xác minh trong quá trình khởi động.<sup>[[11]](#references)</sup>

SSV cung cấp:
- **Phát hiện giả mạo** — mọi sửa đổi đối với tệp nhị phân hoặc framework của hệ thống đều làm thay đổi giá trị gốc của cây Merkle và vô hiệu hóa niêm phong do Apple ký
- **Xác thực lúc khởi động** — chuỗi khởi động xác minh snapshot hệ thống được chọn trước khi snapshot trở thành hệ thống tệp gốc
- **Kháng rootkit** — ngay cả tài khoản root cũng không thể thay thế lâu dài các tệp trong snapshot hệ thống đã xác thực nếu không tắt tính năng xác thực root hoặc xâm phạm đường dẫn cập nhật được ủy quyền

SSV bảo vệ phân vùng **System** , chứ không bảo vệ phân vùng **Data** có thể ghi được ghép đôi với nó. Firmlink hợp nhất cả hai phân vùng vào không gian tên hiển thị tại `/`, vì vậy một đường dẫn trông có vẻ ghi được không chứng minh rằng đối tượng bên dưới thuộc snapshot đã niêm phong. FileVault và Data Protection bảo vệ tính bí mật của dữ liệu lưu trữ; chúng tách biệt với tính toàn vẹn của SSV.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="checking-ssv-status"></span>Kiểm tra trạng thái SSV

```bash
# Check if authenticated root is enabled (SSV seal verification)
csrutil authenticated-root status

# List APFS snapshots (the sealed snapshot is the boot volume)
diskutil apfs listSnapshots disk3s1

# Check mount status (should show read-only)
mount | grep " / " 

# Show the volume group and the current Sealed field
diskutil apfs listVolumeGroups
diskutil apfs list | grep -B 8 -A 8 'Sealed:'
```

### <span class="translation-source-anchor" id="effective-system-view-ssv--cryptex-grafts"></span>Góc nhìn hệ thống thực tế: SSV + các điểm ghép Cryptex

Trong các bản phát hành macOS gần đây, không phải mọi tệp thực thi hiển thị bên dưới `/System` đều nhất thiết đến từ snapshot SSV đã khởi động. **Cryptex** là các ảnh đĩa APFS được xác thực riêng, nội dung của chúng được ghép chồng lên các thư mục được chọn; do đó, các Bản cập nhật bảo mật nhanh có thể thay thế các thành phần nhạy cảm về bảo mật mà không cần dựng lại SSV cơ sở. Khi điều tra cơ chế duy trì hiện diện hoặc so sánh mã hệ thống, hãy kiểm kê các điểm gắn hiện hoạt và kho Preboot Cryptex thay vì chỉ băm snapshot cơ sở:

```bash
mount | grep -Ei 'cryptex|graft'
find /System/Volumes/Preboot/Cryptexes -maxdepth 4 -type d 2>/dev/null
```

Thông tin chi tiết về chuỗi khởi động và Bản cập nhật bảo mật nhanh được trình bày trong [Kiến trúc macOS — Cryptex](../mac-os-architecture/README.md#cryptexes-and-rapid-security-responses); phần này tập trung vào chính ranh giới SSV.

### <span class="translation-source-anchor" id="ssv-writer-entitlements"></span>Các quyền entitlement cho phép ghi vào SSV

Một số tệp nhị phân hệ thống của Apple có các quyền entitlement cho phép chúng sửa đổi hoặc quản lý phân vùng hệ thống đã niêm phong:

| Quyền được hưởng | Mục đích |
|---|---|
| `com.apple.private.apfs.revert-to-snapshot` | Khôi phục phân vùng hệ thống về snapshot trước đó |
| `com.apple.private.apfs.create-sealed-snapshot` | Tạo snapshot đã niêm phong mới sau khi cập nhật hệ thống |
| `com.apple.rootless.install.heritable` | Ghi vào các đường dẫn được SIP bảo vệ (được tiến trình con kế thừa) |
| `com.apple.rootless.install` | Ghi vào các đường dẫn được SIP bảo vệ |

### <span class="translation-source-anchor" id="finding-ssv-writers"></span>Tìm các tiến trình ghi vào SSV

```bash
# Search for binaries with SSV-related entitlements
find /System /usr -type f -perm +111 -exec sh -c '
  ents=$(codesign -d --entitlements - "{}" 2>&1)
  echo "$ents" | grep -q "apfs.revert-to-snapshot\|apfs.create-sealed-snapshot\|rootless.install" && echo "{}"
' \; 2>/dev/null

# Using the scanner database
sqlite3 /tmp/executables.db "
SELECT e.path, c.name
FROM executables e
JOIN executable_capabilities ec ON e.id = ec.executable_id
JOIN capabilities c ON ec.capability_id = c.id
WHERE c.name = 'ssv_writer';"
```

### <span class="translation-source-anchor" id="attack-scenarios"></span>Các kịch bản tấn công

#### <span class="translation-source-anchor" id="snapshot-rollback-attack"></span>Tấn công khôi phục ảnh chụp nhanh

Nếu kẻ tấn công xâm nhập được một tệp nhị phân có quyền `com.apple.private.apfs.revert-to-snapshot`, họ có thể **khôi phục phân vùng hệ thống về trạng thái trước khi cập nhật**, đưa các lỗ hổng đã biết trở lại:

```bash
# Conceptual — the snapshot revert operation would:
# 1. List available snapshots
diskutil apfs listSnapshots disk3s1

# 2. Revert to an older snapshot (requires the entitlement)
# This restores the system to a state with known, patched vulnerabilities
```

> [!WARNING]
> Việc khôi phục ảnh chụp nhanh về cơ bản **hoàn tác các bản cập nhật bảo mật**, đưa các lỗ hổng trong nhân và hệ thống đã được vá trước đó trở lại. Đây là một trong những thao tác nguy hiểm nhất có thể thực hiện trên các phiên bản macOS hiện đại.

#### <span class="translation-source-anchor" id="system-binary-replacement"></span>Thay thế tệp nhị phân hệ thống

Khi đã vượt qua SIP và có khả năng ghi vào SSV, kẻ tấn công có thể:

1. Gắn phân vùng hệ thống ở chế độ đọc-ghi
2. Thay thế một daemon hệ thống hoặc thư viện framework bằng phiên bản đã bị cài mã độc
3. Niêm phong lại ảnh chụp nhanh (hoặc chấp nhận trạng thái niêm phong bị lỗi nếu SIP đã bị suy yếu)
4. Rootkit vẫn tồn tại sau khi khởi động lại và vô hình trước các công cụ phát hiện ở không gian người dùng

### <span class="translation-source-anchor" id="real-world-cves"></span>CVE trong thực tế

| CVE | Mô tả |
|---|---|
| CVE-2021-30892 | **Shrootless** — vượt qua SIP bằng cách lợi dụng quyền `system_installd` của `com.apple.rootless.install.heritable` để chạy các tập lệnh sau cài đặt tùy ý ([Microsoft](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/))<sup>[[1]](#references)</sup> |
| CVE-2022-22583 | Vượt qua SIP: `system_installd` đặt tập lệnh sau cài đặt trong một thư mục được SIP bảo vệ bên dưới `/tmp`, nhưng bản thân `/tmp` không được SIP bảo vệ, nên thư mục này có thể bị thay thế bằng cách gắn một ảnh đĩa đè lên nó ([Trend Micro](https://www.trendmicro.com/en_us/research/22/l/a-technical-analysis-of-cve-2022-22583-and-cve-2022-32800.html))<sup>[[2]](#references)</sup> |
| CVE-2022-46689 | **MacDirtyCow** — cuộc đua copy-on-write trong XNU cho phép ghi vào các tệp chỉ đọc thuộc sở hữu của root ([Worth Doing Badly](https://worthdoingbadly.com/macdirtycow/))<sup>[[3]](#references)</sup> |

---

## DataVault

### <span class="translation-source-anchor" id="basic-information-1"></span>Thông tin cơ bản

**DataVault** là cơ chế bảo vệ hệ thống tệp đối với các tệp và thư mục nhạy cảm, được kiểm soát bằng entitlement. Cờ BSD `UF_DATAVAULT` (`0x00000080`) đánh dấu một đối tượng cần có entitlement để đọc và ghi; không giống DAC thông thường, chỉ trở thành **root** hoặc được cấp quyền Truy cập toàn bộ ổ đĩa cũng không đáp ứng yêu cầu kiểm tra đó khi cơ chế bảo vệ đang được thực thi.<sup>[[4]](#references)[[13]](#references)</sup>

Không dùng “DataVault” làm từ đồng nghĩa cho mọi cơ sở dữ liệu được bảo vệ. Các cơ sở dữ liệu TCC chịu sự chi phối của chính sách riêng của TCC/FDA và SIP (xem [macOS TCC](macos-tcc/README.md)), trong khi quyền truy cập vào các mục trong chuỗi khóa còn phụ thuộc vào ACL của Keychain và cơ chế bảo vệ bằng mật mã (xem [macOS Keychain](../../macos-red-teaming/macos-keychain.md)). Các ví dụ DataVault thực tế thường là những kho dữ liệu do dịch vụ sở hữu, nằm bên dưới `/private/var/folders/.../0/`, chẳng hạn như kho Screen Time; cờ này hiển thị là `datavault` trong các cờ tệp BSD khi có thể lấy thông tin trạng thái của thư mục cha.

### <span class="translation-source-anchor" id="datavault-controller-entitlements"></span>Entitlement của bộ điều khiển DataVault

| Quyền được cấp | Ranh giới |
|---|---|
| `com.apple.rootless.datavault.controller` | Truy cập/quản lý các đối tượng `UF_DATAVAULT`<sup>[[13]](#references)</sup> |
| `com.apple.private.tcc.manager` | Quản lý quyết định TCC; đây là ranh giới quyền riêng tư liên quan nhưng tách biệt |
| `com.apple.private.tcc.allow` | Bỏ qua các dịch vụ TCC được chỉ định trong giá trị entitlement |
| `com.apple.rootless.storage.TCC` | Ghi vào kho TCC được SIP bảo vệ |

Một tiến trình kết hợp entitlement của bộ điều khiển DataVault với chức năng FDA, sao lưu, lập chỉ mục hoặc IPC đặc biệt đáng chú ý: hãy tìm kiếm một nguyên thủy deputy bị nhầm lẫn có khả năng sao chép đối tượng được bảo vệ sang một đường dẫn thông thường, thay vì cố mở trực tiếp kho.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="finding-datavault-controllers"></span>Tìm bộ điều khiển DataVault

```bash
# BSD flags: a protected object is printed with the `datavault` keyword
ls -ldeO@ /private/var/folders/*/*/0/com.apple.ScreenTimeAgent 2>/dev/null
sudo find /private/var/folders -flags +datavault -print 2>/dev/null

# Find Apple binaries carrying DataVault/TCC controller entitlements
find /System /usr -type f -perm +111 -exec sh -c '
  ents=$(codesign -d --entitlements - "{}" 2>&1)
  echo "$ents" | grep -q "datavault.controller\|private.tcc\|rootless.storage.TCC" && echo "{}"
' \; 2>/dev/null

# Using the scanner
sqlite3 /tmp/executables.db "
SELECT e.path, c.name
FROM executables e
JOIN executable_capabilities ec ON e.id = ec.executable_id
JOIN capabilities c ON ec.capability_id = c.id
WHERE c.name = 'datavault_controller';"
```

### <span class="translation-source-anchor" id="attack-scenarios-1"></span>Kịch bản tấn công

#### <span class="translation-source-anchor" id="direct-tcc-database-modification-separate-tcc-boundary"></span>Sửa đổi trực tiếp cơ sở dữ liệu TCC (ranh giới TCC riêng biệt)

Nếu kẻ tấn công xâm phạm một tiến trình quản lý TCC (ví dụ: bằng cách chèn mã vào tiến trình có `com.apple.private.tcc.manager`), họ có thể **sửa đổi trực tiếp cơ sở dữ liệu TCC** để cấp bất kỳ quyền TCC nào cho bất kỳ ứng dụng nào:<sup>[[12]](#references)</sup>

```sql
-- Grant Full Disk Access to a malicious binary (conceptual)
INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version)
VALUES ('kTCCServiceSystemPolicyAllFiles', 'com.attacker.malware', 0, 2, 4, 1);

-- Grant camera access without a prompt
INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version)
VALUES ('kTCCServiceCamera', 'com.attacker.malware', 0, 2, 4, 1);
```

> [!CAUTION]
> Sửa đổi cơ sở dữ liệu TCC là **cách vượt qua quyền riêng tư tối hậu** — nó âm thầm cấp mọi quyền mà không cần lời nhắc cho người dùng hoặc chỉ báo hiển thị nào. Trong lịch sử, nhiều chuỗi leo thang đặc quyền trên macOS đã kết thúc bằng thao tác ghi vào cơ sở dữ liệu TCC làm payload cuối cùng.

#### <span class="translation-source-anchor" id="keychain-database-access"></span>Truy cập cơ sở dữ liệu Keychain

Truy cập thô vào cơ sở dữ liệu nền của Keychain không đồng nghĩa với việc truy cập được bí mật ở dạng văn bản thuần. Nếu một ranh giới đặc quyền khác cho phép kẻ tấn công sao chép cơ sở dữ liệu, thì vẫn phải tìm cách tấn công vật liệu khóa và ACL của các mục; hãy xem trang riêng về [macOS Keychain](../../macos-red-teaming/macos-keychain.md) thay vì cho rằng entitlement của bộ điều khiển DataVault là đủ.

#### <span class="translation-source-anchor" id="backup-copy-boundary-time-machine"></span>Ranh giới của bản sao lưu: Time Machine

Một phân tích năm 2026 đã chứng minh một mô hình tổng quát hữu ích: `backupd` có cả `com.apple.rootless.datavault.controller` và quyền Truy cập toàn bộ ổ đĩa để sao chép các kho dữ liệu được bảo vệ. Trong cấu hình được thử nghiệm, `/private/var/folders` được đưa vào Time Machine và bản sao lưu đã gắn kết không áp dụng ranh giới DataVault như trên hệ thống đang chạy. Nhà nghiên cứu đã dùng cách này để xác định vị trí kho SQLite của Thời gian sử dụng và đọc mã PIN giới hạn ở dạng văn bản thuần mà không mở kho dữ liệu đang hoạt động. Hãy xem đây là một **tấn công vào ranh giới bản sao**: kiểm kê các tác nhân phụ trách sao lưu, xuất, di chuyển, lập chỉ mục và chẩn đoán có thể đưa dữ liệu trong kho ra ngoài khi được gắn kết hoặc truy cập qua đường dẫn có mức bảo vệ yếu hơn.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
# Confirm the deputy's privileges and whether the source tree is included
codesign -d --entitlements - /System/Library/CoreServices/TimeMachine/backupd 2>&1
tmutil isexcluded /private/var/folders

# Inspect the newest mounted backup; paths vary per host
backup="$(tmutil latestbackup)"
db="$(find "$backup/Data/private/var/folders" -path '*/com.apple.ScreenTimeAgent/Store/RMAdminStore-Local.sqlite' -print -quit 2>/dev/null)"
sqlite3 "$db" 'SELECT ZPASSCODE1 FROM ZCOREORGANIZATIONSETTINGS WHERE ZPASSCODE1 IS NOT NULL LIMIT 1;'
```

Hành vi này phụ thuộc vào phiên bản và cách bố trí bản sao lưu. Hãy xác minh trên bản dựng mục tiêu và lưu ý rằng đích Time Machine được mã hóa chỉ bảo vệ bản sao khi đang khóa; một khi đã gắn kết, các biện pháp kiểm soát truy cập của nó trở thành một phần của bề mặt tấn công.

### <span class="translation-source-anchor" id="real-world-cves-involving-datavaulttcc-bypass"></span>Các CVE thực tế liên quan đến việc vượt qua DataVault/TCC

| CVE | Mô tả |
|---|---|
| CVE-2024-44131 | Cuộc đua symlink trong FileProvider cho phép một trình trợ giúp có đặc quyền truy cập dữ liệu được TCC bảo vệ ([Jamf](https://www.jamf.com/blog/tcc-bypass-steals-data-from-icloud/))<sup>[[5]](#references)</sup> |
| CVE-2023-40424 | Với quyền root, **tạo người dùng mới có `NFSHomeDirectory` trỏ đến `TCC.db` do kẻ tấn công kiểm soát**; khi đăng nhập, `tccd` sử dụng cơ sở dữ liệu này và các quyền được cấp sẽ có hiệu lực, cho phép truy cập dữ liệu của người dùng khác ([Kandji](https://blog.kandji.io/malware-bypass-tcc))<sup>[[6]](#references)</sup> |
| CVE-2021-30970 | “powerdir”: thay đổi thư mục chính của người dùng để cài một TCC.db do kẻ tấn công kiểm soát ([Microsoft](https://www.microsoft.com/en-us/security/blog/2022/01/10/new-macos-vulnerability-powerdir-could-lead-to-unauthorized-user-data-access/))<sup>[[7]](#references)</sup> |
| CVE-2021-30713 | Lỗ hổng kết luận gói cho phép ứng dụng **kế thừa các quyền TCC của một gói khác** mà không cần nhắc người dùng; **XCSSET** đã khai thác lỗ hổng này ngoài thực tế để chụp ảnh màn hình màn hình nền ([Jamf](https://www.jamf.com/blog/zero-day-tcc-bypass-discovered-in-xcsset-malware/))<sup>[[8]](#references)</sup> |
| CVE-2020-9934 | `tccd` tạo đường dẫn cơ sở dữ liệu từ `$HOME`, vì vậy `launchctl setenv HOME` chuyển hướng đường dẫn đó đến một `TCC.db` do kẻ tấn công kiểm soát ([Matt Shockley](https://medium.com/@mattshockl/cve-2020-9934-bypassing-the-os-x-transparency-consent-and-control-tcc-framework-for-4e14806f1de8))<sup>[[9]](#references)</sup> |
| CVE-2020-29621 | `coreaudiod` có `com.apple.private.tcc.manager` **và** đã tắt tính năng xác thực thư viện, vì vậy một trình bổ trợ HAL được đặt trong `/Library/Audio/Plug-Ins/HAL` có thể cấp quyền TCC tùy ý ([Wojciech Reguła](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/))<sup>[[10]](#references)</sup> |



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Microsoft phát hiện lỗ hổng macOS mới Shrootless, có thể vượt qua System Integrity Protection](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [2] [Phân tích kỹ thuật: CVE-2022-22583 - Trend Micro](https://www.trendmicro.com/en_us/research/22/l/a-technical-analysis-of-cve-2022-22583-and-cve-2022-32800.html)
- [3] [MacDirtyCow - Làm tệ cũng đáng](https://worthdoingbadly.com/macdirtycow/)
- [4] [Bảo mật nền tảng Apple — Bảo vệ dữ liệu](https://support.apple.com/guide/security/data-protection-overview-sece3bee0835/web)
- [5] [Jamf Threat Labs - CVE-2024-44131: Vượt qua TCC, đánh cắp dữ liệu từ iCloud](https://www.jamf.com/blog/tcc-bypass-steals-data-from-icloud/)
- [6] [Kandji - Phơi bày mã độc macOS: Vượt qua TCC](https://blog.kandji.io/malware-bypass-tcc)
- [7] [Lỗ hổng macOS mới “powerdir” có thể dẫn đến truy cập trái phép dữ liệu người dùng](https://www.microsoft.com/en-us/security/blog/2022/01/10/new-macos-vulnerability-powerdir-could-lead-to-unauthorized-user-data-access/)
- [8] [Phát hiện cách vượt qua TCC zero-day trong mã độc XCSSET](https://www.jamf.com/blog/zero-day-tcc-bypass-discovered-in-xcsset-malware/)
- [9] [CVE-2020–9934: Vượt qua khung TCC (Tính minh bạch, Sự đồng ý và Kiểm soát) của macOS](https://medium.com/@mattshockl/cve-2020-9934-bypassing-the-os-x-transparency-consent-and-control-tcc-framework-for-4e14806f1de8)
- [10] [Phát nhạc và vượt qua TCC, hay còn gọi là CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [11] [Cơn ác mộng về các bản cập nhật OTA của Apple (ảnh chụp APFS)](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [12] [Objective-See — Khai thác TCC](https://objective-see.org/blog/blog_0x4C.html)
- [13] [XNU `stat.h` — `UF_DATAVAULT`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/stat.h)
- [14] [Cách vượt qua mật mã Thời gian sử dụng của chính bạn — phân tích mã nguồn và Time Machine/DataVault](https://tangled.org/dunkirk.sh/zera/commit/e6b6236c395e5c9ec1a27ad2a76217d8cc2b4312)
{{#include ../../../banners/hacktricks-training.md}}
