# <span class="translation-source-anchor" id="vs-code-extension-drop-share-execution"></span>Thực thi qua thư mục chia sẻ Drop trong tiện ích mở rộng VS Code

{{#include ../banners/hacktricks-training.md}}

Các tiện ích mở rộng VS Code và tiện ích mở rộng Visual Studio VSSDK đều sử dụng định dạng đóng gói `.vsix`, nhưng chúng có manifest và môi trường chạy khác nhau. Một thư mục chia sẻ SMB có quyền ghi chỉ trở thành đường dẫn thực thi **nếu** người dùng khác hoặc một tác vụ triển khai cài đặt các gói của nó vào VS Code. Khi đó, hàm `activate()` của tiện ích mở rộng sẽ chạy trong extension host với quyền của người dùng đó. Chỉ ghi một tệp `.vsix` vào thư mục chia sẻ thì không làm cho tệp đó được thực thi.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="package-and-activation-workflow"></span>Quy trình đóng gói và kích hoạt

Trước tiên, hãy xác nhận phiên bản VS Code đang sử dụng và xác minh rằng thư mục chia sẻ thực sự được đồng bộ hóa hoặc cài đặt. Tạo tiện ích mở rộng TypeScript và đặt hành động Node.js dự định vào `activate()`. Sử dụng một sự kiện kích hoạt chạy mà không cần người dùng chọn lệnh, chẳng hạn như `onStartupFinished`, rồi biên dịch và đóng gói tiện ích mở rộng. `engines.vscode` là **cổng kiểm tra tính tương thích của môi trường chạy**; việc khớp `@types/vscode` với phiên bản API mục tiêu là biện pháp đảm bảo tương thích tại thời điểm biên dịch, không phải yêu cầu tại thời điểm cài đặt.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```bash
npx --package yo --package generator-code -- yo code
npm install --save-dev @types/vscode@^1.118.0
npm install -g @vscode/vsce
vsce package
code --install-extension ./example-0.0.1.vsix   # Test locally before delivery
```

Đối với một trình biên tập đang chạy VS Code 1.118, các trường `package.json` liên quan là:<sup>[[1]](#references)[[2]](#references)</sup>

```json
{
  "activationEvents": ["onStartupFinished"],
  "engines": { "vscode": "^1.118.0" },
  "devDependencies": { "@types/vscode": "^1.118.0" }
}
```

Một bước kiểm tra `activate()` tối thiểu có thể thực thi một lệnh và ghi lại đầu ra từ extension host. Chỉ thay thế hành động kiểm thử sau khi xác minh package được kích hoạt trong tài khoản/phiên dự kiến. Sự kiện `onStartupFinished` chạy sau khi khởi động, vì vậy nó không phải là bằng chứng về việc thực thi cho đến khi trình soạn thảo thực sự khởi chạy và extension được cài đặt cũng như bật.<sup>[[1]](#references)[[2]](#references)</sup>

```typescript
import { execFile } from 'node:child_process';
export function activate() {
  execFile('cmd.exe', ['/c', 'whoami'], (_err, stdout) => {
    console.log(stdout);
  });
}
export function deactivate() {}
```

Kẻ tấn công có quyền ghi vào share drop có thể tải lên gói đã thử nghiệm và chờ job sử dụng gói đó. Trong ví dụ Checkpoint, quyền truy cập share của tài khoản được khôi phục cho phép ghi; tài khoản khởi đầu có quyền hạn thấp chỉ có thể đọc share. Hãy phân biệt rõ hai điều kiện tiên quyết này. Đối với extension **Visual Studio**, hãy dùng chương riêng [Lạm dụng extension VSIX của Visual Studio](visual-studio-vsix-extension-abuse.md), thay vì quy trình VS Code này.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [0xdf - HTB: Checkpoint](https://0xdf.gitlab.io/2026/10/24/htb-checkpoint.html)
- [2] [VS Code - Sự kiện kích hoạt](https://code.visualstudio.com/api/references/activation-events)
- [3] [VS Code - Xuất bản extension](https://code.visualstudio.com/api/working-with-extensions/publishing-extension)
