# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>Tấn công macOS xpc_connection_get_audit_token

{{#include ../../../../../../banners/hacktricks-training.md}}

**Để biết thêm thông tin, hãy xem bài viết gốc:** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/). Đây là phần tóm tắt:<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mach-messages-basic-info"></span>Thông tin cơ bản về Mach Messages

Nếu bạn chưa biết Mach Messages là gì, hãy bắt đầu tìm hiểu tại trang này:


{{#ref}}
../../
{{#endref}}

Hiện tại, hãy nhớ rằng ([định nghĩa tại đây](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>\
Các thông điệp Mach được gửi qua một _cổng Mach_, là một kênh **giao tiếp có một bên nhận và nhiều bên gửi** được tích hợp trong nhân Mach. **Nhiều tiến trình có thể gửi thông điệp** đến một cổng Mach, nhưng tại bất kỳ thời điểm nào, **chỉ một tiến trình duy nhất có thể đọc từ cổng đó**. Giống như bộ mô tả tệp và socket, các cổng Mach được nhân hệ điều hành cấp phát và quản lý; tiến trình chỉ thấy một số nguyên mà chúng có thể dùng để cho nhân biết muốn sử dụng cổng Mach nào.

## <span class="translation-source-anchor" id="xpc-connection"></span>Kết nối XPC

Nếu bạn chưa biết cách thiết lập kết nối XPC, hãy xem:


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>Tóm tắt lỗ hổng

Điều bạn cần biết là **lớp trừu tượng XPC là kết nối một-một**, nhưng được xây dựng trên một công nghệ **có thể có nhiều bên gửi, vì vậy:**

- Cổng Mach có một bên nhận và **nhiều bên gửi**.
- Mã thông báo kiểm tra của một kết nối XPC là mã thông báo kiểm tra được **sao chép từ thông điệp nhận được gần nhất**.
- Việc lấy **mã thông báo kiểm tra** của một kết nối XPC là yếu tố then chốt trong nhiều **kiểm tra bảo mật**.<sup>[[1]](#references)</sup>

Mặc dù tình huống trên nghe có vẻ đáng chú ý, nhưng có một số trường hợp sẽ không gây ra vấn đề ([từ đây](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>

- Mã thông báo kiểm tra thường được dùng để kiểm tra quyền nhằm quyết định có chấp nhận kết nối hay không. Vì việc này diễn ra thông qua một thông điệp gửi đến cổng dịch vụ nên **kết nối vẫn chưa được thiết lập**. Các thông điệp khác gửi đến cổng này sẽ chỉ được xử lý như những yêu cầu kết nối bổ sung. Do đó, mọi **kiểm tra trước khi chấp nhận kết nối đều không có lỗ hổng** (điều này cũng có nghĩa là mã thông báo kiểm tra an toàn bên trong `-listener:shouldAcceptNewConnection:`). Vì vậy, chúng ta **đang tìm kiếm các kết nối XPC xác minh những hành động cụ thể**.
- Các trình xử lý sự kiện XPC hoạt động đồng bộ. Điều này có nghĩa là trình xử lý sự kiện của một thông điệp phải hoàn tất trước khi gọi nó cho thông điệp tiếp theo, kể cả trên các hàng đợi dispatch đồng thời. Vì vậy, bên trong **trình xử lý sự kiện XPC, mã thông báo kiểm tra không thể bị ghi đè** bởi các thông điệp thông thường khác (không phải thông điệp trả lời!).<sup>[[1]](#references)</sup>

Có thể khai thác điều này theo hai cách khác nhau:

1. Variant1:
   - **Kẻ khai thác** **kết nối** với dịch vụ **A** và dịch vụ **B**
     - Dịch vụ **B** có thể gọi một **chức năng đặc quyền** trong dịch vụ A mà người dùng không thể gọi
   - Dịch vụ **A** gọi **`xpc_connection_get_audit_token`** khi _**không**_ ở trong **bộ xử lý sự kiện** của một kết nối trong **`dispatch_async`**.
     - Do đó, một thông điệp **khác** có thể **ghi đè Audit Token** vì nó được phân phối bất đồng bộ bên ngoài bộ xử lý sự kiện.
   - Khai thác chuyển **quyền SEND của dịch vụ A cho dịch vụ B**.
     - Vì vậy, dịch vụ **B** sẽ thực sự **gửi** các **thông điệp** đến dịch vụ **A**.
   - **Khai thác** cố gắng **gọi** **hành động đặc quyền.** Trong RC, dịch vụ **A** **kiểm tra** quyền hạn đối với **hành động** này trong khi **dịch vụ B ghi đè Audit Token** (tạo cho khai thác quyền truy cập để gọi hành động đặc quyền).
2. Biến thể 2:
   - Dịch vụ **B** có thể gọi một **chức năng đặc quyền** trong dịch vụ A mà người dùng không thể gọi
   - Khai thác kết nối với **dịch vụ A** , dịch vụ này **gửi** cho khai thác một **thông điệp chờ phản hồi** tại một **cổng** **phát lại** cụ thể.
   - Khai thác gửi cho **dịch vụ** B một thông điệp có kèm **cổng phản hồi đó**.
   - Khi dịch vụ **B phản hồi**, nó **gửi thông điệp đến dịch vụ A**, **trong khi** **khai thác** gửi một **thông điệp khác đến dịch vụ A** , cố gắng **tiếp cận chức năng đặc quyền** và hy vọng phản hồi từ dịch vụ B sẽ ghi đè Audit Token đúng thời điểm (Điều kiện tranh chấp).

## Biến thể 1: gọi xpc_connection_get_audit_token bên ngoài bộ xử lý sự kiện <a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Scenario:

- Hai dịch vụ mach **`A`** và **`B`** mà cả hai đều có thể kết nối được (dựa trên hồ sơ sandbox và các bước kiểm tra quyền hạn trước khi chấp nhận kết nối).
- _**A**_ phải có **bước kiểm tra quyền hạn** cho một hành động cụ thể mà **`B`** có thể vượt qua (nhưng ứng dụng của chúng ta thì không).
  - Ví dụ, nếu B có một số **quyền được cấp** hoặc chạy với tư cách **root**, dịch vụ này có thể cho phép B yêu cầu A thực hiện một hành động đặc quyền.
- Để kiểm tra quyền hạn này, **`A`** lấy audit token một cách bất đồng bộ, chẳng hạn bằng cách gọi `xpc_connection_get_audit_token` từ **`dispatch_async`**.

> [!CAUTION]
> Trong trường hợp này, kẻ tấn công có thể kích hoạt **Điều kiện tranh chấp** , tạo ra một **cách khai thác** **yêu cầu A thực hiện một hành động** nhiều lần, đồng thời khiến **B gửi thông điệp đến `A`**. Khi RC **thành công**, **audit token** của **B** sẽ được sao chép vào bộ nhớ **trong khi** yêu cầu của **cách khai thác** đang được A **xử lý** , giúp nó **truy cập hành động đặc quyền mà chỉ B mới có thể yêu cầu**.

Điều này đã xảy ra với **`A`** là `smd` và **`B`** là `diagnosticd`. Có thể dùng hàm [`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc) từ smb để cài đặt một công cụ hỗ trợ đặc quyền mới (với quyền **root**). Nếu một **tiến trình chạy với quyền root liên hệ** với **smd**, sẽ không có bước kiểm tra nào khác được thực hiện.

Do đó, dịch vụ **B** là **`diagnosticd`** vì nó chạy với quyền **root** và có thể được dùng để **giám sát** một tiến trình, vì vậy khi bắt đầu giám sát, nó sẽ **gửi nhiều thông báo mỗi giây.**

Để thực hiện cuộc tấn công:

1. Khởi tạo một **kết nối** tới dịch vụ có tên `smd` bằng giao thức XPC tiêu chuẩn.
2. Tạo một **kết nối** thứ hai tới `diagnosticd`. Trái với quy trình thông thường, thay vì tạo và gửi hai cổng mach mới, quyền gửi của cổng phía máy khách được thay bằng một bản sao của **quyền gửi** gắn với kết nối `smd`.
3. Kết quả là, các thông báo XPC có thể được chuyển tới `diagnosticd`, nhưng phản hồi từ `diagnosticd` được định tuyến lại tới `smd`. Đối với `smd`, có vẻ như các thông báo từ cả người dùng lẫn `diagnosticd` đều xuất phát từ cùng một kết nối.

![Hình minh họa quy trình khai thác](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. Bước tiếp theo là yêu cầu `diagnosticd` bắt đầu giám sát một tiến trình được chọn (có thể là tiến trình của chính người dùng). Đồng thời, một loạt thông báo 1004 thông thường được gửi tới `smd`. Mục đích ở đây là cài đặt một công cụ với đặc quyền nâng cao.
5. Thao tác này kích hoạt một điều kiện tranh chấp trong hàm `handle_bless`. Thời điểm rất quan trọng: lời gọi hàm `xpc_connection_get_pid` phải trả về PID của tiến trình người dùng (vì công cụ có đặc quyền nằm trong gói ứng dụng của người dùng). Tuy nhiên, hàm `xpc_connection_get_audit_token`, cụ thể là trong thủ tục con `connection_is_authorized`, phải tham chiếu đến mã thông báo kiểm toán thuộc về `diagnosticd`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>Biến thể 2: chuyển tiếp phản hồi

Trong môi trường XPC (Giao tiếp liên tiến trình), mặc dù các trình xử lý sự kiện không chạy đồng thời, việc xử lý thông báo phản hồi có một hành vi riêng. Cụ thể, có hai phương thức khác nhau để gửi thông báo chờ phản hồi:

1. **`xpc_connection_send_message_with_reply`**: Ở đây, thông báo XPC được nhận và xử lý trên một hàng đợi được chỉ định.
2. **`xpc_connection_send_message_with_reply_sync`**: Ngược lại, với phương thức này, thông báo XPC được nhận và xử lý trên hàng đợi điều phối hiện tại.

Sự khác biệt này rất quan trọng vì nó tạo ra khả năng **các gói phản hồi được phân tích đồng thời với việc thực thi trình xử lý sự kiện XPC**. Đáng chú ý, mặc dù `_xpc_connection_set_creds` có triển khai khóa để bảo vệ khỏi việc ghi đè một phần mã thông báo kiểm toán, cơ chế này không mở rộng phạm vi bảo vệ ra toàn bộ đối tượng kết nối. Do đó, tạo ra một lỗ hổng cho phép thay thế mã thông báo kiểm toán trong khoảng thời gian giữa lúc phân tích gói tin và lúc thực thi trình xử lý sự kiện của nó.

Để khai thác lỗ hổng này, cần thiết lập như sau:

- Hai dịch vụ mach, được gọi là **`A`** và **`B`**, cả hai đều có thể thiết lập kết nối.
- Dịch vụ **`A`** cần có bước kiểm tra quyền cho một hành động cụ thể mà chỉ **`B`** mới có thể thực hiện (ứng dụng của người dùng không thể thực hiện).
- Dịch vụ **`A`** cần gửi một thông báo dự kiến sẽ nhận được phản hồi.
- Người dùng có thể gửi một thông điệp đến **`B`** , nơi sẽ phản hồi thông điệp đó.

Quy trình khai thác gồm các bước sau:

1. Chờ dịch vụ **`A`** gửi một thông điệp cần được phản hồi.
2. Thay vì trả lời trực tiếp cho **`A`**, cổng trả lời bị chiếm quyền và được dùng để gửi thông điệp đến dịch vụ **`B`**.
3. Sau đó, một thông điệp có chứa hành động bị cấm được gửi đi, với kỳ vọng rằng nó sẽ được xử lý đồng thời với phản hồi từ **`B`**.<sup>[[1]](#references)</sup>

Dưới đây là hình minh họa kịch bản tấn công đã mô tả:

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="discovery-problems"></span>Các vấn đề trong quá trình phát hiện

- **Khó khăn khi xác định các trường hợp sử dụng**: Việc tìm kiếm các trường hợp sử dụng `xpc_connection_get_audit_token` gặp nhiều khó khăn, cả khi phân tích tĩnh lẫn động.
- **Phương pháp**: Frida được dùng để móc hàm `xpc_connection_get_audit_token`, lọc các lệnh gọi không xuất phát từ trình xử lý sự kiện. Tuy nhiên, phương pháp này chỉ áp dụng được cho tiến trình đã được móc và đòi hỏi phải có hoạt động sử dụng.
- **Công cụ phân tích**: Các công cụ như IDA/Ghidra được dùng để kiểm tra những dịch vụ mach có thể truy cập, nhưng quá trình này tốn thời gian và phức tạp do các lệnh gọi liên quan đến bộ nhớ đệm dùng chung dyld.
- **Hạn chế khi viết tập lệnh**: Các nỗ lực viết tập lệnh để phân tích những lệnh gọi `xpc_connection_get_audit_token` từ các khối `dispatch_async` bị cản trở bởi sự phức tạp trong việc phân tích các khối và những tương tác với bộ nhớ đệm dùng chung dyld.<sup>[[1]](#references)</sup>

## Bản sửa lỗi <a href="#the-fix" id="the-fix"></a>

- **Các vấn đề được báo cáo**: Một báo cáo đã được gửi đến Apple, nêu chi tiết các vấn đề chung và cụ thể được phát hiện trong `smd`.
- **Phản hồi của Apple**: Apple đã xử lý vấn đề trong `smd` bằng cách thay `xpc_connection_get_audit_token` bằng `xpc_dictionary_get_audit_token`.<sup>[[1]](#references)[[2]](#references)</sup>
- **Bản chất của bản sửa lỗi**: Hàm `xpc_dictionary_get_audit_token` được xem là an toàn vì hàm lấy trực tiếp mã thông báo kiểm toán từ thông điệp mach gắn với thông điệp XPC đã nhận. Tuy nhiên, hàm này không thuộc API công khai, tương tự như `xpc_connection_get_audit_token`.
- **Không có bản sửa lỗi toàn diện hơn**: Vẫn chưa rõ vì sao Apple không triển khai một bản sửa lỗi toàn diện hơn, chẳng hạn như loại bỏ các thông điệp không khớp với mã thông báo kiểm toán đã lưu của kết nối. Một yếu tố có thể là mã thông báo kiểm toán thay đổi hợp lệ trong một số tình huống (ví dụ: khi dùng `setuid`).
- **Trạng thái hiện tại**: Vấn đề vẫn tồn tại trong iOS 17 và macOS 14, gây khó khăn cho những người muốn xác định và tìm hiểu vấn đề này.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>Tìm các đường dẫn mã dễ bị tổn thương trong thực tế (2024–2025)

Khi kiểm tra các dịch vụ XPC để tìm loại lỗi này, hãy tập trung vào việc ủy quyền được thực hiện bên ngoài trình xử lý sự kiện của thông điệp hoặc đồng thời với quá trình xử lý phản hồi.

Gợi ý sàng lọc tĩnh:
- Tìm các lệnh gọi `xpc_connection_get_audit_token` có thể được truy cập từ các khối được đưa vào hàng đợi qua `dispatch_async`/`dispatch_after` hoặc các hàng đợi xử lý khác chạy bên ngoài trình xử lý thông điệp.
- Tìm các hàm trợ giúp ủy quyền kết hợp trạng thái theo từng kết nối và trạng thái theo từng thông điệp (ví dụ: lấy PID bằng `xpc_connection_get_pid` nhưng lấy mã thông báo kiểm toán bằng `xpc_connection_get_audit_token`).
- Trong mã NSXPC, hãy xác minh rằng các bước kiểm tra được thực hiện trong `-listener:shouldAcceptNewConnection:` hoặc, nếu kiểm tra theo từng thông điệp, thì phần triển khai sử dụng mã thông báo kiểm toán riêng cho từng thông điệp (ví dụ: từ từ điển của thông điệp bằng `xpc_dictionary_get_audit_token` trong mã cấp thấp hơn).

Mẹo sàng lọc động:
- Hook `xpc_connection_get_audit_token` và đánh dấu các lần gọi có ngăn xếp người dùng không bao gồm đường dẫn chuyển giao sự kiện (ví dụ: `_xpc_connection_mach_event`). Ví dụ hook Frida:

```javascript
Interceptor.attach(Module.getExportByName(null, 'xpc_connection_get_audit_token'), {
  onEnter(args) {
    const bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
      .map(DebugSymbol.fromAddress).join('\n');
    if (!bt.includes('_xpc_connection_mach_event')) {
      console.log('[!] xpc_connection_get_audit_token outside handler\n' + bt);
    }
  }
});
```

Notes:
- Trên macOS, việc instrument các tệp nhị phân được bảo vệ/của Apple có thể cần tắt SIP hoặc dùng môi trường phát triển; hãy ưu tiên kiểm thử các bản dựng của chính bạn hoặc dịch vụ userland.
- Đối với các cuộc đua chuyển tiếp phản hồi (Biến thể 2), hãy theo dõi việc phân tích cú pháp đồng thời các gói phản hồi bằng cách fuzz thời điểm của `xpc_connection_send_message_with_reply` so với các yêu cầu thông thường, rồi kiểm tra xem có thể tác động đến audit token hiệu lực được dùng trong quá trình ủy quyền hay không.

## <span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>Các primitive khai thác có thể bạn sẽ cần

- Thiết lập nhiều bên gửi (Biến thể 1): tạo kết nối đến A và B; nhân đôi quyền gửi của cổng máy khách A rồi dùng nó làm cổng máy khách của B để các phản hồi của B được chuyển đến A.

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- Chiếm quyền phản hồi (Biến thể 2): lấy quyền gửi một lần từ yêu cầu đang chờ của A (cổng phản hồi), sau đó gửi một thông điệp được tạo thủ công đến B bằng cổng phản hồi đó để phản hồi của B đến A trong khi yêu cầu có đặc quyền của bạn đang được phân tích cú pháp.

Các kỹ thuật này đòi hỏi phải tạo thông điệp mach cấp thấp cho bootstrap XPC và các định dạng thông điệp; hãy xem các trang hướng dẫn nhập môn về mach/XPC trong phần này để biết chính xác bố cục gói tin và các cờ.

## <span class="translation-source-anchor" id="useful-tooling"></span>Công cụ hữu ích

- Bắt và kiểm tra động XPC: gxpc (công cụ bắt XPC mã nguồn mở) có thể giúp liệt kê các kết nối và quan sát lưu lượng để xác thực thiết lập nhiều bên gửi và thời điểm. Ví dụ: `gxpc -p <PID> --whitelist <service-name>`.
- Kỹ thuật interpose dyld cổ điển cho libxpc: interpose trên `xpc_connection_send_message*` và `xpc_connection_get_audit_token` để ghi nhật ký vị trí gọi và ngăn xếp trong quá trình kiểm thử hộp đen.



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Sector 7 – Đừng nói cùng lúc!Nâng cao đặc quyền trên macOS bằng cách giả mạo Audit Token](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – Giới thiệu về nội dung bảo mật của macOS Ventura 13.4 (CVE‑2023‑32405)](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

