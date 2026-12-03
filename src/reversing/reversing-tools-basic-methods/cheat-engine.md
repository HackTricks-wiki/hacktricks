# Cheat Engine

{{#include ../../banners/hacktricks-training.md}}

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) là một chương trình hữu ích để tìm nơi lưu các giá trị quan trọng trong bộ nhớ của trò chơi đang chạy và thay đổi chúng.\
Khi tải xuống và chạy chương trình, bạn sẽ được **giới thiệu** một **hướng dẫn** sử dụng công cụ. Nếu muốn học cách sử dụng công cụ, bạn rất nên hoàn thành hướng dẫn đó.

## <span class="translation-source-anchor" id="what-are-you-searching"></span>Bạn đang tìm gì?

![Cheat Engine - Bạn đang tìm gì?: Bạn đang tìm gì?](<../../images/image (762).png>)

Công cụ này rất hữu ích để tìm **vị trí lưu một giá trị nào đó** (thường là một con số) **trong bộ nhớ** của chương trình.\
**Thông thường, các con số** được lưu dưới dạng **4bytes**, nhưng bạn cũng có thể tìm thấy chúng ở định dạng **double** hoặc **float**, hoặc bạn có thể muốn tìm thứ gì đó **không phải là số**. Vì vậy, bạn cần chắc chắn **chọn** đúng thứ mình muốn **tìm kiếm**:

![Cheat Engine - Bạn đang tìm gì?: Thông thường, các con số được lưu dưới dạng 4bytes, nhưng bạn cũng có thể tìm thấy chúng ở định dạng double hoặc float, hoặc bạn có thể muốn tìm thứ gì đó...](<../../images/image (324).png>)

Bạn cũng có thể chỉ định **nhiều** kiểu **tìm kiếm** khác nhau:

![Cheat Engine - Bạn đang tìm gì?: Bạn cũng có thể chỉ định nhiều kiểu tìm kiếm khác nhau](<../../images/image (311).png>)

Bạn cũng có thể đánh dấu ô để **tạm dừng trò chơi trong khi quét bộ nhớ**:

![Cheat Engine - Bạn đang tìm gì?: Bạn cũng có thể đánh dấu ô để tạm dừng trò chơi trong khi quét bộ nhớ](<../../images/image (1052).png>)

### <span class="translation-source-anchor" id="hotkeys"></span>Phím tắt

Trong _**Edit --> Settings --> Hotkeys**_, bạn có thể đặt các **phím tắt** khác nhau cho nhiều mục đích, chẳng hạn như **tạm dừng** **trò chơi** (điều này khá hữu ích nếu đến một lúc nào đó bạn muốn quét bộ nhớ). Ngoài ra còn có những tùy chọn khác:

![Bạn đang tìm gì? - Phím tắt: Trong Edit -- Settings -- Hotkeys, bạn có thể đặt các phím tắt khác nhau cho nhiều mục đích, chẳng hạn như tạm dừng trò chơi (điều này khá hữu ích nếu đến một lúc nào đó bạn...](<../../images/image (864).png>)

## <span class="translation-source-anchor" id="modifying-the-value"></span>Sửa đổi giá trị

Sau khi **tìm thấy** vị trí của **giá trị** bạn đang **tìm kiếm** (các bước sau sẽ giải thích thêm), bạn có thể **sửa đổi nó** bằng cách nhấp đúp vào mục đó, rồi nhấp đúp vào giá trị của nó:

![Phím tắt - Sửa đổi giá trị: Sau khi tìm thấy vị trí của giá trị bạn đang tìm kiếm (các bước sau sẽ giải thích thêm), bạn có thể sửa đổi nó bằng cách nhấp đúp vào mục đó, rồi nhấp đúp...](<../../images/image (563).png>)

Cuối cùng, **đánh dấu vào ô chọn** để áp dụng thay đổi trong bộ nhớ:

![Phím tắt - Sửa đổi giá trị: Cuối cùng, đánh dấu vào ô chọn để áp dụng thay đổi trong bộ nhớ](<../../images/image (385).png>)

**Thay đổi** trong **bộ nhớ** sẽ được **áp dụng** ngay lập tức (lưu ý rằng giá trị **sẽ chưa được cập nhật trong trò chơi** cho đến khi trò chơi sử dụng lại giá trị này).

## <span class="translation-source-anchor" id="searching-the-value"></span>Tìm kiếm giá trị

Giả sử có một giá trị quan trọng (như lượng máu của nhân vật) mà bạn muốn tăng lên và bạn đang tìm giá trị này trong bộ nhớ)

### <span class="translation-source-anchor" id="through-a-known-change"></span>Thông qua một thay đổi đã biết

Giả sử bạn đang tìm giá trị 100. Bạn **thực hiện một lần quét** để tìm giá trị đó và nhận được rất nhiều kết quả khớp:

![Tìm kiếm giá trị - Thông qua một thay đổi đã biết: Giả sử bạn đang tìm giá trị 100. Bạn thực hiện một lần quét để tìm giá trị đó và nhận được rất nhiều kết quả khớp](<../../images/image (108).png>)

Sau đó, bạn làm gì đó để **giá trị thay đổi**, **tạm dừng** trò chơi và **thực hiện** **lần quét tiếp theo**:

![Tìm kiếm giá trị - Thông qua một thay đổi đã biết: Sau đó, bạn làm gì đó để giá trị thay đổi, tạm dừng trò chơi và thực hiện lần quét tiếp theo](<../../images/image (684).png>)

Cheat Engine sẽ tìm các **giá trị** **đã chuyển từ 100 sang giá trị mới**. Chúc mừng, bạn đã **tìm thấy** **địa chỉ** của giá trị mình cần và giờ có thể sửa đổi nó.\
_Nếu vẫn còn nhiều giá trị, hãy làm gì đó để thay đổi giá trị ấy một lần nữa, rồi thực hiện thêm một lần quét tiếp theo để lọc các địa chỉ._

### <span class="translation-source-anchor" id="unknown-value-known-change"></span>Không biết giá trị, biết cách nó thay đổi

Trong trường hợp **không biết giá trị** nhưng biết **cách làm cho nó thay đổi** (thậm chí biết cả mức thay đổi), bạn vẫn có thể tìm con số mình cần.

Hãy bắt đầu bằng cách thực hiện một lần quét với kiểu "**Unknown initial value**":

![Thông qua một thay đổi đã biết - Không biết giá trị, biết cách nó thay đổi: Hãy bắt đầu bằng cách thực hiện một lần quét với kiểu " Unknown initial value "](<../../images/image (890).png>)

Sau đó, làm cho giá trị thay đổi, chỉ định **giá trị** **đã thay đổi** **như thế nào** (trong trường hợp của tôi, nó giảm đi 1) và thực hiện **lần quét tiếp theo**:

![Thông qua một thay đổi đã biết - Không biết giá trị, biết cách nó thay đổi: Sau đó, làm cho giá trị thay đổi, chỉ định giá trị đã thay đổi như thế nào (trong trường hợp của tôi, nó giảm đi 1) và thực hiện lần quét tiếp theo](<../../images/image (371).png>)

Bạn sẽ thấy **tất cả các giá trị đã thay đổi theo cách được chọn**:

![Thông qua một thay đổi đã biết - Không biết giá trị, biết cách nó thay đổi: Bạn sẽ thấy tất cả các giá trị đã thay đổi theo cách được chọn](<../../images/image (569).png>)

Sau khi tìm thấy giá trị cần tìm, bạn có thể sửa đổi nó.

Lưu ý rằng có **rất nhiều kiểu thay đổi có thể xảy ra**, và bạn có thể lặp lại **các bước này bao nhiêu lần tùy ý** để lọc kết quả:

![Thông qua một thay đổi đã biết - Không biết giá trị, biết cách nó thay đổi: Lưu ý rằng có rất nhiều kiểu thay đổi có thể xảy ra, và bạn có thể lặp lại các bước này bao nhiêu lần tùy ý để lọc kết quả](<../../images/image (574).png>)

### <span class="translation-source-anchor" id="random-memory-address---finding-the-code"></span>Địa chỉ bộ nhớ ngẫu nhiên - Tìm mã

Đến đây, chúng ta đã học cách tìm địa chỉ lưu một giá trị, nhưng rất có thể **địa chỉ đó sẽ nằm ở những vị trí khác nhau trong bộ nhớ qua mỗi lần chạy trò chơi**. Vì vậy, hãy tìm cách luôn xác định được địa chỉ đó.

Dùng một số thủ thuật đã đề cập để tìm địa chỉ mà trò chơi đang lưu giá trị quan trọng. Sau đó, nếu muốn thì tạm dừng trò chơi, **nhấp chuột phải** vào **địa chỉ** vừa tìm được và chọn "**Find out what accesses this address**" hoặc "**Find out what writes to this address**":

![Không biết giá trị, biết cách nó thay đổi - Địa chỉ bộ nhớ ngẫu nhiên - Tìm mã: Dùng một số thủ thuật đã đề cập để tìm địa chỉ mà trò chơi đang lưu giá trị quan trọng. Sau đó...](<../../images/image (1067).png>)

**Tùy chọn đầu tiên** hữu ích khi bạn muốn biết **những phần nào** của **mã** đang **sử dụng** **địa chỉ** này (điều này còn hữu ích cho những việc khác, chẳng hạn như **biết vị trí có thể sửa đổi mã** của trò chơi).\
**Tùy chọn thứ hai** **cụ thể** hơn và hữu ích hơn trong trường hợp này, vì chúng ta muốn biết **giá trị này được ghi từ đâu**.

Sau khi bạn chọn một trong các tùy chọn đó, **debugger** sẽ được **gắn** vào chương trình và một **cửa sổ trống** mới sẽ xuất hiện. Bây giờ, hãy **chơi** **trò chơi** và làm **thay đổi** **giá trị** đó (không khởi động lại trò chơi). **Cửa sổ** sẽ **hiển thị** các **địa chỉ** đang **thay đổi** **giá trị**:

![Không biết giá trị, biết cách nó thay đổi - Địa chỉ bộ nhớ ngẫu nhiên - Tìm mã: Sau khi bạn chọn một trong các tùy chọn đó, debugger sẽ được gắn vào chương trình và một cửa sổ trống mới...](<../../images/image (91).png>)

Giờ bạn đã tìm thấy địa chỉ chứa mã đang thay đổi giá trị, bạn có thể **sửa đổi mã theo ý mình** (Cheat Engine cho phép bạn nhanh chóng thay mã bằng các lệnh NOP):

![Không biết giá trị, biết cách nó thay đổi - Địa chỉ bộ nhớ ngẫu nhiên - Tìm mã: Giờ bạn đã tìm thấy địa chỉ chứa mã đang thay đổi giá trị, bạn có thể sửa đổi mã theo ý mình (Cheat Engine...](<../../images/image (1057).png>)

Như vậy, bạn có thể sửa mã để nó không ảnh hưởng đến con số của mình, hoặc luôn tác động theo hướng có lợi.

### <span class="translation-source-anchor" id="random-memory-address---finding-the-pointer"></span>Địa chỉ bộ nhớ ngẫu nhiên - Tìm con trỏ

Làm theo các bước trước để tìm vị trí của giá trị bạn quan tâm. Sau đó, dùng "**Find out what writes to this address**" để tìm địa chỉ ghi giá trị này và nhấp đúp vào địa chỉ đó để xem mã disassembly:

![Địa chỉ bộ nhớ ngẫu nhiên - Tìm mã - Địa chỉ bộ nhớ ngẫu nhiên - Tìm con trỏ: Làm theo các bước trước để tìm vị trí của giá trị bạn quan tâm. Sau đó, dùng " Find out...](<../../images/image (1039).png>)

Tiếp theo, thực hiện một lần quét mới, **tìm giá trị hex nằm giữa "\[]"** (trong trường hợp này là giá trị của $edx):

![Địa chỉ bộ nhớ ngẫu nhiên - Tìm mã - Địa chỉ bộ nhớ ngẫu nhiên - Tìm con trỏ: Tiếp theo, thực hiện một lần quét mới, tìm giá trị hex nằm giữa " ()" (trong trường hợp này là giá trị của $edx)](<../../images/image (994).png>)

(_Nếu có nhiều kết quả, thông thường bạn cần chọn kết quả có địa chỉ nhỏ nhất_)\
Giờ chúng ta đã t**ìm thấy con trỏ sẽ thay đổi giá trị mình quan tâm**.

Nhấp vào "**Add Address Manually**":

![Địa chỉ bộ nhớ ngẫu nhiên - Tìm mã - Địa chỉ bộ nhớ ngẫu nhiên - Tìm con trỏ: Nhấp vào " Add Address Manually "](<../../images/image (990).png>)

Bây giờ, đánh dấu ô "Pointer" và nhập địa chỉ vừa tìm được vào ô văn bản (trong trường hợp này, địa chỉ tìm được ở hình trước là "Tutorial-i386.exe"+2426B0):

![Địa chỉ bộ nhớ ngẫu nhiên - Tìm mã - Địa chỉ bộ nhớ ngẫu nhiên - Tìm con trỏ: Bây giờ, đánh dấu ô "Pointer" và nhập địa chỉ vừa tìm được vào ô văn bản (trong trường hợp này,...](<../../images/image (392).png>)

(Lưu ý rằng trường "Address" đầu tiên được tự động điền từ địa chỉ con trỏ bạn nhập)

Nhấp OK và một con trỏ mới sẽ được tạo:

![Địa chỉ bộ nhớ ngẫu nhiên - Tìm mã - Địa chỉ bộ nhớ ngẫu nhiên - Tìm con trỏ: Nhấp OK và một con trỏ mới sẽ được tạo](<../../images/image (308).png>)

Giờ đây, mỗi khi sửa đổi giá trị đó, bạn đang **sửa đổi giá trị quan trọng ngay cả khi địa chỉ bộ nhớ lưu giá trị ấy đã thay đổi.**

### Code Injection

Code injection là kỹ thuật đưa một đoạn mã vào tiến trình đích, rồi chuyển hướng luồng thực thi đi qua mã do bạn viết (chẳng hạn như cộng điểm cho bạn thay vì trừ điểm).

Ví dụ, bạn đã tìm thấy địa chỉ chứa mã trừ 1 điểm máu của nhân vật:

![Địa chỉ bộ nhớ ngẫu nhiên - Tìm con trỏ - Code Injection: Ví dụ, bạn đã tìm thấy địa chỉ chứa mã trừ 1 điểm máu của nhân vật](<../../images/image (203).png>)

Nhấp vào Show disassembler để xem **mã disassembly**.\
Sau đó, nhấn **CTRL+a** để mở cửa sổ Auto assemble và chọn _**Template --> Code Injection**_

![Địa chỉ bộ nhớ ngẫu nhiên - Tìm con trỏ - Code Injection: Sau đó, nhấn CTRL+a để mở cửa sổ Auto assemble và chọn Template -- Code Injection](<../../images/image (902).png>)

Điền **địa chỉ của lệnh bạn muốn sửa đổi** (trường này thường được tự động điền):

![Địa chỉ bộ nhớ ngẫu nhiên - Tìm con trỏ - Code Injection: Điền địa chỉ của lệnh bạn muốn sửa đổi (trường này thường được tự động điền)](<../../images/image (744).png>)

Một mẫu sẽ được tạo:

![Địa chỉ bộ nhớ ngẫu nhiên - Tìm con trỏ - Code Injection: Một mẫu sẽ được tạo](<../../images/image (944).png>)

Hãy chèn mã assembly mới vào phần "**newmem**" và xóa mã gốc khỏi phần "**originalcode**" nếu bạn không muốn mã gốc được thực thi. Trong ví dụ này, mã được đưa vào sẽ cộng 2 điểm thay vì trừ 1 điểm:

![Địa chỉ bộ nhớ ngẫu nhiên - Tìm con trỏ - Code Injection: Hãy chèn mã assembly mới vào phần " newmem " và xóa mã gốc khỏi phần " originalcode " nếu bạn...](<../../images/image (521).png>)

**Nhấp vào execute rồi hoàn tất các bước tiếp theo; mã của bạn sẽ được đưa vào chương trình và thay đổi cách chức năng hoạt động!**

## <span class="translation-source-anchor" id="relocation-safe-code-injection-with-aob-signatures"></span>Code injection an toàn khi địa chỉ thay đổi bằng chữ ký AOB

Một script hook vào `game.exe+123456` có thể ngừng hoạt động sau khi ASLR làm thay đổi địa chỉ hoặc phần mềm được cập nhật. Thay vào đó, **chữ ký Array of Bytes (AOB)** tìm lệnh dựa trên mã máy xung quanh nó. Dùng `aobscanmodule` để giới hạn phạm vi tìm kiếm trong một module. Hãy tạo chữ ký đủ dài để chỉ trả về một kết quả khớp. Dùng ký tự đại diện cho các byte relocation, địa chỉ và những byte khác có thể thay đổi. Đừng dùng ký tự đại diện cho toàn bộ lệnh mà bạn cần khôi phục.<sup>[[4]](#references)</sup>

Trong Memory View, chọn lệnh rồi dùng **Tools → Auto Assemble → Template → AOB Injection**. Khối `[DISABLE]` được tạo ra rất quan trọng. Nó phải khôi phục mọi byte bị ghi đè và giải phóng vùng bộ nhớ đã cấp phát.<sup>[[4]](#references)</sup>

<details>
<summary>Mẫu khung AOB injection x64 tối giản</summary>

```asm
[ENABLE]
aobscanmodule(INJECT,game.exe,F3 0F 11 83 A0 00 00 00 48 8B)
alloc(newmem,1024,INJECT)
label(return)
registersymbol(INJECT)
newmem:
  movss [rbx+000000A0],xmm0
  jmp return
INJECT:
  jmp newmem
  nop
  nop
  nop
return:
[DISABLE]
INJECT:
  db F3 0F 11 83 A0 00 00 00
unregistersymbol(INJECT)
dealloc(newmem)
```

</details>

Trước khi bật script, hãy kiểm tra những điểm sau:

1. AOB trả về **một** địa chỉ. Nếu trả về nhiều địa chỉ, hãy thêm các lệnh ổn định ở cả hai phía.
2. Lệnh nhảy thay thế các lệnh hoàn chỉnh. Tuyệt đối không chia cắt một lệnh.
3. Vùng nhớ được cấp phát để chứa mã chèn có thể được lệnh nhảy tạo ra truy cập tới. Trên x64, nếu vùng nhớ được cấp phát ở quá xa, có thể cần một lệnh nhảy 14 byte.
4. Mã được chèn bảo toàn các thanh ghi, cờ và căn chỉnh ngăn xếp mà hàm gốc yêu cầu.
5. Khối vô hiệu hóa khôi phục chính xác các byte gốc. Hãy thử bật và tắt nhiều lần trước khi lưu bảng.

## <span class="translation-source-anchor" id="reliable-pointer-workflow"></span>Quy trình tìm con trỏ đáng tin cậy

Một con trỏ tìm được trong một lần chạy mới chỉ là ứng viên. Hãy tạo pointer map trong nhiều lần chạy mới và quét lại dựa trên tất cả các bản đồ đó. Khởi động lại mục tiêu giữa các lần thu thập để ASLR và các vùng cấp phát trên heap thay đổi. Ưu tiên các đường dẫn có gốc là một module hoặc một symbol ổn định khác. Loại bỏ các đường dẫn chỉ hoạt động với một bản lưu, màn chơi hoặc thực thể đối tượng cụ thể.

Bộ lọc **pointer must end with specific offsets** và tùy chọn độ lệch của nó có thể giữ lại các đường dẫn hữu ích khi một trường lân cận dịch chuyển giữa các bản build. Bản phát hành 7.5 cũng bổ sung khả năng kiểm soát độ lệch này. Đây là một bộ lọc, không phải bằng chứng cho thấy chuỗi con trỏ ổn định.<sup>[[1]](#references)</sup>

Khi một cấu trúc dịch chuyển quá thường xuyên khiến việc quét con trỏ không hiệu quả, hãy hook lệnh truy cập cấu trúc đó. Lưu con trỏ đối tượng đang được sử dụng từ một thanh ghi vào một symbol được cấp phát. Cách này thường đáng tin cậy hơn đối với danh sách thực thể và đối tượng được quản lý.

## <span class="translation-source-anchor" id="tracing-code-instead-of-scanning-values"></span>Theo vết mã thay vì quét giá trị

Dùng **Find out what writes to this address** khi giá trị được sửa đổi trực tiếp. Dùng **Find out what accesses this address** khi bạn cần xác định đối tượng sở hữu hoặc khi thao tác ghi diễn ra thông qua dữ liệu được sao chép. Chỉ kích hoạt một hành động trong mục tiêu. Sau đó, so sánh số lần được ghi nhận và trạng thái thanh ghi.

**Ultimap 2** sử dụng Intel Processor Trace trên các CPU Intel được hỗ trợ. Nó ghi lại luồng điều khiển đã thực thi mà ít gây gián đoạn hơn so với việc bước qua từng lệnh. Lọc lấy mã được thực thi khi hành động cần quan sát diễn ra và loại bỏ mã cũng được thực thi trong lúc thu thập khi mục tiêu không hoạt động. Intel PT không phải tính năng giúp ẩn mình. Mục tiêu vẫn có thể phát hiện việc theo vết, những thay đổi về thời gian thực thi hoặc chính Cheat Engine.<sup>[[1]](#references)</sup>

Cheat Engine 7.5 cũng bổ sung một giao diện Intel PT do Windows cung cấp. Chế độ Ultimap cũ dựa trên DBVM và chế độ Intel PT có các yêu cầu khác nhau về phần cứng và hệ điều hành. Đừng cho rằng CPU hỗ trợ DBVM cũng hỗ trợ Intel PT.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="debugger-and-breakpoint-selection"></span>Lựa chọn trình gỡ lỗi và điểm dừng

Hãy chọn trình gỡ lỗi ít can thiệp nhất mà vẫn hoạt động:

- **Windows debugger** đơn giản nhưng tạo ra các sự kiện gỡ lỗi thông thường. Các phép kiểm tra chống gỡ lỗi có thể phát hiện nó.
- **VEH debugger** xử lý điểm dừng thông qua một trình xử lý ngoại lệ vectơ. Nó tránh được một số phép kiểm tra trình gỡ lỗi cơ bản nhưng không phải là vô hình.
- **Hardware breakpoints** không vá các byte lệnh, nhưng x86/x64 chỉ cung cấp một số ít vị trí thanh ghi gỡ lỗi.
- **Software breakpoints** thay thế một byte bằng `INT3`. Chúng dễ bị phát hiện và có thể xung đột với các phép kiểm tra tính toàn vẹn.
- **DBVM debugger** chuyển một số thao tác xuống bên dưới hệ điều hành khách. Nó có đặc quyền cao hơn nhiều và có thể khiến máy chủ bị treo nếu được cấu hình sai.

Cheat Engine 7.5 có thể sử dụng một lệnh nhảy một byte dựa trên trình xử lý ngoại lệ và `INT3` khi không đủ chỗ cho một lệnh nhảy tương đối thông thường. Hãy xem nó như một điểm dừng phần mềm. Kiểm tra luồng xử lý ngoại lệ và đừng cho rằng nó vượt qua được các phép kiểm tra chống can thiệp.<sup>[[1]](#references)</sup>

DBVM là một hypervisor, không phải công tắc giúp ẩn mình trong mọi trường hợp. Chỉ sử dụng nó trong môi trường thử nghiệm có thể xóa bỏ. Đừng để mã không đáng tin cậy truy cập giao diện điều khiển của nó. Các sản phẩm chống gian lận ở cấp kernel và bảo vệ endpoint vẫn có thể phát hiện driver, trạng thái hypervisor hoặc bộ nhớ đã bị sửa đổi.

## <span class="translation-source-anchor" id="managed-runtimes-and-recent-7677-features"></span>Các runtime được quản lý và tính năng mới trong 7.6/7.7

Đối với các mục tiêu Mono, IL2CPP, .NET và Java, hãy ưu tiên metadata của runtime thay vì quét mù khi có thể. Mở **Mono → Activate mono features** hoặc cửa sổ thông tin runtime tương ứng. Trước tiên, xác định vị trí class, field hoặc method. Sau đó, sử dụng phần disassembly mã native khi method được quản lý đã được biên dịch JIT.

Nhánh 7.6 bổ sung `AOBSCANEX` cho các chữ ký chỉ tìm trong bộ nhớ có quyền thực thi, giao diện gỡ lỗi `gdbserver`, khả năng kiểm tra metadata Java, khả năng liệt kê IL2CPP nhanh hơn và một tùy chọn quét con trỏ bỏ qua byte trên cùng của con trỏ được ARM memory tagging sử dụng. Nhánh 7.7 bổ sung các bản build Linux native, `HOOK`/`UNHOOK`, `aobscanfunction`, khả năng tra cứu các method Mono generic tốt hơn, hỗ trợ cấu trúc PDB được cải thiện và khả năng phân tích cấu trúc Unreal Engine ở mức cơ bản.<sup>[[3]](#references)</sup>

Những bổ sung này cho phép áp dụng một quy trình hữu ích:

1. Xác định một method được quản lý hoặc field static từ metadata.
2. Theo vết hoặc disassemble mã native được tạo cho method đó.
3. Dùng `AOBSCANEX` hoặc `aobscanfunction` để tìm một chữ ký ổn định trong bộ nhớ có quyền thực thi.
4. Tạo một hook có thể hoàn tác. Giữ lại các lệnh gốc và xác thực đường dẫn vô hiệu hóa.
5. Kiểm tra lại chữ ký sau mỗi lần cập nhật mục tiêu. Việc khớp thành công không bảo đảm logic xung quanh vẫn giữ nguyên ý nghĩa.

## <span class="translation-source-anchor" id="remote-targets-with-ceserver"></span>Các mục tiêu từ xa với `ceserver`

`ceserver` cung cấp cho giao diện đồ họa của Cheat Engine khả năng liệt kê tiến trình, truy cập bộ nhớ và gỡ lỗi. Các bản build chính thức hỗ trợ Linux và Android. Chạy bản có kiến trúc phù hợp trên mục tiêu và kết nối qua tab **Network**. Trên Android, chuyển tiếp cổng mặc định giúp tránh để cổng đó lộ ra trên mạng:<sup>[[3]](#references)</sup>

```bash
adb push ceserver_arm64 /data/local/tmp/ceserver
adb shell 'su -c "chmod 700 /data/local/tmp/ceserver && /data/local/tmp/ceserver"'
adb forward tcp:52736 tcp:52736
```

Cầu nối `frida-ceserver` của bên thứ ba có thể cung cấp giao diện tương thích với Cheat Engine cho các mục tiêu iOS. Đây không phải là `ceserver` chính thức và các thao tác mà nó hỗ trợ có thể khác.<sup>[[2]](#references)</sup>

Hãy giả định rằng giao thức này cấp quyền truy cập ở cấp trình gỡ lỗi. Chỉ cho phép nó lắng nghe trên giao diện loopback hoặc đặt nó sau một đường hầm SSH/ADB. Tuyệt đối không để TCP 52736 truy cập được từ mạng không đáng tin cậy. Dừng máy chủ khi phiên làm việc kết thúc.

## <span class="translation-source-anchor" id="operational-safety"></span>An toàn khi vận hành

Chỉ kết nối vào phần mềm mà bạn sở hữu hoặc được phép kiểm thử. Không chạy Cheat Engine cùng lúc với một trò chơi trực tuyến hoặc một điểm cuối đang hoạt động trong môi trường sản xuất. Việc ghi vào bộ nhớ, mã được tiêm vào, driver và DBVM có thể khiến mục tiêu gặp sự cố hoặc bị hỏng.<sup>[[3]](#references)</sup>

Tải các bản dựng từ trang web chính thức hoặc biên dịch mã nguồn đã công bố. Các sản phẩm bảo mật thường phân loại trình chỉnh sửa bộ nhớ, trình gỡ lỗi và driver của chúng là công cụ hack. Không tắt cơ chế bảo vệ của máy chủ trên toàn hệ thống. Hãy dùng một VM hoặc máy chuyên dụng trong phòng lab và xác minh tệp trước khi chạy.<sup>[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Ghi chú phát hành Cheat Engine 7.5](https://github.com/cheat-engine/cheat-engine/releases/tag/7.5)
- [2] [Cầu nối frida-ceserver cho các mục tiêu từ xa](https://github.com/gmh5225/frida-ceserver)
- [3] [Tin tức phát hành chính thức của Cheat Engine](https://www.cheatengine.org/)
- [4] [Wiki Cheat Engine: AOB trong Auto Assembler](https://wiki.cheatengine.org/index.php?title=Tutorials:AOBs)
{{#include ../../banners/hacktricks-training.md}}
