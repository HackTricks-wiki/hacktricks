# <span class="translation-source-anchor" id="windbg-automation-for-targeted-instrumentation"></span>Tự động hóa WinDbg để đo đạc có mục tiêu

{{#include ../../banners/hacktricks-training.md}}

WinDbg và WinDbgX có thể chạy lệnh trình gỡ lỗi khi khởi động, khi xảy ra ngoại lệ và khi điểm dừng được kích hoạt. Nhờ vậy, phiên fuzzing hoặc dịch ngược có thể thu thập trạng thái chỉ quanh đường thực thi do đầu vào điều khiển, thay vì phải dừng thủ công ở mọi sự kiện.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="start-at-a-useful-exception"></span>Bắt đầu tại một ngoại lệ hữu ích

`-c` chạy lệnh tại lần dừng ban đầu của trình gỡ lỗi. Thêm `;g` để tiếp tục sau khi thiết lập. Đối với một phiên chạy WinDbg Classic không cần giám sát, `-logo` ghi cửa sổ lệnh vào nhật ký, `-Q` tắt tính năng tự động lưu workspace và `-G` bỏ qua điểm dừng cuối cùng để phiên kết thúc khi tiến trình đích thoát. WinDbgX cũng chấp nhận `-c`; sau đó, các lệnh Khởi động đã cấu hình sẽ chạy.<sup>[[1]](#references)[[7]](#references)</sup>

```text
windbg.exe -c "sxd av;g" -logo C:\logs\triage.txt C:\path\target.exe
```

Đối với lỗi truy cập bộ nhớ, **`sxe av` dừng ở lần xử lý cơ hội đầu tiên**, **`sxd av` bỏ qua lần đầu nhưng dừng ở lần thứ hai nếu ngoại lệ chưa được xử lý**, còn **`sxi av` bỏ qua cả hai lần**. Trong bài viết, phần mô tả `sxi`/`sxd` bị đảo ngược ở đây: Microsoft ghi rõ `sxd` là bộ lọc lần thứ hai, còn `sxi` là bỏ qua. Dùng `-c` cho lệnh ở lần xử lý cơ hội đầu tiên và `-c2` cho lệnh ở lần thứ hai; trình xử lý `-c` ở lần đầu không tự trở thành trình xử lý ở lần thứ hai chỉ vì bộ lọc là `sxd`. Xác nhận các bộ lọc đang hoạt động bằng `sx`.<sup>[[1]](#references)[[2]](#references)</sup>

```text
sxd -c2 "r;kv;!analyze -v" av
sxe -c "lm" ld
```

Lệnh đầu tiên chỉ thu thập các thanh ghi, dấu vết ngăn xếp và phân tích ngoại lệ đối với lỗi truy cập bộ nhớ chưa được xử lý. Lệnh thứ hai chạy `lm` khi một mô-đun được tải. Các sự kiện điểm dừng (`bp`), tải mô-đun (`ld`) và lỗi truy cập bộ nhớ (`av`) có vòng đời khác nhau, vì vậy đừng bỏ qua `bp` trên toàn cục nếu bạn dựa vào các điểm dừng của trình gỡ lỗi.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="gate-expensive-breakpoints-with-a-controlled-trigger"></span>Kích hoạt các điểm dừng tốn kém bằng một tác nhân kích hoạt có kiểm soát

Chọn một hàm có thể thấy được trong tập lệnh hoặc được điều khiển bằng đầu vào theo cách khác, có thể gọi ngay trước đường thực thi cần quan tâm. Đặt **điểm dừng hành động** tại các lệnh gọi bộ cấp phát, trình phân tích cú pháp hoặc API cần kiểm tra. Vô hiệu hóa chúng theo ID bằng `bd`. Đặt một **điểm dừng kích hoạt** có lệnh đính kèm để bật các ID đó bằng `be`, rồi tiếp tục bằng `g`; một tác nhân kích hoạt có kiểm soát thứ hai có thể vô hiệu hóa chúng trở lại. Kiểm tra ID bằng `bl` trước khi cấu hình tác nhân kích hoạt, vì ID phụ thuộc vào thứ tự tạo điểm dừng. Cách này tách các điểm điều khiển ít tốn kém khỏi việc truy vết tốn kém, đồng thời hạn chế những thay đổi đối với thời điểm chạy và bố cục heap của tiến trình đích.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

Sau khi phân giải hai ký hiệu, mẫu lệnh nằm bên dưới. Thay các ký hiệu trong ngoặc vuông và ID điểm dừng hành động do `bl` trả về; đừng cho rằng ID đó là 0.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

```text
bp <action-symbol> "r;g"
bl
bd <action-id>
bp <trigger-symbol> "be <action-id>;g"
```

Các lệnh của điểm dừng hành động có thể in `@$ip` và `%y` (địa chỉ đã được phân giải ký hiệu), xuất các đối số hoặc vùng nhớ được chọn, rồi tiếp tục. Nếu một điểm dừng có điều kiện chỉ ghi nhật ký các con trỏ trong một phạm vi được chọn, trước tiên hãy xác minh rằng phạm vi đó thực sự bao phủ đầu vào thử nghiệm; điều kiện sai sẽ âm thầm làm mất bằng chứng.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="find-a-trigger-with-symbols"></span>Tìm tác nhân kích hoạt bằng ký hiệu

Tìm kiếm tất cả mô-đun đã tải nếu chưa biết mô-đun triển khai. `bm` đặt điểm dừng trên mọi ký hiệu khớp; gọi hàm có thể thấy được trong tập lệnh và kiểm tra điểm dừng nào được kích hoạt. Ví dụ, mã nguồn gọi `Math.cos(0)` trong trình kết xuất đang được gỡ lỗi, chứ không phải trong một tiến trình trình duyệt bất kỳ.<sup>[[1]](#references)[[5]](#references)</sup>

```text
x *!*math*cos*
bm *edge*!*math*cos* ".printf \"%y called\n\", @$ip;g"
g
```

Khi một kết quả khớp xác định được chính xác hàm cần tìm, hãy dùng `lm a <symbol>` để xác định ảnh chứa hàm đó và `? <symbol> - <module>` để tính độ lệch tương đối với mô-đun. WinDbg có thể hiển thị cùng một tên mô-đun ngắn cho tệp thực thi và DLL, vì vậy hãy xác minh đường dẫn ảnh trước khi dùng độ lệch đó trong một tiến trình khác. Thu hẹp các điểm dừng wildcard vào ký hiệu đã xác minh để giảm chi phí xử lý.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="find-a-candidate-without-symbols"></span>Tìm ứng viên khi không có ký hiệu

`corelan_trigscan.py` dựa trên Frida của Corelan quét một mô-đun tiến trình đã chọn để tìm các mẫu lệnh dấu phẩy động, SSE, AVX và lượng giác. Công cụ tạo các lệnh điểm dừng WinDbg trong `corelan_trigscan.bps` và các tệp `.bps` nhỏ hơn được đánh số. Chạy công cụ bằng Python và `frida-tools` trên tiến trình đích **khi chưa gắn một trình gỡ lỗi khác**; sau đó gắn WinDbg vào cùng tiến trình/mô-đun và nạp một lô điểm dừng với số lượng vừa phải.<sup>[[1]](#references)[[6]](#references)</sup>

```text
py -3.9-64 corelan_trigscan.py -p msedge.exe -m msedge.dll --min-density 0.5 --min-relevant 50 --min-total 20 --min-trig 1
$$><C:\logs\msedge.dll\corelan_trigscan_0001.bps
```

Với độ lệch tương đối với mô-đun đã biết, hãy xác thực rằng nó vượt qua các ngưỡng trước khi nhập tất cả điểm dừng được tạo:<sup>[[1]](#references)[[6]](#references)</sup>

```text
py -3.9-64 corelan_trigscan.py -p msedge.exe -m msedge.dll --min-density 0.15 --min-relevant 8 --min-total 45 --check-offset 00e13dc0 --min-icall 1
```

`--min-density` là mật độ lệnh liên quan, `--min-relevant` và `--min-total` đặt ngưỡng tối thiểu về số lượng lệnh, còn `--min-trig` yêu cầu tín hiệu dạng lượng giác rõ rệt. Nếu không tìm thấy một hàm đã biết, hãy truyền độ lệch **tương đối với mô-đun** của hàm đó cho `--check-offset` để kiểm tra phần mở đầu, mật độ, số lượng và các lệnh gọi gián tiếp. Một hàm bao mỏng có thể có mật độ thấp và không chứa lệnh lượng giác. Hạ các ngưỡng xuống và nếu đang tìm hàm bao, hãy dùng tùy chọn thực tế của tập lệnh `--min-icall 1` (không phải `--min-ical`); các hàm được gọi trực tiếp sẽ được phân tích, nhưng không thể lần theo đáng tin cậy các đích gián tiếp. Các lô `--splitsize` nhỏ hơn sẽ hữu ích khi nhiều điểm dừng được tạo ra làm WinDbg chạy chậm. Một ứng viên chỉ được xác thực khi đầu vào dự kiến khiến điểm dừng của nó kích hoạt.<sup>[[1]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="small-debugger-programs-and-pykd"></span>Các chương trình gỡ lỗi nhỏ và PyKD

Dùng `.if` khi điều kiện đáng tin cậy, `.foreach` để lặp qua đầu ra được phân tách bằng khoảng trắng, và `.for` với các thanh ghi giả để duyệt bộ nhớ hoặc cấu trúc. `.foreach` **không** giữ nguyên các cột: đầu ra `lm` có độ rộng thay đổi, chẳng hạn, là đầu vào không phù hợp, còn `lm 1m` tạo ra một tên mô-đun cho mỗi mục. Trước tiên hãy ghi lại dữ liệu chưa lọc nếu một điều kiện phỏng đoán có thể che khuất đường đi gây lỗi.<sup>[[1]](#references)</sup>

```text
.foreach (mod { lm 1m }) { .echo ${mod} }
r $t0 = 0
.for ( ; @$t0 < 5 ; r $t0 = @$t0 + 1 ) { .printf "i = %d\n", @$t0 }
```

Các bí danh được tạo bằng `as name value` là phép thay thế văn bản, không phải biến có kiểu. `al` liệt kê chúng, `ad name` xóa một bí danh, còn `${name}` buộc mở rộng bí danh một cách rõ ràng. Tránh các tên như `bp`, `x` hoặc `r`, vì bí danh có thể che khuất một lệnh dựng sẵn. Biểu thức MASM phù hợp với phép toán con trỏ như `poi(@$t0)`; `@@c++(...)` có thể truy cập các trường có kiểu khi có ký hiệu, tránh phải mã hóa cứng độ lệch cấu trúc.<sup>[[1]](#references)</sup>

Đặt các chuỗi lệnh dài vào một tệp lệnh. `$$><filename` nối các dòng thành một khối lệnh duy nhất và cho phép theo sau bằng một lệnh trình gỡ lỗi được phân tách bằng dấu chấm phẩy. Các cấu trúc điều khiển nhiều dòng vẫn có thể dễ lỗi; hãy viết mỗi câu lệnh `.if` hoặc `.for` trên một dòng. Có thể gọi cùng tệp đó bằng `-c` khi khởi động.<sup>[[1]](#references)[[8]](#references)</sup>

Với những logic khó triển khai bằng ngôn ngữ lệnh, PyKD cung cấp cho Python quyền truy cập vào các cấu trúc có kiểu, thanh ghi, bộ nhớ và đầu ra của trình gỡ lỗi. Ví dụ: `pykd.typedVar("ntdll!_PEB", pykd.getCurrentProcess())` truy cập các trường PEB, `pykd.loadBytes(address, size)` đọc bộ nhớ, còn `pykd.dbgCommand("lm")` trả về đầu ra của trình gỡ lỗi để phân tích cú pháp. Nên dùng `loadChars`/`loadWChars` có giới hạn thay vì đọc chuỗi không giới hạn đối với dữ liệu có thể không có ký tự kết thúc. `disasm(address).asm(instruction)` của PyKD **ghi các byte đã lắp ráp tại địa chỉ đó**, vì vậy hãy lưu và khôi phục nội dung bộ nhớ ban đầu nếu dùng hàm này để lấy opcode trong một tiến trình đang chạy.<sup>[[1]](#references)</sup>

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Corelan: Gỡ lỗi - Tự động hóa và viết tập lệnh WinDBG(X) - Phần 1](https://corelan.be/index.php/2026/04/17/debugging-windbgx-automation-scripting-part-1)
- [2] [Microsoft: sx, sxd, sxe, sxi, sxn, sxr, sx- (Thiết lập ngoại lệ)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [3] [Microsoft: be (Bật điểm ngắt)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/be--breakpoint-enable-)
- [4] [Microsoft: bd (Tắt điểm ngắt)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/bd--breakpoint-disable-)
- [5] [Microsoft: bp, bu, bm (Thiết lập điểm ngắt)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/bp--bu--bm--set-breakpoint-)
- [6] [Mã nguồn trigscan của Corelan](https://github.com/corelan/blogposts/blob/main/debugging/scripts/frida/corelan_trigscan.py)
- [7] [Microsoft: Tùy chọn dòng lệnh WinDbg](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/windbg-command-line-options)
- [8] [Microsoft: Chạy tệp tập lệnh](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-----------------------a---run-script-file-)
