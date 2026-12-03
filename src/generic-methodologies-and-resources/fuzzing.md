# <span class="translation-source-anchor" id="fuzzing-methodology"></span>Phương pháp Fuzzing

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mutational-grammar-fuzzing-coverage-vs-semantics"></span>Fuzzing ngữ pháp đột biến: Độ bao phủ so với ngữ nghĩa

Trong **fuzzing ngữ pháp đột biến**, đầu vào được biến đổi nhưng vẫn **đúng ngữ pháp**. Ở chế độ định hướng theo độ bao phủ, chỉ những mẫu kích hoạt **độ bao phủ mới** mới được lưu làm hạt giống cho kho dữ liệu. Với **các mục tiêu ngôn ngữ** (bộ phân tích cú pháp, trình thông dịch, engine), cách này có thể bỏ sót các lỗi đòi hỏi **chuỗi ngữ nghĩa/luồng dữ liệu** , trong đó đầu ra của cấu trúc này trở thành đầu vào của cấu trúc khác.<sup>[[1]](#references)</sup>

**Kiểu lỗi:** fuzzer tìm được các hạt giống riêng lẻ thực thi `document()` và `generate-id()` (hoặc các nguyên hàm tương tự), nhưng **không giữ lại luồng dữ liệu được xâu chuỗi**, khiến mẫu “gần với lỗi hơn” bị loại vì không bổ sung độ bao phủ. Với **từ 3 bước phụ thuộc trở lên**, việc tái tổ hợp ngẫu nhiên trở nên tốn kém và phản hồi về độ bao phủ không định hướng được quá trình tìm kiếm.<sup>[[1]](#references)</sup>

**Hệ quả:** với các ngữ pháp có nhiều phụ thuộc, hãy cân nhắc **kết hợp các giai đoạn đột biến và sinh dữ liệu** hoặc ưu tiên tạo các mẫu **xâu chuỗi hàm** (không chỉ dựa vào độ bao phủ).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="corpus-diversity-pitfalls"></span>Những cạm bẫy về tính đa dạng của kho dữ liệu

Phép đột biến định hướng theo độ bao phủ mang tính **tham lam**: mẫu tạo ra độ bao phủ mới được lưu ngay lập tức, thường vẫn giữ lại những vùng lớn không thay đổi. Theo thời gian, kho dữ liệu trở thành tập hợp các mẫu **gần như trùng lặp** , có độ đa dạng cấu trúc thấp. Việc rút gọn quá mức có thể loại bỏ ngữ cảnh hữu ích; vì vậy, một giải pháp dung hòa thiết thực là **rút gọn có xét đến ngữ pháp** , và **dừng lại khi đạt ngưỡng token tối thiểu** (giảm nhiễu nhưng vẫn giữ đủ cấu trúc xung quanh để thuận lợi cho việc đột biến).<sup>[[1]](#references)</sup>

Một quy tắc thực tiễn cho kho dữ liệu khi fuzzing đột biến là: **ưu tiên một tập nhỏ các hạt giống khác nhau về cấu trúc và tối đa hóa độ bao phủ** thay vì một đống lớn các mẫu gần như trùng lặp. Trên thực tế, điều này thường có nghĩa là làm như sau.<sup>[[1]](#references)[[3]](#references)</sup>

- Bắt đầu từ **các mẫu trong thực tế** (kho dữ liệu công khai, dữ liệu thu thập bằng cách duyệt web, lưu lượng được ghi lại, tập tin từ hệ sinh thái mục tiêu).
- Chắt lọc chúng bằng **cách rút gọn kho dữ liệu dựa trên độ bao phủ** thay vì giữ lại mọi mẫu hợp lệ.
- Giữ các hạt giống **đủ nhỏ** để các phép đột biến tác động vào những trường có ý nghĩa, thay vì tiêu tốn phần lớn số lượt xử lý cho các byte không liên quan.
- Chạy lại quy trình rút gọn kho dữ liệu sau những thay đổi lớn về harness/thiết bị đo đạc, vì kho dữ liệu “tốt nhất” sẽ thay đổi khi khả năng tiếp cận mã thay đổi.

## <span class="translation-source-anchor" id="large-generated-programs-and-timeout-bias"></span>Các chương trình được tạo có kích thước lớn và thiên lệch do thời gian chờ

Khi fuzzing trình biên dịch và trình thông dịch, đầu vào có thể cần vượt qua **ngưỡng kích thước mã được tạo** thay vì kích hoạt một nhánh mới của bộ phân tích cú pháp. Trong [ví dụ về độ lệch của trình xử lý ngoại lệ trong V8](../binary-exploitation/chrome-exploiting.md#exception-handler-offsets-narrower-than-maximum-bytecode-size), một trường hợp kiểm thử hợp lệ cần hơn 256 MiB bytecode thì độ lệch trình xử lý bị cắt cụt mới trở nên đáng kể. Các cấu trúc `yield*` lặp lại có thể chạm đến ngưỡng đó, nhưng biên dịch trường hợp kiểm thử mất vài giây trên bản dựng debug. Ưu tiên đầu vào nhỏ và thời gian chờ thực thi ngắn có thể khiến nhóm này bất lợi, ngay cả khi độ bao phủ ngữ pháp cao. Khi kiểm tra các độ lệch được đóng gói hoặc siêu dữ liệu khác nhạy cảm với độ dài, hãy cân nhắc riêng các ngưỡng kích thước và chính sách thời gian chờ; lời khuyên cho chiến dịch này là suy luận từ kiểu lỗi được báo cáo.<sup>[[29]](#references)</sup>

## <span class="translation-source-anchor" id="comparison-aware-mutation-for-magic-values"></span>Đột biến nhận biết phép so sánh đối với các giá trị ma thuật

Một lý do phổ biến khiến fuzzer chững lại không phải là cú pháp mà là các **phép so sánh khó**: byte ma thuật, kiểm tra độ dài, chuỗi enum, checksum hoặc giá trị điều phối của trình phân tích cú pháp được bảo vệ bằng `memcmp`, bảng switch hoặc các phép so sánh nối tiếp. Đột biến ngẫu nhiên thuần túy lãng phí chu kỳ khi cố đoán từng byte của các giá trị này.

Với các mục tiêu này, hãy dùng **truy vết phép so sánh** (chẳng hạn quy trình kiểu AFL++ `CMPLOG` / Redqueen) để fuzzer có thể quan sát các toán hạng trong những phép so sánh thất bại và hướng đột biến tới các giá trị thỏa mãn chúng.<sup>[[3]](#references)</sup>

```bash
./configure --cc=afl-clang-fast
make
cp ./target ./target.afl

make clean
AFL_LLVM_CMPLOG=1 ./configure --cc=afl-clang-fast
make
cp ./target ./target.cmplog

afl-fuzz -i in -o out -c ./target.cmplog -- ./target.afl @@
```

**Ghi chú thực tế:**

- Cách này đặc biệt hữu ích khi mục tiêu khóa logic chuyên sâu phía sau **chữ ký tệp**, **động từ giao thức**, **thẻ kiểu** hoặc **bit tính năng phụ thuộc phiên bản**.
- Kết hợp với **từ điển** được trích xuất từ mẫu thực tế, đặc tả giao thức hoặc nhật ký gỡ lỗi. Một từ điển nhỏ gồm các token ngữ pháp, tên đoạn, động từ và dấu phân cách thường hữu ích hơn một danh sách từ tổng quát khổng lồ.
- Nếu mục tiêu thực hiện nhiều bước kiểm tra tuần tự, hãy giải quyết các phép so sánh “ma thuật” sớm nhất trước, rồi tối giản lại kho mẫu thu được để các giai đoạn sau bắt đầu từ những tiền tố đã hợp lệ.

## <span class="translation-source-anchor" id="fuzzing-file-apis-that-hide-a-filename-language"></span>Fuzz API tệp ẩn chứa một ngôn ngữ tên tệp

Tham số có tên `filename`, `path` hoặc `URL` có thể là điểm đầu vào của trình thông dịch chứ không phải thao tác tra cứu tệp theo nghĩa đen. Ví dụ, Cú pháp tên tệp mở rộng (EFS) của CFITSIO đánh giá các bộ chọn đặt trong ngoặc vuông, biểu thức hàng/pixel, cột tính toán, biểu đồ tần suất và phép biến đổi trước khi trả về đối tượng đã mở; một số dạng còn tạo bản sao tạm thời. Trong quá trình lập bản đồ bề mặt tấn công, hãy phân loại từng API mở/nhập là **đường dẫn nguyên văn** hoặc **đường dẫn được diễn giải**, sau đó fuzz điểm đầu vào trong môi trường sản xuất mà ứng dụng thực sự gọi.<sup>[[20]](#references)[[22]](#references)</sup>

Để tìm hiểu các primitive SSRF, sao chép tệp và trình xử lý giao thức thu được—cũng như các API đường dẫn nguyên văn an toàn hơn—hãy xem [Ngôn ngữ siêu nhỏ trong tên tệp làm primitive SSRF/tệp](../pentesting-web/ssrf-server-side-request-forgery/index.html#filename-mini-languages-as-ssrffile-primitives-cfitsio-efs).<sup>[[20]](#references)</sup>

### <span class="translation-source-anchor" id="keep-the-backing-object-separate-from-the-fuzzed-program"></span>Tách riêng đối tượng nền khỏi chương trình được fuzz

Khi ngữ pháp nằm trong phần hậu tố của tên tệp, chỉ sửa đổi byte của tệp được tham chiếu sẽ bỏ sót trình phân tích cú pháp. Thay vào đó, một harness nhỏ có thể đọc mỗi testcase dưới dạng chuỗi rồi truyền chuỗi đó cho API mở có diễn giải; chiến dịch CFITSIO đã tiếp cận được hầu hết trình phân tích và bộ đánh giá EFS bằng cách gọi `fits_open_file()` ở chế độ chỉ đọc. Hãy giữ riêng các tệp nền hợp lệ để đột biến có thể tập trung vào ngôn ngữ bộ chọn/biểu thức thay vì liên tục làm hỏng đường dẫn cơ sở.<sup>[[22]](#references)</sup>

Dùng các seed, mỗi seed tiếp cận một họ ngữ pháp khác nhau, rồi tạo một từ điển gọn từ cả đặc tả lẫn mã nguồn lexer/trình phân tích cú pháp. Nếu độ bao phủ chững lại trong khi đầu vào liên tục thất bại ở cùng một nhánh lỗi cú pháp, hãy giữ lại các tiền tố hợp lệ và bổ sung dấu phân cách, toán tử, từ khóa, tên hàm cùng các tên trường tiêu biểu, thay vì chỉ tăng thời gian đột biến ngẫu nhiên.<sup>[[22]](#references)</sup>

Chạy harness với từ điển ngữ pháp, chẳng hạn:<sup>[[3]](#references)[[22]](#references)</sup>

```bash
afl-fuzz -i filename-seeds -o out -x filename-language.dict -- ./filename-harness @@
```

### <span class="translation-source-anchor" id="contain-read-only-harness-side-effects"></span>Hạn chế tác dụng phụ của harness “chỉ đọc”

Cờ thư viện chỉ đọc không đảm bảo testcase không gây tác dụng phụ: ngôn ngữ tên tệp có thể ghi lại đầu vào, tạo tệp đầu ra hoặc tạo các đối tượng tạm thời. Ban đầu, chiến dịch CFITSIO đã phá hủy các tệp seed và để lại những tệp không mong muốn khắp hệ thống tệp, vì vậy cần có cơ chế dọn dẹp và cách ly.<sup>[[22]](#references)</sup>

- Cấp cho mỗi worker một thư mục làm việc có thể hủy bỏ và một thư mục tạm riêng.
- Cung cấp bản sao của các tệp nền chuẩn; tuyệt đối không để mục tiêu sửa đổi bản sao duy nhất trong kho mẫu.
- Tắt quyền truy cập mạng trừ khi backend từ xa là mục tiêu cần kiểm thử, đồng thời giới hạn các đường dẫn có thể ghi bằng container, không gian tên mount hoặc sandbox tương đương.
- Đặt lại thư mục sau mỗi lần thực thi hoặc mỗi đợt xử lý của worker, đồng thời xem mọi thay đổi bất ngờ trong hệ thống tệp là phát hiện bổ sung.

### <span class="translation-source-anchor" id="crash-to-patch-to-fuzz-loop"></span>Vòng lặp từ sự cố đến bản vá rồi đến fuzzing

Phân cụm các sự cố trước khi sửa để hàng nghìn hiện vật không biến thành hàng nghìn nhiệm vụ vá lỗi. Trong đợt đánh giá CFITSIO, AFLTriage đã thu gọn tập sự cố ban đầu xuống còn một vài nguyên nhân gốc; bản khuyến cáo sau đó cho thấy những lỗi riêng biệt, bao gồm kiểm tra kích thước đích không chính xác, con trỏ cũ sau `realloc()`, lỗi số học và các đường dọn dẹp bộ phân tích cú pháp không an toàn.<sup>[[21]](#references)[[22]](#references)</sup>

1. Thu nhỏ một đầu vào tiêu biểu cho mỗi cụm và tái hiện sự cố bằng AddressSanitizer.
2. Ghi lại chính xác thao tác truy cập gây lỗi, vị trí trong mã nguồn, lịch sử cấp phát/giải phóng và trạng thái bộ phân tích cú pháp khiến bất biến bị vi phạm.
3. Áp dụng một bản vá thử nghiệm có phạm vi hẹp rồi biên dịch lại với cùng mức độ bao phủ và công cụ chèn mã của sanitizer.
4. Chạy lại đầu vào tái hiện ban đầu **và mọi đầu vào trong cụm của nó**; đồng thời bật tính năng phát hiện rò rỉ vì một bản sửa lỗi an toàn bộ nhớ có thể làm hỏng việc quản lý quyền sở hữu trên đường xử lý lỗi.
5. Chạy các kiểm thử chức năng với tệp thật, rồi tiếp tục từ hàng đợi đã tích lũy (hoặc nhập lại hàng đợi đó nếu công cụ yêu cầu một thư mục đầu ra mới sau khi tệp nhị phân thay đổi).
6. Lặp lại: loại bỏ sự cố nông đầu tiên thường giúp các seed hiện có tiến sâu hơn vào trạng thái bộ phân tích cú pháp.

LLM có thể tăng tốc bước 2 và phác thảo bước 3 khi được cung cấp đầu vào gây lỗi, báo cáo sanitizer, harness và mã nguồn liên quan, nhưng bản vá của nó vẫn không đáng tin cậy. Việc có chấp nhận bản sửa hay không do chạy lại với sanitizer và các cổng kiểm thử hồi quy quyết định, chứ không phải lời giải thích của mô hình.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="richer-feedback-when-edge-coverage-collapses-different-paths"></span>Phản hồi phong phú hơn khi độ bao phủ cạnh gộp các đường đi khác nhau

Độ bao phủ cạnh thông thường không thể phân biệt hai lần thực thi đi qua cùng một hàm trợ giúp nhưng được gọi từ các hàm khác nhau, hoặc kết hợp các nhánh bên trong một hàm theo những cách khác nhau. Điều này quan trọng trong các bộ giải mã dùng chung, bộ điều phối giao thức và hàm trợ giúp của trình thông dịch, nơi **đường đi** đến một cạnh quyết định trạng thái hiện hành. Theo dõi ngây thơ mọi ngữ cảnh gọi cũng tiềm ẩn rủi ro: bản đồ độ bao phủ và hàng đợi có thể phình to quá mức. Vì vậy, nghiên cứu về fuzzing có xét ngữ cảnh khuyến nghị chỉ tinh chỉnh các ngữ cảnh có triển vọng, thay vì xem toàn bộ đồ thị lời gọi là có xét ngữ cảnh.<sup>[[14]](#references)</sup>

Các bản dựng AFL++ gần đây cung cấp **độ bao phủ đường đi từng hàm kiểu Ball-Larus** bên cạnh độ bao phủ cạnh thông thường. Cơ chế này gán một đặc trưng cho mỗi đường đi không chu trình qua một hàm; các cạnh quay lại của vòng lặp bị loại bỏ, nên phản hồi này phân biệt được các tổ hợp nhánh nhưng **không phân biệt số lần lặp của vòng lặp**. Bắt đầu với mức nới lỏng `1`, sau đó chỉ áp dụng các chế độ nghiêm ngặt hơn cho mã phân tích cú pháp/máy trạng thái đáng ngờ, vì số lượng đường đi có thể tăng theo cấp số nhân.<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-fast
export CXX=afl-clang-fast++
export AFL_LLVM_PATH=1                 # 1=relaxed, 2=restricted, 3=strict
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

Với một hàm trợ giúp được gọi từ nhiều vị trí liên quan đến bảo mật, chế độ LTO có thể kết hợp từng đường đi của hàm với vị trí gọi trực tiếp của nó:<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-lto
export CXX=afl-clang-lto++
export AFL_LLVM_LTO_CALLER=1
export AFL_LLVM_LTO_PATH=1
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

**Hướng dẫn cho chiến dịch:** áp dụng phản hồi phong phú hơn một cách thận trọng và theo dõi chi phí của bản đồ độ bao phủ/hàng đợi.<sup>[[13]](#references)[[14]](#references)</sup>

- Chạy song song một phiên bản dùng độ bao phủ cạnh thông thường; phản hồi phong phú hơn chỉ hữu ích nếu chi phí tăng thêm của hàng đợi/bản đồ không làm giảm số lượt thực thi mỗi giây.
- Dùng `AFL_LLVM_ALLOWLIST` để giới hạn việc chèn mã theo đường đi/vị trí gọi khi các thư viện nặng mẫu hoặc mã tiện ích tổng quát chiếm phần lớn bản đồ.
- Các hàm có quá nhiều đường đi không chu trình có thể bị AFL++ bỏ qua; cảnh báo trong quá trình biên dịch cho thấy mục tiêu cần được đưa vào danh sách cho phép hoặc dùng mức độ ít nghiêm ngặt hơn.
- Độ bao phủ người gọi + đường đi chỉ hỗ trợ một cấp người gọi. Không kết hợp tính năng này với các ngăn xếp ngữ cảnh sâu hơn.
- ID đường đi có thể thay đổi giữa các phiên bản LLVM chính. Hãy cố định bộ công cụ trong suốt một chiến dịch và đừng đồng bộ các corpus dựa trên PATH như thể ID tính năng của chúng ổn định qua các lần biên dịch.
- Phản hồi này bổ trợ cho `CMPLOG`: truy vết phép so sánh giải quyết câu hỏi **giá trị nào vượt qua một điều kiện kiểm tra**, còn phản hồi đường đi/người gọi giữ lại thông tin về **tuyến đường và tổ hợp nhánh nào đã dẫn đến đó**.

## <span class="translation-source-anchor" id="stateful-fuzzing-sequences-are-seeds"></span>Fuzzing có trạng thái: chuỗi là seed

Đối với **giao thức**, **quy trình đã xác thực** và **bộ phân tích cú pháp nhiều giai đoạn**, đơn vị đáng quan tâm thường không phải là một blob đơn lẻ mà là **một chuỗi thông điệp**. Việc nối toàn bộ bản ghi giao dịch thành một tệp rồi đột biến một cách mù quáng thường không hiệu quả, vì fuzzer đột biến mọi bước như nhau, ngay cả khi chỉ thông điệp về sau mới đưa hệ thống vào trạng thái dễ lỗi.<sup>[[4]](#references)</sup>

Một cách hiệu quả hơn là xem **chính chuỗi đó là seed** và dùng **trạng thái có thể quan sát** (mã phản hồi, trạng thái giao thức, giai đoạn phân tích cú pháp, kiểu đối tượng được trả về) làm phản hồi bổ sung.<sup>[[4]](#references)</sup>

- Giữ ổn định **các thông điệp tiền tố hợp lệ** và tập trung đột biến vào thông điệp **điều khiển chuyển trạng thái** .
- Lưu vào bộ nhớ đệm các mã định danh và giá trị do máy chủ tạo ra từ những phản hồi trước đó khi bước tiếp theo phụ thuộc vào chúng.
- Ưu tiên đột biến/tách ghép từng thông điệp thay vì đột biến toàn bộ bản ghi đã tuần tự hóa như một blob không rõ cấu trúc.
- Nếu giao thức cung cấp các mã phản hồi có ý nghĩa, hãy dùng chúng làm **chỉ dấu trạng thái ít tốn kém** để ưu tiên các chuỗi tiến sâu hơn.

Đó cũng là lý do các lỗi cần xác thực, chuyển trạng thái ẩn hoặc lỗi trong bộ phân tích cú pháp “chỉ xuất hiện sau bắt tay” thường bị bỏ sót khi fuzzing kiểu tệp thông thường: fuzzer phải giữ nguyên **thứ tự, trạng thái và các quan hệ phụ thuộc**, chứ không chỉ cấu trúc.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="android-binder-multi-client-driver-fuzzing"></span>Android Binder: fuzzing trình điều khiển với nhiều máy khách

Độ bao phủ cạnh cao vẫn có thể bỏ sót lỗi trong trình điều khiển IPC vì độ bao phủ không mô tả **quyền sở hữu đối tượng, số lượng tham chiếu, thông điệp đang chờ, thứ tự dọn dẹp hoặc sự xen kẽ luồng**. Trang [nội bộ Android Binder IPC](../binary-exploitation/linux-kernel-exploitation/android-binder-ipc-internals-kernel-vulnerability-research.md) trình bày mô hình đối tượng của trình điều khiển; ví dụ này tập trung vào harness của fuzzer. Android Binder là một mô hình hữu ích: chạm đến cả đường cấp phát lẫn đường giải phóng vẫn chưa đủ nếu fuzzer không thể khiến nhiều tiến trình thao tác trên cùng một đối tượng kernel theo đúng thứ tự yêu cầu.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="model-the-protocol-not-isolated-ioctl-buffers"></span>Mô hình hóa giao thức, không phải các bộ đệm `ioctl` riêng lẻ

Biểu diễn một ca kiểm thử bằng một ngữ pháp có thứ tự gồm **danh tính máy khách + thao tác + đối số có cấu trúc**. Fuzzer Binder LKL dùng protobuf và `libprotobuf-mutator`, với một máy khách quản lý ngữ cảnh thường trực và hai máy khách thông thường. Sau đó, harness ngữ nghĩa giữ nguyên các mối quan hệ mà việc đột biến byte mù quáng sẽ phá hủy.<sup>[[15]](#references)</sup>

- Lưu vào bộ nhớ đệm các giá trị được trả về từ những thao tác trước đó. Ví dụ, `BC_FREE_BUFFER` phải dùng lại con trỏ bộ đệm giao dịch được trả về từ một lệnh `ioctl` trước đó.
- Tạo các phản hồi mặc định hợp lệ để giao dịch đồng bộ có thể hoàn tất và các thao tác tiếp theo vẫn có thể được thực hiện.
- Từ chối các chuyển trạng thái bất khả thi, chẳng hạn như giao dịch với chính mình hoặc có nhiều giao dịch đang chờ cùng một đích.
- Giữ trạng thái bootstrap dùng chung bên ngoài phần đặt lại cho từng đầu vào. Binder chỉ cho phép đăng ký `BINDER_SET_CONTEXT_MGR` một lần trong mỗi lần khởi động, vì vậy việc liên tục hủy rồi tạo lại client đó sẽ khiến các đầu vào sau không hợp lệ.

Một khuôn mẫu hữu ích để kiểm tra race về vòng đời là để một client chuyển giao một đối tượng, bắt đầu dọn dẹp luồng hoặc tiến trình, đồng thời để client nhận giải phóng bộ đệm giao dịch. Trong ví dụ CVE-2020-0423, việc chuyển giao một `BINDER_TYPE_WEAK_BINDER`, sau đó `BINDER_THREAD_EXIT` chạy đua với `BC_FREE_BUFFER`, có thể giải phóng một `binder_work` nhúng trong khi đường dẫn dọn dẹp của luồng đang thoát vẫn sử dụng nó.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="reintroduce-controlled-interleavings-in-a-userspace-kernel"></span>Tái tạo các thứ tự xen kẽ có kiểm soát trong một kernel chạy ở userspace

[Linux Kernel Library (LKL)](https://github.com/lkl/linux) liên kết mã kernel thực vào một bộ khung kiểm thử userspace và cung cấp giao diện syscall thông qua `lkl_syscall`. Nhờ đó, có thể dễ dàng điều phối trạng thái protobuf, độ bao phủ và KASAN trong cùng một tiến trình. Tuy nhiên, thông thường LKL chạy một syscall mà không có luồng kernel nào khác ngắt quãng nó. Đối với các chiến dịch kiểm thử race, hãy chèn các điểm `schedule()` quanh những ranh giới khóa/mở khóa và vòng đời đã chọn, rồi để bộ khung kiểm thử chọn ngẫu nhiên client tiếp theo tại mỗi lần nhường quyền. Hãy giới hạn các điểm này ở những vị trí có mục tiêu cụ thể, vì mỗi điểm đều làm tăng không gian tìm kiếm lịch thực thi. Bộ lập lịch ngẫu nhiên mà các nhà nghiên cứu mô tả **không** phải là một phần của bộ fuzzer Binder upstream.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="build-and-replay-serialized-regression-seeds"></span>Xây dựng và phát lại các seed hồi quy đã tuần tự hóa

Bộ khung upstream ghim phiên bản `libprotobuf-mutator` tương thích, bật công cụ đo kiểm fuzzing LKL và KASAN bằng `LKL_FUZZING=1`, đồng thời bật `CONFIG_MMU` cho Binder bằng `MMU=1`.<sup>[[16]](#references)</sup>

```bash
PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  tools/lkl/scripts/libprotobuf-mutator-build.sh

make -C tools/lkl LKL_FUZZING=1 MMU=1 \
  PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  clean-conf fuzzers -j"$(nproc)"
```

Sau khi checkout một phiên bản cố ý có lỗ hổng hoặc áp dụng các bản vá hoàn nguyên được tài liệu upstream ghi lại, một seed đã tuần tự hóa có thể tái tạo toàn bộ chuyển trạng thái đa client mà không cần dựng lại nó bằng một proof of concept C tùy tiện:<sup>[[16]](#references)</sup>

```bash
tools/lkl/fuzzers/binder/binder-fuzzer \
  tools/lkl/fuzzers/binder/seeds/CVE-2023-20938
```

Hãy xem lỗi use-after-free do KASAN phát hiện là xác nhận rằng seed đã đi đến đường dẫn vòng đời có lỗ hổng. Điều đó **không** chứng minh được các primitive tiếp theo cần thiết để thực thi mã kernel hoặc leo thang đặc quyền.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="single-machine-diversity-trick-jackalope-style"></span>Thủ thuật đa dạng hóa trên một máy (kiểu Jackalope)

Một cách thiết thực để kết hợp **sự mới lạ do tạo sinh** với **việc tái sử dụng độ bao phủ** là **khởi động lại các worker chạy ngắn hạn** kết nối với một server chạy liên tục. Mỗi worker bắt đầu với corpus trống, đồng bộ sau `T` giây, chạy thêm `T` giây trên corpus đã gộp, đồng bộ lần nữa rồi thoát. Cách này tạo ra **các cấu trúc mới ở mỗi thế hệ** mà vẫn tận dụng độ bao phủ đã tích lũy.<sup>[[1]](#references)[[2]](#references)</sup>

**Máy chủ:**

```bash
/path/to/fuzzer -start_server 127.0.0.1:8337 -out serverout
```

**Các worker chạy tuần tự (vòng lặp ví dụ):**

<details>
<summary>Vòng lặp khởi động lại worker Jackalope</summary>

```python
import subprocess
import time

T = 3600

while True:
  subprocess.run(["rm", "-rf", "workerout"])
  p = subprocess.Popen([
      "/path/to/fuzzer",
      "-grammar", "grammar.txt",
      "-instrumentation", "sancov",
      "-in", "empty",
      "-out", "workerout",
      "-t", "1000",
      "-delivery", "shmem",
      "-iterations", "10000",
      "-mute_child",
      "-nthreads", "6",
      "-server", "127.0.0.1:8337",
      "-server_update_interval", str(T),
      "--", "./harness", "-m", "@@",
  ])
  time.sleep(T * 2)
  p.kill()
```

</details>

**Ghi chú:**

- `-in empty` buộc tạo **corpus mới** cho mỗi thế hệ.
- `-server_update_interval T` mô phỏng **đồng bộ trễ** (ưu tiên tính mới trước, tái sử dụng sau).
- Trong chế độ fuzzing ngữ pháp, **đồng bộ máy chủ ban đầu được bỏ qua theo mặc định** (không cần `-skip_initial_server_sync`).
- Giá trị `T` tối ưu **phụ thuộc vào mục tiêu**; thường hiệu quả nhất là chuyển đổi sau khi worker đã tìm được phần lớn vùng phủ “dễ”.

## <span class="translation-source-anchor" id="snapshot-fuzzing-for-hard-to-harness-targets"></span>Fuzzing bằng ảnh chụp trạng thái cho các mục tiêu khó tạo harness

Khi mã bạn muốn kiểm thử chỉ có thể truy cập được **sau một chi phí thiết lập lớn** (khởi động máy ảo, hoàn tất đăng nhập, nhận gói tin, phân tích bộ chứa, khởi tạo dịch vụ), một giải pháp thay thế hữu ích là **fuzzing bằng ảnh chụp trạng thái**: chụp trạng thái tiến trình hoặc máy ảo đã sẵn sàng, đưa từng ca kiểm thử vào đường dẫn đầu vào của mục tiêu, thực thi cho đến khi xảy ra sự cố/hết thời gian chờ rồi khôi phục ảnh chụp trạng thái. Cách này tránh phải lặp lại quá trình khởi tạo hoặc các tiền tố giao thức, và hữu ích cho **dịch vụ mạng**, **firmware**, **bề mặt tấn công sau xác thực** và **mục tiêu chỉ có tệp nhị phân**.<sup>[[9]](#references)[[10]](#references)</sup>

1. Chạy mục tiêu cho đến khi trạng thái cần thiết sẵn sàng.
2. Chụp ảnh **bộ nhớ + thanh ghi** tại thời điểm đó.
3. Với mỗi ca kiểm thử, ghi đầu vào đã biến đổi trực tiếp vào bộ đệm liên quan của tiến trình/máy khách.
4. Thực thi cho đến khi xảy ra sự cố/hết thời gian chờ/đặt lại.
5. Khôi phục ảnh chụp trạng thái; với mục tiêu máy ảo, nếu được hỗ trợ, chỉ khôi phục **các trang bộ nhớ đã bị thay đổi** , sau đó lặp lại.

Đặt ảnh chụp trạng thái gần nhất có thể với bước phân tích cú pháp/điều phối tốn kém đầu tiên, chẳng hạn sau điểm `recv`/`read` hoặc giải tuần tự hóa gói tin, và ghi lại bộ đệm đầu vào mà mục tiêu sử dụng. Cách này tuân theo nguyên tắc bố trí thích ứng: chuyển ảnh chụp trạng thái sâu hơn vào quá trình xử lý đầu vào để tránh lặp lại công việc.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="incremental-snapshots-for-protocol-states"></span>Ảnh chụp trạng thái tăng dần cho các trạng thái giao thức

Ảnh chụp trạng thái cố định giúp tránh chi phí thiết lập, nhưng tự nó không thể khám phá các chuyển tiếp đòi hỏi nhiều thông điệp hợp lệ. Harness LibAFL-Qemu có thể theo dõi các lần ghi vào trường trạng thái giao thức và lưu ảnh chụp trạng thái mới khi trạng thái thay đổi. Trong [harness TCP libslirp](https://github.com/quarkslab/slirp_snapshots_stateful), nó theo dõi `tcpcb.t_state`, băm trạng thái và cờ phản hồi để loại bỏ ảnh chụp trạng thái trùng lặp, đồng thời lưu các trang đã thay đổi so với ảnh chụp trạng thái cha. Trước khi biến đổi thông điệp có cấu trúc tiếp theo, nó khôi phục ảnh chụp trạng thái đã chọn thông qua chuỗi cha của ảnh đó. Ca kiểm thử giữ một `SnapshotId` và các byte đầu vào được tạo (`gen_bytes`); trình quản lý ảnh chụp trạng thái theo dõi quan hệ cha cần thiết để phát lại.<sup>[[27]](#references)[[28]](#references)</sup>

`SnapshotModule` ở chế độ user-mode của LibAFL-Qemu lưu các ánh xạ và bộ nhớ mục tiêu nhưng không lưu thanh ghi CPU; khi cần, hãy lưu riêng các thanh ghi đó. Trình quản lý được mô tả hỗ trợ một cây ảnh chụp trạng thái gốc và không thể chia sẻ ID ảnh chụp trạng thái giữa các worker. Chế độ nhiều ảnh chụp trạng thái của nó cũng không thể trực tiếp dùng lại trạng thái shadow của QASAN. Để phân loại sự cố ngoại tuyến, hãy dựng lại chuỗi đầu vào trong một tiến trình riêng có gắn công cụ đo đạc. Khi dùng `AsanHostModule` và `DrCovModule`, `fuzzer.evaluate_input` chạy các callback `pre_exec`/`post_exec` cần thiết; chỉ gọi `qemu.run` thì không.<sup>[[27]](#references)[[28]](#references)</sup>

### <span class="translation-source-anchor" id="catch-logical-ring-buffer-overreads"></span>Phát hiện đọc vượt giới hạn logic của bộ đệm vòng

Đọc vượt quá *số lượng dữ liệu hợp lệ* của bộ đệm có thể vẫn nằm trong vùng cấp phát của nó và thoát khỏi ASAN thông thường. [Ví dụ về dữ liệu khẩn cấp của libslirp](../binary-exploitation/qemu-kvm-vm-escape-chains.md#tcp-urgent-pointer-vs-valid-ring-buffer-bytes) cũng làm tràn xuống dưới số byte không dấu. Khi có mã nguồn, công cụ phát hiện tràn số nguyên có dấu/không dấu có thể phát hiện tác dụng phụ đó; hãy phân biệt trường hợp số thứ tự TCP quay vòng có chủ đích trước khi loại trừ các báo cáo. Một oracle được đề xuất mạnh hơn là đánh dấu vùng cấp phát của bộ đệm vòng tùy chỉnh là bị poison, chỉ bỏ poison ở các phạm vi hợp lệ khi bộ cấp phát nội bộ tiến lên, rồi đánh dấu poison lại các phạm vi đã giải phóng. LibAFL-Qemu cung cấp API đánh dấu poison ASAN cho các mục tiêu không thực tế để instrument mã nguồn.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="linux-kernel-race-exploration-with-maccconc"></span>Khám phá tranh chấp trong nhân Linux với MAccConc

[MAccConc](https://github.com/googleprojectzero/MAccConc) biến các tranh chấp trong nhân Linux nhạy với thời gian thành những lịch truy cập bộ nhớ có thể tái hiện. Công cụ có thể tự động liệt kê các lần thực thi **A-B-A** trong hai ngữ cảnh hoặc cho phép nhà phân tích áp đặt các ràng buộc thứ tự trong giao diện dòng lệnh/GUI. Đây là công cụ nghiên cứu thử nghiệm, không phải một bộ fuzzing đồng thời hoàn chỉnh: hiện tại công cụ cần LLVM 23+ và nhân đã được vá của dự án; các công cụ dòng lệnh hỗ trợ hai luồng kiểm thử, còn lớp fuzzing cho không gian người dùng được đề xuất thì chưa được triển khai.<sup>[[17]](#references)[[18]](#references)</sup>

### <span class="translation-source-anchor" id="collect-cross-context-communication-points"></span>Thu thập các điểm giao tiếp giữa các ngữ cảnh

Biên dịch nhân đã được instrument với callback KASAN dạng outline và hỗ trợ ghi nhận bộ nhớ KCOV đã được vá. README của dự án cũng khuyến nghị tắt tối ưu hóa lời gọi hàm anh em để các ngăn xếp lời gọi vẫn sử dụng được.<sup>[[17]](#references)[[18]](#references)</sup>

```text
CONFIG_KASAN=y
CONFIG_KASAN_OUTLINE=y
CONFIG_KCOV=y
CONFIG_KCOV_EXT_RECORDS=y
CONFIG_KCOV_MEMORY=y
CONFIG_KALLSYMS_ALL=y
CONFIG_DEBUG_INFO_DWARF5=y
CONFIG_PREEMPT=y
CONFIG_RANDOMIZE_BASE=n
```

```bash
export KCFLAGS="-fno-optimize-sibling-calls -mllvm -sanitizer-coverage-prune-blocks=false"
```

Chế độ outline của KASAN (`asan-instrumentation-with-call-threshold=0`) chuyển các thao tác truy cập đã instrument thành các lời gọi hàm trợ giúp. Các bản vá nhân MAccConc tắt `asan-opt-same-temp` để các thao tác truy cập liên tiếp không bị gộp; cũng tắt tối ưu hóa `asan-opt-globals` khi cần phát hiện tranh chấp biến toàn cục. KCOV chuyển các bản ghi thu được đến không gian người dùng. So sánh các thao tác truy cập từ những ngữ cảnh thực thi khác nhau và giữ lại các cặp có phạm vi byte chồng lấn, trong đó ít nhất một bên ghi; mô hình hóa `kfree()` như một thao tác ghi để các chuyển đổi vòng đời cũng trở thành ứng viên.<sup>[[17]](#references)</sup>

Với công việc thoát khỏi tác vụ khởi tạo, chẳng hạn như xử lý gói tin hoặc callback RCU, hệ thống con phải truyền tiếp một handle độ phủ từ xa KCOV. KCOV từ xa trong bản upstream là tùy chọn và không tự động khả dụng cho các công việc nền bất kỳ, vì vậy việc thiếu truyền tiếp có thể khiến một tương tác thực sự không được phát hiện.<sup>[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="identify-the-same-dynamic-access-on-every-run"></span>Nhận diện cùng một thao tác truy cập động ở mọi lần chạy

Đừng phát lại dựa trên địa chỉ heap cụ thể, vốn có thể thay đổi sau mỗi lần cấp phát, hoặc chỉ dựa trên địa chỉ lệnh, vốn không rõ ràng bên trong các hàm trợ giúp như `memcpy()` và `spin_lock()`. MAccConc sử dụng **vết ngăn xếp có bổ sung bộ đếm**: mỗi khung xác định một hàm được gọi cùng số lần gọi hàm đó từ hàm gọi, còn phần tử cuối cùng xác định lệnh truy cập bộ nhớ. Các bản ghi vào/ra hàm của SanitizerCoverage cho phép không gian người dùng dựng lại mã định danh động này; mã vẫn ổn định khi địa chỉ thay đổi và khi có nhiễu luồng điều khiển không liên quan.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="convert-candidate-pairs-into-forced-schedules"></span>Chuyển các cặp ứng viên thành lịch thực thi cưỡng bức

Lệnh ioctl `KCOV_SET_DI` đã được vá liên kết một mã định danh truy cập có bổ sung bộ đếm với một hành động cờ dùng chung.<sup>[[17]](#references)</sup>

| Hành động | Ngữ nghĩa |
| --- | --- |
| `DI_STACK_WAKE_PRE` | Đặt cờ *N* ngay trước lần truy cập được chọn. |
| `DI_STACK_WAIT` | Trước lần truy cập được chọn, quay vòng chờ cho đến khi cờ *N* được đặt hoặc hết giới hạn đã cấu hình. |
| `DI_STACK_WAKE_POST` | Đặt cờ *N* ngay sau lần truy cập được chọn. |

Đối với ràng buộc **A xảy ra trước B** một phần, gắn `DI_STACK_WAKE_POST` vào A và `DI_STACK_WAIT` vào B bằng cùng một cờ. Đối với lịch biểu hai ngữ cảnh được chỉ định đầy đủ, hãy bắt đầu với B đang bị chặn, sau đó để A đánh thức B và chờ tại điểm chuyển giao đầu tiên; B thực hiện thao tác ngược lại ở lần chuyển giao tiếp theo. Cách sau hoạt động như chuyển đổi ngữ cảnh có tính xác định và được trình khám phá A-B-A tự động sử dụng.<sup>[[17]](#references)</sup>

Một chiến dịch tối thiểu là biên dịch ca kiểm thử bốn hook (`test_setup`, hai hàm luồng và `test_end`) thành thư viện dùng chung, thu thập dấu vết không có ràng buộc, rồi liệt kê các ứng viên A-B-A hoặc thêm ràng buộc thủ công quanh những lần truy cập đáng ngờ.<sup>[[18]](#references)</sup>

```bash
cc -shared -fPIC -o testcase.so testcase.c
./kcov-autorace ./testcase.so
# or interactively:
./kcov-terminal ./testcase.so
```

Hãy phân biệt các lần hết thời gian chờ với những lần sắp xếp lại thành công: thứ tự được yêu cầu có thể bất khả thi vì khóa hoặc phụ thuộc khởi tạo/công bố khiến ngữ cảnh thứ hai không thể đến điểm chèn của nó. Cũng cần lưu ý các điểm mù của KASAN: các lần truy cập ngăn xếp trực tiếp thường không được hook, trừ khi có khả năng vượt giới hạn; các biến toàn cục bị bỏ qua khi dùng tối ưu hóa mặc định; và các trình biên dịch hiện tại không thể phát sinh đồng thời hook ASAN và TSAN. Cuối cùng, nguyên mẫu sẽ mất bộ đệm KCOV khi máy khách bị panic, vì vậy hãy duy trì một bảng điều khiển/tiêu chí đánh giá sự cố độc lập.<sup>[[17]](#references)</sup>

Để phục vụ fuzzing định hướng đồng thời trong tương lai, hãy ghi lại tóm tắt truy cập bộ nhớ theo từng đầu vào hoặc từng lời gọi hệ thống, ghép cặp các thao tác có thể tạo thành điểm giao tiếp liên ngữ cảnh, rồi chỉ khám phá những tổ hợp đó. Ảnh chụp VM giúp ổn định trạng thái toàn cục và địa chỉ; nếu không dùng ảnh chụp, siêu dữ liệu vị trí cấp phát có thể trừu tượng hóa các đối tượng giữa những lần chạy. Đây là phần mở rộng được đề xuất, không phải tính năng của các công cụ không gian người dùng MAccConc hiện tại.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="harness-introspection-find-shallow-fuzzers-early"></span>Khám phá nội quan bộ khung kiểm thử: Phát hiện sớm các bộ fuzzing nông

Khi một chiến dịch bị đình trệ, vấn đề thường không nằm ở bộ biến đổi mà ở **khung kiểm thử**. Hãy dùng **khám phá nội quan khả năng tiếp cận/độ bao phủ** để tìm các hàm có thể được tiếp cận tĩnh từ mục tiêu fuzzing nhưng hiếm khi hoặc không bao giờ được bao phủ khi chạy thực tế. Những hàm đó thường chỉ ra một trong ba vấn đề sau.<sup>[[12]](#references)</sup>

- Khung kiểm thử đi vào mục tiêu quá muộn hoặc quá sớm.
- Tập hợp seed thiếu cả một nhóm tính năng.
- Mục tiêu thực sự cần **khung kiểm thử thứ hai** thay vì một khung quá cồng kềnh kiểu “làm mọi thứ”.

Nếu bạn sử dụng quy trình kiểu OSS-Fuzz / ClusterFuzz, Fuzz Introspector có thể so sánh khả năng tiếp cận tĩnh với độ bao phủ khi chạy thực tế và tạo báo cáo từ một lần chạy có giới hạn thời gian hoặc từ tập hợp corpus công khai.<sup>[[12]](#references)</sup>

```bash
python3 infra/helper.py introspector libdwarf --seconds=30
python3 infra/helper.py introspector libdwarf --public-corpora
```

Dùng báo cáo để quyết định có nên bổ sung harness mới cho một nhánh parser chưa được kiểm thử, mở rộng tập dữ liệu cho một tính năng cụ thể hay chia một harness nguyên khối thành các điểm vào nhỏ hơn.

## <span class="translation-source-anchor" id="graph-first-fuzz-target-selection-and-mutation-triage"></span>Chọn mục tiêu fuzz theo đồ thị trước, phân loại đột biến sau

Nếu bạn đã có **các phát hiện từ phân tích tĩnh**, **các đột biến sống sót qua kiểm thử** và **báo cáo độ bao phủ**, đừng phân loại chúng như những danh sách riêng biệt. Trước tiên, hãy xây dựng **đồ thị lời gọi** , chú thích các nút bằng **độ phức tạp chu trình**, **khả năng tiếp cận từ điểm vào/đầu vào không đáng tin cậy** và mọi phát hiện bên ngoài, sau đó đặt câu hỏi về đồ thị.<sup>[[5]](#references)[[6]](#references)</sup>

- Những hàm có độ phức tạp cao nào có thể được tiếp cận từ đầu vào không đáng tin cậy?
- Những đột biến sống sót nào nằm trên đường đi từ parser/bộ xử lý đến mã trọng yếu về bảo mật?
- Những hàm nào là nút thắt kiến trúc với **phạm vi ảnh hưởng** lớn bất thường?

Cách này thường giúp phát hiện các mục tiêu fuzz tốt hơn so với chỉ dựa vào “độ bao phủ thấp nhất”. Một parser/bộ giải mã có **độ phức tạp cao** và đã xác nhận **có thể được tiếp cận từ bên ngoài** là ứng viên harness tốt hơn một hàm trợ giúp nội bộ biệt lập có độ bao phủ thấp nhưng không có đường đi do kẻ tấn công kiểm soát.

### <span class="translation-source-anchor" id="practical-triage-workflow"></span>Quy trình phân loại thực tế

1. Xây dựng **đồ thị mã** từ cơ sở mã và trích xuất các chỉ số độ phức tạp/nhánh cho từng hàm.
2. Liệt kê các **điểm vào** tiếp nhận đầu vào do kẻ tấn công kiểm soát: bộ xử lý yêu cầu, bộ giải mã, trình nhập dữ liệu, parser giao thức, trình đọc CLI/tệp.
3. Chạy **truy vấn đường đi** từ các điểm vào đó đến những hàm ứng viên để phân biệt bề mặt tấn công có thể tiếp cận với mã chết/chỉ dùng nội bộ.
4. Ưu tiên các nút kết hợp những yếu tố sau:
   - **độ phức tạp chu trình** cao
   - đã xác nhận **có thể tiếp cận từ đầu vào không đáng tin cậy**
   - **phạm vi ảnh hưởng** lớn hoặc có nhiều thành phần phụ thuộc phía sau
   - có bằng chứng củng cố như phát hiện **SARIF** , ghi chú kiểm tra hoặc đột biến sống sót
5. Trước tiên, hãy viết harness tập trung cho các nút đạt điểm cao nhất, đặc biệt là **parser/bộ giải mã** như bộ giải mã hex/Base64/IP/thông điệp.

### <span class="translation-source-anchor" id="mutation-survivors-equivalent-vs-actionable"></span>Đột biến sống sót: tương đương hay cần xử lý

Kiểm thử đột biến thường tạo ra một danh sách đột biến sống sót nhiễu. Trước khi xem mọi đột biến sống sót là một lỗ hổng bảo mật, hãy dùng đồ thị để đặt câu hỏi:

- Hàm bị đột biến có thể được tiếp cận từ một điểm vào do kẻ tấn công kiểm soát không?
- Mọi đường gọi có bị ràng buộc bởi các bất biến mạnh hơn so với kiểm tra đã bị đột biến không?
- Nút này nằm trong mã chết, logic chỉ phục vụ định dạng hay trong một đường xử lý số học/parser có tác động lớn?

Các đột biến sống sót vẫn không thể tiếp cận hoặc bị ràng buộc về cấu trúc thường là **đột biến tương đương**. Các trường hợp sống sót vẫn **có thể tiếp cận** và chạm đến **điều kiện biên**, **đường tràn/nhớ** hoặc **phép toán/phân tích cú pháp trọng yếu về bảo mật** nên được nâng cấp thành:

- các bộ khung fuzz mới
- các kiểm thử thuộc tính/bất biến trực tiếp
- các bộ giá trị kiểm thử có mục tiêu cho trường hợp biên

### <span class="translation-source-anchor" id="correlate-external-findings-onto-the-graph"></span>Đối chiếu các phát hiện bên ngoài lên đồ thị

Nếu quy trình SAST của bạn xuất **SARIF**, hãy ánh xạ các phát hiện lên các nút đồ thị theo **tệp + phạm vi dòng** và dùng đồ thị để mở rộng phạm vi tác động.<sup>[[6]](#references)</sup>

- tính **phạm vi ảnh hưởng** của hàm bị gắn cờ
- kiểm tra xem phát hiện có nằm trên đường đi nào từ một điểm vào hay không
- gom nhóm các phát hiện gần nhau cùng hội tụ về một điểm nghẽn

Điều này hữu ích khi quyết định có nên dành thời gian fuzz một hàm cụ thể hay không: một nút **có thể tiếp cận**, **phức tạp** và đã có **phát hiện từ SAST** thường là mục tiêu tốt hơn một nút chỉ phức tạp nhưng không có đường đi cho kẻ tấn công.

Quy trình làm việc mẫu với Trailmark.<sup>[[6]](#references)</sup>

```bash
uv pip install trailmark
trailmark analyze --complexity 10 path/to/project
```

```python
from trailmark.query.api import QueryEngine

engine = QueryEngine.from_directory("path/to/project", language="c")
engine.preanalysis()
engine.complexity_hotspots(10)
engine.paths_between("handle_request", "parse_ipv6")
```

Phương pháp luận quan trọng nằm ở giao điểm: **độ phức tạp x mức độ phơi lộ x tác động**. Dùng đồ thị để chọn các mục tiêu fuzz có giá trị bảo mật kỳ vọng cao nhất, sau đó dùng các đột biến sống sót để xác định những ranh giới và bất biến mà bộ khung kiểm thử cần kiểm tra căng thẳng.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="differential-fuzzing-of-cryptographic-key-encodings"></span>Fuzz vi sai các mã hóa khóa mật mã

Bắt đầu từ các khóa đã tuần tự hóa hợp lệ hoặc bộ vectơ kiểm thử tiêu chuẩn. Đột biến các trường đã mã hóa mà không phá vỡ độ dài và cấu trúc cần thiết để đi đến các đường xử lý nhập và thao tác, sau đó gửi cùng một dãy byte đến các bản triển khai độc lập. So sánh khả năng chấp nhận và lỗi. Chữ ký và bản mã được ngẫu nhiên hóa cần có oracle kiểm tra tính đúng đắn, chứ không phải phép so sánh từng byte: xác minh chữ ký hoặc so sánh các bí mật dùng chung từ một lượt đóng gói/mở đóng gói. Các vectơ kiểm thử xác lập sự phù hợp cho những trường hợp đã biết; đột biến vi sai dò tìm các mã hóa sai định dạng nằm ngoài phạm vi đó.<sup>[[23]](#references)[[26]](#references)</sup>

Với các định dạng khóa này, hãy dùng oracle đặc thù cho từng định dạng:<sup>[[24]](#references)[[25]](#references)[[26]](#references)</sup>

- **Khóa ký mở rộng ML-DSA:** thay đổi các hệ số `s1` hoặc `s2` được đóng gói để nằm ngoài `[-η, η]`, đồng thời giữ cho khóa vẫn phân tích cú pháp được. Kiểm tra xem thao tác nhập hoặc ký có từ chối khóa đó hay không, và liệu chữ ký tạo ra có xác minh được hay không. Chỉ riêng sự khác biệt về khả năng chấp nhận không cấu thành vi phạm tiêu chuẩn, vì FIPS 204 không bắt buộc phải kiểm tra bổ sung khóa riêng tư. Xem [cơ chế rò rỉ có điều kiện](../crypto/public-key/#malformed-ml-dsa-signing-keys-and-rejection-sampling-leakage).
- **Cặp khóa ML-KEM:** phân biệt các bước kiểm tra bắt buộc đối với khóa đóng gói và đầu vào giải đóng gói với bước kiểm tra tính nhất quán theo cặp (PCT) tùy chọn trên một cặp khóa được nhập. Đóng gói bằng khóa công khai và giải đóng gói bằng khóa riêng tư tương ứng, rồi so sánh các bí mật dùng chung; sự không khớp có thể làm gián đoạn liên lạc được mã hóa ngay cả khi từng khóa riêng lẻ vượt qua kiểm tra đầu vào. Kiểm tra xem API xác thực đầu vào ngay trong thao tác hay thông qua một lệnh gọi riêng; libcrux cung cấp `validate_public_key(pk)` và `validate_private_key(sk, ct)`, nhưng các hàm này không thay thế PCT.
- **Khóa thô XMSS/XMSSMT:** kiểm thử các vòng chuyển đổi tuần tự hóa **ký và xác minh** khóa trên nhiều bộ tham số, không chỉ các thao tác với khóa trong bộ nhớ. XMSS và XMSSMT có không gian OID bốn byte riêng biệt, vì vậy trình phân tích cú pháp chỉ dựa vào OID và thử XMSS trước có thể phân loại nhầm một khóa XMSSMT bị trùng OID rồi từ chối nhập khóa. Trình phân tích cú pháp RustCrypto được báo cáo cho thấy lỗi tương tác/khả dụng, chứ không phải giả mạo chữ ký.

## <span class="translation-source-anchor" id="go-fuzzing-with-gosentry-stronger-engine-typed-inputs-and-differential-checks"></span>Fuzzing Go với gosentry: công cụ mạnh hơn, đầu vào có kiểu và kiểm tra vi sai

Nếu một mục tiêu Go đã có bộ kiểm thử `testing.F` gốc, một hướng nâng cấp thiết thực là chạy cùng bộ kiểm thử đó với [gosentry](https://github.com/trailofbits/gosentry), một bộ công cụ Go được phân nhánh, vẫn dùng `go test -fuzz` nhưng thay phần phụ trợ bằng **LibAFL**.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --focus-on-new-code=false --catch-races=true --catch-leaks=true
```

Cách này hữu ích khi bộ fuzzer Go gốc bị đình trệ trước **các phép so sánh khó**, **đầu vào có kiểu** hoặc **định dạng nặng về phân tích cú pháp**. Phương pháp vẫn giữ nguyên:

- Tiếp tục dùng `f.Add(...)` để thêm dữ liệu hạt giống và `f.Fuzz(...)` cho hàm callback.
- Dùng lại cùng bộ kiểm thử, nhưng chạy bằng tệp nhị phân `go` của gosentry thay vì bộ công cụ tiêu chuẩn.
- Coi chiến dịch thu được là một lần chạy có hướng dẫn bằng độ bao phủ thông thường, nhưng sử dụng cơ chế lập lịch/đột biến của LibAFL cùng các bộ phát hiện hỗ trợ tốt hơn.

### <span class="translation-source-anchor" id="turn-silent-failures-into-fuzz-findings"></span>Chuyển lỗi im lặng thành phát hiện fuzz

Một vấn đề thường gặp trong các đợt đánh giá Go là hành vi nguy hiểm thường **không** gây lỗi nghiêm trọng theo mặc định. Với gosentry, bạn có thể biến một số loại trạng thái “xấu nhưng im lặng” thành phát hiện.<sup>[[7]](#references)[[8]](#references)</sup>

- `--panic-on=pkg.Func,...` để khiến các đường xử lý ghi nhật ký/lỗi đã chọn hoạt động như lỗi nghiêm trọng (hữu ích với những đường mã kiểu `log.Fatal` vốn chỉ ghi nhật ký rồi tiếp tục).
- `--catch-races=true` để chạy lại các mục mới được phát hiện trong hàng đợi bằng bộ phát hiện race của Go.
- `--catch-leaks=true` để chạy lại các mục mới trong hàng đợi bằng `goleak` và dừng khi phát hiện rò rỉ goroutine.
- Cơ chế xử lý treo của LibAFL giúp giữ lại **vòng lặp vô hạn / đầu vào xử lý rất chậm** làm phát hiện fuzz, thay vì để chúng biến mất dưới dạng timeout.
- Mặc định có sẵn các kiểm tra tràn số học, cùng với kiểm tra cắt cụt tùy chọn thông qua cơ chế đo đạc kiểu go-panikint.

Điều này đặc biệt có giá trị với các mục tiêu mà tác động bảo mật là **lỗi bộ phân tích cú pháp không gây panic**, **lỗi đồng thời** hoặc **treo chỉ gây DoS** , chứ không phải hỏng bộ nhớ.

### <span class="translation-source-anchor" id="struct-aware-fuzzing-for-typed-go-apis"></span>Fuzz có nhận biết cấu trúc cho các API Go có kiểu

Fuzzing Go gốc chủ yếu kỳ vọng các kiểu vô hướng như `[]byte`, `string` và số. Nếu mã đang kiểm thử xử lý các đối tượng có kiểu, gosentry có thể fuzz trực tiếp **các giá trị tổ hợp** (struct, slice, mảng, con trỏ) trong khi vẫn đột biến các byte bên dưới.<sup>[[7]](#references)[[8]](#references)</sup>

```go
type Input struct {
    Data []byte
    S    string
    N    int
}

func FuzzStructInput(f *testing.F) {
    f.Add(Input{Data: []byte("hello"), S: "world", N: 42})
    f.Fuzz(func(t *testing.T, in Input) {
        Process(in)
    })
}
```

Dùng cách này khi việc tạo một định dạng dây giả chỉ để fuzz có thể che khuất lỗi logic sau phần mã phân tích cú pháp chỉ phục vụ bộ kiểm thử. Với các chiến dịch vi sai hoặc dựa trên văn phạm, hãy giữ đầu vào của bộ kiểm thử là một `[]byte` hoặc `string` duy nhất rồi phân tích cú pháp bên trong hàm callback.

### <span class="translation-source-anchor" id="grammar-based-fuzzing-for-parsers-and-protocol-inputs"></span>Fuzz dựa trên văn phạm cho bộ phân tích cú pháp và đầu vào giao thức

Với bộ phân tích cú pháp, định dạng và ngôn ngữ đầu vào, gosentry có thể chạy **fuzz văn phạm Nautilus** trên LibAFL. Văn phạm là một mảng JSON gồm các quy tắc sản sinh, và bộ kiểm thử thường nên nhận một đối số `[]byte` hoặc `string` duy nhất.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzGrammarJSON --use-grammar --grammar=./testdata/JSON.json --focus-on-new-code=false
```

Ghi chú về phương pháp:

- Dùng chế độ văn phạm khi các đột biến ở cấp byte phần lớn bị loại ngay ở bước kiểm tra cú pháp ban đầu.
- Tập trung ngữ pháp vào **phần con liên quan đến bảo mật** của ngôn ngữ/giao thức thay vì mô hình hóa toàn bộ đặc tả.
- Dùng các giá trị biên lớn trong terminal/nonterminal để kiểm thử các trường hợp biên của số nguyên, độ dài và máy trạng thái.
- Chế độ ngữ pháp giữ cho đầu vào hợp lệ theo ngữ pháp, nhưng mục tiêu vẫn nhận **byte/chuỗi**, vì vậy việc phân tích cú pháp và kiểm tra ngữ nghĩa vẫn diễn ra bên trong mã được chạy thử.

### <span class="translation-source-anchor" id="differential-fuzzing-compare-implementations-not-just-crashes"></span>Fuzzing vi sai: so sánh các phần triển khai, không chỉ tìm lỗi crash

Một phương pháp hiệu quả trong hệ sinh thái Go là **fuzzing vi sai dựa trên ngữ pháp**: tạo đầu vào có cấu trúc hợp lệ rồi đưa chúng vào hai trình phân tích cú pháp, ứng dụng khách hoặc bộ máy chuyển trạng thái.<sup>[[7]](#references)[[8]](#references)</sup>

```go
f.Fuzz(func(t *testing.T, data []byte) {
    gotA, errA := ParseA(data)
    gotB, errB := ParseB(data)
    if (errA == nil) != (errB == nil) {
        t.Fatalf("parser disagreement: A=%v B=%v", errA, errB)
    }
    _ = gotA
    _ = gotB
})
```

Hãy xem những trường hợp sau là phát hiện:

- một phần triển khai gặp panic trong khi phần kia từ chối đầu vào một cách bình thường
- đầu vào được chấp nhận/bị từ chối không nhất quán
- cây cú pháp hoặc đối tượng đã giải mã khác nhau
- các chuyển trạng thái, nonce, số dư hoặc gốc trạng thái khác nhau

Đây là cách thiết thực để phát hiện **sự không nhất quán trong đồng thuận**, **sự mơ hồ của trình phân tích cú pháp** và **độ lệch giữa đặc tả với phần triển khai** mà fuzzing chỉ tìm lỗi crash thường bỏ sót.

{{#ref}}
proof-assistant-formal-verification-security.md
{{#endref}}

### <span class="translation-source-anchor" id="reuse-the-campaign-corpus-for-coverage-reporting"></span>Tái sử dụng corpus của chiến dịch để báo cáo độ bao phủ

Sau một chiến dịch, chạy lại corpus hàng đợi đã lưu để tạo báo cáo độ bao phủ Go mà không cần xuất riêng corpus theo cách thủ công.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --generate-coverage .
```

Chạy lệnh từ **cùng một gói** và với **cùng mục tiêu `-fuzz`** để gosentry phân giải đúng trạng thái chiến dịch đã lưu trong bộ nhớ đệm.

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Fuzzing ngữ pháp bằng biến đổi](https://projectzero.google/2026/03/mutational-grammar-fuzzing.html)
- [2] [Jackalope](https://github.com/googleprojectzero/Jackalope)
- [3] [Tìm hiểu chuyên sâu về fuzzing AFL++](https://aflplus.plus/docs/fuzzing_in_depth/)
- [4] [AFLNet sau năm năm: Về fuzzing giao thức dựa trên độ bao phủ](https://arxiv.org/abs/2412.20324)
- [5] [Trailmark biến mã thành đồ thị](https://blog.trailofbits.com/2026/04/23/trailmark-turns-code-into-graphs/)
- [6] [trailofbits/trailmark](https://github.com/trailofbits/trailmark)
- [7] [Go còn thiếu một nửa bộ công cụ fuzzing. Chúng tôi đã fork bộ công cụ để khắc phục điều đó.](https://blog.trailofbits.com/2026/05/12/go-fuzzing-was-missing-half-the-toolkit.-we-forked-the-toolchain-to-fix-it./)
- [8] [trailofbits/gosentry](https://github.com/trailofbits/gosentry)
- [9] [SNPSFuzzer: Trình fuzzing greybox nhanh cho các giao thức mạng có trạng thái, sử dụng snapshot](https://arxiv.org/abs/2202.03643)
- [10] [Không có ngữ pháp, không thành vấn đề: Hướng tới fuzzing nhân Linux mà không cần mô tả lời gọi hệ thống](https://seclab.bu.edu/papers/FuzzNG-ndss2023.pdf)
- [11] [Snappy: Kiểm thử mờ hiệu quả với ảnh chụp nhanh có thể thích ứng và biến đổi](https://project-theseus.nl/publication/2022/snappy/)
- [12] [Fuzz Introspector](https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/)
- [13] [Công cụ đo đạc LLVM của AFL++: độ bao phủ đường đi và hàm gọi](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.llvm.md)
- [14] [Kiểm thử mờ nhạy theo ngữ cảnh có tính dự đoán](https://www.ndss-symposium.org/ndss-paper/predictive-context-sensitive-fuzzing/)
- [15] [Blog An ninh Tấn công Android - Kiểm thử mờ Binder](https://androidoffsec.withgoogle.com/posts/binder-fuzzing/)
- [16] [Công cụ kiểm thử mờ Binder Android của LKL - tài liệu xây dựng và seed hồi quy](https://github.com/lkl/linux/blob/master/tools/lkl/fuzzers/binder/README.md)
- [17] [MAccConc: Khám phá các điều kiện tranh chấp trong nhân Linux bằng cách đan xen có kiểm soát các lần truy cập bộ nhớ](https://projectzero.google/2026/09/maccconc-race-condition.html)
- [18] [googleprojectzero/MAccConc](https://github.com/googleprojectzero/MAccConc)
- [19] [KCOV: độ bao phủ mã cho kiểm thử mờ](https://docs.kernel.org/dev-tools/kcov.html)
- [20] [Cú pháp tên tệp mở rộng của CFITSIO](https://heasarc.gsfc.nasa.gov/docs/software/fitsio/filters.html)
- [21] [Thông báo bảo mật của Doyensec: CFITSIO quý 4 năm 2025](https://www.doyensec.com/resources/Doyensec_Advisory_CFITSIO_Q42025.pdf)
- [22] [Kiểm thử mờ cú pháp tên tệp mở rộng của CFITSIO: 16 lỗ hổng an toàn bộ nhớ và phân loại lỗi có hỗ trợ Codex](https://blog.doyensec.com/2026/04/20/cfitsio-fuzzing.html)
- [23] [Kiểm thử mờ vi sai cho mật mã học](https://blog.quarkslab.com/differential-fuzzing-for-cryptography.html)
- [24] [NIST FIPS 203: Tiêu chuẩn cơ chế đóng gói khóa dựa trên mạng mô-đun](https://doi.org/10.6028/NIST.FIPS.203)
- [25] [Lỗi phân tích cú pháp OID của XMSSMT - sự cố RustCrypto #1442](https://github.com/RustCrypto/signatures/issues/1442)
- [26] [Thực trạng triển khai mật mã hậu lượng tử](http://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html)
- [27] [Tiến tới CVE-2026-9539 bằng ảnh chụp nhanh](http://blog.quarkslab.com/snapshotting-our-way-to-cve-2026-9539.html)
- [28] [Quarkslab SLIRP — ảnh chụp trạng thái có lưu trạng thái](https://github.com/quarkslab/slirp_snapshots_stateful)
- [29] [Project Zero - Công cụ kiểm thử mờ đối đầu AI: So sánh Fuzzilli và BigSleep trên các bộ máy JavaScript](https://projectzero.google/2026/10/fuzzing-v-AI.html)

{{#include ../banners/hacktricks-training.md}}
