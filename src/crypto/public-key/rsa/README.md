# <span class="translation-source-anchor" id="rsa-attacks"></span>Các cuộc tấn công RSA

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="fast-triage"></span>Phân loại nhanh

Collect:

- `n`, `e`, `c` (và mọi bản mã bổ sung)
- Có mối liên hệ nào giữa các thông điệp không (cùng bản rõ? dùng chung mô-đun? bản rõ có cấu trúc?)
- Có rò rỉ nào không (`p/q` một phần, các bit của `d`, `dp/dq`, phần đệm đã biết)

Sau đó thử:

- Kiểm tra phân tích thừa số (Factordb / `sage: factor(n)` với số tương đối nhỏ)
- Các mẫu số mũ nhỏ (`e=3`, phát tán)
- Dùng chung mô-đun / lặp lại số nguyên tố
- Phương pháp mạng (Coppersmith/LLL) khi gần như đã biết một phần nào đó

## <span class="translation-source-anchor" id="common-rsa-attacks"></span>Các cuộc tấn công RSA phổ biến

### <span class="translation-source-anchor" id="common-modulus"></span>Dùng chung mô-đun

Nếu hai bản mã `c1, c2` mã hóa **cùng một thông điệp** bằng **cùng một mô-đun** `n` nhưng với các số mũ khác nhau `e1, e2` (và `gcd(e1,e2)=1`), bạn có thể khôi phục `m` bằng thuật toán Euclid mở rộng:

`m = c1^a * c2^b mod n` trong đó `a*e1 + b*e2 = 1`.

Các bước ví dụ:

1. Tính `(a, b) = xgcd(e1, e2)` sao cho `a*e1 + b*e2 = 1`
2. Nếu `a < 0`, hiểu `c1^a` là `inv(c1)^{-a} mod n` (tương tự với `b`)
3. Nhân các giá trị rồi lấy phần dư theo `n`

### <span class="translation-source-anchor" id="shared-primes-across-moduli"></span>Các mô-đun dùng chung số nguyên tố

Nếu bạn có nhiều mô-đun RSA từ cùng một thử thách, hãy kiểm tra xem chúng có dùng chung một số nguyên tố không:

- `gcd(n1, n2) != 1` đồng nghĩa với lỗi nghiêm trọng trong quá trình tạo khóa.

Điều này thường xuất hiện trong CTF với các tình huống như "chúng tôi tạo nhanh nhiều khóa" hoặc "ngẫu nhiên kém".

### <span class="translation-source-anchor" id="sparse--short-sleeve-moduli"></span>Mô-đun thưa / tay áo ngắn

Một số bộ tạo số nguyên lớn bị lỗi làm rò rỉ cấu trúc trực tiếp vào mô-đun công khai: mỗi limb chỉ chứa một trường con ngẫu nhiên nhỏ, còn các bit còn lại là `0`. Trên thực tế, điều này thể hiện thành **các khối bit 0 cách đều nhau** trên `n`, thường căn chỉnh theo các limb 32 bit hoặc 128 bit.<sup>[[1]](#references)</sup>

Kiểm tra nhanh:

- Xuất `n` dưới dạng hex rồi tìm các đoạn byte 0 lặp lại với khoảng cách cố định.
- Chia lại `n` thành các limb (`2^32`, `2^64`, `2^128`) và kiểm tra xem limb nào nhỏ bất thường.
- Kiểm tra các khóa SSH/TLS công khai bằng công cụ như **badkeys** nếu bạn nghi ngờ quá trình tạo khóa máy chủ yếu.<sup>[[2]](#references)</sup><sup>[[3]](#references)</sup>

Điều này nghiêm trọng hơn độ chệch thống kê: nếu cả hai thừa số bí mật `p` và `q` đều có limb ngắn, mô-đun có thể trở nên **dễ phân tích thành thừa số**.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="polynomial-factorization-of-structured-rsa-keys"></span>Phân tích đa thức thành nhân tử đối với khóa RSA có cấu trúc

Với độ rộng limb nghi ngờ là `w`, biểu diễn mô-đun theo cơ số `B = 2^w`:

- `n = Σ_i n_i B^i`
- `f_n(x) = Σ_i n_i x^i`

Vì phép tính giá trị có tính nhân, `f_a(B) * f_c(B) = (f_a * f_c)(B)`. Nếu các thừa số cũng có hệ số limb thưa, thì:

- `n = p*q`
- `f_n(x) = f_p(x) * f_q(x)`

Phác thảo tấn công:

1. Đoán độ rộng limb `w`.
2. Chuyển mô-đun công khai `n` thành `f_n(x)` bằng cơ số `2^w`.
3. Phân tích `f_n(x)` thành nhân tử trên tập số nguyên.
4. Tính giá trị các nhân tử ứng viên tại `B = 2^w`.
5. Xác minh xem những ứng viên nào nhân với nhau bằng `n`.

Điều này **không phá được RSA thông thường**. Phương pháp chỉ hiệu quả khi bản thân các thừa số nguyên tố có hệ số limb rất nhỏ và có cấu trúc rõ rệt.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="shifted-limb-leakage"></span>Rò rỉ limb dịch chuyển

Các byte thưa không phải lúc nào cũng được căn ở đầu thấp của mỗi limb. Nếu phép chuyển đổi trực tiếp sang cơ số `2^w` tạo ra các hệ số lớn, hãy tìm các độ dịch `i,j` sao cho `2^i p` và `2^j q` trở nên thưa trong cơ số limb đó. Vẫn có thể suy ra đa thức tích từ mô-đun công khai, phân tích đa thức đó thành nhân tử rồi kết hợp lại thành các thừa số nguyên ban đầu.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="implementation-smell-byte-to-limb-rng-bug"></span>Dấu hiệu đáng ngờ trong triển khai: lỗi RNG chuyển byte thành limb

Một kiểu triển khai nguy hiểm là tính số lượng **limb 32 bit**, chỉ cấp phát đúng số **byte** đó rồi chép chúng vào mảng limb:

```csharp
int numLimbs = bits / 32;
byte[] array = new byte[numLimbs];
rngProvider.GetNonZeroBytes(array);
Array.Copy(array, 0, bignumLimbs, 0, numLimbs);
bignumLimbs[numLimbs - 1] |= 0x80000000;
```

Cách này chỉ cung cấp cho mỗi limb 32 bit **8 bit entropy** , cộng thêm một bit cao bị ép đặt ở limb cuối. Các số nguyên tố RSA tạo ra thường có thể được nhận diện và phân tích thành thừa số chỉ từ khóa công khai.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="related-dsa-failure-mode"></span>Kiểu lỗi DSA liên quan

Nếu cùng quy trình số nguyên lớn bị lỗi được dùng lại để tạo số mũ bí mật DSA, khóa công khai `y = g^x` có thể làm lộ không gian tìm kiếm **thu hẹp đáng kể và có cấu trúc** cho `x`. Khi đã biết mẫu các limb, những cuộc tấn công logarit rời rạc như **baby-step giant-step** có thể trở nên khả thi với các tham số công khai.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="håstad-broadcast--low-exponent"></span>Tấn công phát quảng bá Håstad / số mũ nhỏ

Nếu cùng một bản rõ được gửi cho nhiều người nhận với `e` nhỏ (thường là `e=3`) và không có đệm thích hợp, bạn có thể khôi phục `m` bằng CRT và phép lấy căn nguyên.

Điều kiện kỹ thuật:

Nếu bạn có `e` bản mã của cùng một thông điệp với các mô-đun đôi một nguyên tố cùng nhau `n_i`:

- Dùng CRT để khôi phục `M = m^e` theo tích `N = Π n_i`
- Nếu `m^e < N`, thì `M` là lũy thừa nguyên thực sự, và `m = integer_root(M, e)`

### <span class="translation-source-anchor" id="wiener-attack-small-private-exponent"></span>Tấn công Wiener: số mũ bí mật nhỏ

Nếu `d` quá nhỏ, có thể dùng phân số liên tục để khôi phục nó từ `e/n`.

### <span class="translation-source-anchor" id="textbook-rsa-pitfalls"></span>Những cạm bẫy của RSA sách giáo khoa

Nếu bạn thấy:

- Không có OAEP/PSS, lũy thừa mô-đun thô
- Mã hóa tất định

thì các cuộc tấn công đại số và việc lạm dụng oracle sẽ có khả năng xảy ra cao hơn nhiều.

### <span class="translation-source-anchor" id="tools"></span>Công cụ

- RsaCtfTool: https://github.com/Ganapati/RsaCtfTool
- SageMath (CRT, căn, CF): https://www.sagemath.org/

## <span class="translation-source-anchor" id="related-message-patterns"></span>Các mẫu thông điệp có liên hệ

Nếu bạn thấy hai bản mã dùng cùng một mô-đun, với các thông điệp có liên hệ đại số (ví dụ: `m2 = a*m1 + b`), hãy tìm các cuộc tấn công "thông điệp có liên hệ" như Franklin–Reiter. Những cuộc tấn công này thường cần:

- cùng mô-đun `n`
- cùng số mũ `e`
- biết mối liên hệ giữa các bản rõ

Trong thực tế, cách này thường được giải bằng Sage: lập các đa thức theo mô-đun `n` rồi tính ƯCLN.

## <span class="translation-source-anchor" id="lattices--coppersmith"></span>Mạng / Coppersmith

Hãy nghĩ đến phương pháp này khi bạn có các phần dữ liệu bị lộ, bản rõ có cấu trúc hoặc các mối liên hệ chặt chẽ khiến phần chưa biết có kích thước nhỏ.

Các phương pháp lattice (LLL/Coppersmith) thường được dùng khi bạn có thông tin một phần:

- Bản rõ đã biết một phần (thông điệp có cấu trúc với phần cuối chưa biết)
- `p`/`q` đã biết một phần (các bit cao đã bị lộ)
- Các sai khác nhỏ chưa biết giữa những giá trị có liên quan

### <span class="translation-source-anchor" id="what-to-recognize"></span>Những điều cần nhận biết

Các gợi ý thường gặp trong thử thách:

- "Chúng tôi đã làm lộ các bit cao/thấp của p"
- "Cờ được nhúng theo dạng: `m = bytes_to_long(b\"HTB{\" + unknown + b\"}\")`"
- "Chúng tôi đã dùng RSA nhưng với phần đệm ngẫu nhiên nhỏ"

### <span class="translation-source-anchor" id="tooling"></span>Công cụ

Trên thực tế, bạn sẽ dùng Sage cho LLL và một mẫu có sẵn phù hợp với trường hợp cụ thể.

Điểm khởi đầu hữu ích:

- Các mẫu Sage cho CTF crypto: https://github.com/defund/coppersmith
- Tài liệu tham khảo dạng tổng quan: https://martinralbrecht.wordpress.com/2013/05/06/coppersmiths-method/

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Trail of Bits - Phân tích khóa RSA "short-sleeve" bằng đa thức](https://blog.trailofbits.com/2026/06/12/factoring-short-sleeve-rsa-keys-with-polynomials/)
- [2] [badkeys](https://badkeys.info/)
- [3] [Công cụ độc lập badkeys](https://github.com/badkeys/badkeys)

{{#include ../../../banners/hacktricks-training.md}}

