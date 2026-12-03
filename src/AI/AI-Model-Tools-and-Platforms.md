# <span class="translation-source-anchor" id="ai-model-tools-and-platforms"></span>Công cụ và nền tảng mô hình AI

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="chạy-và-huấn-luyện-mô-hình-cục-bộ"></span><span class="translation-source-anchor" id="run--train-models-locally"></span>Chạy và huấn luyện mô hình trên máy cục bộ

### <span class="translation-source-anchor" id="hugging-face-transformers"></span>[**Thư viện Transformers của Hugging Face**](https://github.com/huggingface/transformers)

Hugging Face Transformers là thư viện mã nguồn mở để tải, huấn luyện và phục vụ các mô hình đã được huấn luyện trước cho các tác vụ văn bản, thị giác, âm thanh, video và đa phương thức. Việc lưu trữ mô hình và tập dữ liệu được Hugging Face Hub cung cấp riêng.<sup>[[1]](#references)</sup>

### [**LangChain**](https://github.com/langchain-ai/langchain)

LangChain là một framework để xây dựng các ứng dụng và tác nhân dựa trên mô hình, với khả năng tạo prompt, quản lý lịch sử/trạng thái hội thoại, tích hợp công cụ, truy xuất, mô hình, API và cơ sở dữ liệu.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="kiểm-tra-việc-phục-hồi-đối-tượng-đã-tuần-tự-hóa-của-langchain"></span><span class="translation-source-anchor" id="test-langchain-serialized-object-revival"></span>Kiểm thử khả năng khôi phục đối tượng đã tuần tự hóa của LangChain

Khi ứng dụng chấp nhận đầu vào hoặc đầu ra của mô hình **có cấu trúc** , hãy kiểm tra xem các từ điển lồng nhau có được giữ nguyên trong `metadata`, `additional_kwargs`, `response_metadata`, lịch sử trò chuyện đã lưu hay luồng thực thi hay không. LangChain dùng các từ điển được gắn thẻ `lc` làm đối tượng đã tuần tự hóa. Trong các vòng chuyển đổi `dumps()`/`dumpd()` → `load()`/`loads()` bị ảnh hưởng, một từ điển do kẻ tấn công kiểm soát có thể được khôi phục thành đối tượng framework thay vì vẫn là dữ liệu. Tải trực tiếp một manifest không đáng tin cậy cũng nguy hiểm; đầu vào dạng chuỗi thuần không bao giờ được phân tích thành từ điển thì không đáp ứng điều kiện tiên quyết này.<sup>[[10]](#references)[[11]](#references)</sup>

Đối với kiểm thử được cho phép, hãy gửi một canary vô hại có dạng như lời gọi hàm khởi tạo **dưới dạng đối tượng JSON lồng nhau**, không phải chuỗi, rồi kiểm tra xem lịch sử hoặc luồng ở bước sau có chứa đối tượng `AIMessage` thay vì từ điển ban đầu hay không:<sup>[[11]](#references)</sup>

```json
{"lc":1,"type":"constructor","id":["langchain_core","messages","ai","AIMessage"],"kwargs":{"content":"serialization-canary"}}
```

Kiểm tra `RunnableWithMessageHistory`, `astream_log()` và `astream_events(version="v1")` nếu chúng thực sự được sử dụng. Khôi phục đối tượng thành công có thể đầu độc lịch sử trò chuyện về sau; danh sách cho phép rộng hơn có thể khởi tạo các lớp đáng tin cậy khác mà hàm khởi tạo có tác dụng phụ. Đừng đánh đồng điều này với việc thực thi pickle không giới hạn. Lỗi thoát ban đầu đã được khắc phục trong `langchain-core` phiên bản 0.3.81/1.2.5; bản sửa sau đó cho danh sách cho phép rộng và dấu đánh dấu bí mật được đưa vào phiên bản 0.3.85/1.3.3. Với manifest không đáng tin cậy, hãy dùng phiên bản hiện tại và giới hạn `allowed_objects` chỉ ở các lớp thông điệp hoặc một danh sách an toàn được chỉ định rõ, với `secrets_from_env=False`.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup> Đối với [bản đồ ranh giới tin cậy của tác nhân](AI-Agent-Security-Methodology.md), hãy phân biệt điều này với [RCE khi tải tệp mô hình](AI-Models-RCE.md).

### [**LitGPT**](https://github.com/Lightning-AI/litgpt)

LitGPT cung cấp các bản triển khai dễ đọc và quy trình dòng lệnh để tiền huấn luyện, tinh chỉnh, đánh giá và triển khai các mô hình ngôn ngữ được hỗ trợ.<sup>[[3]](#references)</sup>

### [**LitServe**](https://github.com/Lightning-AI/LitServe)

**Mô tả:**\
LitServe là framework phục vụ mô hình của Lightning AI, giúp cung cấp API suy luận với các cơ chế xử lý theo lô, truyền phát, tăng tốc và mở rộng quy mô.<sup>[[4]](#references)</sup>

### [**Axolotl**](https://github.com/axolotl-ai-cloud/axolotl)

Axolotl là framework mã nguồn mở cho hậu huấn luyện và tinh chỉnh, được điều khiển bằng cấu hình YAML. Framework hỗ trợ các kỹ thuật như tinh chỉnh toàn phần, LoRA/QLoRA, tối ưu hóa theo sở thích và huấn luyện đa GPU; bản thân nó không phải là nền tảng triển khai đám mây.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="dùng-thử-model-trực-tuyến"></span><span class="translation-source-anchor" id="try-models-online"></span>Dùng thử mô hình trực tuyến

### [**Hugging Face**](https://huggingface.co/)

**Hugging Face** là nền tảng và cộng đồng hàng đầu về học máy, đặc biệt nổi tiếng với những đóng góp trong lĩnh vực xử lý ngôn ngữ tự nhiên (NLP). Nền tảng này cung cấp các công cụ, thư viện và tài nguyên giúp việc phát triển, chia sẻ và triển khai mô hình học máy trở nên dễ dàng hơn.\
Hub cung cấp một số mục liên quan:<sup>[[6]](#references)</sup>

* **Mô hình**: Kho lưu trữ khổng lồ các **mô hình học máy được huấn luyện trước** , nơi người dùng có thể duyệt, tải xuống và tích hợp mô hình cho nhiều tác vụ như tạo văn bản, dịch thuật, nhận dạng hình ảnh, v.v.
* **Bộ dữ liệu:** **Bộ sưu tập toàn diện các bộ dữ liệu** được dùng để huấn luyện và đánh giá mô hình. Kho này giúp dễ dàng truy cập nhiều nguồn dữ liệu đa dạng, cho phép người dùng tìm và sử dụng dữ liệu cho các dự án học máy cụ thể của họ.
* **Spaces:** Nền tảng lưu trữ và chia sẻ **các ứng dụng học máy tương tác** cùng bản demo. Nền tảng này cho phép nhà phát triển **giới thiệu** mô hình đang hoạt động, tạo giao diện thân thiện với người dùng và cộng tác với người khác bằng cách chia sẻ bản demo trực tiếp.

#### <span class="translation-source-anchor" id="kiểm-tra-log-runtime-của-space-công-khai"></span><span class="translation-source-anchor" id="inspect-public-space-runtime-logs"></span>Kiểm tra nhật ký thời gian chạy của Space công khai

Mã trong kho lưu trữ của một Space công khai có thể cho biết những đầu vào và biến môi trường nào được ứng dụng ghi vào nhật ký. Trong một cuộc đánh giá được ủy quyền, hãy kiểm tra luồng nhật ký **run** của Space như một bề mặt riêng biệt với giao diện ứng dụng. Hugging Face có tài liệu về điểm cuối SSE của nhật ký Space; nghiên cứu cho thấy người dùng Hub khác có thể đọc nhật ký của Space công khai, và đôi khi nhật ký chứa khóa API, lời nhắc của người dùng hoặc mã thông báo truy cập Dev Mode được ghi lại trong URL yêu cầu. Mã thông báo trong nhật ký chỉ đáng lưu ý nếu chế độ đặc quyền tương ứng vẫn được bật và mã thông báo vẫn còn hiệu lực.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
SPACE='owner/space-name'
curl -NsS -H "Authorization: Bearer $HF_TOKEN" \
  "https://huggingface.co/api/spaces/$SPACE/logs/run?tail=100"
```

Hãy dùng mã thông báo của tài khoản Hub mà bạn được phép sử dụng; đây **không phải** là yêu cầu lấy bí mật của chủ sở hữu Space. Phản hồi là một luồng SSE (các dòng `data:`). Đối chiếu những giá trị bị lộ với mã của Space và môi trường chạy hiện tại, thay vì cho rằng tên biến chứng minh giá trị của nó đã bị lộ. Đối với [điểm cuối Gradio hoặc trình chạy mô hình tự lưu trữ](AI-Exposed-Self-Hosted-AI-Services.md), hãy làm theo hướng dẫn ở trang đó.<sup>[[13]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="tensorflow-hub--kaggle"></span>[**TensorFlow Hub**](https://www.tensorflow.org/hub) **và** [**Kaggle**](https://www.kaggle.com/)

**TensorFlow Hub** là kho lưu trữ và thư viện dành cho các thành phần mô hình đã huấn luyện có thể tái sử dụng, đặc biệt là các mô-đun được dùng thông qua TensorFlow/Keras. **Kaggle** cung cấp riêng notebook, bộ dữ liệu, cuộc thi và mô hình.<sup>[[7]](#references)[[9]](#references)</sup>

* **Mô-đun:** Bộ sưu tập khổng lồ các mô hình và thành phần mô hình được huấn luyện trước, nơi người dùng có thể duyệt, tải xuống và tích hợp mô-đun cho những tác vụ như phân loại hình ảnh, nhúng văn bản, v.v.
* **Hướng dẫn:** Các hướng dẫn từng bước và ví dụ giúp người dùng triển khai và tinh chỉnh mô hình bằng TensorFlow Hub.
* **Tài liệu:** Các hướng dẫn toàn diện và tài liệu tham khảo API hỗ trợ nhà phát triển sử dụng hiệu quả tài nguyên của kho lưu trữ.

## [**Replicate**](https://replicate.com/home)

**Replicate** là nền tảng lưu trữ để chạy các mô hình học máy được đóng gói thông qua giao diện web hoặc API.<sup>[[8]](#references)</sup>

* **Mô hình:** Kho lưu trữ các mô hình học máy do cộng đồng đóng góp, cho phép người dùng duyệt, dùng thử và tích hợp mô hình vào ứng dụng với ít công sức nhất.
* **Truy cập API:** API cho phép gọi mô hình từ ứng dụng mà không cần vận hành hạ tầng suy luận bên dưới.

## <span class="translation-source-anchor" id="tấn-công-các-dịch-vụ-ai-tự-host-bị-lộ"></span><span class="translation-source-anchor" id="attacking-exposed-self-hosted-ai-services"></span>Tấn công các dịch vụ AI tự lưu trữ bị lộ

Để nhận diện dấu vân tay và kiểm thử hộp đen các trình chạy mô hình tự lưu trữ, công cụ xây dựng tác tử, giao diện demo ML, cụm máy tính và cơ sở dữ liệu vectơ, hãy xem [Các dịch vụ AI tự lưu trữ bị lộ](AI-Exposed-Self-Hosted-AI-Services.md).



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Các mô hình Transformer của Hugging Face](https://github.com/huggingface/transformers)
- [2] [LangChain](https://github.com/langchain-ai/langchain)
- [3] [LitGPT](https://github.com/Lightning-AI/litgpt)
- [4] [LitServe](https://github.com/Lightning-AI/LitServe)
- [5] [Axolotl](https://github.com/axolotl-ai-cloud/axolotl)
- [6] [Tài liệu Hugging Face Hub](https://huggingface.co/docs/hub/index)
- [7] [TensorFlow Hub](https://www.tensorflow.org/hub)
- [8] [Tài liệu Replicate](https://replicate.com/docs)
- [9] [Tài liệu Kaggle](https://www.kaggle.com/docs)
- [10] [Khuyến cáo về lỗ hổng chèn tuần tự hóa của LangChain](https://github.com/langchain-ai/langchain/security/advisories/GHSA-c67j-w6g6-q2cm)
- [11] [Khuyến cáo về việc khôi phục đối tượng không an toàn của LangChain](https://github.com/langchain-ai/langchain/security/advisories/GHSA-pjwx-r37v-7724)
- [12] [API load và mô hình mối đe dọa của LangChain](https://github.com/langchain-ai/langchain/blob/master/libs/core/langchain_core/load/load.py)
- [13] [API nhật ký Hugging Face Spaces](https://huggingface.co/docs/hub/main/en/spaces-gpus#streaming-logs-events-and-metrics)
- [14] [Space của bạn là vùng của tôi: Rủi ro bảo mật của ứng dụng AI trên các kho lưu trữ mô hình](https://arxiv.org/abs/2606.30373)
{{#include ../banners/hacktricks-training.md}}
