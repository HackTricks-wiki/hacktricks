# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>AI trong an ninh mạng

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Các thuật toán học máy chính

Điểm khởi đầu tốt nhất để tìm hiểu về AI là hiểu cách các thuật toán học máy chính hoạt động. Điều này sẽ giúp bạn hiểu AI hoạt động như thế nào, cách sử dụng và cách tấn công AI:


{{#ref}}
./AI-Supervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Unsupervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Reinforcement-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Deep-Learning.md
{{#endref}}

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Chuẩn bị và đánh giá dữ liệu mô hình

Để tìm hiểu về cách chia tập dữ liệu, các chỉ số cổ điển và tấn công phía câu trả lời đối với việc chấm điểm dựa trên LLM, hãy xem [chuẩn bị và đánh giá dữ liệu mô hình](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Kiến trúc LLM

Trang tiếp theo trình bày kiến thức cơ bản về từng thành phần cần thiết để xây dựng một LLM cơ bản bằng transformers:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Công cụ và nền tảng mô hình

Để chạy, tinh chỉnh, triển khai hoặc dùng thử mô hình, hãy xem [hướng dẫn về công cụ và nền tảng mô hình AI](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Bảo mật AI

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Ranh giới tin cậy của cổng LLM

Để tìm hiểu về bảo mật cổng, hãy xem:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Phương pháp luận bảo mật tác tử AI

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Các khung quản lý rủi ro AI

Hai khung hữu ích để bắt đầu đánh giá rủi ro của hệ thống AI là OWASP Machine Learning Security Top 10 và Secure AI Framework (SAIF) của Google. Chúng bổ trợ cho nhau, chứ không phải là danh sách đầy đủ các khung quản lý rủi ro AI.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Tấn công đối kháng được định hướng bởi khả năng diễn giải cơ chế

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Ranh giới tin cậy của trình duyệt nhúng

Để tìm hiểu về cầu nối trình duyệt của trợ lý trên máy tính, giả mạo địa chỉ tab và việc ngữ cảnh worker đọc tệp cục bộ, hãy xem [ranh giới tin cậy của trình duyệt nhúng trong trợ lý AI](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Bảo mật lời nhắc AI

LLM đã khiến việc sử dụng AI bùng nổ trong những năm gần đây, nhưng chúng không hoàn hảo và có thể bị đánh lừa bởi các lời nhắc đối kháng. Đây là chủ đề rất quan trọng để hiểu cách sử dụng AI an toàn và cách tấn công AI:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>Thực thi mã từ xa trong mô hình AI

Các nhà phát triển và công ty rất thường chạy những mô hình được tải xuống từ Internet; tuy nhiên, chỉ cần tải một mô hình cũng có thể đủ để thực thi mã tùy ý trên hệ thống. Đây là chủ đề rất quan trọng để hiểu cách sử dụng AI an toàn và cách tấn công AI:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Để tìm hiểu về các rủi ro khi tải mô hình Keras `.keras`/HDF5, các lớp Lambda và phân tích gadget sau khi khắc phục, hãy xem [giải tuần tự hóa mô hình Keras và săn tìm gadget](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Vượt qua xác minh KYC có hỗ trợ AI

Video tạo sinh có thể kết hợp với việc chèn hình ảnh từ camera ảo và thao túng API camera để vượt qua các quy trình KYC, xác minh độ tuổi và xác thực sự sống sinh trắc học yếu:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Giao thức ngữ cảnh mô hình AI

MCP (Giao thức ngữ cảnh mô hình) là một giao thức mở để kết nối ứng dụng AI với các công cụ và nguồn dữ liệu. Vì máy chủ MCP có thể cung cấp dữ liệu và hành động, việc đánh giá phải bao gồm xác thực quyền, sự đồng thuận, kiểm tra đầu vào công cụ và rà soát ranh giới tin cậy.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Để dùng ứng dụng khách MCP rà soát lưu lượng web bị chặn, xem [Burp MCP: Rà soát lưu lượng có hỗ trợ LLM](../pentesting-web/burp-mcp.md); việc kiểm thử chính máy chủ MCP vẫn thuộc chương bảo mật MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Giao thức AI Agent-to-Agent (A2A)

A2A cho phép các agent tìm thấy nhau thông qua thẻ agent và gửi tác vụ cho nhau qua HTTP. Hãy kiểm thử thẻ agent, quyền cấp phép tác vụ, webhook thông báo đẩy và thẻ mở rộng:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Dịch vụ AI tự lưu trữ bị lộ

Nhận dạng dấu vân tay và kiểm thử các trình chạy mô hình, công cụ xây dựng agent, giao diện người dùng demo ML, cụm máy tính và cơ sở dữ liệu vector bị lộ, chạy mà không cần xác thực:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Gia cố suy luận LLM tự lưu trữ

Để biết các biện pháp kiểm soát triển khai tại chỗ, xem [gia cố suy luận LLM tự lưu trữ](AI-Self-Hosted-LLM-Inference-Hardening.md): rò rỉ prompt, container không dùng quyền root, quyền truy cập thiết bị GPU và cô lập bằng LSM.

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Fuzzing có hỗ trợ AI và phát hiện lỗ hổng tự động


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Rà soát mã nguồn và xác thực lỗ hổng với AI hỗ trợ

Để rà soát nguồn/đích, luồng tác vụ điểm vào trên thiết bị di động, kiểm tra mẫu kernel và xác thực có kiểm soát bằng chứng:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Đảo ngược kỹ thuật có hỗ trợ AI

[Nâng cấp một phần, phát hiện MBA bất biến, giải mã phụ thuộc môi trường và xác thực công cụ trích xuất tự động](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Bot AI pentester hộp đen web

Các agent sử dụng LLM có thể tự động hóa những quy trình kiểm thử xâm nhập web hộp đen kéo dài khi được hỗ trợ bởi khả năng quan sát, điều phối, xử lý phiên đã xác thực và xác thực đối kháng:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Top 10 bảo mật học máy của OWASP](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Khung AI an toàn (SAIF)](https://saif.google/)
- [3] [Giao thức ngữ cảnh mô hình — Giới thiệu](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
