# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>AI trong An ninh mạng

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Các thuật toán học máy chính

Điểm khởi đầu tốt nhất để tìm hiểu về AI là hiểu cách hoạt động của các thuật toán học máy chính. Điều này sẽ giúp bạn hiểu cách AI hoạt động, cách sử dụng và cách tấn công nó:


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

Để tìm hiểu về cách chia bộ dữ liệu, các chỉ số đánh giá cổ điển và các cuộc tấn công vào phía câu trả lời trong việc chấm điểm dựa trên LLM, hãy xem [chuẩn bị và đánh giá dữ liệu mô hình](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Kiến trúc LLM

Trong trang sau, bạn sẽ tìm thấy kiến thức cơ bản về từng thành phần để xây dựng một LLM cơ bản bằng transformers:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Công cụ và nền tảng mô hình

Để chạy, tinh chỉnh, cung cấp dịch vụ hoặc thử nghiệm các mô hình, hãy xem [hướng dẫn về công cụ và nền tảng mô hình AI](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Bảo mật AI

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Ranh giới tin cậy của cổng LLM

Để tìm hiểu về bảo mật cổng, hãy xem:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Phương pháp luận bảo mật tác nhân AI

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Các khung đánh giá rủi ro AI

Hai khung hữu ích để bắt đầu đánh giá rủi ro của hệ thống AI là OWASP Machine Learning Security Top 10 và Secure AI Framework (SAIF) của Google. Đây là các khung bổ trợ cho nhau, chứ không phải danh sách đầy đủ các khung đánh giá rủi ro AI.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Tấn công đối kháng dựa trên khả năng diễn giải cơ chế

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Ranh giới tin cậy của trình duyệt nhúng

Để tìm hiểu về cầu nối trình duyệt của trợ lý trên máy tính để bàn, giả mạo địa chỉ tab và đọc tệp cục bộ trong ngữ cảnh worker, hãy xem [ranh giới tin cậy của trình duyệt nhúng trong trợ lý AI](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Bảo mật lời nhắc AI

LLM đã khiến việc sử dụng AI bùng nổ trong những năm gần đây, nhưng chúng không hoàn hảo và có thể bị đánh lừa bằng các lời nhắc đối kháng. Đây là một chủ đề rất quan trọng để hiểu cách sử dụng AI an toàn và cách tấn công nó:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE mô hình AI

Các nhà phát triển và công ty thường chạy những mô hình được tải xuống từ Internet; tuy nhiên, chỉ cần tải một mô hình cũng có thể đủ để thực thi mã tùy ý trên hệ thống. Đây là một chủ đề rất quan trọng để hiểu cách sử dụng AI an toàn và cách tấn công nó:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Để tìm hiểu về rủi ro khi tải mô hình Keras `.keras`/HDF5, các lớp Lambda và phân tích gadget sau khi khắc phục, hãy xem [giải tuần tự hóa mô hình Keras và tìm kiếm gadget](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Vượt qua KYC với sự hỗ trợ của AI

Video tạo sinh có thể được kết hợp với việc chèn camera ảo và thao túng API camera để vượt qua các quy trình KYC, xác minh độ tuổi và kiểm tra sự hiện diện sinh trắc học yếu:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Giao thức Model Context của AI

MCP (Model Context Protocol) là một giao thức mở để kết nối các ứng dụng AI với công cụ và nguồn dữ liệu. Vì máy chủ MCP có thể cung cấp dữ liệu và hành động, các hoạt động đánh giá phải bao gồm việc xem xét quyền hạn, sự đồng thuận, xác thực đầu vào công cụ và ranh giới tin cậy.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Để sử dụng ứng dụng khách MCP nhằm xem xét lưu lượng web đã chặn bắt, hãy xem [Burp MCP: xem xét lưu lượng với sự hỗ trợ của LLM](../pentesting-web/burp-mcp.md); việc kiểm thử chính máy chủ MCP vẫn thuộc chương bảo mật MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Giao thức AI Agent-to-Agent (A2A)

A2A cho phép các tác nhân khám phá lẫn nhau thông qua một thẻ tác nhân và gửi tác vụ cho nhau qua HTTP. Hãy kiểm thử thẻ tác nhân, quyền hạn của tác vụ, webhook thông báo đẩy và thẻ mở rộng:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Dịch vụ AI tự lưu trữ bị lộ

Nhận dạng dấu vân tay và kiểm thử các trình chạy mô hình, công cụ xây dựng tác nhân, giao diện người dùng demo ML, cụm điện toán và cơ sở dữ liệu vector bị lộ, không yêu cầu xác thực:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Fuzzing và phát hiện lỗ hổng bảo mật tự động với sự hỗ trợ của AI


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Rà soát mã nguồn và xác thực lỗ hổng bảo mật với sự hỗ trợ của AI

Để tìm hiểu về việc rà soát source/sink, luồng tác vụ của điểm đầu vào trên thiết bị di động, kiểm tra mẫu trong kernel và xác thực có yêu cầu bằng chứng:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Đảo ngược với sự hỗ trợ của AI

[Nâng mã một phần, phát hiện MBA bất biến, giải mã phụ thuộc môi trường và xác thực bộ trích xuất tự động](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Bot pentest web hộp đen AI

Các tác nhân sử dụng LLM có thể tự động hóa các quy trình pentest web hộp đen kéo dài khi được hỗ trợ bởi khả năng quan sát, điều phối, xử lý phiên đã xác thực và xác thực đối kháng:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [OWASP Top 10 về bảo mật học máy](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Khung AI an toàn (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Giới thiệu](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
