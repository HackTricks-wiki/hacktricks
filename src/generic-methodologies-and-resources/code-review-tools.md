# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>Công cụ rà soát mã nguồn / SAST

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>Hướng dẫn và danh sách công cụ

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>Những lỗi dễ mắc khi rà soát C/C++ thủ công

Khi rà soát **C/C++** thủ công, hãy tìm các API và mẫu lập trình có vẻ an toàn khi xét riêng lẻ nhưng có thể bị khai thác khi đầu ra của chúng được tái sử dụng về sau trong luồng điều khiển.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>Bộ đệm trả về không thể tái nhập của libc làm hỏng các kiểm tra bảo mật

Một số hàm trợ giúp mạng/chuỗi đời cũ trả về con trỏ đến **vùng lưu trữ nội bộ tĩnh**. Một ví dụ kinh điển là `inet_ntoa()`: lưu con trỏ được trả về rồi gọi hàm lần nữa thường sẽ khiến lần gọi thứ hai ghi đè lên cùng bộ đệm.

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

Loại mã này có thể âm thầm vô hiệu hóa **danh sách cho phép / kiểm tra bằng nhau** vì cả hai con trỏ có thể cùng trỏ đến chuỗi cuối cùng. Khi rà soát, hãy xem các API này là đáng ngờ bất cứ khi nào con trỏ được trả về được:

- lưu lại để so sánh sau
- tái sử dụng qua các nhánh
- dùng làm căn cứ cho các quyết định chính sách, chẳng hạn như ngăn chặn SSRF hoặc danh sách máy chủ cho phép

Ưu tiên các API ghi vào bộ đệm do bên gọi cung cấp (`inet_ntop`, `snprintf`, các thao tác sao chép tường minh với giới hạn cố định).

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>Đầu vào đã được xác thực nhưng sau đó được tái sử dụng trong `system()` / lệnh gọi shell

Một lỗi thường gặp khi rà soát là xác thực đầu vào bằng trình phân tích cú pháp rồi sau đó tái sử dụng **chuỗi thô ban đầu** trong lệnh shell:

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

Phân tích dữ liệu **không** làm cho chuỗi ban đầu trở nên an toàn. Nếu luồng thực thi đến `system()`, `popen()`, `execl("/bin/sh", ...)` hoặc các hàm trợ giúp tương tự dựa trên shell, các ký tự đặc biệt trong đầu vào ban đầu vẫn có thể dẫn đến **chèn lệnh / RCE**.

Khi rà soát, hãy kiểm tra trình tự sau:

1. Đầu vào được phân tích cú pháp hoặc chuẩn hóa thành một đối tượng có cấu trúc.
2. Một quyết định bảo mật được đưa ra dựa trên dạng đã phân tích.
3. Sau đó, chuỗi ban đầu được chuyển cho shell.

Các mẫu an toàn hơn:

- tránh hoàn toàn việc dùng shell
- dùng `execve()`/`posix_spawn()` với mảng argv cố định
- tạo đối số được thực thi từ dạng chuẩn đã xác thực thay vì từ đầu vào ban đầu

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>Nguồn registry/cấu hình do người dùng kiểm soát định hướng luồng điều khiển của kernel

Trong mã trình điều khiển Windows, **đường dẫn registry do người dùng chọn** hoặc nguồn cấu hình tương tự không nên trực tiếp chi phối luồng điều khiển có đặc quyền. Hãy rà soát các mẫu như:

- `WdfRequestRetrieveInputBuffer` hoặc dữ liệu đầu vào IOCTL cung cấp đường dẫn registry
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)` ghi trực tiếp vào các biến cục bộ hoặc trên ngăn xếp
- các giá trị được truy vấn dùng để chọn callback, chế độ hoạt động hoặc những nhánh khác nhạy cảm về bảo mật

Nếu kẻ tấn công kiểm soát đường dẫn khóa, chúng thường kiểm soát không chỉ dữ liệu mà còn cả **kiểu, kích thước và ngữ nghĩa có/không của giá trị**. Điều đó có thể biến quy trình "đọc cấu hình rồi chọn callback" thành **lỗi từ chối dịch vụ đáng tin cậy** và đôi khi là **cơ chế thực thi mã trong nhân**.

Các dấu hiệu đáng ngờ khi rà soát:

- chấp nhận đường dẫn registry tuyệt đối từ user mode
- không có danh sách cho phép các hive/khóa đáng tin cậy
- không xác thực nghiêm ngặt kiểu/độ dài trước khi sao chép vào số nguyên/cấu trúc
- các giá trị lấy từ registry được lưu toàn cục rồi dùng về sau làm con trỏ hàm, bộ chọn điều phối hoặc cờ năng lực

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>Các lỗi dễ mắc khi xử lý đường dẫn Windows cần kiểm tra

Khi rà soát user mode trên Windows, hãy kiểm tra cụ thể:<sup>[[1]](#references)[[2]](#references)</sup>

- các vấn đề **đường dẫn không đặt trong dấu ngoặc kép** tại các điểm gọi `CreateProcess*` và định nghĩa dịch vụ
- sự không khớp giữa ANSI và ký tự rộng khiến các ký tự Unicode bị biến đổi trong quá trình chuẩn hóa đường dẫn
- các vấn đề kiểu **WorstFit / Best-Fit** , trong đó API ANSI diễn giải lại Unicode thành dấu phân cách hoặc ký tự dùng để duyệt đường dẫn<sup>[[3]](#references)</sup>

Những vấn đề này đặc biệt đáng lưu ý khi đường dẫn được xác thực ở dạng ký tự rộng nhưng sau đó lại được API ANSI hoặc bộ dựng dòng lệnh sử dụng.

## <span class="translation-source-anchor" id="multi-language-tools"></span>Công cụ đa ngôn ngữ

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus - Tác nhân AI](https://www.naxusai.com/)

Có **gói miễn phí để rà soát PR**.

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>Quy trình SAST tác tử

**Rà soát mã có AI hỗ trợ** hiện đại hiệu quả hơn khi triển khai dưới dạng **quy trình nhiều giai đoạn** , thay vì dùng một lời nhắc duy nhất kiểu `scan this repo`. Một mô hình thực tiễn được các công cụ như **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** sử dụng là:<sup>[[4]](#references)[[5]](#references)</sup>

Các sáng kiến phòng thủ quy mô lớn như Project Glasswing cũng cho thấy việc sử dụng các mô hình tiên tiến để phát hiện lỗ hổng ngày càng phổ biến, nhưng kết quả từ mô hình vẫn cần được con người xác thực dựa trên bằng chứng trước khi khắc phục.<sup>[[7]](#references)</sup>

1. **Bắt đầu bằng mô hình hóa mối đe dọa**: lập danh mục các điểm vào, tài sản, ranh giới tin cậy, ranh giới API, luồng xác thực và phân quyền, ứng viên dữ liệu bị nhiễm bẩn và các thành phần có thể truy cập trước khi rà soát chuyên sâu. Nếu có thể, hãy bổ sung dữ liệu CMDB / CVE đã biết / biện pháp kiểm soát để mô hình ưu tiên các đường tấn công thực tế thay vì các dấu hiệu mã đáng ngờ riêng lẻ.
2. **Chia nghiên cứu theo góc độ**: thực hiện các lượt rà soát riêng cho kiểm soát truy cập, logic nghiệp vụ, mật mã, giải tuần tự hóa, IaC, xử lý hàng loạt/ETL hoặc các điểm tiếp nhận đặc thù theo ngôn ngữ, thay vì tin cậy một lượt rà soát chung chung.
3. **Áp dụng các cổng kiểm tra xác định**: chỉ nâng mức một phát hiện nếu phát hiện đó vượt qua các bước kiểm tra chính sách như tính đầy đủ của bằng chứng, bỏ phiếu đa số hoặc đánh giá độc lập lặp lại.
4. **Bổ sung xác minh đối kháng**: buộc thực hiện lượt kiểm tra thứ hai nhằm chứng minh việc vượt qua ranh giới tin cậy và khả năng khai thác: đầu vào do kẻ tấn công kiểm soát, khả năng đi từ nguồn đến điểm đích, thiếu xác thực quyền, vượt qua ranh giới đặc quyền và tác động thực tế.
5. **Báo cáo các chuỗi, không chỉ lỗi đơn lẻ**: loại bỏ các phát hiện liên quan bị trùng lặp, ánh xạ chúng sang **CWE/CVSS** và xuất **SARIF** để các nền tảng quét mã và quản lý lỗ hổng có thể tiếp nhận kết quả.

Cách này thường tạo ra ít ứng viên hơn nhưng **có tín hiệu đáng tin cậy hơn để phân loại** , đặc biệt hữu ích trong các kho mã lớn, nơi nút thắt là thời gian chuyên gia phân loại chứ không phải số lượng phát hiện thô.

Để xem phạm vi kiểm tra xác định theo từng tệp, luồng tác vụ cho các điểm vào trên thiết bị di động, kiểm tra mẫu trong kernel và xác thực có kiểm soát bằng bằng chứng, không phụ thuộc vào một công cụ cụ thể, hãy xem [Đánh giá mã nguồn và xác thực lỗ hổng có hỗ trợ AI](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review).

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>Ví dụ bắt đầu nhanh với `vvaharness`

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

Chi tiết vận hành hữu ích:

- `vvaharness scan --resume` bỏ qua các điểm kiểm tra đã hoàn tất sau khi bị gián đoạn.
- Đầu ra cho từng mục tiêu được ghi vào `<target>/security-scan/` dưới dạng báo cáo Markdown, `*.sarif` và `*_errors.jsonl`.
- Hãy xem kết quả là **ứng viên cần phân loại**, không phải lỗ hổng đã được xác nhận: loại quy trình này phù hợp nhất để ưu tiên việc đánh giá thủ công, chứ không thay thế việc đó.

### [**Semgrep**](https://github.com/returntocorp/semgrep)

Đây là một **công cụ mã nguồn mở**.

#### <span class="translation-source-anchor" id="supported-languages"></span>Ngôn ngữ được hỗ trợ

| Danh mục     | Ngôn ngữ                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| GA           | C# · Go · Java · JavaScript · JSX · JSON · PHP · Python · Ruby · Scala · Terraform · TypeScript · TSX |
| Bản beta         | Kotlin · Rust                                                                                         |
| Thử nghiệm | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>Bắt đầu nhanh

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

Bạn cũng có thể dùng [**Tiện ích mở rộng Semgrep cho VSCode**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep) để xem các phát hiện ngay trong VSCode.

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>Quy tắc taint có mục tiêu cho đường dẫn dành riêng cho dự án

Khi một lượt quét tổng quát bỏ sót nguồn hoặc đích đặc thù của ứng dụng, hãy viết quy tắc taint cục bộ và kiểm tra đường đi nghi vấn từ nguồn đến đích. Ví dụ: các tham số truy vấn Flask do kẻ tấn công kiểm soát, trong khi `os.system()` thực thi lệnh thông qua shell. Quy tắc sau tìm các luồng trực tiếp và trong cùng hàm từ `request.args.get()` đến đích đó.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

Lưu nội dung này thành `flask-shell.yml`:

```yaml
rules:
  - id: flask-query-to-system
    languages: [python]
    severity: WARNING
    message: Query parameter reaches a shell command.
    mode: taint
    pattern-sources:
      - pattern: request.args.get(...)
        exact: true
    pattern-sinks:
      - pattern: os.system(...)
```

Chạy `semgrep scan --config flask-shell.yml /path/to/repo`. Thay hai mẫu bằng API nhập liệu và thực thi thực tế của ứng dụng mục tiêu, sau đó kiểm tra từng kết quả để xác định khả năng truy cập và việc xác thực có thực sự diễn ra hay không. Semgrep Community Edition không theo dõi luồng dữ liệu xuyên tệp, vì vậy kết quả sạch không loại trừ khả năng luồng dữ liệu đi qua các lớp bọc trong một tệp khác; hãy xem xét riêng các trường hợp đó hoặc dùng công cụ phân tích xuyên tệp.<sup>[[17]](#references)[[20]](#references)</sup> Để biết hành vi của payload sau khi xác nhận một điểm tiếp nhận, hãy xem [chèn lệnh](../pentesting-web/command-injection.md).

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

Có thể cài đặt **phiên bản miễn phí**.

#### <span class="translation-source-anchor" id="quick-start-1"></span>Bắt đầu nhanh

```bash
# Run the platform in Docker
docker run -d --name sonarqube -e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true -p 9000:9000 sonarqube:latest
# Install cli tool
brew install sonar-scanner

# Go to localhost:9000 and login with admin:admin or admin:sonar
# Generate a local project and then a TOKEN for it

# Using the token and from the folder with the repo, scan it
cd path/to/repo
sonar-scanner \
  -Dsonar.projectKey=<project-name> \
  -Dsonar.sources=. \
  -Dsonar.host.url=http://localhost:9000 \
  -Dsonar.token=<sonar_project_token>
```

### CodeQL

CLI CodeQL có sẵn cho mục đích nghiên cứu và sử dụng mã nguồn mở; hãy xem lại các điều khoản CodeQL hiện hành của GitHub trước khi dùng cho việc phân tích riêng tư hoặc thương mại.

#### <span class="translation-source-anchor" id="install"></span>Cài đặt

```bash
# Download your release from https://github.com/github/codeql-action/releases
## Example
wget https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.14.3/codeql-bundle-osx64.tar.gz

# Move it to the destination folder
mkdir ~/codeql
mv codeql-bundle* ~/codeql

# Decompress it
cd ~/codeql
tar -xzvf codeql-bundle-*.tar.gz
rm codeql-bundle-*.tar.gz

# Add to path
echo 'export PATH="$PATH:/Users/username/codeql/codeql"' >> ~/.zshrc

# Check it's correctly installed
## Open a new terminal
codeql resolve qlpacks #Get paths to QL packs
```

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>Bắt đầu nhanh - Chuẩn bị cơ sở dữ liệu

> [!TIP]
> Việc đầu tiên bạn cần làm là **chuẩn bị cơ sở dữ liệu** (tạo cây mã nguồn) để các truy vấn sau đó được chạy trên cơ sở dữ liệu này.

- Bạn có thể để codeql tự động nhận diện ngôn ngữ của kho mã và tạo cơ sở dữ liệu.

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> Việc này có thể báo lỗi khi có nhiều ngôn ngữ được chỉ định hoặc tự động phát hiện. Hãy dùng một trong các tùy chọn sau.

- Bạn có thể thực hiện việc này bằng cách **chỉ định thủ công** **kho mã** và **ngôn ngữ** ([danh sách ngôn ngữ](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create)).

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- Nếu kho mã của bạn sử dụng **nhiều hơn một ngôn ngữ**, bạn cũng có thể tạo **một cơ sở dữ liệu cho mỗi ngôn ngữ** bằng cách chỉ định từng ngôn ngữ.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- Bạn cũng có thể để `codeql` **nhận diện tất cả ngôn ngữ** giúp bạn và tạo một cơ sở dữ liệu cho mỗi ngôn ngữ. Bạn cần cung cấp **GITHUB_TOKEN**.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>Bắt đầu nhanh - Phân tích mã

> [!TIP]
> Cuối cùng cũng đến lúc phân tích mã

Nếu bạn chọn nhiều ngôn ngữ, CodeQL sẽ tạo **một cơ sở dữ liệu cho mỗi ngôn ngữ** trong đường dẫn đã chỉ định.

```bash
# Default analysis
codeql database analyze <database> --format=<format> --output=</out/file/path>
# Example
codeql database analyze /tmp/codeql_db/javascript --format=sarif-latest --output=/tmp/graphql_results.sarif

# Specify QL pack to use in the analysis
codeql database analyze <database> \
    <qls pack> --sarif-category=<language> \
    --sarif-add-baseline-file-info --format=<format> \
    --output=/out/file/path>
# Example
codeql database analyze /tmp/codeql_db \
    javascript-security-extended --sarif-category=javascript \
    --sarif-add-baseline-file-info --format=sarif-latest \
    --output=/tmp/sec-extended.sarif
```

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>Bắt đầu nhanh - Dùng tập lệnh

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
export REPO_PATH=/path/to/repo
export OUTPUT_DIR_PATH="$REPO_PATH/codeql_results"
mkdir -p "$OUTPUT_DIR_PATH"
export FINAL_MSG="Results available in: "

echo "Creating DB"
codeql database create "$REPO_PATH/codeql_db" --db-cluster --source-root "$REPO_PATH"
for db_path in "$REPO_PATH"/codeql_db/*; do
    db=$(basename "$db_path")
    echo "Analyzing $db"
    codeql database analyze "$db_path" --format=sarif-latest --output="${OUTPUT_DIR_PATH}/$db.sarif"
    FINAL_MSG="$FINAL_MSG ${OUTPUT_DIR_PATH}/$db.sarif ,"
    echo ""
done

echo $FINAL_MSG
```

Bạn có thể trực quan hóa các phát hiện trong [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) hoặc bằng tiện ích mở rộng [**SARIF viewer**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer) cho VSCode.

Bạn cũng có thể dùng [**tiện ích mở rộng VSCode**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql) để xem các phát hiện ngay trong VSCode. Bạn vẫn cần tạo cơ sở dữ liệu theo cách thủ công, nhưng sau đó có thể chọn bất kỳ tệp nào và nhấp vào `Right Click` -> `CodeQL: Run Queries in Selected Files`

### [**Snyk**](https://snyk.io/product/snyk-code/)

Có **phiên bản miễn phí có thể cài đặt**. Với Snyk Code, hãy dùng `snyk code test`; `snyk test` quét các phần phụ thuộc thay thế.<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>Bắt đầu nhanh

```bash
# Install
sudo npm install -g snyk

# Authenticate (you can use a free account)
snyk auth

# Test for open source vulns & license issues
snyk test [--all-projects]

# Test for code vulnerabilities
## This will upload your code and you need to enable this option in: Settings > Snyk Code
snyk code test

# Test for vulns in images
snyk container test [image]

# Test for IaC vulns
snyk iac test
```

Bạn cũng có thể dùng [**Tiện ích mở rộng Snyk cho VSCode**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner) để xem các phát hiện ngay trong VSCode.

### <span class="translation-source-anchor" id="insider"></span>[Người trong nội bộ](https://github.com/insidersec/insider)

Đây là phần mềm **mã nguồn mở**, nhưng có vẻ **không còn được duy trì**.

#### <span class="translation-source-anchor" id="supported-languages-1"></span>Ngôn ngữ được hỗ trợ

Java (Maven và Android), Kotlin (Android), Swift (iOS), .NET Full Framework, C# và JavaScript (Node.js).

#### <span class="translation-source-anchor" id="quick-start-3"></span>Bắt đầu nhanh

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

Miễn phí cho **kho mã công khai**.

## NodeJS

- **`yarn`**

```bash
# Install
brew install yarn
# Run
cd /path/to/repo
yarn install
yarn audit # In lower versions
yarn npm audit # In 2+ versions

npm audit
```

- **`pnpm`**

```bash
# Install
npm install -g pnpm
# Run
cd /path/to/repo
pnpm install
pnpm audit
```

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan): Công cụ quét mã bảo mật tĩnh (SAST) dành cho ứng dụng Node.js, được hỗ trợ bởi [libsast](https://github.com/ajinabraham/libsast) và [semgrep](https://github.com/returntocorp/semgrep).

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js): Mục tiêu của Retire.js là giúp bạn phát hiện việc sử dụng các phiên bản thư viện JS có lỗ hổng đã biết.

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity): Đây là công cụ giúp xác định các cấu hình sai và kiểu lập trình phản mẫu về bảo mật trong ứng dụng dựa trên Electron.

## Python

- [**Bandit**](https://github.com/PyCQA/bandit): Bandit là công cụ được thiết kế để tìm các vấn đề bảo mật phổ biến trong mã Python. Để thực hiện việc này, Bandit xử lý từng tệp, tạo AST từ tệp đó rồi chạy các plugin phù hợp trên các nút AST. Sau khi quét xong tất cả các tệp, Bandit sẽ tạo báo cáo.

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety): Safety kiểm tra các phần phụ thuộc Python để tìm lỗ hổng bảo mật đã biết và đề xuất biện pháp khắc phục phù hợp cho những lỗ hổng được phát hiện. Có thể chạy Safety trên máy của nhà phát triển, trong quy trình CI/CD và trên hệ thống sản xuất.

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt): Không còn được duy trì.

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

Để xem xét mã không an toàn và chạy các kiểm tra Miri có thể tái lập, hãy xem [Kiến thức cơ bản về Rust](rust-basics.md#unsafe-code--memory-safety).

```bash
# Install
cargo install cargo-audit

# Run
cargo audit

#Update the Advisory Database
cargo audit fetch
```

## Java

```bash
# JD-Gui
https://github.com/java-decompiler/jd-gui

# Java compilation step-by-step
javac -source 1.8 -target 1.8 test.java
mkdir META-INF
echo "Main-Class: test" > META-INF/MANIFEST.MF
jar cmvf META-INF/MANIFEST.MF test.jar test.class
```

| Tác vụ            | Lệnh                                                   |
| --------------- | --------------------------------------------------------- |
| Chạy Jar     | java -jar \[tệp JAR]                                          |
| Giải nén Jar       | unzip -d \[thư mục đầu ra] \[jar]                       |
| Tạo Jar      | jar -cmf META-INF/MANIFEST.MF \[jar đầu ra] \*            |
| SHA256 dạng Base64   | Sử dụng lệnh bên dưới                                     |
| Xóa chữ ký  | rm META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| Xóa khỏi Jar | zip -d \[jar] \[tệp cần xóa]                           |
| Giải dịch ngược lớp | procyon -o . \[đường dẫn đến lớp]                             |
| Giải dịch ngược Jar   | procyon -jar \[jar] -o \[thư mục đầu ra]                |
| Biên dịch lớp   | javac \[đường dẫn đến tệp .java]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>Đi

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) và [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html).

### <span class="translation-source-anchor" id="wordpress-plugins"></span>Tiện ích WordPress

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>Phát hiện

1. Burp:
   - Thu thập dữ liệu và khám phá nội dung
   - Sơ đồ trang web > bộ lọc
   - Sơ đồ trang web > nhấp chuột phải vào tên miền > Công cụ tương tác > Tìm tập lệnh
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls):
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>Phân tích tĩnh

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [Công cụ định dạng JavaScript OlaJS](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- Ngoài ra, hãy xem một số công cụ được đề cập trong phần “Giải mã/giải nén” bên dưới.

#### Deobfuscate/Unpack

**Lưu ý**: Có thể không giải mã hoàn toàn được.<sup>[[6]](#references)</sup>

1. Tìm và sử dụng tệp .map:
   - Nếu tệp .map được công khai, bạn có thể dùng chúng để giải mã dễ dàng.
   - Thông thường, foo.js.map ánh xạ tới foo.js. Hãy tự tìm chúng.
   - Dùng [JS Miner](https://github.com/PortSwigger/js-miner) để tìm chúng.
   - Đảm bảo đã tiến hành quét chủ động.
   - Đọc '[Mẹo/Ghi chú](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)'
   - Nếu tìm thấy, hãy dùng [Maximize](https://www.npmjs.com/package/maximize) để giải mã.
   - Để tìm hiểu về cấu trúc chunk của webpack, chèn mã trong thời gian chạy, các thành phần bên trong React/Vue/Angular và quy trình làm việc với DevTools, hãy tham khảo ghi chú về kỹ thuật đảo ngược webpack và các gist nghiên cứu JavaScript liên quan.<sup>[[11]](#references)[[12]](#references)</sup>
2. Nếu không có tệp .map, hãy thử JSnice:
   - Tài liệu tham khảo: [http://jsnice.org/](http://jsnice.org/) & [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - Nếu dùng jsnice.org, hãy nhấp vào nút tùy chọn bên cạnh nút "Nicify JavaScript" và bỏ chọn "Infer types" để giảm bớt các chú thích làm rối mã.
     - Đảm bảo không để dòng trống nào trước tập lệnh, vì điều này có thể ảnh hưởng đến quá trình giải mã và dẫn đến kết quả không chính xác.
3. Để tìm thêm một số lựa chọn thay thế JSNice hiện đại hơn, bạn có thể xem các công cụ sau:

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > Wakaru, bộ công cụ dịch ngược, giải đóng gói và bỏ thu nhỏ Javascript, là công cụ dịch ngược Javascript dành cho frontend hiện đại. Công cụ này khôi phục mã nguồn ban đầu từ mã nguồn đã được đóng gói và chuyển đổi.
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > Giải làm rối mã obfuscator.io, bỏ thu nhỏ và giải đóng gói Javascript đã đóng gói
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > Bỏ thu nhỏ mã JavaScript bằng LLM. Mô hình đề xuất tên biến và hàm, trong khi Babel thực hiện các chuyển đổi cấu trúc để bảo toàn mã tương đương.
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > Dùng LLM để khôi phục tên biến JavaScript đã bị rút gọn

4. Dùng `console.log()`:
   - Tìm giá trị trả về ở cuối và đổi thành `console.log(<packerReturnVariable>);` để in JavaScript đã giải làm rối thay vì thực thi.
   - Sau đó, dán mã js đã sửa đổi (vẫn còn bị làm rối) vào [https://jsconsole.com/](https://jsconsole.com/) để xem js đã giải làm rối được ghi vào bảng điều khiển.
   - Cuối cùng, dán đầu ra đã giải làm rối vào [https://prettier.io/playground/](https://prettier.io/playground/) để định dạng cho dễ phân tích.
   - **Lưu ý**: Nếu bạn vẫn thấy js đã được đóng gói (nhưng khác trước), có thể mã đã bị đóng gói lặp. Hãy lặp lại quy trình.

#### <span class="translation-source-anchor" id="tools"></span>Công cụ

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- Hướng dẫn phân tích động: Phân tích động JavaScript DAST.<sup>[[8]](#references)</sup>
- Thông tin nền để đánh giá Angular: loạt bài đã lưu trữ “Angular dành cho Pentester”, phần 1 và 2.<sup>[[9]](#references)[[10]](#references)</sup>
- [CyberChef](https://cyberchef.org/) hữu ích để giải mã, giải nén và chuyển đổi dữ liệu bundle đã thu thập.<sup>[[13]](#references)</sup>
- [JSHint](https://jshint.com/) và kho mã nguồn của công cụ này cung cấp các bước kiểm tra chất lượng/tĩnh JavaScript gọn nhẹ.<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Blog Trail of Bits: Làm chủ C và C++ với chương mới trong Sổ tay kiểm thử của chúng tôi](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Sổ tay kiểm thử Trail of Bits: C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE: WorstFit - Khám phá các bộ biến đổi ẩn trong ANSI của Windows](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Harness tác tử phát hiện lỗ hổng Visa](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [Kiến trúc VVAH](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias – Giải làm rối / bỏ thu nhỏ mã ứng dụng web bị làm rối (GitHub Gist)](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Dự án Glasswing của Anthropic](https://www.anthropic.com/glasswing)
- [8] [YouTube: DAST - Phân tích động Javascript](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [Blog nVisium: Angular dành cho Pentester – Phần 1](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [Blog nVisium: Angular dành cho chuyên gia kiểm thử xâm nhập – Phần 2](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias – Đảo ngược kỹ thuật ứng dụng Webpack (GitHub Gist)](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias – các GitHub Gist khác liên quan đến JavaScript (tìm kiếm)](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [Công cụ định dạng JavaScript OlaJS](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint (kho lưu trữ GitHub)](https://github.com/jshint/jshint/)
- [17] [Semgrep: Tổng quan về phân tích luồng dữ liệu nhiễm bẩn](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask: Bắt đầu nhanh](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python: os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep: Thuật ngữ phân tích tĩnh và viết quy tắc](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [Snyk CLI: Kiểm thử mã](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI: Kiểm thử](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
