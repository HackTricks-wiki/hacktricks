# Thuật toán học có giám sát

{{#include ../banners/hacktricks-training.md}}

## Thông tin cơ bản

Học có giám sát sử dụng dữ liệu được gán nhãn để huấn luyện các mô hình có thể đưa ra dự đoán trên những đầu vào mới chưa từng thấy. Trong an ninh mạng, machine learning có giám sát được ứng dụng rộng rãi trong các tác vụ như phát hiện xâm nhập (phân loại lưu lượng mạng là *bình thường* hoặc *tấn công*), phát hiện malware (phân biệt phần mềm độc hại với phần mềm lành tính), phát hiện phishing (xác định các trang web hoặc email lừa đảo) và lọc spam, cùng nhiều tác vụ khác.<sup>[[1]](#references)</sup> Mỗi thuật toán có thế mạnh riêng và phù hợp với những dạng bài toán khác nhau (phân loại hoặc hồi quy). Dưới đây, chúng ta sẽ xem xét các thuật toán học có giám sát chính, giải thích cách chúng hoạt động và minh họa cách sử dụng chúng trên các bộ dữ liệu an ninh mạng thực tế. Chúng ta cũng sẽ thảo luận về cách kết hợp các mô hình (học ensemble) thường có thể cải thiện hiệu suất dự đoán.

## Thuật toán

-   **Hồi quy tuyến tính:** Thuật toán hồi quy cơ bản dùng để dự đoán kết quả dạng số bằng cách khớp một phương trình tuyến tính với dữ liệu.

-   **Hồi quy Logistic:** Thuật toán phân loại (dù tên gọi là hồi quy) sử dụng hàm logistic để mô hình hóa xác suất của một kết quả nhị phân.

-   **Cây quyết định:** Các mô hình có cấu trúc dạng cây, phân chia dữ liệu theo đặc trưng để đưa ra dự đoán; thường được sử dụng vì dễ diễn giải.

-   **Random Forest:** Ensemble gồm các cây quyết định (thông qua bagging), giúp tăng độ chính xác và giảm overfitting.

-   **Support Vector Machine (SVM):** Bộ phân loại tối đa lề, tìm siêu phẳng phân tách tối ưu; có thể sử dụng kernel cho dữ liệu phi tuyến.

-   **Naive Bayes:** Bộ phân loại xác suất dựa trên định lý Bayes với giả định các đặc trưng độc lập, nổi tiếng với ứng dụng lọc spam.

-   **k-Nearest Neighbors (k-NN):** Bộ phân loại "dựa trên từng mẫu" đơn giản, gán nhãn cho một mẫu dựa trên lớp chiếm đa số trong các láng giềng gần nhất.

-   **Gradient Boosting Machines:** Các mô hình ensemble (ví dụ: XGBoost, LightGBM), xây dựng bộ dự đoán mạnh bằng cách lần lượt bổ sung các mô hình học yếu hơn (thường là cây quyết định).

Mỗi phần bên dưới mô tả thuật toán chi tiết hơn và cung cấp một **ví dụ mã Python** sử dụng các thư viện như `pandas` và `scikit-learn` (và `PyTorch` cho ví dụ mạng neural). Các ví dụ sử dụng những bộ dữ liệu an ninh mạng công khai (chẳng hạn như NSL-KDD để phát hiện xâm nhập và bộ dữ liệu Phishing Websites) và tuân theo cấu trúc nhất quán:

1.  **Tải bộ dữ liệu** (tải xuống qua URL nếu có).

2.  **Tiền xử lý dữ liệu** (ví dụ: mã hóa các đặc trưng phân loại, scale giá trị, chia thành các tập train/test).

3.  **Huấn luyện mô hình** trên dữ liệu huấn luyện.

4.  **Đánh giá** trên tập kiểm tra bằng các chỉ số: accuracy, precision, recall, F1-score và ROC AUC cho bài toán phân loại (và mean squared error cho bài toán hồi quy).

Hãy cùng tìm hiểu từng thuật toán:

### Hồi quy tuyến tính

Hồi quy tuyến tính là thuật toán **hồi quy** dùng để dự đoán các giá trị số liên tục. Thuật toán giả định có mối quan hệ tuyến tính giữa các đặc trưng đầu vào (biến độc lập) và đầu ra (biến phụ thuộc). Mô hình cố gắng khớp một đường thẳng (hoặc siêu phẳng trong không gian nhiều chiều) mô tả tốt nhất mối quan hệ giữa các đặc trưng và biến mục tiêu. Việc này thường được thực hiện bằng cách tối thiểu hóa tổng bình phương sai số giữa các giá trị dự đoán và giá trị thực tế (phương pháp Ordinary Least Squares).<sup>[[2]](#references)</sup>

Cách đơn giản nhất để biểu diễn hồi quy tuyến tính là dùng một đường thẳng:

```plaintext
y = mx + b
```

Trong đó:

- `y` là giá trị dự đoán (đầu ra)
- `m` là độ dốc của đường thẳng (hệ số)
- `x` là đặc trưng đầu vào
- `b` là tung độ gốc

Mục tiêu của hồi quy tuyến tính là tìm đường thẳng phù hợp nhất, sao cho chênh lệch giữa các giá trị dự đoán và giá trị thực tế trong tập dữ liệu là nhỏ nhất. Tất nhiên, trường hợp này rất đơn giản: đó sẽ là một đường thẳng phân tách 2 nhóm. Nhưng khi thêm nhiều chiều hơn, đường thẳng sẽ trở nên phức tạp hơn:

```plaintext
y = w1*x1 + w2*x2 + ... + wn*xn + b
```

> [!TIP]
> *Trường hợp sử dụng trong an ninh mạng:* Bản thân hồi quy tuyến tính ít phổ biến hơn trong các tác vụ bảo mật cốt lõi (thường là phân loại), nhưng có thể dùng để dự đoán các kết quả dạng số. Ví dụ, có thể dùng hồi quy tuyến tính để **dự đoán lưu lượng mạng** hoặc **ước tính số lượng cuộc tấn công trong một khoảng thời gian** dựa trên dữ liệu lịch sử. Thuật toán này cũng có thể dự đoán điểm rủi ro hoặc thời gian dự kiến cho đến khi phát hiện một cuộc tấn công, dựa trên một số chỉ số hệ thống. Trong thực tế, các thuật toán phân loại (như hồi quy logistic hoặc cây) thường được dùng nhiều hơn để phát hiện xâm nhập hoặc malware, nhưng hồi quy tuyến tính là nền tảng và hữu ích cho các phân tích hướng đến hồi quy.

#### **Đặc điểm chính của Hồi quy tuyến tính:**

-   **Loại bài toán:** Hồi quy (dự đoán các giá trị liên tục). Không phù hợp để phân loại trực tiếp, trừ khi áp dụng một ngưỡng cho đầu ra.

-   **Khả năng diễn giải:** Cao -- các hệ số dễ diễn giải, cho thấy tác động tuyến tính của từng đặc trưng.

-   **Ưu điểm:** Đơn giản và nhanh; là mô hình cơ sở tốt cho các tác vụ hồi quy; hoạt động hiệu quả khi mối quan hệ thực tế gần như tuyến tính.

-   **Hạn chế:** Không thể nắm bắt các mối quan hệ phức tạp hoặc phi tuyến (nếu không thiết kế đặc trưng thủ công); dễ bị underfitting nếu các mối quan hệ là phi tuyến; nhạy cảm với các giá trị ngoại lai, có thể làm sai lệch kết quả.

-   **Tìm đường phù hợp nhất:** Để tìm đường phù hợp nhất phân tách các danh mục có thể có, ta dùng một phương pháp gọi là **Bình phương tối thiểu thông thường (OLS)**. Phương pháp này giảm thiểu tổng bình phương chênh lệch giữa các giá trị quan sát được và các giá trị do mô hình tuyến tính dự đoán.

<details>
<summary>Ví dụ -- Dự đoán thời lượng kết nối (Hồi quy) trong tập dữ liệu xâm nhập
</summary>
Dưới đây, chúng ta minh họa hồi quy tuyến tính bằng tập dữ liệu an ninh mạng NSL-KDD. Ta sẽ xem đây là một bài toán hồi quy bằng cách dự đoán `duration` của các kết nối mạng dựa trên những đặc trưng khác. (Trên thực tế, `duration` là một đặc trưng của NSL-KDD; ở đây ta dùng nó chỉ để minh họa hồi quy.) Ta tải tập dữ liệu, tiền xử lý dữ liệu (mã hóa các đặc trưng phân loại), huấn luyện mô hình hồi quy tuyến tính và đánh giá Sai số bình phương trung bình (MSE) cùng điểm R² trên tập kiểm tra.


```python
import pandas as pd
from sklearn.preprocessing import LabelEncoder
from sklearn.linear_model import LinearRegression
from sklearn.metrics import mean_squared_error, r2_score

# ── 1. Column names taken from the NSL‑KDD documentation ──────────────
col_names = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root",
    "num_file_creations","num_shells","num_access_files","num_outbound_cmds",
    "is_host_login","is_guest_login","count","srv_count","serror_rate",
    "srv_serror_rate","rerror_rate","srv_rerror_rate","same_srv_rate",
    "diff_srv_rate","srv_diff_host_rate","dst_host_count",
    "dst_host_srv_count","dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
    "dst_host_serror_rate","dst_host_srv_serror_rate","dst_host_rerror_rate",
    "dst_host_srv_rerror_rate","class","difficulty_level"
]

# ── 2. Load data *without* header row ─────────────────────────────────
train_url = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv"
test_url  = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Test.csv"

df_train = pd.read_csv(train_url, header=None, names=col_names)
df_test  = pd.read_csv(test_url,  header=None, names=col_names)

# ── 3. Encode the 3 nominal features ─────────────────────────────────
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder()
    le.fit(pd.concat([df_train[col], df_test[col]], axis=0))
    df_train[col] = le.transform(df_train[col])
    df_test[col]  = le.transform(df_test[col])

# ── 4. Prepare features / target ─────────────────────────────────────
X_train = df_train.drop(columns=['class', 'difficulty_level', 'duration'])
y_train = df_train['duration']

X_test  = df_test.drop(columns=['class', 'difficulty_level', 'duration'])
y_test  = df_test['duration']

# ── 5. Train & evaluate simple Linear Regression ─────────────────────
model = LinearRegression().fit(X_train, y_train)
y_pred = model.predict(X_test)

print(f"Test MSE: {mean_squared_error(y_test, y_pred):.2f}")
print(f"Test R² : {r2_score(y_test, y_pred):.3f}")

"""
Test MSE: 3021333.56
Test R² : -0.526
"""
```

Trong ví dụ này, mô hình hồi quy tuyến tính cố gắng dự đoán `duration` của kết nối từ các đặc trưng mạng khác. Chúng ta đo hiệu suất bằng Sai số bình phương trung bình (MSE) và R². R² gần 1.0 cho biết mô hình giải thích được phần lớn phương sai của `duration`, trong khi R² thấp hoặc âm cho thấy mô hình khớp kém. (Đừng ngạc nhiên nếu R² thấp ở đây -- việc dự đoán `duration` từ các đặc trưng đã cho có thể khó, và hồi quy tuyến tính có thể không nắm bắt được các mẫu nếu chúng phức tạp.)
</details>

### Hồi quy Logistic

Hồi quy logistic là một thuật toán **phân loại** mô hình hóa xác suất một mẫu thuộc về một lớp cụ thể (thường là lớp "dương"). Dù có tên như vậy, hồi quy *logistic* được dùng cho các kết quả rời rạc (khác với hồi quy tuyến tính, vốn dùng cho các kết quả liên tục). Thuật toán này đặc biệt được dùng cho **phân loại nhị phân** (hai lớp, ví dụ: độc hại so với lành tính), nhưng cũng có thể mở rộng cho các bài toán đa lớp (bằng cách dùng softmax hoặc phương pháp one-vs-rest).<sup>[[3]](#references)</sup>

Hồi quy logistic dùng hàm logistic (còn gọi là hàm sigmoid) để ánh xạ các giá trị dự đoán thành xác suất. Lưu ý rằng hàm sigmoid có các giá trị nằm trong khoảng từ 0 đến 1 và tăng theo đường cong hình chữ S, phù hợp với yêu cầu của bài toán phân loại; điều này hữu ích cho các tác vụ phân loại nhị phân. Do đó, mỗi đặc trưng của từng đầu vào được nhân với trọng số tương ứng, rồi kết quả được đưa qua hàm sigmoid để tạo ra xác suất:

```plaintext
p(y=1|x) = 1 / (1 + e^(-z))
```

Where:

- `p(y=1|x)` là xác suất đầu ra `y` bằng 1 khi đầu vào là `x`
- `e` là cơ số của logarithm tự nhiên
- `z` là tổ hợp tuyến tính của các đặc trưng đầu vào, thường được biểu diễn là `z = w1*x1 + w2*x2 + ... + wn*xn + b`. Lưu ý rằng trong dạng đơn giản nhất, nó là một đường thẳng, nhưng trong các trường hợp phức tạp hơn, nó trở thành một siêu phẳng với nhiều chiều (mỗi chiều ứng với một đặc trưng).

> [!TIP]
> *Các trường hợp sử dụng trong an ninh mạng:* Vì nhiều vấn đề bảo mật về cơ bản là các quyết định có/không, logistic regression được sử dụng rộng rãi. Ví dụ, một hệ thống phát hiện xâm nhập có thể dùng logistic regression để xác định một kết nối mạng có phải là một cuộc tấn công hay không, dựa trên các đặc trưng của kết nối đó. Trong phát hiện phishing, logistic regression có thể kết hợp các đặc trưng của một website (độ dài URL, có ký hiệu "@" hay không, v.v.) để tính xác suất website đó là phishing. Phương pháp này từng được dùng trong các bộ lọc spam thế hệ đầu và vẫn là một baseline mạnh cho nhiều tác vụ phân loại.

#### Logistic Regression cho phân loại không nhị phân

Logistic regression được thiết kế cho phân loại nhị phân, nhưng có thể mở rộng để xử lý các bài toán đa lớp bằng những kỹ thuật như **one-vs-rest** (OvR) hoặc **softmax regression**. Trong OvR, một mô hình logistic regression riêng được huấn luyện cho mỗi lớp, xem lớp đó là lớp dương và tất cả các lớp còn lại là lớp âm. Lớp có xác suất dự đoán cao nhất sẽ được chọn làm dự đoán cuối cùng. Softmax regression khái quát logistic regression cho nhiều lớp bằng cách áp dụng hàm softmax lên lớp đầu ra, tạo ra phân phối xác suất trên tất cả các lớp.

#### **Các đặc điểm chính của Logistic Regression:**

-   **Loại bài toán:** Phân loại (thường là nhị phân). Mô hình dự đoán xác suất của lớp dương.

-   **Khả năng diễn giải:** Cao -- giống như linear regression, các hệ số đặc trưng có thể cho biết mỗi đặc trưng ảnh hưởng thế nào đến log-odds của kết quả. Tính minh bạch này thường hữu ích trong bảo mật để hiểu những yếu tố nào góp phần tạo ra cảnh báo.

-   **Ưu điểm:** Đơn giản và nhanh huấn luyện; hoạt động tốt khi mối quan hệ giữa các đặc trưng và log-odds của kết quả là tuyến tính. Mô hình đưa ra xác suất, cho phép chấm điểm rủi ro. Với regularization phù hợp, mô hình tổng quát hóa tốt và xử lý đa cộng tuyến tốt hơn linear regression thông thường.

-   **Hạn chế:** Giả định có ranh giới quyết định tuyến tính trong không gian đặc trưng (không hiệu quả nếu ranh giới thực tế phức tạp hoặc phi tuyến). Mô hình có thể hoạt động kém với các bài toán mà tương tác hoặc tác động phi tuyến đóng vai trò quan trọng, trừ khi bạn thêm thủ công các đặc trưng đa thức hoặc tương tác. Ngoài ra, logistic regression kém hiệu quả hơn nếu các lớp không dễ phân tách bằng một tổ hợp tuyến tính của các đặc trưng.


<details>
<summary>Ví dụ -- Phát hiện website phishing bằng Logistic Regression:</summary>

Chúng ta sẽ dùng **Phishing Websites Dataset** (từ kho lưu trữ UCI), chứa các đặc trưng được trích xuất từ website (chẳng hạn URL có địa chỉ IP hay không, tuổi của domain, có các yếu tố đáng ngờ trong HTML hay không, v.v.) cùng nhãn cho biết website là phishing hay hợp pháp.<sup>[[4]](#references)</sup> Chúng ta huấn luyện mô hình logistic regression để phân loại website, sau đó đánh giá accuracy, precision, recall, F1-score và ROC AUC trên tập kiểm thử.

```python
import pandas as pd
from sklearn.datasets import fetch_openml
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

# 1. Load dataset
data = fetch_openml(data_id=4534, as_frame=True)  # PhishingWebsites
df   = data.frame
print(df.head()) 

# 2. Target mapping ─ legitimate (1) → 0, everything else → 1
df['Result'] = df['Result'].astype(int)
y = (df['Result'] != 1).astype(int)

# 3. Features
X = df.drop(columns=['Result'])

# 4. Train/test split with stratify
## Stratify ensures balanced classes in train/test sets
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.20, random_state=42, stratify=y)

# 5. Scale
scaler = StandardScaler()
X_train = scaler.fit_transform(X_train)
X_test  = scaler.transform(X_test)

# 6. Logistic Regression
## L‑BFGS is a modern, memory‑efficient “quasi‑Newton” algorithm that works well for medium/large datasets and supports multiclass natively.
## Upper bound on how many optimization steps the solver may take before it gives up.	Not all steps are guaranteed to be taken, but would be the maximum before a "failed to converge" error.
clf = LogisticRegression(max_iter=1000, solver='lbfgs', random_state=42)
clf.fit(X_train, y_train)

# 7. Evaluation
y_pred = clf.predict(X_test)
y_prob = clf.predict_proba(X_test)[:, 1]

print(f"Accuracy : {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall   : {recall_score(y_test, y_pred):.3f}")
print(f"F1-score : {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC  : {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy : 0.928
Precision: 0.934
Recall   : 0.901
F1-score : 0.917
ROC AUC  : 0.979
"""
```

Trong ví dụ phát hiện phishing này, hồi quy logistic tạo ra xác suất mỗi website là phishing. Đánh giá accuracy, precision, recall và F1 giúp chúng ta hiểu được hiệu suất của mô hình. Chẳng hạn, recall cao nghĩa là mô hình phát hiện được phần lớn các trang phishing (điều quan trọng đối với bảo mật nhằm giảm thiểu các cuộc tấn công bị bỏ sót), còn precision cao nghĩa là mô hình có ít cảnh báo giả (điều quan trọng để tránh khiến chuyên viên phân tích mệt mỏi vì cảnh báo). ROC AUC (diện tích dưới đường cong ROC) là thước đo hiệu suất không phụ thuộc vào ngưỡng (1.0 là lý tưởng, 0.5 không tốt hơn đoán ngẫu nhiên). Hồi quy logistic thường hoạt động tốt với các tác vụ như vậy, nhưng nếu ranh giới quyết định giữa các trang phishing và trang hợp pháp phức tạp, có thể cần đến các mô hình phi tuyến mạnh hơn.

</details>

### Cây quyết định

Cây quyết định là một **thuật toán học có giám sát** linh hoạt, có thể dùng cho cả tác vụ phân loại và hồi quy. Thuật toán này học một mô hình phân cấp dạng cây dựa trên các đặc trưng của dữ liệu. Mỗi nút bên trong cây biểu thị một phép kiểm tra trên một đặc trưng cụ thể, mỗi nhánh biểu thị một kết quả của phép kiểm tra đó và mỗi nút lá biểu thị một lớp được dự đoán (đối với phân loại) hoặc một giá trị (đối với hồi quy).<sup>[[5]](#references)</sup>

Để xây dựng cây, các thuật toán như CART (Classification and Regression Tree) dùng những thước đo như **độ hỗn tạp Gini** hoặc **độ lợi thông tin (entropy)** để chọn đặc trưng và ngưỡng chia dữ liệu tốt nhất ở mỗi bước. Mục tiêu của mỗi lần chia là phân vùng dữ liệu sao cho tăng độ đồng nhất của biến mục tiêu trong các tập con thu được (đối với phân loại, mỗi nút hướng đến độ thuần cao nhất có thể, chủ yếu chỉ chứa một lớp).

Cây quyết định **có khả năng diễn giải cao** -- ta có thể lần theo đường đi từ gốc đến lá để hiểu logic đằng sau một dự đoán (ví dụ: *"IF `service = telnet` AND `src_bytes > 1000` AND `failed_logins > 3` THEN phân loại là cuộc tấn công"*). Điều này hữu ích trong an ninh mạng để giải thích lý do một cảnh báo được đưa ra. Cây có thể xử lý tự nhiên cả dữ liệu số và dữ liệu phân loại, đồng thời cần rất ít bước tiền xử lý (ví dụ: không cần co giãn đặc trưng).

Tuy nhiên, một cây quyết định đơn lẻ có thể dễ dàng overfit dữ liệu huấn luyện, đặc biệt nếu cây phát triển sâu (có nhiều lần chia). Các kỹ thuật như cắt tỉa (giới hạn độ sâu của cây hoặc yêu cầu số lượng mẫu tối thiểu trong mỗi nút lá) thường được dùng để ngăn overfit.

Có 3 thành phần chính của cây quyết định:
- **Nút gốc**: Nút trên cùng của cây, biểu thị toàn bộ tập dữ liệu.
- **Nút bên trong**: Các nút biểu thị đặc trưng và quyết định dựa trên những đặc trưng đó.
- **Nút lá**: Các nút biểu thị kết quả hoặc dự đoán cuối cùng.

Cây có thể trông như sau:

```plaintext
          [Root Node]
              /   \
         [Node A]  [Node B]
          /   \      /   \
     [Leaf 1] [Leaf 2] [Leaf 3] [Leaf 4]
```

> [!TIP]
> *Trường hợp sử dụng trong an ninh mạng:* Cây quyết định đã được sử dụng trong các hệ thống phát hiện xâm nhập để suy ra **quy tắc** nhận diện các cuộc tấn công. Ví dụ, các IDS đời đầu dựa trên ID3/C4.5 tạo ra các quy tắc dễ đọc để phân biệt lưu lượng bình thường và lưu lượng độc hại. Chúng cũng được dùng trong phân tích malware để xác định một tệp có độc hại hay không dựa trên các thuộc tính của nó (kích thước tệp, entropy của section, các lệnh gọi API, v.v.). Tính rõ ràng của cây quyết định khiến chúng hữu ích khi cần tính minh bạch -- nhà phân tích có thể kiểm tra cây để xác thực logic phát hiện.

#### **Đặc điểm chính của Cây quyết định:**

-   **Loại bài toán:** Cả phân loại và hồi quy. Thường được dùng để phân loại các cuộc tấn công và lưu lượng bình thường, v.v.

-   **Khả năng diễn giải:** Rất cao -- các quyết định của mô hình có thể được trực quan hóa và hiểu như một tập hợp các quy tắc if-then. Đây là một lợi thế lớn trong lĩnh vực bảo mật, giúp tạo sự tin cậy và xác minh hành vi của mô hình.

-   **Ưu điểm:** Có thể nắm bắt các mối quan hệ phi tuyến tính và tương tác giữa các đặc trưng (mỗi lần phân tách có thể được xem là một tương tác). Không cần chuẩn hóa đặc trưng hoặc mã hóa one-hot cho các biến phân loại -- cây xử lý chúng trực tiếp. Suy luận nhanh (dự đoán chỉ cần đi theo một đường trong cây).

-   **Hạn chế:** Dễ bị quá khớp nếu không được kiểm soát (cây sâu có thể ghi nhớ tập huấn luyện). Chúng có thể không ổn định -- những thay đổi nhỏ trong dữ liệu có thể dẫn đến cấu trúc cây khác. Khi dùng làm mô hình đơn lẻ, độ chính xác có thể không bằng các phương pháp tiên tiến hơn (các mô hình ensemble như Random Forest thường cho hiệu quả tốt hơn nhờ giảm phương sai).

-   **Tìm điểm phân tách tốt nhất:**
  - **Gini Impurity**: Đo độ hỗn tạp của một nút. Gini impurity thấp hơn cho thấy điểm phân tách tốt hơn. Công thức là:
  
  ```plaintext
  Gini = 1 - Σ(p_i^2)
  ```

  Trong đó `p_i` là tỷ lệ các mẫu thuộc lớp `i`.
  
  - **Entropy**: Đo mức độ không chắc chắn trong tập dữ liệu. Entropy thấp hơn cho biết phép phân chia tốt hơn. Công thức là:

  ```plaintext
  Entropy = -Σ(p_i * log2(p_i))
  ```

  Trong đó `p_i` là tỷ lệ các mẫu thuộc lớp `i`.
  
  - **Information Gain**: Mức giảm entropy hoặc độ hỗn tạp Gini sau khi phân tách. Information Gain càng cao thì phép phân tách càng tốt. Được tính như sau:

  ```plaintext
  Information Gain = Entropy(parent) - (Weighted Average of Entropy(children))
  ```

Ngoài ra, cây sẽ ngừng phát triển khi:
- Tất cả các mẫu trong một nút đều thuộc cùng một lớp. Điều này có thể dẫn đến overfitting.
- Đạt đến độ sâu tối đa (được hardcode) của cây. Đây là cách để ngăn overfitting.
- Số lượng mẫu trong một nút thấp hơn một ngưỡng nhất định. Đây cũng là cách để ngăn overfitting.
- Information gain từ các lần phân nhánh tiếp theo thấp hơn một ngưỡng nhất định. Đây cũng là cách để ngăn overfitting.

<details>
<summary>Ví dụ -- Cây quyết định dùng để phát hiện xâm nhập:</summary>
Chúng ta sẽ huấn luyện một cây quyết định trên bộ dữ liệu NSL-KDD để phân loại các kết nối mạng là *normal* hoặc *attack*. NSL-KDD là phiên bản cải tiến của bộ dữ liệu KDD Cup 1999 kinh điển, với các đặc trưng như loại giao thức, dịch vụ, thời lượng, số lần đăng nhập thất bại, v.v. và một nhãn cho biết loại tấn công hoặc "normal". Chúng ta sẽ ánh xạ tất cả các loại tấn công thành lớp "anomaly" (phân loại nhị phân: normal so với anomaly). Sau khi huấn luyện, chúng ta sẽ đánh giá hiệu suất của cây trên tập kiểm tra.


```python
import pandas as pd
from sklearn.tree import DecisionTreeClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

# 1️⃣  NSL‑KDD column names (41 features + class + difficulty)
col_names = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in","num_compromised",
    "root_shell","su_attempted","num_root","num_file_creations","num_shells",
    "num_access_files","num_outbound_cmds","is_host_login","is_guest_login","count",
    "srv_count","serror_rate","srv_serror_rate","rerror_rate","srv_rerror_rate",
    "same_srv_rate","diff_srv_rate","srv_diff_host_rate","dst_host_count",
    "dst_host_srv_count","dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate","dst_host_serror_rate",
    "dst_host_srv_serror_rate","dst_host_rerror_rate","dst_host_srv_rerror_rate",
    "class","difficulty_level"
]

# 2️⃣  Load data ➜ *headerless* CSV
train_url = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv"
test_url  = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Test.csv"

df_train = pd.read_csv(train_url, header=None, names=col_names)
df_test  = pd.read_csv(test_url,  header=None, names=col_names)

# 3️⃣  Encode the 3 nominal features
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder().fit(pd.concat([df_train[col], df_test[col]]))
    df_train[col] = le.transform(df_train[col])
    df_test[col]  = le.transform(df_test[col])

# 4️⃣  Prepare X / y   (binary: 0 = normal, 1 = attack)
X_train = df_train.drop(columns=['class', 'difficulty_level'])
y_train = (df_train['class'].str.lower() != 'normal').astype(int)

X_test  = df_test.drop(columns=['class', 'difficulty_level'])
y_test  = (df_test['class'].str.lower() != 'normal').astype(int)

# 5️⃣  Train Decision‑Tree
clf = DecisionTreeClassifier(max_depth=10, random_state=42)
clf.fit(X_train, y_train)

# 6️⃣  Evaluate
y_pred = clf.predict(X_test)
y_prob = clf.predict_proba(X_test)[:, 1]

print(f"Accuracy : {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall   : {recall_score(y_test, y_pred):.3f}")
print(f"F1‑score : {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC  : {roc_auc_score(y_test, y_prob):.3f}")


"""
Accuracy : 0.772
Precision: 0.967
Recall   : 0.621
F1‑score : 0.756
ROC AUC  : 0.758
"""
```

Trong ví dụ về decision tree này, chúng ta giới hạn độ sâu của cây ở mức 10 để tránh overfitting quá mức (tham số `max_depth=10`). Các chỉ số cho biết cây phân biệt lưu lượng bình thường với lưu lượng tấn công tốt đến mức nào. Recall cao nghĩa là phát hiện được hầu hết các cuộc tấn công (điều quan trọng đối với IDS), còn precision cao nghĩa là có ít cảnh báo sai. Decision tree thường đạt độ chính xác khá tốt trên dữ liệu có cấu trúc, nhưng một cây đơn lẻ có thể chưa đạt hiệu suất tối ưu. Tuy nhiên, *khả năng diễn giải* của mô hình là một điểm cộng lớn -- chúng ta có thể kiểm tra các nhánh của cây để xem những đặc trưng nào (ví dụ: `service`, `src_bytes`, v.v.) có ảnh hưởng lớn nhất đến việc đánh dấu một kết nối là độc hại.

</details>

### Random Forests

Random Forest là một phương pháp **học tập hợp** dựa trên decision tree để cải thiện hiệu suất. Random forest huấn luyện nhiều decision tree (do đó có tên "forest") rồi kết hợp kết quả của chúng để đưa ra dự đoán cuối cùng (với bài toán phân loại, thường là bỏ phiếu đa số). Hai ý tưởng chính trong random forest là **bagging** (bootstrap aggregating) và **tính ngẫu nhiên của đặc trưng**:

-   **Bagging:** Mỗi cây được huấn luyện trên một mẫu bootstrap ngẫu nhiên của dữ liệu huấn luyện (lấy mẫu có hoàn lại). Điều này tạo ra sự đa dạng giữa các cây.

-   **Tính ngẫu nhiên của đặc trưng:** Tại mỗi nhánh trong cây, một tập con đặc trưng ngẫu nhiên được xem xét để phân nhánh (thay vì toàn bộ đặc trưng). Điều này giúp các cây ít tương quan với nhau hơn.

Bằng cách lấy trung bình kết quả của nhiều cây, random forest giảm phương sai mà một decision tree đơn lẻ có thể gặp phải. Nói đơn giản, từng cây có thể bị overfit hoặc cho kết quả nhiễu, nhưng việc nhiều cây đa dạng cùng bỏ phiếu sẽ làm giảm các lỗi đó. Kết quả thường là mô hình có **độ chính xác cao hơn** và khả năng tổng quát hóa tốt hơn decision tree đơn lẻ. Ngoài ra, random forest có thể ước tính mức độ quan trọng của đặc trưng (bằng cách xem trung bình mỗi lần phân nhánh theo đặc trưng làm giảm độ hỗn tạp bao nhiêu).

Random forest đã trở thành một **công cụ chủ lực trong an ninh mạng** cho các tác vụ như phát hiện xâm nhập, phân loại malware và phát hiện spam. Chúng thường hoạt động tốt ngay khi dùng, không cần tinh chỉnh nhiều và có thể xử lý tập đặc trưng lớn. Ví dụ, trong phát hiện xâm nhập, random forest có thể vượt trội hơn một decision tree riêng lẻ bằng cách phát hiện nhiều mẫu tấn công tinh vi hơn với ít false positive hơn. Nghiên cứu cho thấy random forest đạt kết quả tốt so với các thuật toán khác khi phân loại các cuộc tấn công trong những bộ dữ liệu như NSL-KDD và UNSW-NB15.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

#### **Đặc điểm chính của Random Forests:**

-   **Loại bài toán:** Chủ yếu dùng cho phân loại (cũng được dùng cho hồi quy). Rất phù hợp với dữ liệu có cấu trúc nhiều chiều thường gặp trong nhật ký bảo mật.

-   **Khả năng diễn giải:** Thấp hơn decision tree đơn lẻ -- bạn không thể dễ dàng trực quan hóa hoặc giải thích hàng trăm cây cùng lúc. Tuy nhiên, điểm số mức độ quan trọng của đặc trưng giúp nhận biết phần nào những thuộc tính có ảnh hưởng lớn nhất.

-   **Ưu điểm:** Nhìn chung có độ chính xác cao hơn các mô hình cây đơn lẻ nhờ hiệu ứng tập hợp. Có khả năng chống overfitting tốt -- ngay cả khi từng cây bị overfit, mô hình tập hợp vẫn tổng quát hóa tốt hơn. Xử lý được cả đặc trưng dạng số lẫn dạng phân loại và có thể xử lý dữ liệu thiếu ở một mức độ nhất định. Mô hình cũng tương đối bền vững trước các giá trị ngoại lai.

-   **Hạn chế:** Mô hình có thể có kích thước lớn (nhiều cây, mỗi cây có thể rất sâu). Tốc độ dự đoán chậm hơn một cây đơn lẻ (vì phải tổng hợp kết quả từ nhiều cây). Khả năng diễn giải thấp hơn -- dù biết các đặc trưng quan trọng, không dễ lần theo chính xác logic như một quy tắc đơn giản. Nếu tập dữ liệu có số chiều cực cao và thưa, việc huấn luyện một forest rất lớn có thể tiêu tốn nhiều tài nguyên tính toán.

-   **Quy trình huấn luyện:**
  1. **Lấy mẫu bootstrap**: Lấy mẫu ngẫu nhiên có hoàn lại từ dữ liệu huấn luyện để tạo nhiều tập con (mẫu bootstrap).
  2. **Xây dựng cây**: Với mỗi mẫu bootstrap, xây dựng một decision tree bằng cách dùng một tập con đặc trưng ngẫu nhiên tại mỗi nhánh. Điều này tạo ra sự đa dạng giữa các cây.
  3. **Tổng hợp**: Với tác vụ phân loại, dự đoán cuối cùng được đưa ra bằng cách lấy phiếu đa số trong các dự đoán của tất cả cây. Với tác vụ hồi quy, dự đoán cuối cùng là giá trị trung bình của dự đoán từ tất cả cây.

<details>
<summary>Ví dụ -- Random Forest để phát hiện xâm nhập (NSL-KDD):</summary>
Chúng ta sẽ dùng cùng bộ dữ liệu NSL-KDD (được gắn nhãn nhị phân là bình thường hoặc bất thường) và huấn luyện một bộ phân loại Random Forest. Chúng ta kỳ vọng random forest sẽ hoạt động ngang bằng hoặc tốt hơn decision tree đơn lẻ, nhờ việc lấy trung bình kết quả của mô hình tập hợp giúp giảm phương sai. Chúng ta sẽ đánh giá mô hình bằng cùng các chỉ số.


```python
import pandas as pd
from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, precision_score,
                             recall_score, f1_score, roc_auc_score)

# ──────────────────────────────────────────────
# 1. LOAD DATA  ➜  files have **no header row**, so we
#                 pass `header=None` and give our own column names.
# ──────────────────────────────────────────────
col_names = [                       # 41 features + 2 targets
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
    "dst_host_serror_rate","dst_host_srv_serror_rate","dst_host_rerror_rate",
    "dst_host_srv_rerror_rate","class","difficulty_level"
]

train_url = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv"
test_url  = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Test.csv"

df_train = pd.read_csv(train_url, header=None, names=col_names)
df_test  = pd.read_csv(test_url,  header=None, names=col_names)

# ──────────────────────────────────────────────
# 2. PRE‑PROCESSING
# ──────────────────────────────────────────────
# 2‑a) Encode the three categorical columns so that the model
#      receives integers instead of strings.
#      LabelEncoder gives an int to each unique value in the column: {'icmp':0, 'tcp':1, 'udp':2}
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder().fit(pd.concat([df_train[col], df_test[col]]))
    df_train[col] = le.transform(df_train[col])
    df_test[col]  = le.transform(df_test[col])

# 2‑b) Build feature matrix X  (drop target & difficulty)
X_train = df_train.drop(columns=['class', 'difficulty_level'])
X_test  = df_test.drop(columns=['class', 'difficulty_level'])

# 2‑c) Convert multi‑class labels to binary
#      label 0 → 'normal' traffic, label 1 → any attack
y_train = (df_train['class'].str.lower() != 'normal').astype(int)
y_test  = (df_test['class'].str.lower() != 'normal').astype(int)

# ──────────────────────────────────────────────
# 3. MODEL: RANDOM FOREST
# ──────────────────────────────────────────────
# • n_estimators = 100 ➜ build 100 different decision‑trees.
# • max_depth=None  ➜ let each tree grow until pure leaves
#                    (or until it hits other stopping criteria).
# • random_state=42 ➜ reproducible randomness.
model = RandomForestClassifier(
    n_estimators=100,
    max_depth=None,
    random_state=42,
    bootstrap=True          # default: each tree is trained on a
                             # bootstrap sample the same size as
                             # the original training set.
    # max_samples           # ← you can set this (float or int) to
                             #     use a smaller % of samples per tree.
)

model.fit(X_train, y_train)

# ──────────────────────────────────────────────
# 4. EVALUATION
# ──────────────────────────────────────────────
y_pred = model.predict(X_test)
y_prob = model.predict_proba(X_test)[:, 1]

print(f"Accuracy : {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall   : {recall_score(y_test, y_pred):.3f}")
print(f"F1‑score : {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC  : {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy:  0.770
Precision: 0.966
Recall:    0.618
F1-score:  0.754
ROC AUC:   0.962
"""
```

Mô hình random forest thường đạt kết quả tốt trong tác vụ phát hiện xâm nhập này. Ta có thể nhận thấy các chỉ số như F1 hoặc AUC được cải thiện so với cây quyết định đơn, đặc biệt là recall hoặc precision, tùy thuộc vào dữ liệu. Điều này phù hợp với nhận định rằng *"Random Forest (RF) là một bộ phân loại tổ hợp và hoạt động tốt hơn các bộ phân loại truyền thống khác trong việc phân loại hiệu quả các cuộc tấn công."*.<sup>[[6]](#references)</sup> Trong bối cảnh vận hành bảo mật, mô hình random forest có thể phát hiện các cuộc tấn công đáng tin cậy hơn đồng thời giảm cảnh báo giả, nhờ việc lấy trung bình từ nhiều quy tắc quyết định. Độ quan trọng của đặc trưng từ mô hình có thể cho biết những đặc trưng mạng nào là dấu hiệu rõ nhất của các cuộc tấn công (ví dụ: một số dịch vụ mạng nhất định hoặc số lượng gói tin bất thường).

</details>

### Máy vector hỗ trợ (SVM)

Máy vector hỗ trợ là các mô hình học có giám sát mạnh mẽ, chủ yếu được dùng để phân loại (và cũng dùng cho hồi quy dưới dạng SVR). SVM tìm **siêu phẳng phân tách tối ưu** nhằm tối đa hóa biên giữa hai lớp. Chỉ một tập con các điểm huấn luyện (các "support vector" gần ranh giới nhất) quyết định vị trí của siêu phẳng này. Bằng cách tối đa hóa biên (khoảng cách giữa các support vector và siêu phẳng), SVM thường đạt khả năng tổng quát hóa tốt.<sup>[[8]](#references)</sup>

Điểm mấu chốt tạo nên sức mạnh của SVM là khả năng sử dụng **hàm kernel** để xử lý các mối quan hệ phi tuyến. Dữ liệu có thể được biến đổi ngầm sang một không gian đặc trưng có số chiều cao hơn, nơi có thể tồn tại một bộ phân tách tuyến tính. Các kernel phổ biến gồm polynomial, radial basis function (RBF) và sigmoid. Ví dụ, nếu các lớp lưu lượng mạng không thể được phân tách tuyến tính trong không gian đặc trưng thô, kernel RBF có thể ánh xạ chúng sang không gian nhiều chiều hơn, nơi SVM tìm được một ranh giới tuyến tính (tương ứng với ranh giới phi tuyến trong không gian ban đầu). Khả năng lựa chọn kernel linh hoạt giúp SVM xử lý được nhiều loại bài toán.

SVM nổi tiếng với hiệu quả trong các tình huống có không gian đặc trưng nhiều chiều (như dữ liệu văn bản hoặc chuỗi opcode của malware) và khi số lượng đặc trưng lớn so với số mẫu. SVM từng phổ biến trong nhiều ứng dụng an ninh mạng thời kỳ đầu, chẳng hạn như phân loại malware và phát hiện xâm nhập dựa trên bất thường trong những năm 2000, thường đạt độ chính xác cao.

Tuy nhiên, SVM không dễ mở rộng cho các tập dữ liệu rất lớn (độ phức tạp huấn luyện tăng nhanh hơn tuyến tính theo số mẫu và mức sử dụng bộ nhớ có thể cao vì mô hình có thể phải lưu nhiều support vector). Trên thực tế, với các tác vụ như phát hiện xâm nhập mạng có hàng triệu bản ghi, SVM có thể quá chậm nếu không lấy mẫu con cẩn thận hoặc sử dụng các phương pháp xấp xỉ.

#### **Đặc điểm chính của SVM:**

-   **Loại bài toán:** Phân loại (nhị phân hoặc đa lớp thông qua one-vs-one/one-vs-rest) và các biến thể hồi quy. Thường được dùng cho phân loại nhị phân khi các lớp có thể được phân tách rõ ràng bằng biên.

-   **Khả năng diễn giải:** Trung bình -- SVM không dễ diễn giải bằng cây quyết định hoặc hồi quy logistic. Có thể xác định các điểm dữ liệu là support vector và phần nào biết được những đặc trưng có thể ảnh hưởng đến kết quả (thông qua trọng số trong trường hợp dùng linear kernel), nhưng trên thực tế, SVM (đặc biệt với kernel phi tuyến) thường được xem là bộ phân loại hộp đen.

-   **Ưu điểm:** Hiệu quả trong không gian nhiều chiều; có thể mô hình hóa ranh giới quyết định phức tạp bằng kernel trick; có khả năng chống overfitting khi biên được tối đa hóa (đặc biệt khi chọn tham số điều chuẩn C phù hợp); hoạt động tốt ngay cả khi các lớp không cách nhau xa (tìm ranh giới thỏa hiệp tốt nhất).

-   **Hạn chế:** **Tốn nhiều tài nguyên tính toán** với các tập dữ liệu lớn (hiệu năng huấn luyện và dự đoán đều giảm khi dữ liệu tăng). Cần tinh chỉnh cẩn thận kernel và các tham số điều chuẩn (C, loại kernel, gamma cho RBF, v.v.). Không trực tiếp cung cấp đầu ra xác suất (dù có thể dùng Platt scaling để tính xác suất). SVM cũng có thể nhạy với việc chọn tham số kernel --- lựa chọn không phù hợp có thể dẫn đến underfit hoặc overfit.

*Các trường hợp sử dụng trong an ninh mạng:* SVM đã được dùng trong **phát hiện malware** (ví dụ: phân loại tệp dựa trên các đặc trưng được trích xuất hoặc chuỗi opcode), **phát hiện bất thường mạng** (phân loại lưu lượng là bình thường hay độc hại) và **phát hiện phishing** (dùng các đặc trưng của URL). Chẳng hạn, SVM có thể lấy các đặc trưng của email (số lần xuất hiện của một số từ khóa, điểm uy tín của người gửi, v.v.) và phân loại email đó là phishing hay hợp lệ. SVM cũng được áp dụng cho **phát hiện xâm nhập** trên các bộ đặc trưng như KDD, thường đạt độ chính xác cao nhưng tốn tài nguyên tính toán.

<details>
<summary>Ví dụ -- SVM để phân loại malware:</summary>
Ta sẽ tiếp tục dùng bộ dữ liệu website phishing, lần này với SVM. Vì SVM có thể chạy chậm, nếu cần ta sẽ dùng một tập con dữ liệu để huấn luyện (bộ dữ liệu có khoảng 11k mẫu, mức này SVM có thể xử lý tương đối tốt). Ta sẽ dùng kernel RBF, một lựa chọn phổ biến cho dữ liệu phi tuyến, đồng thời bật ước lượng xác suất để tính ROC AUC.

```python
import pandas as pd
from sklearn.datasets import fetch_openml
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC
from sklearn.metrics import (accuracy_score, precision_score,
                             recall_score, f1_score, roc_auc_score)

# ─────────────────────────────────────────────────────────────
# 1️⃣  LOAD DATASET   (OpenML id 4534: “PhishingWebsites”)
#     • as_frame=True  ➜  returns a pandas DataFrame
# ─────────────────────────────────────────────────────────────
data = fetch_openml(data_id=4534, as_frame=True)   # or data_name="PhishingWebsites"
df   = data.frame
print(df.head())          # quick sanity‑check

# ─────────────────────────────────────────────────────────────
# 2️⃣  TARGET: 0 = legitimate, 1 = phishing
#     The raw column has values {1, 0, -1}:
#       1  → legitimate   → 0
#       0  &  -1          → phishing    → 1
# ─────────────────────────────────────────────────────────────
y = (df["Result"].astype(int) != 1).astype(int)
X = df.drop(columns=["Result"])

# Train / test split  (stratified keeps class proportions)
X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y)

# ─────────────────────────────────────────────────────────────
# 3️⃣  PRE‑PROCESS: Standardize features (mean‑0 / std‑1)
# ─────────────────────────────────────────────────────────────
scaler = StandardScaler()
X_train = scaler.fit_transform(X_train)
X_test  = scaler.transform(X_test)

# ─────────────────────────────────────────────────────────────
# 4️⃣  MODEL: RBF‑kernel SVM
#     • C=1.0         (regularization strength)
#     • gamma='scale' (1 / [n_features × var(X)])
#     • probability=True  → enable predict_proba for ROC‑AUC
# ─────────────────────────────────────────────────────────────
clf = SVC(kernel="rbf", C=1.0, gamma="scale",
          probability=True, random_state=42)
clf.fit(X_train, y_train)

# ─────────────────────────────────────────────────────────────
# 5️⃣  EVALUATION
# ─────────────────────────────────────────────────────────────
y_pred = clf.predict(X_test)
y_prob = clf.predict_proba(X_test)[:, 1]   # P(class 1)

print(f"Accuracy : {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall   : {recall_score(y_test, y_pred):.3f}")
print(f"F1‑score : {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC  : {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy : 0.956
Precision: 0.963
Recall   : 0.937
F1‑score : 0.950
ROC AUC  : 0.989
"""
```

Mô hình SVM sẽ đưa ra các chỉ số để chúng ta so sánh với hồi quy logistic trên cùng một tác vụ. Nếu dữ liệu được các đặc trưng phân tách rõ, SVM có thể đạt độ chính xác và AUC cao. Ngược lại, nếu tập dữ liệu có nhiều nhiễu hoặc các lớp chồng lấn, SVM có thể không vượt trội đáng kể so với hồi quy logistic. Trong thực tế, SVM có thể cải thiện kết quả khi tồn tại các mối quan hệ phức tạp, phi tuyến giữa đặc trưng và lớp — kernel RBF có thể mô hình hóa các ranh giới quyết định dạng cong mà hồi quy logistic không thể nắm bắt. Cũng như với mọi mô hình, cần tinh chỉnh cẩn thận `C` (tham số điều chuẩn) và các tham số kernel (chẳng hạn `gamma` với RBF) để cân bằng độ chệch và phương sai.

</details>

#### Khác biệt giữa hồi quy logistic và SVM

| Khía cạnh | **Hồi quy Logistic** | **Support Vector Machines** |
|---|---|---|
| **Hàm mục tiêu** | Tối thiểu hóa **log‑loss** (cross-entropy). | Tối đa hóa **margin** đồng thời tối thiểu hóa **hinge‑loss**. |
| **Ranh giới quyết định** | Tìm **siêu phẳng khớp tốt nhất** để mô hình hóa _P(y\|x)_. | Tìm **siêu phẳng có margin lớn nhất** (khoảng cách lớn nhất đến các điểm gần nhất). |
| **Đầu ra** | **Xác suất** – cung cấp xác suất lớp đã hiệu chỉnh thông qua σ(w·x + b). | **Xác định** – trả về nhãn lớp; cần xử lý thêm để có xác suất (ví dụ: Platt scaling). |
| **Điều chuẩn** | L2 (mặc định) hoặc L1, trực tiếp cân bằng hiện tượng khớp thiếu/khớp quá mức. | Tham số C đánh đổi giữa độ rộng margin và các trường hợp phân loại sai; tham số kernel làm tăng độ phức tạp. |
| **Kernel / Phi tuyến** | Dạng cơ bản là **tuyến tính**; có thể thêm tính phi tuyến bằng cách thiết kế đặc trưng. | **Kernel trick** tích hợp sẵn (RBF, poly, v.v.) cho phép mô hình hóa các ranh giới phức tạp trong không gian nhiều chiều. |
| **Khả năng mở rộng** | Giải bài toán tối ưu lồi trong **O(nd)**; xử lý tốt n rất lớn. | Quá trình huấn luyện có thể cần **O(n²–n³)** bộ nhớ/thời gian nếu không dùng bộ giải chuyên biệt; kém phù hợp hơn với n cực lớn. |
| **Khả năng diễn giải** | **Cao** – trọng số cho thấy mức độ ảnh hưởng của đặc trưng; tỷ số odds dễ hiểu. | **Thấp** với kernel phi tuyến; các support vector thưa nhưng khó giải thích. |
| **Độ nhạy với ngoại lệ** | Dùng log‑loss trơn → ít nhạy hơn. | Hinge‑loss với hard margin có thể **nhạy**; soft-margin (C) giúp giảm điều này. |
| **Trường hợp sử dụng điển hình** | Chấm điểm tín dụng, rủi ro y tế, thử nghiệm A/B – khi **xác suất và khả năng giải thích** là quan trọng. | Phân loại hình ảnh/văn bản, tin-sinh học – khi cần **ranh giới phức tạp** và **dữ liệu nhiều chiều**. |

* **Nếu cần xác suất đã hiệu chỉnh, khả năng diễn giải hoặc làm việc với tập dữ liệu khổng lồ — hãy chọn hồi quy Logistic.**
* **Nếu cần một mô hình linh hoạt có thể nắm bắt các mối quan hệ phi tuyến mà không cần thiết kế đặc trưng thủ công — hãy chọn SVM (với kernel).**
* Cả hai đều tối ưu các hàm mục tiêu lồi, nên **đảm bảo tìm được cực tiểu toàn cục**, nhưng kernel của SVM làm tăng số siêu tham số và chi phí tính toán.

### Naive Bayes

Naive Bayes là một họ **bộ phân loại xác suất**, dựa trên việc áp dụng Định lý Bayes cùng với giả định độc lập mạnh giữa các đặc trưng. Dù có giả định “ngây thơ” này, Naive Bayes thường hoạt động tốt ngoài mong đợi trong một số ứng dụng nhất định, đặc biệt là các ứng dụng liên quan đến văn bản hoặc dữ liệu phân loại, chẳng hạn như phát hiện thư rác.<sup>[[9]](#references)</sup>


#### Định lý Bayes

Định lý Bayes là nền tảng của các bộ phân loại Naive Bayes. Định lý này liên hệ xác suất có điều kiện với xác suất biên của các sự kiện ngẫu nhiên. Công thức là:

```plaintext
P(A|B) = (P(B|A) * P(A)) / P(B)
```

Trong đó:
- `P(A|B)` là xác suất hậu nghiệm của lớp `A` khi biết đặc trưng `B`.
- `P(B|A)` là likelihood của đặc trưng `B` khi biết lớp `A`.
- `P(A)` là xác suất tiên nghiệm của lớp `A`.
- `P(B)` là xác suất tiên nghiệm của đặc trưng `B`.

Ví dụ, nếu muốn phân loại một văn bản được viết bởi trẻ em hay người lớn, ta có thể dùng các từ trong văn bản làm đặc trưng. Dựa trên một số dữ liệu ban đầu, bộ phân loại Naive Bayes sẽ tính trước xác suất mỗi từ xuất hiện trong từng lớp tiềm năng (trẻ em hoặc người lớn). Khi có văn bản mới, bộ phân loại sẽ tính xác suất của từng lớp tiềm năng dựa trên các từ trong văn bản rồi chọn lớp có xác suất cao nhất.

Như có thể thấy trong ví dụ này, bộ phân loại Naive Bayes rất đơn giản và nhanh, nhưng giả định rằng các đặc trưng độc lập với nhau, điều này không phải lúc nào cũng đúng với dữ liệu thực tế.


#### Các loại bộ phân loại Naive Bayes

Có một số loại bộ phân loại Naive Bayes, tùy thuộc vào loại dữ liệu và phân phối của các đặc trưng:
- **Gaussian Naive Bayes**: Giả định rằng các đặc trưng tuân theo phân phối Gaussian (chuẩn). Phù hợp với dữ liệu liên tục.
- **Multinomial Naive Bayes**: Giả định rằng các đặc trưng tuân theo phân phối multinomial. Phù hợp với dữ liệu rời rạc, chẳng hạn như số lần xuất hiện của từ trong phân loại văn bản.
- **Bernoulli Naive Bayes**: Giả định rằng các đặc trưng là nhị phân (0 hoặc 1). Phù hợp với dữ liệu nhị phân, chẳng hạn như sự hiện diện hoặc vắng mặt của từ trong phân loại văn bản.
- **Categorical Naive Bayes**: Giả định rằng các đặc trưng là biến phân loại. Phù hợp với dữ liệu phân loại, chẳng hạn như phân loại trái cây dựa trên màu sắc và hình dạng.


#### **Đặc điểm chính của Naive Bayes:**

-   **Loại bài toán:** Phân loại (nhị phân hoặc đa lớp). Thường được dùng cho các tác vụ phân loại văn bản trong an ninh mạng (spam, phishing, v.v.).

-   **Khả năng diễn giải:** Trung bình -- không dễ diễn giải trực tiếp như cây quyết định, nhưng có thể kiểm tra các xác suất đã học (ví dụ: từ nào có khả năng xuất hiện nhiều nhất trong email spam so với email hợp lệ). Có thể hiểu cấu trúc của mô hình (xác suất của từng đặc trưng khi biết lớp) nếu cần.

-   **Ưu điểm:** Huấn luyện và dự đoán **rất nhanh**, ngay cả trên các tập dữ liệu lớn (tuyến tính theo số lượng mẫu * số lượng đặc trưng). Cần tương đối ít dữ liệu để ước tính xác suất đáng tin cậy, đặc biệt khi áp dụng kỹ thuật làm trơn phù hợp. Thường có độ chính xác đáng ngạc nhiên với vai trò mô hình cơ sở, nhất là khi các đặc trưng đóng góp bằng chứng độc lập cho lớp. Hoạt động tốt với dữ liệu có số chiều cao (ví dụ: hàng nghìn đặc trưng từ văn bản). Không cần tinh chỉnh phức tạp, ngoài việc thiết lập tham số làm trơn.

-   **Hạn chế:** Giả định độc lập có thể làm giảm độ chính xác nếu các đặc trưng có tương quan cao. Ví dụ, trong dữ liệu mạng, các đặc trưng như `src_bytes` và `dst_bytes` có thể tương quan với nhau; Naive Bayes không nắm bắt được mối tương tác đó. Khi kích thước dữ liệu tăng rất lớn, các mô hình biểu đạt tốt hơn (như mô hình ensemble hoặc mạng neural) có thể vượt trội hơn NB nhờ học được sự phụ thuộc giữa các đặc trưng. Ngoài ra, nếu cần kết hợp nhiều đặc trưng để xác định một cuộc tấn công (thay vì xét từng đặc trưng riêng lẻ), NB sẽ gặp khó khăn.

> [!TIP]
> *Các trường hợp sử dụng trong an ninh mạng:* Ứng dụng kinh điển là **phát hiện spam** -- Naive Bayes từng là cốt lõi của các bộ lọc spam đời đầu, sử dụng tần suất của một số token (từ, cụm từ, địa chỉ IP) để tính xác suất email là spam. Thuật toán này cũng được dùng trong **phát hiện email phishing** và **phân loại URL**, trong đó sự xuất hiện của một số từ khóa hoặc đặc điểm nhất định (như "login.php" trong URL hoặc `@` trong đường dẫn URL) góp phần làm tăng xác suất phishing. Trong phân tích malware, có thể hình dung một bộ phân loại Naive Bayes sử dụng sự hiện diện của một số lệnh gọi API hoặc quyền trong phần mềm để dự đoán phần mềm đó có phải malware hay không. Dù các thuật toán tiên tiến hơn thường cho hiệu quả tốt hơn, Naive Bayes vẫn là một mô hình cơ sở tốt nhờ tốc độ và sự đơn giản.

<details>
<summary>Ví dụ -- Naive Bayes để phát hiện phishing:</summary>
Để minh họa Naive Bayes, ta sẽ dùng Gaussian Naive Bayes trên bộ dữ liệu xâm nhập NSL-KDD (với nhãn nhị phân). Gaussian NB sẽ giả định mỗi đặc trưng tuân theo phân phối chuẩn trong từng lớp. Đây là một lựa chọn tương đối thô vì nhiều đặc trưng mạng là rời rạc hoặc có phân phối lệch mạnh, nhưng ví dụ này cho thấy cách áp dụng NB với dữ liệu đặc trưng liên tục. Ta cũng có thể chọn Bernoulli NB trên một tập dữ liệu gồm các đặc trưng nhị phân (chẳng hạn như một tập hợp cảnh báo đã được kích hoạt), nhưng ở đây ta sẽ dùng NSL-KDD để duy trì tính nhất quán.

```python
import pandas as pd
from sklearn.naive_bayes import GaussianNB
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

# 1. Load NSL-KDD data
col_names = [                       # 41 features + 2 targets
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
    "dst_host_serror_rate","dst_host_srv_serror_rate","dst_host_rerror_rate",
    "dst_host_srv_rerror_rate","class","difficulty_level"
]

train_url = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv"
test_url  = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Test.csv"

df_train = pd.read_csv(train_url, header=None, names=col_names)
df_test  = pd.read_csv(test_url,  header=None, names=col_names)

# 2. Preprocess (encode categorical features, prepare binary labels)
from sklearn.preprocessing import LabelEncoder
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder()
    le.fit(pd.concat([df_train[col], df_test[col]], axis=0))
    df_train[col] = le.transform(df_train[col])
    df_test[col]  = le.transform(df_test[col])
X_train = df_train.drop(columns=['class', 'difficulty_level'], errors='ignore')
y_train = df_train['class'].apply(lambda x: 0 if x.strip().lower() == 'normal' else 1)
X_test  = df_test.drop(columns=['class', 'difficulty_level'], errors='ignore')
y_test  = df_test['class'].apply(lambda x: 0 if x.strip().lower() == 'normal' else 1)

# 3. Train Gaussian Naive Bayes
model = GaussianNB()
model.fit(X_train, y_train)

# 4. Evaluate on test set
y_pred = model.predict(X_test)
# For ROC AUC, need probability of class 1:
y_prob = model.predict_proba(X_test)[:, 1] if hasattr(model, "predict_proba") else y_pred
print(f"Accuracy:  {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall:    {recall_score(y_test, y_pred):.3f}")
print(f"F1-score:  {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC:   {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy:  0.450
Precision: 0.937
Recall:    0.037
F1-score:  0.071
ROC AUC:   0.867
"""
```

Mã này huấn luyện một bộ phân loại Naive Bayes để phát hiện các cuộc tấn công. Naive Bayes sẽ tính các giá trị như `P(service=http | Attack)` và `P(Service=http | Normal)` dựa trên dữ liệu huấn luyện, với giả định các đặc trưng độc lập với nhau. Sau đó, thuật toán sẽ dùng những xác suất này để phân loại các kết nối mới là bình thường hay tấn công dựa trên những đặc trưng quan sát được. Hiệu suất của NB trên NSL-KDD có thể không cao bằng các mô hình tiên tiến hơn (vì giả định các đặc trưng độc lập không được đáp ứng), nhưng thường khá tốt và có ưu điểm là cực kỳ nhanh. Trong các tình huống như lọc email theo thời gian thực hoặc sàng lọc URL ban đầu, mô hình Naive Bayes có thể nhanh chóng đánh dấu các trường hợp rõ ràng là độc hại mà không tốn nhiều tài nguyên.

</details>

### k-Nearest Neighbors (k-NN)

k-Nearest Neighbors là một trong những thuật toán machine learning đơn giản nhất. Đây là phương pháp **phi tham số, dựa trên mẫu dữ liệu**, đưa ra dự đoán dựa trên mức độ tương đồng với các ví dụ trong tập huấn luyện. Ý tưởng phân loại là: để phân loại một điểm dữ liệu mới, tìm **k** điểm gần nhất trong dữ liệu huấn luyện ("các láng giềng gần nhất"), rồi gán cho điểm đó lớp chiếm đa số trong số các láng giềng này. "Độ gần" được xác định bằng một thước đo khoảng cách, thường là khoảng cách Euclid với dữ liệu số (có thể dùng các khoảng cách khác cho những loại đặc trưng hoặc bài toán khác nhau).<sup>[[10]](#references)</sup>

K-NN *không cần huấn luyện tường minh* -- giai đoạn "huấn luyện" chỉ đơn giản là lưu trữ tập dữ liệu. Mọi công việc diễn ra trong lúc truy vấn (dự đoán): thuật toán phải tính khoảng cách từ điểm truy vấn đến tất cả các điểm huấn luyện để tìm những điểm gần nhất. Vì vậy, thời gian dự đoán **tăng tuyến tính theo số lượng mẫu huấn luyện**, có thể tốn kém với các tập dữ liệu lớn. Do đó, k-NN phù hợp nhất với các tập dữ liệu nhỏ hơn hoặc các tình huống có thể đánh đổi bộ nhớ và tốc độ để lấy sự đơn giản.

Dù đơn giản, k-NN có thể mô hình hóa các ranh giới quyết định rất phức tạp (vì trên thực tế, ranh giới quyết định có thể mang bất kỳ hình dạng nào do phân bố các ví dụ quyết định). Thuật toán thường hoạt động tốt khi ranh giới quyết định rất không đều và có nhiều dữ liệu -- về cơ bản là để dữ liệu tự "lên tiếng". Tuy nhiên, trong không gian nhiều chiều, các thước đo khoảng cách có thể mất đi ý nghĩa (lời nguyền số chiều), và phương pháp này có thể gặp khó khăn trừ khi có số lượng mẫu cực lớn.

*Trường hợp sử dụng trong an ninh mạng:* k-NN đã được áp dụng cho phát hiện bất thường -- ví dụ, hệ thống phát hiện xâm nhập có thể gắn nhãn một sự kiện mạng là độc hại nếu phần lớn các láng giềng gần nhất của nó (các sự kiện trước đó) là độc hại. Nếu lưu lượng bình thường tạo thành các cụm còn các cuộc tấn công là những điểm ngoại lai, cách tiếp cận K-NN (với k=1 hoặc k nhỏ) về cơ bản thực hiện **phát hiện bất thường bằng láng giềng gần nhất**. K-NN cũng được dùng để phân loại các họ malware bằng vector đặc trưng nhị phân: một tệp mới có thể được phân loại vào một họ malware nhất định nếu nó rất gần (trong không gian đặc trưng) với các mẫu đã biết thuộc họ đó. Trên thực tế, k-NN không phổ biến bằng các thuật toán có khả năng mở rộng tốt hơn, nhưng dễ hiểu về mặt khái niệm và đôi khi được dùng làm mô hình cơ sở hoặc cho các bài toán quy mô nhỏ.

#### **Các đặc điểm chính của k-NN:**

-   **Loại bài toán:** Phân loại (cũng có các biến thể cho hồi quy). Đây là phương pháp *học lười* -- không có bước khớp mô hình tường minh.

-   **Khả năng diễn giải:** Thấp đến trung bình -- không có mô hình tổng quát hoặc lời giải thích ngắn gọn, nhưng có thể diễn giải kết quả bằng cách xem các láng giềng gần nhất đã ảnh hưởng đến quyết định (ví dụ: "luồng mạng này bị phân loại là độc hại vì nó tương tự 3 luồng độc hại đã biết này"). Vì vậy, lời giải thích có thể dựa trên ví dụ.

-   **Ưu điểm:** Rất đơn giản để triển khai và hiểu. Không đưa ra giả định nào về phân bố dữ liệu (phi tham số). Có thể xử lý tự nhiên các bài toán nhiều lớp. Có tính **thích ứng** theo nghĩa là ranh giới quyết định có thể rất phức tạp, được định hình bởi phân bố dữ liệu.

-   **Hạn chế:** Dự đoán có thể chậm với các tập dữ liệu lớn (phải tính nhiều khoảng cách). Tốn bộ nhớ -- thuật toán lưu trữ toàn bộ dữ liệu huấn luyện. Hiệu suất giảm trong không gian đặc trưng nhiều chiều vì mọi điểm có xu hướng gần như cách đều nhau (khiến khái niệm "gần nhất" mất đi ý nghĩa). Cần chọn *k* (số lượng láng giềng) phù hợp -- k quá nhỏ có thể gây nhiễu, k quá lớn có thể bao gồm các điểm không liên quan thuộc lớp khác. Ngoài ra, cần chuẩn hóa đặc trưng phù hợp vì phép tính khoảng cách nhạy với thang đo.

<details>
<summary>Ví dụ -- k-NN để phát hiện Phishing:</summary>

Ta sẽ tiếp tục dùng NSL-KDD (phân loại nhị phân). Vì k-NN đòi hỏi nhiều tính toán, ta sẽ dùng một tập con của dữ liệu huấn luyện để phần minh họa này có thể xử lý được. Chẳng hạn, ta sẽ chọn 20.000 mẫu huấn luyện trong tổng số 125 nghìn mẫu và dùng k=5 láng giềng. Sau khi huấn luyện (thực chất chỉ là lưu trữ dữ liệu), ta sẽ đánh giá trên tập kiểm tra. Ta cũng sẽ chuẩn hóa các đặc trưng để tính khoảng cách, nhằm bảo đảm không có đặc trưng nào chi phối chỉ vì khác thang đo.

```python
import pandas as pd
from sklearn.neighbors import KNeighborsClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

# 1. Load NSL-KDD and preprocess similarly
col_names = [                       # 41 features + 2 targets
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
    "dst_host_serror_rate","dst_host_srv_serror_rate","dst_host_rerror_rate",
    "dst_host_srv_rerror_rate","class","difficulty_level"
]

train_url = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv"
test_url  = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Test.csv"

df_train = pd.read_csv(train_url, header=None, names=col_names)
df_test  = pd.read_csv(test_url,  header=None, names=col_names)

from sklearn.preprocessing import LabelEncoder
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder()
    le.fit(pd.concat([df_train[col], df_test[col]], axis=0))
    df_train[col] = le.transform(df_train[col])
    df_test[col]  = le.transform(df_test[col])
X = df_train.drop(columns=['class', 'difficulty_level'], errors='ignore')
y = df_train['class'].apply(lambda x: 0 if x.strip().lower() == 'normal' else 1)
# Use a random subset of the training data for K-NN (to reduce computation)
X_train = X.sample(n=20000, random_state=42)
y_train = y[X_train.index]
# Use the full test set for evaluation
X_test = df_test.drop(columns=['class', 'difficulty_level'], errors='ignore')
y_test = df_test['class'].apply(lambda x: 0 if x.strip().lower() == 'normal' else 1)

# 2. Feature scaling for distance-based model
from sklearn.preprocessing import StandardScaler
scaler = StandardScaler()
X_train = scaler.fit_transform(X_train)
X_test  = scaler.transform(X_test)

# 3. Train k-NN classifier (store data)
model = KNeighborsClassifier(n_neighbors=5, n_jobs=-1)
model.fit(X_train, y_train)

# 4. Evaluate on test set
y_pred = model.predict(X_test)
y_prob = model.predict_proba(X_test)[:, 1]
print(f"Accuracy:  {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall:    {recall_score(y_test, y_pred):.3f}")
print(f"F1-score:  {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC:   {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy:  0.780
Precision: 0.972
Recall:    0.632
F1-score:  0.766
ROC AUC:   0.837
"""
```

Mô hình k-NN sẽ phân loại một kết nối bằng cách xem xét 5 kết nối gần nhất trong tập con của tập huấn luyện. Ví dụ, nếu 4 trong số các láng giềng đó là tấn công (bất thường) và 1 là bình thường, kết nối mới sẽ được phân loại là tấn công. Hiệu suất có thể ở mức khá, dù thường không cao bằng Random Forest hoặc SVM được tinh chỉnh tốt trên cùng dữ liệu. Tuy nhiên, đôi khi k-NN có thể phát huy tốt khi phân bố lớp rất bất quy tắc và phức tạp -- về bản chất là tra cứu dựa trên bộ nhớ. Trong an ninh mạng, k-NN (với k=1 hoặc k nhỏ) có thể được dùng để phát hiện các mẫu tấn công đã biết dựa trên ví dụ, hoặc làm thành phần trong các hệ thống phức tạp hơn (ví dụ: phân cụm rồi phân loại dựa trên việc thuộc cụm nào).
</details>

### Máy tăng cường gradient (ví dụ: XGBoost)

Máy tăng cường gradient là một trong những thuật toán mạnh nhất dành cho dữ liệu có cấu trúc. **Tăng cường gradient** là kỹ thuật xây dựng một tập hợp các mô hình học yếu (thường là cây quyết định) theo trình tự, trong đó mỗi mô hình mới sửa các lỗi của tập hợp mô hình trước đó. Khác với bagging (Random Forest), vốn xây dựng các cây song song rồi lấy trung bình, boosting xây dựng các cây *lần lượt từng cây một*, mỗi cây tập trung hơn vào các mẫu bị những cây trước đó dự đoán sai.<sup>[[11]](#references)</sup>

Các triển khai phổ biến nhất trong những năm gần đây là **XGBoost**, **LightGBM** và **CatBoost**, tất cả đều là thư viện cây quyết định tăng cường gradient (GBDT). Chúng đã đạt được thành công lớn trong các cuộc thi và ứng dụng machine learning, thường **đạt hiệu suất tiên tiến nhất trên các tập dữ liệu dạng bảng**. Trong an ninh mạng, các nhà nghiên cứu và chuyên gia đã dùng cây tăng cường gradient cho những tác vụ như **phát hiện malware** (dùng các đặc trưng trích xuất từ tệp hoặc hành vi khi chạy) và **phát hiện xâm nhập mạng**. Ví dụ, một mô hình tăng cường gradient có thể kết hợp nhiều quy tắc yếu (cây) như "nếu có nhiều gói SYN và cổng bất thường -> có khả năng là quét" thành một bộ phát hiện tổng hợp mạnh, có thể nhận biết nhiều mẫu tinh vi.

Vì sao cây tăng cường lại hiệu quả đến vậy? Mỗi cây trong chuỗi được huấn luyện trên *sai số dư* (gradient) của các dự đoán từ tập hợp mô hình hiện tại. Nhờ vậy, mô hình dần **"tăng cường"** những khía cạnh còn yếu. Việc dùng cây quyết định làm mô hình học cơ sở giúp mô hình cuối cùng nắm bắt được các tương tác phức tạp và quan hệ phi tuyến. Ngoài ra, boosting vốn có một dạng regularization tích hợp: bằng cách thêm nhiều cây nhỏ (và dùng learning rate để điều chỉnh mức đóng góp của chúng), mô hình thường tổng quát hóa tốt mà không bị overfitting quá mức, miễn là chọn tham số phù hợp.

#### **Đặc điểm chính của tăng cường gradient:**

-   **Loại bài toán:** Chủ yếu là phân loại và hồi quy. Trong an ninh mạng, thường là phân loại (ví dụ: phân loại kết nối hoặc tệp theo nhị phân). Mô hình xử lý được bài toán nhị phân, đa lớp (với hàm mất mát phù hợp) và cả bài toán xếp hạng.

-   **Khả năng diễn giải:** Thấp đến trung bình. Dù một cây tăng cường đơn lẻ có kích thước nhỏ, toàn bộ mô hình có thể gồm hàng trăm cây nên con người không thể diễn giải tổng thể. Tuy nhiên, giống như Random Forest, mô hình có thể cung cấp điểm số mức độ quan trọng của đặc trưng; các công cụ như SHAP (SHapley Additive exPlanations) cũng có thể giúp diễn giải từng dự đoán ở một mức độ nhất định.

-   **Ưu điểm:** Thường là thuật toán **có hiệu suất tốt nhất** trên dữ liệu có cấu trúc/dạng bảng. Có thể phát hiện các mẫu và tương tác phức tạp. Có nhiều tham số để tinh chỉnh (số lượng cây, độ sâu của cây, learning rate, các hạng regularization) nhằm điều chỉnh độ phức tạp của mô hình và ngăn overfitting. Các triển khai hiện đại được tối ưu về tốc độ (ví dụ: XGBoost sử dụng thông tin gradient bậc hai và cấu trúc dữ liệu hiệu quả). Mô hình thường xử lý dữ liệu mất cân bằng tốt hơn khi kết hợp với hàm mất mát phù hợp hoặc điều chỉnh trọng số mẫu.

-   **Hạn chế:** Khó tinh chỉnh hơn các mô hình đơn giản; việc huấn luyện có thể chậm nếu cây sâu hoặc số lượng cây lớn (dù thường vẫn nhanh hơn huấn luyện một mạng neural sâu tương đương trên cùng dữ liệu). Mô hình có thể bị overfit nếu không được tinh chỉnh (ví dụ: có quá nhiều cây sâu nhưng không đủ regularization). Do có nhiều hyperparameter, để sử dụng tăng cường gradient hiệu quả có thể cần thêm chuyên môn hoặc thử nghiệm. Ngoài ra, giống như các phương pháp dựa trên cây, mô hình vốn không xử lý dữ liệu thưa, nhiều chiều hiệu quả bằng các mô hình tuyến tính hoặc Naive Bayes (dù vẫn có thể áp dụng, chẳng hạn trong phân loại văn bản, nhưng có thể không phải lựa chọn đầu tiên nếu không có kỹ thuật thiết kế đặc trưng).

> [!TIP]
> *Các trường hợp sử dụng trong an ninh mạng:* Hầu hết mọi nơi có thể dùng cây quyết định hoặc random forest đều có thể dùng mô hình tăng cường gradient để đạt độ chính xác cao hơn. Ví dụ, các cuộc thi **phát hiện malware của Microsoft** thường sử dụng rộng rãi XGBoost trên các đặc trưng được thiết kế từ tệp nhị phân. Nghiên cứu về **phát hiện xâm nhập mạng** thường ghi nhận kết quả hàng đầu với GBDT (ví dụ: XGBoost trên các tập dữ liệu CIC-IDS2017 hoặc UNSW-NB15). Các mô hình này có thể tiếp nhận nhiều loại đặc trưng (loại giao thức, tần suất của một số sự kiện, đặc trưng thống kê của lưu lượng, v.v.) và kết hợp chúng để phát hiện mối đe dọa. Trong phát hiện phishing, tăng cường gradient có thể kết hợp đặc trưng từ ngữ của URL, đặc trưng về danh tiếng tên miền và đặc trưng nội dung trang để đạt độ chính xác rất cao. Cách tiếp cận tập hợp giúp bao quát nhiều trường hợp hiếm gặp và điểm tinh tế trong dữ liệu.

<details>
<summary>Ví dụ -- XGBoost để phát hiện phishing:</summary>
Chúng ta sẽ dùng một bộ phân loại tăng cường gradient trên tập dữ liệu phishing. Để giữ mọi thứ đơn giản và độc lập, chúng ta sẽ dùng `sklearn.ensemble.GradientBoostingClassifier` (một triển khai chậm hơn nhưng đơn giản). Thông thường, người ta có thể dùng các thư viện `xgboost` hoặc `lightgbm` để có hiệu suất tốt hơn và thêm tính năng. Chúng ta sẽ huấn luyện mô hình và đánh giá tương tự như trước.

```python
import pandas as pd
from sklearn.datasets import fetch_openml
from sklearn.model_selection import train_test_split
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

# 1️⃣ Load the “Phishing Websites” data directly from OpenML
data = fetch_openml(data_id=4534, as_frame=True)   # or data_name="PhishingWebsites"
df   = data.frame

# 2️⃣ Separate features/target & make sure everything is numeric
X = df.drop(columns=["Result"])
y = df["Result"].astype(int).apply(lambda v: 1 if v == 1 else 0)  # map {-1,1} → {0,1}

# (If any column is still object‑typed, coerce it to numeric.)
X = X.apply(pd.to_numeric, errors="coerce").fillna(0)

# 3️⃣ Train/test split
X_train, X_test, y_train, y_test = train_test_split(
    X.values, y, test_size=0.20, random_state=42
)

# 4️⃣ Gradient Boosting model
model = GradientBoostingClassifier(
    n_estimators=100, learning_rate=0.1, max_depth=3, random_state=42
)
model.fit(X_train, y_train)

# 5️⃣ Evaluation
y_pred = model.predict(X_test)
y_prob = model.predict_proba(X_test)[:, 1]

print(f"Accuracy:  {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall:    {recall_score(y_test, y_pred):.3f}")
print(f"F1‑score:  {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC:   {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy:  0.951
Precision: 0.949
Recall:    0.965
F1‑score:  0.957
ROC AUC:   0.990
"""
```

Mô hình gradient boosting có thể sẽ đạt độ chính xác và AUC rất cao trên tập dữ liệu phishing này (với tinh chỉnh phù hợp, các mô hình này thường có thể đạt độ chính xác trên 95% với những dữ liệu như vậy, theo các tài liệu nghiên cứu. Điều này cho thấy vì sao GBDT được xem là *"mô hình tiên tiến nhất cho tập dữ liệu dạng bảng"* -- chúng thường vượt trội hơn các thuật toán đơn giản hơn nhờ khả năng nắm bắt các mẫu phức tạp.<sup>[[11]](#references)</sup> Trong lĩnh vực an ninh mạng, điều này có thể giúp phát hiện nhiều trang phishing hoặc cuộc tấn công hơn, đồng thời giảm số trường hợp bị bỏ sót. Dĩ nhiên, cần thận trọng với hiện tượng overfitting -- thông thường, khi phát triển mô hình để triển khai, chúng ta sẽ dùng các kỹ thuật như cross-validation và theo dõi hiệu suất trên tập validation.

</details>

### Kết hợp mô hình: Ensemble Learning và Stacking

Ensemble learning là chiến lược **kết hợp nhiều mô hình** để cải thiện hiệu suất tổng thể. Chúng ta đã thấy một số phương pháp ensemble cụ thể: Random Forest (một ensemble gồm các cây được tạo bằng bagging) và Gradient Boosting (một ensemble gồm các cây được tạo bằng sequential boosting). Tuy nhiên, có thể tạo ensemble theo những cách khác, chẳng hạn như **voting ensemble** hoặc **stacked generalization (stacking)**. Ý tưởng chính là các mô hình khác nhau có thể nắm bắt những mẫu khác nhau hoặc có những điểm yếu khác nhau; bằng cách kết hợp chúng, ta có thể **bù đắp lỗi của từng mô hình bằng điểm mạnh của mô hình khác**.<sup>[[12]](#references)</sup>

-   **Voting Ensemble:** Với một bộ phân loại voting đơn giản, chúng ta huấn luyện nhiều mô hình đa dạng (chẳng hạn logistic regression, decision tree và SVM), rồi để chúng bỏ phiếu cho dự đoán cuối cùng (phân loại bằng cách lấy đa số phiếu). Nếu gán trọng số cho các phiếu (ví dụ: trọng số cao hơn cho mô hình chính xác hơn), ta có voting có trọng số. Cách này thường cải thiện hiệu suất khi các mô hình riêng lẻ có chất lượng khá tốt và hoạt động độc lập -- ensemble giảm nguy cơ một mô hình mắc lỗi, vì các mô hình khác có thể sửa lỗi đó. Cách này giống như tham khảo ý kiến của một hội đồng chuyên gia thay vì chỉ có một ý kiến.

-   **Stacking (Stacked Ensemble):** Stacking tiến thêm một bước. Thay vì bỏ phiếu đơn giản, phương pháp này huấn luyện một **meta-model** để **học cách kết hợp tốt nhất các dự đoán** của những mô hình cơ sở. Ví dụ, bạn huấn luyện 3 bộ phân loại khác nhau (base learner), rồi đưa đầu ra (hoặc xác suất) của chúng làm đặc trưng cho một meta-classifier (thường là mô hình đơn giản như logistic regression), để mô hình này học cách kết hợp chúng tối ưu. Meta-model được huấn luyện trên tập validation hoặc bằng cross-validation để tránh overfitting. Stacking thường có thể vượt trội hơn voting đơn giản vì nó học được *nên tin cậy mô hình nào hơn trong từng trường hợp*. Trong an ninh mạng, một mô hình có thể phát hiện network scan tốt hơn, trong khi mô hình khác phát hiện malware beaconing tốt hơn; mô hình stacking có thể học cách dựa vào từng mô hình một cách phù hợp.

Các ensemble, dù dùng voting hay stacking, thường **tăng độ chính xác** và độ bền vững. Nhược điểm là độ phức tạp tăng lên và đôi khi giảm khả năng diễn giải (dù một số phương pháp ensemble như lấy trung bình các decision tree vẫn có thể cung cấp một số thông tin, chẳng hạn về feature importance). Trên thực tế, nếu các ràng buộc vận hành cho phép, sử dụng ensemble có thể giúp tăng tỷ lệ phát hiện. Nhiều giải pháp chiến thắng trong các thử thách an ninh mạng (và các cuộc thi Kaggle nói chung) sử dụng kỹ thuật ensemble để cải thiện hiệu suất thêm một chút nữa.

<details>
<summary>Ví dụ -- Voting Ensemble để phát hiện phishing:</summary>
Để minh họa model stacking, hãy kết hợp một số mô hình đã thảo luận trên tập dữ liệu phishing. Chúng ta sẽ dùng logistic regression, decision tree và k-NN làm base learner, đồng thời dùng Random Forest làm meta-learner để tổng hợp các dự đoán của chúng. Meta-learner sẽ được huấn luyện trên đầu ra của các base learner (dùng cross-validation trên tập huấn luyện). Chúng ta kỳ vọng mô hình stacking sẽ có hiệu suất ngang bằng hoặc nhỉnh hơn một chút so với các mô hình riêng lẻ.

```python
import pandas as pd
from sklearn.datasets import fetch_openml
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.ensemble import StackingClassifier, RandomForestClassifier
from sklearn.metrics import (accuracy_score, precision_score,
                             recall_score, f1_score, roc_auc_score)

# ──────────────────────────────────────────────
# 1️⃣  LOAD DATASET (OpenML id 4534)
# ──────────────────────────────────────────────
data = fetch_openml(data_id=4534, as_frame=True)     # “PhishingWebsites”
df   = data.frame

# Target mapping:  1 → legitimate (0),   0/‑1 → phishing (1)
y = (df["Result"].astype(int) != 1).astype(int)
X = df.drop(columns=["Result"])

# Train / test split (stratified to keep class balance)
X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y)

# ──────────────────────────────────────────────
# 2️⃣  DEFINE BASE LEARNERS
#     • LogisticRegression and k‑NN need scaling ➜ wrap them
#       in a Pipeline(StandardScaler → model) so that scaling
#       happens inside each CV fold of StackingClassifier.
# ──────────────────────────────────────────────
base_learners = [
    ('lr',  make_pipeline(StandardScaler(),
                          LogisticRegression(max_iter=1000,
                                             solver='lbfgs',
                                             random_state=42))),
    ('dt',  DecisionTreeClassifier(max_depth=5, random_state=42)),
    ('knn', make_pipeline(StandardScaler(),
                          KNeighborsClassifier(n_neighbors=5)))
]

# Meta‑learner (level‑2 model)
meta_learner = RandomForestClassifier(n_estimators=50, random_state=42)

stack_model = StackingClassifier(
    estimators      = base_learners,
    final_estimator = meta_learner,
    cv              = 5,        # 5‑fold CV to create meta‑features
    passthrough     = False     # only base learners’ predictions go to meta‑learner
)

# ──────────────────────────────────────────────
# 3️⃣  TRAIN ENSEMBLE
# ──────────────────────────────────────────────
stack_model.fit(X_train, y_train)

# ──────────────────────────────────────────────
# 4️⃣  EVALUATE
# ──────────────────────────────────────────────
y_pred = stack_model.predict(X_test)
y_prob = stack_model.predict_proba(X_test)[:, 1]   # P(phishing)

print(f"Accuracy : {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall   : {recall_score(y_test, y_pred):.3f}")
print(f"F1‑score : {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC  : {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy : 0.954
Precision: 0.951
Recall   : 0.946
F1‑score : 0.948
ROC AUC  : 0.992
"""
```
Stacked ensemble tận dụng những thế mạnh bổ trợ cho nhau của các mô hình cơ sở. Ví dụ, logistic regression có thể xử lý các khía cạnh tuyến tính của dữ liệu, decision tree có thể nắm bắt những tương tác cụ thể giống như quy tắc, còn k-NN có thể hoạt động tốt trong các vùng lân cận cục bộ của không gian đặc trưng. Meta-model (ở đây là random forest) có thể học cách gán trọng số cho các đầu vào này. Các chỉ số thu được thường cho thấy sự cải thiện (dù nhỏ) so với chỉ số của từng mô hình đơn lẻ. Trong ví dụ phishing của chúng ta, nếu riêng logistic đạt F1 là 0.95 và tree đạt 0.94, thì stack có thể đạt 0.96 nhờ bù đắp những điểm mà mỗi mô hình mắc lỗi.

Các phương pháp ensemble như vậy minh họa nguyên lý *"kết hợp nhiều mô hình thường giúp khả năng tổng quát hóa tốt hơn"*.<sup>[[12]](#references)</sup> Trong an ninh mạng, nguyên lý này có thể được triển khai bằng cách sử dụng nhiều engine phát hiện (một engine có thể dựa trên rule, một engine dùng machine learning, một engine dựa trên anomaly), sau đó thêm một lớp tổng hợp các cảnh báo của chúng -- về bản chất là một dạng ensemble -- để đưa ra quyết định cuối cùng với độ tin cậy cao hơn. Khi triển khai các hệ thống như vậy, cần cân nhắc độ phức tạp tăng thêm và đảm bảo ensemble không trở nên quá khó quản lý hoặc giải thích. Tuy nhiên, xét về độ chính xác, ensemble và stacking là những công cụ mạnh mẽ để cải thiện hiệu suất mô hình.

</details>

Các phương pháp neural network được mô tả trong [trang deep-learning](AI-Deep-Learning.md) có thể bổ trợ cho những mô hình cổ điển này trong việc phát hiện xâm nhập khi bộ dữ liệu và ngân sách tính toán cho phép chấp nhận độ phức tạp bổ sung.<sup>[[13]](#references)</sup>

## References

- [1] [AI và Machine Learning trong an ninh mạng - zvelo](https://zvelo.com/ai-and-machine-learning-in-cybersecurity/)
- [2] [Giải thích về Linear Regression - Medium](https://medium.com/@chaandram/linear-regression-explained-28d5bf1934ae)
- [3] [Logistic Regression - Medium](https://madhuramiah.medium.com/logistic-regression-6e55553cc003)
- [4] [Sohail Ahmed Khan, Wasiq Khan, Abir Hussain - "Phân loại các cuộc tấn công phishing và website bằng Machine Learning và nhiều bộ dữ liệu (Phân tích so sánh)"](https://arxiv.org/pdf/2101.02552)
- [5] [Decision Tree - GeeksforGeeks](https://www.geeksforgeeks.org/decision-tree-introduction-example/)
- [6] [Reena Singh Rajput, Sanjay Agrawal - "Phát hiện tấn công từ chối dịch vụ bằng bộ phân loại Random Forest với Information Gain"](https://rjwave.org/ijedr/viewpaperforall.php?paper=IJEDR1703132)
- [7] [Raisa Abedin Disha, Sajjad Waheed - "Phân tích hiệu suất của các mô hình machine learning cho hệ thống phát hiện xâm nhập bằng kỹ thuật chọn đặc trưng Gini Impurity-based Weighted Random Forest (GIWRF)"](https://cybersecurity.springeropen.com/articles/10.1186/s42400-021-00103-8)
- [8] [Support Vector Machine là gì? - IBM](https://www.ibm.com/think/topics/support-vector-machine)
- [9] [Lọc spam bằng Naive Bayes - Wikipedia](https://en.m.wikipedia.org/wiki/Naive_Bayes_spam_filtering)
- [10] [k-Nearest Neighbors (KNN) là gì? - IBM](https://www.ibm.com/think/topics/knn)
- [11] [Giải thích GBDT: LightGBM, XGBoost và CatBoost hoạt động như thế nào - Medium](https://medium.com/@rupalipatelkvc/gbdt-demystified-how-lightgbm-xgboost-and-catboost-work-9479b7262644)
- [12] [Ensemble Learning: Cải thiện hiệu suất mô hình bằng cách kết hợp các thế mạnh - Medium](https://medium.com/@sarahzouinina/ensemble-learning-boosting-model-performance-by-combining-strengths-02e56165b901)
- [13] [Deep Learning cải thiện hệ thống phát hiện xâm nhập như thế nào](https://cybersecurity-magazine.com/how-deep-learning-enhances-intrusion-detection-systems/)
{{#include ../banners/hacktricks-training.md}}
