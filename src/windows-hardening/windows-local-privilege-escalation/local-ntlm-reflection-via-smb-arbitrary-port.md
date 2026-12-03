# <span class="translation-source-anchor" id="local-ntlm-reflection-via-smb-arbitrary-port"></span>Локална NTLM рефлексија преко произвољног SMB порта

{{#include ../../banners/hacktricks-training.md}}

У новијим верзијама оперативног система Windows уведена је **подршка SMB клијента за алтернативне TCP портове**. Ова функција може да се злоупотреби за претварање **локалне NTLM аутентификације** у **локално подизање привилегија до нивоа SYSTEM** ако нападач може да:<sup>[[1]](#references)</sup>

1. Отвори SMB везу са слушаоцем под контролом нападача на **порту који није 445**
2. Одржи ту TCP везу активном
3. Наведе **локалног клијента са повишеним привилегијама** да приступи **истој путањи SMB дељеног ресурса**
4. Проследи насталу **локалну NTLM аутентификацију** назад стварној SMB услузи на машини

Ово је основни механизам рањивости **CVE-2026-24294**, отклоњене у **марту 2026.**<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="why-it-works"></span>Зашто функционише

Старији трик рефлексије CMTI / серијализованог SPN-а обрађен је овде:

{{#ref}}
../ntlm/README.md
{{#endref}}

Ова новија варијанта **не** захтева маршаловано име хоста. Уместо тога, злоупотребљава два понашања SMB клијента:<sup>[[1]](#references)</sup>

- **Подршка за алтернативне портове** у издањима **Windows 11 24H2** и **Windows Server 2025**, доступна корисницима преко `net use \\host\share /tcpport:<port>`
- **Поновна употреба SMB везе / мултиплексирање**, при чему се више аутентификованих сесија може одвијати преко исте TCP везе

То значи да корисник са ниским привилегијама може најпре да успостави TCP везу од SMB клијента до SMB сервера нападача на порту са високим бројем, а затим да наведе привилеговану услугу да приступи **потпуно истој UNC путањи**. Ако Windows одлучи да поново употреби постојећу TCP везу, привилегована NTLM размена биће послата преко транспорта под контролом нападача и може се проследити локалном SMB серверу.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="preconditions"></span>Предуслови

- Циљни систем подржава алтернативне SMB портове:<sup>[[2]](#references)</sup>
  - **Windows 11 24H2** или новији
  - **Windows Server 2025** или новији
- Нападач може да покрене локални или удаљени SMB сервер на изабраном порту са високим бројем
- Нападач може да наведе привилеговану услугу да приступи UNC путањи
- Привилегована аутентификација мора бити **локална NTLM аутентификација**
- Циљни систем мора бити подложан прослеђивању:<sup>[[1]](#references)</sup>
  - Synacktiv је пријавио да је подразумевано функционисало на систему **Windows Server 2025**
  - Њихов ланац напада **није** функционисао на систему **Windows 11 24H2** , јер је тамо подразумевано наметнуто потписивање одлазног SMB саобраћаја

## <span class="translation-source-anchor" id="userland-and-internals"></span>Korisnički prostor i interne pojedinosti

Iz komandne linije, funkcija deluje jednostavno:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Programski, klijent koristi `WNetAddConnection4W` sa nedokumentovanim podacima `lpUseOptions`. Relevantna opcija je `TraP` (parametri transporta), koja na kraju stiže do SMB klijenta u jezgru preko FSCTL-a, gde je obrađuje `mrxsmb`.<sup>[[1]](#references)[[3]](#references)</sup>

Važne praktične napomene:<sup>[[1]](#references)</sup>

- **UNC sintaksa i dalje nema polje za port**
- **`net use` važi za sesiju prijavljivanja**
- Zaobilaženje i dalje funkcioniše jer su **TCP veza i SMB sesija zasebni objekti**
- Obavezno je ponovo koristiti **istu putanju do deljenog resursa** ako eksploatacija zavisi od toga da SMB klijent ponovo upotrebi prethodno uspostavljenu TCP vezu

## <span class="translation-source-anchor" id="exploitation-flow"></span>Tok eksploatacije

### <span class="translation-source-anchor" id="1-create-the-attacker-controlled-smb-transport"></span>1. Uspostavite SMB transport pod kontrolom napadača

Pokrenite SMB server na portu sa visokim brojem i naterajte Windows da se poveže s njim:

```cmd
net use \\192.168.56.3\share /tcpport:12345
```

Server može da prihvati bilo koji par akreditiva koji vi odredite, na primer `user:user`. Cilj ovog koraka još nije eskalacija privilegija, već samo da SMB klijent operativnog sistema Windows otvori i zadrži TCP vezu sa vašim osluškivačem kako bi mogla ponovo da se upotrebi.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2-coerce-a-privileged-service-to-the-same-unc-path"></span>2. Naterajte privilegovanu uslugu da koristi istu UNC putanju

Primenite mehanizam za prinudu, kao što je **PetitPotam** , na **istu** putanju `\\192.168.56.3\share`. Ako je prinudno pokrenuti klijent privilegovan, a ciljano ime je lokalno (`localhost` ili lokalna IP adresa/ime računara), Windows obavlja **lokalnu NTLM autentifikaciju**.

Pošto se TCP veza ponovo koristi, ta privilegovana NTLM razmena stiže do SMB usluge napadača, umesto direktno do pravog lokalnog SMB servera.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="3-relay-the-privileged-authentication-back-to-local-smb"></span>3. Prenesite privilegovanu autentifikaciju nazad do lokalnog SMB servera

SMB usluga pod kontrolom napadača prosleđuje privilegovanu NTLM razmenu alatu `ntlmrelayx.py`, koji je prosleđuje stvarnom SMB osluškivaču na računaru i uspostavlja sesiju kao `NT AUTHORITY\SYSTEM`.<sup>[[1]](#references)</sup>

Uobičajeni alati navedeni u javno dostupnom opisu:<sup>[[1]](#references)</sup>

- `smbserver.py` na prilagođenom portu za prijem privilegovane autentifikacije preko ponovo upotrebljene TCP veze
- `ntlmrelayx.py` za prosleđivanje uhvaćenog NTLM-a lokalnom SMB serveru
- `PetitPotam.exe` ili drugi mehanizam za prinudu kojim se pokreće privilegovana autentifikacija

## <span class="translation-source-anchor" id="operator-notes"></span>Napomene za operatera

- Ovo je tehnika za **lokalnu eskalaciju privilegija** , a ne generički trik za udaljeno prosleđivanje<sup>[[1]](#references)</sup>
- SMB usluga pod kontrolom napadača mora da obradi privilegovanu autentifikaciju na **istoj TCP vezi** koja je prvobitno korišćena za montiranje deljenog resursa<sup>[[1]](#references)</sup>
- Ако присилно успостављен приступ погоди **другачију путању дељења**, Windows може да успостави другу везу и ланац се прекида<sup>[[1]](#references)</sup>
- Захтеви за SMB потписивање могу да онемогуће релеј чак и када корак са произвољним портом функционише<sup>[[1]](#references)</sup>
- Ако имате само Kerberos материјал или не можете да присилите локални NTLM, ова варијанта није довољна<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="detection-and-hardening"></span>Otkrivanje i ojačavanje zaštite

- Инсталирајте закрпу за **CVE-2026-24294** из **мартовског Patch Tuesday-а 2026.**<sup>[[4]](#references)</sup>
- Пратите употребу команди `net use` или `New-SmbMapping` са **неподразумеваним SMB портовима**<sup>[[1]](#references)</sup>
- Упозоравајте на неуобичајен одлазни SMB са радних станица или сервера ка **високим TCP портовима**<sup>[[1]](#references)</sup>
- Проверите могућности за изазивање аутентификације, као што су окидачи **EFSRPC / у стилу PetitPotam-а** <sup>[[1]](#references)</sup>
- Где је могуће, примените SMB потписивање; Synacktiv посебно напомиње да је оно блокирало њихов релеј на систему Windows 11 24H2<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Synacktiv — Заобилажење ублажавања рефлексије Windows аутентификације ради добијања SYSTEM љуски — 1. део](https://www.synacktiv.com/en/publications/bypassing-windows-authentication-reflection-mitigations-for-system-shells-part-1.html)
- [2] [Microsoft Learn — Конфигурисање алтернативних SMB портова за Windows Server 2025](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ports)
- [3] [Microsoft Learn — WNetAddConnection4W](https://learn.microsoft.com/en-us/windows/win32/api/winnetwk/nf-winnetwk-wnetaddconnection4w)
- [4] [MSRC — CVE-2026-24294](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-24294)

{{#include ../../banners/hacktricks-training.md}}
