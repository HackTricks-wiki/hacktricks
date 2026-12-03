# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>macOS напад на xpc_connection_get_audit_token

{{#include ../../../../../../banners/hacktricks-training.md}}

**За више информација погледајте оригиналну објаву:** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/). Ово је сажетак:<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mach-messages-basic-info"></span>Основне информације о Mach порукама

Ако не знате шта су Mach поруке, почните тако што ћете погледати ову страницу:


{{#ref}}
../../
{{#endref}}

За сада запамтите следеће ([дефиниција одавде](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>\
Mach поруке се шаљу преко _mach порта_, који је канал за комуникацију **са једним примаоцем и више пошиљалаца** , уграђен у Mach језгро. **Више процеса може да шаље поруке** на Mach порт, али у сваком тренутку **само један процес може да их чита**. Као и дескрипторе датотека и сокете, Mach портове додељује и њима управља језгро, а процеси виде само цео број који могу да употребе да језгру покажу који од својих Mach портова желе да користе.

## <span class="translation-source-anchor" id="xpc-connection"></span>XPC веза

Ако не знате како се успоставља XPC веза, погледајте:


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>Сажетак рањивости

Важно је да знате да је **XPC апстракција веза један-на-један**, али се заснива на технологији која **може да има више пошиљалаца, па:**

- Mach портови имају једног примаоца и **више пошиљалаца**.
- Ревизијски токен XPC везе је токен ревизије **копиран из најскорије примљене поруке**.
- Добијање **ревизијског токена** XPC везе је кључно за многе **безбедносне провере**.<sup>[[1]](#references)</sup>

Иако претходна ситуација делује обећавајуће, постоје сценарији у којима то неће изазвати проблеме ([однекле](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>

- Ревизијски токени се често користе за проверу овлашћења, како би се одлучило да ли да се веза прихвати. Пошто се то обавља слањем поруке сервисном порту, **веза још није успостављена**. Додатне поруке на овом порту биће обрађене само као нови захтеви за успостављање везе. Дакле, **провере пре прихватања везе нису рањиве** (то такође значи да је ревизијски токен у оквиру `-listener:shouldAcceptNewConnection:` безбедан). Стога **тражимо XPC везе које проверавају конкретне радње**.
- Обрађивачи XPC догађаја извршавају се синхроно. То значи да обрада догађаја за једну поруку мора да се заврши пре позивања обрађивача за следећу поруку, чак и у истовременим редовима за отпрему. Дакле, унутар **обрађивача XPC догађаја ревизијски токен не могу да препишу** друге уобичајене поруке (које нису одговор!).<sup>[[1]](#references)</sup>

На два различита начина ово би могло да се искористи:

1. Variant1:
   - **Нападачки програм** се **повезује** са сервисом **A** и сервисом **B**
     - Servis **B** može da pozove **privilegovanu funkcionalnost** u servisu A koju korisnik ne može
   - Servis **A** poziva **`xpc_connection_get_audit_token`** dok _**nije**_ unutar **rukovaoca događajima** za vezu u okviru **`dispatch_async`**.
     - Dakle, **drugačija** poruka može da **prepiše Audit Token** jer se asinhrono šalje izvan rukovaoca događajima.
   - Eksploatacija prosleđuje **servisu B pravo SEND za servis A**.
     - Dakle, servis **B** će zapravo **slati** **poruke** servisu **A**.
   - **Eksploatacija** pokušava da **pozove** **privilegovanu radnju.** U RC-u servis **A** **proverava** ovlašćenje za ovu **radnju** dok je **servis B prepisao Audit Token** (čime se eksploataciji omogućava pristup za pozivanje privilegovane radnje).
2. Varijanta 2:
   - Servis **B** može da pozove **privilegovanu funkcionalnost** u servisu A koju korisnik ne može
   - Eksploatacija se povezuje sa **servisom A** , koji **šalje** eksploataciji **poruku koja očekuje odgovor** na određenom **replay** **portu**.
   - Eksploatacija šalje servisu **B** poruku, prosleđujući **taj port za odgovor**.
   - Kada servis **B odgovori**, on š**alje poruku servisu A**, **dok** **eksploatacija** šalje drugu **poruku servisu A** pokušavajući da **dođe do privilegovane funkcionalnosti** i očekujući da odgovor servisa B prepiše Audit Token u pravom trenutku (trka za resurse).

## Varijanta 1: pozivanje xpc_connection_get_audit_token izvan rukovaoca događajima <a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Scenario:

- Dve mach usluge **`A`** i **`B`** na koje možemo oboje da se povežemo (na osnovu profila песка и провера овлашћења пре прихватања везе).
- _**A**_ мора да има **проверu овлашћења** за одређену радњу коју **`B`** може да обави (али наша апликација не може).
  - На пример, ако B има нека **права** или ради као **root**, може да му буде дозвољено да затражи од A да изврши привилеговану радњу.
- За ову проверу овлашћења, **`A`** асинхроно прибавља токен ревизије, на пример позивом `xpc_connection_get_audit_token` из **`dispatch_async`**.

> [!CAUTION]
> У овом случају нападач би могао да изазове **трку за ресурсе** и направи **експлоатацију** која **тражи од A да изврши радњу** више пута, док истовремено приморава **B да шаље поруке ка `A`**. Када је RC **успешан**, **ревизиони токен** сервиса **B** биће копиран у меморију **док** A обрађује захтев наше **експлоатације** **обрађује** , чиме јој се даје **приступ привилегованој радњи коју само B може да затражи**.

То се догодило са **`A`** као `smd` и **`B`** као `diagnosticd`. Функција [`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc) из smb може да се користи за инсталирање новог привилегованог помоћног алата (као **root**). Ако **процес који ради као root контактира** **smd**, неће се вршити никакве друге провере.

Зато је услуга **B** **`diagnosticd`** , јер ради као **root** и може да се користи за **надгледање** процеса, па ће, када надгледање почне, **слати више порука у секунди.**

Да бисте извели напад:

1. Успоставите **везу** са услугом под називом `smd` користећи стандардни XPC протокол.
2. Успоставите секундарну **везу** са `diagnosticd`. За разлику од уобичајеног поступка, уместо креирања и слања два нова mach порта, право слања клијентског порта замењује се дупликатом **права слања** повезаног са везом `smd`.
3. Као резултат, XPC поруке могу да се проследе услузи `diagnosticd`, али се одговори услуге `diagnosticd` преусмеравају ка `smd`. Услузи `smd` изгледа као да поруке и корисника и услуге `diagnosticd` потичу са исте везе.

![Слика која приказује ток експлоатације](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. Следећи корак подразумева да се услузи `diagnosticd` наложи да започне надгледање изабраног процеса (потенцијално самог корисниковог процеса). Истовремено се услузи `smd` шаље поплава уобичајених порука типа 1004. Циљ је да се инсталира алат са повишеним привилегијама.
5. Ова радња покреће стање трке у функцији `handle_bless`. Време је пресудно: позив функције `xpc_connection_get_pid` мора да врати PID корисниковог процеса (јер се привилеговани алат налази у пакету корисникове апликације). Међутим, функција `xpc_connection_get_audit_token`, конкретно у потпрограму `connection_is_authorized`, мора да користи ревизиони токен који припада услузи `diagnosticd`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>Варијанта 2: прослеђивање одговора

У окружењу XPC-а (међупроцесна комуникација), иако се руковаоци догађајима не извршавају истовремено, обрада порука са одговором има специфично понашање. Конкретно, постоје два различита начина слања порука које очекују одговор:

1. **`xpc_connection_send_message_with_reply`**: Овде се XPC порука прима и обрађује у наменском реду.
2. **`xpc_connection_send_message_with_reply_sync`**: Насупрот томе, овом методом XPC порука се прима и обрађује у тренутном реду диспечера.

Ова разлика је пресудна јер омогућава да се **пакети одговора рашчлањују истовремено са извршавањем XPC руковаоца догађајима**. Важно је напоменути да `_xpc_connection_set_creds` користи закључавање да би спречио делимично преписивање ревизионог токена, али ту заштиту не примењује на цео објекат везе. Због тога настаје рањивост која омогућава замену ревизионог токена у периоду између рашчлањивања пакета и извршавања његовог руковаоца догађајима.

Да би се ова рањивост искористила, потребно је следеће подешавање:

- Две mach услуге, означене као **`A`** и **`B`**, од којих обе могу да успоставе везу.
- Услуга **`A`** треба да садржи проверу ауторизације за одређену радњу коју може да изврши само **`B`** (корисникова апликација не може).
- Услуга **`A`** треба да пошаље поруку за коју се очекује одговор.
- Корисник може да пошаље поруку сервису **`B`** , који ће на њу одговорити.

Процес експлоатације обухвата следеће кораке:

1. Сачекајте да сервис **`A`** пошаље поруку која очекује одговор.
2. Уместо да се директно одговори сервису **`A`**, отима се порт за одговор и користи за слање поруке сервису **`B`**.
3. Затим се шаље порука која покреће забрањену радњу, уз очекивање да ће бити обрађена истовремено са одговором сервиса **`B`**.<sup>[[1]](#references)</sup>

У наставку је визуелни приказ описаног сценарија напада:

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="discovery-problems"></span>Проблеми при откривању

- **Потешкоће при проналажењу инстанци**: Било је тешко пронаћи инстанце коришћења функције `xpc_connection_get_audit_token`, и статички и динамички.
- **Методологија**: За пресретање функције `xpc_connection_get_audit_token` коришћен је Frida, уз филтрирање позива који нису потицали из обрађивача догађаја. Међутим, овај метод је био ограничен на процес у који је уметнута кука и захтевао је активну употребу.
- **Алати за анализу**: Алати као што су IDA/Ghidra коришћени су за испитивање доступних Mach сервиса, али је тај процес дуго трајао и био је додатно отежан позивима који укључују дељену кеш меморију dyld-а.
- **Ограничења скриптовања**: Покушаје скриптовања анализе позива функције `xpc_connection_get_audit_token` из блокова `dispatch_async` ометале су потешкоће у рашчлањивању блокова и интеракције са дељеном кеш меморијом dyld-а.<sup>[[1]](#references)</sup>

## Исправка <a href="#the-fix" id="the-fix"></a>

- **Пријављени проблеми**: Apple-у је поднета пријава са описом општих и конкретних проблема уочених у `smd`.
- **Одговор компаније Apple**: Apple је отклонио проблем у `smd` тако што је функцију `xpc_connection_get_audit_token` заменио функцијом `xpc_dictionary_get_audit_token`.<sup>[[1]](#references)[[2]](#references)</sup>
- **Природа исправке**: Функција `xpc_dictionary_get_audit_token` сматра се безбедном јер преузима токен ревизије директно из Mach поруке повезане са примљеном XPC поруком. Међутим, она није део јавног API-ја, као ни функција `xpc_connection_get_audit_token`.
- **Изостанак шире исправке**: Није јасно зашто Apple није увео свеобухватнију исправку, као што је одбацивање порука које се не подударају са сачуваним токеном ревизије везе. Један од могућих разлога јесте то што се токен ревизије у неким ситуацијама може легитимно променити (нпр. при употреби функције `setuid`).
- **Тренутно стање**: Проблем и даље постоји у iOS-у 17 и macOS-у 14, што отежава његово откривање и разумевање.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>Проналажење рањивих путања кода у пракси (2024–2025)

При провери XPC сервиса у потрази за овом класом грешака, усредсредите се на ауторизацију која се обавља изван обрађивача догађаја поруке или истовремено са обрадом одговора.

Смернице за статичку тријажу:
- Потражите позиве функције `xpc_connection_get_audit_token` до којих се може доћи из блокова стављених у ред помоћу функција `dispatch_async`/`dispatch_after` или других редова радника који се извршавају изван обрађивача порука.
- Потражите помоћне функције за ауторизацију које мешају стање везано за појединачну везу и стање везано за појединачну поруку (нпр. преузимање PID-а помоћу функције `xpc_connection_get_pid`, а токена ревизије помоћу функције `xpc_connection_get_audit_token`).
- У коду NSXPC проверите да ли се провере обављају у функцији `-listener:shouldAcceptNewConnection:` или, када су у питању провере појединачних порука, да ли имплементација користи токен ревизије конкретне поруке (нпр. речник поруке помоћу функције `xpc_dictionary_get_audit_token` у коду нижег нивоа).

Савети за динамичку тријажу:
- Hookujte `xpc_connection_get_audit_token` i označite pozive čiji korisnički stek ne uključuje putanju isporuke događaja (npr. `_xpc_connection_mach_event`). Primer Frida hook-a:

```javascript
Interceptor.attach(Module.getExportByName(null, 'xpc_connection_get_audit_token'), {
  onEnter(args) {
    const bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
      .map(DebugSymbol.fromAddress).join('\n');
    if (!bt.includes('_xpc_connection_mach_event')) {
      console.log('[!] xpc_connection_get_audit_token outside handler\n' + bt);
    }
  }
});
```

Notes:
- Na macOS-u, instrumentiranje zaštićenih Apple binarnih datoteka može zahtevati isključen SIP ili razvojno okruženje; prednost dajte testiranju sopstvenih verzija ili korisničkih servisa.
- Kod trka u prosleđivanju odgovora (varijanta 2), pratite istovremeno parsiranje paketa odgovora tako što ćete menjati vremenske rasporede poziva `xpc_connection_send_message_with_reply` u odnosu na obične zahteve i proveravati da li se može uticati na efektivni audit token koji se koristi tokom autorizacije.

## <span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>Eksploatacioni mehanizmi koji će vam verovatno biti potrebni

- Podešavanje više pošiljalaca (varijanta 1): uspostavite veze sa A i B; duplicirajte pravo slanja za klijentski port A i upotrebite ga kao klijentski port B, tako da se odgovori od B isporučuju A-u.

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- Otmica odgovora (varijanta 2): preuzmite pravo slanja samo jednom iz zahteva A na čekanju (port za odgovor), zatim pošaljite prilagođenu poruku B-u koristeći taj port za odgovor, tako da B-ov odgovor stigne A-u dok se vaš privilegovani zahtev parsira.

Za ovo je potrebno sastavljanje Mach poruka niskog nivoa za XPC bootstrap i formate poruka; pogledajte uvodne stranice o Mach-u/XPC-u u ovom odeljku za tačan raspored paketa i zastavice.

## <span class="translation-source-anchor" id="useful-tooling"></span>Korisni alati

- Njuškanje XPC saobraćaja/dinamička inspekcija: gxpc (XPC njuškač otvorenog koda) može pomoći u popisivanju veza i posmatranju saobraćaja radi provere podešavanja sa više pošiljalaca i vremenskog rasporeda. Primer: `gxpc -p <PID> --whitelist <service-name>`.
- Klasični dyld interposing za libxpc: umetnite se u `xpc_connection_send_message*` i `xpc_connection_get_audit_token` da biste beležili mesta poziva i stekove tokom testiranja crne kutije.



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Sektor 7 – Ne govorite svi odjednom!Podizanje privilegija na macOS-u lažiranjem audit tokena](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – O bezbednosnom sadržaju macOS Ventura 13.4 (CVE‑2023‑32405)](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

