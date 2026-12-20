# <span class="translation-source-anchor" id="industrial-control-systems-hacking"></span>Hakovanje industrijskih upravljačkih sistema

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="about-this-section"></span>O ovom odeljku

Ovaj odeljak predstavlja komponente, arhitekture i protokole industrijskih upravljačkih sistema (ICS), kao i metode procene bezbednosti. ICS je deo šire oblasti operativne tehnologije (OT): programabilnih sistema i uređaja koji nadgledaju fizičke procese ili izazivaju promene u njima. Uobičajeni primeri obuhvataju sisteme za nadzor, upravljanje i prikupljanje podataka (SCADA), distribuirane upravljačke sisteme (DCS) i programabilne logičke kontrolere (PLC).<sup>[[1]](#references)</sup>

Bezbednosni rad u ovim okruženjima mora da uzme u obzir zahteve koji se razlikuju od onih u konvencionalnoj IT oblasti, uključujući bezbednost procesa, pouzdanost, dostupnost, deterministički rad i životni vek opreme. Tehnički ispravna bezbednosna mera i dalje može biti neprikladna ako ometa fizički proces, zato testiranje i otklanjanje problema treba uskladiti sa vlasnikom sistema i operativnim osobljem.<sup>[[1]](#references)</sup>

Kompromitovanje ili slučajni prekid rada mogu zaustaviti proizvodnju, oštetiti opremu, izazvati ispuštanje opasnih materija, ugroziti životnu sredinu ili dovesti do povreda i gubitka života. Upravo zbog mogućih fizičkih posledica, razumevanje kontrolisanog procesa i njegovih bezbednih radnih granica mora prethoditi aktivnom testiranju.<sup>[[1]](#references)</sup>

Mnogi OT sistemi i dalje koriste zastarele operativne sisteme, aplikacije i protokole jer oprema ima dug vek trajanja, a izmene zahtevaju operativno testiranje i testiranje bezbednosti. Neki protokoli su projektovani bez savremenih mehanizama za autentifikaciju ili šifrovanje, a mogućnosti instaliranja zakrpa mogu biti ograničene podrškom dobavljača ili terminima održavanja; tamo gde direktna nadogradnja nije izvodljiva, primenite segmentaciju, kontrolu pristupa i nadzor kao kompenzacione mere.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="assessment-priorities"></span>Prioriteti procene

Počnite od razumevanja kontrolisanog procesa, granica sistema, topologije mreže, sredstava, tokova podataka, odnosa poverenja i spoljnih veza. Slični tipovi uređaja mogu imati različite funkcije na različitim lokacijama, zato nemojte pretpostavljati da se arhitektura ili model uticaja jednog sistema mogu primeniti na drugi.<sup>[[1]](#references)</sup>

Kad god je moguće, dajte prednost pasivnom otkrivanju i postojećoj inženjerskoj dokumentaciji. Svako aktivno skeniranje ili iskorišćavanje ranjivosti treba da se sprovodi prema odobrenom planu testiranja kojim su definisani bezbednosna ograničenja, termini održavanja, procedure oporavka i uslovi za prekid. Nalaze treba proceniti i sa stanovišta uticaja na sajber-bezbednost i mogućih posledica po fizički proces.<sup>[[1]](#references)</sup>

Isto znanje o arhitekturi pomaže i u odbrambenim aktivnostima, kao što su popis sredstava, segmentacija mreže, nadzor, odgovor na incidente i upravljanje ranjivostima zasnovano na riziku.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Zloupotreba nadzornog kontrolera za hlađenje

Upravljač rashladnog sistema koordinira rad kompresorskih i rashladnih kontrolera, ali sam ne hladi rashladne vitrine. Zato pristup njegovom interfejsu za upravljanje može omogućiti kontrolu nad mnogim podređenim uređajima putem uobičajene distribucije konfiguracije. To se razlikuje od promene podešavanja jednog termostata ili direktnog upravljanja kompresorom.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Prijava pomoću koda izvedenog iz datuma za održavanje

Na pogođenim Danfoss upravljačima sistema, alternativna XML prijava prihvata kod izveden iz datuma kontrolera umesto lozinke naloga.<sup>[[2]](#references)[[3]](#references)</sup> Na modelima SM800 i SC255, Synacktiv je pratio atribute `eds_only` i `quantum_only` kroz funkcije `xml_load_file` i `check_authorize` do funkcije `check_code_of_day`. Његов саветодавни билтен такође показује да `read_date_time` на `xml.cgi` открива датум контролера без аутентификације.<sup>[[2]](#references)</sup> Claroty је пронашао одговарајући пут `getauth` на AK-SM 800A, али је редиговао атрибуте који покрећу функцију; не треба претпостављати да називи атрибута са старијих модела функционишу на тој платформи.<sup>[[3]](#references)</sup>

Synacktiv документује неаутентификовани упит за датум на следећи начин:<sup>[[2]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Код не садржи тајну специфичну за уређај: реконструисање алгоритма из [фирмвера](../hardware-physical-access/firmware-analysis/) може да доведе до добијања акредитива важећег за датум за уређаје са истом рањивом имплементацијом.<sup>[[2]](#references)[[3]](#references)</sup> Прво потврдите модел и фирмвер. Сам одговор са датумом не доказује да је алтернативна пријава доступна нити да је сесија успостављена.

### <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Масовна конфигурација и злоупотреба грејача за одлеђивање

Након стицања административног приступа, утврдите који су ормари повезани са системским менаџером и да ли његова функција дистрибуције конфигурације може да их ажурира истовремено. Промена задате вредности температуре ормара обично га загрева само до собне температуре. За загревање изнад температуре околине користи се електрични грејач испаривача контролера ормара: током одлеђивања хлађење се зауставља, а грејач ради док сензор или тајмер не прекине циклус. Променом метода одлеђивања, распореда, температуре завршетка и временског ограничења, грејач уместо тога може остати укључен. Менаџер може да дистрибуира те промене на велики број ормара и да потисне повезане аларме, претварајући један надзорни систем са компромитованим приступом у промену процеса у целој продавници.<sup>[[4]](#references)</sup>

Ово је опасност по физички процес, а не безбедан доказ концепта за систем у раду. Тамо где постоје, термички прекидачи могу ограничити рад грејача, али непрекидан рад и даље може прегрејати већ ослабљен електрични спој. Конфигурацију и утицај проверавајте само у одобреној лабораторији или у складу са планом оператера за безбедност процеса.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="protocol-entry-points"></span>Улазне тачке протокола

Поглавља о тестирању специфичном за протокол налазе се у одељку Мрежне услуге; изаберите протокол уочен на циљном систему уместо да овај преглед процене OT окружења сматрате заменом за провере његових услуга:

- [Otkrivanje i lažno predstavljanje servisa DDS/RTPS](../network-services-pentesting/dds-rtps-security.md#ddsrtps-attack-surface) obuhvata granice poverenja učesnika, tema i servisnih prolaza u robotici i drugim sistemima u realnom vremenu.
- [Modbus (TCP и серијске варијанте)](../network-services-pentesting/pentesting-modbus.md) обрађује кодове функција и приступ регистрима.
- [IEC 61850 MMS](../network-services-pentesting/102-pentesting-iec-61850-mms.md) обрађује MMS услугу и повезани GOOSE/SV саобраћај.
- [IEC 60870-5-104](../network-services-pentesting/2404-pentesting-iec-60870-5-104.md) обрађује пописивање услуга и контролне тачке.
- [DNP3](../network-services-pentesting/20000-pentesting-dnp3.md) обрађује кодове функција и семантику управљања.
- [EtherNet/IP (CIP)](../network-services-pentesting/44818-ethernetip.md) обрађује идентитет уређаја и пописивање CIP-а.
- [PROFINET IO](../network-services-pentesting/pentesting-profinet.md) обрађује DCP, RT и CM-RPC.
- [OPC UA](../network-services-pentesting/4840-pentesting-opc-ua.md) обрађује услугу размене индустријских података.
- [BACnet](../network-services-pentesting/47808-udp-bacnet.md) обухвата управљачке мреже за аутоматизацију зграда.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [NIST SP 800-82 Rev. 3 — Водич за безбедност оперативне технологије (OT)](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [2] [Synacktiv — Заобилажење аутентификације у системима Danfoss System-Managers SM800 и SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [3] [Claroty Team82 — Замрзните контролер, одмрзните храну](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [4] [Pen Test Partners — Не треба вам држава да бисте загрејали фрижидер](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
