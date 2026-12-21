# <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Zloupotreba nadzornog kontrolera rashladnog sistema

{{#include ../banners/hacktricks-training.md}}

Za preduslove za bezbednost OT procesa pre aktivne procene, pogledajte [Procena OT/ICS sistema i bezbednost](README.md#assessment-priorities).

Upravljač rashladnog sistema koordinira rad kompresorskih i rashladnih kontrolera, ali sam ne hladi rashladne vitrine. Zato pristup njegovom interfejsu za upravljanje može omogućiti kontrolu nad mnogim podređenim uređajima putem uobičajene distribucije konfiguracije. Ovo se razlikuje od promene jednog termostata ili direktnog upravljanja kompresorom.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Prijava pomoću koda izvedenog iz datuma za održavanje

Na pogođenim Danfoss sistemskim upravljačima, alternativna XML prijava prihvata kôd izveden iz datuma kontrolera umesto lozinke naloga.<sup>[[1]](#references)[[2]](#references)</sup> Na modelima SM800 i SC255, Synacktiv je pratio atribute `eds_only` i `quantum_only` kroz `xml_load_file` i `check_authorize` do `check_code_of_day`. Njihovo bezbednosno upozorenje takođe pokazuje da `read_date_time` na `xml.cgi` otkriva datum kontrolera bez autentifikacije.<sup>[[1]](#references)</sup> Claroty je pronašao odgovarajuću putanju `getauth` na modelu AK-SM 800A, ali je redigovao njene okidačke atribute; ne treba pretpostaviti da nazivi atributa sa starijih modela funkcionišu na toj platformi.<sup>[[2]](#references)</sup>

Synacktiv dokumentuje neautentifikovani upit za datum na sledeći način:<sup>[[1]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Kôd nema tajnu specifičnu za uređaj: rekonstrukcija algoritma iz [firmvera](../hardware-physical-access/firmware-analysis/) može da pruži vremenski važeću pristupnu šifru za uređaje sa istom pogođenom implementacijom.<sup>[[1]](#references)[[2]](#references)</sup> Najpre proverite model i firmver. Сам одговор са датумом не доказује да је алтернативна пријава доступна нити да је сесија успостављена.

## <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Масовна конфигурација и злоупотреба грејача за одлеђивање

Након стицања административног приступа, утврдите који су ормари повезани са системским менаџером и да ли његова функција дистрибуције конфигурације може да их ажурира истовремено. Промена задате вредности температуре ормара обично га загрева само до собне температуре. За загревање изнад температуре околине користи се електрични грејач испаривача контролера ормара: током одлеђивања хлађење се зауставља, а грејач ради док сензор или тајмер не прекине циклус. Променом метода одлеђивања, распореда, температуре завршетка и временског ограничења, грејач уместо тога може остати укључен. Upravljač može da raspodeli te promene na mnoge vitrine i potisne povezana upozorenja, pretvarajući jedan kompromitovan nadzorni sistem u promenu procesa u celom objektu.<sup>[[3]](#references)</sup>

Ово је опасност по физички процес, а не безбедан доказ концепта за систем у раду. Тамо где постоје, термички прекидачи могу ограничити рад грејача, али непрекидан рад и даље може прегрејати већ ослабљен електрични спој. Konfiguraciju i uticaj proveravajte samo u odobrenoj laboratoriji ili u skladu sa planom operatera za bezbednost procesa.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Synacktiv – Zaobilaženje autentifikacije u sistemskim upravljačima Danfoss SM800 i SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [2] [Claroty Team82 - Zamrznite kontroler, odmrznite hranu](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [3] [Pen Test Partners - Ne morate biti nacionalna država da biste zagrejali frižider](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
