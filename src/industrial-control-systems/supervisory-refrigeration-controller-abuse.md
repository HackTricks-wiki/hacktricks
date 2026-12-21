# <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Misbruik van toesighoudende verkoelingbeheerder

{{#include ../banners/hacktricks-training.md}}

Vir OT-prosessveiligheidsvoorvereistes voor aktiewe beoordeling, sien [OT/ICS-beoordeling en veiligheid](README.md#assessment-priorities).

’n Bestuurder vir ’n verkoelingstelsel koördineer kompressor- en kasbeheerders, maar verkoel nie self die kaste nie. Toegang tot sy bestuurskoppelvlak kan dus beheer oor talle ondergeskikte toestelle moontlik maak deur normale konfigurasieverspreiding. Dit verskil daarvan om een termostaat te verander of ’n kompressor direk aan te dryf.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Aanmelding met ’n datumafgeleide onderhoudskode

Op geaffekteerde Danfoss-stelselbestuurders aanvaar ’n alternatiewe XML-aanmelding ’n kode wat van die beheerder se datum afgelei word, in plaas van ’n rekeningwagwoord.<sup>[[1]](#references)[[2]](#references)</sup> Op die SM800 en SC255, het Synacktiv die `eds_only`- en `quantum_only`-kenmerke deur `xml_load_file` en `check_authorize` tot by `check_code_of_day` nagespoor. Die advies wys ook dat `read_date_time` op `xml.cgi` die beheerder se datum sonder verifikasie bekend maak.<sup>[[1]](#references)</sup> Claroty het ’n ooreenstemmende `getauth`-roete op die AK-SM 800A gevind, maar die snellerkenmerke is geredigeer; daar moet nie aangeneem word dat die kenmerkname van die ouer modelle op daardie platform werk nie.<sup>[[2]](#references)</sup>

Synacktiv dokumenteer die datumnavraag sonder verifikasie soos volg:<sup>[[1]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Die kode het geen toestelspesifieke geheim nie: deur die algoritme uit [firmware](../hardware-physical-access/firmware-analysis/) te herwin, kan ’n datumgeldige geloofsbrief verkry word vir toestelle met dieselfde geaffekteerde implementering.<sup>[[1]](#references)[[2]](#references)</sup> Bevestig eers die model en firmware. ’n Datumrespons alleen bewys nie dat die alternatiewe aanmelding beskikbaar is of dat ’n sessie verkry is nie.

## <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Grootskaalse konfigurasie- en ontvriesverwarmermisbruik

Nadat administratiewe toegang verkry is, bepaal watter vertoonkasbeheerders aan die stelselbestuurder gekoppel is en of sy konfigurasieverspreidingsfunksie hulle almal saam kan bywerk. ’n Verandering aan die vertoonkas se stelpunt verhit die kas normaalweg net tot kamertemperatuur. Om dit bo die omgewingstemperatuur te verhit, is die vertoonkasbeheerder se elektriese verdamperontvriesverwarmer die relevante beheer: ontvriesing stop verkoeling en laat dié verwarmer loop totdat ’n sensor of tydhouer die siklus beëindig. Deur die ontvriesmetode, skedule, beëindigingstemperatuur en tydsbeperking te verander, kan die verwarmer eerder aanhou werk. Die bestuurder kan daardie veranderinge oor baie gevalle versprei en gepaardgaande alarms onderdruk, waardeur een toesighoudende kompromittering ’n prosesverandering oor die hele winkel kan veroorsaak.<sup>[[3]](#references)</sup>

Dit is ’n gevaar vir die fisiese proses, nie ’n veilige bewys-van-konsep op ’n stelsel wat in werking is nie. Waar dit voorkom, kan termiese afskakelaars die verwarmer se werking beperk, maar voortdurende werking kan steeds ’n bestaande swak elektriese verbinding oorverhit. Valideer die konfigurasie en impak slegs in ’n goedgekeurde laboratorium of volgens die operateur se prosessveiligheidsplan.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Synacktiv - Verifikasie-omseiling in Danfoss System-Managers SM800 en SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [2] [Claroty Team82 - Vries die beheerder, ontdooi die kos](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [3] [Pen Test Partners - Jy het nie ’n nasiestaat nodig om ’n yskas op te warm nie](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
