# <span class="translation-source-anchor" id="whatsapp-prekey-bundle-depletion-and-refill-side-channel"></span>Kuisha na Kujazwa Upya kwa Kifurushi cha Prekey cha WhatsApp kama Njia ya Pembeni

{{#include ../banners/hacktricks-training.md}}

WhatsApp huhifadhi ufunguo wa utambulisho, prekey iliyotiwa saini na akiba ya prekey za matumizi ya mara moja kwa kila kifaa. Kupakua kifurushi cha kifaa hutumia prekey moja ya matumizi ya mara moja iliyohifadhiwa kwenye seva, hata kama mwombaji hatumi ujumbe. Hii humpa mshambulizi mwenye akaunti ya WhatsApp na nambari ya simu ya mlengwa kifaa cha kuchunguza **upande wa seva** , tofauti na [muda wa ripoti ya uwasilishaji ya mteja](side-channel-attacks-on-messaging-protocols.md). Kukosekana kwa prekey ya matumizi ya mara moja pia hudhoofisha usiri wa mbele wa ujumbe wa *kwanza* wa kipindi kipya kilichoanzishwa; hakufichui maandishi ya ujumbe pekee yake.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="inspect-a-targets-device-bundles"></span>Kagua vifurushi vya vifaa vya mlengwa

[Kifaa cha Prekey Pogo](https://github.com/sbaresearch/prekey-pogo) huunganishwa kama kipindi saidizi cha WhatsApp na huruhusu kuulizia vifaa na prekey kwa **mikono** . Kiunganishe kwenye akaunti ya majaribio, kisha tumia amri zake shirikishi za `target`, `devices`, `prekey` (kifaa cha msingi) na `combine` (vifaa vyote). Kifaa kilichotolewa hakijumuishi kwa makusudi vitendaji vya kuondoa prekey kiotomatiki na vya kufurika seva.<sup>[[1]](#references)[[3]](#references)</sup>

```bash
git clone https://github.com/sbaresearch/prekey-pogo
cd prekey-pogo
./setup.sh
go run .
```

Kwa kila jibu, rekodi JID ya kifaa, muhuri wa muda wa kifurushi `t`, kitambulisho cha prekey iliyotiwa saini `skey.id`, na kama `key.id` ya matumizi ya mara moja ipo. Kitambulisho cha kifaa `0` ni simu; vitambulisho visivyo sifuri ni vifaa saidizi. Katika matoleo yaliyofanyiwa majaribio kwenye makala, kitambulisho cha awali cha prekey iliyotiwa saini pia hutofautisha baadhi ya wateja: Android huanza na `0`, iOS na macOS hutumia thamani nasibu, na WhatsApp Web na Windows Desktop huanza na `1`. Ichukulie hii kama alama bainifu ya utekelezaji, si kanuni isiyobadilika ya itifaki.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="turn-refills-into-an-online-status-oracle"></span>Geuza kujazwa upya kuwa kifaa cha kubaini hali ya mtandaoni

Kwanza fanya ulinganishaji kwenye kifaa unachodhibiti: omba kifurushi chake mara kwa mara hadi seva iachie kurudisha `key` ya matumizi ya mara moja, ukibainisha muhuri wa muda na vitambulisho vya key vya mwisho. Kwa kifaa cha mlengwa, rudia kuondoa prekey na uulizie tena baada ya muda uliodhibitiwa: key mpya ya matumizi ya mara moja na muhuri wa muda wa kifurushi uliosogea mbele huashiria kuwa kifaa kilipakia kundi jipya. Katika majaribio ya WhatsApp yaliyoripotiwa, seva ilianzisha kujazwa upya chini ya key 11 zilizobaki, na wateja wakapakia key mpya 812. Tumia utaratibu huu kwa kila JID ya kifaa ili kutofautisha simu na vifaa saidizi. Kuchelewa kujazwa upya **kunaashiria tu** kuwa kifaa kiko nje ya mtandao: upangaji wa kazi za chinichini, kukatika kwa mtandao na ucheleweshaji wa kujazwa upya unaotegemea mteja vinaweza kutoa uchunguzi huohuo. Tofauti na RTT ya ripoti ya uwasilishaji, uchunguzi huu hauhitaji ciphertext kuwasilishwa wala uthibitisho kutoka kwa kifaa cha mwathiriwa.<sup>[[1]](#references)[[2]](#references)</sup>

Kila hoja hutumia key ya matumizi ya mara moja, kwa hiyo kifaa cha kubaini hali kinachofanya kazi mfululizo kinahitaji mteja maalum anayeweza kupata prekey mara kwa mara; kifaa kilichowekwa wazi kinaonyesha tu hoja za mikono. Kuacha akiba tupu kunaweza kusababisha watumiaji wengine kuanzisha vipindi vipya bila prekey ya matumizi ya mara moja. Hilo hupunguza usiri wa mbele wa ujumbe wa kwanza hadi hatua mpya ya ratchet, lakini kutumia ciphertext iliyorekodiwa kunahitaji pia ufikiaji wa ciphertext ya E2EE na baadaye kuathiriwa kwa funguo binafsi husika za muda mrefu na za muda wa kati. Vipindi vilivyokwisha anzishwa havishushwi kiwango kiotomatiki.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Prekey Pogo: Kuchunguza Masuala ya Usalama na Faragha katika Utaratibu wa Kusalimiana wa WhatsApp](https://www.usenix.org/system/files/woot25-gegenhuber.pdf)
- [2] [Itifaki ya Makubaliano ya Ufunguo ya X3DH](https://signal.org/docs/specifications/x3dh/)
- [3] [Vibaki vya Prekey Pogo](https://github.com/sbaresearch/prekey-pogo)
{{#include ../banners/hacktricks-training.md}}
