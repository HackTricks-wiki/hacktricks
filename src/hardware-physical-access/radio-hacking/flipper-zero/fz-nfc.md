# FZ - NFC

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Utangulizi <a href="#id-9wrzi" id="id-9wrzi"></a>

Kwa maelezo kuhusu RFID na NFC, angalia ukurasa ufuatao:


{{#ref}}
../pentesting-rfid.md
{{#endref}}

## <span class="translation-source-anchor" id="supported-nfc-cards"></span>Kadi za NFC zinazotumika <a href="#id-9wrzi" id="id-9wrzi"></a>

> [!CAUTION]
> Mbali na kadi za NFC, Flipper Zero inatumia **aina nyingine za kadi za masafa ya juu** , kama vile baadhi ya kadi za **Mifare** Classic na Ultralight, pamoja na **NTAG**.

Orodha ya uwezo iliyo hapa chini inaelezea programu dhibiti iliyoandikwa kwenye makala asilia; haipaswi kuchukuliwa kuwa orodha kamili ya sasa ya vifaa vinavyotumika. Programu dhibiti ya Flipper imeongeza itifaki na kubadilisha jinsi NFC inavyofanya kazi kadiri muda ulivyosonga; angalia nyaraka rasmi za sasa za programu dhibiti iliyosakinishwa.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- **Kadi za benki (EMV)** — husoma UID, SAK na ATQA pekee, bila kuzihifadhi.
- **Kadi zisizojulikana** — husoma UID, SAK na ATQA, na huiga UID.

Kwa **aina za kadi za NFC B, F na V**, programu dhibiti iliyoandikwa iliweza kusoma UID bila kuihifadhi.

### <span class="translation-source-anchor" id="nfc-cards-type-a"></span>Kadi za NFC za aina A <a href="#uvusf" id="uvusf"></a>

#### <span class="translation-source-anchor" id="bank-card-emv"></span>Kadi ya benki (EMV) <a href="#kzmrp" id="kzmrp"></a>

Programu dhibiti iliyoandikwa iliweza kusoma UID, SAK, ATQA na data ya programu iliyopatikana kwenye kadi ya benki **bila kuihifadhi**.

Kwa kadi hizi za benki, programu dhibiti ilionyesha data bila kuhifadhi wala kuiga kadi.

<figure><img src="https://cdn.flipperzero.one/Monosnap_Miro_2022-08-17_12-26-31.png?auto=format&ixlib=react-9.1.1&h=916&w=2662" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="unknown-cards"></span>Kadi zisizojulikana <a href="#id-37eo8" id="id-37eo8"></a>

Flipper Zero **inaposhindwa kubaini aina ya kadi ya NFC**, basi ni **UID, SAK na ATQA** pekee zinazoweza **kusomwa na kuhifadhiwa**.

Kwa kadi ya NFC isiyojulikana, hali hii inaweza kuiga UID yake pekee.

<figure><img src="https://cdn.flipperzero.one/Monosnap_Miro_2022-08-17_12-27-53.png?auto=format&ixlib=react-9.1.1&h=932&w=2634" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="nfc-cards-types-b-f-and-v"></span>Kadi za NFC za aina B, F na V <a href="#wyg51" id="wyg51"></a>

Katika programu dhibiti iliyoandikwa kwenye makala asilia, kadi za NFC za aina B, F na V ziliweza tu kusomwa kitambulisho chake na kuonyeshwa bila kukihifadhi.<sup>[[1]](#references)</sup>

<figure><img src="https://archbee.imgix.net/3StCFqarJkJQZV-7N79yY/zBU55Fyj50TFO4U7S-OXH_screenshot-2022-08-12-at-182540.png?auto=format&ixlib=react-9.1.1&h=1080&w=2704" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="actions"></span>Vitendo

Kwa utangulizi kuhusu NFC, [**soma ukurasa huu**](../pentesting-rfid.md#high-frequency-rfid-tags-1356-mhz-1).

### <span class="translation-source-anchor" id="read"></span>Soma

Flipper Zero inaweza kusoma kadi za NFC, lakini haitumii kila itifaki ya kiwango cha juu inayotumia ISO 14443. Kwa hiyo inaweza kupata UID, SAK na ATQA za kiwango cha chini huku itifaki ya programu ikibaki haijulikani. Kwa mifumo rahisi ya ufikiaji inayoidhinisha kwa kutumia UID pekee, kifaa hiki kinaweza kusoma, kuingiza mwenyewe na kuiga kitambulisho hicho; mifumo inayotumia uthibitishaji wa kriptografia huhitaji zaidi ya UID iliyonakiliwa.<sup>[[1]](#references)</sup>

#### Kusoma UID dhidi ya Kusoma Data Iliyo Ndani <a href="#reading-the-uid-vs-reading-the-data-inside" id="reading-the-uid-vs-reading-the-data-inside"></a>

<figure><img src="../../../images/image (217).png" alt=""><figcaption></figcaption></figure>

Katika Flipper, kusoma lebo za 13.56 MHz kunaweza kugawanywa katika sehemu mbili:<sup>[[1]](#references)</sup>

- **Usomaji wa kiwango cha chini** — husoma UID, SAK na ATQA pekee. Flipper hujaribu kukisia itifaki ya kiwango cha juu kwa kutegemea data hii iliyosomwa kutoka kwenye kadi. Huwezi kuwa na uhakika wa 100% kwa kutumia njia hii, kwa kuwa ni dhana tu inayotegemea mambo fulani.
- **Usomaji wa kiwango cha juu** — husoma data kutoka kwenye kumbukumbu ya kadi kwa kutumia itifaki mahususi ya kiwango cha juu. Hii inaweza kuwa kusoma data kwenye Mifare Ultralight, kusoma sekta za Mifare Classic, au kusoma sifa za kadi kutoka PayPass/Apple Pay.

### <span class="translation-source-anchor" id="read-specific"></span>Soma Mahususi

Iwapo Flipper Zero haiwezi kubaini aina ya kadi kutokana na data ya kiwango cha chini, katika `Extra Actions` unaweza kuchagua `Read Specific Card Type` na **kubainisha mwenyewe** **aina ya kadi unayotaka kusoma**.

#### Kadi za Benki za EMV (PayPass, payWave, Apple Pay, Google Pay) <a href="#emv-bank-cards-paypass-paywave-apple-pay-google-pay" id="emv-bank-cards-paypass-paywave-apple-pay-google-pay"></a>

Programu dhibiti za zamani za Flipper na kadi za EMV zinazooana zingeweza kufichua zaidi ya UID, ikiwezekana ikiwa ni pamoja na PAN, tarehe ya mwisho wa matumizi, jina la mwenye kadi, au rekodi ya miamala pale ambapo kadi ilikuwa imetoa rekodi hizo. Upatikanaji hutofautiana kulingana na kadi, programu na programu dhibiti. CVV ya mstari wa sumaku iliyochapishwa kwenye kadi haifichuliwi kwa njia hii, na kusoma rekodi hizi hakunaki nakala ya uwezo wa miamala ya kriptografia unaohitajika kufanya malipo ya bila kugusa.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Kuchunguza kwa Kina Itifaki za RFID kwa Kutumia Flipper Zero](https://blog.flipperzero.one/rfid/)
- [2] [Hati za Flipper Zero - NFC](https://docs.flipper.net/zero/nfc)

{{#include ../../../banners/hacktricks-training.md}}
