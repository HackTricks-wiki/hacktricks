# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>MediaTek bl2_ext सुरक्षित-बूट बायपास (EL3 कोड निष्पादन)

{{#include ../../banners/hacktricks-training.md}}

यह पृष्ठ कई MediaTek प्लेटफ़ॉर्म पर सुरक्षित-बूट को व्यावहारिक रूप से तोड़ने का तरीका दर्ज करता है। इसमें डिवाइस के बूटलोडर कॉन्फ़िगरेशन (seccfg) के "अनलॉक" होने पर सत्यापन की कमी का दुरुपयोग किया जाता है। यह खामी ARM EL3 पर पैच किया हुआ bl2_ext चलाने देती है, ताकि आगे के हस्ताक्षर सत्यापन को अक्षम किया जा सके। इससे विश्वास की श्रृंखला टूट जाती है और मनमाने अहस्ताक्षरित TEE/GZ/LK/Kernel को लोड करना संभव हो जाता है।<sup>[[1]](#references)</sup>

> सावधानी: शुरुआती बूट के दौरान पैचिंग करने से, ऑफ़सेट गलत होने पर डिवाइस स्थायी रूप से खराब हो सकते हैं। हमेशा पूर्ण डंप रखें और विश्वसनीय रिकवरी का तरीका तैयार रखें।

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>प्रभावित बूट प्रवाह (MediaTek)

- सामान्य मार्ग: BootROM → Preloader → bl2_ext (EL3, सत्यापित) → TEE → GenieZone (GZ) → LK/AEE → Linux कर्नेल (EL1)
- कमज़ोर मार्ग: seccfg को अनलॉक पर सेट करने पर Preloader, bl2_ext का सत्यापन छोड़ सकता है। Preloader फिर भी EL3 पर bl2_ext में जाता है, इसलिए विशेष रूप से तैयार किया गया bl2_ext इसके बाद के घटकों को बिना सत्यापन लोड कर सकता है।

विश्वास की मुख्य सीमा:
- bl2_ext EL3 पर चलता है और TEE, GenieZone, LK/AEE तथा कर्नेल के सत्यापन के लिए ज़िम्मेदार है। यदि bl2_ext खुद प्रमाणित नहीं है, तो बाकी पूरी श्रृंखला को आसानी से बायपास किया जा सकता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>मूल कारण

प्रभावित डिवाइसों पर, seccfg के "अनलॉक" स्थिति दर्शाने पर Preloader, bl2_ext पार्टीशन का प्रमाणीकरण लागू नहीं करता। इससे हमलावर के नियंत्रण वाला bl2_ext फ़्लैश किया जा सकता है, जो EL3 पर चलता है।

bl2_ext के भीतर, सत्यापन नीति फ़ंक्शन में पैच करके यह बिना शर्त बताया जा सकता है कि सत्यापन आवश्यक नहीं है (या यह हमेशा सफल होता है), जिससे बूट श्रृंखला अहस्ताक्षरित TEE/GZ/LK/Kernel इमेज स्वीकार करने लगती है। चूँकि यह पैच EL3 पर चलता है, इसलिए यह तब भी प्रभावी है जब आगे के घटक अपने जाँच-तंत्र लागू करते हों।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>व्यावहारिक शोषण श्रृंखला

1. OTA/फ़र्मवेयर पैकेज, EDL/DA रीडबैक या हार्डवेयर डंप के माध्यम से बूटलोडर पार्टीशन (Preloader, bl2_ext, LK/AEE आदि) प्राप्त करें।
2. bl2_ext की सत्यापन रूटीन पहचानें और उसे पैच करके सत्यापन को हमेशा छोड़ने/स्वीकार करने के लिए सेट करें।
3. संशोधित bl2_ext को fastboot, DA या ऐसे ही रखरखाव चैनलों से फ़्लैश करें, जो अनलॉक डिवाइसों पर अब भी उपलब्ध हों।
4. रीबूट करें; Preloader EL3 पर पैच किए हुए bl2_ext में जाता है, जो फिर अहस्ताक्षरित, आगे के इमेज (पैच किए हुए TEE/GZ/LK/Kernel) लोड करता है और हस्ताक्षर लागू करने की प्रक्रिया अक्षम कर देता है।<sup>[[1]](#references)</sup>

यदि डिवाइस लॉक (seccfg locked) के रूप में कॉन्फ़िगर किया गया है, तो Preloader से bl2_ext का सत्यापन करने की अपेक्षा होती है। उस कॉन्फ़िगरेशन में यह हमला विफल होगा, जब तक कि कोई दूसरी खामी अहस्ताक्षरित bl2_ext लोड करने की अनुमति न दे।

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>प्रारंभिक जाँच (expdb बूट लॉग)

- bl2_ext लोड होने के समय के आसपास के boot/expdb लॉग डंप करें। यदि `img_auth_required = 0` हो और प्रमाणपत्र सत्यापन में लगभग 0 ms लगे, तो संभवतः सत्यापन छोड़ दिया गया है।<sup>[[1]](#references)</sup>

लॉग का उदाहरण अंश:

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- कुछ डिवाइस लॉक होने पर भी bl2_ext का सत्यापन छोड़ देते हैं; lk2 सेकेंडरी बूटलोडर के मार्गों में भी ऐसी ही कमी देखी गई है। यदि OTA के बाद Preloader, अनलॉक स्थिति में bl2_ext के लिए `img_auth_required = 1` लॉग करता है, तो संभवतः सत्यापन फिर से लागू कर दिया गया है।<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>सत्यापन लॉजिक के स्थान

- संबंधित जाँच आम तौर पर bl2_ext इमेज के भीतर `verify_img` या `sec_img_auth` जैसे नाम वाले फ़ंक्शन में होती है।
- पैच किया गया संस्करण फ़ंक्शन को सफलता लौटाने के लिए बाध्य करता है या सत्यापन कॉल को पूरी तरह छोड़ देता है।<sup>[[1]](#references)</sup>

पैच का उदाहरण (वैचारिक):
- वह फ़ंक्शन ढूँढ़ें जो TEE, GZ, LK और kernel इमेज पर `sec_img_auth` कॉल करता है।
- उसकी बॉडी को ऐसे स्टब से बदलें जो तुरंत सफलता लौटाए, या सत्यापन विफलता संभालने वाली सशर्त शाखा को ओवरराइट करें।

सुनिश्चित करें कि पैच स्टैक/फ़्रेम सेटअप को बनाए रखे और कॉल करने वालों को अपेक्षित स्थिति कोड लौटाए।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fenrir-poc-workflow-nothingcmf"></span>Fenrir PoC कार्यप्रवाह (Nothing/CMF)

Fenrir इस समस्या के लिए एक संदर्भ पैचिंग टूलकिट है (Nothing Phone (2a) पूरी तरह समर्थित; CMF Phone 1 आंशिक रूप से)।<sup>[[1]](#references)</sup> उच्च स्तर पर:
- डिवाइस की बूटलोडर इमेज को `bin/<device>.bin` के रूप में रखें।
- ऐसी पैच की गई इमेज बनाएँ जो bl2_ext सत्यापन नीति को निष्क्रिय कर दे।
- तैयार पेलोड फ़्लैश करें (fastboot हेल्पर दिया गया है)।

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

यदि fastboot उपलब्ध न हो, तो कोई अन्य फ़्लैशिंग माध्यम इस्तेमाल करें।

## <span class="translation-source-anchor" id="el3-patching-notes"></span>EL3 पैचिंग संबंधी नोट्स

- bl2_ext ARM EL3 में चलता है। यहाँ क्रैश होने पर डिवाइस तब तक खराब हो सकता है, जब तक EDL/DA या टेस्ट पॉइंट के माध्यम से दोबारा फ़्लैश न किया जाए।
- निष्पादन पथ की पुष्टि करने और क्रैश का निदान करने के लिए बोर्ड-विशिष्ट लॉगिंग/UART का उपयोग करें।
- संशोधित किए जा रहे सभी पार्टिशनों का बैकअप रखें और पहले ऐसे हार्डवेयर पर परीक्षण करें जिसे खराब होने का जोखिम उठाया जा सके।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>प्रभाव

- Preloader के बाद EL3 कोड निष्पादन और बूट के बाकी पथ के लिए ट्रस्ट-चेन का पूरी तरह ध्वस्त होना।
- बिना हस्ताक्षर वाले TEE/GZ/LK/Kernel को बूट करने की क्षमता, जिससे सुरक्षित/सत्यापित बूट की अपेक्षाएँ दरकिनार होती हैं और स्थायी समझौता संभव होता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>डिवाइस संबंधी नोट्स

- समर्थित होने की पुष्टि: Nothing Phone (2a) (Pacman)
- काम करते हुए ज्ञात (अधूरा समर्थन): CMF Phone 1 (Tetris)
- देखा गया: बताया गया है कि Vivo X80 Pro ने लॉक होने पर भी bl2_ext का सत्यापन नहीं किया<sup>[[1]](#references)</sup>
- NothingOS 4 स्थिर संस्करण (BP2A.250605.031.A3, नवंबर 2025) ने bl2_ext सत्यापन फिर से सक्षम कर दिया; fenrir `pacman-v2.0` बीटा Preloader को पैच किए गए LK के साथ मिलाकर बायपास बहाल करता है<sup>[[3]](#references)</sup>
- उद्योग कवरेज में इसी लॉजिक दोष वाले lk2-आधारित अतिरिक्त विक्रेताओं के शिपमेंट का उल्लेख है, इसलिए 2024–2025 के MTK रिलीज़ में और भी समानताएँ मिलने की उम्मीद करें।<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>Penumbra के साथ MTK DA रीडबैक और seccfg में बदलाव

Penumbra एक Rust क्रेट/CLI/TUI है, जो DA-मोड ऑपरेशनों के लिए USB के ज़रिए MTK प्रीलोडर/बूटरोम के साथ इंटरैक्शन को स्वचालित करता है। कमज़ोरियों वाले हैंडसेट तक भौतिक पहुँच होने पर (जहाँ DA एक्सटेंशन की अनुमति हो), यह MTK USB पोर्ट का पता लगा सकता है, Download Agent (DA) बाइनरी लोड कर सकता है और seccfg लॉक फ़्लिप करने तथा पार्टिशन रीडबैक जैसे विशेषाधिकार प्राप्त कमांड जारी कर सकता है।<sup>[[5]](#references)</sup>

- **परिवेश/ड्राइवर सेटअप**: Linux पर `libudev` इंस्टॉल करें, उपयोगकर्ता को `dialout` समूह में जोड़ें और udev नियम बनाएँ; या डिवाइस नोड तक पहुँच न होने पर `sudo` के साथ चलाएँ। Windows सपोर्ट अविश्वसनीय है; कभी-कभी यह केवल Zadig का इस्तेमाल करके MTK ड्राइवर को WinUSB से बदलने के बाद ही काम करता है (प्रोजेक्ट के निर्देशों के अनुसार)।
- **कार्यप्रवाह**: DA पेलोड पढ़ें (उदा., `std::fs::read("../DA_penangf.bin")`), `find_mtk_port()` के ज़रिए MTK पोर्ट के लिए जाँच करें और `DeviceBuilder::with_mtk_port(...).with_da_data(...)` का उपयोग करके एक सेशन बनाएँ। हैंडशेक पूरा करने और डिवाइस की जानकारी एकत्र करने के बाद, `init()`, `dev_info.target_config()` के बिटफ़ील्ड के ज़रिए सुरक्षा जाँचें (बिट 0 सेट होने का अर्थ है SBC सक्षम)। DA मोड में प्रवेश करें और `set_seccfg_lock_state(LockFlag::Unlock)` आज़माएँ—यह तभी सफल होगा, जब डिवाइस एक्सटेंशन स्वीकार करे। ऑफ़लाइन विश्लेषण या पैचिंग के लिए `read_partition("lk_a", &mut progress_cb, &mut writer)` से पार्टिशन डंप किए जा सकते हैं।
- **सुरक्षा प्रभाव**: seccfg सफलतापूर्वक अनलॉक होने पर अहस्ताक्षरित बूट इमेज फ़्लैश करने के रास्ते फिर खुल जाते हैं, जिससे ऊपर बताए गए bl2_ext EL3 पैचिंग जैसे स्थायी समझौते संभव होते हैं। पार्टिशन रीडबैक रिवर्स इंजीनियरिंग और संशोधित इमेज बनाने के लिए फ़र्मवेयर आर्टिफ़ैक्ट उपलब्ध कराता है।

<details>
<summary>Rust DA सेशन + seccfg अनलॉक + पार्टिशन डंप (Penumbra)</summary>

```rust
use tokio::fs::File;
use anyhow::Result;
use penumbra::{DeviceBuilder, LockFlag, find_mtk_port};
use tokio::io::{AsyncWriteExt, BufWriter};

#[tokio::main]
async fn main() -> Result<()> {
    let da = std::fs::read("../DA_penangf.bin")?;
    let mtk_port = loop {
        if let Some(port) = find_mtk_port().await {
            break port;
        }
    };

    let mut dev = DeviceBuilder::default()
        .with_mtk_port(mtk_port)
        .with_da_data(da)
        .build()?;

    dev.init().await?;
    let cfg = dev.dev_info.target_config().await;
    println!("SBC: {}", (cfg & 0x1) != 0);

    dev.set_seccfg_lock_state(LockFlag::Unlock).await?;

    let mut progress = |_read: usize, _total: usize| {};
    let mut writer = BufWriter::new(File::create("lk_a.bin")?);
    dev.read_partition("lk_a", &mut progress, &mut writer).await?;
    writer.flush().await?;
    Ok(())
}
```
</details>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Fenrir – MediaTek bl2_ext सिक्योर-बूट बायपास (PoC)](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News – Nothing Phone कोड निष्पादन कमज़ोरी के लिए PoC एक्सप्लॉइट जारी](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Fenrir pacman-v2.0 रिलीज़ (NothingOS 4 बायपास बंडल)](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express – Fenrir PoC ने Nothing Phone 2a/CMF1 पर सिक्योर बूट तोड़ा](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra – MTK DA फ़्लैश/रीडबैक और seccfg टूलिंग](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
