# <span class="translation-source-anchor" id="macos-nodejs-applications-injection"></span>macOS Node.js एप्लिकेशन इंजेक्शन

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>अवलोकन

अगर कोई हमलावर उस प्रक्रिया के वातावरण को नियंत्रित कर सकता है जो अंततः **Node.js** (सीधे `node` बाइनरी, या `npm`, `npx`, `yarn`, `pnpm`, `eslint`, `tsc`, `next`, … जैसे Node-आधारित CLI) लॉन्च करती है, तो कई पर्यावरण चर रनटाइम को लक्ष्य प्रोग्राम के चलने से **पहले हमलावर-नियंत्रित JavaScript लोड और निष्पादित करने** देते हैं। यह अन्य रनटाइम के `PERL5OPT`/`RUBYOPT`/`_JAVA_OPTIONS` समूहों के समकक्ष, कोड-निष्पादन का एक माध्यम है।

प्रीलोड किया गया कोड पीड़ित की तरह ही uid, वातावरण, फ़ाइल डिस्क्रिप्टर और एंटाइटलमेंट के साथ **उसी प्रक्रिया में** चलता है। इसलिए जब भी कोई अधिक विशेषाधिकार वाली प्रक्रिया, विरासत में मिले या हमलावर के प्रभाव वाले वातावरण के साथ Node को शुरू करती है, तो यह कोड इंजेक्शन/विशेषाधिकार-वृद्धि का सीधा रास्ता बन जाता है।

## <span class="translation-source-anchor" id="node_options----require-file-backed"></span>`NODE_OPTIONS` — `--require` (फ़ाइल-आधारित)

`NODE_OPTIONS` को इस तरह पार्स किया जाता है मानो उसकी सामग्री अतिरिक्त कमांड-लाइन फ़्लैग हो। `--require` (`-r`) एंट्री पॉइंट से **पहले** एक CommonJS मॉड्यूल प्रीलोड करता है, इसलिए उसका शीर्ष-स्तरीय कोड सबसे पहले चलता है।<sup>[[1]](#references)</sup>

```bash
# Target script
echo "console.log('target script ran')" > /tmp/victim.js

# Attacker-controlled preload module
echo "require('fs').writeFileSync('/tmp/node-require-executed','x'); console.log('[require preload]')" > /tmp/preload.js

NODE_OPTIONS="--require /tmp/preload.js" node /tmp/victim.js
# [require preload]
# target script ran
```

## <span class="translation-source-anchor" id="node_options----import-with-a-data-url-fileless"></span>`NODE_OPTIONS` — `--import` URL के साथ `data:` (फ़ाइल-रहित)

**Node 20.6** से, `--import` एक `data:text/javascript,<code>` URL स्वीकार करता है, जिससे ES-module JavaScript को **इनलाइन, डिस्क पर किसी फ़ाइल या मॉड्यूल डायरेक्टरी के बिना** प्रीलोड किया जा सकता है। कोड को **पूरी तरह URL-एन्कोड** करना ज़रूरी है (सादा स्पेस या `#` डेटा URL को काट देता है और `SyntaxError` पैदा करता है)।<sup>[[1]](#references)[[2]](#references)</sup>

```bash
# Build a fully URL-encoded data: URL payload
node -e 'const js="import(\"fs\").then(f=>f.writeFileSync(\"/tmp/node-import-executed\",\"x\"));console.log(\"[import preload]\")"; console.log("data:text/javascript,"+encodeURIComponent(js))' > /tmp/dataurl.txt

NODE_OPTIONS="--import $(cat /tmp/dataurl.txt)" node /tmp/victim.js
# [import preload]
# target script ran
```

क्लाउड में इसी तकनीक का दुरुपयोग किया गया है, जैसे AWS Lambda फ़ंक्शन के कॉन्फ़िगरेशन में `NODE_OPTIONS` इंजेक्ट करके (`lambda:UpdateFunctionConfiguration`, इसके लिए `iam:PassRole` की आवश्यकता नहीं) निष्पादन भूमिका के रूप में कोड चलाना।

> [!TIP]
> `NODE_OPTIONS` **सीधे कोड नहीं चला सकता** : `--eval`/`-e`, `-p` जैसे फ़्लैग या स्क्रिप्ट पाथ को स्पष्ट रूप से अस्वीकार किया जाता है (`node: --eval is not allowed in NODE_OPTIONS`)। इसके बजाय कोड का पथ देने के लिए `--require`/`--import` का उपयोग करें।

## <span class="translation-source-anchor" id="node_options--custom-loaders--other-startup-flags"></span>`NODE_OPTIONS` — कस्टम लोडर / अन्य स्टार्टअप फ़्लैग

`NODE_OPTIONS` अन्य ऐसे फ़्लैग का भी समर्थन करता है जो स्टार्टअप को प्रभावित करते हैं और जिनके दुष्प्रभाव के रूप में हमलावर का कोड चलता है; उदाहरण के लिए, ESM लोडर हुक:

```bash
# Node >= 20.6 (loader hooks run in a separate thread)
NODE_OPTIONS="--import ./hooks.mjs" node app.mjs
# Older Node
NODE_OPTIONS="--experimental-loader ./hooks.mjs" node app.mjs
```

कोई भी Node-आधारित लॉन्चर जो चाइल्ड `node` प्रक्रिया शुरू करता है, आम तौर पर **`NODE_OPTIONS` को आगे भेजता है**। इसलिए इसे एक बार इंजेक्ट करने से पूरा टूलचेन प्रभावित हो सकता है (`npm run …`, `npx`, बिल्ड टूल, टेस्ट रनर, भाषा सर्वर)।

## `NODE_REPL_EXTERNAL_MODULE`

जब Node एक **इंटरैक्टिव REPL** शुरू करता है, तो यह `NODE_REPL_EXTERNAL_MODULE` में नामित मॉड्यूल लोड करके उसका शीर्ष-स्तरीय कोड निष्पादित करता है। यह तब उपयोगी है जब पीड़ित कोई इंटरैक्टिव `node`/`node -i` शेल लॉन्च करे (डेव टूलिंग, रखरखाव कंसोल)।<sup>[[3]](#references)</sup>

```bash
echo "require('fs').writeFileSync('/tmp/node-repl-executed','x'); module.exports={};" > /tmp/replmod.js
printf '.exit\n' | NODE_REPL_EXTERNAL_MODULE=/tmp/replmod.js node -i
ls -la /tmp/node-repl-executed
```

> [!WARNING]
> `NODE_REPL_EXTERNAL_MODULE` को चाइल्ड प्रक्रिया शुरू करने के लिए [`kDisableNodeOptionsEnv`](https://nodejs.org/api/cli.html) सुरक्षा का उपयोग किए जाने पर जानबूझकर **अनदेखा** किया जाता है, लेकिन सीधे लॉन्च किया गया इंटरैक्टिव REPL इसे मानता है।

## Electron (`ELECTRON_RUN_AS_NODE`)

जब Electron एप्लिकेशन **`ELECTRON_RUN_AS_NODE=1`** के साथ शुरू होते हैं, तो वे पूरा Node रनटाइम फिर से उपलब्ध करा देते हैं। उस स्थिति में ऊपर बताए गए सभी `NODE_OPTIONS` रास्ते (अक्सर हस्ताक्षरित/विशेषाधिकार-प्राप्त) Electron बाइनरी पर लागू होते हैं। देखें:

{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

## <span class="translation-source-anchor" id="other-js-runtimes"></span>अन्य JS रनटाइम

- **Bun** संगतता के लिए `NODE_OPTIONS` पढ़ता है और अपना `--preload` समर्थित करता है (जिसे `bunfig.toml` के ज़रिए कॉन्फ़िगर किया जा सकता है)।
- **Deno** `NODE_OPTIONS` को नहीं मानता; इसके बजाय इसके लिए स्पष्ट फ़्लैग (`--import`, `--preload`) आवश्यक हैं। इसलिए विरासत में मिले `NODE_OPTIONS` से इसे जोखिम नहीं है।

हमेशा सटीक रनटाइम और संस्करण की पुष्टि करें, क्योंकि स्वीकार किए जाने वाले फ़्लैग रिलीज़ के बीच बदलते हैं।

## <span class="translation-source-anchor" id="hardening"></span>सुरक्षा सुदृढ़ीकरण

- अधिक विशेषाधिकार वाले संदर्भ से Node लॉन्च करने से पहले, परिवेश से `NODE_OPTIONS`, `NODE_REPL_EXTERNAL_MODULE` और `ELECTRON_RUN_AS_NODE` हटाएँ; बच्चों की प्रक्रियाएँ स्वच्छ किए गए परिवेश के साथ शुरू करें।
- किसी लक्ष्य का परिवेश सेट करने की क्षमता (कॉन्फ़िगरेशन इंजेक्शन, `launchd`/`launchctl setenv`, plist/`EnvironmentVariables`, CI वेरिएबल, Lambda/कंटेनर कॉन्फ़िगरेशन) को उसके द्वारा लॉन्च की जाने वाली किसी भी Node प्रक्रिया में कोड निष्पादन के समकक्ष मानें।
- इन वेरिएबल के लिए प्रक्रिया निष्पादन की निगरानी उसी तरह करें, जैसे [Shield](https://github.com/theevilbit/Shield) `ELECTRON_RUN_AS_NODE` और dyld इंजेक्शन वेरिएबल के लिए अलर्ट करता है।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Node.js CLI दस्तावेज़ — `NODE_OPTIONS`, `--require`, `--import`](https://nodejs.org/api/cli.html#node_optionsoptions)
- [2] [Node.js ESM — `--import` और `data:` URL](https://nodejs.org/api/esm.html#data-imports)
- [3] [Node.js REPL — `NODE_REPL_EXTERNAL_MODULE`](https://nodejs.org/api/repl.html#environment-variable-options)

{{#include ../../../banners/hacktricks-training.md}}
