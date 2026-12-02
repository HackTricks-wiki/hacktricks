# <span class="translation-source-anchor" id="vs-code-extension-drop-share-execution"></span>VS Code एक्सटेंशन ड्रॉप-शेयर निष्पादन

{{#include ../banners/hacktricks-training.md}}

VS Code एक्सटेंशन और Visual Studio VSSDK एक्सटेंशन, दोनों `.vsix` पैकेजिंग का उपयोग करते हैं, लेकिन उनके मैनिफ़ेस्ट और रनटाइम अलग-अलग होते हैं। लिखने योग्य SMB ड्रॉप शेयर निष्पादन पथ **तभी बनता है जब** कोई अन्य उपयोगकर्ता या डिप्लॉयमेंट जॉब इसके पैकेज VS Code में इंस्टॉल करता है। इसके बाद एक्सटेंशन का `activate()` फ़ंक्शन, उस उपयोगकर्ता के विशेषाधिकारों के साथ एक्सटेंशन होस्ट में चलता है। केवल किसी शेयर पर `.vsix` लिख देने से वह निष्पादित नहीं होता।<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="package-and-activation-workflow"></span>पैकेज और एक्टिवेशन वर्कफ़्लो

सबसे पहले, उपयोग किए जा रहे VS Code के संस्करण की पुष्टि करें और सुनिश्चित करें कि शेयर वास्तव में सिंक्रनाइज़ या इंस्टॉल किया गया है। एक TypeScript एक्सटेंशन जनरेट करें और इच्छित Node.js ऐक्शन को `activate()` में रखें। ऐसा एक्टिवेशन इवेंट इस्तेमाल करें जो उपयोगकर्ता द्वारा कमांड चुने बिना चलता हो, जैसे `onStartupFinished`; फिर एक्सटेंशन को कंपाइल और पैकेज करें। `engines.vscode` **रनटाइम संगतता गेट** है; `@types/vscode` को लक्ष्य API संस्करण से मेल करना, बिल्ड-टाइम संगतता का उपाय है, इंस्टॉल-टाइम आवश्यकता नहीं।<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```bash
npx --package yo --package generator-code -- yo code
npm install --save-dev @types/vscode@^1.118.0
npm install -g @vscode/vsce
vsce package
code --install-extension ./example-0.0.1.vsix   # Test locally before delivery
```

VS Code 1.118 चलाने वाले संपादक के लिए, `package.json` के प्रासंगिक फ़ील्ड हैं:<sup>[[1]](#references)[[2]](#references)</sup>

```json
{
  "activationEvents": ["onStartupFinished"],
  "engines": { "vscode": "^1.118.0" },
  "devDependencies": { "@types/vscode": "^1.118.0" }
}
```

एक न्यूनतम `activate()` जाँच, extension host से कोई कमांड चला सकती है और उसका आउटपुट लॉग कर सकती है। परीक्षण क्रिया को तभी बदलें, जब यह सत्यापित कर लें कि पैकेज अपेक्षित खाते/सत्र में सक्रिय है। `onStartupFinished` इवेंट स्टार्टअप के बाद चलता है, इसलिए जब तक एडिटर वास्तव में शुरू न हो जाए और एक्सटेंशन इंस्टॉल तथा सक्षम न हो, तब तक यह निष्पादन का प्रमाण नहीं है।<sup>[[1]](#references)[[2]](#references)</sup>

```typescript
import { execFile } from 'node:child_process';
export function activate() {
  execFile('cmd.exe', ['/c', 'whoami'], (_err, stdout) => {
    console.log(stdout);
  });
}
export function deactivate() {}
```

ड्रॉप शेयर पर लिखने की पहुँच वाला हमलावर परीक्षण किए गए पैकेज को अपलोड कर सकता है और उसे उपयोग करने वाले जॉब का इंतज़ार कर सकता है। Checkpoint उदाहरण में, पुनर्स्थापित खाते की शेयर तक पहुँच ने यह लिखने की अनुमति दी थी; शुरुआत में कम विशेषाधिकार वाले खाते के पास केवल शेयर पढ़ने की अनुमति थी। इन दोनों पूर्वापेक्षाओं को अलग-अलग रखें। **Visual Studio** एक्सटेंशन के लिए, इस VS Code वर्कफ़्लो के बजाय अलग [Visual Studio VSIX एक्सटेंशन का दुरुपयोग](visual-studio-vsix-extension-abuse.md) अध्याय देखें।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [0xdf - HTB: Checkpoint](https://0xdf.gitlab.io/2026/10/24/htb-checkpoint.html)
- [2] [VS Code - सक्रियण इवेंट](https://code.visualstudio.com/api/references/activation-events)
- [3] [VS Code - एक्सटेंशन प्रकाशित करना](https://code.visualstudio.com/api/working-with-extensions/publishing-extension)
