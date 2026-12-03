# <span class="translation-source-anchor" id="erc-4337-smart-account-security-pitfalls"></span>ERC-4337 स्मार्ट अकाउंट सुरक्षा की कमियाँ

{{#include ../../banners/hacktricks-training.md}}

ERC-4337 अकाउंट एब्स्ट्रैक्शन वॉलेट को प्रोग्राम किए जा सकने वाले सिस्टम में बदल देता है। मुख्य प्रक्रिया पूरे बंडल में **पहले सत्यापन, फिर निष्पादन** की है: `EntryPoint` किसी को भी निष्पादित करने से पहले हर `UserOperation` का सत्यापन करता है।<sup>[[5]](#references)</sup> यह क्रम तब ऐसे हमले के अवसर पैदा करता है जिनका अंदाज़ा लगाना मुश्किल होता है, जब सत्यापन में अत्यधिक छूट हो, स्टेटफुल हो, या बंडलर सिमुलेशन के नियमों से मेल न खाता हो।

## <span class="translation-source-anchor" id="1-direct-call-bypass-of-privileged-functions"></span>1) विशेषाधिकार प्राप्त फ़ंक्शन को सीधे कॉल करके प्रतिबंधों को दरकिनार करना
कोई भी बाहरी रूप से कॉल किया जा सकने वाला `execute` (या धन स्थानांतरित करने वाला) फ़ंक्शन, जो केवल `EntryPoint` (या जाँचे-परखे एक्ज़ीक्यूटर मॉड्यूल) तक सीमित न हो, सीधे कॉल करके अकाउंट खाली करने के लिए इस्तेमाल किया जा सकता है।<sup>[[2]](#references)</sup>

```solidity
function execute(address target, uint256 value, bytes calldata data) external {
    (bool ok,) = target.call{value: value}(data);
    require(ok, "exec failed");
}
```

सुरक्षित तरीका: `EntryPoint` तक सीमित रखें और एडमिन/स्व-प्रबंधन प्रक्रियाओं (मॉड्यूल इंस्टॉल करना, वैलिडेटर बदलना, अपग्रेड करना) के लिए `msg.sender == address(this)` का उपयोग करें।<sup>[[2]](#references)[[5]](#references)</sup>

```solidity
address public immutable entryPoint;

function execute(address target, uint256 value, bytes calldata data) external {
    require(msg.sender == entryPoint, "not entryPoint");
    (bool ok,) = target.call{value: value}(data);
    require(ok, "exec failed");
}
```

## <span class="translation-source-anchor" id="2-unsigned-or-unchecked-gas-fields---fee-drain"></span>2) बिना हस्ताक्षर वाले या बिना जाँचे गए गैस फ़ील्ड -> शुल्क की निकासी
अगर हस्ताक्षर सत्यापन में केवल आशय (`callData`) शामिल हो, लेकिन गैस-संबंधी फ़ील्ड शामिल न हों, तो बंडलर या फ़्रंट-रनर शुल्क बढ़ाकर ETH निकाल सकता है। हस्ताक्षरित पेलोड में कम-से-कम ये चीज़ें शामिल होनी चाहिए:<sup>[[2]](#references)</sup>

- `preVerificationGas`
- `verificationGasLimit`
- `callGasLimit`
- `maxFeePerGas`
- `maxPriorityFeePerGas`

रक्षात्मक तरीका: `EntryPoint` द्वारा दिए गए `userOpHash` का उपयोग करें (इसमें गैस फ़ील्ड शामिल होते हैं) और/या हर फ़ील्ड पर सख़्त सीमा लगाएँ।<sup>[[2]](#references)[[5]](#references)</sup>

```solidity
function validateUserOp(UserOperation calldata op, bytes32 userOpHash, uint256)
    external
    returns (uint256)
{
    require(_isApprovedCall(userOpHash, op.signature), "bad sig");
    return 0;
}
```

## <span class="translation-source-anchor" id="3-stateful-validation-clobbering-bundle-semantics"></span>3) स्टेटफुल सत्यापन को बिगाड़ना (बंडल का अर्थ)
चूँकि किसी भी निष्पादन से पहले सभी सत्यापन चलते हैं, इसलिए कॉन्ट्रैक्ट स्टेट में सत्यापन के नतीजे सहेजना असुरक्षित है। उसी बंडल का कोई दूसरा ऑपरेशन उन्हें बदल सकता है, जिससे आपका निष्पादन हमलावर के नियंत्रण वाली स्थिति का उपयोग कर सकता है।<sup>[[2]](#references)</sup>

`validateUserOp` में स्टोरेज लिखने से बचें। अगर यह अनिवार्य हो, तो अस्थायी डेटा को `userOpHash` के आधार पर कुंजीबद्ध करें और उपयोग के बाद उसे निश्चित रूप से मिटाएँ (स्टेटलेस सत्यापन को प्राथमिकता दें)।<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="4-erc-1271-replay-across-accountschains-missing-domain-separation"></span>4) ERC-1271 में अकाउंट/चेन के पार रीप्ले (डोमेन सेपरेशन का अभाव)
`isValidSignature(bytes32 hash, bytes sig)` में हस्ताक्षरों को **इस कॉन्ट्रैक्ट** और **इस चेन** से बाँधना ज़रूरी है। कच्चे हैश पर रिकवर करने से हस्ताक्षर दूसरे अकाउंट या चेन पर रीप्ले किए जा सकते हैं।<sup>[[1]](#references)[[4]](#references)</sup>

EIP-712 टाइप्ड डेटा का उपयोग करें (डोमेन में `verifyingContract` और `chainId` शामिल हों) और सफलता पर ERC-1271 का सटीक मैजिक वैल्यू `0x1626ba7e` लौटाएँ।<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="5-reverts-do-not-refund-after-validation"></span>5) सत्यापन के बाद रिवर्ट होने पर शुल्क वापस नहीं मिलता
एक बार `validateUserOp` सफल हो जाने पर शुल्क तय हो जाते हैं, भले ही बाद में निष्पादन रिवर्ट हो जाए। हमलावर बार-बार ऐसे ऑपरेशन सबमिट कर सकते हैं जो विफल होंगे, फिर भी अकाउंट से शुल्क वसूल सकते हैं।<sup>[[2]](#references)</sup>

पे-मास्टर के लिए, `validateUserOp` में साझा पूल से भुगतान करना और `postOp` में उपयोगकर्ताओं से शुल्क लेना जोखिमपूर्ण है, क्योंकि भुगतान को वापस किए बिना `postOp` रिवर्ट हो सकता है। सत्यापन के दौरान धन सुरक्षित रखें (हर उपयोगकर्ता के लिए एस्क्रो/डिपॉज़िट), `postOp` को छोटा और रिवर्ट न होने वाला रखें, और सबसे खराब स्थिति में रीइम्बर्समेंट के लिए `paymasterPostOpGasLimit` का पर्याप्त बजट रखें।<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="6-counterfactual-deployment--factory-assumptions"></span>6) काउंटरफ़ैक्चुअल डिप्लॉयमेंट / फ़ैक्टरी संबंधी मान्यताएँ
पहले `UserOperation` में अक्सर `initCode` होता है, जिससे सत्यापन के दौरान अकाउंट को **फ़ैक्टरी** के ज़रिए डिप्लॉय किया जाता है। इस पथ का ऑडिट अक्सर अधूरा रह जाता है, क्योंकि यह केवल पहली बार उपयोग पर चलता है।<sup>[[5]](#references)</sup>

आम विफलताओं में शामिल हैं:<sup>[[5]](#references)</sup>

- फ़ैक्टरी/इनिशियलाइज़र `msg.sender == entryPoint` पर भरोसा करता है, लेकिन ERC-4337 डिप्लॉयमेंट पथ `EntryPoint` से `initCode` को सीधे **नहीं** कॉल करता।
- सॉल्ट, मालिक, वैलिडेटर या मॉड्यूल कॉन्फ़िगरेशन हस्ताक्षरित इरादे से पूरी तरह बंधा नहीं है, इसलिए कोई फ्रंटरनर पहली तैनाती में आगे निकलकर हमलावर-नियंत्रित सेटिंग्स के साथ काउंटरफ़ैक्चुअल पते को निष्क्रिय कर सकता है।
- फ़ैक्टरी इडेम्पोटेंट नहीं है, इसलिए पहली बार उपयोग के प्रवाह को दोहराने पर पहले से बनाया गया पता लौटाने के बजाय वॉलेट काम करना बंद कर देता है।

सुरक्षित तरीका: हस्ताक्षरित तैनाती पैरामीटर से अपेक्षित प्रेषक का फिर से हिसाब लगाएँ, तैनाती को नियतात्मक बनाएँ (आमतौर पर `CREATE2`), और इनिशियलाइज़ेशन को केवल एक बार होने दें।<sup>[[5]](#references)</sup>

```solidity
bytes32 salt = keccak256(abi.encode(owner, validator, saltNonce));
address predicted = Create2.computeAddress(salt, keccak256(initCode));
require(predicted == sender, "bad sender");
```

## <span class="translation-source-anchor" id="7-validation-logic-that-bundlers-reject"></span>7) वैलिडेशन लॉजिक जिसे बंडलर अस्वीकार करते हैं
वैलिडेशन कोड स्थानीय परीक्षणों में सही हो सकता है, फिर भी असली बंडलरों में अनुपयोगी हो सकता है। बंडलर वैलिडेशन कई बार चलाते हैं और सबमिशन से पहले ट्रेस किया हुआ पूर्ण-बंडल वैलिडेशन करना चाहिए।<sup>[[6]](#references)</sup>

वैलिडेशन-स्कोप के इन नियमों के तहत, ये पैटर्न जोखिमभरे हैं:<sup>[[6]](#references)</sup>

- ब्लॉक पर निर्भर ऑपकोड, जैसे `TIMESTAMP`, `NUMBER` या `BLOCKHASH`
- अनुमत अकाउंट/एंटिटी स्कोप के बाहर स्टोरेज तक पहुँच, या स्टोरेज पर असीमित पुनरावृत्ति
- ऐसी बाहरी कॉल या ओरेकल रीड, जो अनुमत वैलिडेशन स्कोप के बाहर की बदल सकने वाली स्थिति पर निर्भर हों

खराब उदाहरण:

```solidity
function validateUserOp(UserOperation calldata op, bytes32 userOpHash, uint256)
    external
    returns (uint256)
{
    require(block.timestamp < expiry, "expired");
    seen[userOpHash] = true; // stateful validation can be clobbered by another op
    require(oracle.isAllowed(op.sender), "oracle changed");
    return 0;
}
```

वैलिडेशन को नियतात्मक, सीमित प्रीफ़्लाइट फ़ंक्शन मानें। यदि साझा स्थिति या बाहरी लुकअप आवश्यक हों, तो स्टेक्ड-एंटिटी नियमों का पालन करें और केवल यूनिट परीक्षण नहीं, बल्कि उसी बहु-पास बंडलर सिमुलेशन पथ का परीक्षण करें।<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="8-erc-7702-initialization-frontrun"></span>8) ERC-7702 इनिशियलाइज़ेशन फ्रंटरन
ERC-7702 किसी EOA को स्मार्ट-अकाउंट कोड का स्थायी डेलिगेशन देता है; यह डेलिगेशन इनिशियलाइज़ेशन को एटॉमिक रूप से नहीं चलाता। यदि इनिशियलाइज़ेशन को बाहरी रूप से कॉल किया जा सकता है, तो कोई पर्यवेक्षक इसमें फ्रंटरन करके खुद को मालिक के रूप में सेट कर सकता है।<sup>[[7]](#references)</sup>

शमन: इनिशियलाइज़ेशन calldata को EOA द्वारा अधिकृत होना आवश्यक करें और इनिशियलाइज़ेशन केवल एक बार होने दें। ERC-4337 EIP-7702 प्रवाह में, कॉलर को `EntryPoint.senderCreator()` तक भी सीमित करें।<sup>[[5]](#references)[[7]](#references)</sup>

```solidity
function initialize(address newOwner, bytes calldata initSig) external {
    require(owner == address(0), "already inited");
    // Verify the EOA's signature over the complete initialization calldata.
    require(_isAuthorizedByEOA(newOwner, initSig), "bad init auth");
    owner = newOwner;
}
```

## <span class="translation-source-anchor" id="quick-pre-merge-checks"></span>मर्ज से पहले की त्वरित जाँचें
- हस्ताक्षरों को `EntryPoint` के `userOpHash` का उपयोग करके वैलिडेट करें (यह गैस फ़ील्ड को बाँधता है)।
- उचिततानुसार विशेषाधिकार-प्राप्त फ़ंक्शनों को `EntryPoint` और/या `address(this)` तक सीमित करें।
- `validateUserOp` को स्टेटलेस, नियतात्मक और बंडलर सिमुलेशन नियमों के अनुकूल रखें।
- ERC-1271 के लिए EIP-712 डोमेन पृथक्करण लागू करें और सफलता पर `0x1626ba7e` लौटाएँ।
- `postOp` को न्यूनतम, सीमित और रीवर्ट न करने वाला रखें; वैलिडेशन के दौरान शुल्क सुरक्षित करें।
- पहले `initCode` पथ का अलग से परीक्षण करें: नियतात्मक तैनाती, इडेम्पोटेंट फ़ैक्टरी व्यवहार और एक-बार होने वाला इनिशियलाइज़ेशन।
- शिप करने से पहले बंडलर का बहु-पास वैलिडेशन और ट्रेस किया हुआ पूर्ण-बंडल चेक चलाएँ।
- ERC-7702 के लिए, इनिशियलाइज़ेशन को EOA प्राधिकरण से बाँधें और इसे केवल एक बार होने दें; ERC-4337 प्रवाहों में, कॉलर को `EntryPoint.senderCreator()` तक सीमित करें।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [ERC1271 रीप्ले - 15+ टीमें प्रभावित (curiousapple)](https://paragraph.com/@curiousapple/fwlBuaAuGsWwLRPTLKxB)
- [2] [ERC-4337 स्मार्ट खातों में छह गलतियाँ (ट्रेल ऑफ़ बिट्स)](https://blog.trailofbits.com/2026/03/11/six-mistakes-in-erc-4337-smart-accounts/)
- [3] [ERC-1271: कॉन्ट्रैक्ट्स के लिए मानक हस्ताक्षर सत्यापन विधि](https://eips.ethereum.org/EIPS/eip-1271)
- [4] [EIP-712: टाइप किए गए संरचित डेटा का हैशिंग और हस्ताक्षर करना](https://eips.ethereum.org/EIPS/eip-712)
- [5] [ERC-4337: वैकल्पिक मेमपूल का उपयोग करके खाता अमूर्तीकरण](https://eips.ethereum.org/EIPS/eip-4337)
- [6] [ERC-7562: खाता अमूर्तीकरण सत्यापन के दायरे के नियम](https://eips.ethereum.org/EIPS/eip-7562)
- [7] [EIP-7702: EOA के लिए कोड सेट करना](https://eips.ethereum.org/EIPS/eip-7702)

{{#include ../../banners/hacktricks-training.md}}
