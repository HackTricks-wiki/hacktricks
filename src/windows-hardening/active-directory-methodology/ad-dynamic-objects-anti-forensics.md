# <span class="translation-source-anchor" id="ad-dynamic-objects-dynamicobject-anti-forensics"></span>AD डायनेमिक ऑब्जेक्ट (dynamicObject) एंटी-फॉरेंसिक्स

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mechanics--detection-basics"></span>कार्यप्रणाली और पहचान की बुनियादी बातें

- सहायक क्लास **`dynamicObject`** से बनाया गया कोई भी ऑब्जेक्ट **`entryTTL`** (सेकंड में उलटी गिनती) और **`msDS-Entry-Time-To-Die`** (निरपेक्ष समाप्ति समय) प्राप्त करता है। जब `entryTTL` 0 पर पहुँचता है **और ऑब्जेक्ट का कोई वंशज नहीं होता**, तो Garbage Collector उसे टॉम्बस्टोन/रीसायकल-बिन के बिना मिटा देता है, जिससे निर्माता/टाइमस्टैम्प मिट जाते हैं और रिकवरी अवरुद्ध हो जाती है।<sup>[[4]](#references)</sup>
- **`entryTTL` एक परिचालन/निर्मित एट्रिब्यूट है**: LDAP क्वेरी में इसे स्पष्ट रूप से माँगें। TTL को समाप्ति से पहले `entryTTL` अपडेट करके या LDAP TTL refresh OID **`1.3.6.1.4.1.1466.101.119.1`** के ज़रिए रीफ़्रेश किया जा सकता है।
- TTL की न्यूनतम/डिफ़ॉल्ट मान फ़ॉरेस्ट-व्यापी AVA हैं, जो **`CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,...` → `msDS-Other-Settings`** में हैं: `DynamicObjectMinTTLSeconds=<seconds>` और `DynamicObjectDefaultTTLSeconds=<seconds>`। Microsoft **86400s** को डिफ़ॉल्ट TTL और **900s** को डिफ़ॉल्ट न्यूनतम मान्य TTL के रूप में दस्तावेज़ित करता है; `entryTTL` की स्कीमा सीमा **1–31557600s** है (एक सेकंड से एक वर्ष तक)।<sup>[[3]](#references)</sup> डायनेमिक ऑब्जेक्ट **Configuration/Schema पार्टिशन में समर्थित नहीं हैं**।
- **स्टैटिक से डायनेमिक में कोई रूपांतरण नहीं** होता और समाप्ति के बाद टॉम्बस्टोन चरण भी नहीं होता। IR टीमें हटाए गए ऑब्जेक्ट नियंत्रणों या Recycle Bin पर निर्भर नहीं रह सकतीं; GC के हटाने से पहले उन्हें लाइव ऑब्जेक्ट/मेटाडेटा कैप्चर करना होगा।
- रीफ़्रेश **रेप्लिका-संवेदी** होता है: यदि TTL को समाप्ति के बहुत करीब नवीनीकृत किया जाता है, तो रीफ़्रेश के रेप्लिकेट होने से पहले कोई अन्य राइटेबल रेप्लिका या GC ऑब्जेक्ट को स्थानीय रूप से मिटा सकता है। इसलिए बहुत छोटे TTL तब सबसे कारगर होते हैं जब हमलावर को पता हो कि दुरुपयोग के लिए कौन-सा DC सेवा देगा, जबकि बचावकर्ताओं को ट्रायाज के दौरान **सभी नामकरण संदर्भों / रेप्लिकाओं** से क्वेरी करनी चाहिए।
- कम अपटाइम (<24h) वाले DC पर हटाने में कुछ मिनट की देरी हो सकती है, जिससे एट्रिब्यूट क्वेरी/बैकअप करने के लिए एक छोटा प्रतिक्रिया-अवसर मिलता है। **`entryTTL`/`msDS-Entry-Time-To-Die` वाले नए ऑब्जेक्ट पर अलर्ट करके** और उन्हें अनाथ SID/टूटे हुए लिंक से जोड़कर पहचानें।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="expiry-graph-and-reference-cleanup-edge-cases"></span>समाप्ति-ग्राफ़ और संदर्भ-सफ़ाई के विशेष मामले

- डायनेमिक ऑब्जेक्ट के नीचे आने वाला हर वंशज स्वयं भी डायनेमिक होना चाहिए। समाप्त हो चुके डायनेमिक पैरेंट को तभी garbage-collect किया जाता है, जब वह लीफ़ बन जाए; यदि किसी वंशज का `msDS-Entry-Time-To-Die` बाद का है, तो DC पैरेंट की समाप्ति को अधिकतम वंशज-समाप्ति समय से आगे बढ़ा देता है। नतीजतन, एक राइटेबल डायनेमिक सबट्री **ऐसे पैरेंट को रोक/उसकी अवधि बढ़ा सकती है जो मिटने वाला दिखाई देता है**: उसकी पूरी सबट्री की गणना करें और पैरेंट के देखे गए `entryTTL` को सफ़ाई की समय-सीमा न मानें।<sup>[[4]](#references)</sup>
- समाप्ति-सफ़ाई **स्कीमा-लिंक के अनुसार** होती है। रेप्लिकाएँ हटाए गए डायनेमिक ऑब्जेक्ट को संदर्भित करने वाले लिंक्ड एट्रिब्यूट मान हटा देती हैं, लेकिन नॉन-लिंक्ड मान बनाए रखती हैं। सामान्य फ़ॉरवर्ड/बैक-लिंक सदस्यता की सफ़ाई की अपेक्षा करें, जबकि `primaryGroupID` जैसे पूर्णांक/SID/स्ट्रिंग संदर्भ, `nTSecurityDescriptor` में शामिल SID, या `gPLink` टेक्स्ट फॉरेंसिक अवशेष के रूप में बने रह सकते हैं।<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="fast-enumeration--live-triage"></span>तेज़ गणना / लाइव ट्रायाज

- केवल डोमेन NC से नहीं, बल्कि RootDSE से **सभी `namingContexts`** क्वेरी करें। डायनेमिक दुरुपयोग **`DomainDnsZones`/`ForestDnsZones`** (`dnsNode`) या एप्लिकेशन पार्टिशन में हो सकता है।
- जब तक ऑब्जेक्ट जीवित है, तुरंत **रेप्लिकेशन मेटाडेटा** और किसी भी लिंक्ड एट्रिब्यूट/ACL का डंप लें। समाप्ति के बाद आपके पास केवल **टूटे हुए `gPLink` मान, अनाथ SID, या कैश किए हुए DNS उत्तर** बच सकते हैं।<sup>[[1]](#references)</sup>

```powershell
(Get-ADForest).Domains | ForEach-Object {
  Get-ADDomainController -Filter * -Server $_ | ForEach-Object {
    $dc = $_.HostName
    (Get-ADRootDSE -Server $dc).namingContexts | ForEach-Object {
      Get-ADObject -Server $dc -LDAPFilter '(objectClass=dynamicObject)' -SearchBase $_ `
        -Properties entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID |
        Select-Object @{n='DC';e={$dc}},DistinguishedName,entryTTL,msDS-Entry-Time-To-Die,gPCFileSysPath,msDS-CreatorSID
    }
  }
}
repadmin /showobjmeta <DC> <distinguishedName>
```

## <span class="translation-source-anchor" id="maq-evasion-with-self-deleting-computers"></span>स्वयं-मिटने वाले कंप्यूटरों से MAQ से बचाव

- डिफ़ॉल्ट **`ms-DS-MachineAccountQuota` = 10** किसी भी प्रमाणित उपयोगकर्ता को कंप्यूटर बनाने देता है। निर्माण के समय `dynamicObject` जोड़ें, ताकि कंप्यूटर स्वयं मिट जाए और सबूत मिटाते हुए **कोटा स्लॉट खाली** कर दे।
- `New-MachineAccount` के भीतर Powermad में बदलाव (objectClass सूची):
  ```powershell
  $request.Attributes.Add((New-Object "System.DirectoryServices.Protocols.DirectoryAttribute" -ArgumentList "objectClass", "dynamicObject", "Computer")) > $null
  ```
- यदि अनुरोधित TTL **`DynamicObjectMinTTL` से कम** है, तो निर्माण के तरीके के अनुसार सर्वर-साइड समायोजन या अस्वीकृति की अपेक्षा करें; कई डोमेन में प्रभावी न्यूनतम मान **900s** होता है और फ़ॉलबैक/डिफ़ॉल्ट **86400s** रहता है। ADUC में `entryTTL` छिपा हो सकता है, लेकिन LDP/LDAP क्वेरी इसे दिखाती हैं।
- जब तक ऑब्जेक्ट मौजूद है, डिफेंडर कंप्यूटर ऑब्जेक्ट पर मौजूद **`msDS-CreatorSID`** से गैर-विशेषाधिकार प्राप्त निर्माता की पहचान फिर भी कर सकते हैं। डायनेमिक कंप्यूटर के समाप्त होते ही, ऑब्जेक्ट के साथ यह एट्रिब्यूशन भी मिट जाता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="stealth-primary-group-membership"></span>छिपी हुई प्राथमिक समूह सदस्यता

- एक **डायनेमिक सुरक्षा समूह** बनाएँ, फिर प्रभावी सदस्यता पाने के लिए किसी उपयोगकर्ता का **`primaryGroupID`** उस समूह के RID पर सेट करें। यह सदस्यता **`memberOf` में दिखाई नहीं देती** , लेकिन Kerberos/एक्सेस टोकन में मान्य होती है।<sup>[[1]](#references)</sup>
- TTL समाप्त होने पर **प्राथमिक-समूह हटाने की सुरक्षा के बावजूद समूह मिट जाता है**, जिससे उपयोगकर्ता का `primaryGroupID` बिगड़कर ऐसे RID की ओर संकेत करने लगता है जो मौजूद नहीं है; साथ ही, यह जाँचने के लिए कोई tombstone नहीं बचता कि विशेषाधिकार कैसे दिया गया था।
- रिपोर्टिंग टूल पर निर्भर करती है: **`Get-ADGroupMember` / `net group`** आम तौर पर प्राथमिक-समूह से मिली सदस्यता का पता लगा लेते हैं, जबकि **`memberOf`** और **`Get-ADGroup -Properties member`** ऐसा नहीं करते। `primaryGroupID` से जुड़ी व्यापक तकनीकों के लिए, [DCShadow और PGID दुरुपयोग के बारे में यह अन्य पृष्ठ](dcshadow.md) देखें।
- **AdminSDHolder-संरक्षित न होने वाले** लक्ष्यों के लिए, हमलावर डायनेमिक-समूह की तरकीब के साथ **`primaryGroupID` पढ़ने पर DACL deny** (या समूह के `member` एट्रिब्यूट पर) जोड़ सकते हैं, ताकि समूह की समय-सीमा समाप्त होने से पहले ही कई LDAP/PowerShell वर्कफ़्लो से यह संबंध छिपाया जा सके।<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="adminsdholder-orphan-sid-pollution"></span>AdminSDHolder में अनाथ SID का प्रदूषण

- किसी **कम समय तक रहने वाले डायनेमिक उपयोगकर्ता/समूह** के लिए ACE जोड़ें, जो **`CN=AdminSDHolder,CN=System,...`** पर लागू हों। TTL समाप्त होने के बाद टेम्पलेट ACL में SID **अनसुलझा (“Unknown SID”)** हो जाता है, और **SDProp (~60 मिनट)** इस अनाथ SID को सभी संरक्षित Tier-0 ऑब्जेक्ट में प्रसारित करता है।
- फॉरेंसिक जाँच में एट्रिब्यूशन खो जाता है, क्योंकि प्रिंसिपल जा चुका होता है (कोई deleted-object DN नहीं)। **नए डायनेमिक प्रिंसिपल और AdminSDHolder/विशेषाधिकार प्राप्त ACL में अचानक दिखने वाले अनाथ SID** पर निगरानी रखें।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-gpo-execution-with-self-destructing-evidence"></span>स्वतः नष्ट होने वाले साक्ष्य के साथ डायनेमिक GPO निष्पादन

- एक **डायनेमिक `groupPolicyContainer`** ऑब्जेक्ट बनाएँ, जिसमें दुर्भावनापूर्ण **`gPCFileSysPath`** हो (उदाहरण के लिए, GPODDITY की तरह SMB शेयर), और **इसे `gPLink` के ज़रिए** लक्षित OU से लिंक करें।
- क्लाइंट नीति को प्रोसेस करते हैं और हमलावर के SMB से सामग्री खींचते हैं। TTL समाप्त होने पर GPO ऑब्जेक्ट (और `gPCFileSysPath`) गायब हो जाता है; केवल **टूटा हुआ `gPLink`** GUID बचता है, जिससे निष्पादित पेलोड का LDAP साक्ष्य हट जाता है।
- क्लासिक **GPODDITY-शैली** की सफ़ाई से यह परिचालन की दृष्टि से अधिक साफ़ है: मूल `gPCFileSysPath` को खुद बहाल करने के बजाय, AD टाइमर समाप्त होने पर दुर्भावनापूर्ण GPC को अपने-आप हटा देता है।<sup>[[1]](#references)</sup> प्रोटोकॉल और टूलिंग के विवरण यहाँ दोहराने के बजाय [ACL पर्सिस्टेंस का दुरुपयोग](acl-persistence-abuse/README.md#gpcfilesyspath-poisoning-with-gpoddity) देखें।

## <span class="translation-source-anchor" id="ephemeral-ad-integrated-dns-redirection"></span>क्षणिक AD-एकीकृत DNS रीडायरेक्शन

- AD DNS रिकॉर्ड **`dnsNode`** ऑब्जेक्ट होते हैं, जो **DomainDnsZones/ForestDnsZones** में मौजूद रहते हैं। उन्हें **डायनेमिक ऑब्जेक्ट** के रूप में बनाने से अस्थायी होस्ट रीडायरेक्शन (क्रेडेंशियल कैप्चर/MITM) संभव होता है। क्लाइंट दुर्भावनापूर्ण A/AAAA प्रतिक्रिया को कैश कर लेते हैं; बाद में रिकॉर्ड अपने-आप मिट जाता है, जिससे ज़ोन साफ़ दिखाई देता है (दृश्य को रीफ़्रेश करने के लिए DNS Manager में ज़ोन फिर से लोड करना पड़ सकता है)।
- पता लगाना: रेप्लिकेशन/इवेंट लॉग के ज़रिए **`dynamicObject`/`entryTTL`** वाला कोई भी DNS रिकॉर्ड मिलने पर अलर्ट करें; क्षणिक रिकॉर्ड मानक DNS लॉग में शायद ही दिखते हैं।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hybrid-entra-id-delta-sync-gap-note"></span>हाइब्रिड Entra ID डेल्टा-सिंक अंतर (नोट)

- Entra Connect डेल्टा सिंक, हटाए जाने का पता लगाने के लिए **tombstone** पर निर्भर करता है। एक **डायनेमिक ऑन-प्रिमाइसेस उपयोगकर्ता** Entra ID से सिंक हो सकता है, फिर बिना tombstone के समय-सीमा समाप्त होने पर हट सकता है—डेल्टा सिंक क्लाउड खाते को नहीं हटाएगा, जिससे **अनाथ सक्रिय Entra उपयोगकर्ता** तब तक बना रहेगा, जब तक **प्रारंभिक/पूर्ण सिंक** न कराया जाए या क्लाउड से उसे मैन्युअल रूप से साफ़ न किया जाए।<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Active Directory में डायनेमिक ऑब्जेक्ट: छिपा हुआ खतरा](https://www.tenable.com/blog/active-directory-dynamic-objects-stealthy-threat)
- [2] [प्राइमरी ग्रुप के व्यवहार, रिपोर्टिंग और दुरुपयोग के रोमांचक पहलू](https://trustedsec.com/blog/adventures-in-primary-group-behavior-reporting-and-exploitation)
- [3] [TTL सीमाओं का कॉन्फ़िगरेशन](https://learn.microsoft.com/en-us/windows/win32/ad/configuration-of-ttl-limits)
- [4] [[MS-ADTS]: DynamicObject की आवश्यकताएँ](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/a0ea4e75-4b34-4f97-ae06-a8b19a5aaa5b)
{{#include ../../banners/hacktricks-training.md}}
