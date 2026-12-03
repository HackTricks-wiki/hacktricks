# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound और अन्य Active Directory गणना टूल

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> ध्यान दें: इस पृष्ठ में Active Directory संबंधों की **गणना** और **दृश्यांकन** करने के कुछ सबसे उपयोगी टूल दिए गए हैं। गुप्त **Active Directory Web Services (ADWS)** चैनल से संग्रह के लिए ऊपर दिया गया संदर्भ देखें।

---

## AD Explorer

[AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer) (Sysinternals) एक उन्नत **AD दर्शक और संपादक** है, जो ये सुविधाएँ देता है:

* डायरेक्टरी ट्री को GUI में ब्राउज़ करना
* ऑब्जेक्ट विशेषताओं और सुरक्षा डिस्क्रिप्टर को संपादित करना
* ऑफ़लाइन विश्लेषण के लिए स्नैपशॉट बनाना और उनकी तुलना करना

### <span class="translation-source-anchor" id="quick-usage"></span>त्वरित उपयोग

1. टूल शुरू करें और किसी भी डोमेन क्रेडेंशियल से `dc01.corp.local` से कनेक्ट करें।
2. `File ➜ Create Snapshot` के ज़रिए ऑफ़लाइन स्नैपशॉट बनाएँ।
3. अनुमति में हुए बदलावों का पता लगाने के लिए `File ➜ Compare` से दो स्नैपशॉट की तुलना करें।

---

## ADRecon

[ADRecon](https://github.com/adrecon/ADRecon) डोमेन से बड़ी मात्रा में आर्टिफ़ैक्ट (ACL, GPO, ट्रस्ट, CA टेम्पलेट …) निकालता है और **Excel रिपोर्ट** तैयार करता है।

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound (ग्राफ़ दृश्यांकन)

[BloodHound](https://github.com/SpecterOps/BloodHound) ऑन-प्रिमाइसेस AD, Entra ID और OpenGraph के ज़रिए शामिल किए गए हमले की सतह से जुड़े अतिरिक्त डेटा में छिपे विशेषाधिकार संबंधों को उजागर करने के लिए ग्राफ़ सिद्धांत का उपयोग करता है।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>डिप्लॉयमेंट (Docker CE)

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>कलेक्टर

* `SharpHound.exe` / `Invoke-BloodHound` – नेटिव या PowerShell वैरिएंट
* `RustHound-CE` – Linux, macOS और Windows के लिए क्रॉस-प्लेटफ़ॉर्म CE कलेक्टर
* `NetExec --bloodhound` – Linux से तेज़ LDAP-आधारित संग्रह
* `AzureHound` – Entra ID की गणना
* **SoaPy + BOFHound** – ADWS संग्रह (ऊपर दिया लिंक देखें)

> OpenGraph आने पर BloodHound CE `v8+` में कलेक्टर के आउटपुट का फ़ॉर्मैट बदल गया। पुराने BloodHound या CE के पुराने इंस्टॉल से अपग्रेड करने के बाद, डेटा इम्पोर्ट करने से पहले मौजूदा कलेक्टरों से फिर से खोज चलाएँ।<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>SharpHound के सामान्य मोड

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

कलेक्टर JSON जनरेट करते हैं, जिसे BloodHound GUI के ज़रिए इंपोर्ट किया जाता है।

#### <span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>डोमेन से जुड़ा न हुआ Windows होस्ट इस्तेमाल करके SharpHound

यदि आपकी ऑपरेटर VM लक्ष्य डोमेन से जुड़ी नहीं है, तो DNS को किसी DC पर सेट करें, **केवल-नेटवर्क** शेल शुरू करें, पुष्टि करें कि आप DC पर `SYSVOL`/`NETLOGON` देख सकते हैं, और फिर रिमोट डोमेन के विरुद्ध कलेक्शन करें:

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

यह अस्थायी जंप बॉक्स या ऑपरेटर वर्कस्टेशन के लिए उपयोगी है, जिन्हें डोमेन से नहीं जोड़ा जाना चाहिए।

#### <span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>Linux/macOS से क्रॉस-प्लैटफ़ॉर्म कलेक्शन

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

यदि आप गैर-Windows होस्ट से CE-संगत आउटपुट चाहते हैं, तो `RustHound-CE` एक अच्छा डिफ़ॉल्ट विकल्प है।<sup>[[2]](#references)</sup> LDAP सत्यापन या स्प्रेइंग के लिए पहले से `NetExec` का इस्तेमाल कर रहे हों और ग्राफ़ को तुरंत इंपोर्ट करना चाहते हों, तो यह सुविधाजनक है। गैर-AD डेटासेट के लिए, BloodHound OpenGraph को [ShareHound](../../network-services-pentesting/pentesting-smb/README.md) जैसे कलेक्टरों के साथ विस्तारित किया जा सकता है।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder (OpenGraph पथ प्राथमिकता निर्धारण)

जब ग्राफ़ इतना बड़ा हो कि उसमें मैन्युअल रूप से आगे बढ़ना मुश्किल हो, तो [ADPathFinder](https://github.com/NetSPI/AD-PathFinder), BloodHound CE/OpenGraph के ऊपर काम करता है। यह केवल यह पूछने के बजाय कि क्या कोई एक प्रिंसिपल किसी एक लक्ष्य तक पहुँच सकता है, कम विशेषाधिकार वाले कई उपयोगकर्ताओं और कंप्यूटरों से उच्च-मूल्य वाली ऑब्जेक्ट तक के सबसे छोटे पथों की गणना करता है, समान एजों का दोबारा इस्तेमाल करने वाले पथों को समूहित करता है, और उस साझा अवरोध-बिंदु को सामने लाता है जिसका सबसे पहले समाधान किया जाना चाहिए।<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

`MSSQLHound` और `ConfigManBearPig` का डेटा इंपोर्ट होने पर, एक ही निष्कर्ष [AD CS](ad-certificates.md), [MSSQL AD का दुरुपयोग](abusing-ad-mssql.md), और [SCCM हमले के पथों](sccm-management-point-relay-sql-policy-secrets.md) को जोड़ सकता है, बजाय इसके कि उन्हें अलग-अलग सुरागों के रूप में छोड़ दिया जाए।<sup>[[4]](#references)</sup> साझा पथ का उदाहरण:

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- हर एज पर **प्रभावी सुरक्षा संदर्भ** को ट्रैक करें। जैसे ही किसी ट्रांज़िशन को विशेषाधिकार प्राप्त डोमेन पहचान के रूप में निष्पादित किया जाता है, पथ डोमेन के लिए महत्वपूर्ण बन जाता है—भले ही इसकी शुरुआत किसी सामान्य उपयोगकर्ता से हुई हो।
- समूहित निष्कर्ष **अवरोध-बिंदु के समाधान** के लिए आदर्श हैं: SQL इम्पर्सोनेशन अनुमति, लिंक्ड-सर्वर ट्रस्ट, सर्टिफ़िकेट टेम्पलेट के दुरुपयोग का पथ या SCCM असाइनमेंट हटाने से एक साथ कई सबसे छोटे पथ समाप्त हो सकते हैं।
- **ग्राफ़ संदर्भ** के आधार पर “मध्यम” निष्कर्षों की प्राथमिकता फिर से तय करें। SMB साइनिंग बंद होना, WebClient का खुला होना, डेलीगेशन की गलतियाँ या NTLM-रिले योग्य SQL सर्वर तब अधिक प्राथमिकता के योग्य हैं, जब समझौता किए गए नोड से Domain Admins, Domain Controllers, CAs या SCCM साइट सर्वरों तक आगे के पथ मौजूद हों।
- यदि आपके पास `NTDS.dit` आउटपुट और hashcat potfile भी है, तो `--pwd` क्रैक किए गए पासवर्डों को BloodHound प्रॉपर्टीज़ से जोड़ता है, जिससे आप सामान्य पासवर्ड पुनः-उपयोग को विशेषाधिकार प्राप्त, Kerberoastable, AS-REP roastable या पथ-संबंधित खातों की क्रैक की गई क्रेडेंशियल्स से तुरंत अलग कर सकते हैं।

### <span class="translation-source-anchor" id="privilege--logon-right-collection"></span>विशेषाधिकार और लॉगऑन अधिकारों का कलेक्शन

Windows के **टोकन विशेषाधिकार** (जैसे, `SeBackupPrivilege`, `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`) DACL जाँचों को बायपास कर सकते हैं; इसलिए पूरे डोमेन में उनकी मैपिंग करने से स्थानीय LPE एज सामने आते हैं, जिन्हें केवल ACL वाले ग्राफ़ नहीं दिखा पाते। **लॉगऑन अधिकार** (`SeInteractiveLogonRight`, `SeRemoteInteractiveLogonRight`, `SeNetworkLogonRight`, `SeServiceLogonRight`, `SeBatchLogonRight` और उनके `SeDeny*` समकक्ष) टोकन बनने से पहले ही LSA द्वारा लागू किए जाते हैं, और निषेधों को प्राथमिकता मिलती है; इसलिए ये पार्श्व गति (RDP/SMB/शेड्यूल्ड टास्क/सर्विस लॉगऑन) पर ठोस रोक लगाते हैं।<sup>[[3]](#references)</sup>

संभव हो तो **कलेक्टरों को उन्नत अधिकारों के साथ चलाएँ** : UAC, इंटरैक्टिव एडमिन के लिए ( `NtFilterToken` के ज़रिए) फ़िल्टर किया हुआ टोकन बनाता है, जो संवेदनशील विशेषाधिकार हटा देता है और एडमिन SID को केवल-निषेध के रूप में चिह्नित करता है। यदि आप गैर-उन्नत शेल से विशेषाधिकारों की गणना करते हैं, तो उच्च-मूल्य वाले विशेषाधिकार दिखाई नहीं देंगे और BloodHound उन एजों को इंपोर्ट नहीं करेगा।<sup>[[3]](#references)</sup>

अब SharpHound कलेक्शन की दो पूरक रणनीतियाँ उपलब्ध हैं:<sup>[[3]](#references)</sup>

- **GPO/SYSVOL पार्सिंग (गुप्त, कम विशेषाधिकार वाला):**
  1. LDAP के ज़रिए GPO की गणना करें (`(objectCategory=groupPolicyContainer)`) और हर `gPCFileSysPath` पढ़ें।
  2. SYSVOL से `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf` प्राप्त करें और उस `[Privilege Rights]` अनुभाग को पार्स करें, जो विशेषाधिकार/लॉगऑन-अधिकारों के नामों को SID से मैप करता है।
  3. OU/साइट/डोमेन पर `gPLink` के ज़रिए GPO लिंक हल करें, लिंक किए गए कंटेनरों में कंप्यूटरों की सूची बनाएँ और उन अधिकारों को उन मशीनों से जोड़ें।
  4. फ़ायदा: सामान्य उपयोगकर्ता के साथ काम करता है और गतिविधि शांत रहती है; कमी: केवल GPO के ज़रिए दिए गए अधिकार दिखते हैं (स्थानीय बदलाव छूट जाते हैं)।

- **LSA RPC गणना (शोरगुल वाली, सटीक):**
  - टार्गेट पर स्थानीय एडमिन वाले संदर्भ से Local Security Policy खोलें और RPC के ज़रिए असाइन किए गए प्रिंसिपलों की गणना करने के लिए हर विशेषाधिकार/लॉगऑन-अधिकार पर `LsaEnumerateAccountsWithUserRight` कॉल करें।
  - फ़ायदा: स्थानीय रूप से या GPO के बाहर सेट किए गए अधिकार भी पकड़ता है; कमी: नेटवर्क ट्रैफ़िक शोरगुल वाला होता है और हर होस्ट पर एडमिन अधिकार चाहिए।

**इन एजों से सामने आया दुरुपयोग का उदाहरण:** `CanRDP` ➜ वह होस्ट जहाँ आपके उपयोगकर्ता के पास `SeBackupPrivilege` भी है ➜ फ़िल्टर किए गए टोकन से बचने के लिए उन्नत शेल शुरू करें ➜ बैकअप सेमांटिक्स का उपयोग करके `SAM` और `SYSTEM` हाइव पढ़ें कड़े DACL के बावजूद `secretsdump.py` को ऑफ़लाइन चलाने और एक्सफ़िल्ट्रेट किए गए डेटा का उपयोग करके पार्श्व गति/विशेषाधिकार वृद्धि के लिए स्थानीय Administrator का NT हैश निकालने हेतु बैकअप सेमांटिक्स का इस्तेमाल करके <sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>BloodHound के साथ Kerberoasting को प्राथमिकता देना

Kerberoasting को लक्षित रखने के लिए ग्राफ़ का संदर्भ इस्तेमाल करें:

1. ADWS-संगत कलेक्टर से एक बार डेटा इकट्ठा करें और ऑफ़लाइन काम करें:
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. ZIP इंपोर्ट करें, प्रभावित प्रिंसिपल को अपने नियंत्रण में चिह्नित करें और एडमिन/इन्फ़्रा अधिकारों वाले SPN खातों को सामने लाने के लिए अंतर्निर्मित क्वेरी चलाएँ (*Kerberoastable उपयोगकर्ता*, *Domain Admins तक के सबसे छोटे रास्ते*)।
3. प्रभाव-क्षेत्र के आधार पर SPN को प्राथमिकता दें; क्रैक करने से पहले `pwdLastSet`, `lastLogon` और अनुमत एन्क्रिप्शन प्रकारों की समीक्षा करें।
4. केवल चुने हुए टिकटों का अनुरोध करें, ऑफ़लाइन क्रैक करें, फिर नई पहुँच के साथ BloodHound में दोबारा क्वेरी करें:
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

[Group3r](https://github.com/Group3r/Group3r) **Group Policy Objects** की गणना करता है और गलत कॉन्फ़िगरेशन को उजागर करता है।

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

[PingCastle](https://www.pingcastle.com/documentation/) Active Directory की **स्वास्थ्य-जाँच** करता है और जोखिम स्कोरिंग वाली HTML रिपोर्ट तैयार करता है।

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [BloodHound Community Edition v8 में OpenGraph लॉन्च: Active Directory और Entra ID से आगे पहचान-आधारित आक्रमण-पथ](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [ACL से आगे: BloodHound के साथ Windows विशेषाधिकार-वृद्धि पथों का मानचित्रण](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder: BloodHound CE में OpenGraph आक्रमण-पथ मैपिंग](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
