# <span class="translation-source-anchor" id="golden-gmsadmsa-attack-offline-derivation-of-managed-service-account-passwords"></span>Golden gMSA/dMSA हमला (Managed Service Account पासवर्ड का ऑफ़लाइन व्युत्पादन)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>अवलोकन

Windows Managed Service Accounts ऐसे डोमेन principal होते हैं जिन्हें इस तरह बनाया गया है कि सेवाएँ चलाने के लिए किसी एडमिनिस्ट्रेटर को लंबे समय तक इस्तेमाल होने वाला पासवर्ड संभालना न पड़े:

1. **gMSA** (group Managed Service Account) का उपयोग उन कंप्यूटरों द्वारा किया जा सकता है जिन्हें `msDS-GroupMSAMembership` / `PrincipalsAllowedToRetrieveManagedPassword` के माध्यम से अधिकृत किया गया है।
2. **dMSA** (delegated Managed Service Account) को **Windows Server 2025** में पेश किया गया था। यह सामान्य प्रमाणीकरण को अधिकृत मशीन पहचानों से जोड़ता है और माइग्रेशन वर्कफ़्लो के ज़रिए किसी पुराने service account की जगह ले सकता है।

**Golden dMSA** को **BadSuccessor** न समझें। Golden dMSA के लिए KDS root-key सामग्री से समझौता करना और managed-account keys व्युत्पन्न करना आवश्यक है; [BadSuccessor](badsuccessor-dmsa-migration-abuse.md) इसके बजाय dMSA object और उसके migration attributes पर नियंत्रण का दुरुपयोग करता है।

DC हर gMSA के लिए अलग से बनाया गया कोई स्पष्ट-पाठ पासवर्ड संग्रहीत नहीं करता। वह **KDS root key**, समय-सूचकांकित Group Key Distribution Protocol (GKDI) key और account SID से account password व्युत्पन्न करता है। Root-key objects, `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,...` के नीचे मौजूद `msKds-ProvRootKey` objects होते हैं; संवेदनशील मान `msKds-RootKeyData` है। `msDS-ManagedPasswordId` **GUID नहीं है**: यह एक binary key identifier है जिसमें KDS root-key GUID, GKDI `L0`/`L1`/`L2` indexes और domain/forest metadata शामिल होते हैं। DC `GMSA PASSWORD` label और context के रूप में binary SID का इस्तेमाल करके KDF लागू करता है, फिर `MSDS-MANAGEDPASSWORD_BLOB` केवल उन principals को उपलब्ध कराता है जिन्हें gMSA पासवर्ड पुनः प्राप्त करने के लिए अधिकृत किया गया है।<sup>[[2]](#references)</sup>

सामान्य परिचालन में dMSA इससे अलग होता है: इसका secret DC पर ही रहने के लिए होता है और KDC अधिकृत मशीन को credentials जारी करता है। हालाँकि, dMSA में अंतर्निहित KDS/GKDI password derivation का फिर से उपयोग होता है। Golden dMSA उस secret को सीधे पुनर्निर्मित करता है और इस तरह सेवा होस्ट पर machine-bound flow और Credential Guard को बायपास कर देता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="golden-gmsa--golden-dmsa-attack"></span>Golden gMSA / Golden dMSA हमला

KDS root key निकाल लेने के बाद, हमलावर उस key से जुड़े खातों के पासवर्ड `msDS-ManagedPassword` पढ़े बिना व्युत्पन्न कर सकता है। इससे प्रति-account पासवर्ड-पुनर्प्राप्ति ACL बायपास हो जाता है और जब तक समझौता की गई root key इस्तेमाल में रहती है, सामान्य managed-password rotations के बाद भी यह जारी रहता है। gMSA के लिए, पढ़ा जा सकने वाला `msDS-ManagedPasswordId` आमतौर पर सटीक key identifier देता है। ACL-प्रतिबंधित dMSA के लिए, Golden dMSA अज्ञात identifier को घटाकर केवल **1,024 संभावित मानों** तक सीमित कर देता है।<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="prerequisites"></span>आवश्यकताएँ

* संबंधित KDS root-key object, जो आमतौर पर Enterprise Admin / forest-root Domain Admin अधिकारों के साथ, writable DC पर `SYSTEM` के रूप में, या किसी उजागर writable-DC database अथवा backup से प्राप्त किया जाता है।<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>
* लक्षित account का SID, DNS domain, forest name और `sAMAccountName`।<sup>[[1]](#references)[[2]](#references)</sup>
* सीधे gMSA की गणना के लिए उसका base64-encoded `msDS-ManagedPasswordId`; Golden dMSA के लिए इसके बजाय इसका अनुमान लगाया जा सकता है।<sup>[[1]](#references)[[2]](#references)</sup>
* [`GoldenDMSA`](https://github.com/Semperis/GoldenDMSA) के लिए .NET Framework 4.7.2 वाला x64 Windows host।<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="phase-1---extract-the-kds-root-key"></span>चरण 1 - KDS root key निकालें

`GoldenDMSA` और [`GoldenGMSA`](https://github.com/Semperis/GoldenGMSA) root-key object fields को base64 blob के रूप में export करते हैं। यदि domain argument न दिया जाए, तो ये टूल forest root को query करते हैं और इनके लिए उपयुक्त privileged directory access आवश्यक होता है।<sup>[[1]](#references)[[2]](#references)</sup> Domain/forest argument देने पर, writable DC पर `SYSTEM` के रूप में उस DC की स्थानीय Configuration naming-context replica को query किया जा सकता है।<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>

```cmd
:: GoldenDMSA: Enterprise Admin, or SYSTEM on a writable DC with --domain
GoldendMSA.exe kds
GoldendMSA.exe kds -g KDS_ROOT_KEY_GUID
GoldendMSA.exe kds --domain child.example.local

:: GoldenGMSA equivalents
GoldenGMSA.exe kdsinfo
GoldenGMSA.exe kdsinfo --guid KDS_ROOT_KEY_GUID
```

रूट-की GUID और base64 रूट-की ब्लॉब, दोनों रिकॉर्ड करें। रजिस्ट्री `SECURITY`/`SYSTEM` हाइव का एक्सपोर्ट अपने-आप में KDS रूट की नहीं है: आधिकारिक सामग्री AD Configuration पार्टिशन में होती है।<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="phase-2---enumerate-gmsa--dmsa-objects"></span>चरण 2 - gMSA / dMSA ऑब्जेक्ट्स की गणना करें

gMSA के लिए, `sAMAccountName`, `objectSid`, और बाइनरी `msDS-ManagedPasswordId` प्राप्त करें। आम तौर पर बाद वाला तब भी पढ़ा जा सकता है, जब कॉलर को `msDS-ManagedPassword` प्राप्त करने की अनुमति न हो।<sup>[[2]](#references)</sup>

```powershell
Get-ADServiceAccount -Filter * -Properties objectSid,msDS-ManagedPasswordId |
    Select-Object sAMAccountName,objectSid,msDS-ManagedPasswordId

GoldenGMSA.exe gmsainfo --domain example.local
```

dMSA का डिफ़ॉल्ट ACL कम विशेषाधिकार वाले उपयोगकर्ताओं को LDAP enumeration करने से रोक सकता है। `GoldenDMSA info` या तो LDAP को query कर सकता है या candidate RIDs की enumeration करके `\PIPE\lsarpc` के ज़रिए `LsaLookupSids` का उपयोग करते हुए SIDs को resolve कर सकता है, फिर dMSAs को computer accounts और gMSAs से अलग पहचान सकता है।<sup>[[1]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe info -d example.local -m ldap
GoldendMSA.exe info -d example.local -m brute -u alice -p PASSWORD -o EXAMPLE -r 5000
```

### <span class="translation-source-anchor" id="phase-3---reconstruct-or-guess-msds-managedpasswordid"></span>चरण 3 - `msDS-ManagedPasswordId` का पुनर्निर्माण करें या उसका अनुमान लगाएँ

कुंजी पहचानकर्ता में `L0Index`, `L1Index`, और `L2Index` शामिल होते हैं, न कि खाता-निर्माण का टाइमस्टैम्प जिसके बाद रैंडम बिट्स हों। Semperis ने पाया कि पासवर्ड-जनरेशन पाथ उम्मीदवार `L0Index` का उपयोग नहीं करता, जबकि `L1Index` और `L2Index` में से प्रत्येक के मान `0..31` तक सीमित हैं। नतीजतन, ऐसा हमलावर जिसे root-key GUID, डोमेन, फ़ॉरेस्ट और SID की जानकारी हो, सभी `32 * 32 = 1,024` उम्मीदवार पहचानकर्ता बना सकता है।<sup>[[1]](#references)</sup>

```cmd
:: Write 1,024 base64 ManagedPasswordId candidates to KDS_ROOT_KEY_GUID.txt
GoldendMSA.exe wordlist -s DMSA_SID -d example.local -f example.local -k KDS_ROOT_KEY_GUID

:: Derive and validate candidates; -t caches the successful TGT
GoldendMSA.exe bruteforce -s DMSA_SID -i KDS_ROOT_KEY_GUID -k KDS_ROOT_KEY_BASE64 -d example.local -u svc_dmsa$ -t
```

Derivations ऑफ़लाइन होते हैं, लेकिन live candidate की पहचान करने के लिए आमतौर पर authentication attempts की आवश्यकता होती है। इससे सही key मिलने से पहले failed Kerberos pre-authentication या NTLM validation की एक तेज़ श्रृंखला उत्पन्न हो सकती है। AES Kerberos keys के लिए, tool द्वारा इस्तेमाल किया जाने वाला managed-account salt `UPPERCASE.DNS.DOMAIN` + `host` + account का trailing `$` के बिना lowercase UPN होता है (उदाहरण के लिए, `EXAMPLE.LOCALhostsvc_dmsa.example.local`)।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="phase-4---compute-and-use-the-password"></span>चरण 4 - पासवर्ड की गणना करें और उसका उपयोग करें

यदि सटीक identifier ज्ञात है, तो 256-byte password buffer की गणना करें और उसे NTLM/AES material में बदलें। इन tools द्वारा प्रिंट किया गया base64 मान encoded password buffer है, **स्वयं LDAP `MSDS-MANAGEDPASSWORD_BLOB` नहीं**।<sup>[[2]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe compute -s ACCOUNT_SID -k KDS_ROOT_KEY_BASE64 -d example.local -m MANAGED_PASSWORD_ID_BASE64
GoldendMSA.exe convert -d example.local -u svc_account$ -p BASE64_PASSWORD

GoldenGMSA.exe compute --sid ACCOUNT_SID --kdskey KDS_ROOT_KEY_BASE64 --pwdid MANAGED_PASSWORD_ID_BASE64
```

NTLM परिणाम का उपयोग वहाँ किया जा सकता है जहाँ NTLM स्वीकार्य है; AES key का उपयोग overpass-the-hash / TGT अनुरोधों के लिए किया जा सकता है, जहाँ managed account केवल AES का उपयोग करता है। इससे समझौता किए गए managed service account के privileges, SPNs, delegation configuration और resource access मिलते हैं, और हमलावर की मशीन को `PrincipalsAllowedToRetrieveManagedPassword` में जोड़ने की आवश्यकता नहीं होती।<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="offline-derivation-from-a-dc-database-backup"></span>DC database backup से offline derivation

Database प्राप्त करने के लिए, [Windows credentials चुराना](../stealing-credentials/) देखें।

यदि आपके पास पहले से किसी **writable** DC की `ntds.dit` प्रति है, तो DSInternals का `Get-ADDBServiceAccount` उस प्रति से gMSA/dMSA objects और KDS root keys पढ़ता है और LDAP queries या online dMSA candidate-validation loop के बिना managed accounts के NT hash और Kerberos keys निकालता है।<sup>[[6]](#references)[[7]](#references)</sup> इसके लिए `SYSTEM` hive या BootKey की आवश्यकता नहीं होती, क्योंकि ये inputs database में encrypted नहीं होते।<sup>[[7]](#references)</sup>

```powershell
Import-Module DSInternals
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit'
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit' -EffectiveTime (Get-Date).AddMonths(1)
```

`-EffectiveTime` व्युत्पन्न करने के लिए key cycle चुनता है, इसलिए कोई पुराना backup भी मौजूदा या भविष्य की key दे सकता है **यदि** उसमें वह account और KDS root key मौजूद हों जिनका उपयोग अब भी हो रहा है।<sup>[[6]](#references)[[7]](#references)</sup> यह RODC backup के ज़रिए कोई रास्ता नहीं है: `msKds-RootKeyData` RODC filtered attribute set में है, और cmdlet RODC databases को support नहीं करता।<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-configuration-partition-abuse"></span>Cross-domain Configuration-partition का दुरुपयोग

KDS root-key objects forest Configuration naming context में रहते हैं।<sup>[[5]](#references)</sup> उनका key material child domains के writable DCs तक पहुँचता है, लेकिन `msKds-RootKeyData` RODCs से filter किया जाता है।<sup>[[5]](#references)[[6]](#references)</sup> नतीजतन, writable child-domain DC पर `SYSTEM` local replica से forest-root KDS material पढ़ सकता है, भले ही child Domain Admins forest-root DC से सीधे उस object को न पढ़ सकें।<sup>[[5]](#references)</sup> यदि attacker parent-domain gMSA का `msDS-ManagedPasswordId` भी पढ़ सकता है, तो GoldenGMSA उस parent account का password calculate कर सकता है; SID filtering इस cryptographic attack को नहीं रोकता।<sup>[[5]](#references)</sup>

```cmd
:: Run as SYSTEM on a writable child.example.local DC
GoldenGMSA.exe kdsinfo --forest child.example.local

:: Query target metadata in the parent, then combine both inputs
GoldenGMSA.exe gmsainfo --domain example.local
GoldenGMSA.exe compute --sid PARENT_GMSA_SID --domain example.local --forest child.example.local
```

## <span class="translation-source-anchor" id="detection-containment-and-recovery"></span>पहचान, नियंत्रण और पुनर्प्राप्ति

* **Master Root Keys** कंटेनर पर एक SACL कॉन्फ़िगर करें, जो `msKds-ProvRootKey` ऑब्जेक्ट्स को विरासत में मिले और `msKds-RootKeyData` के सफल रीड्स के लिए हो। Directory Service Access auditing सक्षम होने पर, ऑनलाइन extraction से Security event **4662** उत्पन्न होता है; उन subjects की जाँच करें जो अपेक्षित DCs या Tier-0 operators नहीं हैं। इन SACLs और root-key object ACLs में हुए बदलावों का भी audit करें।<sup>[[1]](#references)[[2]](#references)[[4]](#references)</sup>
* child-to-parent attack में, KDS object को compromised child DC की local replica से पढ़ा जाता है, इसलिए forest-root domain को संभव है कि वह read दिखाई न दे। parent domain में, `msDS-GroupManagedServiceAccount` objects पर `msDS-ManagedPasswordId` (schema GUID `0e78295a-c6d3-0a40-b491-d62251ffa0a6`) के सफल रीड्स का audit करें और किसी अन्य domain के principals द्वारा किए गए रीड्स की जाँच करें।<sup>[[5]](#references)</sup>
* KDS-object access का संबंध managed accounts द्वारा किए गए असामान्य logons और `$` प्रत्यय वाले service accounts के लिए Kerberos/NTLM failures की तेज़ बढ़ोतरी से जोड़कर देखें। पहले हुए database/backup theft के बाद की offline computation किसी live DC को दिखाई नहीं देती।<sup>[[1]](#references)[[3]](#references)</sup>
* root-key exposure के बाद सामान्य password rotation पर्याप्त नहीं है। Microsoft की वर्तमान recovery procedure एक नया KDS root key बनाती है, सभी संबंधित DCs पर KDS को restart करती है और प्रभावित accounts को उस key पर ले जाती है। यदि exposure का दायरा/समय अज्ञात है और सुरक्षित roll का इंतज़ार करना स्वीकार्य नहीं है, तो compromised key का उपयोग करने वाले हर gMSA को बदलें; यदि दायरा ज्ञात है, तो Microsoft सुरक्षित rolling को बाध्य करने के लिए एक authoritative-restore workflow दस्तावेज़ करता है। पुरानी key को हटाने से पहले `msDS-ManagedPasswordId` में नए key GUID की पुष्टि करें।<sup>[[4]](#references)</sup>
* DC database और backup तक पहुँच, Configuration-partition replication, और KDS root-key administration को Tier-0 मानें। `ManagedPasswordIntervalInDays` को कम करने से कुछ recovery windows सीमित होती हैं, लेकिन पहले से compromised root key निरस्त नहीं होती।<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tooling"></span>टूलिंग

* [`DSInternals`](https://github.com/MichaelGrafnetter/DSInternals) - writable DC database backup से managed-account key की offline derivation।<sup>[[7]](#references)</sup>
* [`Semperis/GoldenDMSA`](https://github.com/Semperis/GoldenDMSA) - dMSA/gMSA enumeration, identifier generation, 1,024-candidate validation, password computation, और NTLM/AES conversion।<sup>[[3]](#references)</sup>
* [`Semperis/GoldenGMSA`](https://github.com/Semperis/GoldenGMSA/) - gMSA/KDS enumeration और ऑनलाइन, ऑफ़लाइन तथा cross-domain password computation।<sup>[[2]](#references)</sup>
* [`Rubeus`](https://github.com/GhostPack/Rubeus) और [`Impacket`](https://github.com/fortra/impacket) - अधिकृत परीक्षण में derived NTLM/AES keys का उपयोग या सत्यापन करें।



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Golden dMSA - delegated Managed Service Accounts के लिए authentication bypass](https://www.semperis.com/blog/golden-dmsa-what-is-dmsa-authentication-bypass/)
- [2] [gMSA Active Directory हमले](https://www.semperis.com/blog/golden-gmsa-attack/)
- [3] [Semperis/GoldenDMSA GitHub repository](https://github.com/Semperis/GoldenDMSA)
- [4] [Microsoft - Golden gMSA attack से कैसे उबरें](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
- [5] [डोमेन्स के बीच सुरक्षा सीमा के रूप में SID filter? भाग 5 - Golden gMSA trust attack](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [6] [SpecterOps - ntds.dit Files से आख़िरी बूँद तक रस निकालना](https://specterops.io/blog/2025/08/14/juicing-ntds-dit-files-last-drop-dsinternals-powershell-active-directory-offline-attacks/)
- [7] [DSInternals - Get-ADDBServiceAccount दस्तावेज़ीकरण](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBServiceAccount.md)
{{#include ../../banners/hacktricks-training.md}}
