# Shadow Credentials

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Einleitung <a href="#3f17" id="3f17"></a>

**Sieh dir den Originalbeitrag an, um [alle Informationen zu dieser Technik](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab) zu erhalten.**<sup>[[1]](#references)</sup>

Zusammenfassend kann die Kontrolle über **`msDS-KeyCredentialLink`** eines Benutzers oder Computers einem Angreifer ermöglichen, ein Key Credential hinzuzufügen, sich mit PKINIT als dieses Objekt zu authentifizieren und – sofern KDC und Konto die erforderlichen Abläufe unterstützen – das resultierende Ticket mit `S4U2Self`/User-to-User zu verwenden, um den NT-Hash des Objekts wiederherzustellen.<sup>[[1]](#references)</sup>

Im Beitrag wird eine Methode beschrieben, mit der **Public-Key-/Private-Key-Authentifizierungsanmeldedaten** eingerichtet werden, um ein eindeutiges **Service Ticket** zu erhalten, das den NTLM-Hash des Ziels enthält. Dieser Prozess nutzt die verschlüsselten NTLM_SUPPLEMENTAL_CREDENTIAL im Privilege Attribute Certificate (PAC), die entschlüsselt werden können.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>Voraussetzungen

Für die Anwendung dieser Technik müssen bestimmte Bedingungen erfüllt sein:<sup>[[1]](#references)</sup>

- Es wird mindestens ein Windows Server 2016 Domain Controller benötigt.
- Auf dem Domain Controller muss ein digitales Serverauthentifizierungszertifikat installiert sein.
- Das Verzeichnisschema muss `msDS-KeyCredentialLink` enthalten; ein Windows Server 2016 oder neuer DC und ein PKINIT-fähiges Zertifikat auf dem KDC sind die in der Forschung beschriebenen praktischen Plattformanforderungen. Überprüfe die Mischung aus Schema und DCs in der Domäne, statt davon auszugehen, dass allein die Bezeichnung der Domänenfunktionsebene über die Ausnutzbarkeit entscheidet.
- Es ist ein Konto mit delegierten Rechten erforderlich, das msDS-KeyCredentialLink-Attribut des Zielobjekts zu ändern.

## <span class="translation-source-anchor" id="abuse"></span>Missbrauch

Der Missbrauch von Key Trust bei Computerobjekten umfasst weitere Schritte über das Erlangen eines Ticket Granting Ticket (TGT) und des NTLM-Hashes hinaus. Zu den Möglichkeiten gehören:<sup>[[1]](#references)</sup>

1. Ein **RC4-Silber-Ticket** zu erstellen, um als privilegierter Benutzer auf dem vorgesehenen Host aufzutreten.
2. Das TGT mit **S4U2Self** zur Identitätsvortäuschung **privilegierter Benutzer** zu verwenden. Dazu muss das Service Ticket geändert werden, um dem Dienstnamen eine Dienstklasse hinzuzufügen.

Ein wesentlicher Vorteil des Key-Trust-Missbrauchs besteht darin, dass er auf den vom Angreifer generierten Private Key beschränkt ist. Dadurch wird eine Delegierung an potenziell angreifbare Konten vermieden und es ist nicht erforderlich, ein Computerkonto zu erstellen, dessen Entfernung schwierig sein könnte.<sup>[[1]](#references)</sup>

## Tools

### [**Whisker**](https://github.com/eladshamir/Whisker)

Whisker verwendet DSInternals, um `msDS-KeyCredentialLink` mit C# zu manipulieren. Whisker und sein Python-Pendant **pyWhisker** unterstützen das Hinzufügen, Auflisten und Entfernen von Key Credentials sowie das Löschen aller Key Credentials.<sup>[[2]](#references)[[4]](#references)</sup>

Zu den Funktionen von **Whisker** gehören:

- **Add**: Generiert ein Schlüsselpaar und fügt ein Key Credential hinzu.
- **List**: Zeigt alle Key-Credential-Einträge an.
- **Remove**: Löscht ein angegebenes Key Credential.
- **Clear**: Löscht alle Key Credentials und kann dadurch die legitime WHfB-Nutzung beeinträchtigen.

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

pyWhisker bringt den Workflow mit Impacket und PyDSInternals auf **UNIX-ähnliche Systeme** und ermöglicht unter anderem das Auflisten, Hinzufügen und Entfernen sowie den JSON-Import und -Export.<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

ShadowSpray listet Domänenobjekte auf, für die der Operator über Rechte wie `GenericWrite`/`GenericAll` verfügt, versucht, breitflächig Schlüsselanmeldedaten hinzuzufügen, und bietet Bereinigungs- und rekursive Modi. Breites Spraying ist störend und auffällig; verwenden Sie explizite Ziele und bewahren Sie jede hinzugefügte DeviceID auf, um sie gezielt zu entfernen.<sup>[[3]](#references)</sup>

ADWS kann zum Schreiben der Schlüsselanmeldedaten verwendet werden, wenn direktes LDAP gefiltert wird. Siehe den [SOAPy-ADWS-Workflow](../adws-enumeration.md#shadow-credentials-over-adws).<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Shadow Credentials: Missbrauch der Key-Trust-Kontozuordnung zur Kontoübernahme](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker – Tool zur Übernahme von AD-Konten durch Manipulation von msDS-KeyCredentialLink](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray – Tool zum breitflächigen Verteilen von Shadow Credentials über eine Domäne](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker – Python-Version des Shadow-Credentials-Tools](https://github.com/ShutdownRepo/pywhisker)
- [5] [SOAPy Wiki – Post-Exploitation](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
