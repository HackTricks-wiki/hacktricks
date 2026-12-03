# <span class="translation-source-anchor" id="kerberos-authentication"></span>Έλεγχος ταυτότητας Kerberos

{{#include ../../banners/hacktricks-training.md}}

Για μια αναλυτική περιγραφή σε επίπεδο πρωτοκόλλου των ανταλλαγών που συνοψίζονται παρακάτω, δείτε το άρθρο της Tarlogic για το Kerberos.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>Σύντομα: τι πρέπει να γνωρίζουν οι επιτιθέμενοι
- Το Kerberos είναι το προεπιλεγμένο πρωτόκολλο ελέγχου ταυτότητας του AD· οι περισσότερες αλυσίδες πλευρικής μετακίνησης θα το χρησιμοποιήσουν.
- Σκεφτείτε με βάση **τρεις φάσεις χειρισμού**:<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → κωδικός πρόσβασης/hash/πιστοποιητικό για την απόκτηση ενός **TGT**. Εδώ εντάσσονται τα **AS-REP roasting**, **over-pass-the-hash / pass-the-key** και **PKINIT** .
  - **TGS-REQ / TGS-REP** → χρήση ενός TGT για την απόκτηση **εισιτηρίων υπηρεσίας**. Εδώ αποκτούν σημασία τα **Kerberoasting**, **κατάχρηση S4U**, **κατάχρηση delegation** και οι περισσότερες **τεχνικές πλαστογράφησης εισιτηρίων** .
  - **AP-REQ / AP-REP** → παρουσίαση του εισιτηρίου στην υπηρεσία. Εδώ συμβαίνουν τα **pass-the-ticket** και η πλευρική μετακίνηση που αφορά συγκεκριμένες υπηρεσίες.
- Για πρακτικά συνοπτικά εγχειρίδια (AS-REP/Kerberoasting, πλαστογράφηση εισιτηρίων, κατάχρηση delegation κ.λπ.), δείτε:
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- Χρησιμοποιήστε αυτή τη σελίδα ως ευρετήριο **επισκόπησης / «τι άλλαξε πρόσφατα»** και, στη συνέχεια, μεταβείτε στις ειδικές σελίδες για τα [Kerberoast](kerberoast.md), [Resource-Based Constrained Delegation](resource-based-constrained-delegation.md), [πιστοποιητικά AD / κατάχρηση PKINIT](ad-certificates.md) ή [κατάχρηση BadSuccessor / dMSA](acl-persistence-abuse/BadSuccessor.md).

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>Νέες σημειώσεις επιθέσεων (2024-2026)
- **Η ενίσχυση της ασφάλειας του RC4 άλλαξε τις προεπιλογές, όχι το ίδιο το Kerberos** – η σύγχρονη ενίσχυση ασφάλειας των DC εστιάζει στους **προεπιλεγμένους τύπους κρυπτογράφησης που θεωρούνται δεδομένοι** για λογαριασμούς που **δεν** ορίζουν ρητά το `msDS-SupportedEncryptionTypes`. Μετά την κυκλοφορία του 2026, αυτοί οι λογαριασμοί χρησιμοποιούν όλο και συχνότερα ως προεπιλογή **μόνο AES** σε ενημερωμένα DC, οπότε οι αυθαίρετες παραδοχές Kerberoast με `/rc4` αποτυγχάνουν συχνότερα. Ωστόσο, οι **λογαριασμοί υπηρεσίας με ρητά ενεργοποιημένο RC4 παραμένουν εξαιρετικοί στόχοι για offline αποκρυπτογράφηση**.<sup>[[1]](#references)</sup>
- **Η επιβολή επικύρωσης PAC είναι σημαντική για τα πλαστογραφημένα εισιτήρια** – η ενίσχυση των υπογραφών PAC του 2024 σημαίνει ότι οι **καταχρήσεις τύπου golden/diamond/sapphire/extraSID** χρειάζονται πιο ρεαλιστικά δεδομένα PAC και το σωστό πλαίσιο υπογραφής. Οι τομείς χωρίς ενημερώσεις ή όσοι παραμένουν σε αναπτύξεις συμβατότητας/ελέγχου εξακολουθούν να είναι ευκολότεροι στόχοι.<sup>[[2]](#references)</sup>
- **Το Kerberos με βάση πιστοποιητικά άλλαξε δύο φορές**:
  - Η **ισχυρή σύνδεση πιστοποιητικού** (χρονοδιάγραμμα KB5014754) καθιστά τις πρόχειρες αντιστοιχίσεις πιστοποιητικών σε λογαριασμούς λιγότερο αξιόπιστες σε περιβάλλοντα όπου εφαρμόζεται πλήρως η επιβολή.
  - Το **CVE-2025-26647** πρόσθεσε ένα ακόμη επίπεδο ενίσχυσης της ασφάλειας στις αντιστοιχίσεις `altSecurityIdentities` που χρησιμοποιούν το Αναγνωριστικό κλειδιού θέματος ενός πιστοποιητικού. Επομένως, το επίπεδο ενημερώσεων, η κατάσταση επιβολής ή ελέγχου και οι ρυθμίσεις ρητών αντιστοιχίσεων έχουν σημασία κατά την αξιολόγηση του pass-the-certificate και συναφών διαδρομών που βασίζονται σε πιστοποιητικά.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> Για το PKINIT, ο KDC επικυρώνει επίσης τη διαδρομή του πιστοποιητικού και ελέγχει αν ο εκδότης είναι αξιόπιστος μέσω του χώρου αποθήκευσης NTAuth.<sup>[[8]](#references)</sup>
- **Η κατάχρηση αντιπροσώπευσης μεταξύ τομέων / δασών παραμένει πολύ ενεργή** – τα Windows υποστηρίζουν σύγχρονες ροές **S4U2Self/S4U2Proxy** μεταξύ βασιλείων, οπότε τα δικαιώματα αντιπροσώπευσης με δυνατότητα εγγραφής σε άλλον τομέα εξακολουθούν να έχουν αξία. Το εμπόδιο είναι συνήθως η πιστότητα των εργαλείων και οι λεπτομέρειες εμπιστοσύνης/πολιτικής, όχι η υποστήριξη του πρωτοκόλλου.
- **Η αναδρομική RBCD πολλών τομέων έχει επιχειρησιακή σημασία** – σε δάση με 3 ή περισσότερους τομείς, το **S4U2Self/S4U2Proxy** μπορεί να αναδρομεί μέσω παραπομπών εμπιστοσύνης, ενώ η κατάχρηση **χωρίς SPN** μπορεί να απαιτεί ένα τελικό βήμα **`S4U2Self+U2U`** και χειρισμό εισιτηρίων που εξαρτάται από RC4. Δείτε την [Αντιπροσώπευση περιορισμένη βάσει πόρων](resource-based-constrained-delegation.md).<sup>[[4]](#references)</sup>
- **Ο Windows Server 2025 εισήγαγε τους λογαριασμούς διαχειριζόμενων υπηρεσιών με αντιπροσώπευση (dMSA)** και τη λογική μετεγκατάστασής τους. Αν εντοπίσετε δικαιώματα αντιπροσώπευσης σε OU ή αντικείμενα λογαριασμών υπηρεσίας σε έναν τομέα του 2025, συμβουλευτείτε την ειδική [σελίδα BadSuccessor](acl-persistence-abuse/BadSuccessor.md) αντί να το αντιμετωπίσετε ως «άλλο ένα gMSA».<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>Γρήγοροι έλεγχοι για χειριστές σε σύγχρονους τομείς

Πριν επιλέξετε διαδρομή επίθεσης Kerberos, απαντήστε γρήγορα σε τέσσερις ερωτήσεις:

1. **Ποιοι λογαριασμοί εξακολουθούν να υποστηρίζουν RC4;**
2. **Για ποιους χρήστες δεν απαιτείται προέλεγχος ταυτότητας;**
3. **Ποια αντικείμενα επιτρέπουν κατάχρηση αντιπροσώπευσης;**
4. **Ποια τμήματα του τομέα είναι αρκετά νέα ώστε να επιβάλλουν τα πρόσφατα μέτρα ενίσχυσης ασφάλειας;**

```powershell
# 1) Service accounts explicitly pinned to RC4 / legacy etypes
Get-ADObject -LDAPFilter '(|(msDS-SupportedEncryptionTypes=4)(msDS-SupportedEncryptionTypes=12))' \
  -Properties samAccountName,servicePrincipalName,msDS-SupportedEncryptionTypes

# 2) Service accounts with no explicit etype config
#    (these increasingly inherit AES-only defaults on patched 2026 DCs)
Get-ADObject -LDAPFilter '(&(servicePrincipalName=*)(!(msDS-SupportedEncryptionTypes=*)))' \
  -Properties samAccountName,servicePrincipalName

# 3) AS-REP roastable users
Get-ADUser -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' \
  -Properties userAccountControl

# 4) Delegation hot spots
Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' \
  -Properties msDS-AllowedToActOnBehalfOfOtherIdentity
Get-ADObject -LDAPFilter '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' \
  -Properties samAccountName,servicePrincipalName,userAccountControl

# 5) DC-side RC4 hardening / compatibility clues
Get-WinEvent -LogName System | Where-Object {
  $_.ProviderName -eq 'Microsoft-Windows-Kerberos-Key-Distribution-Center' -and $_.Id -in 201..209
}
```

Πρακτική ερμηνεία:
- Αν οι **ενδιαφέροντες λογαριασμοί SPN υποστηρίζουν ρητά RC4**, το Kerberoasting παραμένει εύκολο και γρήγορο.
- Αν οι περισσότεροι λογαριασμοί υπηρεσίας **δεν έχουν ρητή διαμόρφωση τύπου κρυπτογράφησης**, αναμένετε συμπεριφορά **μόνο AES** σε ενημερωμένους DC του 2026 και προετοιμαστείτε για πιο αργή αποκρυπτογράφηση εκτός σύνδεσης ή για διαφορετική διαδρομή.
- Αν υπάρχει **RBCD / KCD / απεριόριστη αντιπροσώπευση** , το S4U συχνά υπερτερεί της επίθεσης ωμής βίας.
- Αν χρησιμοποιείται **έλεγχος ταυτότητας μέσω πιστοποιητικού** , θυμηθείτε ότι μια αποτυχημένη διαδρομή PKINIT **δεν** σημαίνει πάντα ότι το πιστοποιητικό είναι άχρηστο· σε πολλά περιβάλλοντα το ίδιο πιστοποιητικό εξακολουθεί να λειτουργεί για κατάχρηση **Schannel/LDAPS** (δείτε την ενότητα [Πιστοποιητικά AD / κατάχρηση PKINIT](ad-certificates.md)).

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>Συνήθη σφάλματα Kerberos που αλλάζουν το σχέδιο επίθεσης
- **`KDC_ERR_ETYPE_NOTSUPP`** → Ο λογαριασμός-στόχος / DC δεν θα χρησιμοποιήσει τον τύπο κρυπτογράφησης που ζητήσατε. Σταματήστε να επαναλαμβάνετε το αίτημα μόνο με RC4· δώστε **κλειδιά AES** ή ζητήστε υλικό Kerberoasting **AES** .
- **`KRB_AP_ERR_MODIFIED`** → Πιθανότατα έχετε **λάθος κλειδί υπηρεσίας**, **λάθος SPN** ή πλαστό εισιτήριο που δεν αντιστοιχεί στον λογαριασμό υπηρεσίας που το αποκρυπτογραφεί στην πράξη.
- **`KRB_AP_ERR_SKEW`** → Η ώρα του συστήματός σας είναι λανθασμένη. Συγχρονίστε την με τον DC πριν διερευνήσετε οτιδήποτε άλλο.
- **`KDC_ERR_BADOPTION`** κατά τη ροή S4U / αντιπροσώπευσης → συχνά σημαίνει **ευαίσθητους χρήστες ή χρήστες για τους οποίους δεν επιτρέπεται η αντιπροσώπευση**, λάθος μοντέλο αντιπροσώπευσης ή ότι επιχειρείτε να χρησιμοποιήσετε **κλασικό KCD** ενώ μόνο η **RBCD** θα δεχόταν εισιτήριο S4U2Self χωρίς δυνατότητα προώθησης.

## <span class="translation-source-anchor" id="references"></span>Πηγές
- [1] [Microsoft Learn - Εντοπισμός και αποκατάσταση χρήσης RC4 στο Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Υποστήριξη Microsoft - Τελευταίες οδηγίες ενίσχυσης ασφάλειας των Windows και βασικές ημερομηνίες](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos (I): Πώς λειτουργεί το Kerberos; – Θεωρία](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv - Εκμετάλλευση RBCD σε περιβάλλοντα μεταξύ τομέων και δασών: Μέρος 2](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Υποστήριξη Microsoft - KB5014754 αλλαγές στον έλεγχο ταυτότητας βάσει πιστοποιητικών](https://support.microsoft.com/help/5014754)
- [6] [Microsoft - CVE-2025-26647 ευπάθεια αντιστοίχισης πιστοποιητικών Kerberos](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn - Επισκόπηση λογαριασμών υπηρεσίας με διαχειριζόμενη ανάθεση](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn - Απαιτήσεις πιστοποιητικών έξυπνης κάρτας και επικύρωση KDC](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
