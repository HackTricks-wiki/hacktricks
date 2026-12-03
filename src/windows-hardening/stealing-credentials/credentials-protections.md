# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Προστασίες διαπιστευτηρίων των Windows

{{#include ../../banners/hacktricks-training.md}}

## WDigest

Το πρωτόκολλο [WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>), που παρουσιάστηκε με τα Windows XP, έχει σχεδιαστεί για έλεγχο ταυτότητας μέσω του πρωτοκόλλου HTTP και είναι **ενεργοποιημένο από προεπιλογή στα Windows XP έως και τα Windows 8.0, καθώς και στον Windows Server 2003 έως τον Windows Server 2012**. Αυτή η προεπιλεγμένη ρύθμιση έχει ως αποτέλεσμα την **αποθήκευση κωδικών πρόσβασης σε μορφή απλού κειμένου στο LSASS** (Local Security Authority Subsystem Service). Ένας εισβολέας μπορεί να χρησιμοποιήσει το Mimikatz για να **εξαγάγει αυτά τα διαπιστευτήρια** εκτελώντας:<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

Για να **ενεργοποιήσετε ή να απενεργοποιήσετε αυτήν τη δυνατότητα**, τα κλειδιά μητρώου _**UseLogonCredential**_ και _**Negotiate**_ στη διαδρομή _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ πρέπει να οριστούν σε "1". Αν αυτά τα κλειδιά **απουσιάζουν ή έχουν οριστεί σε "0"**, το WDigest είναι **απενεργοποιημένο**:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>Προστασία LSA (διεργασίες με προστασία PP και PPL)

Οι **Protected Process (PP)** και **Protected Process Light (PPL)** είναι **προστασίες σε επίπεδο πυρήνα των Windows** , σχεδιασμένες για να αποτρέπουν τη μη εξουσιοδοτημένη πρόσβαση σε ευαίσθητες διεργασίες όπως το **LSASS**. Το μοντέλο **PP** , που παρουσιάστηκε στα **Windows Vista**, δημιουργήθηκε αρχικά για την επιβολή του **DRM** και επέτρεπε την προστασία μόνο δυαδικών αρχείων που έφεραν υπογραφή με **ειδικό πιστοποιητικό πολυμέσων** . Μια διεργασία που έχει χαρακτηριστεί ως **PP** είναι προσβάσιμη μόνο από άλλες διεργασίες που είναι **επίσης PP** και έχουν **ίσο ή υψηλότερο επίπεδο προστασίας**, και ακόμη και τότε, **μόνο με περιορισμένα δικαιώματα πρόσβασης** , εκτός αν επιτρέπεται ρητά.

Το **PPL**, που παρουσιάστηκε στα **Windows 8.1**, είναι μια πιο ευέλικτη εκδοχή του PP. Επιτρέπει **ευρύτερες περιπτώσεις χρήσης** (π.χ. LSASS, Defender), εισάγοντας **«επίπεδα προστασίας»** βάσει του πεδίου **EKU (Enhanced Key Usage) της ψηφιακής υπογραφής** . Το επίπεδο προστασίας αποθηκεύεται στο πεδίο `EPROCESS.Protection`, το οποίο είναι μια δομή `PS_PROTECTION` με:
- **Τύπο** (`Protected` ή `ProtectedLight`)
- **Υπογράφοντα** (π.χ. `WinTcb`, `Lsa`, `Antimalware` κ.λπ.)

Αυτή η δομή είναι συσκευασμένη σε ένα byte και καθορίζει **ποιος μπορεί να έχει πρόσβαση σε ποιον**:
- **Οι υψηλότερες τιμές υπογράφοντα μπορούν να έχουν πρόσβαση σε χαμηλότερες**
- **Οι PPL δεν μπορούν να έχουν πρόσβαση σε PP**
- **Οι μη προστατευμένες διεργασίες δεν μπορούν να έχουν πρόσβαση σε καμία PPL/PP**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>Τι πρέπει να γνωρίζετε από επιθετική σκοπιά

- Όταν το **LSASS εκτελείται ως PPL**, οι προσπάθειες ανοίγματός του με `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)` από ένα συνηθισμένο περιβάλλον διαχειριστή **αποτυγχάνουν με `0x5 (Access Denied)`**, ακόμη κι αν είναι ενεργοποιημένο το `SeDebugPrivilege`.
- Μπορείτε να **ελέγξετε το επίπεδο προστασίας του LSASS** χρησιμοποιώντας εργαλεία όπως το Process Hacker ή προγραμματιστικά, διαβάζοντας την τιμή `EPROCESS.Protection`.
- Το LSASS έχει συνήθως `PsProtectedSignerLsa-Light` (`0x41`), στο οποίο μπορούν να έχουν πρόσβαση **μόνο διεργασίες που έχουν υπογραφεί με υπογράφοντα ανώτερου επιπέδου**, όπως το `WinTcb` (`0x61` ή `0x62`).
- Το PPL αποτελεί **περιορισμό μόνο σε επίπεδο χρήστη**· **ο κώδικας σε επίπεδο πυρήνα μπορεί να το παρακάμψει πλήρως**.
- Το γεγονός ότι το LSASS είναι PPL **δεν αποτρέπει την εξαγωγή διαπιστευτηρίων, αν μπορείτε να εκτελέσετε shellcode στον πυρήνα** ή να **αξιοποιήσετε μια διεργασία με υψηλά προνόμια και την κατάλληλη πρόσβαση**.
- Η **ενεργοποίηση ή κατάργηση του PPL** απαιτεί επανεκκίνηση ή αλλαγή στις **ρυθμίσεις Secure Boot/UEFI**, οι οποίες μπορούν να διατηρήσουν τη ρύθμιση PPL ακόμη και μετά την αναίρεση των αλλαγών στο μητρώο.
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>Δημιουργία διεργασίας PPL κατά την εκκίνηση (τεκμηριωμένο API)

Τα Windows παρέχουν έναν τεκμηριωμένο τρόπο για να ζητήσετε επίπεδο Protected Process Light για μια θυγατρική διεργασία κατά τη δημιουργία της, χρησιμοποιώντας τη λίστα εκτεταμένων χαρακτηριστικών εκκίνησης. Αυτό δεν παρακάμπτει τις απαιτήσεις υπογραφής — το εκτελέσιμο αρχείο-στόχος πρέπει να είναι υπογεγραμμένο για την αιτούμενη κλάση υπογράφοντος.

Ελάχιστη ροή σε C/C++:

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

Σημειώσεις και περιορισμοί:
- Χρησιμοποιήστε το `STARTUPINFOEX` με τα `InitializeProcThreadAttributeList` και `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)`, και έπειτα περάστε το `EXTENDED_STARTUPINFO_PRESENT` στο `CreateProcess*`.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- Το `DWORD` προστασίας μπορεί να οριστεί σε σταθερές όπως `PROTECTION_LEVEL_WINTCB_LIGHT`, `PROTECTION_LEVEL_WINDOWS`, `PROTECTION_LEVEL_WINDOWS_LIGHT`, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` ή `PROTECTION_LEVEL_LSA_LIGHT`.
- Η θυγατρική διεργασία ξεκινά ως PPL μόνο αν το εκτελέσιμο αρχείο της είναι υπογεγραμμένο για τη συγκεκριμένη κλάση υπογράφοντος· διαφορετικά, η δημιουργία διεργασίας αποτυγχάνει, συνήθως με `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)`.
- Αυτό δεν αποτελεί παράκαμψη — είναι ένα υποστηριζόμενο API που προορίζεται για κατάλληλα υπογεγραμμένα εκτελέσιμα αρχεία. Είναι χρήσιμο για την ενίσχυση της ασφάλειας εργαλείων ή την επικύρωση διαμορφώσεων που προστατεύονται από PPL.

Παράδειγμα CLI με ελάχιστο πρόγραμμα φόρτωσης:<sup>[[1]](#references)</sup>
- Υπογράφων antimalware: `CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- Υπογράφων LSA-light: `CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**Επιλογές παράκαμψης των προστασιών PPL:**

Αν θέλετε να εξαγάγετε τα δεδομένα του LSASS παρά την προστασία PPL, έχετε 3 βασικές επιλογές:
1. **Χρησιμοποιήστε ένα υπογεγραμμένο πρόγραμμα οδήγησης πυρήνα (π.χ. Mimikatz + mimidrv.sys)** για να **αφαιρέσετε τη σημαία προστασίας του LSASS**:

![Έξοδος του προγράμματος οδήγησης mimidrv του Mimikatz, που δείχνει την αλληλεπίδραση με την προστασία διαπιστευτηρίων](../../images/mimidrv.png)

2. **Χρησιμοποιήστε δικό σας ευάλωτο πρόγραμμα οδήγησης (BYOVD)** για να εκτελέσετε προσαρμοσμένο κώδικα πυρήνα και να απενεργοποιήσετε την προστασία. Εργαλεία όπως τα **PPLKiller**, **gdrv-loader** ή **kdmapper** καθιστούν εφικτή αυτήν την προσέγγιση.
3. **Κλέψτε μια υπάρχουσα λαβή του LSASS** από άλλη διεργασία που την έχει ανοιχτή (π.χ. μια διεργασία προστασίας από ιούς) και, στη συνέχεια, **δημιουργήστε ένα αντίγραφό της** στη δική σας διεργασία. Αυτή είναι η βάση της τεχνικής `pypykatz live lsa --method handledup`.
4. **Καταχραστείτε μια διεργασία με προνόμια** που θα σας επιτρέψει να φορτώσετε αυθαίρετο κώδικα στον χώρο διευθύνσεών της ή μέσα σε μια άλλη διεργασία με προνόμια, παρακάμπτοντας ουσιαστικά τους περιορισμούς του PPL. Μπορείτε να δείτε ένα παράδειγμα στο [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) ή στο [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump).

**Έλεγχος της τρέχουσας κατάστασης της προστασίας LSA (PPL/PP) για το LSASS**:

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

Κατά την εκτέλεση της εντολής **`mimikatz privilege::debug sekurlsa::logonpasswords`**, πιθανότατα θα αποτύχει με κωδικό σφάλματος `0x00000005` εξαιτίας αυτής της προστασίας.

- Για περισσότερες πληροφορίες σχετικά με αυτόν τον έλεγχο [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## Credential Guard

Το **Credential Guard**, μια δυνατότητα αποκλειστική για τα **Windows 10 (εκδόσεις Enterprise και Education)**, ενισχύει την ασφάλεια των διαπιστευτηρίων του υπολογιστή μέσω της **Εικονικής ασφαλούς λειτουργίας (VSM)** και της **Ασφάλειας βασισμένης στην εικονικοποίηση (VBS)**. Αξιοποιεί τις επεκτάσεις εικονικοποίησης της CPU για να απομονώσει βασικές διεργασίες σε έναν προστατευμένο χώρο μνήμης, απρόσιτο από το κύριο λειτουργικό σύστημα. Αυτή η απομόνωση διασφαλίζει ότι ακόμη και ο πυρήνας δεν μπορεί να αποκτήσει πρόσβαση στη μνήμη του VSM, προστατεύοντας αποτελεσματικά τα διαπιστευτήρια από επιθέσεις όπως η **pass-the-hash**. Η **Τοπική Αρχή Ασφαλείας (LSA)** λειτουργεί σε αυτό το ασφαλές περιβάλλον ως trustlet, ενώ η διεργασία **LSASS** στο κύριο λειτουργικό σύστημα λειτουργεί απλώς ως δίαυλος επικοινωνίας με την LSA του VSM.

Από προεπιλογή, το **Credential Guard** δεν είναι ενεργό και απαιτεί χειροκίνητη ενεργοποίηση στον οργανισμό. Είναι καθοριστικής σημασίας για την ενίσχυση της ασφάλειας έναντι εργαλείων όπως το **Mimikatz**, τα οποία δυσκολεύονται να εξαγάγουν διαπιστευτήρια. Ωστόσο, εξακολουθεί να είναι δυνατή η εκμετάλλευση ευπαθειών μέσω της προσθήκης προσαρμοσμένων **Παρόχων υποστήριξης ασφαλείας (SSP)** , οι οποίοι καταγράφουν διαπιστευτήρια σε μορφή απλού κειμένου κατά τις προσπάθειες σύνδεσης.

Για να επαληθεύσετε την κατάσταση ενεργοποίησης του **Credential Guard**, μπορείτε να ελέγξετε το κλειδί μητρώου _**LsaCfgFlags**_ στη διαδρομή _**HKLM\System\CurrentControlSet\Control\LSA**_ . Η τιμή «**1**» υποδεικνύει ενεργοποίηση με **κλείδωμα UEFI**, η τιμή «**2**» ενεργοποίηση χωρίς κλείδωμα, ενώ η τιμή «**0**» σημαίνει ότι δεν είναι ενεργοποιημένο. Αυτός ο έλεγχος μητρώου αποτελεί ισχυρή ένδειξη, αλλά δεν είναι το μόνο βήμα για την ενεργοποίηση του Credential Guard. Αναλυτικές οδηγίες και μια δέσμη ενεργειών PowerShell για την ενεργοποίηση αυτής της δυνατότητας είναι διαθέσιμες στο διαδίκτυο.

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

Για μια ολοκληρωμένη επισκόπηση και οδηγίες σχετικά με την ενεργοποίηση του **Credential Guard** στα Windows 10 και την αυτόματη ενεργοποίησή του σε συμβατά συστήματα των **Windows 11 Enterprise και Education (έκδοση 22H2)**, επισκεφτείτε την [τεκμηρίωση της Microsoft](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage).<sup>[[9]](#references)</sup>

Περισσότερες λεπτομέρειες για την υλοποίηση προσαρμοσμένων SSP με σκοπό την καταγραφή διαπιστευτηρίων παρέχονται σε [αυτόν τον οδηγό](../active-directory-methodology/custom-ssp.md).

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>Λειτουργία RDP RestrictedAdmin

Τα **Windows 8.1 και Windows Server 2012 R2** εισήγαγαν αρκετές νέες δυνατότητες ασφαλείας, μεταξύ των οποίων και τη _**λειτουργία Restricted Admin για RDP**_. Αυτή η λειτουργία σχεδιάστηκε για να ενισχύσει την ασφάλεια περιορίζοντας τους κινδύνους που σχετίζονται με επιθέσεις [**χρήσης του κατακερματισμού**](https://blog.ahasayen.com/pass-the-hash/).

Παραδοσιακά, όταν συνδέεστε σε έναν απομακρυσμένο υπολογιστή μέσω RDP, τα διαπιστευτήριά σας αποθηκεύονται στον υπολογιστή-στόχο. Αυτό συνιστά σημαντικό κίνδυνο για την ασφάλεια, ειδικά όταν χρησιμοποιούνται λογαριασμοί με αυξημένα προνόμια. Ωστόσο, με την εισαγωγή της _**λειτουργίας Restricted Admin**_, αυτός ο κίνδυνος μειώνεται σημαντικά.

Όταν ξεκινάτε μια σύνδεση RDP χρησιμοποιώντας την εντολή **mstsc.exe /RestrictedAdmin**, ο έλεγχος ταυτότητας στον απομακρυσμένο υπολογιστή πραγματοποιείται χωρίς να αποθηκεύονται εκεί τα διαπιστευτήριά σας. Αυτή η προσέγγιση διασφαλίζει ότι, σε περίπτωση μόλυνσης από κακόβουλο λογισμικό ή αν ένας κακόβουλος χρήστης αποκτήσει πρόσβαση στον απομακρυσμένο διακομιστή, τα διαπιστευτήριά σας δεν θα παραβιαστούν, καθώς δεν αποθηκεύονται στον διακομιστή.

Είναι σημαντικό να σημειωθεί ότι στη **Λειτουργία περιορισμένης διαχείρισης**, οι προσπάθειες πρόσβασης σε πόρους δικτύου από τη συνεδρία RDP δεν θα χρησιμοποιούν τα προσωπικά σας διαπιστευτήρια· αντίθετα, χρησιμοποιείται η **ταυτότητα του υπολογιστή** .

Αυτή η δυνατότητα αποτελεί σημαντικό βήμα προόδου για την ασφάλεια των συνδέσεων απομακρυσμένης επιφάνειας εργασίας και την προστασία ευαίσθητων πληροφοριών από την έκθεσή τους σε περίπτωση παραβίασης της ασφάλειας.

![Διάγραμμα μνήμης RAM των Windows στο πλαίσιο εξαγωγής διαπιστευτηρίων](../../images/RAM.png)

Για περισσότερες λεπτομερείς πληροφορίες, επισκεφτείτε [αυτόν τον πόρο](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/).<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>Αποθηκευμένα διαπιστευτήρια

Τα Windows προστατεύουν τα **διαπιστευτήρια τομέα** μέσω της **Τοπικής Αρχής Ασφαλείας (LSA)**, υποστηρίζοντας τις διαδικασίες σύνδεσης με πρωτόκολλα ασφαλείας όπως τα **Kerberos** και **NTLM**. Ένα βασικό χαρακτηριστικό των Windows είναι η δυνατότητά τους να αποθηκεύουν προσωρινά τα **δέκα τελευταία στοιχεία σύνδεσης στον τομέα** , ώστε οι χρήστες να μπορούν να έχουν πρόσβαση στους υπολογιστές τους ακόμη κι αν ο **ελεγκτής τομέα είναι εκτός λειτουργίας**—κάτι ιδιαίτερα χρήσιμο για όσους χρησιμοποιούν φορητούς υπολογιστές και βρίσκονται συχνά μακριά από το δίκτυο της εταιρείας τους.

Ο αριθμός των συνδέσεων που αποθηκεύονται προσωρινά μπορεί να προσαρμοστεί μέσω ενός συγκεκριμένου **κλειδιού μητρώου ή πολιτικής ομάδας**. Για να δείτε ή να αλλάξετε αυτήν τη ρύθμιση, χρησιμοποιείται η ακόλουθη εντολή:

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

Η πρόσβαση σε αυτά τα αποθηκευμένα προσωρινά διαπιστευτήρια ελέγχεται αυστηρά και μόνο ο λογαριασμός **SYSTEM** διαθέτει τα απαραίτητα δικαιώματα για την προβολή τους. Οι διαχειριστές που χρειάζεται να αποκτήσουν πρόσβαση σε αυτές τις πληροφορίες πρέπει να το κάνουν με δικαιώματα χρήστη SYSTEM. Τα διαπιστευτήρια αποθηκεύονται στη θέση: `HKEY_LOCAL_MACHINE\SECURITY\Cache`

Το **Mimikatz** μπορεί να χρησιμοποιηθεί για την εξαγωγή αυτών των αποθηκευμένων προσωρινά διαπιστευτηρίων με την εντολή `lsadump::cache`.

Για περισσότερες λεπτομέρειες, η αρχική [πηγή](http://juggernaut.wikidot.com/cached-credentials) παρέχει ολοκληρωμένες πληροφορίες.<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>Προστατευμένοι χρήστες

Η συμμετοχή στην **ομάδα Protected Users** παρέχει στους χρήστες αρκετές βελτιώσεις ασφάλειας, εξασφαλίζοντας υψηλότερο επίπεδο προστασίας από την κλοπή και την κατάχρηση διαπιστευτηρίων:

- **Εκχώρηση διαπιστευτηρίων (CredSSP)**: Ακόμη κι αν είναι ενεργοποιημένη η ρύθμιση πολιτικής ομάδας **Να επιτρέπεται η εκχώρηση προεπιλεγμένων διαπιστευτηρίων** , τα διαπιστευτήρια απλού κειμένου των μελών της ομάδας Protected Users δεν θα αποθηκεύονται προσωρινά.
- **Windows Digest**: Από τα **Windows 8.1 και Windows Server 2012 R2** και μετά, το σύστημα δεν θα αποθηκεύει προσωρινά διαπιστευτήρια απλού κειμένου των μελών της ομάδας Protected Users, ανεξάρτητα από την κατάσταση του Windows Digest.
- **NTLM**: Το σύστημα δεν θα αποθηκεύει προσωρινά διαπιστευτήρια απλού κειμένου των μελών της ομάδας Protected Users ούτε συναρτήσεις μονής κατεύθυνσης NT (NTOWF).
- **Kerberos**: Για τα μέλη της ομάδας Protected Users, ο έλεγχος ταυτότητας Kerberos δεν θα δημιουργεί **κλειδιά DES** ή **RC4**, ούτε θα αποθηκεύει προσωρινά διαπιστευτήρια απλού κειμένου ή κλειδιά μακράς διάρκειας πέρα από την αρχική απόκτηση του εισιτηρίου εκχώρησης εισιτηρίων (TGT).
- **Σύνδεση εκτός σύνδεσης**: Για τα μέλη της ομάδας Protected Users δεν θα δημιουργείται αποθηκευμένος προσωρινά επαληθευτής κατά τη σύνδεση ή το ξεκλείδωμα, επομένως δεν υποστηρίζεται η σύνδεση εκτός σύνδεσης για αυτούς τους λογαριασμούς.

Αυτές οι προστασίες ενεργοποιούνται μόλις ένας χρήστης, ο οποίος είναι μέλος της **ομάδας Protected Users**, συνδεθεί στη συσκευή. Έτσι διασφαλίζεται ότι εφαρμόζονται κρίσιμα μέτρα ασφαλείας για την προστασία από διάφορες μεθόδους παραβίασης διαπιστευτηρίων.

Για περισσότερες λεπτομερείς πληροφορίες, ανατρέξτε στην επίσημη [τεκμηρίωση](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group).<sup>[[10]](#references)</sup>

**Πίνακας από** [**την τεκμηρίωση**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).<sup>[[11]](#references)</sup>

| Windows Server 2003, έκδοση RTM | Διακομιστής Windows 2003 SP1+ | <p>Διακομιστής Windows 2012,<br>Διακομιστής Windows 2008 R2,<br>Διακομιστής Windows 2008</p> | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| Χειριστές λογαριασμών       | Χειριστές λογαριασμών        | Χειριστές λογαριασμών                                                             | Χειριστές λογαριασμών            |
| Διαχειριστής           | Διαχειριστής            | Διαχειριστής                                                                 | Διαχειριστής                |
| Διαχειριστές          | Διαχειριστές           | Διαχειριστές                                                                | Διαχειριστές               |
| Χειριστές αντιγράφων ασφαλείας        | Χειριστές αντιγράφων ασφαλείας         | Χειριστές αντιγράφων ασφαλείας                                                              | Χειριστές αντιγράφων ασφαλείας             |
| Εκδότες πιστοποιητικών         |                          |                                                                               |                              |
| Διαχειριστές τομέα           | Διαχειριστές τομέα            | Διαχειριστές τομέα                                                                 | Διαχειριστές τομέα                |
| Ελεγκτές τομέα      | Ελεγκτές τομέα       | Ελεγκτές τομέα                                                            | Ελεγκτές τομέα           |
| Διαχειριστές επιχείρησης       | Διαχειριστές επιχείρησης        | Διαχειριστές επιχείρησης                                                             | Διαχειριστές επιχείρησης            |
|                         |                          |                                                                               | Διαχειριστές κλειδιών επιχείρησης        |
|                         |                          |                                                                               | Διαχειριστές κλειδιών                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| Χειριστές εκτύπωσης         | Χειριστές εκτύπωσης          | Χειριστές εκτύπωσης                                                               | Χειριστές εκτύπωσης              |
|                         |                          | Ελεγκτές τομέα μόνο για ανάγνωση                                                  | Ελεγκτές τομέα μόνο για ανάγνωση |
| Αναπαραγωγέας              | Αναπαραγωγέας               | Αναπαραγωγέας                                                                    | Αναπαραγωγέας                   |
| Διαχειριστές σχήματος           | Διαχειριστές σχήματος            | Διαχειριστές σχήματος                                                                 | Διαχειριστές σχήματος                |
| Χειριστές διακομιστή        | Χειριστές διακομιστή         | Χειριστές διακομιστή                                                              | Χειριστές διακομιστή             |

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Εκκίνηση ελάχιστης διεργασίας PPL με CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [Δομή STARTUPINFOEX (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [InitializeProcThreadAttributeList (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [UpdateProcThreadAttribute (API Win32)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL – ιστορικό και εσωτερική λειτουργία](https://itm4n.github.io/lsass-runasppl/)
- [6] [Λειτουργία περιορισμένου διαχειριστή για RDP](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [Αποθηκευμένα διαπιστευτήρια - Wiki Juggernaut AppSec](http://juggernaut.wikidot.com/cached-credentials)
- [8] [Έλεγχος ταυτότητας WDigest (Microsoft TechNet)](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Διαχείριση του Windows Defender Credential Guard (Microsoft Learn)](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [Ομάδα ασφαλείας Protected Users (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [Παράρτημα Γ: Προστατευμένοι λογαριασμοί και ομάδες στο Active Directory (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
