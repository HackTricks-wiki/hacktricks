# <span class="translation-source-anchor" id="reverse-shells"></span>Αντίστροφα κελύφη

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="shells---linux"></span>[Κελύφη - Linux](linux.md)

---

## <span class="translation-source-anchor" id="shells---windows"></span>[Κελύφη - Windows](windows.md)

Αν δεν είναι δυνατή η δημιουργία αντίστροφης σύνδεσης, αλλά η εκτέλεση εντολών παραμένει διαθέσιμη, δείτε τις [προωθημένες συνδέσεις κελύφους μέσω υπάρχοντος καναλιού RCE](../forward-shells-over-rce.md).

## <span class="translation-source-anchor" id="virtualized-windows-payload-execution"></span>Εκτέλεση φορτίου Windows σε εικονικό περιβάλλον

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

---

## <span class="translation-source-anchor" id="msfvenom---cheatsheet"></span>[MSFVenom - Συνοπτικός οδηγός](msfvenom.md)

---

## <span class="translation-source-anchor" id="full-ttys"></span>[Πλήρη TTY](full-ttys.md)

Για να είναι ένας τοπικός ακροατής προσβάσιμος μέσω διαδικτύου, δείτε τις [επιλογές δημόσιων σηράγγων HTTP και TCP](../expose-local-to-the-internet.md).

---

## <span class="translation-source-anchor" id="auto-generated-shell-tools"></span>Εργαλεία κελύφους αυτόματης δημιουργίας

Αρκετά βοηθητικά εργαλεία ιστού και γραμμής εντολών μπορούν να δημιουργήσουν φορτία κελύφους σύνδεσης και αντίστροφου κελύφους για διάφορους διερμηνευτές και λειτουργικά συστήματα:

- Τα **reverse-shell.sh** και **revshells.com** παρέχουν προγράμματα δημιουργίας φορτίων μέσω προγράμματος περιήγησης.<sup>[[1]](#references)[[2]](#references)</sup>
- Τα **Shellerator**, **ShellPop**, **ShellReverse**, **Reverse Shell Generator**, **revshellgen**, και το **rsg** δημιουργούν φορτία από τη γραμμή εντολών ή μέσω τοπικού περιβάλλοντος.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[8]](#references)[[9]](#references)[[10]](#references)</sup>
- Το **xc** είναι ένα μικρό, διαλειτουργικό αντίστροφο κέλυφος για Linux και Windows.<sup>[[7]](#references)</sup>
- Το **pyminifier** δεν είναι πρόγραμμα δημιουργίας κελύφους, αλλά μπορεί να ελαχιστοποιήσει ή να αποκρύψει φορτία Python όταν αυτή η μετατροπή είναι χρήσιμη.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [reverse-shell.sh - Πρόγραμμα δημιουργίας αντίστροφου κελύφους](https://reverse-shell.sh/)
- [2] [revshells.com - Πρόγραμμα δημιουργίας αντίστροφου κελύφους](https://www.revshells.com/)
- [3] [Shellerator - Εργαλείο CLI για τη δημιουργία κελυφών σύνδεσης και αντίστροφων κελυφών σε πολλές γλώσσες](https://github.com/ShutdownRepo/shellerator)
- [4] [ShellPop - Δημιουργήστε κελύφη σαν επαγγελματίας](https://github.com/0x00-0x00/ShellPop)
- [5] [ShellReverse - Δημιουργός αντίστροφων κελυφών για python, perl, ruby, bash, netcat, php, java, powershell κ.λπ.](https://github.com/cybervaca/ShellReverse)
- [6] [pyminifier - Ελαχιστοποιητής/αποκρυπτογράφος κώδικα Python](https://liftoff.github.io/pyminifier/)
- [7] [xc - Μικρό αντίστροφο κέλυφος για Linux και Windows](https://github.com/xct/xc/)
- [8] [Πρόγραμμα δημιουργίας αντίστροφου κελύφους](https://weibell.github.io/reverse-shell-generator/)
- [9] [revshellgen - Πρόγραμμα δημιουργίας αντίστροφου κελύφους γραμμένο σε Python 3](https://github.com/t0thkr1s/revshellgen)
- [10] [rsg (ReverShellGenerator) - Εργαλείο για τη δημιουργία διαφόρων τρόπων δημιουργίας reverse shell](https://github.com/mthbernardes/rsg)

{{#include ../../banners/hacktricks-training.md}}
