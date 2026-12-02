# <span class="translation-source-anchor" id="vs-code-extension-drop-share-execution"></span>Εκτέλεση μέσω drop share επεκτάσεων VS Code

{{#include ../banners/hacktricks-training.md}}

Οι επεκτάσεις VS Code και οι επεκτάσεις Visual Studio VSSDK χρησιμοποιούν και οι δύο συσκευασία `.vsix`, αλλά έχουν διαφορετικά manifests και runtimes. Ένα εγγράψιμο SMB drop share γίνεται διαδρομή εκτέλεσης **μόνο αν** κάποιος άλλος χρήστης ή κάποια εργασία ανάπτυξης εγκαταστήσει τα πακέτα του στο VS Code. Στη συνέχεια, η συνάρτηση `activate()` της επέκτασης εκτελείται στον extension host με τα δικαιώματα αυτού του χρήστη. Η απλή εγγραφή ενός `.vsix` σε ένα share δεν το εκτελεί.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="package-and-activation-workflow"></span>Ροή εργασίας συσκευασίας και ενεργοποίησης

Αρχικά, επιβεβαιώστε την έκδοση VS Code που χρησιμοποιεί ο καταναλωτής και ότι το share πράγματι συγχρονίζεται ή εγκαθίσταται. Δημιουργήστε μια επέκταση TypeScript και τοποθετήστε την επιθυμητή ενέργεια Node.js στη `activate()`. Χρησιμοποιήστε ένα συμβάν ενεργοποίησης που εκτελείται χωρίς εντολή επιλεγμένη από τον χρήστη, όπως το `onStartupFinished`, και έπειτα μεταγλωττίστε και συσκευάστε την επέκταση. Το `engines.vscode` είναι η **πύλη συμβατότητας χρόνου εκτέλεσης**· η αντιστοίχιση της έκδοσης `@types/vscode` με την έκδοση API-στόχο είναι μέτρο συμβατότητας κατά τη μεταγλώττιση, όχι απαίτηση κατά την εγκατάσταση.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```bash
npx --package yo --package generator-code -- yo code
npm install --save-dev @types/vscode@^1.118.0
npm install -g @vscode/vsce
vsce package
code --install-extension ./example-0.0.1.vsix   # Test locally before delivery
```

Για ένα πρόγραμμα επεξεργασίας που εκτελεί το VS Code 1.118, τα σχετικά πεδία του `package.json` είναι:<sup>[[1]](#references)[[2]](#references)</sup>

```json
{
  "activationEvents": ["onStartupFinished"],
  "engines": { "vscode": "^1.118.0" },
  "devDependencies": { "@types/vscode": "^1.118.0" }
}
```

Ένας ελάχιστος έλεγχος `activate()` μπορεί να εκτελέσει μια εντολή και να καταγράψει την έξοδό της από τον κεντρικό υπολογιστή επεκτάσεων. Αντικαταστήστε τη δοκιμαστική ενέργεια μόνο αφού επαληθεύσετε ότι το πακέτο ενεργοποιείται στον αναμενόμενο λογαριασμό/συνεδρία. Το συμβάν `onStartupFinished` εκτελείται μετά την εκκίνηση, επομένως δεν αποτελεί ένδειξη εκτέλεσης μέχρι να ξεκινήσει πράγματι το πρόγραμμα επεξεργασίας και να έχει εγκατασταθεί και ενεργοποιηθεί η επέκταση.<sup>[[1]](#references)[[2]](#references)</sup>

```typescript
import { execFile } from 'node:child_process';
export function activate() {
  execFile('cmd.exe', ['/c', 'whoami'], (_err, stdout) => {
    console.log(stdout);
  });
}
export function deactivate() {}
```

Ένας επιτιθέμενος με δικαίωμα εγγραφής στο κοινόχρηστο στοιχείο drop μπορεί να ανεβάσει το πακέτο που δοκιμάστηκε και να περιμένει να το χρησιμοποιήσει η εργασία. Στο παράδειγμα του Checkpoint, η πρόσβαση του ανακτημένου λογαριασμού στο κοινόχρηστο στοιχείο παρείχε αυτό το δικαίωμα εγγραφής· ο αρχικός λογαριασμός με χαμηλά προνόμια μπορούσε μόνο να διαβάσει το κοινόχρηστο στοιχείο. Διατηρήστε αυτές τις δύο προϋποθέσεις ξεχωριστές. Για επεκτάσεις **Visual Studio**, χρησιμοποιήστε το ξεχωριστό κεφάλαιο [Κατάχρηση επεκτάσεων Visual Studio VSIX](visual-studio-vsix-extension-abuse.md) αντί για αυτήν τη ροή εργασίας του VS Code.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [0xdf - HTB: Checkpoint](https://0xdf.gitlab.io/2026/10/24/htb-checkpoint.html)
- [2] [VS Code - Συμβάντα ενεργοποίησης](https://code.visualstudio.com/api/references/activation-events)
- [3] [VS Code - Δημοσίευση επεκτάσεων](https://code.visualstudio.com/api/working-with-extensions/publishing-extension)
