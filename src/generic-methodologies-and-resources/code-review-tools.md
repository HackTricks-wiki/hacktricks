# <span class="translation-source-anchor" id="source-code-review--sast-tools"></span>Εργαλεία ανασκόπησης πηγαίου κώδικα / SAST

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="guidance-and-tool-lists"></span>Οδηγίες και λίστες εργαλείων

- [**https://owasp.org/www-community/Source_Code_Analysis_Tools**](https://owasp.org/www-community/Source_Code_Analysis_Tools)
- [**https://github.com/analysis-tools-dev/static-analysis**](https://github.com/analysis-tools-dev/static-analysis)

## <span class="translation-source-anchor" id="cc-manual-review-gotchas"></span>Παγίδες στη μη αυτόματη ανασκόπηση C/C++

Κατά τη μη αυτόματη ανασκόπηση **C/C++** , αναζητήστε API και μοτίβα που φαίνονται ασφαλή μεμονωμένα, αλλά μπορούν να γίνουν εκμεταλλεύσιμα όταν τα αποτελέσματά τους επαναχρησιμοποιούνται αργότερα στη ροή ελέγχου.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="non-reentrant-libc-return-buffers-breaking-security-checks"></span>Μη επανεισόδεντα buffer επιστροφής της libc που υπονομεύουν ελέγχους ασφαλείας

Ορισμένες παλιές βοηθητικές συναρτήσεις δικτύωσης/συμβολοσειρών επιστρέφουν δείκτες σε **στατικό εσωτερικό χώρο αποθήκευσης**. Κλασικό παράδειγμα είναι η `inet_ntoa()`: αν αποθηκεύσετε τον δείκτη που επιστρέφεται και καλέσετε ξανά τη συνάρτηση, συνήθως η δεύτερη κλήση αντικαθιστά το ίδιο buffer.

```c
char *user_ip = inet_ntoa(addr_from_user);
char *allowed_ip = inet_ntoa(addr_from_policy);

if (strcmp(user_ip, allowed_ip) != 0) {
    return DENY;
}
```

Αυτός ο κώδικας μπορεί σιωπηρά να ακυρώσει έναν **έλεγχο λίστας επιτρεπόμενων / ισότητας** , επειδή και οι δύο δείκτες μπορεί να αναφέρονται στην ίδια τελική συμβολοσειρά. Κατά την ανασκόπηση, θεωρήστε ύποπτα αυτά τα API όταν ο δείκτης που επιστρέφεται:

- αποθηκεύεται για μεταγενέστερη σύγκριση
- επαναχρησιμοποιείται σε διαφορετικούς κλάδους εκτέλεσης
- χρησιμοποιείται για αποφάσεις πολιτικής, όπως η αποτροπή SSRF ή οι λίστες επιτρεπόμενων κεντρικών υπολογιστών

Προτιμήστε API που γράφουν σε buffer που παρέχεται από τον καλούντα (`inet_ntop`, `snprintf`, ρητά αντίγραφα με σταθερά όρια).

### <span class="translation-source-anchor" id="validated-input-reused-later-in-system--shell-outs"></span>Επικυρωμένη είσοδος που επαναχρησιμοποιείται αργότερα σε `system()` / εντολές κελύφους

Ένα συχνό σφάλμα στην ανασκόπηση είναι η επικύρωση εισόδου με αναλυτή και η μετέπειτα επαναχρησιμοποίηση της **αρχικής ακατέργαστης συμβολοσειράς** σε εντολή κελύφους:

```c
if (!inet_aton(ip_addr, &parsed)) {
    return 1;
}

snprintf(cmd, sizeof(cmd), "ping '%s'", ip_addr);
system(cmd);
```

Η ανάλυση των δεδομένων **δεν** καθιστά ασφαλή την αρχική συμβολοσειρά. Αν η εκτέλεση φτάσει στις `system()`, `popen()`, `execl("/bin/sh", ...)` ή σε παρόμοιες βοηθητικές συναρτήσεις που χρησιμοποιούν κέλυφος, οι μεταχαρακτήρες στην αρχική είσοδο μπορούν και πάλι να οδηγήσουν σε **έγχυση εντολών / απομακρυσμένη εκτέλεση κώδικα (RCE)**.

Κατά την ανασκόπηση, ελέγξτε αν εμφανίζεται η εξής ακολουθία:

1. Η είσοδος αναλύεται ή κανονικοποιείται σε ένα δομημένο αντικείμενο.
2. Λαμβάνεται μια απόφαση ασφαλείας με βάση την αναλυμένη μορφή.
3. Η αρχική συμβολοσειρά μεταβιβάζεται αργότερα σε κέλυφος.

Ασφαλέστερες πρακτικές:

- αποφύγετε εντελώς το κέλυφος
- χρησιμοποιήστε `execve()`/`posix_spawn()` με σταθερό πίνακα argv
- παράγετε το όρισμα που θα εκτελεστεί από την επικυρωμένη κανονική μορφή και όχι από την αρχική είσοδο

### <span class="translation-source-anchor" id="user-controlled-registryconfig-source-steering-kernel-control-flow"></span>Μητρώο/πηγή ρυθμίσεων υπό τον έλεγχο του χρήστη που κατευθύνει τη ροή ελέγχου του πυρήνα

Στον κώδικα προγραμμάτων οδήγησης Windows, μια **διαδρομή μητρώου που επιλέγει ο χρήστης** ή παρόμοια πηγή ρυθμίσεων δεν πρέπει να επηρεάζει άμεσα τη ροή ελέγχου με αυξημένα προνόμια. Εξετάστε μοτίβα όπως τα εξής:

- `WdfRequestRetrieveInputBuffer` ή είσοδος IOCTL που παρέχει μια διαδρομή μητρώου
- `RtlQueryRegistryValues(..., RTL_QUERY_REGISTRY_DIRECT, ...)` που γράφει απευθείας σε μεταβλητές στοίβας/τοπικές μεταβλητές
- τιμές που ανακτήθηκαν και επιλέγουν συναρτήσεις επανάκλησης, λειτουργίες ή άλλους κλάδους ευαίσθητους ως προς την ασφάλεια

Αν ο εισβολέας ελέγχει τη διαδρομή του κλειδιού, συχνά ελέγχει όχι μόνο τα δεδομένα αλλά και τη **σημασιολογία τύπου τιμής, μεγέθους και παρουσίας/απουσίας**. Αυτό μπορεί να μετατρέψει μια ροή εργασίας «ανάγνωση ρυθμίσεων και επιλογή συνάρτησης επανάκλησης» σε **αξιόπιστη άρνηση υπηρεσίας** και, μερικές φορές, σε **πρωτογενή δυνατότητα εκτέλεσης κώδικα στον πυρήνα**.

Ενδείξεις κινδύνου κατά την αξιολόγηση:

- αποδοχή από τη λειτουργία χρήστη απόλυτων διαδρομών μητρώου
- απουσία λίστας επιτρεπόμενων αξιόπιστων ομάδων/κλειδιών μητρώου
- απουσία αυστηρής επικύρωσης τύπου/μήκους πριν από την αντιγραφή σε ακέραιους/δομές
- τιμές που προέρχονται από το μητρώο αποθηκεύονται καθολικά και αργότερα χρησιμοποιούνται ως δείκτες συναρτήσεων, επιλογείς διανομής ή σημαίες δυνατοτήτων

### <span class="translation-source-anchor" id="windows-path-handling-footguns-worth-checking"></span>Παγίδες στη διαχείριση διαδρομών των Windows που αξίζει να ελέγξετε

Κατά τις αξιολογήσεις της λειτουργίας χρήστη στα Windows, ελέγξτε ρητά για:<sup>[[1]](#references)[[2]](#references)</sup>

- ζητήματα **μη περικλεισμένων σε εισαγωγικά διαδρομών** σε σημεία κλήσης του `CreateProcess*` και σε ορισμούς υπηρεσιών
- ασυμφωνίες μεταξύ ANSI και χαρακτήρων ευρείας γραφής που επιτρέπουν σε χαρακτήρες Unicode να μετασχηματίζονται κατά την κανονικοποίηση διαδρομών
- ζητήματα τύπου **WorstFit / Best-Fit** , όπου τα API ANSI επανερμηνεύουν Unicode ως διαχωριστικά ή στοιχεία διάσχισης διαδρομής<sup>[[3]](#references)</sup>

Αυτά έχουν ιδιαίτερη σημασία όταν μια διαδρομή επικυρώνεται σε μορφή χαρακτήρων ευρείας γραφής, αλλά στη συνέχεια χρησιμοποιείται από API ANSI ή από εργαλείο δημιουργίας γραμμής εντολών.

## <span class="translation-source-anchor" id="multi-language-tools"></span>Εργαλεία πολλαπλών γλωσσών

### <span class="translation-source-anchor" id="naxus---ai-gents"></span>[Naxus - Πράκτορες ΤΝ](https://www.naxusai.com/)

Υπάρχει ένα **δωρεάν πακέτο για την αξιολόγηση αιτημάτων ενσωμάτωσης (PR)**.

### <span class="translation-source-anchor" id="agentic-sast-pipelines"></span>Ροές εργασίας SAST με πράκτορες τεχνητής νοημοσύνης

Η σύγχρονη **επισκόπηση κώδικα με υποβοήθηση τεχνητής νοημοσύνης** λειτουργεί καλύτερα ως **σταδιακή ροή εργασίας** παρά ως μία μόνο προτροπή του τύπου `scan this repo`. Ένα πρακτικό μοτίβο που χρησιμοποιούν εργαλεία όπως το **[Visa Vulnerability Agentic Harness (VVAH)](https://github.com/visa/visa-vulnerability-agentic-harness)** είναι το εξής:<sup>[[4]](#references)[[5]](#references)</sup>

Μεγάλες αμυντικές πρωτοβουλίες, όπως το Project Glasswing, καταδεικνύουν επίσης την αυξανόμενη χρήση προηγμένων μοντέλων για τον εντοπισμό ευπαθειών, αλλά τα αποτελέσματα των μοντέλων εξακολουθούν να απαιτούν τεκμηριωμένη ανθρώπινη επικύρωση πριν από την αποκατάσταση.<sup>[[7]](#references)</sup>

1. **Πρώτα το μοντέλο απειλών**: καταγράψτε τα σημεία εισόδου, τα στοιχεία ενεργητικού, τα όρια εμπιστοσύνης, τα όρια API, τις διαδρομές εξουσιοδότησης, τους πιθανούς φορείς μετάδοσης μη έμπιστων δεδομένων και τα προσβάσιμα στοιχεία πριν από τη διεξοδική αξιολόγηση. Αν είναι διαθέσιμα, εμπλουτίστε την ανάλυση με δεδομένα CMDB / γνωστών CVE / ελέγχων, ώστε το μοντέλο να δίνει προτεραιότητα σε ρεαλιστικές διαδρομές επίθεσης αντί για μεμονωμένα ύποπτα σημεία κώδικα.
2. **Χωρίστε την έρευνα ανά οπτική**: εκτελέστε ξεχωριστές διελεύσεις για τον έλεγχο πρόσβασης, την επιχειρησιακή λογική, την κρυπτογραφία, την αποσειριοποίηση, την υποδομή ως κώδικα (IaC), την επεξεργασία παρτίδων/ETL ή τα σημεία επικινδυνότητας που αφορούν συγκεκριμένες γλώσσες, αντί να βασιστείτε σε μία γενική αξιολόγηση.
3. **Επιβάλετε ντετερμινιστικές πύλες**: προωθήστε ένα εύρημα μόνο αν περάσει ελέγχους πολιτικής, όπως η πληρότητα των αποδεικτικών στοιχείων, η ψηφοφορία κατά πλειοψηφία ή η επαναλαμβανόμενη ανεξάρτητη αξιολόγηση.
4. **Προσθέστε επαλήθευση με αντιπαραθετικό έλεγχο**: επιβάλετε ένα δεύτερο πέρασμα που επιχειρεί να αποδείξει την παραβίαση του ορίου εμπιστοσύνης και τη δυνατότητα εκμετάλλευσης: είσοδο ελεγχόμενη από τον εισβολέα, δυνατότητα προσπέλασης από την πηγή έως τον προορισμό, απουσία εξουσιοδότησης, υπέρβαση ορίου προνομίων και ρεαλιστικό αντίκτυπο.
5. **Αναφέρετε αλυσίδες και όχι μόνο μεμονωμένα σφάλματα**: συγχωνεύστε τα σχετικά ευρήματα, αντιστοιχίστε τα σε **CWE/CVSS** και εξαγάγετε **SARIF** , ώστε τα αποτελέσματα να μπορούν να εισαχθούν σε πλατφόρμες σάρωσης κώδικα και διαχείρισης ευπαθειών.

Συνήθως έτσι προκύπτουν λιγότεροι αλλά **πιο αξιόπιστοι υποψήφιοι για διαλογή**· αυτό είναι ιδιαίτερα χρήσιμο σε μεγάλα αποθετήρια, όπου το σημείο συμφόρησης είναι ο χρόνος των αναλυτών για τη διαλογή και όχι ο ακατέργαστος αριθμός ευρημάτων.

Για ντετερμινιστική κάλυψη αρχείο προς αρχείο, ροές εργασιών για σημεία εισόδου σε εφαρμογές κινητών, ελέγχους μοτίβων πυρήνα και επικύρωση με βάση αποδεικτικά στοιχεία πέρα από ένα συγκεκριμένο εργαλείο, δείτε την ενότητα [Ανασκόπηση πηγαίου κώδικα με τη βοήθεια AI και επικύρωση ευπαθειών](../AI/AI-Assisted-Source-Review-and-Vulnerability-Validation.md#deterministic-file-by-file-ai-code-review).

#### <span class="translation-source-anchor" id="quick-start-example-with-vvaharness"></span>Παράδειγμα γρήγορης εκκίνησης με `vvaharness`

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .
vvaharness doctor
vvaharness estimate --repo /path/to/target
vvaharness scan --repo /path/to/target --application-id 12345
```

Χρήσιμες λειτουργικές λεπτομέρειες:

- Η εντολή `vvaharness scan --resume` παραλείπει τα ολοκληρωμένα σημεία ελέγχου μετά από διακοπή.
- Η έξοδος ανά στόχο αποθηκεύεται στο `<target>/security-scan/` ως αναφορές Markdown, `*.sarif` και `*_errors.jsonl`.
- Αντιμετωπίστε τα αποτελέσματα ως **υποψήφια για διαλογή** και όχι ως επιβεβαιωμένες ευπάθειες: αυτός ο τύπος αγωγού είναι καταλληλότερος για την ιεράρχηση της χειροκίνητης αξιολόγησης, όχι για την αντικατάστασή της.

### [**Semgrep**](https://github.com/returntocorp/semgrep)

Είναι ένα **εργαλείο ανοικτού κώδικα**.

#### <span class="translation-source-anchor" id="supported-languages"></span>Υποστηριζόμενες γλώσσες

| Κατηγορία     | Γλώσσες                                                                                             |
| ------------ | ----------------------------------------------------------------------------------------------------- |
| Γενικά διαθέσιμες           | C# · Go · Java · JavaScript · JSX · JSON · PHP · Python · Ruby · Scala · Terraform · TypeScript · TSX |
| Σε έκδοση beta         | Kotlin · Rust                                                                                         |
| Πειραματικές | Bash · C · C++ · Clojure · Dart · Dockerfile · Elixir · HTML · Julia · Jsonnet · Lisp ·               |

#### <span class="translation-source-anchor" id="quick-start"></span>Γρήγορη έναρξη

```bash
# Install https://github.com/returntocorp/semgrep#option-1-getting-started-from-the-cli
brew install semgrep

# Go to your repo code and scan
cd repo
semgrep scan --config auto
```

Μπορείτε επίσης να χρησιμοποιήσετε την [**επέκταση Semgrep για VSCode**](https://marketplace.visualstudio.com/items?itemName=Semgrep.semgrep) για να βλέπετε τα ευρήματα μέσα στο VSCode.

#### <span class="translation-source-anchor" id="targeted-taint-rule-for-a-project-specific-path"></span>Στοχευμένος κανόνας taint για διαδρομή συγκεκριμένου έργου

Όταν μια γενική σάρωση παραλείπει μια πηγή ή έναν προορισμό ειδικά για την εφαρμογή, γράψτε έναν τοπικό κανόνα taint και ελέγξτε την ύποπτη διαδρομή από την πηγή στον προορισμό. Για παράδειγμα, οι παράμετροι ερωτήματος του Flask ελέγχονται από τον επιτιθέμενο, ενώ το `os.system()` εκτελεί μια εντολή μέσω κελύφους. Ο ακόλουθος κανόνας εντοπίζει άμεσες ροές και ροές εντός συναρτήσεων από το `request.args.get()` προς αυτόν τον προορισμό.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

Αποθηκεύστε το ως `flask-shell.yml`:

```yaml
rules:
  - id: flask-query-to-system
    languages: [python]
    severity: WARNING
    message: Query parameter reaches a shell command.
    mode: taint
    pattern-sources:
      - pattern: request.args.get(...)
        exact: true
    pattern-sinks:
      - pattern: os.system(...)
```

Εκτελέστε το `semgrep scan --config flask-shell.yml /path/to/repo`. Αντικαταστήστε τα δύο μοτίβα με τα πραγματικά API εισόδου και εκτέλεσης της εφαρμογής-στόχου και, στη συνέχεια, εξετάστε κάθε εύρημα ως προς τη δυνατότητα προσπέλασης και την πραγματική επικύρωση. Το Semgrep Community Edition δεν ανιχνεύει ροές μεταξύ αρχείων, επομένως ένα καθαρό αποτέλεσμα δεν αποκλείει ροή μέσω περιτυλιγμάτων σε άλλο αρχείο· εξετάστε τα ξεχωριστά ή χρησιμοποιήστε έναν αναλυτή μεταξύ αρχείων.<sup>[[17]](#references)[[20]](#references)</sup> Για τη συμπεριφορά των payload μετά την επιβεβαίωση ενός sink, δείτε την [έγχυση εντολών](../pentesting-web/command-injection.md).

### [**SonarQube**](https://www.sonarsource.com/products/sonarqube/downloads/)

Υπάρχει μια **δωρεάν έκδοση** που μπορείτε να εγκαταστήσετε.

#### <span class="translation-source-anchor" id="quick-start-1"></span>Γρήγορη έναρξη

```bash
# Run the platform in Docker
docker run -d --name sonarqube -e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true -p 9000:9000 sonarqube:latest
# Install cli tool
brew install sonar-scanner

# Go to localhost:9000 and login with admin:admin or admin:sonar
# Generate a local project and then a TOKEN for it

# Using the token and from the folder with the repo, scan it
cd path/to/repo
sonar-scanner \
  -Dsonar.projectKey=<project-name> \
  -Dsonar.sources=. \
  -Dsonar.host.url=http://localhost:9000 \
  -Dsonar.token=<sonar_project_token>
```

### CodeQL

Το CodeQL CLI διατίθεται για ερευνητική χρήση και χρήση σε έργα ανοικτού κώδικα· πριν το χρησιμοποιήσετε για ιδιωτική ή εμπορική ανάλυση, εξετάστε τους ισχύοντες όρους του GitHub για το CodeQL.

#### <span class="translation-source-anchor" id="install"></span>Εγκατάσταση

```bash
# Download your release from https://github.com/github/codeql-action/releases
## Example
wget https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.14.3/codeql-bundle-osx64.tar.gz

# Move it to the destination folder
mkdir ~/codeql
mv codeql-bundle* ~/codeql

# Decompress it
cd ~/codeql
tar -xzvf codeql-bundle-*.tar.gz
rm codeql-bundle-*.tar.gz

# Add to path
echo 'export PATH="$PATH:/Users/username/codeql/codeql"' >> ~/.zshrc

# Check it's correctly installed
## Open a new terminal
codeql resolve qlpacks #Get paths to QL packs
```

#### <span class="translation-source-anchor" id="quick-start---prepare-the-database"></span>Γρήγορη εκκίνηση - Προετοιμασία της βάσης δεδομένων

> [!TIP]
> Το πρώτο πράγμα που πρέπει να κάνετε είναι να **προετοιμάσετε τη βάση δεδομένων** (να δημιουργήσετε το δέντρο κώδικα), ώστε στη συνέχεια να εκτελεστούν πάνω της τα ερωτήματα.

- Μπορείτε να επιτρέψετε στο codeql να εντοπίσει αυτόματα τη γλώσσα του αποθετηρίου και να δημιουργήσει τη βάση δεδομένων.

```bash
codeql database create <database> --language <language>

# Example
codeql database create /path/repo/codeql_db --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

> [!CAUTION]
> Αυτό μπορεί να εμφανίσει σφάλμα όταν έχουν καθοριστεί ή εντοπιστεί αυτόματα περισσότερες από μία γλώσσες. Χρησιμοποιήστε μία από τις ακόλουθες επιλογές.

- Μπορείτε να το κάνετε **καθορίζοντας χειροκίνητα** το **αποθετήριο** και τη **γλώσσα** ([λίστα γλωσσών](https://docs.github.com/en/code-security/codeql-cli/getting-started-with-the-codeql-cli/preparing-your-code-for-codeql-analysis#running-codeql-database-create))

```bash
codeql database create <database> --language <language> --source-root </path/to/repo>

# Example
codeql database create /path/repo/codeql_db --language javascript --source-root /path/repo
## DB will be created in /path/repo/codeql_db
```

- Αν το αποθετήριό σας χρησιμοποιεί **περισσότερες από 1 γλώσσες**, μπορείτε επίσης να δημιουργήσετε **1 βάση δεδομένων ανά γλώσσα** , καθορίζοντας κάθε γλώσσα.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --source-root /path/to/repo --db-cluster --language "javascript,python"

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /path/repo/codeql_db --source-root /path/to/repo --db-cluster --language "javascript,python"
## DBs will be created in /path/repo/codeql_db/*
```

- Μπορείτε επίσης να επιτρέψετε στο `codeql` να **εντοπίσει όλες τις γλώσσες** για λογαριασμό σας και να δημιουργήσει μία βάση δεδομένων ανά γλώσσα. Πρέπει να του δώσετε ένα **GITHUB_TOKEN**.

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create <database> --db-cluster --source-root </path/to/repo>

# Example
export GITHUB_TOKEN=ghp_32849y23hij4...
codeql database create /tmp/codeql_db --db-cluster --source-root /path/repo
## DBs will be created in /path/repo/codeql_db/*
```

#### <span class="translation-source-anchor" id="quick-start---analyze-the-code"></span>Γρήγορη εκκίνηση - Ανάλυση του κώδικα

> [!TIP]
> Τώρα ήρθε επιτέλους η ώρα να αναλύσετε τον κώδικα

Αν επιλέξατε πολλές γλώσσες, το CodeQL δημιουργεί **μία βάση δεδομένων ανά γλώσσα** στην καθορισμένη διαδρομή.

```bash
# Default analysis
codeql database analyze <database> --format=<format> --output=</out/file/path>
# Example
codeql database analyze /tmp/codeql_db/javascript --format=sarif-latest --output=/tmp/graphql_results.sarif

# Specify QL pack to use in the analysis
codeql database analyze <database> \
    <qls pack> --sarif-category=<language> \
    --sarif-add-baseline-file-info --format=<format> \
    --output=/out/file/path>
# Example
codeql database analyze /tmp/codeql_db \
    javascript-security-extended --sarif-category=javascript \
    --sarif-add-baseline-file-info --format=sarif-latest \
    --output=/tmp/sec-extended.sarif
```

#### <span class="translation-source-anchor" id="quick-start---scripted"></span>Γρήγορη εκκίνηση - Με χρήση σεναρίου

```bash
export GITHUB_TOKEN=ghp_32849y23hij4...
export REPO_PATH=/path/to/repo
export OUTPUT_DIR_PATH="$REPO_PATH/codeql_results"
mkdir -p "$OUTPUT_DIR_PATH"
export FINAL_MSG="Results available in: "

echo "Creating DB"
codeql database create "$REPO_PATH/codeql_db" --db-cluster --source-root "$REPO_PATH"
for db_path in "$REPO_PATH"/codeql_db/*; do
    db=$(basename "$db_path")
    echo "Analyzing $db"
    codeql database analyze "$db_path" --format=sarif-latest --output="${OUTPUT_DIR_PATH}/$db.sarif"
    FINAL_MSG="$FINAL_MSG ${OUTPUT_DIR_PATH}/$db.sarif ,"
    echo ""
done

echo $FINAL_MSG
```

Μπορείτε να οπτικοποιήσετε τα ευρήματα στο [**https://microsoft.github.io/sarif-web-component/**](https://microsoft.github.io/sarif-web-component/) ή χρησιμοποιώντας την επέκταση VSCode [**SARIF viewer**](https://marketplace.visualstudio.com/items?itemName=MS-SarifVSCode.sarif-viewer).

Μπορείτε επίσης να χρησιμοποιήσετε την [**επέκταση VSCode**](https://marketplace.visualstudio.com/items?itemName=GitHub.vscode-codeql) για να δείτε τα ευρήματα μέσα στο VSCode. Θα χρειαστεί και πάλι να δημιουργήσετε μια βάση δεδομένων με μη αυτόματο τρόπο, αλλά στη συνέχεια μπορείτε να επιλέξετε οποιαδήποτε αρχεία και να κάνετε κλικ στο `Right Click` -> `CodeQL: Run Queries in Selected Files`

### [**Snyk**](https://snyk.io/product/snyk-code/)

Υπάρχει μια **δωρεάν έκδοση για εγκατάσταση**. Για το Snyk Code, χρησιμοποιήστε το `snyk code test`· το `snyk test` σαρώνει τις εξαρτήσεις.<sup>[[21]](#references)[[22]](#references)</sup>

#### <span class="translation-source-anchor" id="quick-start-2"></span>Γρήγορη έναρξη

```bash
# Install
sudo npm install -g snyk

# Authenticate (you can use a free account)
snyk auth

# Test for open source vulns & license issues
snyk test [--all-projects]

# Test for code vulnerabilities
## This will upload your code and you need to enable this option in: Settings > Snyk Code
snyk code test

# Test for vulns in images
snyk container test [image]

# Test for IaC vulns
snyk iac test
```

Μπορείτε επίσης να χρησιμοποιήσετε την [**επέκταση Snyk για VSCode**](https://marketplace.visualstudio.com/items?itemName=snyk-security.snyk-vulnerability-scanner) για να δείτε ευρήματα μέσα στο VSCode.

### [Insider](https://github.com/insidersec/insider)

Είναι **ανοιχτού κώδικα**, αλλά φαίνεται **να μην συντηρείται**.

#### <span class="translation-source-anchor" id="supported-languages-1"></span>Υποστηριζόμενες γλώσσες

Java (Maven και Android), Kotlin (Android), Swift (iOS), .NET Full Framework, C# και Javascript (Node.js).

#### <span class="translation-source-anchor" id="quick-start-3"></span>Γρήγορη έναρξη

```bash
# Check the correct release for your environment
$ wget https://github.com/insidersec/insider/releases/download/2.1.0/insider_2.1.0_linux_x86_64.tar.gz
$ tar -xf insider_2.1.0_linux_x86_64.tar.gz
$ chmod +x insider
$ ./insider --tech javascript  --target <projectfolder>
```

### [**DeepSource**](https://deepsource.com/pricing)

Δωρεάν για **δημόσια αποθετήρια**.

## NodeJS

- **`yarn`**

```bash
# Install
brew install yarn
# Run
cd /path/to/repo
yarn install
yarn audit # In lower versions
yarn npm audit # In 2+ versions

npm audit
```

- **`pnpm`**

```bash
# Install
npm install -g pnpm
# Run
cd /path/to/repo
pnpm install
pnpm audit
```

- [**nodejsscan**](https://github.com/ajinabraham/nodejsscan): Στατικός σαρωτής κώδικα ασφαλείας (SAST) για εφαρμογές Node.js, με την υποστήριξη των [libsast](https://github.com/ajinabraham/libsast) και [semgrep](https://github.com/returntocorp/semgrep).

```bash
# Install & run
docker run -it -p 9090:9090 opensecurity/nodejsscan:latest
# Go to localhost:9090
# Upload a zip file with the code
```

- [**RetireJS**](https://github.com/RetireJS/retire.js): Στόχος του Retire.js είναι να σας βοηθήσει να εντοπίσετε τη χρήση εκδόσεων βιβλιοθηκών JS με γνωστά κενά ασφαλείας.

```bash
# Install
npm install -g retire
# Run
cd /path/to/repo
retire --colors
```

## Electron

- [**electronegativity**](https://github.com/doyensec/electronegativity): Είναι ένα εργαλείο για τον εντοπισμό λανθασμένων ρυθμίσεων και προτύπων που αντιβαίνουν στις βέλτιστες πρακτικές ασφαλείας σε εφαρμογές που βασίζονται στο Electron.

## Python

- [**Bandit**](https://github.com/PyCQA/bandit): Το Bandit είναι ένα εργαλείο σχεδιασμένο για τον εντοπισμό συνηθισμένων προβλημάτων ασφαλείας σε κώδικα Python. Για να το κάνει αυτό, το Bandit επεξεργάζεται κάθε αρχείο, δημιουργεί ένα AST από αυτό και εκτελεί κατάλληλα πρόσθετα στους κόμβους του AST. Όταν ολοκληρώσει τη σάρωση όλων των αρχείων, δημιουργεί μια αναφορά.

```bash
# Install
pip3 install bandit

# Run
bandit -r <path to folder>
```

- [**safety**](https://github.com/pyupio/safety): Το Safety ελέγχει τις εξαρτήσεις Python για γνωστά κενά ασφαλείας και προτείνει τις κατάλληλες διορθώσεις για τα κενά που εντοπίζονται. Το Safety μπορεί να εκτελεστεί σε υπολογιστές προγραμματιστών, σε αγωγούς CI/CD και σε συστήματα παραγωγής.

```bash
# Install
pip install safety
# Run
safety check
```

- [~~**Pyt**~~](https://github.com/python-security/pyt): Δεν συντηρείται.

## .NET

```bash
# dnSpy
https://github.com/0xd4d/dnSpy

# .NET compilation
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe test.cs
```

## Rust

Για έλεγχο μη ασφαλούς κώδικα και αναπαραγώγιμους ελέγχους Miri, ανατρέξτε στο [Βασικά στοιχεία της Rust](rust-basics.md#unsafe-code--memory-safety).

```bash
# Install
cargo install cargo-audit

# Run
cargo audit

#Update the Advisory Database
cargo audit fetch
```

## Java

```bash
# JD-Gui
https://github.com/java-decompiler/jd-gui

# Java compilation step-by-step
javac -source 1.8 -target 1.8 test.java
mkdir META-INF
echo "Main-Class: test" > META-INF/MANIFEST.MF
jar cmvf META-INF/MANIFEST.MF test.jar test.class
```

| Εργασία            | Εντολή                                                   |
| --------------- | --------------------------------------------------------- |
| Εκτέλεση Jar     | java -jar \[αρχείο JAR]                                          |
| Αποσυμπίεση Jar       | unzip -d \[κατάλογος εξόδου] \[jar]                       |
| Δημιουργία Jar      | jar -cmf META-INF/MANIFEST.MF \[jar εξόδου] \*            |
| Base64 SHA256   | Χρησιμοποιήστε την παρακάτω εντολή                                     |
| Αφαίρεση υπογραφής  | rm META-INF/_.SF META-INF/_.RSA META-INF/\*.DSA           |
| Διαγραφή από Jar | zip -d \[jar] \[αρχείο προς διαγραφή]                           |
| Απομεταγλώττιση κλάσης | procyon -o . \[διαδρομή προς την κλάση]                             |
| Απομεταγλώττιση Jar   | procyon -jar \[jar] -o \[κατάλογος εξόδου]                |
| Μεταγλώττιση κλάσης   | javac \[διαδρομή προς το αρχείο .java]                               |

```bash
sha256sum [file] | cut -d' ' -f1 | xxd -r -p | base64
```

## <span class="translation-source-anchor" id="go"></span>Μετάβαση

```bash
https://github.com/securego/gosec
```

## PHP

[Psalm](https://phpmagazine.net/2018/12/find-errors-in-your-php-applications-with-psalm.html) και [PHPStan](https://phpmagazine.net/2020/09/phpstan-pro-edition-launched.html).

### <span class="translation-source-anchor" id="wordpress-plugins"></span>Πρόσθετα WordPress

[https://www.pluginvulnerabilities.com/plugin-security-checker/](https://www.pluginvulnerabilities.com/plugin-security-checker/)

## Solidity

- [https://www.npmjs.com/package/solium](https://www.npmjs.com/package/solium)

## JavaScript

### <span class="translation-source-anchor" id="discovery"></span>Εντοπισμός

1. Burp:
   - Εντοπισμός και ανίχνευση περιεχομένου
   - Χάρτης ιστοτόπου > φίλτρο
   - Χάρτης ιστοτόπου > δεξί κλικ στον τομέα > Εργαλεία αφοσίωσης > Εύρεση σεναρίων
2. [WaybackURLs](https://github.com/tomnomnom/waybackurls):
   - `waybackurls <domain> |grep -i "\.js" |sort -u`

### <span class="translation-source-anchor" id="static-analysis"></span>Στατική ανάλυση

#### Unminimize/Beautify/Prettify

- [https://prettier.io/playground/](https://prettier.io/playground/)
- [https://beautifier.io/](https://beautifier.io/)
- [Μορφοποιητής JavaScript OlaJS](https://olajs.com/javascript-prettifier)<sup>[[14]](#references)</sup>
- Δείτε επίσης ορισμένα από τα εργαλεία που αναφέρονται παρακάτω στην ενότητα «Αποσυσκότιση/Αποσυσκευασία».

#### Deobfuscate/Unpack

**Σημείωση**: Ενδέχεται να μην είναι δυνατή η πλήρης αποσυσκότιση.<sup>[[6]](#references)</sup>

1. Εύρεση και χρήση αρχείων .map:
   - Αν τα αρχεία .map είναι εκτεθειμένα, μπορούν να χρησιμοποιηθούν για εύκολη αποσυσκότιση.
   - Συνήθως, το foo.js.map αντιστοιχεί στο foo.js. Αναζητήστε τα χειροκίνητα.
   - Χρησιμοποιήστε το [JS Miner](https://github.com/PortSwigger/js-miner) για να τα αναζητήσετε.
   - Βεβαιωθείτε ότι εκτελείται ενεργή σάρωση.
   - Διαβάστε τις «[Συμβουλές/Σημειώσεις](https://github.com/minamo7sen/burp-JS-Miner/wiki#tips--notes)»
   - Αν βρεθεί, χρησιμοποιήστε την επιλογή [Μεγιστοποίηση](https://www.npmjs.com/package/maximize) για αποσυσκότιση.
   - Για τη δομή τμημάτων webpack, την εισαγωγή χρόνου εκτέλεσης, τα εσωτερικά στοιχεία των React/Vue/Angular και τις ροές εργασίας των DevTools, συμβουλευτείτε τις σημειώσεις αντίστροφης μηχανικής του webpack και τα σχετικά gists έρευνας για JavaScript.<sup>[[11]](#references)[[12]](#references)</sup>
2. Χωρίς αρχεία .map, δοκιμάστε το JSnice:
   - Αναφορές: [http://jsnice.org/](http://jsnice.org/) & [https://www.npmjs.com/package/jsnice](https://www.npmjs.com/package/jsnice)
   - Tips:
     - Αν χρησιμοποιείτε το jsnice.org, κάντε κλικ στο κουμπί επιλογών δίπλα στο κουμπί «Nicify JavaScript» και αποεπιλέξτε το «Infer types» για να μειώσετε την ακαταστασία από σχόλια στον κώδικα.
     - Βεβαιωθείτε ότι δεν αφήνετε κενές γραμμές πριν από το σενάριο, καθώς αυτό μπορεί να επηρεάσει τη διαδικασία αποσυσκότισης και να οδηγήσει σε ανακριβή αποτελέσματα.
3. Για μερικές πιο σύγχρονες εναλλακτικές λύσεις του JSNice, ίσως θέλετε να δείτε τα εξής:

- [https://github.com/pionxzh/wakaru](https://github.com/pionxzh/wakaru)
  - > Το Wakaru, ένα κιτ εργαλείων απομεταγλώττισης, αποσυσκευασίας και απομίκρυνσης JavaScript, είναι ο απομεταγλωττιστής JavaScript για σύγχρονα frontend. Επαναφέρει τον αρχικό κώδικα από μια ομαδοποιημένη και μεταγλωττισμένη πηγή.
- [https://github.com/j4k0xb/webcrack](https://github.com/j4k0xb/webcrack)
  - > Αποκωδικοποιήστε τον κώδικα obfuscator.io, αφαιρέστε την ελαχιστοποίηση και αποσυσκευάστε ομαδοποιημένο κώδικα JavaScript
- [https://github.com/jehna/humanify](https://github.com/jehna/humanify)
  - > Αφαιρέστε την ελαχιστοποίηση από κώδικα JavaScript χρησιμοποιώντας ένα LLM. Το μοντέλο προτείνει ονόματα μεταβλητών και συναρτήσεων, ενώ το Babel εκτελεί δομικούς μετασχηματισμούς για να διατηρήσει ισοδύναμο κώδικα.
  - [https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html](https://thejunkland.com/blog/using-llms-to-reverse-javascript-minification.html)
    - > Χρήση LLM για την αντίστροφη ανακατασκευή της ελαχιστοποίησης ονομάτων μεταβλητών JavaScript

4. Χρησιμοποιήστε την `console.log()`:
   - Βρείτε την τιμή επιστροφής στο τέλος και αλλάξτε την σε `console.log(<packerReturnVariable>);` ώστε να εκτυπωθεί η αποσυσκοτισμένη JavaScript αντί να εκτελεστεί.
   - Στη συνέχεια, επικολλήστε το τροποποιημένο (και ακόμα συγκαλυμμένο) js στο [https://jsconsole.com/](https://jsconsole.com/) για να δείτε την αποσυσκοτισμένη js να καταγράφεται στην κονσόλα.
   - Τέλος, επικολλήστε την αποσυσκοτισμένη έξοδο στο [https://prettier.io/playground/](https://prettier.io/playground/) για να τη μορφοποιήσετε για ανάλυση.
   - **Σημείωση**: Αν εξακολουθείτε να βλέπετε πακεταρισμένο (αλλά διαφορετικό) js, μπορεί να έχει πακεταριστεί αναδρομικά. Επαναλάβετε τη διαδικασία.

#### <span class="translation-source-anchor" id="tools"></span>Εργαλεία

- [https://portswigger.net/burp/documentation/desktop/tools/dom-invader](https://portswigger.net/burp/documentation/desktop/tools/dom-invader)
- Οδηγός δυναμικής ανάλυσης: Δυναμική ανάλυση JavaScript DAST.<sup>[[8]](#references)</sup>
- Υπόβαθρο ελέγχου ειδικά για Angular: τα αρχειοθετημένα μέρη 1 και 2 του «Angular for Pentesters».<sup>[[9]](#references)[[10]](#references)</sup>
- Το [CyberChef](https://cyberchef.org/) είναι χρήσιμο για την αποκωδικοποίηση, την αποσυμπίεση και τον μετασχηματισμό δεδομένων από καταγεγραμμένα bundles.<sup>[[13]](#references)</sup>
- Το [JSHint](https://jshint.com/) και το αποθετήριο πηγαίου κώδικά του παρέχουν ελαφρούς ελέγχους ποιότητας και στατικούς ελέγχους JavaScript.<sup>[[15]](#references)[[16]](#references)</sup>





## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Ιστολόγιο Trail of Bits: Κατακτήστε τις C και C++ με το νέο κεφάλαιο του εγχειριδίου δοκιμών μας](https://blog.trailofbits.com/2026/04/09/master-c-and-c-with-our-new-testing-handbook-chapter/)
- [2] [Εγχειρίδιο δοκιμών Trail of Bits: C/C++](https://appsec.guide/docs/languages/c-cpp/)
- [3] [DEVCORE: WorstFit - Αποκαλύπτοντας κρυφούς μετασχηματιστές στα Windows ANSI](https://devco.re/blog/2025/01/09/worstfit-unveiling-hidden-transformers-in-windows-ansi/)
- [4] [Πλαίσιο αυτοματοποιημένων δοκιμών για τον Visa Vulnerability Agent](https://github.com/visa/visa-vulnerability-agentic-harness)
- [5] [Αρχιτεκτονική VVAH](https://github.com/visa/visa-vulnerability-agentic-harness/blob/main/docs/architecture.md)
- [6] [devalias – Αποσυσκότιση / Αφαίρεση ελαχιστοποίησης συγκαλυμμένου κώδικα εφαρμογών ιστού (GitHub Gist)](https://gist.github.com/0xdevalias/d8b743efb82c0e9406fc69da0d6c6581#deobfuscating--unminifying-obfuscated-web-app-code)
- [7] [Το Project Glasswing της Anthropic](https://www.anthropic.com/glasswing)
- [8] [YouTube: DAST - Δυναμική ανάλυση JavaScript](https://www.youtube.com/watch?v=_v8r_t4v6hQ)
- [9] [Ιστολόγιο nVisium: Angular for Pentesters – Μέρος 1](https://web.archive.org/web/20221226054137/https://blog.nvisium.com/angular-for-pentesters-part-1)
- [10] [nVisium Blog: Angular για δοκιμαστές διείσδυσης – Μέρος 2](https://web.archive.org/web/20230204012439/https://blog.nvisium.com/angular-for-pentesters-part-2)
- [11] [devalias – Αντίστροφη μηχανική εφαρμογών Webpack (GitHub Gist)](https://gist.github.com/0xdevalias/8c621c5d09d780b1d321bfdb86d67cdd#reverse-engineering-webpack-apps)
- [12] [devalias – επιπλέον Gist στο GitHub σχετικά με JavaScript (αναζήτηση)](https://gist.github.com/search?q=user:0xdevalias+javascript)
- [13] [CyberChef](https://cyberchef.org/)
- [14] [Εργαλείο μορφοποίησης JavaScript OlaJS](https://olajs.com/javascript-prettifier)
- [15] [JSHint](https://jshint.com/)
- [16] [jshint (αποθετήριο GitHub)](https://github.com/jshint/jshint/)
- [17] [Semgrep: Επισκόπηση ανάλυσης taint](https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/overview)
- [18] [Flask: Γρήγορη εκκίνηση](https://flask.palletsprojects.com/en/stable/quickstart/)
- [19] [Python: os.system](https://docs.python.org/3/library/os.html#os.system)
- [20] [Semgrep: Γλωσσάρι στατικής ανάλυσης και σύνταξης κανόνων](https://docs.semgrep.dev/writing-rules/glossary)
- [21] [Snyk CLI: Δοκιμή κώδικα](https://docs.snyk.io/developer-tools/snyk-cli/commands/code-test)
- [22] [Snyk CLI: Δοκιμή](https://docs.snyk.io/developer-tools/snyk-cli/commands/test)
{{#include ../banners/hacktricks-training.md}}
