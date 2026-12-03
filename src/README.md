# HackTricks

<figure><img src="images/hacktricks.gif" alt=""><figcaption></figcaption></figure>

_Λογότυπα και σχεδιασμός κίνησης του HackTricks από_ [_@ppieranacho_](https://www.instagram.com/ppieranacho/)_._

### <span class="translation-source-anchor" id="run-hacktricks-locally"></span>Εκτελέστε το HackTricks τοπικά

```bash
# Download latest version of hacktricks
git clone https://github.com/HackTricks-wiki/hacktricks

# Select the language you want to use
export HT_LANG="master" # Leave master for English
# "af" for Afrikaans
# "de" for German
# "el" for Greek
# "es" for Spanish
# "fr" for French
# "hi" for Hindi
# "it" for Italian
# "ja" for Japanese
# "ko" for Korean
# "pl" for Polish
# "pt" for Portuguese
# "sr" for Serbian
# "sw" for Swahili
# "tr" for Turkish
# "uk" for Ukrainian
# "vi" for Vietnamese
# "zh" for Chinese

# Run the docker container indicating the path to the hacktricks folder
docker run -d --rm --platform linux/amd64 -p 3337:3000 --name hacktricks -v $(pwd)/hacktricks:/app ghcr.io/hacktricks-wiki/hacktricks-cloud/translator-image bash -c "mkdir -p ~/.ssh && ssh-keyscan -H github.com >> ~/.ssh/known_hosts && cd /app && git config --global --add safe.directory /app && git checkout $HT_LANG && git pull && MDBOOK_PREPROCESSOR__HACKTRICKS__ENV=dev mdbook serve --hostname 0.0.0.0"
```

Το τοπικό αντίγραφο του HackTricks θα είναι **διαθέσιμο στη διεύθυνση [http://localhost:3337](http://localhost:3337)** μετά από 5 λεπτά (χρειάζεται να δημιουργηθεί το βιβλίο, κάντε υπομονή).

Εναλλακτικά, αν έχετε εγκατεστημένο το Docker Compose, μπορείτε απλώς να εκτελέσετε τα παρακάτω από τον ριζικό κατάλογο του αποθετηρίου:

```bash
docker compose up
```

Χρησιμοποιείται το ενσωματωμένο `docker-compose.yml` για την προβολή του κλάδου που είναι ενεργός στον κεντρικό υπολογιστή στη διεύθυνση [http://localhost:3337](http://localhost:3337), με ζωντανή ανανέωση. Για να αλλάξετε γλώσσα μέσω του Compose, μεταβείτε στον επιθυμητό κλάδο γλώσσας πριν ξεκινήσετε την υπηρεσία.

## <span class="translation-source-anchor" id="hacktricks-partners"></span>Συνεργάτες του HackTricks

---

## <span class="translation-source-anchor" id="hacktricks-friends"></span>Φίλοι του HackTricks

### [STM Cyber](https://www.stmcyber.com)

<figure class="sponsor-logo"><img src="images/stm (1).png" alt=""><figcaption></figcaption></figure>

Η STM Cyber προσφέρει υπηρεσίες δοκιμών διείσδυσης, ελέγχων ασφαλείας, ανάπτυξης exploit και έρευνας, εργαλεία και υπηρεσίες ευαισθητοποίησης σε θέματα ασφάλειας. Στον ιστότοπό της παρουσιάζεται μια ομάδα δοκιμαστών διείσδυσης, προγραμματιστών και ερευνητών ασφάλειας με εμπειρία άνω της δεκαετίας.<sup>[[1]](#references)</sup>

Μπορείτε να διαβάσετε το **ιστολόγιό** τους στη διεύθυνση [**https://blog.stmcyber.com**](https://blog.stmcyber.com).

Η **STM Cyber** υποστηρίζει επίσης έργα ανοικτού κώδικα στον τομέα της κυβερνοασφάλειας, όπως το HackTricks :)

---

### [Intigriti](https://www.intigriti.com)

<figure class="sponsor-logo"><img src="images/image (47).png" alt=""><figcaption></figcaption></figure>

Η Intigriti είναι πάροχος ασφάλειας με πληθοπορισμό, που προσφέρει υπηρεσίες bug bounty και δοκιμών διείσδυσης μέσω μιας παγκόσμιας κοινότητας ερευνητών. Η πλατφόρμα της συνδυάζει συνεχή κάλυψη bug bounty με υπηρεσίες PTaaS κατ’ απαίτηση και διαχειριζόμενα προγράμματα γνωστοποίησης ευπαθειών.<sup>[[2]](#references)</sup>

**Συμβουλή για bug bounty**: Εγγραφείτε στην Intigriti μέσω του [**https://go.intigriti.com/hacktricks**](https://go.intigriti.com/hacktricks) και εξερευνήστε τα προγράμματα bug bounty της.

---

### <span class="translation-source-anchor" id="modern-security--ai--application-security-training-platform"></span>[Modern Security – Πλατφόρμα εκπαίδευσης στην ασφάλεια AI και εφαρμογών](https://modernsecurity.io/)

<figure class="sponsor-logo"><img src="images/modern_security_logo.png" alt="Σύγχρονη Ασφάλεια"><figcaption></figcaption></figure>

Η Modern Security προσφέρει πρακτική εκπαίδευση στην ασφάλεια AI, με ευέλικτο ρυθμό, για μηχανικούς ασφάλειας, επαγγελματίες AppSec και προγραμματιστές. Η πιστοποίηση AI Security καλύπτει τις βασικές αρχές των LLM και των πρακτόρων, τα RAG και τις διανυσματικές βάσεις δεδομένων, τη μοντελοποίηση απειλών, τις επιθέσεις μέσω prompt injection και MCP, καθώς και την αμυντική αρχιτεκτονική.<sup>[[3]](#references)</sup>

👉 Περισσότερες πληροφορίες για το μάθημα AI Security:  
https://www.modernsecurity.io/courses/ai-security-certification

---

### [SerpApi](https://serpapi.com/)

<figure class="sponsor-logo"><img src="images/image (1254).png" alt=""><figcaption></figcaption></figure>

Η **SerpApi** παρέχει API για την Google και άλλες μηχανές αναζήτησης, επιστρέφοντας δομημένα δεδομένα SERP με δυνατότητες όπως αποτελέσματα βάσει τοποθεσίας, αποτελέσματα από Χάρτες και Αγορές, καθώς και από το Knowledge Graph.<sup>[[4]](#references)</sup>

Για περισσότερες πληροφορίες, επισκεφθείτε το [**ιστολόγιό**](https://serpapi.com/blog/) τους, δοκιμάστε ένα παράδειγμα στο [**περιβάλλον δοκιμών**](https://serpapi.com/playground), ή [**δημιουργήστε έναν δωρεάν λογαριασμό**](https://serpapi.com/users/sign_up).

---

### <span class="translation-source-anchor" id="8ksec-academy--in-depth-mobile--ai-security-courses"></span>[8kSec Academy – Σε βάθος μαθήματα ασφάλειας κινητών και τεχνητής νοημοσύνης](https://academy.8ksec.io/)

<figure class="sponsor-logo"><img src="images/image (2).png" alt=""><figcaption></figcaption></figure>

Η **8kSec Academy** προσφέρει μαθήματα μελέτης με τον δικό σας ρυθμό για την ασφάλεια κινητών και την τεχνητή νοημοσύνη. Ο κατάλογός της καλύπτει τον έλεγχο και την αντίστροφη μηχανική εφαρμογών για κινητά με εργαλεία όπως τα Ghidra, Frida και LLDB, καθώς και εργαστήρια επιθέσεων και άμυνας σε AI/LLM.<sup>[[5]](#references)[[6]](#references)</sup>

Δείτε τον [κατάλογο μαθημάτων της 8kSec Academy](https://academy.8ksec.io/).

---

### <span class="translation-source-anchor" id="naxusai--autonomous-offensive-security"></span>[NaxusAI – Αυτόνομη επιθετική ασφάλεια](https://www.naxusai.com/)

<figure class="sponsor-logo"><img src="images/logo-naxus.png" alt="Λογότυπο NaxusAI"><figcaption></figcaption></figure>

Το **Naxus** είναι μια πλατφόρμα επιθετικής ασφάλειας με τεχνητή νοημοσύνη για πλήρεις σαρώσεις εξωτερικής επιφάνειας επίθεσης, ελέγχους εφαρμογών για κινητά, δοκιμές μαύρου κουτιού σε ιστότοπους και ελέγχους πηγαίου κώδικα. Οι πράκτορές του επαληθεύουν ευρήματα που μπορούν να αξιοποιηθούν και παρέχουν τεκμηριωμένα στοιχεία, εκμεταλλεύσεις απόδειξης ιδέας και εφαρμόσιμες προτάσεις αποκατάστασης.<sup>[[7]](#references)</sup>

**Συμβουλή για ελέγχους ασφάλειας**: Χρησιμοποιήστε το Naxus για αυτόνομους ελέγχους από άκρο σε άκρο σε εξωτερικά περιουσιακά στοιχεία, εφαρμογές για κινητά και ιστό, καθώς και πηγαίο κώδικα.

---

### [WebSec](https://websec.net/)

<figure class="sponsor-logo"><img src="images/websec (1).svg" alt=""><figcaption></figcaption></figure>

Η WebSec παρέχει υπηρεσίες δοκιμών διείσδυσης, συνδρομές ασφάλειας, στελέχωσης και αξιολόγησης ευπαθειών. Σύμφωνα με τον ιστότοπό της, δραστηριοποιείται διεθνώς και καλύπτει την επιθετική και αμυντική ασφάλεια, καθώς και εργασίες διακυβέρνησης, διαχείρισης κινδύνων και συμμόρφωσης.<sup>[[8]](#references)</sup>

Για περισσότερες πληροφορίες, επισκεφθείτε τον [**ιστότοπό τους**](https://websec.net/en/) ή το [**ιστολόγιό τους**](https://websec.net/blog/).

Επιπλέον, η WebSec είναι **σταθερός υποστηρικτής του HackTricks.**

---

### [CyberHelmets](https://cyberhelmets.com/courses/?ref=hacktricks)

<figure class="sponsor-logo"><img src="images/cyberhelmets-logo.png" alt="Λογότυπο CyberHelmets"><figcaption></figcaption></figure>


**Φτιαγμένα για το πεδίο. Με επίκεντρο εσάς.**\
[**Η Cyber Helmets**](https://cyberhelmets.com/?ref=hacktricks) παρέχει εκπαίδευση στην κυβερνοασφάλεια από ειδικούς, με εξατομικευμένο περιεχόμενο και εργαστήρια βασισμένα σε πραγματικές υποδομές. Τα προγράμματά της προσαρμόζονται στις ανάγκες των οργανισμών και καλύπτουν τα πάντα, από την αξιολόγηση έως την υλοποίηση.<sup>[[9]](#references)</sup> Για πληροφορίες σχετικά με εξατομικευμένη εκπαίδευση, επικοινωνήστε [**εδώ**](https://cyberhelmets.com/tailor-made-training/?ref=hacktricks).

**Τι ξεχωρίζει την εκπαίδευσή τους:**
* Εξατομικευμένο περιεχόμενο και εργαστήρια
* Υποστηρίζεται από κορυφαία εργαλεία και πλατφόρμες
* Σχεδιάζεται και διδάσκεται από επαγγελματίες του κλάδου

---

### <span class="translation-source-anchor" id="last-tower-solutions"></span>[Λύσεις του Τελευταίου Πύργου](https://www.lasttowersolutions.com/)

<figure class="sponsor-logo"><img src="images/lasttower.png" alt="Λογότυπο Last Tower"><figcaption></figcaption></figure>

Η Last Tower Solutions εστιάζει στη συμβουλευτική κυβερνοασφάλειας για την **Εκπαίδευση** και τη **Χρηματοοικονομική Τεχνολογία**, συμπεριλαμβανομένων αξιολογήσεων cloud, εσωτερικών και εξωτερικών δοκιμών διείσδυσης, αξιολογήσεων ευπαθειών και υποστήριξης συμμόρφωσης.<sup>[[10]](#references)</sup>

Μείνετε ενημερωμένοι για τις τελευταίες εξελίξεις στην κυβερνοασφάλεια επισκεπτόμενοι το [**ιστολόγιό μας**](https://www.lasttowersolutions.com/blog).

---

### <span class="translation-source-anchor" id="beaki--food-that-fits-you"></span>[Beaki — Φαγητό που σας ταιριάζει](https://www.beaki.app/)

<figure class="sponsor-logo"><img src="images/beaki-logo.png" alt="Λογότυπο Beaki"><figcaption></figcaption></figure>

Το **Beaki** είναι ένας εξατομικευμένος σαρωτής τροφίμων, μετρητής θερμίδων και εργαλείο παρακολούθησης διατροφής. Σαρώστε γραμμωτούς κώδικες και ράφια σούπερ μάρκετ, φωτογραφίστε ή περιγράψτε γεύματα και μενού εστιατορίων και λάβετε επεξηγήσιμες βαθμολογίες προσαρμοσμένες στους στόχους, τη διατροφή, τις αλλεργίες και το προφίλ υγείας σας. Το Beaki παρακολουθεί επίσης θερμίδες και μακροθρεπτικά συστατικά και δημιουργεί εξατομικευμένα προγράμματα γευμάτων με λίστες αγορών.<sup>[[11]](#references)</sup>

[**Κατεβάστε δωρεάν το Beaki**](https://www.beaki.app/?utm_source=hacktricks&utm_medium=partner&utm_campaign=hacktricks) σε Android ή iPhone.

---

## <span class="translation-source-anchor" id="license--disclaimer"></span>Άδεια χρήσης και αποποίηση ευθύνης

Δείτε την καταχώριση «Αξίες και συχνές ερωτήσεις του HackTricks» στις παρακάτω Αναφορές.

## <span class="translation-source-anchor" id="github-stats"></span>Στατιστικά GitHub

![Στατιστικά GitHub του HackTricks](https://repobeats.axiom.co/api/embed/68f8746802bcf1c8462e889e6e9302d4384f164b.svg)

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [STM Cyber](https://www.stmcyber.com/)
- [2] [Intigriti](https://www.intigriti.com/)
- [3] [Πιστοποίηση ασφάλειας AI – Modern Security](https://www.modernsecurity.io/courses/ai-security-certification)
- [4] [SerpApi](https://serpapi.com/)
- [5] [Ακαδημία 8kSec](https://academy.8ksec.io/)
- [6] [Πρακτική ασφάλεια AI: επιθέσεις, άμυνες και εφαρμογές](https://academy.8ksec.io/course/practical-ai-security)
- [7] [Naxus](https://www.naxusai.com/)
- [8] [WebSec](https://websec.net/)
- [9] [Cyber Helmets](https://cyberhelmets.com/)
- [10] [Λύσεις για τον Τελευταίο Πύργο](https://www.lasttowersolutions.com/)
- [11] [Beaki](https://www.beaki.app/)
- [12] [Σύνδεσμος παραπομπής Intigriti HackTricks](https://go.intigriti.com/hacktricks)
- [13] [Modern Security](https://modernsecurity.io/)
- [14] [Βίντεο χορηγίας WebSec](https://www.youtube.com/watch?v=Zq2JycGDCPM)
- [15] [Μαθήματα Cyber Helmets](https://cyberhelmets.com/courses/?ref=hacktricks)
- [16] [Αξίες και συχνές ερωτήσεις του HackTricks](welcome/hacktricks-values-and-faq.md)

{{#include banners/hacktricks-training.md}}
