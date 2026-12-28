# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>Τεχνητή νοημοσύνη στην κυβερνοασφάλεια

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Βασικοί αλγόριθμοι μηχανικής μάθησης

Το καλύτερο σημείο εκκίνησης για να μάθετε για την τεχνητή νοημοσύνη είναι να κατανοήσετε πώς λειτουργούν οι βασικοί αλγόριθμοι μηχανικής μάθησης. Αυτό θα σας βοηθήσει να κατανοήσετε πώς λειτουργεί η τεχνητή νοημοσύνη, πώς να τη χρησιμοποιείτε και πώς να της επιτίθεστε:


{{#ref}}
./AI-Supervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Unsupervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Reinforcement-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Deep-Learning.md
{{#endref}}

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Προετοιμασία και αξιολόγηση δεδομένων μοντέλων

Για διαχωρισμούς συνόλων δεδομένων, κλασικές μετρικές και επιθέσεις στην πλευρά των απαντήσεων κατά της βαθμολόγησης με βάση LLM, δείτε [την προετοιμασία και αξιολόγηση δεδομένων μοντέλων](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Αρχιτεκτονική LLM

Στην επόμενη σελίδα θα βρείτε τα βασικά στοιχεία κάθε στοιχείου για να δημιουργήσετε ένα βασικό LLM με χρήση transformers:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Εργαλεία και πλατφόρμες μοντέλων

Για την εκτέλεση, τη λεπτομερή προσαρμογή, την παροχή υπηρεσιών ή τη δοκιμή μοντέλων, χρησιμοποιήστε τον [οδηγό για εργαλεία και πλατφόρμες μοντέλων τεχνητής νοημοσύνης](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Ασφάλεια τεχνητής νοημοσύνης

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Όρια εμπιστοσύνης πυλών LLM

Για την ασφάλεια των πυλών, δείτε:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Μεθοδολογία ασφάλειας πρακτόρων τεχνητής νοημοσύνης

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Πλαίσια κινδύνου τεχνητής νοημοσύνης

Δύο χρήσιμα πλαίσια εκκίνησης για την αξιολόγηση του κινδύνου συστημάτων τεχνητής νοημοσύνης είναι το OWASP Machine Learning Security Top 10 και το Secure AI Framework (SAIF) της Google. Είναι συμπληρωματικά και όχι ένας εξαντλητικός κατάλογος πλαισίων κινδύνου τεχνητής νοημοσύνης.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Επιθέσεις με καθοδήγηση από τη μηχανιστική ερμηνευσιμότητα

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Όρια εμπιστοσύνης ενσωματωμένων προγραμμάτων περιήγησης

Για γέφυρες προγραμμάτων περιήγησης σε βοηθούς επιφάνειας εργασίας, πλαστογράφηση διευθύνσεων καρτελών και ανάγνωση τοπικών αρχείων από περιβάλλον εργασίας worker, δείτε τα [όρια εμπιστοσύνης ενσωματωμένων προγραμμάτων περιήγησης βοηθών τεχνητής νοημοσύνης](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Ασφάλεια προτροπών τεχνητής νοημοσύνης

Τα LLM έχουν οδηγήσει σε εκρηκτική αύξηση της χρήσης της τεχνητής νοημοσύνης τα τελευταία χρόνια, αλλά δεν είναι τέλεια και μπορούν να εξαπατηθούν με κακόβουλες προτροπές. Αυτό είναι ένα πολύ σημαντικό θέμα για να κατανοήσετε πώς να χρησιμοποιείτε την τεχνητή νοημοσύνη με ασφάλεια και πώς να της επιτίθεστε:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>Απομακρυσμένη εκτέλεση κώδικα (RCE) σε μοντέλα τεχνητής νοημοσύνης

Είναι πολύ συνηθισμένο οι προγραμματιστές και οι εταιρείες να εκτελούν μοντέλα που έχουν κατεβάσει από το Διαδίκτυο· ωστόσο, η απλή φόρτωση ενός μοντέλου μπορεί να αρκεί για την εκτέλεση αυθαίρετου κώδικα στο σύστημα. Αυτό είναι ένα πολύ σημαντικό θέμα για να κατανοήσετε πώς να χρησιμοποιείτε την τεχνητή νοημοσύνη με ασφάλεια και πώς να της επιτίθεστε:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Για κινδύνους φόρτωσης μοντέλων Keras `.keras`/HDF5, επίπεδα Lambda και ανάλυση gadget μετά τη διόρθωση, δείτε την [αποσειριοποίηση μοντέλων Keras και αναζήτηση gadget](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Παράκαμψη KYC με τη βοήθεια τεχνητής νοημοσύνης

Το παραγόμενο βίντεο μπορεί να συνδυαστεί με έγχυση εικονικής κάμερας και χειραγώγηση του API της κάμερας, ώστε να παρακαμφθούν ανεπαρκείς διαδικασίες KYC, επαλήθευσης ηλικίας και βιομετρικής ανίχνευσης ζωντανής παρουσίας:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Πρωτόκολλο πλαισίου μοντέλου AI

Το MCP (Model Context Protocol) είναι ένα ανοιχτό πρωτόκολλο για τη σύνδεση εφαρμογών AI με εργαλεία και πηγές δεδομένων. Επειδή οι διακομιστές MCP μπορούν να παρέχουν πρόσβαση σε δεδομένα και ενέργειες, οι αξιολογήσεις πρέπει να περιλαμβάνουν έλεγχο εξουσιοδότησης, συναίνεσης, επικύρωσης εισόδων εργαλείων και ορίων εμπιστοσύνης.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Για τη χρήση ενός προγράμματος-πελάτη MCP για την εξέταση υποκλαπείσας κίνησης ιστού, ανατρέξτε στο [Burp MCP: εξέταση κίνησης με υποβοήθηση LLM](../pentesting-web/burp-mcp.md)· η δοκιμή του ίδιου του διακομιστή MCP καλύπτεται στο κεφάλαιο για την ασφάλεια του MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Πρωτόκολλο AI Agent-to-Agent (A2A)

Το A2A επιτρέπει στους πράκτορες να ανακαλύπτουν ο ένας τον άλλον μέσω μιας κάρτας πράκτορα και να ανταλλάσσουν εργασίες μέσω HTTP. Δοκιμάστε τις κάρτες πρακτόρων, την εξουσιοδότηση εργασιών, τα webhook ειδοποιήσεων push και τις εκτεταμένες κάρτες:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Εκτεθειμένες υπηρεσίες AI με αυτοφιλοξενία

Αποτυπώστε τα χαρακτηριστικά και δοκιμάστε εκτεθειμένους μηχανισμούς εκτέλεσης μοντέλων, εργαλεία δημιουργίας πρακτόρων, διεπαφές χρήστη επιδείξεων ML, συμπλέγματα υπολογιστών και διανυσματικές βάσεις δεδομένων που λειτουργούν χωρίς έλεγχο ταυτότητας:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Ενίσχυση της ασφάλειας συμπερασματολογίας LLM σε αυτοδιαχειριζόμενη φιλοξενία

Για ελέγχους ανάπτυξης εντός εγκαταστάσεων, ανατρέξτε στην [ενίσχυση της ασφάλειας συμπερασματολογίας LLM σε αυτοδιαχειριζόμενη φιλοξενία](AI-Self-Hosted-LLM-Inference-Hardening.md): διαρροή προτροπών, κοντέινερ χωρίς δικαιώματα root, πρόσβαση σε συσκευές GPU και περιορισμός μέσω LSM.

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Fuzzing με υποβοήθηση AI και αυτοματοποιημένη ανακάλυψη ευπαθειών


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Έλεγχος πηγαίου κώδικα και επικύρωση ευπαθειών με τη βοήθεια AI

Για εξέταση πηγών/προορισμών, ροών εργασιών σημείων εισόδου σε κινητές συσκευές, ελέγχους μοτίβων πυρήνα και επικύρωση με τεκμηρίωση:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Αντίστροφη μηχανική με υποβοήθηση AI

[Μερική ανύψωση κώδικα, ανίχνευση αμετάβλητων MBA, αποκωδικοποίηση εξαρτώμενη από το περιβάλλον και επικύρωση αυτοματοποιημένων εργαλείων εξαγωγής](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Bots τεχνητής νοημοσύνης για black-box έλεγχο διείσδυσης ιστού

Οι πράκτορες που υποστηρίζονται από LLM μπορούν να αυτοματοποιήσουν μακρόχρονες ροές εργασιών δοκιμών διείσδυσης σε ιστοτόπους τύπου black-box, όταν υποστηρίζονται από παρατηρησιμότητα, ενορχήστρωση, διαχείριση αυθεντικοποιημένων συνεδριών και επικύρωση μέσω αντιπαραθετικών δοκιμών:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Οι 10 κορυφαίες απειλές ασφάλειας μηχανικής μάθησης του OWASP](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Ασφαλές πλαίσιο AI (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Εισαγωγή](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
