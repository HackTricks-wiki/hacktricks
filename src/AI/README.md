# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>ΤΝ στην Κυβερνοασφάλεια

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Κύριοι Αλγόριθμοι Μηχανικής Μάθησης

Το καλύτερο σημείο για να ξεκινήσετε να μαθαίνετε για την ΤΝ είναι να κατανοήσετε πώς λειτουργούν οι κύριοι αλγόριθμοι μηχανικής μάθησης. Αυτό θα σας βοηθήσει να κατανοήσετε πώς λειτουργεί η ΤΝ, πώς να τη χρησιμοποιείτε και πώς να της επιτίθεστε:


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

Για διαχωρισμούς συνόλων δεδομένων, κλασικές μετρικές και επιθέσεις στην πλευρά των απαντήσεων κατά της αξιολόγησης με βάση LLM, ανατρέξτε στην [προετοιμασία και αξιολόγηση δεδομένων μοντέλων](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Αρχιτεκτονική LLM

Στην ακόλουθη σελίδα θα βρείτε τα βασικά στοιχεία κάθε συστατικού για τη δημιουργία ενός βασικού LLM με χρήση transformers:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Εργαλεία και πλατφόρμες μοντέλων

Για την εκτέλεση, τη λεπτομερή προσαρμογή, την παροχή ή τη δοκιμή μοντέλων, χρησιμοποιήστε τον [οδηγό εργαλείων και πλατφορμών μοντέλων AI](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Ασφάλεια AI

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Όρια εμπιστοσύνης των LLM Gateway

Για την ασφάλεια των gateway, ανατρέξτε στο:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Μεθοδολογία ασφάλειας AI Agent

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Πλαίσια κινδύνων AI

Δύο χρήσιμα αρχικά πλαίσια για την αξιολόγηση των κινδύνων συστημάτων AI είναι το OWASP Machine Learning Security Top 10 και το Secure AI Framework (SAIF) της Google. Αποτελούν συμπληρωματικά πλαίσια και όχι έναν εξαντλητικό κατάλογο πλαισίων κινδύνων AI.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Επιθέσεις αντιπαραθετικής παραπλάνησης με καθοδήγηση από τη μηχανιστική ερμηνευσιμότητα

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Όρια εμπιστοσύνης ενσωματωμένου browser

Για γέφυρες browser desktop assistant, πλαστογράφηση διεύθυνσης καρτέλας και αναγνώσεις τοπικών αρχείων από context worker, ανατρέξτε στα [όρια εμπιστοσύνης ενσωματωμένου browser των AI assistant](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Ασφάλεια prompts AI

Τα LLM έχουν εκτοξεύσει τη χρήση της ΤΝ τα τελευταία χρόνια, αλλά δεν είναι τέλεια και μπορούν να εξαπατηθούν από αντιπαραθετικά prompts. Αυτό είναι ένα πολύ σημαντικό θέμα για να κατανοήσετε πώς να χρησιμοποιείτε την ΤΝ με ασφάλεια και πώς να της επιτίθεστε:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE μοντέλων AI

Είναι πολύ συνηθισμένο οι προγραμματιστές και οι εταιρείες να εκτελούν μοντέλα που έχουν ληφθεί από το Διαδίκτυο. Ωστόσο, η απλή φόρτωση ενός μοντέλου μπορεί να αρκεί για την εκτέλεση αυθαίρετου κώδικα στο σύστημα. Αυτό είναι ένα πολύ σημαντικό θέμα για να κατανοήσετε πώς να χρησιμοποιείτε την ΤΝ με ασφάλεια και πώς να της επιτίθεστε:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Για τους κινδύνους φόρτωσης μοντέλων Keras `.keras`/HDF5, τα επίπεδα Lambda και την ανάλυση gadget μετά τη διόρθωση, ανατρέξτε στην [αποσειριοποίηση μοντέλων Keras και αναζήτηση gadget](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Παράκαμψη KYC με τη βοήθεια AI

Τα βίντεο που δημιουργούνται μπορούν να συνδυαστούν με έγχυση εικονικής κάμερας και χειρισμό API κάμερας για την παράκαμψη ανεπαρκών διαδικασιών KYC, επαλήθευσης ηλικίας και βιομετρικού ελέγχου ζωντάνιας:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Πρωτόκολλο Model Context Protocol της AI

Το MCP (Model Context Protocol) είναι ένα ανοιχτό πρωτόκολλο για τη σύνδεση εφαρμογών AI με εργαλεία και πηγές δεδομένων. Επειδή οι διακομιστές MCP μπορούν να εκθέτουν δεδομένα και ενέργειες, οι αξιολογήσεις πρέπει να περιλαμβάνουν έλεγχο εξουσιοδότησης, συναίνεσης, επικύρωσης εισόδων εργαλείων και ορίων εμπιστοσύνης.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Για τη χρήση ενός client MCP για την εξέταση υποκλαπείσας κίνησης ιστού, ανατρέξτε στο [Burp MCP: εξέταση κίνησης με τη βοήθεια LLM](../pentesting-web/burp-mcp.md)· η δοκιμή του ίδιου του διακομιστή MCP καλύπτεται στο κεφάλαιο ασφάλειας MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Πρωτόκολλο AI Agent-to-Agent (A2A)

Το A2A επιτρέπει στους agents να ανακαλύπτουν ο ένας τον άλλον μέσω μιας agent card και να ανταλλάσσουν εργασίες μέσω HTTP. Δοκιμάστε τις agent cards, την εξουσιοδότηση εργασιών, τα webhook ειδοποιήσεων push και τις εκτεταμένες cards:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Εκτεθειμένες, αυτοφιλοξενούμενες υπηρεσίες AI

Αποτυπώστε τα χαρακτηριστικά και δοκιμάστε εκτεθειμένους model runners, εργαλεία δημιουργίας agent, UI για επιδείξεις ML, συστάδες υπολογιστικών πόρων και διανυσματικές βάσεις δεδομένων που λειτουργούν χωρίς έλεγχο ταυτότητας:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Fuzzing με τη βοήθεια AI και αυτοματοποιημένος εντοπισμός ευπαθειών


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Εξέταση πηγαίου κώδικα και επικύρωση ευπαθειών με τη βοήθεια AI

Για εξέταση source/sink, ροές εργασιών σημείων εισόδου για κινητές συσκευές, ελέγχους μοτίβων πυρήνα και επικύρωση που βασίζεται σε τεκμήρια:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Αντίστροφη μηχανική με τη βοήθεια AI

[Μερική ανύψωση, εντοπισμός αμετάβλητων MBA, αποκωδικοποίηση δεσμευμένη σε περιβάλλον και επικύρωση αυτοματοποιημένων εξαγωγέων](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Bots pentesting ιστού black-box με AI

Οι agents που βασίζονται σε LLM μπορούν να αυτοματοποιήσουν μακρόχρονες ροές εργασιών pentesting ιστού black-box, όταν υποστηρίζονται από παρατηρησιμότητα, ενορχήστρωση, διαχείριση πιστοποιημένων συνεδριών και αντιπαραθετική επικύρωση:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [OWASP Top 10 Ασφάλειας Μηχανικής Μάθησης](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Πλαίσιο Ασφαλούς AI (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Εισαγωγή](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
