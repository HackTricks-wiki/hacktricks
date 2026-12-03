# <span class="translation-source-anchor" id="wide-source-code-search"></span>Ευρεία αναζήτηση πηγαίου κώδικα

{{#include ../../banners/hacktricks-training.md}}

Στόχος αυτής της σελίδας είναι να καταγράψει **πλατφόρμες που σας επιτρέπουν να αναζητάτε κώδικα** (κυριολεκτικά, με regex, με επίγνωση συμβόλων ή με περιορισμό σε διαδρομές) σε **χιλιάδες/εκατομμύρια αποθετήρια**.

Αυτό είναι χρήσιμο για:

- **Αναζήτηση πληροφοριών που έχουν διαρρεύσει**
- **Αναζήτηση ευάλωτων μοτίβων**
- **Χαρτογράφηση τεχνολογιών, εσωτερικών κεντρικών υπολογιστών, CI/CD και υποδομών ως κώδικα**
- **Μετάβαση από το όνομα μιας εταιρείας/οργανισμού στα αποθετήρια, τα branches και τα αρχεία με τα πιο χρήσιμα ευρήματα**

- [**Sourcebot**](https://www.sourcebot.dev/): Αναζήτηση κώδικα ανοιχτού κώδικα ή με αυτοφιλοξενία, με regex, σύμβολα και φίλτρα σε αποθετήρια. Διαμορφώστε επιπλέον branches/tags και αναζητήστε τα με `rev:` όταν χρειάζεται κάλυψη branches.<sup>[[5]](#references)[[6]](#references)[[7]](#references)</sup>
- [**Sourcegraph**](https://sourcegraph.com/search): Αναζήτηση κώδικα με regex, λογικούς τελεστές, σύμβολα, αποθετήρια/αρχεία/γλώσσες, branches/commits, διαφορές και ερωτήματα μηνυμάτων commit.<sup>[[8]](#references)[[10]](#references)</sup> Η δομική αναζήτηση είναι προαιρετική, καθώς η τρέχουσα τεκμηρίωση αναφέρει ότι είναι απενεργοποιημένη από προεπιλογή και περιορισμένη ως προς τις επιδόσεις.<sup>[[9]](#references)</sup>
- [**GitHub Code Search**](https://github.com/search): Υποστηρίζει regex, λογική Boolean και προσδιοριστές όπως `repo:`, `org:`, `user:`, `path:`, `language:`, `symbol:`, `content:` και `is:`.<sup>[[1]](#references)</sup>
- [**GitLab Exact Code Search**](https://docs.gitlab.com/user/search/exact_code_search/): Αναζήτηση κώδικα με την υποστήριξη του Zoekt, σε λειτουργίες ακριβούς αναζήτησης και regex, με φίλτρα όπως `file:`, `lang:`, `repo:` και `sym:`.<sup>[[2]](#references)</sup>
  - Το [**GitLab Advanced Search**](https://docs.gitlab.com/user/search/advanced_search/) αποτελεί ευρύτερη εναλλακτική, καθώς μπορεί να αναζητήσει σε κώδικα, σχόλια, commits, αιτήματα συγχώνευσης και wiki.<sup>[[11]](#references)</sup>
- [**SearchCode**](https://searchcode.com/): Υπηρεσία ευφυούς ανάλυσης κώδικα με αναζήτηση κώδικα μέσω Boolean, regex και δομικών ερωτημάτων, καθώς και ανάκτηση αρχείων και συμβόλων.<sup>[[12]](#references)</sup>
- [**Grep**](https://grep.app/): Δημόσια αναζήτηση κώδικα σε ένα εκατομμύριο αποθετήρια GitHub, με αναζήτηση περιεχομένου, αρχείων και διαδρομών.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="useful-search-capabilities"></span>Χρήσιμες δυνατότητες αναζήτησης

Κατά τον έλεγχο ενός οργανισμού στο πλαίσιο bug bounty ή red team, οι πιο χρήσιμες δυνατότητες είναι συνήθως:

- Υποστήριξη **regex** για αναζήτηση μορφών token, σχημάτων URL, ονομάτων επικίνδυνων συναρτήσεων ή τμημάτων πολλών γραμμών.
- **Φίλτρα διαδρομών** για άμεση μετάβαση σε αρχεία υψηλής αξίας, όπως τα `.github/workflows/`, `terraform/`, `helm/`, `.env`, `values.yaml`, `secrets.*`, `credentials.*`, `Dockerfile`, `Jenkinsfile` ή `nginx.conf`.
- **Φίλτρα γλώσσας** για τον διαχωρισμό του κώδικα εφαρμογών από την υποδομή ως κώδικα και τις διοχετεύσεις.
- **Αναζήτηση με επίγνωση συμβόλων** για καταγραφή handlers, middleware ελέγχου ταυτότητας, καταναλωτών webhook, επικίνδυνων βοηθητικών συναρτήσεων ή συγκεκριμένων κλάσεων/μεθόδων.
- **Λογικοί τελεστές** για περιορισμό του θορύβου: `NOT path:test`, `NOT is:generated`, `NOT is:vendored`, `foo OR bar`.
- **Αναζήτηση αναθεωρήσεων/diff** , όταν είναι διαθέσιμη, ώστε να μπορείτε να ανακτήσετε **διαγραμμένες συμβολοσειρές**, να παρακολουθείτε **αλλαγές σχετικές με την ασφάλεια** ή να εξετάζετε **κλάδους/ετικέτες που δεν είναι προεπιλεγμένοι** χωρίς να κλωνοποιήσετε πρώτα τα πάντα.

## <span class="translation-source-anchor" id="practical-methodology"></span>Πρακτική μεθοδολογία

1. **Ξεκινήστε από τις πλατφόρμες με ευρετήριο** για να εντοπίσετε γρήγορα αποθετήρια, κατόχους, διαδρομές και οικογένειες κώδικα.
2. **Στρέψτε την αναζήτηση σε τοποθεσίες με υψηλή πιθανότητα χρήσιμων ευρημάτων** αντί να αναζητάτε μόνο γενικές συμβολοσειρές όπως `password`/`secret`.
3. **Αναζητήστε επιφάνειες επίθεσης και όχι μόνο διαπιστευτήρια**:
   - Ροές εργασιών CI/CD, επαναχρησιμοποιήσιμες ροές εργασιών, σύνθετες ενέργειες και σενάρια ανάπτυξης
   - Αρχεία εκκίνησης Dev Containers / Codespaces και προσαρμοσμένες δυνατότητες
   - Μανιφέστα Terraform/Helm/Kubernetes
   - Ενσωματώσεις SSO/OIDC/SAML
   - Εσωτερικά URL, διακομιστές staging, πίνακες διαχείρισης, μεσολαβητές μηνυμάτων και τελικά σημεία callback
   - Επικίνδυνες διαδρομές κώδικα (`exec`, απόδοση προτύπων, μηχανισμοί ανάκτησης SSRF, αποσειριοποιητές, εξαγωγή ZIP, φορτωτές YAML κ.λπ.)
4. **Κλωνοποιήστε και αναζητήστε τοπικά** όταν χρειάζεστε μη προεπιλεγμένους κλάδους, πλήρες ιστορικό, καλύτερη υποστήριξη regex ή μαζική αυτοματοποίηση.
5. **Προχωρήστε σε εξειδικευμένους σαρωτές** όταν ο στόχος είναι η διαλογή ή η επαλήθευση μυστικών (για παράδειγμα, δείτε την ειδική σελίδα παρακάτω).

### <span class="translation-source-anchor" id="high-signal-query-ideas"></span>Ιδέες για ερωτήματα με υψηλή πιθανότητα χρήσιμων ευρημάτων

Αυτά είναι σκόπιμα ευρεία, ώστε να μπορείτε να τα προσαρμόσετε στη σύνταξη των GitHub, GitLab, Sourcegraph ή Sourcebot:

```text
org:target path:.github/workflows ("pull_request_target" OR "workflow_run" OR "ACTIONS_STEP_DEBUG")
org:target (path:terraform OR path:helm OR language:HCL OR language:YAML) ("role_arn" OR "assume_role" OR "client_secret" OR "access_key")
org:target ("BEGIN PRIVATE KEY" OR "ghp_" OR "github_pat_" OR "AIza" OR "xoxb-")
org:target (path:.env OR path:values.yaml OR path:application-prod OR path:credentials)
org:target path:.github/workflows ("pull_request_target" OR "workflow_run" OR "workflow_call" OR "secrets: inherit" OR "id-token: write" OR "self-hosted")
org:target path:.github/workflows ("uses:" AND NOT /@[0-9a-f]{40}/)
org:target (path:.devcontainer OR path:devcontainer.json) ("remoteEnv" OR "containerEnv" OR "initializeCommand" OR "postCreateCommand" OR "mounts")
org:target ("devcontainer-feature.json" OR "install.sh") ("curl " OR "wget " OR "docker.sock" OR "sudo ")
org:target ("internal" OR "corp" OR "staging") ("https://" OR "ssh://") NOT path:test
```

### <span class="translation-source-anchor" id="newer-high-signal-files-worth-prioritizing"></span>Νεότερα αρχεία με υψηλή πιθανότητα χρήσιμων ευρημάτων, στα οποία αξίζει να δοθεί προτεραιότητα

- **`.github/workflows/*.yml`**: Ελέγξτε τα προνομιούχα εναύσματα `pull_request_target` και `workflow_run`, καθώς και τις γραμμές `uses:` τρίτων που είναι καρφιτσωμένες μόνο σε ετικέτες/κλάδους αντί για πλήρη SHA commit.<sup>[[3]](#references)</sup> Αναζητήστε επίσης το `workflow_call`, τα `secrets: inherit`, `id-token: write` και `runs-on: self-hosted`.
- **`.devcontainer/devcontainer.json`**, **`.devcontainer/<variant>/devcontainer.json`** και **`.devcontainer.json`**: Αναζητήστε τα `remoteEnv`, `containerEnv`, `initializeCommand`, `postCreateCommand`, `mounts`, καθώς και τα Dockerfile/σενάρια που αναφέρονται, για να εντοπίσετε τιμές περιβάλλοντος, εντολές εκκίνησης, προσαρτήσεις και σχετικά αρχεία.<sup>[[4]](#references)</sup>
- **Δυνατότητες Dev Container** (`devcontainer-feature.json`, `install.sh`): Εξετάστε και τα δύο αρχεία, επειδή η ελάχιστη δομή μιας δυνατότητας περιλαμβάνει μεταδεδομένα και ένα script εισόδου `install.sh`.<sup>[[14]](#references)</sup>
- **Άλλα αρχεία CI/επιπέδου ελέγχου**: `.gitlab-ci.yml`, `azure-pipelines.yml`, `cloudbuild.yaml`, `Jenkinsfile`, `buildkite*`, `atlantis.yaml`, `terragrunt.hcl`, `helmfile.yaml`, `skaffold.yaml`, `argocd*`.

### <span class="translation-source-anchor" id="mass-local-search-when-indexed-search-is-not-enough"></span>Μαζική τοπική αναζήτηση όταν η αναζήτηση με ευρετήριο δεν αρκεί

```bash
gh repo list TARGET_ORG --limit 1000 --json nameWithOwner,sshUrl \
| jq -r '.[].sshUrl' \
| while read -r repo; do
    dst="repos/$(basename "$repo" .git)"
    git clone --depth 1 "$repo" "$dst" 2>/dev/null || true
  done

rg -n --pcre2 \
  -g '!{.git,node_modules,vendor,dist,build,coverage}' \
  '(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,255}|github_pat_[A-Za-z0-9_]{20,255}|AIza[0-9A-Za-z\-_]{35}|BEGIN (RSA|OPENSSH|EC) PRIVATE KEY)' \
  repos/
```

Χρησιμοποιήστε τοπική αναζήτηση όταν χρειάζεται να:

- Αναζήτηση σε **μη προεπιλεγμένους κλάδους** ή **ετικέτες**
- Αναζήτηση στο **ιστορικό του Git**
- Εκτέλεση ερωτημάτων **PCRE2/πολλαπλών γραμμών** πιο εντατικά
- Μαζική διαλογή πολλών αποθετηρίων χωρίς όρια διεπαφής χρήστη

### <span class="translation-source-anchor" id="search-history-branches-and-diffs-explicitly"></span>Ρητή αναζήτηση στο ιστορικό, στους κλάδους και στις διαφορές

```bash
REPO_DIR=repos/some-repo
git -C "$REPO_DIR" fetch --all --tags --prune

git -C "$REPO_DIR" for-each-ref --format='%(refname:short)' refs/remotes/origin refs/tags \
| while read -r ref; do
    git -C "$REPO_DIR" grep -nI -E 'pull_request_target|workflow_call|id-token: write|secrets: inherit|remoteEnv|containerEnv' "$ref" || true
  done

git -C "$REPO_DIR" log --all -p -G 'gh[pousr]_|github_pat_|BEGIN [A-Z ]+PRIVATE KEY|internal.*https?://' -- .
```

Αυτό είναι ιδιαίτερα χρήσιμο όταν η ενδιαφέρουσα συμβολοσειρά υπήρχε μόνο σε έναν **κλάδο έκδοσης**, μια **ετικέτα** ή μια **διαγραμμένη υποβολή**. Αν η εγκατάσταση Sourcegraph που χρησιμοποιείτε το υποστηρίζει, οι αναζητήσεις `type:diff` και `type:commit` αποτελούν εξαιρετικό τρόπο διερεύνησης του ίδιου προβλήματος χωρίς κλωνοποίηση.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="common-blind-spots"></span>Συνηθισμένα τυφλά σημεία

- Η **ευρετηρίαση μόνο του προεπιλεγμένου κλάδου** είναι συνηθισμένη. Μην υποθέτετε ότι η αναζήτηση κώδικα καλύπτει όλους τους κλάδους, τις ετικέτες ή το ιστορικό.
- Τα **μεγάλα αρχεία, ο ενσωματωμένος κώδικας τρίτων, ο κώδικας που παράγεται αυτόματα ή τα αρχεία** ενδέχεται να παραλείπονται ή να δημιουργούν θόρυβο.
- Τα **σχόλια, τα ζητήματα, τα PR, τα gists και τα wiki** βρίσκονται συχνά εκτός του πεδίου της γενικής αναζήτησης κώδικα και ενδέχεται να απαιτούν εργαλεία ειδικά για κάθε πλατφόρμα.
- Οι **ρυθμίσεις των Codespaces / devcontainer μπορεί να διαφέρουν ανά κλάδο**. Μπορεί να βρίσκονται σε πολλές διαδρομές `.devcontainer/<variant>/devcontainer.json`, επομένως ένας καθαρός προεπιλεγμένος κλάδος δεν σημαίνει ότι το περιβάλλον ανάπτυξης είναι καθαρό παντού.<sup>[[4]](#references)</sup>
- Οι **επαναχρησιμοποιήσιμες ροές εργασιών/ενέργειες και οι δυνατότητες devcontainer μπορεί να βρίσκονται έξω από το προφανές αρχείο**. Αναζητήστε τα `.github/actions/`, `action.yml`, `action.yaml`, `devcontainer-feature.json` και `install.sh`, όχι μόνο το αρχείο ροής εργασιών στο ανώτατο επίπεδο.
- Η **σύνταξη αναζήτησης διαφέρει ανά πλατφόρμα**. Μια αναζήτηση τύπου dork που λειτουργεί στην Αναζήτηση Κώδικα του GitHub μπορεί να χρειάζεται μικρές αλλαγές για το GitLab, το Sourcegraph ή το Sourcebot.

### <span class="translation-source-anchor" id="platform-specific-gotchas"></span>Ιδιαιτερότητες ανά πλατφόρμα

- Η **Αναζήτηση Κώδικα του GitHub** είναι χρήσιμη για γρήγορη διερεύνηση, αλλά αναζητά μόνο στον **προεπιλεγμένο κλάδο** . Αν χρειάζεστε κλάδους λειτουργιών, διαγραμμένα μυστικά ή ιστορικό κώδικα, κλωνοποιήστε το αποθετήριο και αναζητήστε το τοπικά.<sup>[[15]](#references)</sup>
- Η **Ακριβής Αναζήτηση Κώδικα του GitLab** έχει τον περιορισμό του **προεπιλεγμένου κλάδου** και ευρετηριάζει μόνο αρχεία μικρότερα από 1 MB με λιγότερα από 20.000 τρίγραμμα.<sup>[[2]](#references)</sup> Η **Σύνθετη Αναζήτηση** εξακολουθεί να καλύπτει σχόλια, υποβολές και wiki.<sup>[[11]](#references)</sup>
- Το **Sourcebot** ευρετηριάζει από προεπιλογή τον **προεπιλεγμένο κλάδο** , αλλά μπορεί να ρυθμιστεί ώστε να ευρετηριάζει επιπλέον κλάδους/ετικέτες και στη συνέχεια να γίνεται αναζήτηση με φίλτρα `rev:`, όταν ελέγχετε το ευρετήριο.<sup>[[7]](#references)</sup>
- Το **Sourcegraph** υποστηρίζει ερωτήματα regex, συμβόλων, διαφορών και υποβολών· χρησιμοποιήστε τη δομική αναζήτηση μόνο όπου είναι ενεργοποιημένη και λάβετε υπόψη τους τεκμηριωμένους περιορισμούς απόδοσής της.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

> [!WARNING]
> Όταν ψάχνετε για διαρροές σε ένα αποθετήριο και εκτελείτε κάτι όπως το `git log -p`, μην ξεχνάτε ότι μπορεί να υπάρχουν **άλλοι κλάδοι με άλλες υποβολές** που περιέχουν μυστικά!

Για εξειδικευμένη αναζήτηση μυστικών, αναζητήσεις dork σε όλο τον οργανισμό στο GitHub και εργαλεία όπως τα TruffleHog/Gitleaks, δείτε τη [σελίδα του GitHub για μυστικά που διέρρευσαν](github-leaked-secrets.md).

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Σύνταξη Αναζήτησης Κώδικα GitHub](https://docs.github.com/en/search-github/github-code-search/understanding-github-code-search-syntax)
- [2] [Ακριβής Αναζήτηση Κώδικα GitLab](https://docs.gitlab.com/user/search/exact_code_search/)
- [3] [Οδηγός ασφαλούς χρήσης του GitHub Actions](https://docs.github.com/en/actions/reference/security/secure-use)
- [4] [Αναφορά μεταδεδομένων Dev Container](https://containers.dev/implementors/json_reference/)
- [5] [Sourcebot](https://www.sourcebot.dev/)
- [6] [API αναζήτησης Sourcebot](https://docs.sourcebot.dev/api-reference/search-%26-navigation/search-code)
- [7] [Ευρετηρίαση πολλαπλών κλάδων Sourcebot](https://docs.sourcebot.dev/docs/features/search/multi-branch-indexing)
- [8] [Αναζήτηση κώδικα Sourcegraph](https://sourcegraph.com/docs/code-search)
- [9] [Δομική αναζήτηση Sourcegraph](https://sourcegraph.com/docs/code-search/types/structural)
- [10] [Σύνταξη ερωτημάτων αναζήτησης Sourcegraph](https://sourcegraph.com/docs/code-search/queries)
- [11] [Σύνθετη αναζήτηση GitLab](https://docs.gitlab.com/user/search/advanced_search/)
- [12] [SearchCode](https://searchcode.com/)
- [13] [Grep.app](https://grep.app/)
- [14] [Σύνταξη λειτουργίας Dev Container](https://containers.dev/guide/author-a-feature)
- [15] [Εργαλεία διερεύνησης περιστατικών ασφαλείας](https://docs.github.com/en/enterprise-cloud%40latest/code-security/reference/security-incident-response/investigation-tools)

{{#include ../../banners/hacktricks-training.md}}
