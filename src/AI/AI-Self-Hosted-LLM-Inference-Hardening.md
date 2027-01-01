# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Ενίσχυση της ασφάλειας συμπερασματολογίας LLM σε αυτοδιαχειριζόμενη φιλοξενία

{{#include ../banners/hacktricks-training.md}}

Η εκτέλεση ενός τοπικού διακομιστή LLM για εμπιστευτικά δεδομένα δημιουργεί διαφορετική επιφάνεια επίθεσης από τα API που φιλοξενούνται στο cloud: τα τελικά σημεία συμπερασμού/εντοπισμού σφαλμάτων ενδέχεται να διαρρεύσουν προτροπές, η στοίβα εξυπηρέτησης συνήθως εκθέτει έναν αντίστροφο διακομιστή μεσολάβησης και οι κόμβοι συσκευών GPU παρέχουν πρόσβαση σε μεγάλες επιφάνειες `ioctl()`. Αν αξιολογείτε ή αναπτύσσετε μια υπηρεσία συμπερασμού εντός εγκαταστάσεων, εξετάστε τουλάχιστον τα ακόλουθα σημεία.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>Διαρροή προτροπών μέσω τελικών σημείων εντοπισμού σφαλμάτων και παρακολούθησης

Αντιμετωπίστε το API συμπερασμού ως **ευαίσθητη υπηρεσία για πολλούς χρήστες**. Οι διαδρομές αποσφαλμάτωσης ή παρακολούθησης μπορούν να εκθέσουν περιεχόμενα προτροπών, την κατάσταση των θέσεων, μεταδεδομένα μοντέλων ή πληροφορίες εσωτερικών ουρών.<sup>[[1]](#references)</sup>

Στην τρέχουσα έκδοση του `llama.cpp`, το `GET /slots` είναι ενεργοποιημένο από προεπιλογή, αλλά συνήθως επιστρέφει μετρήσεις επεξεργασίας και ρυθμίσεις δειγματοληψίας, όχι πλήρεις προτροπές.<sup>[[2]](#references)[[5]](#references)</sup> Η ρύθμιση του `LLAMA_SERVER_SLOTS_DEBUG` σε μη μηδενική τιμή εκθέτει ξανά τις προτροπές και το κείμενο που παράγεται στις απαντήσεις των θέσεων.<sup>[[6]](#references)</sup> Σε κοινόχρηστες εγκαταστάσεις, αφήστε τη μη ορισμένη ή ορίστε την σε μηδέν· η πρόσβαση στην απάντηση του `/slots` από μόνη της δεν αποδεικνύει ότι αποκαλύπτονται προτροπές.<sup>[[6]](#references)[[1]](#references)</sup>

Για αποτύπωση μέσω μαύρου κουτιού και δοκιμές εκτεθειμένων εκτελεστών μοντέλων και σχετικών υπηρεσιών τεχνητής νοημοσύνης, ανατρέξτε στο [Εκτεθειμένες υπηρεσίες τεχνητής νοημοσύνης αυτοφιλοξενίας](AI-Exposed-Self-Hosted-AI-Services.md).

- Τοποθετήστε έναν αντίστροφο διακομιστή μεσολάβησης μπροστά από τον διακομιστή συμπερασμού και **απορρίπτετε εξ ορισμού**.
- Να επιτρέπετε μόνο τους ακριβείς συνδυασμούς μεθόδου HTTP + διαδρομής που χρειάζεται το πρόγραμμα-πελάτης/το περιβάλλον χρήστη.
- Απενεργοποιήστε τα τελικά σημεία ενδοσκόπησης στο ίδιο το παρασκήνιο όποτε είναι δυνατό, για παράδειγμα `llama-server --no-slots`.<sup>[[2]](#references)</sup>
- Συνδέστε τον αντίστροφο διακομιστή μεσολάβησης στη διεύθυνση `127.0.0.1` και εκθέστε τον μέσω αυθεντικοποιημένης μεταφοράς, όπως η προώθηση τοπικής θύρας SSH, αντί να τον δημοσιεύσετε στο τοπικό δίκτυο.

Παράδειγμα λίστας επιτρεπόμενων με nginx:

```nginx
map "$request_method:$uri" $llm_whitelist {
    default 0;

    "GET:/health"              1;
    "GET:/v1/models"           1;
    "POST:/v1/completions"     1;
    "POST:/v1/chat/completions" 1;
}

server {
    listen 127.0.0.1:80;

    location / {
        if ($llm_whitelist = 0) { return 403; }
        proxy_pass http://unix:/run/llama-cpp/llama-cpp.sock:;
    }
}
```

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>Rootless κοντέινερ χωρίς δίκτυο και με υποδοχές UNIX

Αν ο δαίμονας συμπερασμού υποστηρίζει ακρόαση σε υποδοχή UNIX, προτιμήστε την αντί για TCP και εκτελέστε το κοντέινερ σε **απομονωμένο χώρο ονομάτων δικτύου χωρίς συνδεσιμότητα δικτύου**.<sup>[[9]](#references)</sup>

Το παράδειγμα CUDA απαιτεί μια δημιουργημένη προδιαγραφή NVIDIA CDI και δικαιώματα πρόσβασης στις συσκευές του κεντρικού συστήματος για τον αντιστοιχισμένο χρήστη του κοντέινερ. Επιλέξτε ρητά μία GPU αντί να εκχωρήσετε όλες τις GPU.<sup>[[7]](#references)</sup>

```bash
podman run --rm -d \
  --network none \
  --user 1000:1000 \
  --userns=keep-id \
  --umask=007 \
  --device nvidia.com/gpu=0 \
  --volume /var/lib/models:/models:ro \
  --volume /srv/llm/socks:/run/llama-cpp \
  ghcr.io/ggml-org/llama.cpp:server-cuda13 \
    --host /run/llama-cpp/llama-cpp.sock \
    --model /models/model.gguf \
    --parallel 4 \
    --no-slots
```

Benefits:
- Η επιλογή `--network none` αφαιρεί την έκθεση σε εισερχόμενη/εξερχόμενη κίνηση TCP/IP και αποφεύγει βοηθητικά προγράμματα λειτουργίας χρήστη που διαφορετικά θα χρειάζονταν τα rootless κοντέινερ.
- Μια υποδοχή UNIX σάς επιτρέπει να χρησιμοποιείτε δικαιώματα/ACL του POSIX στη διαδρομή της υποδοχής ως πρώτο επίπεδο ελέγχου πρόσβασης.
- Οι επιλογές `--userns=keep-id` και το rootless Podman περιορίζουν τον αντίκτυπο μιας παραβίασης κοντέινερ, επειδή ο root του κοντέινερ δεν είναι ο root του κεντρικού υπολογιστή.
- Οι προσαρτήσεις μοντέλων μόνο για ανάγνωση μειώνουν την πιθανότητα αλλοίωσης μοντέλου από το εσωτερικό του κοντέινερ.

Για μόνιμες αναπτύξεις, οι ίδιοι περιορισμοί μπορούν να εκφραστούν ως μονάδες Podman Quadlet. Αν η πρόσβαση στη GPU εκχωρείται μέσω του Container Device Interface, διατηρήστε τις προδιαγραφές συσκευών CDI όσο το δυνατόν πιο περιορισμένες, αντί να εκθέτετε κάθε κόμβο επιταχυντή.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>Ελαχιστοποίηση κόμβων συσκευών GPU

Για συμπερασμό με GPU, τα αρχεία `/dev/nvidia*` αποτελούν πολύτιμες τοπικές επιφάνειες επίθεσης, επειδή εκθέτουν εκτεταμένους χειριστές `ioctl()` του οδηγού και δυνητικά κοινόχρηστες διαδρομές διαχείρισης μνήμης GPU.<sup>[[1]](#references)</sup>

- Μην αφήνετε τα `/dev/nvidia*` εγγράψιμα από όλους.
- Χρησιμοποιήστε τα `NVreg_DeviceFileUID/GID/Mode` και ACL για αντιστοιχισμένους χρήστες για τα `/dev/nvidia[0-9]*` και `/dev/nvidiactl`, αλλά επιβάλετε ξεχωριστά τα δικαιώματα στα `/dev/nvidia-uvm` και `/dev/nvidia-uvm-tools`, επειδή η διαδικασία δημιουργίας τους μέσω του `nvidia-modprobe` δεν διαβάζει αυτές τις παραμέτρους της μονάδας.<sup>[[8]](#references)[[1]](#references)</sup>
- Αποκλείστε περιττές μονάδες, όπως οι `nvidia_drm`, `nvidia_modeset` και `nvidia_peermem`, σε διακομιστές συμπερασμού χωρίς οθόνη.
- Φορτώνετε κατά την εκκίνηση μόνο τις απαραίτητες μονάδες, αντί να αφήνετε το περιβάλλον εκτέλεσης να τις φορτώνει ευκαιριακά με `modprobe` κατά την εκκίνηση του συμπερασμού.

Παράδειγμα `/etc/modprobe.d/nvidia-devices.conf` για τους κύριους κόμβους συσκευών NVIDIA:<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Μην θεωρείτε ότι οι παραπάνω ρυθμίσεις της μονάδας ενίσχυσαν την ασφάλεια των κόμβων UVM. Επιβάλετε ξεχωριστά τη λειτουργία πρόσβασης και τα ACL για αντιστοιχισμένους χρήστες μέσω ενός κανόνα ή μιας υπηρεσίας δημιουργίας συσκευών και, στη συνέχεια, επαληθεύστε τα πραγματικά δικαιώματα πρόσβασης μετά από επαναφορτώσεις του οδηγού και επανεκκινήσεις.<sup>[[8]](#references)[[1]](#references)</sup>

Ένα σημαντικό σημείο ελέγχου είναι το **`/dev/nvidia-uvm`**. Ακόμη κι αν ο φόρτος εργασίας δεν χρησιμοποιεί ρητά τη `cudaMallocManaged()`, οι πρόσφατες εκδόσεις του περιβάλλοντος εκτέλεσης CUDA ενδέχεται να απαιτούν το `nvidia-uvm`. Επειδή αυτή η συσκευή είναι κοινόχρηστη και διαχειρίζεται την εικονική μνήμη της GPU, αντιμετωπίστε την ως πιθανό σημείο διαρροής δεδομένων μεταξύ μισθωτών. Αν το backend συμπερασμού το υποστηρίζει, ένα backend Vulkan μπορεί να αποτελεί ενδιαφέρον συμβιβασμό, καθώς ενδέχεται να αποφεύγει εντελώς την έκθεση του `nvidia-uvm` στο κοντέινερ.<sup>[[1]](#references)</sup>

Για τα όρια πρόσβασης στους χώρους ονομάτων και στις συσκευές, δείτε την ενότητα [Ασφάλεια κοντέινερ](../linux-hardening/containers-namespaces/container-security/).

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>Περιορισμός των εργαζομένων συμπερασμού με LSM

Τα AppArmor/SELinux/seccomp θα πρέπει να χρησιμοποιούνται ως πρόσθετα επίπεδα άμυνας γύρω από τη διεργασία συμπερασμού:<sup>[[1]](#references)</sup>

- Επιτρέψτε μόνο τις κοινόχρηστες βιβλιοθήκες, τις διαδρομές μοντέλων, τον κατάλογο υποδοχών και τους κόμβους συσκευών GPU που είναι πράγματι απαραίτητα.
- Απαγορεύστε ρητά δυνατότητες υψηλού κινδύνου, όπως τις `sys_admin`, `sys_module`, `sys_rawio` και `sys_ptrace`.
- Διατηρείτε τον κατάλογο του μοντέλου μόνο για ανάγνωση και περιορίστε τις εγγράψιμες διαδρομές μόνο στους καταλόγους υποδοχών και προσωρινής αποθήκευσης του περιβάλλοντος εκτέλεσης.
- Παρακολουθείτε τα αρχεία καταγραφής απορρίψεων, καθώς παρέχουν χρήσιμα δεδομένα τηλεμετρίας για τον εντοπισμό περιπτώσεων όπου ο διακομιστής μοντέλου ή ένα φορτίο εκμετάλλευσης προσπαθεί να ξεφύγει από την αναμενόμενη συμπεριφορά του.

Παράδειγμα κανόνων AppArmor για εργαζόμενο με υποστήριξη GPU:

```text
deny capability sys_admin,
deny capability sys_module,
deny capability sys_rawio,
deny capability sys_ptrace,

/usr/lib/x86_64-linux-gnu/** mr,
/dev/nvidiactl rw,
/dev/nvidia0 rw,
/var/lib/models/** r,
owner /srv/llm/** rw,
```

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Synacktiv - Σε βάθος ανάλυση της ανάπτυξης ενός επιτόπιου διακομιστή LLM με περιορισμένα προνόμια](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [README διακομιστή llama.cpp](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Quadlet του Podman: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [Προδιαγραφή Container Device Interface (CDI) του CNCF](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)
- [5] [llama.cpp — ενεργοποίηση παρακολούθησης υποδοχών από προεπιλογή με απόκριση μόνο με μετρικά στοιχεία](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp — σειριοποίηση υποδοχών και περιορισμός της λειτουργίας αποσφαλμάτωσης](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA Container Toolkit — υποστήριξη CDI](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe — αρχικοποίηση δικαιωμάτων κόμβων συσκευών και δημιουργία UVM](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Εκτέλεση Podman — χώροι ονομάτων δικτύου και πρόσβαση σε συσκευές](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
