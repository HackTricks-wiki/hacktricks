# <span class="translation-source-anchor" id="docker-forensics"></span>Εγκληματολογική ανάλυση Docker

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="container-modification"></span>Τροποποίηση κοντέινερ

Για συνεχή παρακολούθηση αντί για σύγκριση στιγμιότυπων, δείτε την [παρακολούθηση ακεραιότητας αρχείων για εγγράψιμα επίπεδα και προσαρτημένα σημεία σύνδεσης κοντέινερ](file-integrity-monitoring.md#containers).

Υπάρχουν υποψίες ότι κάποιο κοντέινερ Docker παραβιάστηκε:

```bash
docker ps
CONTAINER ID        IMAGE               COMMAND             CREATED             STATUS              PORTS               NAMES
cc03e43a052a        lamp-wordpress      "./run.sh"          2 minutes ago       Up 2 minutes        80/tcp              wordpress
```

Μπορείτε εύκολα να **εντοπίσετε τις αλλαγές που έγιναν στο σύστημα αρχείων αυτού του κοντέινερ από τη δημιουργία του** με:<sup>[[1]](#references)</sup>

```bash
docker diff wordpress
C /var
C /var/lib
C /var/lib/mysql
A /var/lib/mysql/ib_logfile0
A /var/lib/mysql/ib_logfile1
A /var/lib/mysql/ibdata1
A /var/lib/mysql/mysql
A /var/lib/mysql/mysql/time_zone_leap_second.MYI
A /var/lib/mysql/mysql/general_log.CSV
...
```

Στην προηγούμενη εντολή, το **C** σημαίνει **Αλλαγή** και το **A** σημαίνει **Προσθήκη**.<sup>[[1]](#references)</sup>\
Αν διαπιστώσετε ότι τροποποιήθηκε κάποιο ενδιαφέρον αρχείο, όπως το `/etc/shadow`, μπορείτε να το κατεβάσετε από το κοντέινερ για να ελέγξετε για κακόβουλη δραστηριότητα με:<sup>[[2]](#references)</sup>

```bash
docker cp wordpress:/etc/shadow shadow
```

Μπορείτε επίσης να **το συγκρίνετε με το αρχικό** , εκτελώντας ένα νέο κοντέινερ και εξάγοντας το αρχείο από αυτό:<sup>[[2]](#references)[[3]](#references)</sup>

```bash
docker run -d lamp-wordpress
docker cp b5d53e8b468e:/etc/shadow original_shadow #Get the file from the newly created container
diff original_shadow shadow
```

Αν διαπιστώσετε ότι **προστέθηκε κάποιο ύποπτο αρχείο** , μπορείτε να αποκτήσετε πρόσβαση στο κοντέινερ και να το ελέγξετε:<sup>[[4]](#references)</sup>

```bash
docker exec -it wordpress bash
```

## <span class="translation-source-anchor" id="images-modifications"></span>Τροποποιήσεις εικόνων

Όταν σας δίνεται μια εξαγόμενη εικόνα Docker (πιθανότατα σε μορφή `.tar`), μπορείτε να χρησιμοποιήσετε το [**container-diff**](https://github.com/GoogleContainerTools/container-diff/releases) για να **εξαγάγετε μια σύνοψη των τροποποιήσεων**:<sup>[[5]](#references)[[6]](#references)</sup>

```bash
docker save <image> > image.tar #Export the image to a .tar file
container-diff analyze -t sizelayer image.tar
container-diff analyze -t history image.tar
container-diff analyze -t metadata image.tar
```

Στη συνέχεια, μπορείτε να **αποσυμπιέσετε** την εικόνα και να **αποκτήσετε πρόσβαση στα blobs** για να αναζητήσετε ύποπτα αρχεία που ενδεχομένως εντοπίσατε στο ιστορικό αλλαγών:<sup>[[7]](#references)</sup>

```bash
tar -xf image.tar
```

### <span class="translation-source-anchor" id="basic-analysis"></span>Βασική ανάλυση

Μπορείτε να λάβετε **βασικές πληροφορίες** από την εικόνα εκτελώντας:<sup>[[8]](#references)</sup>

```bash
docker inspect <image>
```

Μπορείτε επίσης να λάβετε μια σύνοψη του **ιστορικού αλλαγών** με:<sup>[[9]](#references)</sup>

```bash
docker history --no-trunc <image>
```

Μπορείτε επίσης να δημιουργήσετε ένα **Dockerfile από μια εικόνα** με:<sup>[[10]](#references)</sup>

```bash
alias dfimage="docker run -v /var/run/docker.sock:/var/run/docker.sock --rm alpine/dfimage"
dfimage -sV=1.36 madhuakula/k8s-goat-hidden-in-layers
```

### <span class="translation-source-anchor" id="dive"></span>Καταδυθείτε

Για να εντοπίσετε αρχεία που προστέθηκαν ή τροποποιήθηκαν σε εικόνες Docker, μπορείτε επίσης να χρησιμοποιήσετε το βοηθητικό πρόγραμμα [**dive**](https://github.com/wagoodman/dive) (κατεβάστε το από τις [**εκδόσεις**](https://github.com/wagoodman/dive/releases/tag/v0.10.0)):<sup>[[11]](#references)[[12]](#references)</sup>

Φορτώστε το αποθηκευμένο αρχείο στο Docker προτού ανοίξετε την ετικέτα της εικόνας του με το dive:<sup>[[11]](#references)[[13]](#references)</sup>

```bash
#First you need to load the image in your docker repo
sudo docker load < image.tar
Loaded image: flask:latest

#And then open it with dive:
sudo dive flask:latest
```

Έτσι μπορείτε να **περιηγηθείτε στα διάφορα blobs των εικόνων Docker** και να ελέγξετε ποια αρχεία τροποποιήθηκαν, προστέθηκαν ή αφαιρέθηκαν. Χρησιμοποιήστε το **tab** για να μεταβείτε στην άλλη προβολή και το **space** για να συμπτύξετε ή να αναπτύξετε φακέλους.<sup>[[11]](#references)</sup>

Με το dive δεν θα μπορείτε να αποκτήσετε πρόσβαση στο περιεχόμενο των διαφορετικών σταδίων της εικόνας. Για να το κάνετε αυτό, θα χρειαστεί να **αποσυμπιέσετε κάθε επίπεδο και να αποκτήσετε πρόσβαση σε αυτό**.\
Μπορείτε να αποσυμπιέσετε όλα τα επίπεδα μιας εικόνας από τον κατάλογο όπου αποσυμπιέστηκε η εικόνα, εκτελώντας:

```bash
tar -xf image.tar
for d in `find * -maxdepth 0 -type d`; do cd $d; tar -xf ./layer.tar; cd ..; done
```

## <span class="translation-source-anchor" id="credentials-from-memory"></span>Διαπιστευτήρια από τη μνήμη

Στο Linux, ο πρόγονος χώρος ονομάτων PID του κεντρικού υπολογιστή μπορεί να βλέπει διεργασίες στον θυγατρικό χώρο ονομάτων PID ενός κοντέινερ, επομένως μια λίστα διεργασιών του κεντρικού υπολογιστή, όπως η `ps -ef`, μπορεί να τις εμφανίσει.<sup>[[14]](#references)</sup>

Όταν το επιτρέπουν τα διαπιστευτήρια του κεντρικού υπολογιστή, οι δυνατότητες και η πολιτική LSM/ptrace, ένας ερευνητής του κεντρικού υπολογιστή με τα κατάλληλα δικαιώματα μπορεί να **αποτυπώσει τη μνήμη διεργασιών** και να αναζητήσει **διαπιστευτήρια** , όπως [**στο ακόλουθο παράδειγμα**](../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#process-memory).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Docker container diff](https://docs.docker.com/reference/cli/docker/container/diff/)
- [2] [Docker container cp](https://docs.docker.com/reference/cli/docker/container/cp/)
- [3] [Docker container run](https://docs.docker.com/reference/cli/docker/container/run)
- [4] [Docker container exec](https://docs.docker.com/reference/cli/docker/container/exec)
- [5] [GoogleContainerTools/container-diff](https://github.com/GoogleContainerTools/container-diff)
- [6] [ορισμοί αναλυτών container-diff](https://github.com/GoogleContainerTools/container-diff/blob/master/differs/differs.go)
- [7] [Docker image save](https://docs.docker.com/reference/cli/docker/image/save/)
- [8] [Docker image inspect](https://docs.docker.com/reference/cli/docker/image/inspect/)
- [9] [Docker image history](https://docs.docker.com/reference/cli/docker/image/history/)
- [10] [alpine-docker/dfimage](https://github.com/alpine-docker/dfimage)
- [11] [README του Dive v0.10.0](https://github.com/wagoodman/dive/blob/v0.10.0/README.md)
- [12] [έκδοση του Dive v0.10.0](https://github.com/wagoodman/dive/releases/tag/v0.10.0)
- [13] [Docker image load](https://docs.docker.com/reference/cli/docker/image/load/)
- [14] [pid_namespaces(7)](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)
- [15] [ptrace(2)](https://man7.org/linux/man-pages/man2/ptrace.2.html)

{{#include ../../banners/hacktricks-training.md}}
