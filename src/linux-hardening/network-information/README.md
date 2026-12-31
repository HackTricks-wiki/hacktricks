# <span class="translation-source-anchor" id="network-information"></span>Πληροφορίες δικτύου

{{#include ../../banners/hacktricks-training.md}}

Οι τοπικές υπηρεσίες ακρόασης, οι υποδοχές Unix και το λογισμικό που επικοινωνεί με το δίκτυο ενδέχεται να αποκαλύπτουν διαδρομές που δεν είναι ορατές σε μια εξωτερική σάρωση. Ξεκινήστε από τις υπηρεσίες ακρόασης του κεντρικού υπολογιστή και τη διεργασία στην οποία ανήκει κάθε τελικό σημείο.

- Η ενότητα [Διαλογή καταγραφής κίνησης, τείχους προστασίας και εξερχόμενης κίνησης](traffic-capture-and-firewall-egress.md) καλύπτει την καταγραφή πακέτων, το φιλτράρισμα, τους διακομιστές μεσολάβησης και τις δοκιμές συνδεσιμότητας.
- Το [τείχος προστασίας Iptables και το IDS/IPS Suricata](iptables-and-suricata.md) καλύπτει παραδείγματα κανόνων, τη διατήρηση ρυθμίσεων, υπογραφές και επιθεώρηση σε λειτουργία inline.
- Η ενότητα [Διαλογή τοπικού δικτύου και υποδοχών](local-network-and-socket-triage.md) καλύπτει υπηρεσίες loopback, υποδοχές Unix και δίκτυα κοντέινερ.
- Η ενότητα [Έγχυση εντολών μέσω υποδοχών](socket-command-injection.md) καλύπτει εντολές που γίνονται δεκτές μέσω εκτεθειμένων τοπικών υποδοχών.
- Για footholds στη συσκευή Cisco SD-WAN Manager, ανατρέξτε στο [κλιμάκωση τοπικών προνομίων στο vManage](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md)· το ConfD CLI, το REST API και οι διαδρομές εισαγωγής που ανήκουν στον root διαφέρουν από τη γενική διερεύνηση υποδοχών.

Χαρτογραφήστε επίσης τις [υπηρεσίες που ενεργοποιούνται μέσω υποδοχής](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access): ένας ανενεργός δαίμονας μπορεί να παραμένει προσβάσιμος μέσω ενός ακροατή που διατηρεί το systemd.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [systemd.socket — Διαμόρφωση μονάδας υποδοχής](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
