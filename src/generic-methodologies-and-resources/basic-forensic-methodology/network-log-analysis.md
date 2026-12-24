# <span class="translation-source-anchor" id="network-log-analysis-zeek-and-rita"></span>Ανάλυση αρχείων καταγραφής δικτύου (Zeek και RITA)

{{#include ../../banners/hacktricks-training.md}}

> Το [Zeek](https://docs.zeek.org/en/master/about.html) είναι ένας παθητικός αναλυτής κίνησης δικτύου ανοιχτού κώδικα, που χρησιμοποιείται ως Σύστημα Παρακολούθησης Ασφάλειας Δικτύου (NSM) και για ευρύτερη ανάλυση της κίνησης, συμπεριλαμβανομένης της μέτρησης επιδόσεων και της αντιμετώπισης προβλημάτων.<sup>[[1]](#references)</sup>

Το Zeek δημιουργεί δομημένα αρχεία καταγραφής αντί για αρχεία PCAP, επομένως χρησιμοποιήστε εργαλεία ανάλυσης αρχείων καταγραφής, όπως το `zeek-cut`, για να τα εξετάσετε.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="connection-durations-counts-and-beacons"></span>Διάρκειες συνδέσεων, πλήθος και σήματα beacon

Τα παρακάτω παραδείγματα χρησιμοποιούν το `zeek-cut` για την επιλογή ονομασμένων πεδίων από αρχεία καταγραφής TSV και, στη συνέχεια, τυπικά εργαλεία Unix για την ταξινόμηση και καταμέτρηση των συνδέσεων· το RITA μπορεί επίσης να εισαγάγει αρχεία καταγραφής Zeek για ανάλυση συνδέσεων μεγάλης διάρκειας, σημάτων beacon και διοχέτευσης DNS.<sup>[[2]](#references)[[3]](#references)</sup>

```bash
#Get info about longest connections (add "grep udp" to see only udp traffic)
#The longest connection might be of malware (constant reverse shell?)
cat conn.log | zeek-cut id.orig_h id.orig_p id.resp_h id.resp_p proto service duration | sort -nrk 7 | head -n 10

10.55.100.100   49778   65.52.108.225   443     tcp     -       86222.365445
10.55.100.107   56099   111.221.29.113  443     tcp     -       86220.126151
10.55.100.110   60168   40.77.229.82    443     tcp     -       86160.119664


#Improve the metrics by summing up the total duration time for connections that have the same destination IP and Port.
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto duration | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2 FS $3 FS $4] += $5 } END{ for (key in arr) printf "%s%s%s\n", key, FS, arr[key] }' | sort -nrk 5 | head -n 10

10.55.100.100   65.52.108.225   443     tcp     86222.4
10.55.100.107   111.221.29.113  443     tcp     86220.1
10.55.100.110   40.77.229.82    443     tcp     86160.1

#Get the number of connections summed up per each line
cat conn.log | zeek-cut id.orig_h id.resp_h duration | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2] += $3; count[$1 FS $2] += 1 } END{ for (key in arr) printf "%s%s%s%s%s\n", key, FS, count[key], FS, arr[key] }' | sort -nrk 4 | head -n 10

10.55.100.100   65.52.108.225   1       86222.4
10.55.100.107   111.221.29.113  1       86220.1
10.55.100.110   40.77.229.82    134       86160.1

#Check if any IP is connecting to 1.1.1.1
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto service | grep '1.1.1.1' | sort | uniq -c

#Get number of connections per source IP, dest IP and dest Port
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2 FS $3 FS $4] += 1 } END{ for (key in arr) printf "%s%s%s\n", key, FS, arr[key] }' | sort -nrk 5 | head -n 10


# RITA
#Something similar can be done with the tool rita
rita show-long-connections -H --limit 10 zeek_logs

+---------------+----------------+--------------------------+----------------+
|   SOURCE IP   | DESTINATION IP | DSTPORT:PROTOCOL:SERVICE |    DURATION    |
+---------------+----------------+--------------------------+----------------+
| 10.55.100.100 | 65.52.108.225  | 443:tcp:-                | 23h57m2.3655s  |
| 10.55.100.107 | 111.221.29.113 | 443:tcp:-                | 23h57m0.1262s  |
| 10.55.100.110 | 40.77.229.82   | 443:tcp:-                | 23h56m0.1197s  |

#Get connections info from rita
rita show-beacons zeek_logs | head -n 10
Score,Source IP,Destination IP,Connections,Avg Bytes,Intvl Range,Size Range,Top Intvl,Top Size,Top Intvl Count,Top Size Count,Intvl Skew,Size Skew,Intvl Dispersion,Size Dispersion
1,192.168.88.2,165.227.88.15,108858,197,860,182,1,89,53341,108319,0,0,0,0
1,10.55.100.111,165.227.216.194,20054,92,29,52,1,52,7774,20053,0,0,0,0
0.838,10.55.200.10,205.251.194.64,210,69,29398,4,300,70,109,205,0,0,0,0
```

## <span class="translation-source-anchor" id="dns-queries-record-types-and-domains"></span>Ερωτήματα DNS, τύποι εγγραφών και τομείς

```bash
#Get info about each DNS request performed
cat dns.log | zeek-cut -c id.orig_h query qtype_name answers

#Get the number of times each domain was requested and get the top 10
cat dns.log | zeek-cut query | sort | uniq | rev | cut -d '.' -f 1-2 | rev | sort | uniq -c | sort -nr | head -n 10

#Get all the IPs
cat dns.log | zeek-cut id.orig_h query | grep 'example\.com' | cut -f 1 | sort | uniq -c

#Sort the most common DNS record request (should be A)
cat dns.log | zeek-cut qtype_name | sort | uniq -c | sort -nr

#See top DNS domain requested with rita
rita show-exploded-dns -H --limit 10 zeek_logs
```

Για την επιθεώρηση αρχείων καταγραφής πακέτων αντί για τα αρχεία καταγραφής που δημιουργούνται, ανατρέξτε στην ενότητα [Επιθεώρηση PCAP και εξαγωγή πληροφοριών](pcap-inspection/README.md#extract-information).

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Τι είναι το Zeek;](https://docs.zeek.org/en/master/about/what.html)
- [2] [Εκμάθηση αρχείων καταγραφής Zeek](https://docs.zeek.org/en/master/tutorial/logs.html)
- [3] [Αποθετήριο RITA](https://github.com/activecm/rita)

{{#include ../../banners/hacktricks-training.md}}
