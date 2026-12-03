# <span class="translation-source-anchor" id="hashes-macs--kdfs"></span>Hashfunktionen, MACs & KDFs

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="common-ctf-patterns"></span>Häufige CTF-Muster

- „Signatur“ ist eigentlich `hash(secret || message)` → Length-Extension-Angriff.
- Ungesalzene Passwort-Hashes → schnelleres wiederholtes Knacken und vorberechnete Nachschlageangriffe.
- Hash mit MAC verwechseln (Hash != Authentifizierung).

## <span class="translation-source-anchor" id="chosen-input-md5-hash-searches"></span>Suche nach MD5-Hashes mit gewählter Eingabe

Diese Python-Beispiele suchen nach zwei unterschiedlichen Ausgabemustern: einem gewählten MD5-Suffix und einem MD5-Wert, der mit `0e` beginnt und nur von Ziffern gefolgt wird. Das zweite Muster ist relevant, wenn eine Anwendung numerische Zeichenfolgen nicht strikt vergleicht; Hinweise zum PHP-spezifischen Verhalten und zu Versionsbesonderheiten finden Sie unter [Lockere Vergleiche in PHP](../../network-services-pentesting/pentesting-web/php-tricks-esp/README.md#loose-comparisons-and-type-juggling).

### <span class="translation-source-anchor" id="md5-hash-suffix-brute-force"></span>Brute-Force-Suche nach einem MD5-Hash-Suffix

```python
import hashlib

target = '2f2e2e' #/..
candidate = 0
while True:
    plaintext = str(candidate)
    hash = hashlib.md5(plaintext.encode('ascii')).hexdigest()
    if hash[-1*(len(target)):] == target: #End in target
        print('plaintext:"' + plaintext + '", md5:' + hash)
        break
    candidate = candidate + 1
```

### <span class="translation-source-anchor" id="md5-0e-hash-generation-for-loose-comparisons"></span>MD5-0e-Hash für lockere Vergleiche erzeugen

```python
#From isHaacK
import hashlib
from multiprocessing import Process, Queue, cpu_count


def loose_comparison(queue, num):
	target = '0e'
	plaintext = f"a_prefix{str(num)}a_suffix"
	hash = hashlib.md5(plaintext.encode('ascii')).hexdigest()

	if hash[:len(target)] == target and not any(x in "abcdef" for x in hash[2:]):
		print('plaintext: ' + plaintext + ', md5: ' + hash)
		queue.put("done") # triggers program exit

def worker(queue, thread_i, threads):
	for num in range(thread_i, 100**50, threads):
		loose_comparison(queue, num)

def main():
	procs = []
	queue = Queue()
	threads = cpu_count() # 2

	for thread_i in range(threads):
		proc = Process(target=worker, args=(queue, thread_i, threads ))
		proc.daemon = True # kill all subprocess when main process exits.
		procs.append(proc)
		proc.start()

	while queue.empty(): # exits when a subprocess is done
		pass
	return 0

main()
```

## <span class="translation-source-anchor" id="hash-length-extension-attack"></span>Hash-Length-Extension-Angriff

### <span class="translation-source-anchor" id="technique"></span>Technik

Ein Length-Extension-Angriff kann möglich sein, wenn ein Server eine „Signatur“ wie folgt berechnet:

`sig = HASH(secret || message)`

und einen Merkle-Damgård-Hash wie MD5, SHA-1 oder SHA-256 verwendet.

Wenn Sie Folgendes kennen:

- `message`
- `sig`
- Hashfunktion
- (oder `len(secret)` durch Brute-Force ermitteln können)

Dann können Sie eine gültige Signatur berechnen für:

`message || padding || appended_data`

ohne das Geheimnis zu kennen.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="important-limitation-hmac-is-not-affected"></span>Wichtige Einschränkung: HMAC ist nicht betroffen

Length-Extension-Angriffe betreffen anfällige Präfix-Konstruktionen wie `HASH(secret || message)`. Sie legen die HMAC-Konstruktion (zum Beispiel HMAC-SHA256) nicht offen, bei der ein Schlüssel mit getrennten inneren und äußeren Hash-Anwendungen kombiniert wird.<sup>[[1]](#references)[[2]](#references)</sup>

Wie Sie solche Signaturen in Web-APIs finden und testen, erfahren Sie unter [Anfrage- und Parametersignaturen](../../pentesting-web/web-api-pentesting.md#request-and-parameter-signatures).

### <span class="translation-source-anchor" id="tools"></span>Werkzeuge

- [`hash_extender`](https://github.com/iagox86/hash_extender)<sup>[[3]](#references)</sup>
- [`hashpumpy`](https://pypi.org/project/hashpumpy/), Python-Bindings für das HashPump-Tool für Length-Extension-Angriffe<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="good-explanation"></span>Gute Erklärung

[Alles, was Sie über Hash-Length-Extension-Angriffe wissen müssen](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ambiguous-tuple-hashing-and-macs"></span>Mehrdeutiges Tupel-Hashing und MACs

### <span class="translation-source-anchor" id="boundary-confusion-attack"></span>Angriff durch Verwechslung von Feldgrenzen

Inkrementelle Hash-APIs authentifizieren keine Aufrufgrenzen. `update(A); update(B)` hasht dieselbe Bytefolge wie `update(A + B)`. Daher authentifiziert das Hashen oder MACen einer rohen Konkatenation kein Tupel. Wenn benachbarte Felder variable Längen haben, kann ein Angreifer die Bytes ohne eine Kollision im zugrunde liegenden Hash zu finden anders auf ein Tupel verteilen:<sup>[[8]](#references)[[9]](#references)</sup>

```python
import hashlib

def raw_hash(parts):
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    return h.digest()

assert raw_hash([b"alice", b"admin"]) == raw_hash([b"aliceadmin", b""])
```

Ausnutzbar wird dies, wenn der Verifizierer glaubt, der Digest binde die Feldbedeutungen, Angreifereingaben jedoch einen anderen Parser oder Protokollschritt erreichen können, der andere Grenzen festlegt. Commitments können dadurch alternative Öffnungen erhalten, und Fiat-Shamir-Transkripte können als andere Aussagen interpretiert werden. HMAC verhindert [Hash-Length-Extension](#hash-length-extension-attack), aber `HMAC(K, A || B)` weist weiterhin diese Mehrdeutigkeit bei der Tupelkodierung auf, da beide Tupel dieselben Nachrichtenbytes ergeben.<sup>[[8]](#references)[[9]](#references)</sup>

Verwenden Sie diesen Audit-Ablauf, um zu prüfen, ob eine mehrdeutige Tupelkodierung eine Sicherheitsgrenze überschreitet.<sup>[[8]](#references)[[9]](#references)</sup>

1. Suchen Sie nach `HASH(A || B)`, `HMAC(K, A || B)` und aufeinanderfolgenden Aufrufen von `update()`/`Write()` für mindestens zwei Felder.
2. Markieren Sie alle vom Angreifer kontrollierten oder variabel langen Felder. Versuchen Sie, Bytes über jede Grenze hinweg zu verschieben, während die vollständige Konkatenation unverändert bleibt. Beziehen Sie leere Felder ein.
3. Prüfen Sie bei Trennzeichenschemata, ob Eingaben Trennzeichenbytes enthalten können, ob es Abweichungen beim Escaping gibt und ob nur einige Felder längenkodiert werden.
4. Verfolgen Sie, wie jeder Verbraucher die authentifizierten Bytes parst. Ein Kandidat ist nur dann relevant, wenn eine alternative Aufteilung eine Sicherheitsentscheidung, eine Beweisaussage, einen Datensatz, eine Transaktion oder eine Commitment-Öffnung verändert. Felder mit fester Breite oder eine kanonische, injektive Serialisierung verhindern diesen konkreten Angriff.
5. Prüfen Sie, ob derselbe kodierte Digest in einer anderen Protokollversion, einem anderen Nachrichtentyp, Durchlauf oder einer anderen Anwendung akzeptiert wird. Binden Sie diese Kontexte explizit ein, statt sich darauf zu verlassen, dass Aufrufer sie getrennt halten.

### <span class="translation-source-anchor" id="sequencehash-and-sequencemac"></span>SequenceHash und SequenceMAC

SequenceHash ist eine hashunabhängige Konstruktion für Folgen von Bytezeichenfolgen. Jeder `add()`-Vorgang ist atomar: Er hängt den Wert und ein festes, 16 Byte langes Suffix mit der Länge in Little-Endian-Byteordnung an den inneren Hash an. Leere Werte bleiben eigenständige Objekte. Ein äußerer Hash verhindert die Offenlegung eines längenerweiterbaren inneren Zustands, während eine optionale Anpassungszeichenfolge die Domänentrennung ermöglicht. Ersetzen Sie `add()` nicht durch gewöhnliche Schreibvorgänge über die API des zugrunde liegenden Hashes.<sup>[[8]](#references)[[9]](#references)</sup>

```python
import sequencehash

h = sequencehash.SequenceHash.new("sha256")
h.add(b"alice")
h.add(b"admin")
digest = h.result_with_customizer(b"example:v1:user-record")
```

Wählen Sie den Anpassungswert als Teil der Protokolldefinition und nehmen Sie genügend Informationen auf, um Anwendung, Protokollversion, Nachrichtentyp und Durchlauf zu unterscheiden. Auch bei SequenceHash müssen sich alle Parteien über Feldreihenfolge, Bytekodierung und kanonische Serialisierung einig sein; ausgelassene Felder kann es nicht schützen. Ports sollten anhand der Zwischen- und finalen Testvektoren von C2SP überprüft werden.<sup>[[8]](#references)[[11]](#references)</sup>

Zur Authentifizierung bietet SequenceMAC dieselbe atomare Kodierung und dieselbe Anpassungsschnittstelle. Es erfordert einen Schlüssel von mindestens 32 Byte. Anders als bei der HMAC-Schlüsselvorverarbeitung legen seine Header die exakte Schlüssellänge fest: Ein langer Rohschlüssel ist nicht gleichbedeutend mit seinem vorab gehashten Wert, und das Anhängen von Nullbytes ändert den Schlüssel. Dieser Unterschied ist relevant, wenn Komponenten unterschiedliche Schlüsseldarstellungen oder Längenmetadaten akzeptieren.<sup>[[8]](#references)[[9]](#references)</sup>

```python
key = b"\x00" * 32
mac = sequencehash.SequenceMAC.new(key, digestmod="sha256")
mac.add(header_bytes)
mac.add(body_bytes)
tag = mac.result_with_customizer(b"example:v1:request-mac")
```

Die Python-API sowie entsprechende Implementierungen in Go und Rust stehen als Referenz zur Verfügung. Protokollimplementierungen sollten sich jedoch an der aktuellen C2SP-Spezifikation orientieren, statt die Kodierung anhand dieser Zusammenfassung nachzubilden.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="password-hashing-and-cracking"></span>Passwort-Hashing und -Cracking

### <span class="translation-source-anchor" id="first-questions4"></span>Erste Fragen<sup>[[4]](#references)</sup>

- Ist es **gesalzen**? (Achte auf Formate wie `salt$hash`)
- Handelt es sich um einen **schnellen Hash** (MD5/SHA1/SHA256) oder eine **langsame KDF** (bcrypt/scrypt/argon2/PBKDF2)?
- Gibt es einen **Format-Hinweis** (Hashcat-Modus / John-Format)?

### <span class="translation-source-anchor" id="practical-workflow56"></span>Praktischer Ablauf<sup>[[5]](#references)[[6]](#references)</sup>

1. Hash identifizieren:
   - `hashid <hash>`
   - `hashcat --example-hashes | rg -n "<pattern>"`
2. Wenn ungesalzen und weit verbreitet: Probiere Online-Datenbanken und Identifikationswerkzeuge aus dem Abschnitt zum Krypto-Workflow.
3. Andernfalls knacken:
   - `hashcat -m <mode> -a 0 hashes.txt wordlist.txt`
   - `john --wordlist=wordlist.txt --format=<fmt> hashes.txt`

### <span class="translation-source-anchor" id="common-mistakes-you-can-exploit"></span>Häufige Fehler, die sich ausnutzen lassen

- Dasselbe Passwort wird von mehreren Nutzern wiederverwendet → eines knacken, dann weiter vorgehen.
- Abgeschnittene Hashes / benutzerdefinierte Transformationen → normalisieren und erneut versuchen.
- Schwache KDF-Parameter (z. B. zu wenige PBKDF2-Iterationen) → trotzdem knackbar.

### <span class="translation-source-anchor" id="chosen-input-bcrypt-oracle-with-an-appended-secret"></span>Bcrypt-Orakel mit gewählter Eingabe und angehängtem Geheimnis

Eine aufrufbare Hilfsfunktion, die `bcrypt(user_input || secret)` zurückgibt, kann Informationen über ein angehängtes Geheimnis preisgeben, wenn ihre Bcrypt-Implementierung die Eingabe stillschweigend nach 72 **Byte** abschneidet. Eine Begrenzung der Zeichenanzahl vor der UTF-8-Kodierung setzt diese Byte-Grenze nicht durch: Mehrbytezeichen können die Bcrypt-Eingabe füllen und nur Platz für einen kleinen Präfix des Geheimnisses lassen. Gewählte Eingaben und die zurückgegebenen Hashes können dann Offline-Prüfungen möglicher Suffix-Bytes ermöglichen. Dafür braucht man Kontrolle über die Eingabe der Hilfsfunktion, Kenntnis ihrer exakten Transformation und Kodierung sowie eine Implementierung, die tatsächlich abschneidet; eine aufrufbare Hilfsfunktion oder ein Bcrypt-Hash allein belegt diese Angriffskette nicht. [pyca/bcrypt dokumentiert](https://github.com/pyca/bcrypt#maximum-password-length), dass das aktuelle `hashpw` bei Eingaben über 72 Byte einen Fehler auslöst, während frühere Versionen sie stillschweigend abgeschnitten haben. Andere Wrapper führen möglicherweise ein Pre-Hashing durch oder weisen lange Eingaben zurück. Überprüfe daher die installierte Implementierung, statt eine Abschneidung vorauszusetzen.

Die Verwendung eines wiederhergestellten Geheimnisses bei einem anderen Konto erfordert außerdem den Nachweis, dass dessen offengelegter Hash mit **demselben** Geheimnis und derselben Transformation erzeugt wurde, sowie separate Zugangsdaten oder einen anderen Anmeldeweg. Ein als Root ausgeführtes Hashing-Hilfsprogramm sollte nur dann als Orakel betrachtet werden, wenn der Benutzer mit geringeren Berechtigungen es gemäß den geltenden Richtlinien aufrufen kann; bei der passiven Host-Aufzählung muss es weder aufgerufen noch müssen ausgewählte Passwörter übermittelt werden.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [SkullSecurity – Alles, was Sie über Hash-Length-Extension-Angriffe wissen müssen](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)
- [2] [NIST FIPS 198-1 – Der HMAC-Algorithmus (Keyed-Hash Message Authentication Code)](https://csrc.nist.gov/pubs/fips/198-1/final)
- [3] [hash_extender](https://github.com/iagox86/hash_extender)
- [4] [OWASP-Spickzettel zur Passwortspeicherung](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [5] [Hashcat-Beispiel-Hashes](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [6] [Befehlszeilenoptionen von John the Ripper](https://www.openwall.com/john/doc/OPTIONS.shtml)
- [7] [PyPI: `hashpumpy` – Python-Bindings für HashPump](https://pypi.org/project/hashpumpy/)
- [8] [C2SP – Spezifikation von SequenceHash und SequenceMAC](https://c2sp.org/sequencehash)
- [9] [Trail of Bits – SequenceHash: Multihashing für alle](https://blog.trailofbits.com/2026/10/02/sequencehash-multihashing-for-the-rest-of-us/)
- [10] [Trail of Bits – SequenceHash-Python-Implementierung](https://github.com/trailofbits/sequencehash-py)
- [11] [C2SP CCTV – SequenceHash-Testvektoren](https://github.com/C2SP/CCTV/tree/main/sequencehash)
