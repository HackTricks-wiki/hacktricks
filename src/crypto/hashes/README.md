# <span class="translation-source-anchor" id="hashes-macs--kdfs"></span>Hash, MAC e KDF

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="common-ctf-patterns"></span>Schemi comuni nei CTF

- La «firma» è in realtà `hash(secret || message)` → attacco di estensione della lunghezza.
- Gli hash delle password senza salt consentono attacchi di cracking ripetuto più rapidi e attacchi di ricerca precalcolata.
- Confondere l’hash con il MAC (hash != autenticazione).

## <span class="translation-source-anchor" id="chosen-input-md5-hash-searches"></span>Ricerca di hash MD5 con input scelto

Questi esempi in Python cercano due diversi schemi di output: un suffisso MD5 scelto e un valore MD5 che inizia con `0e` seguito solo da cifre. Il secondo schema è rilevante quando un’applicazione confronta liberamente stringhe numeriche; consulta [Confronti non rigorosi in PHP](../../network-services-pentesting/pentesting-web/php-tricks-esp/README.md#loose-comparisons-and-type-juggling) per il comportamento specifico di PHP e le relative avvertenze sulle versioni.

### <span class="translation-source-anchor" id="md5-hash-suffix-brute-force"></span>Forza bruta del suffisso di un hash MD5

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

### <span class="translation-source-anchor" id="md5-0e-hash-generation-for-loose-comparisons"></span>Generazione di hash MD5 0e per i confronti non rigorosi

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

## <span class="translation-source-anchor" id="hash-length-extension-attack"></span>Attacco di estensione della lunghezza dell’hash

### <span class="translation-source-anchor" id="technique"></span>Tecnica

Un attacco di estensione della lunghezza può essere possibile quando un server calcola una «firma» del tipo:

`sig = HASH(secret || message)`

e usa un hash Merkle–Damgård come MD5, SHA-1 o SHA-256.

Se conosci:

- `message`
- `sig`
- la funzione hash
- (o riesci a forzare) `len(secret)`

puoi calcolare una firma valida per:

`message || padding || appended_data`

senza conoscere il segreto.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="important-limitation-hmac-is-not-affected"></span>Limitazione importante: HMAC non è vulnerabile

Gli attacchi di estensione della lunghezza si applicano a costruzioni vulnerabili con prefisso, come `HASH(secret || message)`. Non rivelano la costruzione HMAC (ad esempio, HMAC-SHA256), che combina una chiave con applicazioni hash interne ed esterne separate.<sup>[[1]](#references)[[2]](#references)</sup>

Per scoprire e verificare queste firme nelle API web, consulta [Firme di richieste e parametri](../../pentesting-web/web-api-pentesting.md#request-and-parameter-signatures).

### <span class="translation-source-anchor" id="tools"></span>Strumenti

- [`hash_extender`](https://github.com/iagox86/hash_extender)<sup>[[3]](#references)</sup>
- [`hashpumpy`](https://pypi.org/project/hashpumpy/), binding Python per lo strumento HashPump per l’estensione della lunghezza<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="good-explanation"></span>Buona spiegazione

[Tutto quello che c'è da sapere sugli attacchi di estensione della lunghezza dell'hash](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ambiguous-tuple-hashing-and-macs"></span>Hashing ambiguo di tuple e MAC

### <span class="translation-source-anchor" id="boundary-confusion-attack"></span>Attacco basato sulla confusione dei confini

Le API di hash incrementale non autenticano i confini tra le chiamate. `update(A); update(B)` calcola l'hash della stessa stringa di byte di `update(A + B)`. Pertanto, calcolare l'hash o il MAC della concatenazione grezza non autentica una tupla. Se i campi adiacenti hanno lunghezza variabile, un aggressore può suddividere i byte in modo diverso per ottenere una tupla differente senza trovare una collisione nell'hash sottostante:<sup>[[8]](#references)[[9]](#references)</sup>

```python
import hashlib

def raw_hash(parts):
    h = hashlib.sha256()
    for part in parts:
        h.update(part)
    return h.digest()

assert raw_hash([b"alice", b"admin"]) == raw_hash([b"aliceadmin", b""])
```

Questo attacco diventa sfruttabile quando il verificatore ritiene che il digest vincoli il significato dei campi, ma un input controllato dall'aggressore può raggiungere un parser diverso o un passaggio successivo del protocollo che assegna confini differenti. Le commitment possono ammettere aperture alternative e i transcript Fiat-Shamir possono essere interpretati come enunciati diversi. HMAC impedisce [l'estensione della lunghezza dell'hash](#hash-length-extension-attack), ma `HMAC(K, A || B)` presenta comunque questa ambiguità nella codifica delle tuple, perché entrambe le tuple producono gli stessi byte del messaggio.<sup>[[8]](#references)[[9]](#references)</sup>

Usa questa procedura di audit per verificare se una codifica ambigua di tuple oltrepassa un confine di sicurezza.<sup>[[8]](#references)[[9]](#references)</sup>

1. Cerca `HASH(A || B)`, `HMAC(K, A || B)` e chiamate consecutive a `update()`/`Write()` su due o più campi.
2. Individua ogni campo controllato dall'aggressore o di lunghezza variabile. Prova a spostare byte da un campo all'altro attraverso ciascun confine, mantenendo invariata la concatenazione completa. Includi i campi vuoti.
3. Verifica che gli schemi con delimitatori non presentino byte di delimitazione ammessi negli input, divergenze nell'escaping o soluzioni che codificano la lunghezza solo di alcuni campi.
4. Traccia il modo in cui ogni componente interpreta i byte autenticati. Un caso potenziale è rilevante solo se una partizione alternativa modifica una decisione di sicurezza, un enunciato di prova, un record, una transazione o un'apertura di commitment. I campi a larghezza fissa o una serializzazione canonica e iniettiva impediscono questo specifico attacco.
5. Verifica se lo stesso digest codificato viene accettato in un'altra versione del protocollo, tipo di messaggio, round o applicazione. Vincola esplicitamente questi contesti, anziché fare affidamento sui chiamanti affinché li tengano separati.

### <span class="translation-source-anchor" id="sequencehash-and-sequencemac"></span>SequenceHash e SequenceMAC

SequenceHash è una costruzione indipendente dall'algoritmo di hash per sequenze di stringhe di byte. Ogni operazione `add()` è atomica: aggiunge il valore all'hash interno, seguito da un suffisso fisso di 16 byte che codifica la lunghezza in little-endian. I valori vuoti restano oggetti distinti. Un hash esterno impedisce di esporre uno stato interno estendibile in lunghezza, mentre una stringa di personalizzazione facoltativa fornisce separazione di dominio. Non sostituire `add()` con le normali scritture dell'API dell'hash sottostante.<sup>[[8]](#references)[[9]](#references)</sup>

```python
import sequencehash

h = sequencehash.SequenceHash.new("sha256")
h.add(b"alice")
h.add(b"admin")
digest = h.result_with_customizer(b"example:v1:user-record")
```

Scegli la stringa di personalizzazione come parte della definizione del protocollo, includendo informazioni sufficienti a distinguere l'applicazione, la versione del protocollo, il tipo di messaggio e il round. SequenceHash richiede comunque che tutte le parti concordino sull'ordine dei campi, sulla codifica dei byte e sulla serializzazione canonica, e non può proteggere un campo omesso. Le implementazioni devono essere verificate rispetto ai vettori di test intermedi e finali di C2SP.<sup>[[8]](#references)[[11]](#references)</sup>

Per l’autenticazione, SequenceMAC offre la stessa codifica atomica e la stessa interfaccia di personalizzazione. Richiede una chiave di almeno 32 byte. A differenza del pretrattamento delle chiavi HMAC, le intestazioni impegnano la lunghezza esatta della chiave: una chiave grezza lunga non equivale al suo prehash e l’aggiunta di byte zero modifica la chiave. Questa distinzione è importante quando i componenti accettano rappresentazioni diverse della chiave o metadati sulla sua lunghezza.<sup>[[8]](#references)[[9]](#references)</sup>

```python
key = b"\x00" * 32
mac = sequencehash.SequenceMAC.new(key, digestmod="sha256")
mac.add(header_bytes)
mac.add(body_bytes)
tag = mac.result_with_customizer(b"example:v1:request-mac")
```

L’API Python e le implementazioni equivalenti in Go e Rust sono disponibili come riferimento, ma le implementazioni del protocollo dovrebbero seguire la specifica C2SP aggiornata anziché ricreare la codifica a partire da questo riepilogo.<sup>[[8]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="password-hashing-and-cracking"></span>Hashing e cracking delle password

### <span class="translation-source-anchor" id="first-questions4"></span>Domande iniziali<sup>[[4]](#references)</sup>

- È **salato**? (cerca formati `salt$hash`)
- È un **hash veloce** (MD5/SHA1/SHA256) o una **KDF lenta** (bcrypt/scrypt/argon2/PBKDF2)?
- Hai un **indizio sul formato** (modalità hashcat / formato John)?

### <span class="translation-source-anchor" id="practical-workflow56"></span>Procedura pratica<sup>[[5]](#references)[[6]](#references)</sup>

1. Identifica l’hash:
   - `hashid <hash>`
   - `hashcat --example-hashes | rg -n "<pattern>"`
2. Se non è salato ed è comune: prova i database online e gli strumenti di identificazione descritti nella sezione sul flusso di lavoro per la crittografia.
3. Altrimenti, esegui il cracking:
   - `hashcat -m <mode> -a 0 hashes.txt wordlist.txt`
   - `john --wordlist=wordlist.txt --format=<fmt> hashes.txt`

### <span class="translation-source-anchor" id="common-mistakes-you-can-exploit"></span>Errori comuni di cui puoi approfittare

- Stessa password riutilizzata da più utenti → cracca quella di uno e passa agli altri.
- Hash troncati / trasformazioni personalizzate → normalizza e riprova.
- Parametri KDF deboli (ad es. poche iterazioni PBKDF2) → ancora attaccabili.

### <span class="translation-source-anchor" id="chosen-input-bcrypt-oracle-with-an-appended-secret"></span>Oracolo bcrypt con input scelto e segreto aggiunto

Un helper invocabile che restituisce `bcrypt(user_input || secret)` può rivelare informazioni su un segreto aggiunto se la sua implementazione di bcrypt tronca silenziosamente l’input dopo 72 **byte**. Un limite al numero di caratteri applicato prima della codifica UTF-8 non impone quel limite in byte: i caratteri multibyte possono riempire l’input di bcrypt lasciando spazio solo per un breve prefisso del segreto. Gli input scelti e gli hash restituiti possono quindi consentire verifiche offline di byte candidati per il suffisso. Ciò richiede il controllo dell’input dell’helper, la conoscenza della sua esatta trasformazione e codifica e un’implementazione che tronchi davvero; un helper invocabile o un hash bcrypt, da soli, non dimostrano questa catena. [La documentazione di pyca/bcrypt](https://github.com/pyca/bcrypt#maximum-password-length) specifica che l’attuale `hashpw` genera un errore per gli input di oltre 72 byte, mentre le versioni precedenti li troncavano silenziosamente. Altri wrapper potrebbero eseguire un prehash o rifiutare gli input lunghi: verifica quindi l’implementazione installata invece di presumere che li tronchi.

Usare un segreto recuperato contro un account diverso richiede anche prove che l’hash esposto sia stato generato con lo **stesso** segreto e la stessa trasformazione, oltre a una credenziale o a un percorso di accesso distinti. Un helper di hashing eseguito da root dovrebbe essere considerato un oracolo solo se l’utente con privilegi inferiori può invocarlo secondo le policy effettive; l’enumerazione passiva dell’host non deve necessariamente richiamarlo né inviargli password scelte.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [SkullSecurity - Tutto quello che c’è da sapere sugli attacchi di estensione della lunghezza dell’hash](https://www.skullsecurity.org/2012/everything-you-need-to-know-about-hash-length-extension-attacks)
- [2] [NIST FIPS 198-1 - Codice di autenticazione dei messaggi con hash a chiave](https://csrc.nist.gov/pubs/fips/198-1/final)
- [3] [hash_extender](https://github.com/iagox86/hash_extender)
- [4] [OWASP - Guida rapida alla memorizzazione delle password](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [5] [Hashcat - Hash di esempio](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [6] [John the Ripper - Opzioni della riga di comando](https://www.openwall.com/john/doc/OPTIONS.shtml)
- [7] [PyPI: `hashpumpy` binding Python per HashPump](https://pypi.org/project/hashpumpy/)
- [8] [C2SP - Specifica di SequenceHash e SequenceMAC](https://c2sp.org/sequencehash)
- [9] [Trail of Bits - SequenceHash: multi-hashing per tutti](https://blog.trailofbits.com/2026/10/02/sequencehash-multihashing-for-the-rest-of-us/)
- [10] [Trail of Bits - Implementazione Python di SequenceHash](https://github.com/trailofbits/sequencehash-py)
- [11] [C2SP CCTV - Vettori di test di SequenceHash](https://github.com/C2SP/CCTV/tree/main/sequencehash)
