# <span class="translation-source-anchor" id="crypto-ctf-workflow"></span>Flusso di lavoro per i CTF di crittografia

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="triage-checklist"></span>Checklist di triage

1. Identifica cosa hai: codifica, crittografia, hash, firma o MAC.
2. Determina quali elementi sono sotto controllo: testo in chiaro/cifrato, IV/nonce, chiave, oracolo (padding/errori/tempi), fughe parziali di informazioni.
3. Classifica: simmetrica (AES/CTR/GCM), a chiave pubblica (RSA/ECC), hash/MAC (SHA/MD5/HMAC), classica (Vigenère/XOR).
4. Applica prima i controlli con la probabilità più alta di successo: decodifica dei livelli, XOR con testo in chiaro noto, riutilizzo del nonce, uso improprio della modalità, comportamento dell’oracolo.
5. Passa a metodi avanzati solo quando necessario: reticoli (LLL/Coppersmith), SMT/Z3, canali laterali.

## <span class="translation-source-anchor" id="online-resources--utilities"></span>Risorse e utilità online

Sono utili quando l’attività consiste nell’identificare e rimuovere livelli, o quando serve una rapida conferma di un’ipotesi.

### <span class="translation-source-anchor" id="hash-lookups"></span>Ricerca di hash

- Cerca un hash della challenge se sai che è sintetico/pubblico.
- CrackStation.<sup>[[1]](#references)</sup>
- MD5Decrypt.<sup>[[2]](#references)</sup>
- Ricerca su hashes.org.<sup>[[3]](#references)</sup>
- OnlineHashCrack.<sup>[[4]](#references)</sup>
- GPUHash.me.<sup>[[5]](#references)</sup>
- Hash Toolkit.<sup>[[6]](#references)</sup>

Non inviare hash di password reali o materiale riservato della challenge a servizi di ricerca di terze parti. Se la divulgazione, le condizioni del servizio o il regolamento della competizione destano preoccupazioni, preferisci un attacco offline con liste di parole e regole.

### <span class="translation-source-anchor" id="identification-helpers"></span>Strumenti di identificazione

- CyberChef (Magic, decodifica e conversione).<sup>[[7]](#references)</sup>
- dCode (ambiente di prova per cifrari e codifiche).<sup>[[8]](#references)</sup>
- Boxentriq (risolutori di cifrari a sostituzione).<sup>[[9]](#references)</sup>

### <span class="translation-source-anchor" id="practice-platforms--references"></span>Piattaforme di esercitazione / riferimenti

- CryptoHack (challenge pratiche di crittografia).<sup>[[10]](#references)</sup>
- Cryptopals (le insidie classiche della crittografia moderna).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="automated-decoding"></span>Decodifica automatizzata

- Ciphey.<sup>[[12]](#references)</sup>
- python-codext (prova molte basi e codifiche).<sup>[[13]](#references)</sup>

Per il codice sorgente di linguaggi esoterici e lo stato degli interpreti personalizzati, consulta [Crypto CTF Misc](../ctf-misc/).

## <span class="translation-source-anchor" id="encodings--classical-ciphers"></span>Codifiche e cifrari classici

### <span class="translation-source-anchor" id="technique"></span>Tecnica

Molti esercizi di crittografia nei CTF consistono in trasformazioni concatenate: codifica in base + sostituzione semplice + compressione. L'obiettivo è individuare i vari livelli e rimuoverli in sicurezza.

### <span class="translation-source-anchor" id="encodings-try-many-bases"></span>Codifiche: prova molte basi

Se sospetti una codifica a più livelli (base64 → base32 → …), prova:

- «Magic» di CyberChef
- `codext` (python-codext): `codext <string>`

Indizi comuni:

- Base64: `A-Za-z0-9+/=` (il carattere di riempimento `=` è comune)
- Base32: `A-Z2-7=` (spesso con molti caratteri di riempimento `=`)
- Ascii85/Base85: punteggiatura densa; a volte racchiusa in `<~ ~>`

### <span class="translation-source-anchor" id="substitution--monoalphabetic"></span>Sostituzione / monoalfabetica

- Risolutore di crittogrammi di Boxentriq.<sup>[[9]](#references)</sup>
- quipqiup.<sup>[[14]](#references)</sup>

#### <span class="translation-source-anchor" id="known-plaintext-recovery-of-substituted-base32-filenames"></span>Recupero con testo in chiaro noto dei nomi di file Base32 sostituiti

Quando un nome di file offuscato contiene solo `a-z2-7`, si espande fino a circa `ceil(8 * byte_length / 5)` caratteri dopo aver rimosso un suffisso fisso e lo stesso testo in chiaro produce lo stesso risultato in file diversi, verifica l'ipotesi di **Base32 senza riempimento seguita da una sostituzione fissa di simboli**. Questi indizi, da soli, non costituiscono una prova. Raccogli nomi di file prevedibili e i relativi testi cifrati, mantieni le maiuscole e le minuscole, codifica ogni testo in chiaro in Base32 e allinea i simboli posizione per posizione. Ogni simbolo ripetuto del testo in chiaro deve corrispondere allo stesso simbolo del testo cifrato, e anche la mappatura inversa deve essere univoca. In un caso di ransomware, `ntuser.ini` e `NTUSER.DAT` hanno fornito queste coppie; in questo modo sono stati recuperati i nomi dei file, **non i contenuti dei file né le chiavi di cifratura**.<sup>[[28]](#references)</sup>

```python
import base64
pairs = [("ntuser.ini", "zsub5mdlekr37dx4"), ("NTUSER.DAT", "4s5l5tul5kr6kv5t")]
forward, inverse = {}, {}
for name, ciphertext in pairs:
    b32 = base64.b32encode(name.encode("ascii")).decode().lower().rstrip("=")
    assert len(b32) == len(ciphertext)
    for p, c in zip(b32, ciphertext):
        assert forward.get(p, c) == c and inverse.get(c, p) == p
        forward[p], inverse[c] = c, p
target = "4s5l5tul5kr6kv5t"  # Remove the fixed suffix first
b32 = "".join(inverse[c] for c in target)
clear = base64.b32decode(b32.upper() + "=" * (-len(b32) % 8))
assert "".join(forward[c] for c in b32) == target
print(clear.decode("ascii"))
```

Se un obiettivo contiene simboli non mappati, recupera altre coppie note oppure permuta solo le mappature dei simboli Base32 non ancora utilizzate. Ripristina il padding fino a raggiungere una lunghezza multipla di otto caratteri, rifiuta Base32 non valido e nomi decodificati non stampabili, quindi ricodifica i candidati rimanenti e confrontali con l'**intero** testo cifrato originale. I blocchi di testo cifrato ripetuti possono fornire ulteriori indizi: nel caso precedente, `3gpng2wv` corrispondeva a Base32 `gaydambq`, che si decodifica in cinque zeri ASCII. Un candidato stampabile, da solo, non costituisce una prova univoca.<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="caesar--rot--atbash"></span>Cifrario di Cesare / ROT / Atbash

- Decifratore automatico del cifrario di Cesare di Nayuki.<sup>[[15]](#references)</sup>
- Strumento Atbash di Rumkin.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="vigenère"></span>Cifrario di Vigenère

- Strumento Vigenère di dCode.<sup>[[8]](#references)</sup>
- Risolutore Vigenère di Guballa.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="bacon-cipher"></span>Cifrario di Bacon

Spesso si presenta come gruppi di 5 bit o 5 lettere:

```
00111 01101 01010 00000 ...
AABBB ABBAB ABABA AAAAA ...
```

### Morse

```
.... --- .-.. -.-. .- .-. .- -.-. --- .-.. .-
```

### <span class="translation-source-anchor" id="runes"></span>Rune

Le rune sono spesso alfabeti di sostituzione; cerca "cifrario futhark" e prova le tabelle di corrispondenza.

## <span class="translation-source-anchor" id="compression-in-challenges"></span>Compressione nelle sfide

### <span class="translation-source-anchor" id="technique-1"></span>Tecnica

La compressione compare continuamente come livello aggiuntivo (zlib/deflate/gzip/xz/zstd), talvolta annidato. Se l'output sembra quasi analizzabile, ma è incomprensibile, sospetta la compressione.

### <span class="translation-source-anchor" id="quick-identification"></span>Identificazione rapida

- `file <blob>`
- Cerca i byte magici:
  - gzip: `1f 8b`
  - zlib: comunemente `78 01`, `78 5e`, `78 9c` o `78 da` (il secondo byte dipende dai flag di compressione)
  - zip: `50 4b 03 04`
  - bzip2: `42 5a 68` (`BZh`)
  - xz: `fd 37 7a 58 5a 00`
  - zstd: `28 b5 2f fd`

### <span class="translation-source-anchor" id="raw-deflate"></span>DEFLATE grezzo

CyberChef include **Raw Deflate/Raw Inflate**, spesso il metodo più rapido quando il blob sembra compresso ma `zlib` non funziona.

### <span class="translation-source-anchor" id="useful-cli"></span>CLI utile

```bash
python3 - blob.bin <<'PY'
import sys, zlib
data = open(sys.argv[1], 'rb').read()
for wbits in [zlib.MAX_WBITS, -zlib.MAX_WBITS]:
  try:
    print(zlib.decompress(data, wbits=wbits)[:200])
  except Exception:
    pass
PY
```

## <span class="translation-source-anchor" id="common-ctf-crypto-constructs"></span>Costrutti crittografici comuni nei CTF

### <span class="translation-source-anchor" id="technique-2"></span>Tecnica

Sono frequenti perché rappresentano errori realistici degli sviluppatori o l’uso improprio di librerie comuni. Di solito l’obiettivo è riconoscerli e applicare un flusso di lavoro noto per estrarre o ricostruire i dati.

### Fernet

Indizio tipico: due stringhe Base64 (token + chiave).

- Decoder/appunti: decodificatore Fernet di Asecuritysite.<sup>[[18]](#references)</sup>
- In Python: `from cryptography.fernet import Fernet`

### <span class="translation-source-anchor" id="shamir-secret-sharing"></span>Condivisione segreta di Shamir

Se trovi più condivisioni e viene indicata una soglia `t`, probabilmente si tratta di Shamir.

- Ricostruttore online (solo per condivisioni CTF non sensibili).<sup>[[19]](#references)</sup>

### <span class="translation-source-anchor" id="openssl-salted-formats"></span>Formati OpenSSL con salt

A volte i CTF forniscono output di `openssl enc` (l’intestazione inizia spesso con `Salted__`).

Strumenti di supporto per il brute force:

- `bruteforce-salted-openssl`.<sup>[[20]](#references)</sup>
- `easy_BFopensslCTF`.<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="general-toolset"></span>Set di strumenti generali

- RsaCtfTool.<sup>[[22]](#references)</sup>
- featherduster.<sup>[[23]](#references)</sup>
- cryptovenom.<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="recommended-local-setup"></span>Configurazione locale consigliata

Stack pratico per i CTF:

- Python più `pycryptodome` per primitive simmetriche e prototipazione rapida.<sup>[[25]](#references)</sup>
- SageMath per aritmetica modulare, CRT, reticoli e operazioni con RSA/ECC.<sup>[[26]](#references)</sup>
- Z3 per sfide basate su vincoli (quando la crittografia si riduce a vincoli).<sup>[[27]](#references)</sup>

Pacchetti Python consigliati:

```bash
pip install pycryptodome gmpy2 sympy pwntools z3-solver
```



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [CrackStation](https://crackstation.net/)
- [2] [MD5Decrypt](https://md5decrypt.net/)
- [3] [Ricerca su hashes.org](https://hashes.org/search.php)
- [4] [OnlineHashCrack](https://www.onlinehashcrack.com/)
- [5] [GPUHash.me](https://gpuhash.me/)
- [6] [Hash Toolkit](https://hashtoolkit.com/reverse-hash)
- [7] [GCHQ CyberChef](https://gchq.github.io/CyberChef/)
- [8] [Strumenti dCode](https://www.dcode.fr/tools-list)
- [9] [Strumenti di decifrazione di Boxentriq](https://www.boxentriq.com/code-breaking)
- [10] [CryptoHack](https://cryptohack.org/)
- [11] [Cryptopals](https://cryptopals.com/)
- [12] [Ciphey](https://github.com/Ciphey/Ciphey)
- [13] [python-codext](https://github.com/dhondta/python-codext)
- [14] [quipqiup](https://quipqiup.com/)
- [15] [Nayuki - Decifratore automatico del cifrario di Cesare](https://www.nayuki.io/page/automatic-caesar-cipher-breaker-javascript)
- [16] [Rumkin - Cifrario Atbash](https://rumkin.com/tools/cipher/atbash/)
- [17] [Risolutore del cifrario di Vigenère di Guballa](https://www.guballa.de/vigenere-solver)
- [18] [Asecuritysite - Decodificatore Fernet](https://asecuritysite.com/encryption/ferdecode)
- [19] [Ricostruttore della condivisione segreta di Shamir](https://christian.gen.co/secrets/)
- [20] [bruteforce-salted-openssl](https://github.com/glv2/bruteforce-salted-openssl)
- [21] [easy_BFopensslCTF](https://github.com/carlospolop/easy_BFopensslCTF)
- [22] [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool)
- [23] [featherduster](https://github.com/nccgroup/featherduster)
- [24] [cryptovenom](https://github.com/lockedbyte/cryptovenom)
- [25] [documentazione di PyCryptodome](https://pycryptodome.readthedocs.io/en/latest/)
- [26] [SageMath](https://www.sagemath.org/)
- [27] [Z3](https://github.com/Z3Prover/z3)
- [28] [Eye Research – violare gli schemi di crittografia nel modo più facile](https://labs.eye.security/breaking-encryption-schemes-the-lazy-way/)
{{#include ../../banners/hacktricks-training.md}}
