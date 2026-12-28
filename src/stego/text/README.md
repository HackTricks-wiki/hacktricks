# <span class="translation-source-anchor" id="text-steganography"></span>Steganografia testuale

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="practical-path"></span>Percorso pratico

Se il testo semplice si comporta in modo imprevisto, conserva le prove originali, esamina i suoi punti di codice e normalizza solo una copia.

### <span class="translation-source-anchor" id="technique"></span>Tecnica

La steganografia testuale si basa spesso su caratteri che vengono visualizzati in modo identico o invisibile:

- Omoglifi: punti di codice Unicode diversi che si somigliano (ad esempio, la `a` latina e la `а` cirillica)<sup>[[1]](#references)</sup>
- Caratteri a larghezza zero: caratteri di giunzione, di non giunzione e spazi a larghezza zero<sup>[[2]](#references)</sup>
- Codifiche degli spazi bianchi: spazi rispetto a tabulazioni, schemi di spazi finali e schemi intenzionali di lunghezza delle righe<sup>[[3]](#references)[[4]](#references)</sup>

Altri casi con un segnale evidente:

- Controlli bidirezionali, che possono riordinare visivamente il testo<sup>[[1]](#references)</sup>
- Selettori di variazione e caratteri combinanti, che possono trasportare uno stato nascosto lasciando il testo visibile quasi invariato<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="decode-helpers"></span>Strumenti di decodifica

- [Codificatore/decodificatore di omoglifi Unicode e caratteri a larghezza zero](https://www.irongeek.com/i.php?page=security/unicode-steganography-homoglyph-encoder)<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="inspect-codepoints"></span>Esaminare i punti di codice

```bash
python3 - <<'PY'
import sys
s=sys.stdin.read()
for i,ch in enumerate(s):
  if ord(ch) > 127 or ch.isspace():
    print(i, hex(ord(ch)), repr(ch))
PY
```

## <span class="translation-source-anchor" id="css-unicode-range-channels"></span>Canali CSS `unicode-range`

Le regole `@font-face` possono essere usate impropriamente per codificare byte nelle voci `unicode-range: U+..`. Estrai i punti di codice, concatena i valori esadecimali e decodificali:<sup>[[3]](#references)</sup>

```bash
grep -o "U+[0-9A-Fa-f]\+" styles.css | tr -d 'U+\n' | xxd -r -p
```

Se gli intervalli contengono più valori per dichiarazione, separali prima sulle virgole e normalizzali (`tr ',+' '\n'`). Python può analizzare e generare i byte quando la formattazione è incoerente.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Rapporto tecnico Unicode n. 36: considerazioni sulla sicurezza Unicode](https://www.unicode.org/reports/tr36/)
- [2] [Irongeek: steganografia Unicode con caratteri a larghezza zero e omoglifi](https://www.irongeek.com/i.php?page=security/unicode-steganography-homoglyph-encoder)
- [3] [0xdf: Flagvent 2025 (medio) — La lista dei desideri di Babbo Natale](https://0xdf.gitlab.io/flagvent2025/medium)
- [4] [Manuale Debian: steganografia degli spazi bianchi con `stegsnow`](https://manpages.debian.org/trixie/stegsnow/stegsnow.1.en.html)

{{#include ../../banners/hacktricks-training.md}}
