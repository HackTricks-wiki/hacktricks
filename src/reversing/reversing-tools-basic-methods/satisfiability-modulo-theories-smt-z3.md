# <span class="translation-source-anchor" id="very-basically-this-tool-will-help-us-to-find-values-for-variables-that-need-to-satisfy-some-conditions-and-calculating-them-by-hand-will-be-so-annoying-therefore-you-can-indicate-to-z3-the-conditions-the-variables-need-to-satisfy-and-it-will-find-some-values-if-possible"></span>In parole molto semplici, questo strumento ci aiuta a trovare i valori delle variabili che devono soddisfare determinate condizioni, evitando il fastidio di calcolarli a mano. Puoi quindi indicare a Z3 le condizioni che le variabili devono soddisfare e Z3 troverà alcuni valori, se possibile.

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="basic-operations"></span>Operazioni di base

## Booleans/And/Or/Not

```python
# pip3 install z3-solver
from z3 import *

s = Solver() # The solver will be given the conditions

x = Bool("x") # Declare the symbols x, y and z
y = Bool("y")
z = Bool("z")

# (x or y or !z) and y
s.add(And(Or(x, y, Not(z)), y))
s.check() # If response is "sat" then the model is satisfiable, if "unsat" something is wrong
print(s.model()) # Print valid values to satisfy the model
```

## Ints/Simplify/Reals

```python
from z3 import *

x = Int('x')
y = Int('y')

# Simplify a "complex" equation
print(simplify(And(x + 1 >= 3, x**2 + x**2 + y**2 + 2 >= 5)))
# And(x >= 2, 2*x**2 + y**2 >= 3)

# Note that Z3 is capable of treating irrational numbers
# (an irrational algebraic number is a root of a polynomial with integer coefficients).
# Internally, Z3 represents all these numbers precisely.
r1 = Real('r1')
r2 = Real('r2')

# Solve the equation
print(solve(r1**2 + r2**2 == 3, r1**3 == 2))

# Solve the equation with 30 decimals
set_option(precision=30)
print(solve(r1**2 + r2**2 == 3, r1**3 == 2))
```

## <span class="translation-source-anchor" id="printing-model"></span>Visualizzare il modello

```python
from z3 import *

x, y, z = Reals('x y z')
s = Solver()
s.add(x > 1, y > 1, x + y > 3, z - x < 10)
s.check()

m = s.model()
print("x = %s" % m[x])
for d in m.decls():
    print("%s = %s" % (d.name(), m[d]))
```

# <span class="translation-source-anchor" id="machine-arithmetic"></span>Aritmetica di macchina

Le CPU moderne e i linguaggi di programmazione più diffusi usano l’aritmetica su vettori di bit di dimensione fissa. In Z3Py, l’aritmetica di macchina è disponibile tramite i vettori di bit.

```python
from z3 import *

x = BitVec('x', 16) # Bit vector variable "x" of length 16 bits
y = BitVec('y', 16)
e = BitVecVal(10, 16) # Bit vector with value 10 of length 16 bits
a = BitVecVal(-1, 16)
b = BitVecVal(65535, 16)
print(simplify(a == b)) # This is True!

a = BitVecVal(-1, 32)
b = BitVecVal(65535, 32)
print(simplify(a == b)) # This is False
```

## <span class="translation-source-anchor" id="signedunsigned-numbers"></span>Numeri con segno/senza segno

Z3 fornisce versioni con segno specifiche delle operazioni aritmetiche, per le quali fa differenza se il vettore di bit è considerato con segno o senza segno. In Z3Py, gli operatori `<`, `<=`, `>`, `>=`, `/`, `%` e `>>` corrispondono alle versioni con segno. I corrispondenti operatori senza segno sono `ULT`, `ULE`, `UGT`, `UGE`, `UDiv`, `URem` e `LShR`.<sup>[[1]](#references)</sup>

```python
from z3 import *

# Create two bit-vectors of size 32
x, y = BitVecs('x y', 32)
solve(x + y == 2, x > 0, y > 0)

# Bit-wise operators
# & bit-wise and
# | bit-wise or
# ~ bit-wise not
solve(x & y == ~y)
solve(x < 0)

# Using unsigned version of <
solve(ULT(x, 0))
```

## <span class="translation-source-anchor" id="functions"></span>Funzioni

Le funzioni interpretate, come quelle aritmetiche, hanno un’interpretazione standard fissa. Le funzioni e le costanti non interpretate sono estremamente flessibili: ammettono qualsiasi interpretazione coerente con i vincoli sulla funzione o sulla costante.<sup>[[1]](#references)</sup>

Esempio: `f` applicata due volte a `x` restituisce di nuovo `x`, mentre `f` applicata una sola volta a `x` dà un risultato diverso da `x`.

```python
from z3 import *

x = Int('x')
y = Int('y')
f = Function('f', IntSort(), IntSort())
s = Solver()
s.add(f(f(x)) == x, f(x) == y, x != y)
s.check()
m = s.model()
print("f(f(x)) =", m.evaluate(f(f(x))))
print("f(x)    =", m.evaluate(f(x)))

print(m.evaluate(f(2)))
s.add(f(x) == 4) # Find the value that generates 4 as response
s.check()
print(s.model())
```

# <span class="translation-source-anchor" id="reversing-oriented-patterns"></span>Schemi di inversione

Se ti serve un’esecuzione simbolica completa di un binario, invece di ricostruire manualmente solo alcuni controlli, consulta [Angr - Esempi](angr/angr-examples.md). In pratica, un flusso di lavoro molto comune consiste nel recuperare i predicati pertinenti dal decompilatore o dall’assembly e ricostruire in Z3 solo i vincoli aritmetici o di memoria interessanti.

## <span class="translation-source-anchor" id="model-user-controlled-data-as-bytes-first"></span>Modellare prima i dati controllati dall’utente come byte

Per il reverse engineering, in genere è meglio partire da `BitVec(..., 8)` per ogni byte di input e poi ricostruire le parole esattamente come fa il programma di destinazione. In questo modo si preservano il riporto ciclico, i problemi di interpretazione con o senza segno, gli shift, le rotazioni e l’ordine dei byte.<sup>[[2]](#references)</sup>

```python
from z3 import *

b0, b1, b2, b3 = BitVecs('b0 b1 b2 b3', 8)
dword = Concat(b3, b2, b1, b0) # bytes -> little-endian uint32

s = Solver()
s.add(b0 == ord('A'), b1 == ord('B'), b2 == ord('C'), b3 == ord('D'))
s.add(Extract(15, 0, dword) == 0x4241)
s.add(RotateRight(dword, 8) == 0x41444342)

print(s.check())
print(hex(s.model().eval(dword).as_long()))
```

Funzioni utili per tradurre codice assembly o del decompilatore:

- `Concat`: ricostruisce valori a 16/32/64 bit a partire dai byte
- `Extract`: confronta le parole alte/basse o simula maschere e shift
- `ZeroExt` / `SignExt`: modella correttamente gli errori di estensione con zeri o con segno
- `LShR` / `RotateLeft` / `RotateRight`: comuni nei crackme, negli hash e negli offuscatori

## <span class="translation-source-anchor" id="model-memoryregister-tables-with-arrays"></span>Modellare tabelle di memoria/registri con gli array

Quando un controllo dipende da `buf[i]`, da tabelle di lookup o da memoria emulata, `Array` può essere una soluzione più pulita che creare decine di variabili separate.<sup>[[3]](#references)</sup>

```python
from z3 import *

mem = Array('mem', BitVecSort(32), BitVecSort(8))
mem = Store(mem, BitVecVal(0x1000, 32), BitVecVal(0x41, 8))
mem = Store(mem, BitVecVal(0x1001, 32), BitVecVal(0x42, 8))

word = Concat(
    Select(mem, BitVecVal(0x1001, 32)),
    Select(mem, BitVecVal(0x1000, 32))
)

s = Solver()
s.add(word == 0x4241)
print(s.check())
```

È particolarmente utile quando il binario copia valori in memoria prima di convalidarli, oppure quando vuoi modellare l'effetto di alcune operazioni `mov`/`xor`/`add` senza eseguire l'intero programma.

## <span class="translation-source-anchor" id="incremental-solving-is-great-for-branch-triage"></span>La risoluzione incrementale è ottima per analizzare i rami

Quando hai già estratto i vincoli di base, usa `push()` / `pop()` (o le assunzioni) per testare rami alternativi senza ricreare ogni volta il risolutore:<sup>[[3]](#references)</sup>

```python
from z3 import *

x = BitVec('x', 32)
s = Solver()
s.add(x & 0xff == 0x41)

s.push()
s.add(x > 0x1000)
print("branch 1:", s.check())
s.pop()

s.push()
s.add(x < 0x100)
print("branch 2:", s.check())
s.pop()
```

È utile quando riproduci condizioni di percorso ricavate da un decompilatore, oppure quando vuoi individuare rapidamente quale confronto rende il modello `unsat`.

## <span class="translation-source-anchor" id="optimize-for-nicer-payloads"></span>Ottimizza per ottenere payload più pratici

Una volta che un modello è soddisfacibile, `Optimize()` può aiutarti a ottenere una soluzione più utilizzabile: per esempio, preferire byte stampabili, minimizzare una componente del checksum o massimizzare una struttura che renda la password recuperata più facile da digitare o copiare.<sup>[[3]](#references)</sup>

```python
from z3 import *

key = [BitVec(f'k{i}', 8) for i in range(6)]
o = Optimize()
for c in key:
    o.add(c != 0)
    o.add_soft(And(c >= 0x20, c <= 0x7e))

print(o.check())
print(bytes(o.model()[c].as_long() for c in key))
```

## <span class="translation-source-anchor" id="stringssequences-for-format-heavy-serials"></span>Stringhe/sequenze per seriali con formati complessi

Se il target controlla principalmente prefissi, suffissi, sottostringhe o strutture simili a espressioni regolari, i vincoli `String`/`Seq` possono essere più semplici dei vettori di bit, byte per byte:<sup>[[3]](#references)</sup>

```python
from z3 import *

serial = String('serial')
s = Solver()
s.add(Length(serial) == 10)
s.add(PrefixOf(StringVal("HTB{"), serial))
s.add(SuffixOf(StringVal("}"), serial))
s.add(Contains(serial, StringVal("_")))
```

Tuttavia, quando il binario inizia a eseguire operazioni aritmetiche, rotazioni, checksum o cast sui caratteri, di solito è meglio tornare ai vettori di bit a 8 bit.

# <span class="translation-source-anchor" id="examples"></span>Esempi

## <span class="translation-source-anchor" id="sudoku-solver"></span>Risolutore di Sudoku

```python
# 9x9 matrix of integer variables
X = [[Int("x_%s_%s" % (i+1, j+1)) for j in range(9)]
     for i in range(9)]

# each cell contains a value in {1, ..., 9}
cells_c = [And(1 <= X[i][j], X[i][j] <= 9)
           for i in range(9) for j in range(9)]

# each row contains a digit at most once
rows_c = [Distinct(X[i]) for i in range(9)]

# each column contains a digit at most once
cols_c = [Distinct([X[i][j] for i in range(9)])
          for j in range(9)]

# each 3x3 square contains a digit at most once
sq_c = [Distinct([X[3*i0 + i][3*j0 + j]
                  for i in range(3) for j in range(3)])
        for i0 in range(3) for j0 in range(3)]

sudoku_c = cells_c + rows_c + cols_c + sq_c

# sudoku instance, we use '0' for empty cells
instance = ((0,0,0,0,9,4,0,3,0),
            (0,0,0,5,1,0,0,0,7),
            (0,8,9,0,0,0,0,4,0),
            (0,0,0,0,0,0,2,0,8),
            (0,6,0,2,0,1,0,5,0),
            (1,0,2,0,0,0,0,0,0),
            (0,7,0,0,0,0,5,2,0),
            (9,0,0,0,6,5,0,0,0),
            (0,4,0,9,7,0,0,0,0))

instance_c = [If(instance[i][j] == 0, True, X[i][j] == instance[i][j])
              for i in range(9) for j in range(9)]

s = Solver()
s.add(sudoku_c + instance_c)
if s.check() == sat:
    m = s.model()
    r = [[m.evaluate(X[i][j]) for j in range(9)]
         for i in range(9)]
    print_matrix(r)
else:
    print("failed to solve")
```

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Guida a Z3Py con esempi (ericpony z3py-tutorial)](https://ericpony.github.io/z3py-tutorial/guide-examples.htm)
- [2] [Guida a Z3 - Teoria dei vettori di bit (Microsoft z3guide)](https://microsoft.github.io/z3guide/)
- [3] [Programmare Z3 (Nikolaj Bjørner, Leonardo de Moura, Lev Nachmanson, Christoph Wintersteiger)](https://theory.stanford.edu/~nikolaj/programmingz3.html)

{{#include ../../banners/hacktricks-training.md}}
