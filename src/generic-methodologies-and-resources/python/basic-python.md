# Basiese Python

{{#include ../../banners/hacktricks-training.md}}

## Virtuele omgewings en wheel-bouwerk (`venv`)

Python se standaard `venv`-module skep virtuele omgewings, waarvan die POSIX-aktiveringskrip `<venv>/bin/activate` is; tik `deactivate` om die aktiewe omgewing te verlaat.<sup>[[3]](#references)</sup> Op Ubuntu verskaf die `python3-venv`-pakket die module wanneer dit nie saam met die basis-Python-pakket geïnstalleer is nie.<sup>[[4]](#references)</sup>

```bash
sudo apt-get install python3-venv
#Now, go to the folder you want to create the virtual environment
python3 -m venv <Dirname>
python3 -m venv pvenv #In this case the folder "pvenv" is going to be created
source <Dirname>/bin/activate
source pvenv/bin/activate #Activate the environment
#You can now install whatever python library you need
deactivate #To deactivate the virtual environment
```

Vir ouer setuptools-gebaseerde `setup.py bdist_wheel`-werkvloeie het die installering van `wheel` in die aktiewe omgewing die `bdist_wheel`-opdrag beskikbaar gestel.<sup>[[5]](#references)</sup> Huidige setuptools-weergawes het nie meer `wheel` vir daardie opdrag nodig nie, en huidige verpakkingsriglyne beveel `python -m build --wheel` aan eerder as om `setup.py` direk aan te roep.<sup>[[6]](#references)[[7]](#references)</sup>

```text
error: invalid command 'bdist_wheel'
```

```bash
# Legacy workaround for older setuptools-based projects:
python3 -m pip install wheel

# Current build workflow:
python3 -m pip install build
python3 -m build --wheel
```

## Python-basiese beginsels

### Nuttige inligting

Al die voorbeelde hieronder gaan van **Python 3** uit, tensy anders vermeld.\
`range()` gee in Python 3 ’n itereerbare objek terug (soortgelyk aan `xrange()` in Python 2).\
Die verskil tussen ’n **tuple** en ’n **list** is dat die **posisie** van ’n waarde in ’n tuple gewoonlik betekenis daaraan gee, terwyl ’n list gewoonlik net ’n geordende reeks waardes is.

### Hoofbewerkings

Om ’n getal tot ’n mag te verhef, gebruik jy: `3**2` (nie `3^2` nie)\
`2/3 == 0.666666...` in Python 3, terwyl `2//3 == 0` heelgetaldeling uitvoer.\
`i >= j`\
`i <= j`\
`i == j`\
`i != j`\
`a and b`\
`a or b`\
`not a`\
`float(a)`\
`int(a)`\
`str(d)`\
`ord("A") == 65`\
`chr(65) == 'A'`\
`hex(100) == '0x64'`\
`hex(100)[2:] == '64'`\
`isinstance(1, int) is True`\
`"a b".split(" ") == ['a', 'b']`\
`" ".join(['a', 'b']) == "a b"`\
`"abcdef".startswith("ab") is True`\
`"abc" in "abcdef"`\
`"abc\n".strip() == "abc"`\
`"apbc".replace("p", "") == "abc"`\
`dir(str)` = lys beskikbare metodes\
`help(str)` = definisie van die klas `str`\
`"a".upper() == "A"`\
`"A".lower() == "a"`\
`"abc".capitalize() == "Abc"`\
`sum([1, 2, 3]) == 6`\
`sorted([1, 43, 5, 3, 21, 4]) == [1, 3, 4, 5, 21, 43]`

**Karakters saamvoeg**\
`3 * 'a' == 'aaa'`\
`'a' + 'b' == 'ab'`\
`'a' + str(3) == 'a3'`\
`[1, 2, 3] + [4, 5] == [1, 2, 3, 4, 5]`

**Dele van ’n list / string**\
`'abc'[0] == 'a'`\
`'abc'[-1] == 'c'`\
`'abc'[1:3] == 'bc'`\
`"qwertyuiop"[:-1] == 'qwertyuio'`

**Kommentaar**\
`# One line comment`\
`""" Several lines comment """`

**Lusse**

```python
if a:
    # something
elif b:
    # something
else:
    # something

while a:
    # something

for i in range(0, 100):
    # something from 0 to 99

for letter in "hola":
    # something with each letter
```

### Bytes, hex en enkoderings

Dit is baie algemeen in exploit-dev, reversing en CTFs:

```python
b"ABC".hex() == "414243"
bytes.fromhex("414243") == b"ABC"
int.from_bytes(b"\x41\x42\x43", "big") == 0x414243
(0x414243).to_bytes(3, "big") == b"ABC"
"admin".encode() == b"admin"
b"admin".decode() == "admin"
```

### Tupels

`t1 = (1, '2', 'three')`\
`t2 = (5, 6)`\
`t3 = t1 + t2 == (1, '2', 'three', 5, 6)`\
`(4,)` = enkeling\
`d = ()` leë tupel\
`d += (4,)` --> voeg by 'n tupel\
`# t1[1] = 'new value'` --> tupels is onveranderlik\
`list(t2) == [5, 6]` --> van tupel na lys

### Lys (skikking)

`d = []` leeg\
`a = [1, 2, 3]`\
`b = [4, 5]`\
`a + b == [1, 2, 3, 4, 5]`\
`b.append(6)` --> `b == [4, 5, 6]`\
`tuple(a) == (1, 2, 3)` --> van lys na tupel

### Woordeboek

```python
month_numbers = {1: 'Jan', 2: 'Feb', 'Feb': 2}
month_numbers[1] == 'Jan'
month_numbers['Feb'] == 2
list(month_numbers) == [1, 2, 'Feb']
list(month_numbers.values()) == ['Jan', 'Feb', 2]
keys = [k for k in month_numbers]
a = {'9': 9}
month_numbers.update(a)
mn = month_numbers.copy()  # independent copy
month_numbers.get('key', 0)  # default value if key does not exist
```

### Stel

In stelle is daar geen herhalings nie.\
`myset = set(['a', 'b']) == {'a', 'b'}`\
`myset.add('c')` --> `{'a', 'b', 'c'}`\
`myset.add('a')` --> geen verandering\
`myset.update([1, 2, 3])`\
`myset.discard(10)` --> indien dit voorkom, verwyder dit; indien nie, niks\
`myset.remove(10)` --> indien dit nie voorkom nie, veroorsaak dit 'n uitsondering\
`myset2 = set([1, 2, 3, 4])`\
`myset.union(myset2)`\
`myset.intersection(myset2)`\
`myset.difference(myset2)`\
`myset.symmetric_difference(myset2)`\
`myset.pop()` --> kry 'n arbitrêre element en verwyder dit\
`myset.intersection_update(myset2)`\
`myset.difference_update(myset2)`\
`myset.symmetric_difference_update(myset2)`

### Klasse

Die metode in `__lt__` is die een wat deur `sort()` / `sorted()` gebruik word om objekte te vergelyk.

```python
import datetime


class Person:
    def __init__(self, name):
        self.name = name
        self.last_name = name.split(" ")[-1]
        self.birthday = None

    def __lt__(self, other):
        if self.last_name == other.last_name:
            return self.name < other.name
        return self.last_name < other.last_name

    def set_birthday(self, month, day, year):
        self.birthday = datetime.date(year, month, day)

    def get_age(self):
        return (datetime.date.today() - self.birthday).days


class MITPerson(Person):
    next_id_num = 0  # class attribute

    def __init__(self, name):
        super().__init__(name)
        self.id_num = MITPerson.next_id_num
        MITPerson.next_id_num += 1

    def __lt__(self, other):
        return self.id_num < other.id_num
```

### map, zip, filter, lambda, sorted en eenreëlkode

In **Python 3** gee `map()` en `filter()` iterators terug, dus skakel hulle met `list()` om as jy al die waardes gelyktydig wil druk.

**Map** is soos `[f(x) for x in iterable]`:

```python
list(map(tuple, [[1, 2, 3], [4, 5]]))
# [(1, 2, 3), (4, 5)]

list(map(lambda x: x % 3 == 0, [1, 2, 3, 4, 5, 6, 7, 8, 9]))
# [False, False, True, False, False, True, False, False, True]
```

**zip** hou op wanneer die korter iterable eindig:

```python
for f, b in zip(foo, bar):
    print(f, b)
```

**Lambda** word gebruik om ’n funksie te definieer:\
`(lambda x, y: x + y)(5, 3) == 8` --> gebruik lambda as ’n eenvoudige funksie\
`sorted(range(-5, 6), key=lambda x: x**2)` --> gebruik lambda om te sorteer\
`list(filter(lambda x: x % 3 == 0, [1, 2, 3, 4, 5, 6, 7, 8, 9])) == [3, 6, 9]`\
`reduce(lambda x, y: x * y, [1, 2, 3, 4]) == 24`

```python
from functools import reduce


def make_adder(n):
    return lambda x: x + n


plus3 = make_adder(3)
plus3(4) == 7


class Car:
    crash = lambda self: print("Boom!")


my_car = Car()
my_car.crash()  # Boom!
```

`mult1 = [x for x in [1, 2, 3, 4, 5, 6, 7, 8, 9] if x % 3 == 0]`

### Uitsonderings

```python
def divide(x, y):
    try:
        result = x / y
    except ZeroDivisionError as e:
        print("division by zero! " + str(e))
    except TypeError:
        divide(int(x), int(y))
    else:
        print("result is", result)
    finally:
        print("executing finally clause in any case")
```

### Assert()

As die voorwaarde vals is, sal die string gedruk word.\
Onthou dat `assert`-stellings met `python -O` gedeaktiveer kan word, dus moet jy dit nie vir toegangsbeheer of invoervalidering gebruik nie.

```python
def avg(grades, weights):
    assert len(grades) != 0, 'no grades data'
    assert len(grades) == len(weights), 'wrong number of grades'
```

### Generators, yield

’n Generator gee nie alles gelyktydig terug nie, maar **yield** waardes een vir een. Dit is baie nuttig vir groot wordlists, bruteforcers of groot responses.

```python
def my_gen(n):
    yield n
    yield n + 1
```

`g = my_gen(6)`\
`next(g) == 6`\
`next(g) == 7`\
`next(g)` --> `StopIteration`

### Reëlmatige uitdrukkings

```python
import re

re.search(r"\w", "hola").group() == "h"
re.findall(r"\w", "hola") == ['h', 'o', 'l', 'a']
re.findall(r"\w+(la)", "hola caracola") == ['la', 'la']
```

**Spesiale betekenisse:**\
`.` --> enige karakter behalwe 'n reëlbreuk\
`\w` --> `[a-zA-Z0-9_]`\
`\d` --> syfer\
`\s` --> witspasiekarakter `[ \n\r\t\f]`\
`\S` --> nie-witspasiekarakter\
`^` --> begin met\
`$` --> eindig met\
`+` --> een of meer\
`*` --> 0 of meer\
`?` --> 0 of 1 voorkomste

**Opsies:**\
`re.search(pat, string, re.IGNORECASE)`\
`re.search(pat, string, re.DOTALL)` --> laat die punt by reëlbreuke pas\
`re.search(pat, string, re.MULTILINE)` --> laat `^` en `$` by verskillende reëls pas

```python
re.findall(r"<.*>", "<b>foo</b>and<i>so on</i>")
# ['<b>foo</b>and<i>so on</i>']

re.findall(r"<.*?>", "<b>foo</b>and<i>so on</i>")
# ['<b>', '</b>', '<i>', '</i>']
```

### IterTools

**product**\
`from itertools import product` --> Cartesiese produk tussen 1 of meer iterables

```python
list(product([1, 2, 3], [3, 4]))
# [(1, 3), (1, 4), (2, 3), (2, 4), (3, 3), (3, 4)]

list(product([1, 2, 3], repeat=2))
# [(1, 1), (1, 2), (1, 3), (2, 1), (2, 2), (2, 3), (3, 1), (3, 2), (3, 3)]
```

**permutations**\
`from itertools import permutations` --> elke moontlike rangskikking

```python
list(permutations(['1', '2', '3']))
list(permutations('123', 2))
```

**kombinasies**\
`from itertools import combinations` --> alle moontlike kombinasies sonder herhaling

```python
list(combinations('123', 2))
# [('1', '2'), ('1', '3'), ('2', '3')]
```

**combinations_with_replacement**\
`from itertools import combinations_with_replacement`

```python
list(combinations_with_replacement('123', 2))
# [('1', '1'), ('1', '2'), ('1', '3'), ('2', '2'), ('2', '3'), ('3', '3')]
```

**batched**\
`from itertools import batched` --> beskikbaar in Python 3.12+, nuttig om groot bruteforce-kandidaatlyste of IOC-lêers in blokke op te deel

```python
list(batched(range(10), 4))
# [(0, 1, 2, 3), (4, 5, 6, 7), (8, 9)]
```

### Decorators

Decorator wat meet hoeveel tyd dit neem om ’n funksie uit te voer:

```python
from functools import wraps
import time


def timeme(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        print("Let's call our decorated function")
        start = time.time()
        result = func(*args, **kwargs)
        print(f"Execution time: {time.time() - start} seconds")
        return result

    return wrapper


@timeme
def decorated_func():
    print("Decorated func!")
```

As jy dit laat loop, sal jy iets soos die volgende sien:

```text
Let's call our decorated function
Decorated func!
Execution time: 4.79e-05 seconds
```

### Nuttige helpers uit die standaardbiblioteek vir pentesting

**Lêerstelsel-deurloop met `pathlib`** (`Path.walk()` is beskikbaar in Python 3.12+; gebruik `os.walk()` op ouer interpreters):

```python
from pathlib import Path

for root, dirs, files in Path(".").walk():
    if ".git" in dirs:
        dirs.remove(".git")
    for name in files:
        if name.endswith((".py", ".env", ".bak")):
            print(root / name)
```

**Voer opdragte veilig uit** (`shell=False` is by verstek gewoonlik wat jy wil hê):

```python
import subprocess

cp = subprocess.run(
    ["id"],
    capture_output=True,
    text=True,
    check=True,
)
print(cp.stdout)
```

As jy **moet** ’n shell command bou, quote eers elke aanvaller-beheerde token:

```python
import shlex
cmd = f"grep -R {shlex.quote(user_controlled)} /var/www"
```

**Tydelike lêers / gidse** (veiliger as hardgekodeerde `/tmp/foo`-paaie):

```python
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp) / "loot.txt"
    out.write_text("secret\n")
    print(out.read_text())
```

Vir HTTP-outomatisering, kyk na [hierdie ander bladsy oor Python-webversoeke](web-requests.md).

### Slaggate by argiefuitpak (belangrik vir gereedskap en lêerontleders)

Vanaf **Python 3.14** gebruik `tarfile.extract()` / `extractall()` by verstek die veiliger `data`-filter. In ouer Python-weergawes moet jy dit uitdruklik stel wanneer jy aanvaller-beheerde argiewe hanteer.<sup>[[1]](#references)[[2]](#references)</sup>

```python
import tarfile
import tempfile

with tempfile.TemporaryDirectory() as out:
    with tarfile.open("sample.tar.gz") as tf:
        tf.extractall(out, filter="data")
```

Selfs met `filter="data"` moet jy onbetroubare argiewe na ’n nuwe tydelike gids uitpak en valideer wat geskryf is voordat jy lêers na enige plek van belang skuif.

`zipfile.Path` is anders: dit **saniteer nie lêername vir jou nie**, dus moet jy paaie valideer voordat jy ZIP-lede uitpak wat deur ’n aanvaller beheer word:

```python
import os
import zipfile

base = os.path.abspath("/tmp/unzip")
with zipfile.ZipFile("sample.zip") as zf:
    for info in zf.infolist():
        final_path = os.path.abspath(os.path.join(base, info.filename))
        if os.path.commonpath([base, final_path]) != base:
            raise ValueError(f"Path traversal inside ZIP: {info.filename}")
        zf.extract(info, base)
```

### Gevaarlike primitiewe om te onthou

- `eval()` / `exec()` is **nie** sandboxes nie.
- `ast.literal_eval()` voer **nie** Python-kode uit nie, maar kan steeds misbruik word om geheue- / SVE-ontkenning van diens met aanvallerbeheerde invoer te veroorsaak.
- `pickle.loads()` is **nie veilig nie**; moenie ooit aanvallerbeheerde grepe unpickle nie.
- Vir meer gevorderde offensiewe truuks, kyk na [Omseiling van Python-sandboxes](bypass-python-sandboxes/README.md), [Python-interne leesgadgets](python-internal-read-gadgets.md) en [Python-deserialiserings](../../pentesting-web/deserialization/README.md).

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Python tarfile-dokumentasie](https://docs.python.org/3/library/tarfile.html)
- [2] [PEP 706 – Filter vir tarfile.extractall()](https://peps.python.org/pep-0706/)
- [3] [venv — Skep virtuele omgewings — Python 3.14-dokumentasie](https://docs.python.org/3/library/venv.html)
- [4] [Pakket: python3-venv — Ubuntu-pakkette](https://packages.ubuntu.com/noble/python/python3-venv)
- [5] [wheel 0.24.0 — PyPI](https://pypi.org/project/wheel/0.24.0/)
- [6] [wheel — PyPI](https://pypi.org/project/wheel/)
- [7] [Is setup.py verouderd? — Python Packaging User Guide](https://packaging.python.org/en/latest/discussions/setup-py-deprecated/)

{{#include ../../banners/hacktricks-training.md}}
