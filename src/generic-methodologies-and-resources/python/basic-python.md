# Python básico

{{#include ../../banners/hacktricks-training.md}}

## Entornos virtuales y compilaciones de wheel (`venv`)

El módulo estándar `venv` de Python crea entornos virtuales; su script de activación POSIX es `<venv>/bin/activate`. Escribe `deactivate` para salir del entorno activo.<sup>[[3]](#references)</sup> En Ubuntu, el paquete `python3-venv` proporciona el módulo cuando no está instalado con el paquete base de Python.<sup>[[4]](#references)</sup>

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

En los flujos de trabajo antiguos basados en `setuptools` que usaban `setup.py bdist_wheel`, instalar `wheel` en el entorno activo proporcionaba el comando `bdist_wheel`.<sup>[[5]](#references)</sup> Las versiones actuales de `setuptools` ya no necesitan `wheel` para ese comando, y las recomendaciones actuales de empaquetado aconsejan usar `python -m build --wheel` en lugar de invocar `setup.py` directamente.<sup>[[6]](#references)[[7]](#references)</sup>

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

## Conceptos básicos de Python

### Información útil

Todos los ejemplos siguientes asumen **Python 3**, salvo que se indique explícitamente lo contrario.\
`range()` devuelve un objeto iterable en Python 3 (similar a `xrange()` en Python 2).\
La diferencia entre una **tupla** y una **lista** es que la **posición** de un valor en una tupla suele darle significado, mientras que una lista suele ser solo una secuencia ordenada de valores.

### Operaciones principales

Para elevar un número, se usa: `3**2` (no `3^2`)\
`2/3 == 0.666666...` en Python 3, mientras que `2//3 == 0` realiza una división entera.\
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
`dir(str)` = lista los métodos disponibles\
`help(str)` = definición de la clase `str`\
`"a".upper() == "A"`\
`"A".lower() == "a"`\
`"abc".capitalize() == "Abc"`\
`sum([1, 2, 3]) == 6`\
`sorted([1, 43, 5, 3, 21, 4]) == [1, 3, 4, 5, 21, 43]`

**Unir caracteres**\
`3 * 'a' == 'aaa'`\
`'a' + 'b' == 'ab'`\
`'a' + str(3) == 'a3'`\
`[1, 2, 3] + [4, 5] == [1, 2, 3, 4, 5]`

**Partes de una lista / cadena**\
`'abc'[0] == 'a'`\
`'abc'[-1] == 'c'`\
`'abc'[1:3] == 'bc'`\
`"qwertyuiop"[:-1] == 'qwertyuio'`

**Comentarios**\
`# One line comment`\
`""" Several lines comment """`

**Bucles**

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

### Bytes, hexadecimal y codificaciones

Esto es muy común en exploit-dev, reversing y CTFs:

```python
b"ABC".hex() == "414243"
bytes.fromhex("414243") == b"ABC"
int.from_bytes(b"\x41\x42\x43", "big") == 0x414243
(0x414243).to_bytes(3, "big") == b"ABC"
"admin".encode() == b"admin"
b"admin".decode() == "admin"
```

### Tuplas

`t1 = (1, '2', 'three')`\
`t2 = (5, 6)`\
`t3 = t1 + t2 == (1, '2', 'three', 5, 6)`\
`(4,)` = tupla de un elemento\
`d = ()` tupla vacía\
`d += (4,)` --> añadir a una tupla\
`# t1[1] = 'new value'` --> las tuplas son inmutables\
`list(t2) == [5, 6]` --> de tupla a lista

### Lista (array)

`d = []` vacía\
`a = [1, 2, 3]`\
`b = [4, 5]`\
`a + b == [1, 2, 3, 4, 5]`\
`b.append(6)` --> `b == [4, 5, 6]`\
`tuple(a) == (1, 2, 3)` --> de lista a tupla

### Diccionario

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

### Conjuntos

En los conjuntos no hay elementos repetidos.\
`myset = set(['a', 'b']) == {'a', 'b'}`\
`myset.add('c')` --> `{'a', 'b', 'c'}`\
`myset.add('a')` --> no cambia\
`myset.update([1, 2, 3])`\
`myset.discard(10)` --> si está presente, lo elimina; si no, no hace nada\
`myset.remove(10)` --> si no está presente, genera una excepción\
`myset2 = set([1, 2, 3, 4])`\
`myset.union(myset2)`\
`myset.intersection(myset2)`\
`myset.difference(myset2)`\
`myset.symmetric_difference(myset2)`\
`myset.pop()` --> obtiene un elemento arbitrario y lo elimina\
`myset.intersection_update(myset2)`\
`myset.difference_update(myset2)`\
`myset.symmetric_difference_update(myset2)`

### Clases

El método de `__lt__` será el que `sort()` / `sorted()` utilice para comparar objetos.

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

### map, zip, filter, lambda, sorted y one-liners

En **Python 3**, `map()` y `filter()` devuelven iteradores, así que conviértelos con `list()` si quieres imprimir todos los valores a la vez.

**Map** es como `[f(x) for x in iterable]`:

```python
list(map(tuple, [[1, 2, 3], [4, 5]]))
# [(1, 2, 3), (4, 5)]

list(map(lambda x: x % 3 == 0, [1, 2, 3, 4, 5, 6, 7, 8, 9]))
# [False, False, True, False, False, True, False, False, True]
```

**zip** se detiene cuando termina el iterable más corto:

```python
for f, b in zip(foo, bar):
    print(f, b)
```

**Lambda** se usa para definir una función:\
`(lambda x, y: x + y)(5, 3) == 8` --> usa lambda como una función simple\
`sorted(range(-5, 6), key=lambda x: x**2)` --> usa lambda para ordenar\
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

### Excepciones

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

Si la condición es falsa, se imprimirá la cadena.\
Recuerda que las instrucciones `assert` se pueden desactivar con `python -O`, así que no las uses para controlar el acceso ni validar entradas.

```python
def avg(grades, weights):
    assert len(grades) != 0, 'no grades data'
    assert len(grades) == len(weights), 'wrong number of grades'
```

### Generadores, yield

Un generador, en lugar de devolverlo todo de una vez, **produce** valores uno por uno. Esto es muy útil para wordlists enormes, herramientas de fuerza bruta o respuestas grandes.

```python
def my_gen(n):
    yield n
    yield n + 1
```

`g = my_gen(6)`\
`next(g) == 6`\
`next(g) == 7`\
`next(g)` --> `StopIteration`

### Expresiones regulares

```python
import re

re.search(r"\w", "hola").group() == "h"
re.findall(r"\w", "hola") == ['h', 'o', 'l', 'a']
re.findall(r"\w+(la)", "hola caracola") == ['la', 'la']
```

**Significados especiales:**\
`.` --> cualquier carácter excepto salto de línea\
`\w` --> `[a-zA-Z0-9_]`\
`\d` --> dígito\
`\s` --> carácter de espacio en blanco `[ \n\r\t\f]`\
`\S` --> carácter que no es espacio en blanco\
`^` --> empieza con\
`$` --> termina con\
`+` --> uno o más\
`*` --> 0 o más\
`?` --> 0 o 1 apariciones

**Opciones:**\
`re.search(pat, string, re.IGNORECASE)`\
`re.search(pat, string, re.DOTALL)` --> permite que el punto coincida con un salto de línea\
`re.search(pat, string, re.MULTILINE)` --> permite que `^` y `$` coincidan en distintas líneas

```python
re.findall(r"<.*>", "<b>foo</b>and<i>so on</i>")
# ['<b>foo</b>and<i>so on</i>']

re.findall(r"<.*?>", "<b>foo</b>and<i>so on</i>")
# ['<b>', '</b>', '<i>', '</i>']
```

### IterTools

**product**\
`from itertools import product` --> producto cartesiano entre 1 o más iterables

```python
list(product([1, 2, 3], [3, 4]))
# [(1, 3), (1, 4), (2, 3), (2, 4), (3, 3), (3, 4)]

list(product([1, 2, 3], repeat=2))
# [(1, 1), (1, 2), (1, 3), (2, 1), (2, 2), (2, 3), (3, 1), (3, 2), (3, 3)]
```

**permutations**\
`from itertools import permutations` --> todas las disposiciones posibles

```python
list(permutations(['1', '2', '3']))
list(permutations('123', 2))
```

**combinaciones**\
`from itertools import combinations` --> todas las combinaciones posibles sin repetición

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
`from itertools import batched` --> disponible en Python 3.12+, útil para dividir en bloques grandes listas de candidatos para bruteforce o archivos IOC

```python
list(batched(range(10), 4))
# [(0, 1, 2, 3), (4, 5, 6, 7), (8, 9)]
```

### Decoradores

Decorador que mide el tiempo que tarda en ejecutarse una función:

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

Si lo ejecutas, verás algo como lo siguiente:

```text
Let's call our decorated function
Decorated func!
Execution time: 4.79e-05 seconds
```

### Utilidades útiles de la biblioteca estándar para pentesting

**Recorrido del sistema de archivos con `pathlib`** (`Path.walk()` está disponible en Python 3.12+; usa `os.walk()` en intérpretes más antiguos):

```python
from pathlib import Path

for root, dirs, files in Path(".").walk():
    if ".git" in dirs:
        dirs.remove(".git")
    for name in files:
        if name.endswith((".py", ".env", ".bak")):
            print(root / name)
```

**Ejecuta comandos de forma segura** (`shell=False` suele ser lo que quieres por defecto):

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

Si **debes** construir un comando de shell, primero pon entre comillas cada token controlado por el atacante:

```python
import shlex
cmd = f"grep -R {shlex.quote(user_controlled)} /var/www"
```

**Archivos / directorios temporales** (más seguros que las rutas `/tmp/foo` codificadas de forma fija):

```python
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp) / "loot.txt"
    out.write_text("secret\n")
    print(out.read_text())
```

Para la automatización HTTP, consulta [esta otra página sobre solicitudes web en Python](web-requests.md).

### Consideraciones importantes sobre la extracción de archivos (para herramientas y analizadores de archivos)

A partir de **Python 3.14**, `tarfile.extract()` / `extractall()` usan el filtro `data`, más seguro, de forma predeterminada. En versiones anteriores de Python, debes configurarlo explícitamente al manejar archivos controlados por un atacante.<sup>[[1]](#references)[[2]](#references)</sup>

```python
import tarfile
import tempfile

with tempfile.TemporaryDirectory() as out:
    with tarfile.open("sample.tar.gz") as tf:
        tf.extractall(out, filter="data")
```

Incluso con `filter="data"`, extrae los archivos comprimidos que no sean de confianza en un directorio temporal nuevo y valida lo que se haya escrito antes de mover archivos a ubicaciones importantes.

`zipfile.Path` es diferente: **no sanitiza los nombres de archivo** por ti, así que valida las rutas antes de extraer miembros ZIP controlados por un atacante:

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

### Primitivas peligrosas que conviene recordar

- `eval()` / `exec()` **no** son sandboxes.
- `ast.literal_eval()` **no** ejecuta código Python, pero aun así puede usarse para provocar una denegación de servicio de memoria o CPU con entradas controladas por un atacante.
- `pickle.loads()` **no es seguro**; nunca deserialices bytes controlados por un atacante.
- Para conocer técnicas ofensivas más avanzadas, consulta [Bypass Python sandboxes](bypass-python-sandboxes/README.md), [Python internal read gadgets](python-internal-read-gadgets.md) y [Python deserializations](../../pentesting-web/deserialization/README.md).

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Documentación de tarfile de Python](https://docs.python.org/3/library/tarfile.html)
- [2] [PEP 706 – Filtro para tarfile.extractall()](https://peps.python.org/pep-0706/)
- [3] [venv — Creación de entornos virtuales — Documentación de Python 3.14](https://docs.python.org/3/library/venv.html)
- [4] [Paquete: python3-venv — Paquetes de Ubuntu](https://packages.ubuntu.com/noble/python/python3-venv)
- [5] [wheel 0.24.0 — PyPI](https://pypi.org/project/wheel/0.24.0/)
- [6] [wheel — PyPI](https://pypi.org/project/wheel/)
- [7] [¿Está obsoleto setup.py? — Guía del usuario de empaquetado de Python](https://packaging.python.org/en/latest/discussions/setup-py-deprecated/)

{{#include ../../banners/hacktricks-training.md}}
