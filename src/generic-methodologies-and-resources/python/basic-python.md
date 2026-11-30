# 기본 Python

{{#include ../../banners/hacktricks-training.md}}

## 가상 환경 및 wheel 빌드 (`venv`)

Python의 표준 `venv` 모듈은 가상 환경을 생성합니다. POSIX에서 활성화 스크립트는 `<venv>/bin/activate`이며, 활성 환경을 종료하려면 `deactivate`를 입력합니다.<sup>[[3]](#references)</sup> Ubuntu에서는 기본 Python 패키지에 모듈이 포함되어 있지 않은 경우 `python3-venv` 패키지가 해당 모듈을 제공합니다.<sup>[[4]](#references)</sup>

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

이전의 setuptools 기반 `setup.py bdist_wheel` 워크플로에서는 활성 환경에 `wheel`을 설치하면 `bdist_wheel` 명령을 사용할 수 있었습니다.<sup>[[5]](#references)</sup> 현재 setuptools 버전에서는 해당 명령에 `wheel`이 더 이상 필요하지 않으며, 최신 패키징 지침에서는 `setup.py`를 직접 실행하는 대신 `python -m build --wheel`을 권장합니다.<sup>[[6]](#references)[[7]](#references)</sup>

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

## Python Basics

### 유용한 정보

아래 예시는 별도로 명시하지 않는 한 **Python 3**을 기준으로 합니다.\
Python 3에서 `range()`는 iterable 객체를 반환합니다(Python 2의 `xrange()`와 유사).\
**tuple**과 **list**의 차이는 tuple에서는 값의 **위치**가 보통 의미를 가지지만, list는 대개 값이 순서대로 나열된 것에 불과하다는 점입니다.

### 주요 연산

숫자를 거듭제곱하려면 `3**2`를 사용합니다(`3^2`가 아님).\
Python 3에서 `2/3 == 0.666666...`이며, `2//3 == 0`은 정수 나눗셈을 수행합니다.\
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
`dir(str)` = 사용 가능한 메서드 목록\
`help(str)` = `str` 클래스의 정의\
`"a".upper() == "A"`\
`"A".lower() == "a"`\
`"abc".capitalize() == "Abc"`\
`sum([1, 2, 3]) == 6`\
`sorted([1, 43, 5, 3, 21, 4]) == [1, 3, 4, 5, 21, 43]`

**문자 결합**\
`3 * 'a' == 'aaa'`\
`'a' + 'b' == 'ab'`\
`'a' + str(3) == 'a3'`\
`[1, 2, 3] + [4, 5] == [1, 2, 3, 4, 5]`

**list / 문자열의 일부**\
`'abc'[0] == 'a'`\
`'abc'[-1] == 'c'`\
`'abc'[1:3] == 'bc'`\
`"qwertyuiop"[:-1] == 'qwertyuio'`

**주석**\
`# One line comment`\
`""" Several lines comment """`

**반복문**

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

### 바이트, 16진수 및 인코딩

exploit-dev, reversing 및 CTF에서 매우 흔합니다:

```python
b"ABC".hex() == "414243"
bytes.fromhex("414243") == b"ABC"
int.from_bytes(b"\x41\x42\x43", "big") == 0x414243
(0x414243).to_bytes(3, "big") == b"ABC"
"admin".encode() == b"admin"
b"admin".decode() == "admin"
```

### 튜플

`t1 = (1, '2', 'three')`\
`t2 = (5, 6)`\
`t3 = t1 + t2 == (1, '2', 'three', 5, 6)`\
`(4,)` = 단일 항목 튜플\
`d = ()` 빈 튜플\
`d += (4,)` --> 튜플에 추가\
`# t1[1] = 'new value'` --> 튜플은 변경할 수 없음\
`list(t2) == [5, 6]` --> 튜플에서 리스트로

### 리스트 (배열)

`d = []` 빈 리스트\
`a = [1, 2, 3]`\
`b = [4, 5]`\
`a + b == [1, 2, 3, 4, 5]`\
`b.append(6)` --> `b == [4, 5, 6]`\
`tuple(a) == (1, 2, 3)` --> 리스트에서 튜플로

### 딕셔너리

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

### 집합

집합에는 중복 항목이 없습니다.\
`myset = set(['a', 'b']) == {'a', 'b'}`\
`myset.add('c')` --> `{'a', 'b', 'c'}`\
`myset.add('a')` --> 변경 없음\
`myset.update([1, 2, 3])`\
`myset.discard(10)` --> 있으면 제거하고, 없으면 아무것도 하지 않음\
`myset.remove(10)` --> 없으면 예외 발생\
`myset2 = set([1, 2, 3, 4])`\
`myset.union(myset2)`\
`myset.intersection(myset2)`\
`myset.difference(myset2)`\
`myset.symmetric_difference(myset2)`\
`myset.pop()` --> 임의의 항목을 가져와 제거\
`myset.intersection_update(myset2)`\
`myset.difference_update(myset2)`\
`myset.symmetric_difference_update(myset2)`

### 클래스

`__lt__`의 메서드는 `sort()` / `sorted()`가 객체를 비교할 때 사용됩니다.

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

### map, zip, filter, lambda, sorted 및 한 줄 코드

**Python 3**에서 `map()`과 `filter()`는 iterator를 반환하므로, 모든 값을 한 번에 출력하려면 `list()`로 변환하세요.

**Map**은 `[f(x) for x in iterable]`과 같습니다:

```python
list(map(tuple, [[1, 2, 3], [4, 5]]))
# [(1, 2, 3), (4, 5)]

list(map(lambda x: x % 3 == 0, [1, 2, 3, 4, 5, 6, 7, 8, 9]))
# [False, False, True, False, False, True, False, False, True]
```

**zip**은 더 짧은 iterable이 끝나면 멈춥니다:

```python
for f, b in zip(foo, bar):
    print(f, b)
```

**Lambda**는 함수를 정의하는 데 사용됩니다:\
`(lambda x, y: x + y)(5, 3) == 8` --> lambda를 간단한 함수로 사용\
`sorted(range(-5, 6), key=lambda x: x**2)` --> lambda를 정렬에 사용\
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

### 예외 처리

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

조건이 false이면 문자열이 출력됩니다.\
`assert` 문은 `python -O`로 비활성화할 수 있으므로 접근 제어나 입력 검증에 사용하지 마세요.

```python
def avg(grades, weights):
    assert len(grades) != 0, 'no grades data'
    assert len(grades) == len(weights), 'wrong number of grades'
```

### 제너레이터, yield

제너레이터는 모든 값을 한 번에 반환하는 대신 값을 하나씩 **yield**합니다. 이는 방대한 wordlist, bruteforcer 또는 대규모 응답을 처리할 때 매우 유용합니다.

```python
def my_gen(n):
    yield n
    yield n + 1
```

`g = my_gen(6)`\
`next(g) == 6`\
`next(g) == 7`\
`next(g)` --> `StopIteration`

### 정규 표현식

```python
import re

re.search(r"\w", "hola").group() == "h"
re.findall(r"\w", "hola") == ['h', 'o', 'l', 'a']
re.findall(r"\w+(la)", "hola caracola") == ['la', 'la']
```

**특수 의미:**\
`.` --> 줄바꿈 문자를 제외한 모든 문자\
`\w` --> `[a-zA-Z0-9_]`\
`\d` --> 숫자\
`\s` --> 공백 문자 `[ \n\r\t\f]`\
`\S` --> 공백이 아닌 문자\
`^` --> 문자열의 시작\
`$` --> 문자열의 끝\
`+` --> 하나 이상\
`*` --> 0개 이상\
`?` --> 0개 또는 1개

**옵션:**\
`re.search(pat, string, re.IGNORECASE)`\
`re.search(pat, string, re.DOTALL)` --> 점이 줄바꿈 문자와 일치하도록 허용\
`re.search(pat, string, re.MULTILINE)` --> `^`와 `$`가 여러 줄에서 일치하도록 허용

```python
re.findall(r"<.*>", "<b>foo</b>and<i>so on</i>")
# ['<b>foo</b>and<i>so on</i>']

re.findall(r"<.*?>", "<b>foo</b>and<i>so on</i>")
# ['<b>', '</b>', '<i>', '</i>']
```

### IterTools

**product**\
`from itertools import product` --> 1개 이상의 iterable 간의 데카르트 곱

```python
list(product([1, 2, 3], [3, 4]))
# [(1, 3), (1, 4), (2, 3), (2, 4), (3, 3), (3, 4)]

list(product([1, 2, 3], repeat=2))
# [(1, 1), (1, 2), (1, 3), (2, 1), (2, 2), (2, 3), (3, 1), (3, 2), (3, 3)]
```

**permutations**\
`from itertools import permutations` --> 가능한 모든 배열

```python
list(permutations(['1', '2', '3']))
list(permutations('123', 2))
```

**조합**\
`from itertools import combinations` --> 중복 없이 가능한 모든 조합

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
`from itertools import batched` --> Python 3.12 이상에서 사용 가능하며, 큰 bruteforce 후보 목록이나 IOC 파일을 청크 단위로 나눌 때 유용함.

```python
list(batched(range(10), 4))
# [(0, 1, 2, 3), (4, 5, 6, 7), (8, 9)]
```

### Decorators

함수를 실행하는 데 걸리는 시간을 측정하는 Decorator:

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

실행하면 다음과 같은 내용을 볼 수 있습니다:

```text
Let's call our decorated function
Decorated func!
Execution time: 4.79e-05 seconds
```

### pentesting에 유용한 표준 라이브러리 도우미

**`pathlib`을 사용한 파일 시스템 탐색** (`Path.walk()`는 Python 3.12 이상에서 사용할 수 있습니다. 이전 인터프리터에서는 `os.walk()`를 사용하세요):

```python
from pathlib import Path

for root, dirs, files in Path(".").walk():
    if ".git" in dirs:
        dirs.remove(".git")
    for name in files:
        if name.endswith((".py", ".env", ".bak")):
            print(root / name)
```

**명령을 안전하게 실행하기** (`shell=False`가 일반적으로 기본값으로 적절합니다):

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

셸 명령을 **반드시** 구성해야 한다면, 공격자가 제어하는 각 토큰을 먼저 인용부호로 감싸세요:

```python
import shlex
cmd = f"grep -R {shlex.quote(user_controlled)} /var/www"
```

**임시 파일 / 디렉터리** (하드코딩된 `/tmp/foo` 경로보다 안전함):

```python
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp) / "loot.txt"
    out.write_text("secret\n")
    print(out.read_text())
```

HTTP 자동화를 위해서는 [Python 웹 요청에 관한 다른 페이지](web-requests.md)를 확인하세요.

### Archive 추출 시 주의사항 (도구 및 파일 파서에 중요)

**Python 3.14**부터 `tarfile.extract()` / `extractall()`은 기본적으로 더 안전한 `data` 필터를 사용합니다. 이전 Python 버전에서는 공격자가 제어하는 아카이브를 처리할 때 이 필터를 명시적으로 설정해야 합니다.<sup>[[1]](#references)[[2]](#references)</sup>

```python
import tarfile
import tempfile

with tempfile.TemporaryDirectory() as out:
    with tarfile.open("sample.tar.gz") as tf:
        tf.extractall(out, filter="data")
```

`filter="data"`를 사용하더라도 신뢰할 수 없는 아카이브는 새 임시 디렉터리에 압축을 풀고, 파일을 중요한 위치로 옮기기 전에 생성된 파일을 검증하세요.

`zipfile.Path`는 다릅니다. 파일 이름을 **자동으로 정리하지 않으므로**, 공격자가 제어하는 ZIP 멤버의 압축을 풀기 전에 경로를 검증하세요:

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

### 기억해야 할 위험한 기본 요소

- `eval()` / `exec()`는 **샌드박스가 아닙니다**.
- `ast.literal_eval()`은 Python 코드를 실행하지 **않지만**, 공격자가 제어하는 입력으로 메모리 / CPU 서비스 거부 공격을 유발할 수 있습니다.
- `pickle.loads()`는 **안전하지 않습니다**. 공격자가 제어하는 바이트를 역직렬화하지 마세요.
- 더 심층적인 offensive 기법은 [Bypass Python sandboxes](bypass-python-sandboxes/README.md), [Python internal read gadgets](python-internal-read-gadgets.md), [Python deserializations](../../pentesting-web/deserialization/README.md)를 확인하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Python tarfile 문서](https://docs.python.org/3/library/tarfile.html)
- [2] [PEP 706 – tarfile.extractall()용 필터](https://peps.python.org/pep-0706/)
- [3] [venv — 가상 환경 생성 — Python 3.14 문서](https://docs.python.org/3/library/venv.html)
- [4] [패키지: python3-venv — Ubuntu 패키지](https://packages.ubuntu.com/noble/python/python3-venv)
- [5] [wheel 0.24.0 — PyPI](https://pypi.org/project/wheel/0.24.0/)
- [6] [wheel — PyPI](https://pypi.org/project/wheel/)
- [7] [setup.py는 더 이상 사용되지 않나요? — Python 패키징 사용자 가이드](https://packaging.python.org/en/latest/discussions/setup-py-deprecated/)

{{#include ../../banners/hacktricks-training.md}}
