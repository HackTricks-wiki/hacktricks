# <span class="translation-source-anchor" id="very-basically-this-tool-will-help-us-to-find-values-for-variables-that-need-to-satisfy-some-conditions-and-calculating-them-by-hand-will-be-so-annoying-therefore-you-can-indicate-to-z3-the-conditions-the-variables-need-to-satisfy-and-it-will-find-some-values-if-possible"></span>简单来说，这个工具可以帮我们找到满足特定条件的变量值，而手动计算这些值会非常麻烦。因此，你可以告诉 Z3 这些变量需要满足哪些条件，它就会尽可能找到一些值。

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="basic-operations"></span>基本操作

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

## <span class="translation-source-anchor" id="printing-model"></span>打印模型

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

# <span class="translation-source-anchor" id="machine-arithmetic"></span>机器运算

现代 CPU 和主流编程语言使用定长位向量进行运算。Z3Py 通过位向量支持机器运算。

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

## <span class="translation-source-anchor" id="signedunsigned-numbers"></span>有符号数/无符号数

对于有符号和无符号位向量运算结果不同的情况，Z3 提供了相应的特殊有符号运算版本。在 Z3Py 中，运算符 `<`、`<=`、`>`、`>=`、`/`、`%` 和 `>>` 对应有符号版本。相应的无符号运算符有 `ULT`、`ULE`、`UGT`、`UGE`、`UDiv`、`URem` 和 `LShR`。<sup>[[1]](#references)</sup>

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

## <span class="translation-source-anchor" id="functions"></span>函数

算术等解释函数具有固定的标准解释。未解释函数和常量则具有最大的灵活性：它们可以采用任何与函数或常量约束一致的解释。<sup>[[1]](#references)</sup>

示例：`f` 对 `x` 连续应用两次后，结果又是 `x`；但 `f` 对 `x` 只应用一次时，结果与 `x` 不同。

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

# <span class="translation-source-anchor" id="reversing-oriented-patterns"></span>逆向分析中的模式

如果你需要对二进制文件进行完整的符号执行，而不是手动提升少数几个检查条件，可以查看 [Angr - 示例](angr/angr-examples.md)。在实践中，一种非常常见的工作流程是从反编译器输出或汇编代码中还原相关谓词，然后只在 Z3 中重建值得关注的算术或内存约束。

## <span class="translation-source-anchor" id="model-user-controlled-data-as-bytes-first"></span>首先将用户可控数据建模为字节

进行逆向分析时，通常最好先将每个输入字节表示为 `BitVec(..., 8)`，然后按照目标程序的实际方式重建字。这样可以保留回绕、有符号性错误、移位、循环移位和字节序问题。<sup>[[2]](#references)</sup>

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

将汇编代码或反编译代码转换为模型时，有用的辅助函数：

- `Concat`：从字节重建 16/32/64 位值
- `Extract`：比较高位/低位字，或模拟掩码/移位操作
- `ZeroExt` / `SignExt`：正确建模零扩展/符号扩展错误
- `LShR` / `RotateLeft` / `RotateRight`：常见于 crackme、哈希和混淆器

## <span class="translation-source-anchor" id="model-memoryregister-tables-with-arrays"></span>使用数组对内存/寄存器表建模

如果某项检查依赖于 `buf[i]`、查找表或模拟内存，使用 `Array` 通常比创建几十个独立变量更简洁。<sup>[[3]](#references)</sup>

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

当二进制程序在验证之前会先在内存中复制值，或者你想在不运行整个程序的情况下模拟几条 `mov`/`xor`/`add` 指令的效果时，这尤其方便。

## <span class="translation-source-anchor" id="incremental-solving-is-great-for-branch-triage"></span>增量求解非常适合排查分支

提取出基础约束后，可以使用 `push()` / `pop()`（或假设）测试其他分支，而不必每次都重新构建求解器：<sup>[[3]](#references)</sup>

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

这在重放从反编译器恢复的路径条件时很有用；如果你想快速确定是哪项比较导致模型变为 `unsat`，也同样适用。

## <span class="translation-source-anchor" id="optimize-for-nicer-payloads"></span>优化以获得更实用的载荷

模型可满足后，`Optimize()` 可以帮你得到更实用的解：例如，优先选择可打印字节、最小化校验和的一部分，或最大化某种结构，让恢复出的密码更容易输入或复制。<sup>[[3]](#references)</sup>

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

## <span class="translation-source-anchor" id="stringssequences-for-format-heavy-serials"></span>适用于格式要求较多的序列的字符串/序列

如果目标主要检查前缀、后缀、子串或类似正则表达式的结构，那么使用 `String`/`Seq` 约束可能比逐字节使用位向量更简单：<sup>[[3]](#references)</sup>

```python
from z3 import *

serial = String('serial')
s = Solver()
s.add(Length(serial) == 10)
s.add(PrefixOf(StringVal("HTB{"), serial))
s.add(SuffixOf(StringVal("}"), serial))
s.add(Contains(serial, StringVal("_")))
```

不过，一旦二进制程序开始对字符执行算术运算、循环移位、校验和计算或类型转换，通常最好改用 8 位位向量。

# <span class="translation-source-anchor" id="examples"></span>示例

## <span class="translation-source-anchor" id="sudoku-solver"></span>数独求解器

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

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Z3Py 示例指南（ericpony z3py-tutorial）](https://ericpony.github.io/z3py-tutorial/guide-examples.htm)
- [2] [Z3 指南——位向量理论（Microsoft z3guide）](https://microsoft.github.io/z3guide/)
- [3] [Z3 编程（Nikolaj Bjørner、Leonardo de Moura、Lev Nachmanson、Christoph Wintersteiger）](https://theory.stanford.edu/~nikolaj/programmingz3.html)

{{#include ../../banners/hacktricks-training.md}}
