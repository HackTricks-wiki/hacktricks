# Angr

{{#include ../../../banners/hacktricks-training.md}}

このチートシートの一部は[angrのドキュメント](https://docs.angr.io/_/downloads/en/stable/pdf/)に基づいています。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="installation"></span>インストール

```bash
sudo apt-get install python3-dev libffi-dev build-essential
python3 -m pip install --user virtualenv
python3 -m venv ang
source ang/bin/activate
pip install angr
```

## <span class="translation-source-anchor" id="basic-actions"></span>基本的な操作

```python
import angr
import monkeyhex # this will format numerical results in hexadecimal
#Load binary
proj = angr.Project('/bin/true')

#BASIC BINARY DATA
proj.arch #Get arch "<Arch AMD64 (LE)>"
proj.arch.name #'AMD64'
proj.arch.memory_endness #'Iend_LE'
proj.entry #Get entrypoint "0x4023c0"
proj.filename #Get filename "/bin/true"

#There are specific options to load binaries
#Usually you won't need to use them but you could
angr.Project('examples/fauxware/fauxware', main_opts={'backend': 'blob', 'arch': 'i386'}, lib_opts={'libc.so.6': {'backend': 'elf'}})
```

## <span class="translation-source-anchor" id="loaded-and-main-object-information"></span>ロード済みオブジェクトとメインオブジェクトの情報

### <span class="translation-source-anchor" id="loaded-data"></span>ロード済みデータ

```python
#LOADED DATA
proj.loader #<Loaded true, maps [0x400000:0x5004000]>
proj.loader.min_addr #0x400000
proj.loader.max_addr #0x5004000
proj.loader.all_objects #All loaded
proj.loader.shared_objects #Loaded binaries
"""
OrderedDict([('true', <ELF Object true, maps [0x400000:0x40a377]>),
             ('libc.so.6',
              <ELF Object libc-2.31.so, maps [0x500000:0x6c4507]>),
             ('ld-linux-x86-64.so.2',
              <ELF Object ld-2.31.so, maps [0x700000:0x72c177]>),
             ('extern-address space',
              <ExternObject Object cle##externs, maps [0x800000:0x87ffff]>),
             ('cle##tls',
              <ELFTLSObjectV2 Object cle##tls, maps [0x900000:0x91500f]>)])
"""
proj.loader.all_elf_objects #Get all ELF objects loaded (Linux)
proj.loader.all_pe_objects #Get all binaries loaded (Windows)
proj.loader.find_object_containing(0x400000)#Get object loaded in an address "<ELF Object fauxware, maps [0x400000:0x60105f]>"
```

### <span class="translation-source-anchor" id="main-object"></span>メインオブジェクト

```python
#Main Object (main binary loaded)
obj = proj.loader.main_object #<ELF Object true, maps [0x400000:0x60721f]>
obj.execstack #"False" Check for executable stack
obj.pic #"True" Check PIC
obj.imports #Get imports
obj.segments #<Regions: [<ELFSegment flags=0x5, relro=0x0, vaddr=0x400000, memsize=0xa74, filesize=0xa74, offset=0x0>, <ELFSegment flags=0x4, relro=0x1, vaddr=0x600e28, memsize=0x1d8, filesize=0x1d8, offset=0xe28>, <ELFSegment flags=0x6, relro=0x0, vaddr=0x601000, memsize=0x60, filesize=0x50, offset=0x1000>]>
obj.find_segment_containing(obj.entry) #Get segment by address
obj.sections #<Regions: [<Unnamed | offset 0x0, vaddr 0x0, size 0x0>, <.interp | offset 0x238, vaddr 0x400238, size 0x1c>, <.note.ABI-tag | offset 0x254, vaddr 0x400254, size 0x20>, <.note.gnu.build-id ...
obj.find_section_containing(obj.entry) #Get section by address
obj.plt['strcmp'] #Get plt address of a funcion (0x400550)
obj.reverse_plt[0x400550] #Get function from plt address ('strcmp')
```

### <span class="translation-source-anchor" id="symbols-and-relocations"></span>シンボルと再配置

```python
strcmp = proj.loader.find_symbol('strcmp') #<Symbol "strcmp" in libc.so.6 at 0x1089cd0>

strcmp.name #'strcmp'
strcmp.owne #<ELF Object libc-2.23.so, maps [0x1000000:0x13c999f]>
strcmp.rebased_addr #0x1089cd0
strcmp.linked_addr #0x89cd0
strcmp.relative_addr #0x89cd0
strcmp.is_export #True, as 'strcmp' is a function exported by libc

#Get strcmp from the main object
main_strcmp = proj.loader.main_object.get_symbol('strcmp')
main_strcmp.is_export #False
main_strcmp.is_import #True
main_strcmp.resolvedby #<Symbol "strcmp" in libc.so.6 at 0x1089cd0>
```

### <span class="translation-source-anchor" id="blocks"></span>ブロック

```python
#Blocks
block = proj.factory.block(proj.entry) #Get the block of the entrypoint fo the binary
block.pp() #Print disassembly of the block
block.instructions #"0xb" Get number of instructions
block.instruction_addrs #Get instructions addresses "[0x401670, 0x401672, 0x401675, 0x401676, 0x401679, 0x40167d, 0x40167e, 0x40167f, 0x401686, 0x40168d, 0x401694]"
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>動的解析

### <span class="translation-source-anchor" id="simulation-manager-states"></span>シミュレーションマネージャーと状態

```python
#Live States
#This is useful to modify content in a live analysis
state = proj.factory.entry_state()
state.regs.rip #Get the RIP
state.mem[proj.entry].int.resolved #Resolve as a C int (BV)
state.mem[proj.entry].int.concreteved #Resolve as python int
state.regs.rsi = state.solver.BVV(3, 64) #Modify RIP
state.mem[0x1000].long = 4 #Modify mem

#Other States
project.factory.entry_state()
project.factory.blank_state() #Most of its data left uninitialized
project.factory.full_init_statetate() #Execute through any initializers that need to be run before the main binary's entry point
project.factory.call_state() #Ready to execute a given function.

#Simulation manager
#The simulation manager stores all the states across the execution of the binary
simgr = proj.factory.simulation_manager(state) #Start
simgr.step() #Execute one step
simgr.active[0].regs.rip #Get RIP from the last state
```

### <span class="translation-source-anchor" id="calling-functions"></span>関数の呼び出し

- 引数のリストは`args`を介して、環境変数の辞書は`env`を介して、`entry_state`および`full_init_state`に渡せます。これらの構造体の値には文字列またはビットベクトルを指定でき、シミュレートされた実行の引数および環境変数として状態にシリアライズされます。デフォルトの`args`は空のリストです。そのため、解析対象のプログラムが少なくとも`argv[0]`を必要とする場合は、必ず指定してください。!
- `argc`をシンボリックにしたい場合は、`entry_state`および`full_init_state`のコンストラクターに、シンボリックビットベクトルを`argc`として渡せます。ただし、注意が必要です。こうする場合は、argcの値が`args`に渡した引数の数を超えないよう、結果の状態に制約も追加してください。
- コール状態を使うには、`.call_state(addr, arg1, arg2, ...)`の形式で呼び出します。ここで`addr`は呼び出す関数のアドレス、`argN`はその関数のN番目の引数で、Pythonの整数、文字列、配列、またはビットベクトルとして指定します。メモリを確保してオブジェクトへのポインターを実際に渡したい場合は、PointerWrapperでラップします。例：`angr.PointerWrapper("point to me!")`。このAPIの結果は少し予測しにくいことがありますが、現在改善に取り組んでいます。

### <span class="translation-source-anchor" id="bitvectors"></span>ビットベクトル

```python
#BitVectors
state = proj.factory.entry_state()
bv = state.solver.BVV(0x1234, 32) #Create BV of 32bits with the value "0x1234"
state.solver.eval(bv) #Convert BV to python int
bv.zero_extend(30) #Will add 30 zeros on the left of the bitvector
bv.sign_extend(30) #Will add 30 zeros or ones on the left of the BV extending the sign
```

### <span class="translation-source-anchor" id="symbolic-bitvectors--constraints"></span>シンボリックビットベクトルと制約

```python
x = state.solver.BVS("x", 64) #Symbolic variable BV of length 64
y = state.solver.BVS("y", 64)

#Symbolic oprations
tree = (x + 1) / (y + 2)
tree #<BV64 (x_9_64 + 0x1) / (y_10_64 + 0x2)>
tree.op #'__floordiv__' Access last operation
tree.args #(<BV64 x_9_64 + 0x1>, <BV64 y_10_64 + 0x2>)
tree.args[0].op #'__add__' Access of dirst arg
tree.args[0].args #(<BV64 x_9_64>, <BV64 0x1>)
tree.args[0].args[1].op #'BVV'
tree.args[0].args[1].args #(1, 64)

#Symbolic constraints solver
state = proj.factory.entry_state() #Get a fresh state without constraints
input = state.solver.BVS('input', 64)
operation = (((input + 4) * 3) >> 1) + input
output = 200
state.solver.add(operation == output)
state.solver.eval(input) #0x3333333333333381
state.solver.add(input < 2**32)
state.satisfiable() #False

#Solver solutions
solver.eval(expression) #one possible solution
solver.eval_one(expression) # One solution, or raise an error if more than one solution is possible.
solver.eval_upto(expression, n) #n solutions to the given expression, returning fewer than n if fewer than n are possible.
solver.eval_atleast(expression, n) # n solutions, raising an error if fewer than n are possible.
solver.eval_exact(expression, n) # n solutions, raising an error unless exactly n are possible.
solver.min(expression) #minimum possible solution to the given expression.
solver.max(expression) #maximum possible solution to the given expression.
```

### <span class="translation-source-anchor" id="hooking"></span>フック

```python
>>> stub_func = angr.SIM_PROCEDURES['stubs']['ReturnUnconstrained'] # this is a CLASS
>>> proj.hook(0x10000, stub_func())  # hook with an instance of the class

>>> proj.is_hooked(0x10000)            # these functions should be pretty self-explanitory
True
>>> proj.hooked_by(0x10000)
<ReturnUnconstrained>
>>> proj.unhook(0x10000)

>>> @proj.hook(0x20000, length=5)
... def my_hook(state):
...     state.regs.rax = 1

>>> proj.is_hooked(0x20000)
True
```

さらに、シンボル名を第1引数として指定して`proj.hook_symbol(name, hook)`を使うと、そのシンボルが存在するアドレスにフックを設定できます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examples"></span>例

実践的なパス探索、入力のモデリング、関数フック、入力によって制御される命令ポインターの確認については、[angrの例](angr-examples.md)を参照してください。



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [angrのドキュメント](https://docs.angr.io/_/downloads/en/stable/pdf/)
{{#include ../../../banners/hacktricks-training.md}}
