# <span class="translation-source-anchor" id="fuzzing-methodology"></span>模糊测试方法论

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mutational-grammar-fuzzing-coverage-vs-semantics"></span>变异式语法模糊测试：覆盖率与语义

在**变异式语法模糊测试**中，输入会在保持**语法有效**的同时进行变异。在覆盖率引导模式下，只有触发**新覆盖率**的样本才会保存为语料库种子。对于**语言类目标**（解析器、解释器、引擎），这种方式可能会漏掉需要**语义/数据流链**的漏洞，即一个结构的输出成为另一个结构的输入。<sup>[[1]](#references)</sup>

**失效模式：** 模糊测试器找到的种子分别触发了`document()`和`generate-id()`（或类似原语），但**未能保留串联的数据流**，因此，更接近触发漏洞的样本因为没有增加覆盖率而被丢弃。存在**3 个或更多相互依赖的步骤**时，随机重组的成本会变高，而覆盖率反馈又无法引导搜索。<sup>[[1]](#references)</sup>

**启示：** 对于依赖关系复杂的语法，可以考虑**结合变异式与生成式阶段**，或在生成时偏向**函数链式调用**模式（而不只是关注覆盖率）。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="corpus-diversity-pitfalls"></span>语料库多样性陷阱

覆盖率引导的变异策略是**贪心的**：一旦样本带来新覆盖率，就会立即保存，通常会保留大量未变更的区域。随着时间推移，语料库会充斥**近似重复项**，结构多样性也会降低。过于激进的最小化可能会移除有用的上下文，因此一种实用的折中方案是进行**语法感知的最小化**，并在达到**最小令牌数阈值**后停止（减少噪声，同时保留足够的周边结构，使其仍适合变异）。<sup>[[1]](#references)</sup>

变异式模糊测试的一条实用语料库规则是：与其收集大量近似重复项，不如**优先保留一小组结构各异且覆盖率最高的种子**。实际操作通常包括以下几点。<sup>[[1]](#references)[[3]](#references)</sup>

- 从**真实世界样本**开始（公开语料库、爬取数据、捕获的流量，以及目标生态系统中的文件集）。
- 使用**基于覆盖率的语料库最小化**来提炼样本，而不是保留每个有效样本。
- 确保种子**足够小**，让变异落在有意义的字段上，而不是把大部分运行周期耗费在无关字节上。
- 在对测试框架或插桩进行重大更改后，重新运行语料库最小化，因为可达性发生变化时，“最佳”语料库也会随之改变。

## <span class="translation-source-anchor" id="large-generated-programs-and-timeout-bias"></span>大型生成程序与超时偏差

对于编译器和解释器模糊测试，输入可能需要跨过**生成代码大小阈值**，而不只是触发新的解析器分支。在 V8 的[异常处理程序偏移量示例](../binary-exploitation/chrome-exploiting.md#exception-handler-offsets-narrower-than-maximum-bytecode-size)中，有效测试用例需要超过 256 MiB 的字节码，截断的处理程序偏移量问题才会显现。重复使用`yield*`结构可以达到该边界，但在调试版本上编译测试用例需要几秒钟。即使语法覆盖率很高，偏好小输入和较短执行超时的策略也可能不利于发现这类问题。审查打包偏移量或其他对长度敏感的元数据时，应分别考虑大小阈值和超时策略；这项测试活动建议是根据所报告的失效模式推断得出的。<sup>[[29]](#references)</sup>

## <span class="translation-source-anchor" id="comparison-aware-mutation-for-magic-values"></span>针对魔数的比较感知变异

模糊测试器陷入瓶颈的常见原因并非语法，而是**难以通过的比较**：魔数、长度检查、枚举字符串、校验和，或由`memcmp`、switch 表或级联比较保护的解析器分派值。纯随机变异会浪费大量时间，逐字节猜测这些值。

对于这类目标，请使用**比较跟踪**（例如 AFL++ `CMPLOG`／Redqueen 风格的工作流），让模糊测试器观察失败比较的操作数，并据此调整变异方向，使其更可能满足比较条件。<sup>[[3]](#references)</sup>

```bash
./configure --cc=afl-clang-fast
make
cp ./target ./target.afl

make clean
AFL_LLVM_CMPLOG=1 ./configure --cc=afl-clang-fast
make
cp ./target ./target.cmplog

afl-fuzz -i in -o out -c ./target.cmplog -- ./target.afl @@
```

**实用提示：**

- 当目标将深层逻辑隐藏在**文件签名**、**协议动词**、**类型标签**或**依赖版本的功能位**之后时，这种方法尤其有用。
- 将其与从真实样本、协议规范或调试日志中提取的**字典**配合使用。包含语法标记、块名称、动词和分隔符的小型字典，往往比庞大的通用词表更有价值。
- 如果目标会执行许多顺序检查，先解决最早出现的“魔数”比较，然后再次精简由此得到的语料库，让后续阶段从已经有效的前缀开始。

## <span class="translation-source-anchor" id="fuzzing-file-apis-that-hide-a-filename-language"></span>对隐藏文件名语言的文件 API 进行模糊测试

名为`filename`、`path`或`URL`的参数，可能是解释器的入口，而不是按字面查找文件。例如，CFITSIO 扩展文件名语法（EFS）会在返回打开的对象之前，对方括号括起的选择器、行／像素表达式、计算列、直方图和变换进行求值；某些形式还会创建临时副本。映射攻击面时，将每个打开／导入 API 分类为**字面路径**或**解释路径**，然后对应用实际调用的生产入口进行模糊测试。<sup>[[20]](#references)[[22]](#references)</sup>

有关由此产生的 SSRF、文件复制和协议处理程序原语，以及更安全的字面路径 API，请参阅[作为 SSRF／文件原语的文件名迷你语言](../pentesting-web/ssrf-server-side-request-forgery/index.html#filename-mini-languages-as-ssrffile-primitives-cfitsio-efs)。<sup>[[20]](#references)</sup>

### <span class="translation-source-anchor" id="keep-the-backing-object-separate-from-the-fuzzed-program"></span>将后备对象与被模糊测试的程序分开

当语法位于文件名后缀中时，只修改所引用文件的字节会漏掉解析器。另一种做法是编写一个小型测试 harness，将每个测试用例作为字符串读取，并传给解释型打开 API；CFITSIO 测试活动通过以只读模式调用`fits_open_file()`，覆盖了大多数 EFS 解析器和求值器。单独保留有效的后备文件，以便变异可以专注于选择器／表达式语言，而不必不断破坏基础路径。<sup>[[22]](#references)</sup>

使用能够分别触达不同语法类别的种子，然后结合规范和词法分析器／解析器源码，提取一个精简字典。如果覆盖率陷入瓶颈，且输入反复在同一语法错误路径中失败，请保留有效前缀，并添加分隔符、运算符、关键字、函数名和有代表性的字段名，而不是单纯增加随机变异时间。<sup>[[22]](#references)</sup>

使用语法字典运行测试 harness，例如：<sup>[[3]](#references)[[22]](#references)</sup>

```bash
afl-fuzz -i filename-seeds -o out -x filename-language.dict -- ./filename-harness @@
```

### <span class="translation-source-anchor" id="contain-read-only-harness-side-effects"></span>限制“只读”测试 harness 的副作用

库的只读标志并不能保证测试用例没有副作用：文件名语言可能会重写输入、创建输出文件或生成临时对象。CFITSIO 测试活动最初会销毁种子文件，并在文件系统中留下意外文件，因此必须进行清理和隔离。<sup>[[22]](#references)</sup>

- 为每个工作进程分配一个可随时丢弃的工作目录和专属临时目录。
- 提供规范后备文件的副本；绝不要让目标程序修改语料库中唯一的那份副本。
- 除非远程后端是预期测试目标，否则应禁用网络访问，并使用容器、挂载命名空间或等效沙箱限制可写路径。
- 每次执行或工作批次后重置目录，并将意外的文件系统变更视为额外发现。

### <span class="translation-source-anchor" id="crash-to-patch-to-fuzz-loop"></span>崩溃→修补→模糊测试循环

修复前先对崩溃进行聚类，避免成千上万个产物变成成千上万个修补任务。在 CFITSIO 评估中，AFLTriage 将初始崩溃集缩减为少数几个根本原因；由此形成的公告展示了多种不同故障，包括目标大小检查错误、`realloc()` 后的陈旧指针、算术故障以及不安全的解析器清理路径。<sup>[[21]](#references)[[22]](#references)</sup>

1. 为每个簇精简出一个有代表性的输入，并在 AddressSanitizer 下复现。
2. 记录确切的故障访问、源代码位置、分配/释放历史，以及导致不变量失效的解析器状态。
3. 应用一个范围严格受限的候选补丁，并使用相同的覆盖率和消毒器检测配置重新构建。
4. 重放原始复现用例**以及该簇中的每个输入**；同时启用泄漏检测，因为内存安全修复可能会破坏错误路径上的所有权处理。
5. 使用真实文件运行功能测试，然后从累积的队列继续（或者，如果引擎要求二进制文件更改后使用全新的输出目录，就重新导入该队列）。
6. 重复此过程：移除第一个浅层崩溃后，现有种子往往就能进入更深层的解析器状态。

向 LLM 提供崩溃输入、消毒器报告、测试框架和相关源代码，可以加快步骤 2，并协助起草步骤 3，但其补丁仍不可信。是否接受修复，应由消毒器重放和回归测试关卡决定，而不是模型的解释。<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="richer-feedback-when-edge-coverage-collapses-different-paths"></span>用更丰富的反馈区分边覆盖率无法区分的路径

常规边覆盖率无法区分两种执行：它们经过同一个辅助函数，却来自不同调用者，或者在函数内部采取了不同的分支组合。这在共享解码器、协议分发器和解释器辅助函数中尤为重要，因为到达某条边的**路径**会决定当前活动状态。天真地跟踪每个调用上下文也很危险：覆盖率映射和队列可能会急剧膨胀。因此，上下文敏感模糊测试研究建议只细化有希望的上下文，而不是将整个调用图都视为上下文敏感。<sup>[[14]](#references)</sup>

近期的 AFL++ 构建版本除了提供常规边覆盖率外，还支持**基于 Ball-Larus 的逐函数路径覆盖率**。它会为函数中的每条无环路径分配一个特征；循环回边会被移除，因此这种反馈可以区分分支组合，但**无法区分循环迭代次数**。从宽松的级别 `1` 开始，然后仅对可疑的解析器/状态机代码启用更严格的模式，因为路径数量可能呈指数级增长。<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-fast
export CXX=afl-clang-fast++
export AFL_LLVM_PATH=1                 # 1=relaxed, 2=restricted, 3=strict
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

对于从多个安全相关位置调用的辅助函数，LTO 模式可以将每条函数路径与其直接调用点组合起来：<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-lto
export CXX=afl-clang-lto++
export AFL_LLVM_LTO_CALLER=1
export AFL_LLVM_LTO_PATH=1
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

**活动指南：** 谨慎应用更丰富的反馈，并监控其对覆盖率映射/队列的开销。<sup>[[13]](#references)[[14]](#references)</sup>

- 并行运行一个普通的边覆盖率实例；只有在额外的队列/映射开销不会影响每秒执行次数时，更丰富的反馈才有用。
- 使用 `AFL_LLVM_ALLOWLIST` 限制路径/调用者检测插桩，避免大型模板密集型库或通用工具代码占满映射。
- 具有过多无环路径的函数可能会被 AFL++ 跳过；编译期间出现警告，说明目标需要加入允许列表，或使用更宽松的级别。
- 调用方 + 路径覆盖率仅支持一个调用方深度。不要将它与更深的上下文栈组合使用。
- 路径 ID 可能会因 LLVM 主版本不同而变化。在一次模糊测试活动期间固定工具链；不要同步基于 PATH 的语料库，并假设其特征 ID 在不同构建间保持稳定。
- 此反馈与 `CMPLOG` 互为补充：比较跟踪解决的是**什么值能通过守卫条件**，而路径/调用方反馈保留的是**通过哪条路径以及哪种分支组合到达该条件**。

## <span class="translation-source-anchor" id="stateful-fuzzing-sequences-are-seeds"></span>有状态模糊测试：序列即种子

对于**协议**、**经过身份验证的工作流**和**多阶段解析器**，有趣的测试单元往往不是单个数据块，而是**消息序列**。将整个交互记录拼接到一个文件中并盲目变异，通常效率不高，因为模糊测试器会同等地变异每个步骤，即便只有后续消息才能触及脆弱状态。<sup>[[4]](#references)</sup>

更有效的做法是将**序列本身视为种子**，并将**可观察状态**（响应代码、协议状态、解析器阶段、返回的对象类型）作为额外反馈。<sup>[[4]](#references)</sup>

- 保持**有效的前缀消息**不变，将变异重点放在**驱动状态转换**的消息上。
- 如果下一步依赖先前响应中的缓存标识符和服务器生成的值，就将它们缓存起来。
- 优先按消息进行变异/拼接，而不是把整个序列化交互记录当作不透明的数据块来变异。
- 如果协议提供有意义的响应代码，就将其用作**低成本状态判定器**，优先处理能够深入推进的序列。

这也正是经过身份验证后才会出现的漏洞、隐藏状态转换或“仅在握手后”才触发的解析器漏洞，常被传统的文件式模糊测试遗漏的原因：模糊测试器必须保留**顺序、状态和依赖关系**，而不只是结构。<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="android-binder-multi-client-driver-fuzzing"></span>Android Binder：多客户端驱动程序模糊测试

即使边覆盖率很高，仍可能漏掉 IPC 驱动程序漏洞，因为覆盖率无法描述**对象所有权、引用计数、待处理消息、清理顺序或线程交错**。[Android Binder IPC 内部机制](../binary-exploitation/linux-kernel-exploitation/android-binder-ipc-internals-kernel-vulnerability-research.md)页面介绍了驱动程序的对象模型；本示例重点讲解模糊测试器的测试框架。Android Binder 是一个很有参考价值的模型：即使同时覆盖了分配和释放路径，如果模糊测试器无法按要求的顺序让多个进程操作同一个内核对象，仍然不够。<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="model-the-protocol-not-isolated-ioctl-buffers"></span>对协议建模，而非孤立的 `ioctl` 缓冲区

将测试用例表示为有序语法，包含**客户端身份 + 操作 + 结构化参数**。Binder LKL 模糊测试器使用 protobuf 和 `libprotobuf-mutator`，包含一个持久的上下文管理器客户端和两个普通客户端。随后，语义测试框架会保留那些会被盲目字节变异破坏的关系。<sup>[[15]](#references)</sup>

- 缓存先前操作返回的值。例如，`BC_FREE_BUFFER`必须重用先前 `ioctl` 返回的事务缓冲区指针。
- 生成有效的默认回复，使同步事务能够完成，并让后续操作仍可触达。
- 拒绝不可能的状态转换，例如自我事务或对同一目标存在多个待处理事务。
- 将单例引导状态保留在每次输入重置之外。Binder 每次启动只允许注册一次 `BINDER_SET_CONTEXT_MGR`，因此反复销毁并重建该客户端会导致后续输入无效。

一种实用的生命周期竞争测试模板是：让一个客户端传递对象，启动线程或进程清理，同时让接收客户端释放事务缓冲区。在 CVE-2020-0423 示例中，传递 `BINDER_TYPE_WEAK_BINDER` 后，`BINDER_THREAD_EXIT` 与 `BC_FREE_BUFFER` 发生竞争，可能会释放嵌入的 `binder_work`，而退出线程的清理路径仍在使用它。<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="reintroduce-controlled-interleavings-in-a-userspace-kernel"></span>在用户空间内核中重新引入受控交错执行

[Linux 内核库（LKL）](https://github.com/lkl/linux)将真实内核代码链接到用户空间测试框架，并通过 `lkl_syscall` 暴露其系统调用接口。这样便于在同一进程中协调 protobuf 状态、覆盖率和 KASAN。不过，LKL 通常运行系统调用时，不会被另一个内核线程打断。对于竞态测试，在选定的加锁/解锁及生命周期边界周围插入 `schedule()` 点，然后让测试框架在每次让出执行时随机选择下一个客户端。这些调度点应有针对性，因为每增加一个点，调度搜索空间都会扩大。研究人员描述的随机调度器**并非**上游 Binder 模糊测试器的一部分。<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="build-and-replay-serialized-regression-seeds"></span>构建并重放序列化回归种子

上游测试框架会固定使用兼容版本的 `libprotobuf-mutator`，通过 `LKL_FUZZING=1` 启用 LKL 模糊测试插桩和 KASAN，并通过 `MMU=1` 为 Binder 启用 `CONFIG_MMU`。<sup>[[16]](#references)</sup>

```bash
PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  tools/lkl/scripts/libprotobuf-mutator-build.sh

make -C tools/lkl LKL_FUZZING=1 MMU=1 \
  PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  clean-conf fuzzers -j"$(nproc)"
```

检出一个有意保留漏洞的版本，或应用上游记录的回滚补丁后，序列化种子便可重现完整的多客户端状态转换，而无需通过临时编写的 C 概念验证程序来重构：<sup>[[16]](#references)</sup>

```bash
tools/lkl/fuzzers/binder/binder-fuzzer \
  tools/lkl/fuzzers/binder/seeds/CVE-2023-20938
```

应将由此产生的 KASAN use-after-free 视为种子已触达易受攻击的生命周期路径的确认。这**并不**表明后续所需的内核代码执行或权限提升原语也已实现。<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="single-machine-diversity-trick-jackalope-style"></span>单机多样性技巧（Jackalope 风格）

将**生成式新颖性**与**覆盖率复用**结合的一种实用方法，是让**短生命周期工作进程重启**，并连接到持久运行的服务器。每个工作进程都从空语料库开始，在运行 `T` 秒后同步，再基于合并后的语料库运行 `T` 秒，随后再次同步并退出。这样既能**在每一代生成新的结构**，又能利用累积的覆盖率。<sup>[[1]](#references)[[2]](#references)</sup>

**服务器：**

```bash
/path/to/fuzzer -start_server 127.0.0.1:8337 -out serverout
```

**顺序运行的工作进程（循环示例）：**

<details>
<summary>Jackalope 工作进程重启循环</summary>

```python
import subprocess
import time

T = 3600

while True:
  subprocess.run(["rm", "-rf", "workerout"])
  p = subprocess.Popen([
      "/path/to/fuzzer",
      "-grammar", "grammar.txt",
      "-instrumentation", "sancov",
      "-in", "empty",
      "-out", "workerout",
      "-t", "1000",
      "-delivery", "shmem",
      "-iterations", "10000",
      "-mute_child",
      "-nthreads", "6",
      "-server", "127.0.0.1:8337",
      "-server_update_interval", str(T),
      "--", "./harness", "-m", "@@",
  ])
  time.sleep(T * 2)
  p.kill()
```

</details>

**注意：**

- `-in empty` 会强制每一代都使用**全新语料库**。
- `-server_update_interval T` 可近似实现**延迟同步**（先追求新颖性，之后再复用）。
- 在语法模糊测试模式下，**默认跳过初始服务器同步**（无需使用 `-skip_initial_server_sync`）。
- 最佳 `T` **取决于目标**；通常在工作线程找到大部分“容易获得”的覆盖率后再切换，效果最好。

## <span class="translation-source-anchor" id="snapshot-fuzzing-for-hard-to-harness-targets"></span>适用于难以构造测试环境的目标的快照模糊测试

如果要测试的代码只有在**付出大量初始化成本后**才可访问（例如启动虚拟机、完成登录、接收数据包、解析容器或初始化服务），一种实用的替代方案是**快照模糊测试**：捕获已就绪的进程或虚拟机状态，将每个测试用例注入目标输入路径，运行直至崩溃或超时，然后恢复快照。这样无需重复初始化或协议前缀处理，适用于**网络服务**、**固件**、**身份验证后的攻击面**以及**仅有二进制文件的目标**。<sup>[[9]](#references)[[10]](#references)</sup>

1. 运行目标，直至进入所需状态。
2. 在此时对**内存和寄存器**进行快照。
3. 对于每个测试用例，将变异后的输入直接写入相关的客户机／进程缓冲区。
4. 运行直至崩溃、超时或重置。
5. 恢复快照；对于虚拟机目标，如果支持，则仅恢复**脏页**，然后重复。

将快照尽可能放在首次进行高成本解析／分派的位置附近，例如 `recv`/`read` 之后或数据包反序列化的位置，并记录目标使用的输入缓冲区。这遵循自适应放置原则：将快照向输入处理流程的更深处移动，以避免重复工作。<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="incremental-snapshots-for-protocol-states"></span>用于协议状态的增量快照

固定快照可以避免初始化成本，但本身无法探索需要多个有效消息才能完成的状态转换。LibAFL-Qemu 测试框架可以监视对协议状态字段的写入，并在状态变化时保存新快照。在 [libslirp TCP 测试框架](https://github.com/quarkslab/slirp_snapshots_stateful)中，它会监视 `tcpcb.t_state`，对状态和响应标志进行哈希以去重快照，并存储相对于父快照的脏页。在变异下一条结构化消息之前，它会沿父快照链恢复所选快照。测试用例会保存 `SnapshotId` 和生成的输入字节（`gen_bytes`）；快照管理器则会追踪重放所需的父子关系。<sup>[[27]](#references)[[28]](#references)</sup>

LibAFL-Qemu 的用户态 `SnapshotModule` 会保存映射和目标内存，但不会保存 CPU 寄存器；必要时需单独保存寄存器。所述管理器支持一个根快照树，且无法在工作线程之间共享快照 ID。其多快照模式也无法直接复用 QASAN 影子状态。进行离线分类分析时，请在单独的插桩进程中重建输入链。使用 `AsanHostModule` 和 `DrCovModule` 时，`fuzzer.evaluate_input` 会运行所需的 `pre_exec`/`post_exec` 回调；仅调用 `qemu.run` 则不会。<sup>[[27]](#references)[[28]](#references)</sup>

### <span class="translation-source-anchor" id="catch-logical-ring-buffer-overreads"></span>捕获逻辑环形缓冲区越界读取

读取超出缓冲区的*有效数据计数*，可能仍处于其宿主分配区域内，从而逃过常规 ASAN 检测。[libslirp 紧急数据示例](../binary-exploitation/qemu-kvm-vm-escape-chains.md#tcp-urgent-pointer-vs-valid-ring-buffer-bytes)还会导致无符号字节计数下溢。如果可以获取源代码，带符号/无符号整数溢出检测可以发现这一副作用；在屏蔽报告前，应先区分有意发生的 TCP 序列号回绕。一种更强的拟议检测方法是：对自定义环形缓冲区分配区域进行毒化，随着其内部分配器推进，仅取消毒化有效范围，并重新毒化已释放的范围。对于不便进行源代码插桩的目标，LibAFL-Qemu 提供了 ASAN 毒化 API。<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="linux-kernel-race-exploration-with-maccconc"></span>使用 MAccConc 探索 Linux 内核竞态

[MAccConc](https://github.com/googleprojectzero/MAccConc)能将对时序敏感的 Linux 内核竞态转化为可重复的内存访问调度。它可以自动枚举双上下文的 **A-B-A** 执行，也可以让分析人员在终端 UI/GUI 中施加顺序约束。这是实验性研究工具，并非完整的并发模糊测试器：目前需要 LLVM 23+ 和项目打过补丁的内核；命令行工具支持两个测试线程， 而拟议中的用户态模糊测试层尚未实现。<sup>[[17]](#references)[[18]](#references)</sup>

### <span class="translation-source-anchor" id="collect-cross-context-communication-points"></span>收集跨上下文通信点

使用 KASAN outline 回调和经过补丁修改的 KCOV 内存记录支持来构建插桩内核。项目 README 还建议禁用同级调用优化，以便保留可用的调用栈。<sup>[[17]](#references)[[18]](#references)</sup>

```text
CONFIG_KASAN=y
CONFIG_KASAN_OUTLINE=y
CONFIG_KCOV=y
CONFIG_KCOV_EXT_RECORDS=y
CONFIG_KCOV_MEMORY=y
CONFIG_KALLSYMS_ALL=y
CONFIG_DEBUG_INFO_DWARF5=y
CONFIG_PREEMPT=y
CONFIG_RANDOMIZE_BASE=n
```

```bash
export KCFLAGS="-fno-optimize-sibling-calls -mllvm -sanitizer-coverage-prune-blocks=false"
```

KASAN outline 模式（`asan-instrumentation-with-call-threshold=0`）会将插桩访问转换为辅助函数调用。MAccConc 的内核补丁会禁用 `asan-opt-same-temp`，以避免合并连续访问；如果必须检测全局变量竞态，也要禁用 `asan-opt-globals` 优化。KCOV 会将生成的记录传递到用户态。比较不同执行上下文中的访问，并保留字节范围重叠且至少一侧为写操作的访问对；还要将 `kfree()`视为写操作，这样生命周期转换也会成为候选项。<sup>[[17]](#references)</sup>

对于脱离发起任务的工作（例如数据包处理或 RCU 回调），子系统必须传递 KCOV 远程覆盖句柄。上游的远程 KCOV 需要显式启用，并不会自动适用于任意后台工作；因此，若未传递该句柄，真实的交互可能会不可见。<sup>[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="identify-the-same-dynamic-access-on-every-run"></span>在每次运行中识别同一个动态访问

不要针对具体的堆地址进行重放，因为该地址可能在每次分配后发生变化；也不要只针对指令地址，因为在 `memcpy()` 和 `spin_lock()` 等辅助函数中，指令地址并不明确。MAccConc 使用**附带计数的调用栈**：每一帧都标识一个被调用函数及其在调用者中的调用次数，最后一个元素则标识内存访问指令。SanitizerCoverage 的函数入口/出口记录让用户态能够重建这一动态标识符；即使地址发生变化或出现无关的控制流噪声，它仍保持稳定。<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="convert-candidate-pairs-into-forced-schedules"></span>将候选访问对转换为强制调度

修补后的 `KCOV_SET_DI` ioctl 会将带计数的访问标识符与共享标志操作关联起来。<sup>[[17]](#references)</sup>

| 操作 | 语义 |
| --- | --- |
| `DI_STACK_WAKE_PRE` | 在所选访问操作之前立即设置标志 *N*。 |
| `DI_STACK_WAIT` | 在所选访问操作之前持续等待，直到标志 *N* 被设置或达到配置的超时限值。 |
| `DI_STACK_WAKE_POST` | 在所选访问操作之后立即设置标志 *N*。 |

对于部分 **A 先于 B 发生**约束，使用同一标志，将 `DI_STACK_WAKE_POST` 附加到 A，并将 `DI_STACK_WAIT` 附加到 B。对于完全指定的双上下文调度，先让 B 处于阻塞状态，然后让 A 唤醒 B，并在第一个切换点等待；B 则在下一个切换点执行相反的操作。后者的作用类似于确定性上下文切换，也是自动 A-B-A 探索器所采用的方式。<sup>[[17]](#references)</sup>

最小化的测试流程是：将包含四个钩子的测试用例（`test_setup`、两个线程函数和 `test_end`）编译为共享库，收集不受约束的跟踪记录，然后枚举 A-B-A 候选项，或在可疑访问操作周围添加手动约束。<sup>[[18]](#references)</sup>

```bash
cc -shared -fPIC -o testcase.so testcase.c
./kcov-autorace ./testcase.so
# or interactively:
./kcov-terminal ./testcase.so
```

应将超时与成功的重排序分开分析：由于锁或初始化/发布依赖，第二个上下文可能无法到达其注入点，因此所请求的顺序可能无法实现。还要留意 KASAN 的盲区：直接的栈访问通常不会被钩取，除非它们可能越界；默认优化设置下不会包含全局变量；当前编译器也无法同时生成 ASAN 和 TSAN 钩子。最后，原型在客户机发生内核崩溃时会丢失 KCOV 缓冲区，因此应保留独立的崩溃控制台/判定器。<sup>[[17]](#references)</sup>

为了实现未来由并发引导的模糊测试，可以记录每个输入或每个系统调用的内存访问摘要，配对可能形成跨上下文通信点的操作，然后只探索这些组合。虚拟机快照可以稳定全局状态和地址；如果不使用快照，则可通过分配点元数据在多次运行间抽象对象。这是拟议中的扩展，并非当前 MAccConc 用户态工具的功能。<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="harness-introspection-find-shallow-fuzzers-early"></span>Harness 内省：尽早发现浅层模糊测试器

当测试活动停滞时，问题往往不在变异器，而在**测试框架（harness）**。使用**可达性/覆盖率内省**，找出从模糊测试目标在静态分析中可达、但在动态测试中很少或从未覆盖的函数。这些函数通常表明存在以下三种问题之一。<sup>[[12]](#references)</sup>

- 测试框架进入目标的时机过早或过晚。
- 种子语料库缺少一整类功能。
- 目标确实需要**第二个测试框架**，而不是一个臃肿的“包办一切”测试框架。

如果使用 OSS-Fuzz / ClusterFuzz 风格的工作流，Fuzz Introspector 可以比较静态可达性与运行时覆盖率，并根据定时运行或公开语料库生成报告。<sup>[[12]](#references)</sup>

```bash
python3 infra/helper.py introspector libdwarf --seconds=30
python3 infra/helper.py introspector libdwarf --public-corpora
```

使用报告来决定是否为尚未测试的解析器路径添加新的测试框架、针对特定功能扩展语料库，或将单体测试框架拆分为更小的入口点。

## <span class="translation-source-anchor" id="graph-first-fuzz-target-selection-and-mutation-triage"></span>以图为先的模糊测试目标选择与变异测试分诊

如果你已经有**静态分析发现**、**变异测试存活项**和**覆盖率报告**，不要把它们当作互不相关的列表分别分诊。先构建**调用图**，为节点标注**圈复杂度**、**入口点／不可信输入可达性**以及任何外部发现，然后从图的角度提出问题。<sup>[[5]](#references)[[6]](#references)</sup>

- 哪些高复杂度函数可从不可信输入触达？
- 哪些变异存活项位于从解析器／处理器通往安全关键代码的路径上？
- 哪些函数是架构上的瓶颈，具有异常大的**影响范围**？

这通常比单看“覆盖率最低”更能发现优质模糊测试目标。一个**复杂度高**且确认具有**外部可达性**的解析器／解码器，比一个覆盖率较低、但孤立且没有攻击者可控路径的内部辅助函数，更适合作为测试框架的目标。

### <span class="translation-source-anchor" id="practical-triage-workflow"></span>实用的分诊工作流

1. 从代码库构建**代码图**，并提取每个函数的复杂度／分支指标。
2. 枚举接收攻击者可控输入的**入口点**：请求处理器、解码器、导入器、协议解析器、命令行／文件读取器。
3. 从这些入口点到候选函数运行**路径查询**，以区分可达的攻击面与死代码／仅限内部的代码。
4. 优先考虑同时具备以下特征的节点：
   - **圈复杂度**高
   - 确认可由**不可信输入触达**
   - **影响范围**大，或有许多下游依赖
   - 有佐证，例如**SARIF**发现、审计备注或变异存活项
5. 优先为评分最高的节点编写针对性测试框架，尤其是**解析器／编解码器**，例如十六进制／Base64／IP／消息解码器。

### <span class="translation-source-anchor" id="mutation-survivors-equivalent-vs-actionable"></span>变异存活项：等价项与可采取行动的项

变异测试通常会产生嘈杂的存活项列表。在将每个存活项都视为安全缺口之前，先借助图提出以下问题：

- 被变异的函数能否从攻击者可控的入口点触达？
- 所有调用路径是否都受到比被变异检查更强的不变量约束？
- 该节点位于死代码、仅用于格式处理的逻辑，还是影响重大的算术／解析路径中？

仍不可达或在结构上受到约束的存活项，通常是**等价变异体**。仍然**可达**且涉及**边界条件**、**溢出/进位路径**或**安全关键的算术运算/解析**的幸存样本，应提升为：

- 新的模糊测试 harness
- 直接的属性/不变量测试
- 有针对性的边界情况测试向量

### <span class="translation-source-anchor" id="correlate-external-findings-onto-the-graph"></span>将外部发现关联到图上

如果你的 SAST 流水线导出 **SARIF**，请按**文件 + 行号范围**将发现映射到图节点，并利用图扩展影响范围。<sup>[[6]](#references)</sup>

- 计算被标记函数的**影响范围**
- 检查该发现是否位于从某个入口点出发的路径上
- 将附近、最终汇聚到同一瓶颈点的发现归为一组

这有助于决定是否要将模糊测试资源投入某个特定函数：与仅仅复杂、但不存在攻击者可达路径的节点相比，**可达**、**复杂**且已有 **SAST 命中**的节点通常是更好的目标。

使用 Trailmark 的示例工作流。<sup>[[6]](#references)</sup>

```bash
uv pip install trailmark
trailmark analyze --complexity 10 path/to/project
```

```python
from trailmark.query.api import QueryEngine

engine = QueryEngine.from_directory("path/to/project", language="c")
engine.preanalysis()
engine.complexity_hotspots(10)
engine.paths_between("handle_request", "parse_ipv6")
```

重要的方法是取交集：**复杂度 x 暴露面 x 影响**。利用图挑选预期安全价值最高的模糊测试目标，再根据变异测试中存活的样本，确定 harness 必须重点测试哪些边界和不变量。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="differential-fuzzing-of-cryptographic-key-encodings"></span>对加密密钥编码进行差分模糊测试

从有效的序列化密钥或标准测试向量开始。对编码字段进行变异，同时保持所需的长度和结构，以便进入导入和操作路径，然后将相同字节提交给多个独立实现。比较接受情况和错误。随机化的签名和密文需要正确性判定机制，而非逐字节比较：验证签名，或比较封装/解封装往返后的共享密钥。测试向量用于验证已知案例是否符合规范；差分变异则用于探测超出这些案例范围的格式错误编码。<sup>[[23]](#references)[[26]](#references)</sup>

对于这些密钥格式，请使用针对格式的判定机制：<sup>[[24]](#references)[[25]](#references)[[26]](#references)</sup>

- **ML-DSA 扩展签名密钥：** 修改打包后的 `s1` 或 `s2` 系数，使其超出 `[-η, η]`，同时确保密钥仍可解析。检查导入或签名操作是否会拒绝该密钥，以及由此产生的签名能否通过验证。仅有接受与否的差异并不构成违反标准，因为 FIPS 204 并未强制要求额外的私钥检查。参见[条件泄漏机制](../crypto/public-key/#malformed-ml-dsa-signing-keys-and-rejection-sampling-leakage)。
- **ML-KEM 密钥对：** 将必需的封装公钥检查和解封装输入检查，与导入密钥对时可选的成对一致性检查（PCT）区分开来。使用其公钥进行封装，再使用其私钥进行解封装，并比较共享密钥；即使单个密钥通过了输入检查，密钥不匹配仍可能破坏加密通信。检查 API 是在操作过程中验证输入，还是通过单独的调用进行验证；libcrux 提供了 `validate_public_key(pk)` 和 `validate_private_key(sk, ct)`，但它们不能替代 PCT。
- **XMSS/XMSSMT 原始密钥：** 测试不同参数集下序列化的**签名和验证**密钥往返过程，而不只是使用内存中的密钥执行操作。XMSS 和 XMSSMT 使用彼此独立的四字节 OID 命名空间，因此，先尝试解析 XMSS 的 OID 解析器可能会将 OID 冲突的 XMSSMT 密钥误判为 XMSS 密钥，并拒绝导入。据报告的 RustCrypto 解析器问题属于互操作性／可用性故障，而非签名伪造。

## <span class="translation-source-anchor" id="go-fuzzing-with-gosentry-stronger-engine-typed-inputs-and-differential-checks"></span>使用 gosentry 进行 Go 模糊测试：更强大的引擎、类型化输入与差分检查

如果 Go 目标已经有原生 `testing.F` 测试框架，一个实用的升级方式是使用 [gosentry](https://github.com/trailofbits/gosentry) 运行同一测试框架。gosentry 是一个分叉的 Go 工具链，保留了 `go test -fuzz`，但将后端替换为 **LibAFL**。<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --focus-on-new-code=false --catch-races=true --catch-leaks=true
```

当 Go 原生模糊测试器在**难以通过的比较**、**类型化输入**或**解析器密集型格式**上陷入停滞时，这种方式就很有用。方法保持不变：

- 继续使用 `f.Add(...)` 添加种子，并使用 `f.Fuzz(...)` 设置回调函数。
- 复用同一测试框架，但用 gosentry 的 `go` 二进制文件运行，而不是使用标准工具链。
- 将生成的测试活动视为常规的覆盖率引导测试运行，只是使用了 LibAFL 的调度／变异机制，以及更完善的周边检测器。

### <span class="translation-source-anchor" id="turn-silent-failures-into-fuzz-findings"></span>将静默故障转化为模糊测试发现

Go 安全评估中一个反复出现的问题是，危险行为通常**不会**默认触发崩溃。使用 gosentry，可以将几类“有问题但不报错”的状态转化为发现。<sup>[[7]](#references)[[8]](#references)</sup>

- 使用 `--panic-on=pkg.Func,...`，将选定的日志／错误处理路径变为类似崩溃的行为（适用于 `log.Fatal` 风格的代码路径；这类路径原本只会记录日志并继续运行）。
- 使用 `--catch-races=true`，通过 Go 竞态检测器重新运行新发现的队列条目。
- 使用 `--catch-leaks=true`，通过 `goleak` 重新运行新队列条目，并在检测到 goroutine 泄漏时停止。
- 借助 LibAFL 的挂起处理机制，将**无限循环／运行极慢的输入**保留为模糊测试发现，而不是让它们作为超时结果消失。
- 默认内置算术溢出检查，也可通过 go-panikint 风格的插桩启用截断检查。

对于安全影响表现为**不会触发 panic 的解析器故障**、**并发错误**或**仅导致 DoS 的挂起**，而非内存损坏的目标，这一点尤其有价值。

### <span class="translation-source-anchor" id="struct-aware-fuzzing-for-typed-go-apis"></span>面向类型化 Go API 的结构体感知模糊测试

Go 原生模糊测试主要面向 `[]byte`、`string` 和数字等标量。如果被测代码使用类型化对象，gosentry 可以直接对**复合值**（结构体、切片、数组、指针）进行模糊测试，同时仍在底层变异字节。<sup>[[7]](#references)[[8]](#references)</sup>

```go
type Input struct {
    Data []byte
    S    string
    N    int
}

func FuzzStructInput(f *testing.F) {
    f.Add(Input{Data: []byte("hello"), S: "world", N: 42})
    f.Fuzz(func(t *testing.T, in Input) {
        Process(in)
    })
}
```

如果为模糊测试构造虚假的线格式会让测试框架专用解析代码掩盖逻辑错误，就适合采用这种方式。对于差分测试或基于语法的测试活动，则应将测试框架输入保留为单个 `[]byte` 或 `string`，并在回调函数中进行解析。

### <span class="translation-source-anchor" id="grammar-based-fuzzing-for-parsers-and-protocol-inputs"></span>面向解析器和协议输入的基于语法的模糊测试

对于解析器、格式和输入语言，gosentry 可以在 LibAFL 之上运行 **Nautilus 语法模糊测试**。语法是一个由产生式规则组成的 JSON 数组，而测试框架通常应接收单个 `[]byte` 或 `string` 参数。<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzGrammarJSON --use-grammar --grammar=./testdata/JSON.json --focus-on-new-code=false
```

方法说明：

- 如果按字节进行变异时，大多数输入都无法通过早期语法检查，就使用语法模式。
- 让语法聚焦于该语言/协议中**与安全相关的子集**，而不是对完整规范建模。
- 在终结符/非终结符中使用较大的边界值，以充分测试整数、长度和状态机边界。
- 语法模式可确保输入符合语法，但目标仍会收到**字节/字符串**，因此解析和语义检查仍在受测试代码内部进行。

### <span class="translation-source-anchor" id="differential-fuzzing-compare-implementations-not-just-crashes"></span>差分模糊测试：比较实现，而不只是查找崩溃

Go 生态系统中一种有效的方法是**基于语法的差分模糊测试**：生成有效的结构化输入，并将其传递给两个解析器、客户端或状态转换引擎。<sup>[[7]](#references)[[8]](#references)</sup>

```go
f.Fuzz(func(t *testing.T, data []byte) {
    gotA, errA := ParseA(data)
    gotB, errB := ParseB(data)
    if (errA == nil) != (errB == nil) {
        t.Fatalf("parser disagreement: A=%v B=%v", errA, errB)
    }
    _ = gotA
    _ = gotB
})
```

以下情况均应视为发现的问题：

- 一个实现发生 panic，而另一个则正常拒绝输入
- 输入在接受/拒绝结果上不一致
- 解析树或解码后的对象不同
- 状态转换、随机数、余额或状态根不一致

这是发现**共识不匹配**、**解析器歧义**以及**规范与实现之间偏差**的实用方法，而这些问题往往无法通过纯崩溃模糊测试发现。

{{#ref}}
proof-assistant-formal-verification-security.md
{{#endref}}

### <span class="translation-source-anchor" id="reuse-the-campaign-corpus-for-coverage-reporting"></span>重用活动语料库生成覆盖率报告

活动结束后，重放保存的队列语料库即可生成 Go 覆盖率报告，无需手动导出单独的语料库。<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --generate-coverage .
```

请在**同一个包**中运行命令，并使用**相同的 `-fuzz` 目标**，以便 gosentry 找到正确的缓存活动状态。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [变异式语法模糊测试](https://projectzero.google/2026/03/mutational-grammar-fuzzing.html)
- [2] [Jackalope](https://github.com/googleprojectzero/Jackalope)
- [3] [AFL++ 深度解析](https://aflplus.plus/docs/fuzzing_in_depth/)
- [4] [五年后的 AFLNet：覆盖率引导的协议模糊测试](https://arxiv.org/abs/2412.20324)
- [5] [Trailmark 将代码转化为图](https://blog.trailofbits.com/2026/04/23/trailmark-turns-code-into-graphs/)
- [6] [trailofbits/trailmark](https://github.com/trailofbits/trailmark)
- [7] [Go 模糊测试缺少了一半工具。我们分叉了工具链来解决这个问题。](https://blog.trailofbits.com/2026/05/12/go-fuzzing-was-missing-half-the-toolkit.-we-forked-the-toolchain-to-fix-it./)
- [8] [trailofbits/gosentry](https://github.com/trailofbits/gosentry)
- [9] [SNPSFuzzer：一种利用快照对有状态网络协议进行快速灰盒模糊测试的工具](https://arxiv.org/abs/2202.03643)
- [10] [没有语法也没问题：无需系统调用描述即可对 Linux 内核进行模糊测试](https://seclab.bu.edu/papers/FuzzNG-ndss2023.pdf)
- [11] [Snappy：利用自适应可变快照实现高效模糊测试](https://project-theseus.nl/publication/2022/snappy/)
- [12] [Fuzz Introspector](https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/)
- [13] [AFL++ LLVM 插桩：路径与调用方覆盖率](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.llvm.md)
- [14] [预测式上下文敏感模糊测试](https://www.ndss-symposium.org/ndss-paper/predictive-context-sensitive-fuzzing/)
- [15] [Android Offensive Security 博客 - Binder 模糊测试](https://androidoffsec.withgoogle.com/posts/binder-fuzzing/)
- [16] [LKL Android Binder 模糊测试器 - 构建与回归种子文档](https://github.com/lkl/linux/blob/master/tools/lkl/fuzzers/binder/README.md)
- [17] [MAccConc：通过受控的内存访问交错探索 Linux 内核竞态条件](https://projectzero.google/2026/09/maccconc-race-condition.html)
- [18] [googleprojectzero/MAccConc](https://github.com/googleprojectzero/MAccConc)
- [19] [KCOV：用于模糊测试的代码覆盖率](https://docs.kernel.org/dev-tools/kcov.html)
- [20] [CFITSIO 扩展文件名语法](https://heasarc.gsfc.nasa.gov/docs/software/fitsio/filters.html)
- [21] [Doyensec 安全公告：CFITSIO，2025 年第四季度](https://www.doyensec.com/resources/Doyensec_Advisory_CFITSIO_Q42025.pdf)
- [22] [对 CFITSIO 扩展文件名语法进行模糊测试：发现 16 个内存安全漏洞并借助 Codex 进行分类](https://blog.doyensec.com/2026/04/20/cfitsio-fuzzing.html)
- [23] [密码学差分模糊测试](https://blog.quarkslab.com/differential-fuzzing-for-cryptography.html)
- [24] [NIST FIPS 203：基于模块格的密钥封装机制标准](https://doi.org/10.6028/NIST.FIPS.203)
- [25] [XMSSMT OID 解析错误 - RustCrypto 问题 #1442](https://github.com/RustCrypto/signatures/issues/1442)
- [26] [后量子密码实现现状](http://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html)
- [27] [通过快照技术发现 CVE-2026-9539](http://blog.quarkslab.com/snapshotting-our-way-to-cve-2026-9539.html)
- [28] [Quarkslab slirp_snapshots_stateful](https://github.com/quarkslab/slirp_snapshots_stateful)
- [29] [Project Zero - 模糊测试器对决 AI：比较 Fuzzilli 与 BigSleep 在 JavaScript 引擎上的表现](https://projectzero.google/2026/10/fuzzing-v-AI.html)

{{#include ../banners/hacktricks-training.md}}
