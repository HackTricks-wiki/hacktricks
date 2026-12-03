# <span class="translation-source-anchor" id="crypto-ctf-misc"></span>Crypto CTF 杂项

{{#include ../../banners/hacktricks-training.md}}

本节汇集了在密码学挑战中会用到、但不太适合归入其他类别的技巧。

## <span class="translation-source-anchor" id="esoteric-languages"></span>深奥语言

### <span class="translation-source-anchor" id="technique"></span>技巧

当挑战要求运行深奥语言程序并解码其输出时，可以采用以下流程。

如果挑战给出的代码看起来不像任何常见语言：

- 搜索独特的标记或指令序列，以识别该语言。
- 使用在线解释器或 Docker 镜像。
- 如果输出很奇怪，请检查执行后是否还有分层编码或压缩。

Esolang wiki 是一个实用的语言索引。<sup>[[1]](#references)</sup>对于常规编码和压缩层，请使用[Crypto CTF 工作流程](../ctf-workflow/)。如果线索是不可见文本，而不是可执行语法，请查看[文本隐写术](../../stego/text/)。

### <span class="translation-source-anchor" id="exfiltrating-preloaded-interpreter-state"></span>提取预加载的解释器状态

如果挑战接受深奥语言源码，并在**自定义解释器**中运行，请先检查解释器的初始内存、栈和输出指令，再将源码视为解码谜题。当解释器预先将秘密放入 Befunge 栈中时，一段简短的程序就能弹出并打印已有字节，无需计算它们。这需要能够控制执行的源码并使用输出操作码；对于普通的空解释器，这种方法无效。在一个 Befunge 挑战中，下面的输入会反复输出预先以逆序压入栈中的 flag 字符。<sup>[[2]](#references)[[3]](#references)</sup>

```befunge
>,<
```

`>`会令执行向右开始，`,`会弹出并打印一个字符，而`<`会将指令指针送回`,`。检查自定义解释器对栈下溢和指令数量限制的处理方式：所引用的实现会在栈耗尽或执行 1,024 条指令后停止。如果秘密不在栈上，请检查其他已初始化状态以及可用的输出/读取指令，而不要想当然地套用标准 Befunge 语义。<sup>[[3]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Esolang，深奥编程语言维基](https://esolangs.org/wiki/Main_Page)
- [2] [WolvCTF 2024 Befuddled1 原始题解](https://github.com/C0d3-Bre4k3rs/WolvCTF2024-Writeups/blob/main/befuddled1/README.md)
- [3] [WolvCTF 2024 Befuddled1 解释器源码](https://github.com/C0d3-Bre4k3rs/WolvCTF2024-Writeups/blob/main/befuddled1/files/befunge.py)
- [4] [Befunge 语言参考](https://esolangs.org/wiki/Befunge)
{{#include ../../banners/hacktricks-training.md}}
