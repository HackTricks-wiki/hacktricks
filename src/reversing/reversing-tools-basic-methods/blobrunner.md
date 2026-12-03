# Blobrunner

{{#include ../../banners/hacktricks-training.md}}

[**BlobRunner**](https://github.com/OALabs/BlobRunner) 是一个用于调试的轻量级 Windows **Shellcode 加载器**：它会分配 RWX 内存、复制 blob、打印基址 / 入口点，然后跳转到该地址执行。当样本是**原始 Shellcode**、**从恶意软件中提取的已解密阶段**，或是没有 PE 头的**位置无关 blob**时，这种方式就很实用。

下面的代码保留了原本的思路，但使用 **`%p` 打印指针**，这样在 x64 构建中，地址不会被截断，方便你附加调试器或在逆向工程工具中重新定位 blob。

## <span class="translation-source-anchor" id="build"></span>构建

构建原始项目最简单的方式，是使用 **Visual Studio 开发人员命令提示符**：

```bash
cl blobrunner.c
cl /Feblobrunner64.exe /Foblobrunner64.out blobrunner.c
```

你也可以将代码粘贴到一个小型 Visual Studio / VS Code C 项目中，并在那里编译。

## <span class="translation-source-anchor" id="useful-usage-patterns"></span>实用用法

```bash
# Execute from the beginning of the blob
BlobRunner.exe shellcode.bin

# Start from a known offset inside the blob
BlobRunner.exe shellcode.bin --offset 0x100

# Don't stop before transferring execution
BlobRunner.exe shellcode.bin --nopause

# Force an access violation and let the configured JIT debugger catch it
BlobRunner.exe shellcode.bin --jit
```

- 在 **x86** 中，BlobRunner 会暂停，然后直接跳转到 blob 的入口点。
- 在 **x64** 中，它会创建一个**挂起状态的线程**，这样你就可以在继续执行前，于线程起始地址处设置断点。
- 当转储的 blob 以**解码器 / 解包存根**开头，并且你已知真正的入口点时，`--offset` 特别有用。

## <span class="translation-source-anchor" id="practical-notes"></span>实用注意事项

### <span class="translation-source-anchor" id="fix-the-printed-addresses-in-x64-labs"></span>修正 x64 实验中的打印地址

旧版 BlobRunner 代码会通过 `(int)(size_t)lpvBase` 之类的强制类型转换，以及 `%08x` / `%016x` 来打印地址。在 64 位工作流中，这可能会截断指针的高位，导致重新定位 / 设置断点变得麻烦。下面的代码片段已经修正了这个问题：直接打印 **`%p`** 值。

### <span class="translation-source-anchor" id="--jit-is-useful-for-first-instruction-breakpoints"></span>`--jit` 适用于在第一条指令处设置断点

`--jit` 会移除 Shellcode 第一个字节的执行权限，并让 Windows 在 blob 开始执行时引发**访问冲突**。当你希望由**已配置的 JIT 调试器**（例如 x64dbg）捕获首次执行尝试，而不是手动争分夺秒地附加调试器时，这就很有用。调试器中断后，恢复执行权限并继续。

一种实用的 **x64dbg** 操作流程是：

```text
setjit
setjitauto on
BlobRunner.exe shellcode.bin --jit
setpagerights <region>, ExecuteReadWrite
```

前两条命令会将 x64dbg 注册为 JIT 调试器；在调试器捕获访问冲突后，`setpagerights` 会恢复 BlobRunner 打印出的内存区域的执行权限。

### <span class="translation-source-anchor" id="time-travel-the-shellcode-instead-of-single-stepping-it-live"></span>通过时间旅行回溯 Shellcode，而不是实时单步执行

近期一种非常实用的工作流，是在 **TTD** 下录制 BlobRunner，然后在 **Binary Ninja** / **WinDbg** 中检查轨迹。当 blob 会自行解密、动态解析 API，或包含多个生命周期很短的阶段时，这种方式非常有用。自 **Binary Ninja 4.1** 起，TTD 支持已不再只是测试版水平：它可以驱动反向调试，并可直接通过 Binary Ninja 简化 WinDbg / TTD 工作流。<sup>[[1]](#references)</sup>

```bash
TTD.exe .\blobrunner.exe .\shellcode.bin
```

重要的是要**记下 BlobRunner 打印的已分配基址**，然后在重放跟踪之前，将 shellcode 视图**重定位**到该地址。另请注意，Microsoft 将 TTD 录制描述为**侵入性操作**：请在**提升权限**的命令提示符中运行，预期会出现明显变慢，并缩短录制时间，以避免生成巨大的跟踪文件。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="if-the-blob-needs-companion-data-use-a-pe-wrapper-instead"></span>如果 blob 需要配套数据，请改用 PE 封装器

某些 shellcode 需要内存中存在**第二个 blob**、**映射文件**或其他**结构化内容**。BlobRunner 刻意保持精简，因此在这些情况下，使用**SCLauncher**之类的运行器会更方便，因为它可以：<sup>[[2]](#references)</sup>

- 在执行前暂停，
- 插入 `INT3` 断点，
- 将**额外内容**加载到内存中，
- 对这些额外内容进行内存映射，或
- 将 shellcode 封装在临时的**PE**中，以便在偏好常规可执行文件的工具中进行分析。

Example:

```bash
SCLauncher.exe -f=shellcode.bin -pause -d=config.bin -mm
SCLauncher.exe -f=shellcode.bin -pe -64 -ep=0x120
```

有关 **jmp2it**、**Cutter** 仿真或基于 **scdbg** 的 shellcode 跟踪等互补工作流，请查看[shellcode 逆向分析主页面](README.md)。

## <span class="translation-source-anchor" id="source-code"></span>源代码

与[原始代码](https://github.com/OALabs/BlobRunner)相比，唯一修改的是用于打印指针的几行代码，以避免 x64 地址被截断。  
要进行编译，只需**在 Visual Studio Code 中创建一个 C/C++ 项目，复制并粘贴代码，然后构建项目**。

```c
#include <stdio.h>
#include <windows.h>
#include <stdlib.h>

#ifdef _WIN64
#include <WinBase.h>
#endif

// Define bool
#pragma warning(disable:4996)
#define true 1
#define false 0

const char* _version = "0.0.5";

const char* _banner = " __________.__        ___.  __________\n"
" \\______   \\  |   ____\\_ |__\\______   \\__ __  ____   ____   ___________     \n"
"  |    |  _/  |  /  _ \\| __ \\|       _/  |  \\/    \\ /    \\_/ __ \\_  __ \\  \n"
"  |    |   \\  |_(  <_> ) \\_\\ \\    |   \\  |  /   |  \\   |  \\  ___/|  | \\/ \n"
"  |______  /____/\\____/|___  /____|_  /____/|___|  /___|  /\\___  >__|          \n"
"         \\/                \\/       \\/           \\/     \\/     \\/    \n\n"
"                                                                     %s    \n\n";


void banner() {
	system("cls");
	printf(_banner, _version);
	return;
}

LPVOID process_file(char* inputfile_name, bool jit, int offset, bool debug) {
	LPVOID lpvBase;
	FILE* file;
	unsigned long fileLen;
	char* buffer;
	DWORD dummy;

	file = fopen(inputfile_name, "rb");

	if (!file) {
		printf(" [!] Error: Unable to open %s\n", inputfile_name);

		return (LPVOID)NULL;
	}

	printf(" [*] Reading file...\n");
	fseek(file, 0, SEEK_END);
	fileLen = ftell(file); //Get Length

	printf(" [*] File Size: 0x%04x\n", fileLen);
	fseek(file, 0, SEEK_SET); //Reset

	fileLen += 1;

	buffer = (char*)malloc(fileLen); //Create Buffer
	fread(buffer, fileLen, 1, file);
	fclose(file);

	printf(" [*] Allocating Memory...");

	lpvBase = VirtualAlloc(NULL, fileLen, 0x3000, 0x40);

	printf(".Allocated!\n");
	printf(" [*]   |-Base: %p\n", lpvBase);
	printf(" [*] Copying input data...\n");

	CopyMemory(lpvBase, buffer, fileLen);
	return lpvBase;
}

void execute(LPVOID base, int offset, bool nopause, bool jit, bool debug)
{
	LPVOID shell_entry;

#ifdef _WIN64
	DWORD   thread_id;
	HANDLE  thread_handle;
	const char msg[] = " [*] Navigate to the Thread Entry and set a breakpoint. Then press any key to resume the thread.\n";
#else
	const char msg[] = " [*] Navigate to the EP and set a breakpoint. Then press any key to jump to the shellcode.\n";
#endif

	shell_entry = (LPVOID)((UINT_PTR)base + offset);

#ifdef _WIN64

	printf(" [*] Creating Suspended Thread...\n");
	thread_handle = CreateThread(
		NULL,          // Attributes
		0,             // Stack size (Default)
		shell_entry,         // Thread EP
		NULL,          // Arguments
		0x4,           // Create Suspended
		&thread_id);   // Thread identifier

	if (thread_handle == NULL) {
		printf(" [!] Error Creating thread...");
		return;
	}
	printf(" [*] Created Thread: [%d]\n", thread_id);
	printf(" [*] Thread Entry: %p\n", shell_entry);

#endif

	if (nopause == false) {
		printf("%s", msg);
		getchar();
	}
	else
	{
		if (jit == true) {
			// Force an exception by making the first byte not executable.
			// This will cause
			DWORD oldp;

			printf(" [*] Removing EXECUTE access to trigger exception...\n");

			VirtualProtect(shell_entry, 1 , PAGE_READWRITE, &oldp);
		}
	}

#ifdef _WIN64
	printf(" [*] Resuming Thread..\n");
	ResumeThread(thread_handle);
#else
	printf(" [*] Entry: %p\n", shell_entry);
	printf(" [*] Jumping to shellcode\n");
	__asm jmp shell_entry;
#endif
}

void print_help() {
	printf(" [!] Error: No file!\n\n");
	printf("     Required args: <inputfile>\n\n");
	printf("     Optional Args:\n");
	printf("         --offset <offset> The offset to jump into.\n");
	printf("         --nopause         Don't pause before jumping to shellcode. Danger!!! \n");
	printf("         --jit             Forces an exception by removing the EXECUTE permission from the alloacted memory.\n");
	printf("         --debug           Verbose logging.\n");
	printf("         --version         Print version and exit.\n\n");
}

int main(int argc, char* argv[])
{
	LPVOID base;
	int i;
	int offset = 0;
	bool nopause = false;
	bool debug = false;
	bool jit = false;
	char* nptr;

	banner();

	if (argc < 2) {
		print_help();
		return -1;
	}

	printf(" [*] Using file: %s \n", argv[1]);

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--offset") == 0) {
			printf(" [*] Parsing offset...\n");
			i = i + 1;
			if (strncmp(argv[i], "0x", 2) == 0) {
			    offset = strtol(argv[i], &nptr, 16);
            }
			else {
			    offset = strtol(argv[i], &nptr, 10);
			}
		}
		else if (strcmp(argv[i], "--nopause") == 0) {
			nopause = true;
		}
		else if (strcmp(argv[i], "--jit") == 0) {
			jit = true;
			nopause = true;
		}
		else if (strcmp(argv[i], "--debug") == 0) {
			debug = true;
		}
		else if (strcmp(argv[i], "--version") == 0) {
			printf("Version: %s", _version);
		}
		else {
			printf("[!] Warning: Unknown arg: %s\n", argv[i]);
		}
	}

	base = process_file(argv[1], jit, offset, debug);
	if (base == NULL) {
		printf(" [!] Exiting...");
		return -1;
	}
	printf(" [*] Using offset: 0x%08x\n", offset);
	execute(base, offset, nopause, jit, debug);
	printf("Pausing - Press any key to quit.\n");
	getchar();
	return 0;
}
```



## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [使用 Binary Ninja 对 Shellcode 进行时光旅行调试](https://www.lrqa.com/en/cyber-labs/time-travel-debugging-shellcode-with-binary-ninja/)
- [2] [使用 SCLauncher 分析 Shellcode](https://www.thecyberyeti.com/post/analyzing-shellcode-with-sclauncher)

{{#include ../../banners/hacktricks-training.md}}
