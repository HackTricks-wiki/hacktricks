# Blobrunner

{{#include ../../banners/hacktricks-training.md}}

[**BlobRunner**](https://github.com/OALabs/BlobRunner)は、デバッグ用の小型Windows **シェルコードローダー**です。RWXメモリを割り当ててblobをコピーし、ベースアドレスとエントリポイントを表示して、そこへ実行を移します。サンプルが**生のシェルコード**、**マルウェアから抽出した復号済みステージ**、またはPEヘッダーを持たない**位置独立型のblob**の場合に便利です。

以下のコード片は元のアイデアを保ちつつ、x64ビルドでアドレスが切り詰められないよう、デバッガーをアタッチしたりREツールでblobをリベースしたりする際に、ポインターの表示に **`%p`** を使用しています。

## <span class="translation-source-anchor" id="build"></span>ビルド

元のプロジェクトをビルドする最も簡単な方法は、**Visual Studio Developer Command Prompt**から実行することです。

```bash
cl blobrunner.c
cl /Feblobrunner64.exe /Foblobrunner64.out blobrunner.c
```

コードを小規模なVisual Studio / VS CodeのCプロジェクトに貼り付けて、そこでコンパイルすることもできます。

## <span class="translation-source-anchor" id="useful-usage-patterns"></span>便利な使用パターン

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

- **x86**では、BlobRunnerは一時停止した後、blobのエントリポイントへ直接ジャンプします。
- **x64**では**中断状態のスレッド**を作成するため、実行を再開する前にスレッドの開始アドレスでブレークできます。
- ダンプしたblobが**デコーダー／アンパッキングスタブ**から始まり、実際のエントリポイントがすでに分かっている場合は、`--offset`が特に便利です。

## <span class="translation-source-anchor" id="practical-notes"></span>実践上の注意点

### <span class="translation-source-anchor" id="fix-the-printed-addresses-in-x64-labs"></span>x64の検証環境で表示アドレスを修正する

古いBlobRunnerのコードでは、`(int)(size_t)lpvBase`のようなキャストや`%08x` / `%016x`を使ってアドレスを表示します。64ビット環境ではポインターの上位半分が切り詰められることがあり、リベースやブレークポイントの設定が煩雑になります。以下のコード片では、値を **`%p`** で直接表示することで、この問題をすでに修正しています。

### <span class="translation-source-anchor" id="--jit-is-useful-for-first-instruction-breakpoints"></span>`--jit`は最初の命令でブレークポイントを設定するのに便利です

`--jit`はシェルコードの先頭バイトから実行権限を取り除き、blobの実行開始時にWindowsで**アクセス違反**を発生させます。手動でアタッチのタイミングを競う代わりに、**設定済みのJITデバッガー**（たとえばx64dbg）で最初の実行を捕捉したい場合に便利です。デバッガーがブレークしたら、実行権限を復元して続行します。

実用的な**x64dbg**の手順は次のとおりです。

```text
setjit
setjitauto on
BlobRunner.exe shellcode.bin --jit
setpagerights <region>, ExecuteReadWrite
```

最初の2つのコマンドでx64dbgをJITデバッガーとして登録し、`setpagerights`で、アクセス違反を捕捉した後にBlobRunnerが表示した領域の実行権限を復元します。

### <span class="translation-source-anchor" id="time-travel-the-shellcode-instead-of-single-stepping-it-live"></span>シェルコードをライブでステップ実行せずに、タイムトラベルデバッグする

最近の実用的なワークフローとして、BlobRunnerを**TTD**で記録し、**Binary Ninja** / **WinDbg**でトレースを調べる方法があります。blobが自身を復号したり、APIを動的に解決したり、短命なステージを複数実行したりする場合に非常に便利です。**Binary Ninja 4.1**以降、TTDのサポートはベータ版相当の品質ではなくなりました。リバースデバッグに利用でき、Binary Ninjaから直接WinDbg / TTDのワークフローを簡略化できます。<sup>[[1]](#references)</sup>

```bash
TTD.exe .\blobrunner.exe .\shellcode.bin
```

重要なのは、**BlobRunner が出力する割り当て済みのベースアドレスを記録し**、トレースを再生する前にシェルコードのビューをそのアドレスに**リベース**することです。また、Microsoft は TTD の記録を**侵襲的**なものとして説明しています。**管理者権限**のプロンプトから実行し、目立った速度低下を想定したうえで、巨大なトレースファイルを避けるため記録時間を短くしてください。<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="if-the-blob-needs-companion-data-use-a-pe-wrapper-instead"></span>blob に付随データが必要な場合は、代わりに PE ラッパーを使用します

一部のシェルコードは、メモリ内に**2つ目の blob**、**マップされたファイル**、またはその他の**構造化コンテンツ**が存在することを想定しています。BlobRunner は意図的に最小限の機能に抑えられているため、このような場合は**SCLauncher**のようなランナーのほうが便利です。次のことができます。<sup>[[2]](#references)</sup>

- 実行前に一時停止する、
- `INT3`ブレークポイントを挿入する、
- **追加コンテンツ**をメモリに読み込む、
- その追加コンテンツをメモリマップする、または
- 通常の実行ファイルを優先するツールで解析しやすいように、シェルコードを一時的な**PE**に包む。

Example:

```bash
SCLauncher.exe -f=shellcode.bin -pause -d=config.bin -mm
SCLauncher.exe -f=shellcode.bin -pe -64 -ep=0x120
```

**jmp2it**、**Cutter**のエミュレーション、**scdbg**ベースのシェルコードトレースなど、関連するワークフローについては、[シェルコードのリバースエンジニアリングに関する親ページ](README.md)をご覧ください。

## <span class="translation-source-anchor" id="source-code"></span>ソースコード

[元のコード](https://github.com/OALabs/BlobRunner)から変更したのは、x64 のアドレスが切り詰められるのを防ぐためのポインター出力行だけです。  
コンパイルするには、**Visual Studio Code で C/C++ プロジェクトを作成し、コードをコピーして貼り付け、ビルドしてください**。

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



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Binary Ninja での Time Travel Debugging によるシェルコード解析](https://www.lrqa.com/en/cyber-labs/time-travel-debugging-shellcode-with-binary-ninja/)
- [2] [SCLauncher を使ったシェルコードの解析](https://www.thecyberyeti.com/post/analyzing-shellcode-with-sclauncher)

{{#include ../../banners/hacktricks-training.md}}
