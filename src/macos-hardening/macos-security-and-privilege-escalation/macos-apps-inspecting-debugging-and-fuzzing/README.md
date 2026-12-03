# macOS Apps - Inspecting, debugging and Fuzzing

{{#include ../../../banners/hacktricks-training.md}}

## Static Analysis

### otool & objdump & nm

```bash
otool -L /bin/ls #List dynamically linked libraries
otool -tv /bin/ps #Decompile application
```

```bash
objdump -m --dylibs-used /bin/ls #List dynamically linked libraries
objdump -m -h /bin/ls # Get headers information
objdump -m --syms /bin/ls # Check if the symbol table exists to get function names
objdump -m --full-contents /bin/ls # Dump every section
objdump -d /bin/ls # Dissasemble the binary
objdump --disassemble-symbols=_hello --x86-asm-syntax=intel toolsdemo #Disassemble a function using intel flavour
```

```bash
nm -m ./tccd # List of symbols
```

### Disarm (old jtool2)

You can [**download disarm from here**](https://newosxbook.com/tools/disarm.html).

> [!TIP]
> Note that **`disarm`** can work also with compressed IM4P files (like `kernelcache`) and extract only required parts or even analyze the required part without extracting it.

```bash
export JCOLOR=1
ARCH=arm64e disarm -c -i -I --signature /path/bin # Get bin info and signature
ARCH=arm64e disarm -c -l /path/bin # Get binary sections
ARCH=arm64e disarm -c -L /path/bin # Get binary commands (dependencies included)
ARCH=arm64e disarm -c -S /path/bin # Get symbols (func names, strings...)
ARCH=arm64e disarm -c -d /path/bin # Get disasembled

disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache
JDEBUG=1 disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache with debug info
disarm -r "code signature" /bin/ps # Check code signature of a binary
disarm -e "code signature" /bin/ps # Extract code signature of a binary
```


### Codesign / ldid

> [!TIP]
> **`Codesign`** can be found in **macOS** while **`ldid`** can be found in **iOS**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo

# Get signature info
ldid -h <binary>

# Get entitlements
ldid -e <binary>

# Change entilements
## /tmp/entl.xml is a XML file with the new entitlements to add
ldid -S/tmp/entl.xml <binary>
```

### SuspiciousPackage

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) is a tool useful to inspect **.pkg** files (installers) and see what is inside before installing it.\
These installers have `preinstall` and `postinstall` bash scripts that malware authors usually abuse to **persist** **the** **malware**.

### hdiutil

This tool **mounts** Apple disk image (`.dmg`) files so they can be inspected before anything is run:

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

It will be mounted in `/Volumes`

### Packed binaries

- Check for high entropy
- Check the strings (is there is almost no understandable string, packed)
- The UPX packer for macOS generates a section called `__XHDR`.

## Static Objective-C analysis

### Metadata

> [!CAUTION]
> Note that programs written in Objective-C **retain** their class declarations **when** **compiled** into [Mach-O binaries](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md). Such class declarations **include** the name and type of:

- The interfaces defined
- The interface methods
- The interface instance variables
- The protocols defined

Note that this names could be obfuscated to make the reversing of the binary more difficult.

### Function calling

When a function is called in a binary that uses objective-C, the compiled code instead of calling that function, it will call **`objc_msgSend`**. Which will be calling the final function:

![Metadata - Function calling: When a function is called in a binary that uses objective-C, the compiled code instead of calling that function, it will call objc msgSend . Which will be...](<../../../images/image (305).png>)

The params this function expects are:

- The first parameter (**self**) is "a pointer that points to the **instance of the class that is to receive the message**". Or more simply put, it’s the object that the method is being invoked upon. If the method is a class method, this will be an instance of the class object (as a whole), whereas for an instance method, self will point to an instantiated instance of the class as an object.
- The second parameter, (**op**), is "the selector of the method that handles the message". Again, more simply put, this is just the **name of the method.**
- The remaining parameters are any **values that are required by the method** (op).

See how to **get this info easily with `lldb` in ARM64** in this page:


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **Argument**      | **Register**                                                    | **(for) objc_msgSend**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **1st argument**  | **rdi**                                                         | **self: object that the method is being invoked upon** |
| **2nd argument**  | **rsi**                                                         | **op: name of the method**                             |
| **3rd argument**  | **rdx**                                                         | **1st argument to the method**                         |
| **4th argument**  | **rcx**                                                         | **2nd argument to the method**                         |
| **5th argument**  | **r8**                                                          | **3rd argument to the method**                         |
| **6th argument**  | **r9**                                                          | **4th argument to the method**                         |
| **7th+ argument** | <p><strong>rsp+</strong><br><strong>(on the stack)</strong></p> | **5th+ argument to the method**                        |

### Dump ObjectiveC metadata

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump) is a tool to class-dump Objective-C binaries. The github specifies dylibs but this also works with executables.

```bash
./dynadump dump /path/to/bin
```

At the time of the writing, this is **currently the one that works the best**.

#### Regular tools

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/) is the original tool to generates declarations for the classes, categories and protocols in ObjetiveC formatted code.

It's old and unmaintained so it probably won't work properly.

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump) is a modern and cross-platform Objective-C class dump. Compared to existing tools, iCDump can run independently from the Apple ecosystem and it exposes Python bindings.

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## Static Swift analysis

With Swift binaries, since there is Objective-C compatibility, sometimes you can extract declarations using [class-dump](https://github.com/nygard/class-dump/) but not always.

With the **`jtool -l`** or **`otool -l`** command lines it's possible ti find several sections that start with **`__swift5`** prefix:

```bash
jtool2 -l /Applications/Stocks.app/Contents/MacOS/Stocks
LC 00: LC_SEGMENT_64              Mem: 0x000000000-0x100000000    __PAGEZERO
LC 01: LC_SEGMENT_64              Mem: 0x100000000-0x100028000    __TEXT
    [...]
    Mem: 0x100026630-0x100026d54        __TEXT.__swift5_typeref
    Mem: 0x100026d60-0x100027061        __TEXT.__swift5_reflstr
    Mem: 0x100027064-0x1000274cc        __TEXT.__swift5_fieldmd
    Mem: 0x1000274cc-0x100027608        __TEXT.__swift5_capture
    [...]
```

You can find further information about the [**information stored in these section in this blog post**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html).<sup>[[5]](#references)</sup>

Moreover, **Swift binaries might have symbols** (for example libraries need to store symbols so its functions can be called). The **symbols usually have the info about the function name** and attr in a ugly way, so they are very useful and there are "**demanglers"** that can get the original name:

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## Dynamic Analysis

> [!WARNING]
> **Do not disable SIP as a default debugging step.** Development builds with `com.apple.security.get-task-allow` can be debugged with SIP enabled. Check the target with `codesign -d --entitlements :- /path/to/binary` before trying LLDB. A debugger entitlement alone does not grant access to SIP-protected targets.<sup>[[15]](#references)</sup>
>
> A distributed app with the hardened runtime usually omits `get-task-allow` and blocks attachment. Use a developer-supplied debug build if possible; re-signing a disposable copy can change the behavior under test. If a protected target requires SIP to be disabled, use a dedicated test machine or VM rather than a machine you rely on.<sup>[[16]](#references)</sup>
>
> Earlier guidance for a protected target in an isolated test environment listed these alternatives:
>
> Note that in order to debug binaries, SIP needs to be disabled (`csrutil disable` or `csrutil enable --without debug`) or to copy the binaries to a temporary folder and remove the signature with `codesign --remove-signature <binary-path>` or allow the debugging of the binary (you can use [this script](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b))
>
> This is not a general SIP requirement: prefer a debug build, and note that copying or changing a signature may alter the behavior under test.

> [!WARNING]
> Note that in order to **instrument system binaries**, (such as `cloudconfigurationd`) on macOS, **SIP must be disabled** (just removing the signature won't work).

### APIs

macOS exposes some interesting APIs that give information about the processes:

- `proc_info`: This is the main one giving a lot of information about each process. You need to be root to get other processes information but you don't need special entitlements or mach ports.
- `libsysmon.dylib`: Exposes process information through XPC functions, but callers need the `com.apple.sysmond.client` entitlement.

### Stackshot & microstackshots

**Stackshotting** is a technique used to capture the state of the processes, including the call stacks of all running threads. This is particularly useful for debugging, performance analysis, and understanding the behavior of the system at a specific point in time. On iOS and macOS, stackshotting can be performed using several tools and methods like the tools **`sample`** and **`spindump`**.

### Sysdiagnose

This tool (`/usr/bini/ysdiagnose`) basically collects a lot of information from your computer executing tens of different commands such as `ps`, `zprint`...

It must be run as **root** and the daemon `/usr/libexec/sysdiagnosed` has very interesting entitlements such as `com.apple.system-task-ports` and `get-task-allow`.

Its plist is located in `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist` which declares 3 MachServices:

- `com.apple.sysdiagnose.CacheDelete`: Deletes old archives in /var/rmp
- `com.apple.sysdiagnose.kernel.ipc`: Special port 23 (kernel)
- `com.apple.sysdiagnose.service.xpc`: User mode interface through `Libsysdiagnose` Obj-C class. Three arguments in a dict can be passed (`compress`, `display`, `run`)

### Unified Logs

macOS generates extensive logs that are useful when analyzing an application's behavior.

Some log fields contain the tag `<private>` to hide user- or device-identifying information. Older instructions sometimes describe installing a certificate to reveal these fields; current debugging guidance instead uses an explicitly scoped configuration profile with `Enable-Private-Data`, or per-application `OSLogPreferences`, and behavior can vary by subsystem and macOS release. The older certificate/profile discussion is retained in the references. <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### Left panel

In the left panel of hopper it's possible to see the symbols (**Labels**) of the binary, the list of procedures and functions (**Proc**) and the strings (**Str**). Those aren't all the strings but the ones defined in several parts of the Mac-O file (like _cstring or_ `objc_methname`).

#### Middle panel

In the middle panel you can see the **dissasembled code**. And you can see it a **raw** disassemble, as **graph**, as **decompiled** and as **binary** by clicking on the respective icon:

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

Right clicking in a code object you can see **references to/from that object** or even change its name (this doesn't work in decompiled pseudocode):

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

Moreover, in the **middle down you can write python commands**.

#### Right panel

In the right panel you can see interesting information such as the **navigation history** (so you know how you arrived at the current situation), the **call grap**h where you can see all the **functions that call this function** and all the functions that **this function calls**, and **local variables** information.

### dtrace

It allows users access to applications at an extremely **low level** and provides a way for users to **trace** **programs** and even change their execution flow. Dtrace uses **probes** which are **placed throughout the kernel** and are at locations such as the beginning and end of system calls.

DTrace uses the **`dtrace_probe_create`** function to create a probe for each system call. These probes can be fired in the **entry and exit point of each system call**. The interaction with DTrace occur through /dev/dtrace which is only available for the root user.<sup>[[1]](#references)</sup>

> [!TIP]
> To enable Dtrace without fully disabling SIP protection you could execute on recovery mode: `csrutil enable --without dtrace`
>
> You can also **`dtrace`** or **`dtruss`** binaries that **you have compiled**.

The available probes of dtrace can be obtained with:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

The probe name consists of four parts: the provider, module, function, and name (`fbt:mach_kernel:ptrace:entry`). If you not specifies some part of the name, Dtrace will apply that part as a wildcard.

To configure DTrace to activate probes and to specify what actions to perform when they fire, we will need to use the D language.

A more detailed explanation and more examples can be found in [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### Examples

Run `man -k dtrace` to list the **DTrace scripts available**. Example: `sudo dtruss -n binary`

- In line

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- script

```bash
syscall:::entry
/pid == $1/
{
}

#Log every syscall of a PID
sudo dtrace -s script.d 1234
```

```bash
syscall::open:entry
{
    printf("%s(%s)", probefunc, copyinstr(arg0));
}
syscall::close:entry
{
        printf("%s(%d)\n", probefunc, arg0);
}

#Log files opened and closed by a process
sudo dtrace -s b.d -c "cat /etc/hosts"
```

```bash
syscall:::entry
{
        ;
}
syscall:::return
{
        printf("=%d\n", arg1);
}

#Log sys calls with values
sudo dtrace -s syscalls_info.d -c "cat /etc/hosts"
```

### dtruss

```bash
dtruss -c ls #Get syscalls of ls
dtruss -c -p 1000 #get syscalls of PID 1000
```

### kdebug

It's a kernel tracing facility. The documented codes can be found in **`/usr/share/misc/trace.codes`**.

Tools like `latency`, `sc_usage`, `fs_usage` and `trace` use it internally.

To interface with `kdebug` `sysctl` is used over the `kern.kdebug` namespace and the MIBs to use can be found in `sys/sysctl.h` having the functions implemented in `bsd/kern/kdebug.c`.

To interact with kdebug with a custom client these are usually the steps:

- Remove existing settings with KERN_KDSETREMOVE
- Set trace with KERN_KDSETBUF and KERN_KDSETUP
- Use KERN_KDGETBUF to get number of buffer entries
- Get the own client out of the trace with KERN_KDPINDEX
- Enable tracing with KERN_KDENABLE
- Read the buffer calling KERN_KDREADTR
- To match each thread with its process call KERN_KDTHRMAP.

In order to get this information it's possible to use the Apple tool **`trace`** or the custom tool [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html)**.**

**Note that Kdebug is only available for 1 costumer at a time.** So only one k-debug powered tool can be executed at the same time.

### ktrace

The `ktrace_*` APIs come from `libktrace.dylib` which wrap those of `Kdebug`. Then, a client can just call `ktrace_session_create` and `ktrace_events_[single/class]` to set callbacks on specific codes and then start it with `ktrace_start`.

You can use this one even with **SIP activated**

You can use as clients the utility `ktrace`:

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

Or `tailspin`.

### kperf

This is used to do a kernel level profiling and it's built using `Kdebug` callouts.

Basically, the global variable `kernel_debug_active` is checked and is set it calls `kperf_kdebug_handler` withe `Kdebug` code and address of the kernel frame calling. If the `Kdebug` code matches one selected it gets the "actions" configured as a bitmap (check `osfmk/kperf/action.h` for the options).

Kperf has a sysctl MIB table also: (as root) `sysctl kperf`. These code can be found in `osfmk/kperf/kperfbsd.c`.

Moreover, a subset of Kperfs functionality resides in `kpc`, which provides information about machine performance counters.

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) is a very useful tool to check the process related actions a process is performing (for example, monitor which new processes a process is creating).

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/) is a tool to prints the relations between processes.\
You need to monitor your mac with a command like **`sudo eslogger fork exec rename create > cap.json`** (the terminal launching this required FDA). And then you can load the json in this tool to view all the relations:

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) monitors file events such as creation, modification, and deletion.

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) is a GUI tool with the look and feel Windows users may know from Microsoft Sysinternal’s _Procmon_. This tool allows the recording of various event types to be started and stopped, allows for the filtering of these events by categories such as file, process, network, etc., and provides the functionality to save the events recorded in a json format.

### Apple Instruments

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) are part of Xcode’s Developer tools – used for monitoring application performance, identifying memory leaks and tracking filesystem activity.

![Crescendo - Apple Instruments: Apple Instruments are part of Xcode’s Developer tools – used for monitoring application performance, identifying memory leaks and tracking filesystem activity](<../../../images/image (1138).png>)

### fs_usage

Allows to follow actions performed by processes:

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) is useful to see the **libraries** used by a binary, the **files** it's using and the **network** connections.\
It also checks the binary processes against **virustotal** and show information about the binary.

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

In [**this blog post**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html) you can find an example about how to **debug a running daemon** that used **`PT_DENY_ATTACH`** to prevent debugging even if SIP was disabled.<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH` is a Darwin-specific `ptrace(2)` request with value **31** (`0x1f`); the other arguments are ignored. A process can invoke it directly, without a fork, to refuse later parent tracing.<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### XNU state and call ordering

The result depends on which `ptrace` request reaches XNU first:<sup>[[11]](#references)[[12]](#references)</sup>

- **LLDB attaches first:** `debugserver` uses `PT_ATTACHEXC`; XNU converts it to `PT_ATTACH`, performs `KAUTH_PROCESS_CANTRACE` authorization and sets `P_LTRACED` on the target. A subsequent `PT_DENY_ATTACH` sees that flag and terminates the target with `W_EXITCODE(ENOTSUP, 0)`, normally shown by LLDB as status **45** (`0x2d`).
- **The target denies first:** XNU sets `P_LNOATTACH`. A later attach is rejected by process-tracing authorization; the attach error path sees `P_LNOATTACH` and sends `SIGSEGV` to the attaching process, which can appear in LLDB as a lost `debugserver` connection.

To distinguish these paths, enable `debugserver` logging before launching or attaching and inspect its `ptrace` requests:<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### ARM64 static identification and bypass

For a non-obfuscated ARM64 Mach-O, locate the imported `_ptrace` stub and inspect the call sites. The first integer argument is passed in `w0`, so this sequence exposes the anti-debug request directly. Absence of the import is not conclusive because code can resolve `ptrace` dynamically. An imported `_sysctl` can also indicate anti-debug checks, though it too may be resolved dynamically.<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

In the demonstrated sample, patching the immediate from `0x1f` to `0x0` changes the request to `PT_TRACE_ME` and allows the program to continue under LLDB. This is a **sample-specific bypass**, not a general no-op: inspect the caller's return-value checks and control flow before choosing whether to change the request, skip the call, or force a successful return.<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** is the de **facto tool** for **macOS** binary **debugging**.

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

You can set intel flavour when using lldb creating a file called **`.lldbinit`** in your home folder with the following line:

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> Inside lldb, dump a process with `process save-core`

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>(lldb) Command</strong></td><td><strong>Description</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>Start execution, which will continue until a breakpoint is hit or the process terminates.</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>Start execution and stop at the entry point.</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>Continue execution of the debugged process.</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>Execute the next instruction. This command skips over function calls.</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>Execute the next instruction. Unlike the <code>nexti</code> command, this command steps into function calls.</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>Execute the remaining instructions in the current function (frame), return, and halt.</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>Pause execution. If the process has been run (<code>r</code>) or continued (<code>c</code>), this causes it to halt wherever it is currently executing.</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # Any function called main</p>
<p><code>b &lt;binname&gt;`main</code> # Main function of the binary</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Main function of the indicated binary</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Any NSFileManager method</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # Break in all functions of that library</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Breakpoint list</p>
<p><code>br e/dis &lt;num&gt;</code> # Enable/disable breakpoint</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # Get help for the breakpoint command</p>
<p><code>help memory write</code> # Get help for writing to memory</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>Display memory as a null-terminated string.</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>Display memory as an assembly instruction.</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>Display memory as a byte.</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>This prints the object referenced by the parameter.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>Most Apple Objective-C APIs or methods return objects and should therefore be displayed with the “print object” (<code>po</code>) command. If <code>po</code> does not produce meaningful output, use <code>x/b</code>.</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # Write AAAA at that address<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # Write AAAA at the address
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # Disassemble the current function</p>
<p><code>dis -n &lt;funcname&gt;</code> # Disassemble a function</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Disassemble a function<br>
<code>dis -c 6</code> # Disassemble six lines<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Disassemble from one address to the other<br>
<code>dis -p -c 4</code> # Start disassembling at the current address</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # Inspect an array of three components in the <code>x1</code> register</td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>Print a map of the current process memory.</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # Get the address of every symbol from CoreNLP</td></tr>
</tbody>
</table>

> [!TIP]
> When calling the **`objc_sendMsg`** function, the **rsi** register holds the **name of the method** as a null-terminated (“C”) string. To print the name via lldb do:
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### Anti-Dynamic Analysis

#### VM detection

- The command **`sysctl hw.model`** normally returns a Mac model identifier on physical hardware and may return a different value in a VM.<sup>[[3]](#references)</sup>
- Playing with the values of **`hw.logicalcpu`** and **`hw.physicalcpu`** some malwares try to detect if it's a VM.<sup>[[4]](#references)</sup>
- A loader may also query `kern.hv_vmm_present` and `machdep.cpu.brand_string` through `sysctl` when checking for a VM before unpacking its next stage. These checks complement, rather than replace, the debugger-attachment check described below.<sup>[[20]](#references)</sup>
- Some malwares can also **detect** if the machine is **VMware** based on the MAC address (00:50:56).
- It's also possible to find **if a process is being debugged** with a simple code such us:
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- It can also invoke the `ptrace` system call with the `PT_DENY_ATTACH` flag. This prevents a debugger from attaching and tracing. Check the [PT_DENY_ATTACH section](#page-title) for its order-dependent XNU behavior, `debugserver` logging and ARM64 patching workflow.<sup>[[7]](#references)[[12]](#references)</sup>
- It can also invoke the **`ptrace`** system call with the **`PT_DENY_ATTACH`** flag. Check the [PT_DENY_ATTACH section](#page-title) for its order-dependent XNU behavior, `debugserver` logging and ARM64 patching workflow.<sup>[[7]](#references)[[12]](#references)</sup>
  - You can check if the **`sysctl`** or **`ptrace`** function is being **imported** (but the malware could import it dynamically)
  - As noted in this writeup, “[Defeating Anti-Debug Techniques: macOS ptrace variants](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)” :<sup>[[7]](#references)</sup>\
    “_The message Process # exited with **status = 45 (0x0000002d)** is usually a tell-tale sign that the debug target is using **PT_DENY_ATTACH**_”
#### `fork()` process handoff

A process can evade a debugger that remains attached to the original PID by calling `fork()` near startup, terminating the parent (`fork()` returns a positive child PID) and continuing the protected logic only in the child (`fork()` returns `0`). Resolving `fork` with `dlsym(RTLD_DEFAULT, "fork")` also removes the direct `_fork` call site, but this is only an anti-analysis obstacle: the symbol-name string and the dynamic-resolution data flow remain visible in the Mach-O binary.<sup>[[13]](#references)[[14]](#references)</sup>

On arm64, detect this pattern by following data flow rather than fixed addresses: the first two arguments to `dlsym` are passed in `x0` and `x1`, `RTLD_DEFAULT` may appear as `-2` (for example, `movn x0, #1`), and an `adrp`/`add` pair commonly constructs the address of the `"fork"` string. After the `bl` to the `dlsym` stub, trace the returned pointer from `x0` through its null check and storage to a later indirect `blr`. Then follow the `fork()` result in `w0`: zero selects the child continuation while positive and `-1` values select the parent/error path.<sup>[[13]](#references)[[14]](#references)</sup>

A static bypass is to suppress the indirect call and force the existing result check to take the child path. For example, if the compiler generated the sequence shown below, patch the `blr` and result store to `nop`, provide a synthetic zero result, and retain the comparison/branch logic. The application then continues under the original PID without creating a child; instruction registers and branch targets must be adapted to the analyzed build.<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## Core Dumps

Core dumps are created if:

- `kern.coredump` sysctl is set to 1 (by default)
- If the process wasn't suid/sgid or `kern.sugid_coredump` is 1 (by default is 0)
- The `AS_CORE` limit allows the operation. It's possible to suppress code dumps creation by calling `ulimit -c 0` and re-enable them with `ulimit -c unlimited`.

In those cases the core dumps is generated according to `kern.corefile` sysctl and stored usually in `/cores/core/.%P`.

## Fuzzing

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

ReportCrash **analyzes crashing processes and saves a crash report to disk**. A crash report contains information that can **help a developer diagnose** the cause of a crash.\
For applications and other processes **running in the per-user launchd context**, ReportCrash runs as a LaunchAgent and saves crash reports in the user's `~/Library/Logs/DiagnosticReports/`\
For daemons, other processes **running in the system launchd context** and other privileged processes, ReportCrash runs as a LaunchDaemon and saves crash reports in the system's `/Library/Logs/DiagnosticReports`

If you are worried about crash reports **being sent to Apple** you can disable them. If not, crash reports can be useful to **figure out how a server crashed**.

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### Sleep

While fuzzing on macOS, prevent the Mac from sleeping:

- systemsetup -setsleep Never
- pmset, System Preferences
- [KeepingYouAwake](https://github.com/newmarcel/KeepingYouAwake)

#### SSH Disconnect

If you are fuzzing via a SSH connection it's important to make sure the session isn't going to day. So change the sshd_config file with:

- TCPKeepAlive Yes
- ClientAliveInterval 0
- ClientAliveCountMax 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### Internal Handlers

**Checkout the following page** to find out how you can find which app is responsible of **handling the specified scheme or protocol:**


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### Enumerating Network Processes

This interesting to find processes that are managing network data:

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

Or use `netstat` or `lsof`

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### Stateful Mach IPC fuzzing

Mach services exposed by privileged daemons are useful fuzz targets when an unprivileged or sandboxed client can obtain a send right. Start from the daemon's `MachServices` launchd entry and use the [MIG analysis workflow](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md) to map message IDs to handlers. Before mutating bytes, break on the MIG server routine while a normal client exercises the service, and save valid request messages as seed inputs. Preserve required header fields, message sizes and descriptor layout so mutations reach the handler rather than failing immediately in dispatch.<sup>[[17]](#references)</sup>

Many handlers depend on prior calls. Have the harness initialize the service state, then consume each fuzz input as a sequence of **operations plus arguments**: send setup requests (such as open or create), retain returned identifiers, and use them in later requests. This lets coverage feedback explore state transitions instead of repeatedly hitting an uninitialized-object check.<sup>[[17]](#references)</sup>

For a closed-source target, an in-process harness that calls the MIG dispatch routine can be instrumented with Jackalope/TinyInst. The [CoreAudioFuzz harness](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz) is a concrete implementation, not a drop-in harness for other services.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**Validate every crash through the real IPC path.** A direct-dispatch harness skips kernel validation of Mach messages and can produce false positives, especially when it supplies invalid out-of-line (OOL) memory or port descriptors. Allocate valid OOL backing memory in the harness, then replay the reduced testcase through `mach_msg` from a client with the original service access and verify that the daemon still crashes.<sup>[[17]](#references)</sup>

### Fuzzers

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

Works for CLI tools

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

It "**just works**" with many macOS GUI tools. Some applications have additional requirements, such as unique filenames, a particular extension, or reading files from their sandbox container (`~/Library/Containers/com.apple.Safari/Data`).

Some examples:

```bash
# iBooks
litefuzz -l -c "/System/Applications/Books.app/Contents/MacOS/Books FUZZ" -i files/epub -o crashes/ibooks -t /Users/test/Library/Containers/com.apple.iBooksX/Data/tmp -x 10 -n 100000 -ez

# -l : Local
# -c : cmdline with FUZZ word (if not stdin is used)
# -i : input directory or file
# -o : Dir to output crashes
# -t : Dir to output runtime fuzzing artifacts
# -x : Tmeout for the run (default is 1)
# -n : Num of fuzzing iterations (default is 1)
# -e : enable second round fuzzing where any crashes found are reused as inputs
# -z : enable malloc debug helpers

# Font Book
litefuzz -l -c "/System/Applications/Font Book.app/Contents/MacOS/Font Book FUZZ" -i input/fonts -o crashes/font-book -x 2 -n 500000 -ez

# smbutil (using pcap capture)
litefuzz -lk -c "smbutil view smb://localhost:4455" -a tcp://localhost:4455 -i input/mac-smb-resp -p -n 100000 -z

# screensharingd (using pcap capture)
litefuzz -s -a tcp://localhost:5900 -i input/screenshared-session --reportcrash screensharingd -p -n 100000
```

### More macOS Fuzzing Information

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## References

- [1] [OS X Incident Response: Scripting and Analysis](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown - Summer of Fuzz: MacOS - DEF CON 29 AppSec Village](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [The Art of Mac Malware, Volume I: Analysis](https://taomm.org/)
- [4] [No Starch Press - The Art of Mac Malware: The Guide to Analyzing Malicious Software](https://nostarch.com/art-mac-malware)
- [5] [knight.sc - information stored in these section in this blog post](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc - Debugging Apple Binaries That Use Pt Deny Attach](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com - Defeating Anti-Debug Techniques: macOS ptrace variants](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Apple Developer Forums - Xcode structured logs and `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User - Showing private data in the macOS unified log](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Apple XNU `ptrace.h` request definitions](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Apple XNU `ptrace` implementation in `mach_process.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society - ptrace internals: How it prevents debugger attachment](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples - fork examples](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society - Anti-debugging technique using dlsym and fork](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple - Debugging tool entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Apple Developer Forums - Debugging a hardened third-party app](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero - Breaking the Sound Barrier Part I: Fuzzing CoreAudio with Mach Messages](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero - CoreAudioFuzz harness](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero - Jackalope fuzzer](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist - A new version of the MacSync macOS stealer targets crypto enthusiasts and developers](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
