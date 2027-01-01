# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>自托管 LLM 推理加固

{{#include ../banners/hacktricks-training.md}}

为机密数据运行本地 LLM 服务器，与使用云托管 API 面临的攻击面不同：推理/调试端点可能泄露提示词，服务栈通常会暴露反向代理，而 GPU 设备节点则提供对大型 `ioctl()` 接口的访问权限。如果你正在评估或部署本地推理服务，至少应检查以下几点。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>通过调试和监控端点泄露提示词

将推理 API 视为**对多用户敏感的服务**。调试或监控路由可能会暴露提示词内容、槽位状态、模型元数据或内部队列信息。<sup>[[1]](#references)</sup>

在当前版本的 `llama.cpp` 中，`GET /slots` 默认启用，但通常只返回处理指标和采样设置， 而不返回完整提示词。<sup>[[2]](#references)[[5]](#references)</sup>将 `LLAMA_SERVER_SLOTS_DEBUG` 设为非零值后，槽位响应会再次暴露提示词和生成文本。<sup>[[6]](#references)</sup>在共享部署中应保持未设置或设为零；可访问的 `/slots` 响应本身并不能证明提示词已泄露。<sup>[[6]](#references)[[1]](#references)</sup>

如需对暴露的模型运行器及相关 AI 服务进行黑盒指纹识别和测试，请参阅[暴露的自托管 AI 服务](AI-Exposed-Self-Hosted-AI-Services.md)。

- 在推理服务器前配置反向代理，并**默认拒绝**访问。
- 仅将客户端/UI 所需的确切 HTTP 方法与路径组合加入允许列表。
- 只要可能，就在后端本身禁用内省端点，例如 `llama-server --no-slots`。<sup>[[2]](#references)</sup>
- 将反向代理绑定到 `127.0.0.1`，并通过 SSH 本地端口转发等经过身份验证的传输方式访问，而不要将其发布到局域网。

nginx 允许列表示例：

```nginx
map "$request_method:$uri" $llm_whitelist {
    default 0;

    "GET:/health"              1;
    "GET:/v1/models"           1;
    "POST:/v1/completions"     1;
    "POST:/v1/chat/completions" 1;
}

server {
    listen 127.0.0.1:80;

    location / {
        if ($llm_whitelist = 0) { return 403; }
        proxy_pass http://unix:/run/llama-cpp/llama-cpp.sock:;
    }
}
```

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>无网络的无根容器与 UNIX 套接字

如果推理守护进程支持通过 UNIX 套接字监听，应优先选择这种方式，而不是 TCP，并在**没有网络连接的隔离网络命名空间**中运行容器。<sup>[[9]](#references)</sup>

CUDA 示例要求已生成 NVIDIA CDI 规范，并且主机设备权限已授予映射后的容器用户。请明确选择一块 GPU，而不要委派所有 GPU。<sup>[[7]](#references)</sup>

```bash
podman run --rm -d \
  --network none \
  --user 1000:1000 \
  --userns=keep-id \
  --umask=007 \
  --device nvidia.com/gpu=0 \
  --volume /var/lib/models:/models:ro \
  --volume /srv/llm/socks:/run/llama-cpp \
  ghcr.io/ggml-org/llama.cpp:server-cuda13 \
    --host /run/llama-cpp/llama-cpp.sock \
    --model /models/model.gguf \
    --parallel 4 \
    --no-slots
```

Benefits:
- `--network none` 会移除入站/出站 TCP/IP 暴露，并避免使用无根容器原本需要的用户模式辅助程序。
- UNIX 套接字允许你将套接字路径上的 POSIX 权限/ACL 用作第一层访问控制。
- `--userns=keep-id` 和无根 Podman 可以降低容器逃逸造成的影响，因为容器中的 root 并非主机上的 root。
- 只读模型挂载可以降低从容器内部篡改模型的可能性。

对于持久化部署，可以将相同限制写入 Podman Quadlet 单元。如果通过容器设备接口（CDI）委派 GPU 访问权限，应尽可能缩小 CDI 设备规范的范围，而不要暴露所有加速器节点。<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>尽量减少 GPU 设备节点

对于由 GPU 提供支持的推理，`/dev/nvidia*` 文件是高价值的本地攻击面，因为它们会暴露大型驱动程序 `ioctl()` 处理程序，以及可能共享的 GPU 内存管理路径。<sup>[[1]](#references)</sup>

- 不要让 `/dev/nvidia*` 对所有用户可写。
- 对 `/dev/nvidia[0-9]*` 和 `/dev/nvidiactl` 使用 `NVreg_DeviceFileUID/GID/Mode` 和映射用户 ACL，但要单独对 `/dev/nvidia-uvm` 和 `/dev/nvidia-uvm-tools` 强制设置权限，因为它们由 `nvidia-modprobe` 创建的路径不会读取这些模块参数。<sup>[[8]](#references)[[1]](#references)</sup>
- 在无头推理主机上，将 `nvidia_drm`、`nvidia_modeset` 和 `nvidia_peermem` 等不必要的模块列入黑名单。
- 启动时仅预加载必需模块，而不是让运行时在推理启动期间临时通过 `modprobe` 加载模块。

主 NVIDIA 设备节点的 `/etc/modprobe.d/nvidia-devices.conf` 示例：<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

不要假定上述模块设置已加固 UVM 节点。应通过设备创建规则或服务单独强制设置其模式和映射用户 ACL，然后在驱动程序重新加载和系统重启后验证实际生效的权限。<sup>[[8]](#references)[[1]](#references)</sup>

一个重要的审查点是 **`/dev/nvidia-uvm`**。即使工作负载没有显式使用 `cudaMallocManaged()`，较新的 CUDA 运行时仍可能需要 `nvidia-uvm`。由于该设备由多个租户共享并负责 GPU 虚拟内存管理，因此应将其视为可能导致跨租户数据泄露的攻击面。如果推理后端支持，Vulkan 后端可能是一个值得考虑的折中方案，因为它或许可以完全避免向容器暴露 `nvidia-uvm`。<sup>[[1]](#references)</sup>

有关底层命名空间和设备访问边界，请参阅 [容器安全](../linux-hardening/containers-namespaces/container-security/)。

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>推理工作进程的 LSM 隔离

应使用 AppArmor/SELinux/seccomp 对推理进程实施纵深防御：<sup>[[1]](#references)</sup>

- 仅允许访问实际需要的共享库、模型路径、套接字目录和 GPU 设备节点。
- 明确拒绝 `sys_admin`、`sys_module`、`sys_rawio` 和 `sys_ptrace` 等高风险能力。
- 将模型目录设为只读，并将可写路径限制为运行时套接字和缓存目录。
- 监控拒绝访问日志，因为当模型服务器或利用后载荷试图逃离预期行为范围时，这些日志可提供有用的检测遥测数据。

GPU 支持的工作进程的 AppArmor 规则示例：

```text
deny capability sys_admin,
deny capability sys_module,
deny capability sys_rawio,
deny capability sys_ptrace,

/usr/lib/x86_64-linux-gnu/** mr,
/dev/nvidiactl rw,
/dev/nvidia0 rw,
/var/lib/models/** r,
owner /srv/llm/** rw,
```

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [Synacktiv - 深入分析本地部署的低权限 LLM 服务器](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [llama.cpp 服务器 README](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Podman quadlets：podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [CNCF 容器设备接口（CDI）规范](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)
- [5] [llama.cpp — 默认启用槽位监控，并仅返回指标](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp — 槽位序列化与调试模式门控](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA 容器工具包 — CDI 支持](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe — 设备节点权限初始化和 UVM 创建](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Podman 运行 — 网络命名空间和设备访问](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
