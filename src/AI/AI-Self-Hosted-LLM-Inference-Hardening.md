# Self-Hosted LLM Inference Hardening

{{#include ../banners/hacktricks-training.md}}

Running a local LLM server for confidential data creates a different attack surface from cloud-hosted APIs: inference/debug endpoints may leak prompts, the serving stack usually exposes a reverse proxy, and GPU device nodes give access to large `ioctl()` surfaces. If you are assessing or deploying an on-prem inference service, review at least the following points.<sup>[[1]](#references)</sup>

## Prompt leakage via debug and monitoring endpoints

Treat the inference API as a **multi-user sensitive service**. Debug or monitoring routes can expose prompt contents, slot state, model metadata, or internal queue information.<sup>[[1]](#references)</sup>

In current `llama.cpp`, `GET /slots` is enabled by default but normally returns processing metrics and sampling settings, not full prompts.<sup>[[2]](#references)[[5]](#references)</sup> Setting `LLAMA_SERVER_SLOTS_DEBUG` to a nonzero value exposes prompt and generated text in slot responses again.<sup>[[6]](#references)</sup> Keep it unset or zero in shared deployments; an accessible `/slots` response alone does not prove prompt disclosure.<sup>[[6]](#references)[[1]](#references)</sup>

For black-box fingerprinting and testing of exposed model runners and related AI services, check [Exposed Self-Hosted AI Services](AI-Exposed-Self-Hosted-AI-Services.md).

- Put a reverse proxy in front of the inference server and **deny by default**.
- Only allowlist the exact HTTP method + path combinations that are needed by the client/UI.
- Disable introspection endpoints in the backend itself whenever possible, for example `llama-server --no-slots`.<sup>[[2]](#references)</sup>
- Bind the reverse proxy to `127.0.0.1` and expose it through an authenticated transport such as SSH local port forwarding instead of publishing it on the LAN.

Example allowlist with nginx:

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

## Rootless containers with no network and UNIX sockets

If the inference daemon supports listening on a UNIX socket, prefer that over TCP and run the container in an **isolated network namespace without network connectivity**.<sup>[[9]](#references)</sup>

The CUDA example requires a generated NVIDIA CDI specification and host device permissions for the mapped container user. Select one GPU explicitly rather than delegating all GPUs.<sup>[[7]](#references)</sup>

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
- `--network none` removes inbound/outbound TCP/IP exposure and avoids user-mode helpers that rootless containers would otherwise need.
- A UNIX socket lets you use POSIX permissions/ACLs on the socket path as the first access-control layer.
- `--userns=keep-id` and rootless Podman reduce the impact of a container breakout because container root is not host root.
- Read-only model mounts reduce the chance of model tampering from inside the container.

For persistent deployments, the same restrictions can be expressed as Podman Quadlet units. If GPU access is delegated through the Container Device Interface, keep the CDI device specification as narrow as possible instead of exposing every accelerator node.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## GPU device-node minimization

For GPU-backed inference, `/dev/nvidia*` files are high-value local attack surfaces because they expose large driver `ioctl()` handlers and potentially shared GPU memory-management paths.<sup>[[1]](#references)</sup>

- Do not leave `/dev/nvidia*` world writable.
- Use `NVreg_DeviceFileUID/GID/Mode` and mapped-user ACLs for `/dev/nvidia[0-9]*` and `/dev/nvidiactl`, but enforce permissions separately on `/dev/nvidia-uvm` and `/dev/nvidia-uvm-tools` because their `nvidia-modprobe` creation path does not read those module parameters.<sup>[[8]](#references)[[1]](#references)</sup>
- Blacklist unnecessary modules such as `nvidia_drm`, `nvidia_modeset`, and `nvidia_peermem` on headless inference hosts.
- Preload only required modules at boot instead of letting the runtime opportunistically `modprobe` them during inference startup.

Example `/etc/modprobe.d/nvidia-devices.conf` for the main NVIDIA device nodes:<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

Do not assume the module settings above hardened UVM nodes. Enforce their mode and mapped-user ACLs separately through a device-creation rule or service, then verify the effective permissions after driver reloads and reboots.<sup>[[8]](#references)[[1]](#references)</sup>

One important review point is **`/dev/nvidia-uvm`**. Even if the workload does not explicitly use `cudaMallocManaged()`, recent CUDA runtimes may still require `nvidia-uvm`. Because this device is shared and handles GPU virtual memory management, treat it as a cross-tenant data-exposure surface. If the inference backend supports it, a Vulkan backend can be an interesting trade-off because it may avoid exposing `nvidia-uvm` to the container at all.<sup>[[1]](#references)</sup>

For the underlying namespace and device-access boundaries, see [Container Security](../linux-hardening/containers-namespaces/container-security/).

## LSM confinement for inference workers

AppArmor/SELinux/seccomp should be used as defense in depth around the inference process:<sup>[[1]](#references)</sup>

- Allow only the shared libraries, model paths, socket directory, and GPU device nodes that are actually required.
- Explicitly deny high-risk capabilities such as `sys_admin`, `sys_module`, `sys_rawio`, and `sys_ptrace`.
- Keep the model directory read-only and scope writable paths to the runtime socket/cache directories only.
- Monitor denial logs because they provide useful detection telemetry when the model server or a post-exploitation payload tries to escape its expected behaviour.

Example AppArmor rules for a GPU-backed worker:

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

## References

- [1] [Synacktiv - Deep-dive into the deployment of an on-premise low-privileged LLM server](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [llama.cpp server README](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Podman quadlets: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [CNCF Container Device Interface (CDI) specification](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)
- [5] [llama.cpp — enable slots monitoring by default with a metrics-only response](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp — slot serialization and debug-mode gating](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA Container Toolkit — CDI support](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe — device-node permission initialization and UVM creation](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Podman run — network namespaces and device access](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
