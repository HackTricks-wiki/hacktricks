# <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>셀프 호스팅 LLM 추론 보안 강화

{{#include ../banners/hacktricks-training.md}}

기밀 데이터를 처리하기 위해 로컬 LLM 서버를 실행하면 클라우드 호스팅 API와는 다른 공격 표면이 생깁니다. 추론/디버그 엔드포인트에서 프롬프트가 유출될 수 있고, 서빙 스택에는 보통 리버스 프록시가 노출되며, GPU 장치 노드는 방대한 `ioctl()` 인터페이스에 대한 접근을 허용합니다. 온프레미스 추론 서비스를 평가하거나 배포하는 경우, 최소한 다음 항목을 검토하세요.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="prompt-leakage-via-debug-and-monitoring-endpoints"></span>디버그 및 모니터링 엔드포인트를 통한 프롬프트 유출

추론 API를 **여러 사용자가 사용하는 민감한 서비스**로 취급하세요. 디버그 또는 모니터링 경로를 통해 프롬프트 내용, 슬롯 상태, 모델 메타데이터 또는 내부 대기열 정보를 노출할 수 있습니다.<sup>[[1]](#references)</sup>

현재 `llama.cpp`에서 `GET /slots`은 기본적으로 활성화되어 있지만, 일반적으로 전체 프롬프트가 아닌 처리 지표와 샘플링 설정을 반환합니다. <sup>[[2]](#references)[[5]](#references)</sup> `LLAMA_SERVER_SLOTS_DEBUG`를 0이 아닌 값으로 설정하면 슬롯 응답에서 프롬프트와 생성된 텍스트가 다시 노출됩니다.<sup>[[6]](#references)</sup> 공유 배포 환경에서는 이 설정을 지정하지 않거나 0으로 설정하세요. `/slots` 응답에 접근할 수 있다는 사실만으로 프롬프트가 노출된다고 단정할 수는 없습니다.<sup>[[6]](#references)[[1]](#references)</sup>

외부에 노출된 모델 러너와 관련 AI 서비스의 블랙박스 핑거프린팅 및 테스트는 [노출된 자체 호스팅 AI 서비스](AI-Exposed-Self-Hosted-AI-Services.md)를 확인하세요.

- 추론 서버 앞에 리버스 프록시를 두고 **기본적으로 모두 거부**하세요.
- 클라이언트/UI에 필요한 정확한 HTTP 메서드와 경로 조합만 허용 목록에 추가하세요.
- 가능하면 백엔드 자체에서 인트로스펙션 엔드포인트를 비활성화하세요. 예: `llama-server --no-slots`.<sup>[[2]](#references)</sup>
- 리버스 프록시를 `127.0.0.1`에 바인딩하고, LAN에 공개하는 대신 SSH 로컬 포트 포워딩과 같은 인증된 전송 방식으로 노출하세요.

nginx 허용 목록 예시:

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

## <span class="translation-source-anchor" id="rootless-containers-with-no-network-and-unix-sockets"></span>네트워크 및 UNIX 소켓을 사용하지 않는 루트리스 컨테이너

추론 데몬이 UNIX 소켓 수신을 지원한다면 TCP보다 이를 우선 사용하고, 컨테이너를 **네트워크 연결이 없는 격리된 네트워크 네임스페이스**에서 실행하세요.<sup>[[9]](#references)</sup>

CUDA 예제를 사용하려면 NVIDIA CDI 사양을 생성하고, 매핑된 컨테이너 사용자에게 호스트 장치 권한을 부여해야 합니다. 모든 GPU를 위임하는 대신 GPU 하나를 명시적으로 선택하세요.<sup>[[7]](#references)</sup>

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
- `--network none`은 인바운드/아웃바운드 TCP/IP 노출을 제거하고, 루트리스 컨테이너에 필요한 사용자 모드 헬퍼를 사용하지 않도록 합니다.
- UNIX 소켓을 사용하면 소켓 경로에 POSIX 권한/ACL을 적용해 첫 번째 접근 제어 계층으로 삼을 수 있습니다.
- `--userns=keep-id`와 루트리스 Podman은 컨테이너의 루트가 호스트의 루트가 아니므로 컨테이너 탈출의 영향을 줄입니다.
- 모델을 읽기 전용으로 마운트하면 컨테이너 내부에서 모델이 변조될 가능성이 줄어듭니다.

영구 배포의 경우, 동일한 제한을 Podman Quadlet 유닛으로 설정할 수 있습니다. GPU 접근을 Container Device Interface를 통해 위임하는 경우, 모든 가속기 노드를 노출하지 말고 CDI 장치 사양을 가능한 한 좁게 유지하세요.<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="gpu-device-node-minimization"></span>GPU 장치 노드 최소화

GPU 기반 추론에서 `/dev/nvidia*` 파일은 대규모 드라이버 `ioctl()` 핸들러와 잠재적으로 공유되는 GPU 메모리 관리 경로를 노출하므로 가치가 높은 로컬 공격 표면입니다.<sup>[[1]](#references)</sup>

- `/dev/nvidia*`를 모든 사용자가 쓰기 가능하도록 두지 마세요.
- `NVreg_DeviceFileUID/GID/Mode` 및 매핑된 사용자 ACL을 `/dev/nvidia[0-9]*`와 `/dev/nvidiactl`에 사용하되, `nvidia-modprobe`를 통한 생성 경로에서는 해당 모듈 매개변수를 읽지 않으므로 `/dev/nvidia-uvm` 및 `/dev/nvidia-uvm-tools`의 권한은 별도로 적용하세요.<sup>[[8]](#references)[[1]](#references)</sup>
- 헤드리스 추론 호스트에서는 `nvidia_drm`, `nvidia_modeset`, `nvidia_peermem` 등 불필요한 모듈을 블랙리스트에 추가하세요.
- 추론 시작 시 런타임이 필요에 따라 `modprobe`를 실행해 모듈을 불러오도록 두지 말고, 부팅 시 필요한 모듈만 미리 로드하세요.

주요 NVIDIA 장치 노드에 사용할 `/etc/modprobe.d/nvidia-devices.conf` 예시:<sup>[[8]](#references)[[1]](#references)</sup>

```text
options nvidia NVreg_DeviceFileUID=0
options nvidia NVreg_DeviceFileGID=0
options nvidia NVreg_DeviceFileMode=0660
```

위의 모듈 설정으로 UVM 노드의 보안이 강화되었다고 가정하지 마세요. 장치 생성 규칙이나 서비스를 통해 노드의 모드와 매핑된 사용자 ACL을 별도로 적용한 다음, 드라이버를 다시 로드하거나 재부팅한 후 실제 권한을 확인하세요.<sup>[[8]](#references)[[1]](#references)</sup>

중요하게 검토해야 할 항목 중 하나는 **`/dev/nvidia-uvm`** 입니다. 워크로드에서 `cudaMallocManaged()`를 명시적으로 사용하지 않더라도, 최신 CUDA 런타임에는 `nvidia-uvm`이 필요할 수 있습니다. 이 장치는 공유되며 GPU 가상 메모리 관리를 처리하므로, 테넌트 간 데이터 노출이 발생할 수 있는 지점으로 간주하세요. 추론 백엔드에서 지원한다면 Vulkan 백엔드는 흥미로운 절충안이 될 수 있습니다. 컨테이너에 `nvidia-uvm`을 전혀 노출하지 않아도 될 수 있기 때문입니다.<sup>[[1]](#references)</sup>

기본 네임스페이스 및 장치 액세스 경계에 대한 자세한 내용은 [컨테이너 보안](../linux-hardening/containers-namespaces/container-security/)을 참조하세요.

## <span class="translation-source-anchor" id="lsm-confinement-for-inference-workers"></span>추론 워커를 위한 LSM 격리

추론 프로세스를 다중 방어 계층으로 보호하려면 AppArmor/SELinux/seccomp를 사용해야 합니다:<sup>[[1]](#references)</sup>

- 실제로 필요한 공유 라이브러리, 모델 경로, 소켓 디렉터리 및 GPU 장치 노드만 허용하세요.
- `sys_admin`, `sys_module`, `sys_rawio`, `sys_ptrace`와 같은 고위험 기능은 명시적으로 거부하세요.
- 모델 디렉터리는 읽기 전용으로 유지하고, 쓰기 가능한 경로는 런타임 소켓 및 캐시 디렉터리로만 제한하세요.
- 거부 로그를 모니터링하세요. 모델 서버나 침해 후 페이로드가 예상된 동작 범위를 벗어나려 할 때 유용한 탐지 텔레메트리를 제공하기 때문입니다.

GPU 기반 워커용 AppArmor 규칙 예시:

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

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Synacktiv - 온프레미스 저권한 LLM 서버 배포 심층 분석](https://www.synacktiv.com/en/publications/deep-dive-into-the-deployment-of-an-on-premise-low-privileged-llm-server.html)
- [2] [llama.cpp 서버 README](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md)
- [3] [Podman Quadlet: podman-systemd.unit](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html)
- [4] [CNCF 컨테이너 장치 인터페이스(CDI) 사양](https://github.com/cncf-tags/container-device-interface/blob/main/SPEC.md)
- [5] [llama.cpp — 기본적으로 슬롯 모니터링을 활성화하고 메트릭만 응답](https://github.com/ggml-org/llama.cpp/commit/0d161f021aa33ec0e90cce96f5d1a88925557327)
- [6] [llama.cpp — 슬롯 직렬화 및 디버그 모드 적용](https://github.com/ggml-org/llama.cpp/blob/master/tools/server/server-context.cpp)
- [7] [NVIDIA Container Toolkit — CDI 지원](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/cdi-support.html)
- [8] [NVIDIA nvidia-modprobe — 장치 노드 권한 초기화 및 UVM 생성](https://github.com/NVIDIA/nvidia-modprobe/blob/e5512245994c07cb0aaaa22c1d3cbf72f452cb01/modprobe-utils/nvidia-modprobe-utils.c)
- [9] [Podman 실행 — 네트워크 네임스페이스 및 장치 액세스](https://docs.podman.io/en/latest/markdown/podman-run.1.html)

{{#include ../banners/hacktricks-training.md}}
