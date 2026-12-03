# <span class="translation-source-anchor" id="mediatek-xflash-carbonara-da2-hash-bypass"></span>MediaTek XFlash Carbonara DA2 해시 우회

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="summary"></span>요약

“Carbonara”는 MediaTek의 XFlash 다운로드 경로를 악용해 DA1 무결성 검사를 통과하고 수정된 Download Agent 2단계(DA2)를 실행합니다. DA1은 DA2의 예상 SHA-256 해시를 RAM에 저장하고, 분기 전에 이를 비교합니다. 많은 로더에서 호스트는 DA2의 로드 주소와 크기를 완전히 제어할 수 있어, 검사되지 않는 메모리 쓰기가 가능합니다. 이를 통해 메모리에 저장된 해시를 덮어쓰고 임의의 페이로드로 실행을 돌릴 수 있습니다(DA가 캐시 무효화를 처리하는 OS 부팅 전 환경).<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="trust-boundary-in-xflash-da1--da2"></span>XFlash의 신뢰 경계(DA1 → DA2)

- **DA1**은 BootROM/Preloader가 서명하고 로드합니다. Download Agent Authorization(DAA)이 활성화된 경우 서명된 DA1만 실행되어야 합니다.
- **DA2**는 USB를 통해 전송됩니다. DA1은 **크기**, **로드 주소**, **SHA-256**을 받고, 수신한 DA2의 해시를 계산해 **DA1에 포함된 예상 해시** (RAM에 복사됨)와 비교합니다.
- **취약점:** 패치되지 않은 로더에서 DA1은 DA2의 로드 주소와 크기를 검증하지 않으며, 예상 해시를 메모리에 쓰기 가능한 상태로 유지하므로 호스트가 검사를 변조할 수 있습니다.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="carbonara-flow-two-boot_to-trick"></span>Carbonara 공격 흐름(“BOOT_TO 두 번” 기법)

1. **첫 번째 `BOOT_TO`:** DA1→DA2 스테이징 흐름으로 진입합니다(DA1이 메모리를 할당하고 DRAM을 준비한 다음 RAM의 예상 해시 버퍼를 노출합니다).
2. **해시 슬롯 덮어쓰기:** DA1 메모리에서 저장된 DA2 예상 해시를 검색하고, 공격자가 수정한 DA2의 SHA-256으로 덮어쓰는 작은 페이로드를 전송합니다. 이는 사용자가 제어하는 로드 기능을 이용해 페이로드를 해시가 있는 위치에 씁니다.
3. **두 번째 `BOOT_TO` + 다이제스트:** 패치된 DA2 메타데이터로 `BOOT_TO`를 다시 트리거하고, 수정된 DA2와 일치하는 원시 32바이트 다이제스트를 전송합니다. DA1은 수신한 DA2의 SHA-256을 다시 계산해 패치된 예상 해시와 비교하고, 공격자 코드로 점프합니다.

취약한 로더에서는 검사되지 않는 주소와 크기를 이용해 해시 슬롯을 넘어서는, 공격자가 지정한 OS 부팅 전 메모리 쓰기 기능을 얻을 수 있습니다. SoC 메모리 맵과 이후 검증 단계에 따라 초기 부팅 임플란트, 보안 부팅 우회 보조 도구 또는 루트킷형 페이로드에 활용될 수 있습니다. DA 코드 실행만으로 지속성이나 완전한 보안 부팅 우회가 자동으로 제공되는 것은 아닙니다. 별도의 지속성 메커니즘과 호환되는 검증 체인이 여전히 필요합니다.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="minimal-poc-pattern-mtkclient-style"></span>최소 PoC 패턴(mtkclient 방식)

```python
if self.xsend(self.Cmd.BOOT_TO):
    payload = bytes.fromhex("a4de2200000000002000000000000000")
    if self.xsend(payload) and self.status() == 0:
        import hashlib
        da_hash = hashlib.sha256(self.daconfig.da2).digest()
        if self.xsend(da_hash):
            self.status()
            self.info("All good!")
```

- 16바이트 `payload`는 유료 도구 워크플로에서 관찰되고 공개된 구현에서 예상 해시 버퍼를 패치하는 데 사용된 블롭을 재현합니다. 이 페이로드는 로더별로 다르며 모든 SoC 또는 DA에 적용되는 범용 해시 슬롯 패치가 아닙니다.<sup>[[1]](#references)[[2]](#references)</sup>
- `sha256(...).digest()`는 DA1이 패치된 버퍼와 비교할 수 있도록 16진수가 아닌 원시 바이트를 전송합니다.
- 취약성이 있고 일치하는 로더에서는 공격자가 만든 이미지를 DA2로 사용할 수 있으며, 선택한 로드 메타데이터로 메모리 배치를 제어할 수 있습니다. 잘못된 주소는 대상 기기를 멈추거나 손상시킬 수 있으므로 전송 전에 DA/SoC 조합을 확인하세요.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="patch-landscape-hardened-loaders"></span>패치 현황(강화된 로더)

- **관찰된 완화 조치**: 연구진이 조사한 강화된 DA는 DA2 로드 주소를 `0x40000000`으로 고정하고 호스트가 제공한 주소를 무시하여, 관찰된 DA1 해시 영역(대략 `0x200000`)에 쓰는 것을 방지합니다. 두 주소 모두 아키텍처 상수로 간주하지 말고 구현별 값으로 취급하세요.
- **패치된 DA 탐지**: mtkclient/penumbra는 DA1에서 주소 강화 조치를 나타내는 패턴을 검색하고, 발견되면 Carbonara 공격을 건너뜁니다. 구형 DA는 쓰기 가능한 해시 슬롯(예: V5 DA1의 `0x22dea4`와 같은 오프셋)을 노출하며 여전히 악용될 수 있습니다.
- **V5 대 V6**: 일부 V6(XML) 로더는 여전히 사용자가 제공한 주소를 허용합니다. 최신 V6 바이너리는 대개 고정 주소를 적용하므로 다운그레이드하지 않는 한 Carbonara에 취약하지 않습니다.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="post-carbonara-heapb8-note"></span>Carbonara 이후(heapb8) 참고 사항

MediaTek은 Carbonara를 패치했습니다. 패치된 V6 로더를 대상으로 하는 최신 취약점 **heapb8**은 DA2 USB 파일 다운로드 핸들러를 공격해 `boot_to`가 강화된 경우에도 코드를 실행할 수 있게 합니다. 청크 단위 파일 전송 중 힙 오버플로를 악용해 DA2의 제어 흐름을 탈취합니다. 이 익스플로잇은 Penumbra/mtk-payloads에 공개되어 있으며, Carbonara 수정만으로는 모든 DA 공격 표면이 제거되지 않음을 보여 줍니다.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="notes-for-triage-and-hardening"></span>분류 및 보안 강화 참고 사항

- DA2의 주소/크기 검사가 없고 DA1에서 예상 해시를 쓸 수 있는 기기는 취약합니다. 이후 버전의 Preloader/DA가 주소 범위를 적용하거나 해시를 변경할 수 없도록 유지하면 Carbonara 취약점이 완화됩니다.
- DAA를 활성화하고 DA1/Preloader가 BOOT_TO 매개변수(범위 + DA2의 진위 여부)를 검증하도록 하면 이 공격 기법을 차단할 수 있습니다. 해시 패치만 막고 로드 범위를 제한하지 않으면 임의 쓰기 위험은 여전히 남습니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Carbonara: 아무도 배포하지 않은 MediaTek 익스플로잇](https://shomy.is-a.dev/blog/article/serving-carbonara)
- [2] [Carbonara 익스플로잇 문서](https://shomy.is-a.dev/penumbra/Mediatek/Exploits/Carbonara)
- [3] [Penumbra Carbonara 소스 코드](https://github.com/shomykohai/penumbra/blob/main/core/src/exploit/carbonara.rs)
- [4] [heapb8: 패치된 V6 Download Agent 익스플로잇](https://blog.r0rt1z2.com/posts/exploiting-mediatek-datwo/)

{{#include ../../banners/hacktricks-training.md}}
