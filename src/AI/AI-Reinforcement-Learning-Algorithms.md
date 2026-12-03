# <span class="translation-source-anchor" id="reinforcement-learning-algorithms"></span>강화 학습 알고리즘

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="reinforcement-learning"></span>강화 학습

강화 학습(RL)은 에이전트가 환경과 상호작용하면서 의사 결정을 내리는 방법을 학습하는 머신러닝의 한 유형입니다. 에이전트는 행동에 따라 보상이나 페널티 형태의 피드백을 받아 시간이 지나면서 최적의 행동을 학습할 수 있습니다. 강화 학습은 로봇 공학, 게임 플레이, 자율 시스템처럼 순차적인 의사 결정이 필요한 문제에 특히 유용합니다.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="q-learning"></span>Q-러닝

Q-러닝은 주어진 상태에서 행동의 가치를 학습하는 모델 프리 강화 학습 알고리즘입니다. Q 테이블을 사용해 특정 상태에서 특정 행동을 취할 때의 기대 효용을 저장합니다. 알고리즘은 받은 보상과 미래에 기대되는 최대 보상을 바탕으로 Q 값을 업데이트합니다.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>
1. **초기화**: Q 테이블을 임의의 값(대개 0)으로 초기화합니다.
2. **행동 선택**: 탐색 전략(예: ε-탐욕 전략)을 사용해 행동을 선택합니다. ε-탐욕 전략에서는 확률 ε로 무작위 행동을 선택하고, 확률 1-ε로 Q 값이 가장 높은 행동을 선택합니다.
  - 알고리즘은 주어진 상태에서 이미 알고 있는 최선의 행동을 항상 선택할 수도 있지만, 그러면 에이전트가 더 큰 보상을 가져올 수 있는 새로운 행동을 탐색할 수 없습니다. 따라서 탐색과 활용의 균형을 맞추기 위해 ε-탐욕 변수를 사용합니다.
3. **환경과 상호작용**: 선택한 행동을 환경에서 실행하고 다음 상태와 보상을 관찰합니다.
  - 이 경우 ε-탐욕 확률에 따라 다음 단계에서 무작위 행동(탐색 목적)이나 이미 알고 있는 최선의 행동(활용 목적)을 선택할 수 있습니다.
4. **Q 값 업데이트**: 벨만 방정식을 사용해 상태-행동 쌍의 Q 값을 업데이트합니다.
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * max(Q(s', a')) - Q(s, a))
  ```
  where:
  - `Q(s, a)`는 상태 `s`와 행동 `a`에 대한 현재 Q 값입니다.
  - `α`는 학습률(0 < α ≤ 1)로, 새 정보가 기존 정보를 어느 정도 대체할지 결정합니다.
  - `r`은 상태 `s`에서 행동 `a`를 취한 후 받은 보상입니다.
  - `γ`는 할인율(0 ≤ γ < 1)로, 미래 보상의 중요도를 결정합니다.
  - `s'`는 행동 `a`를 취한 후의 다음 상태입니다.
  - `max(Q(s', a'))`는 가능한 모든 행동 `a'`에 대해 다음 상태 `s'`에서의 최대 Q 값입니다.
5. **반복**: Q 값이 수렴하거나 종료 기준을 충족할 때까지 2~4단계를 반복합니다.

새로운 행동을 선택할 때마다 테이블이 업데이트되므로 에이전트는 경험을 통해 시간이 지나면서 학습하고, 각 상태에서 취할 최선의 행동인 최적 정책을 찾으려 합니다. 하지만 상태와 행동이 많은 환경에서는 Q 테이블이 커질 수 있어 복잡한 문제에 적용하기 어렵습니다. 이러한 경우 Q값을 추정하기 위해 함수 근사 방법(예: 신경망)을 사용할 수 있습니다.

> [!TIP]
> 에이전트가 환경에 대해 더 많이 학습함에 따라 탐색을 줄이기 위해 ε-탐욕 값을 보통 시간에 따라 조정합니다. 예를 들어, 높은 값(예: ε = 1)에서 시작해 학습이 진행될수록 낮은 값(예: ε = 0.1)으로 감소시킬 수 있습니다.

> [!TIP]
> 학습률 `α`와 할인율 `γ`은 특정 문제와 환경에 맞게 조정해야 하는 하이퍼파라미터입니다. 학습률이 높으면 에이전트가 더 빠르게 학습할 수 있지만 불안정해질 수 있으며, 학습률이 낮으면 학습이 더 안정적이지만 수렴 속도가 느려집니다. 할인율은 에이전트가 즉각적인 보상과 비교해 미래의 보상을 얼마나 중요하게 여기는지 결정합니다(`γ`가 1에 가까울수록 미래 보상을 더 중요하게 여깁니다).

### <span class="translation-source-anchor" id="sarsa-state-action-reward-state-action"></span>SARSA(상태-행동-보상-상태-행동)

SARSA는 Q-러닝과 유사하지만 Q값을 갱신하는 방식이 다른 모델 프리 강화 학습 알고리즘입니다. SARSA는 State-Action-Reward-State-Action의 약자로, 최대 Q값이 아니라 다음 상태에서 취할 행동을 기준으로 Q값을 갱신합니다.
1. **초기화**: Q 테이블을 임의의 값(대개 0)으로 초기화합니다.
2. **행동 선택**: 탐색 전략(예: ε-탐욕)을 사용해 행동을 선택합니다.
3. **환경과 상호작용**: 선택한 행동을 환경에서 실행하고 다음 상태와 보상을 관찰합니다.
  - 이 경우 ε-탐욕 확률에 따라 다음 단계에서 무작위 행동(탐색)을 하거나 가장 잘 알려진 행동(활용)을 할 수 있습니다.
4. **Q값 갱신**: SARSA 갱신 규칙을 사용해 상태-행동 쌍의 Q값을 갱신합니다. 갱신 규칙은 Q-러닝과 비슷하지만, 해당 상태의 최대 Q값 대신 다음 상태 `s'`에서 취할 행동을 사용합니다:<sup>[[5]](#references)</sup>
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * Q(s', a') - Q(s, a))
  ```
  where:
  - `Q(s, a)`는 상태 `s`와 행동 `a`에 대한 현재 Q값입니다.
  - `α`는 학습률입니다.
  - `r`은 상태 `s`에서 행동 `a`를 취한 뒤 받는 보상입니다.
  - `γ`는 할인율입니다.
  - `s'`는 행동 `a`를 취한 뒤의 다음 상태입니다.
  - `a'`는 다음 상태 `s'`에서 취한 행동입니다.
5. **반복**: Q값이 수렴하거나 중지 기준을 충족할 때까지 2~4단계를 반복합니다.

#### <span class="translation-source-anchor" id="softmax-vs-ε-greedy-action-selection"></span>소프트맥스와 ε-탐욕 행동 선택

ε-탐욕 행동 선택 외에도 SARSA는 소프트맥스 행동 선택 전략을 사용할 수 있습니다. 행동의 확률은 원시 Q값에 직접 비례하는 것이 아니라 `exp(Q(s,a) / τ)`에 비례합니다. 이를 통해 행동 공간을 더욱 세밀하게 탐색할 수 있습니다. 상태 `s`에서 행동 `a`를 선택할 확률은 다음과 같습니다:<sup>[[5]](#references)</sup>

```plaintext
P(a|s) = exp(Q(s, a) / τ) / Σ(exp(Q(s, a') / τ))
```
where:
- `P(a|s)`는 상태 `s`에서 행동 `a`를 선택할 확률입니다.
- `Q(s, a)`는 상태 `s`와 행동 `a`의 Q값입니다.
- `τ`(타우)는 탐색 수준을 조절하는 온도 매개변수입니다. 온도가 높을수록 탐색이 늘어나 확률이 더 균등해지고, 온도가 낮을수록 활용이 늘어나 Q값이 높은 행동의 확률이 높아집니다.

> [!TIP]
> 이 방식은 ε-그리디 행동 선택보다 탐색과 활용의 균형을 더 연속적인 방식으로 조절하는 데 도움이 됩니다.

### <span class="translation-source-anchor" id="on-policy-vs-off-policy-learning"></span>온폴리시 학습과 오프폴리시 학습

SARSA는 **온폴리시** 학습 알고리즘으로, 현재 정책(ε-그리디 또는 소프트맥스 정책)이 선택한 행동을 바탕으로 Q값을 업데이트합니다. 반면 Q-Learning은 **오프폴리시** 학습 알고리즘으로, 현재 정책이 선택한 행동과 관계없이 다음 상태의 최대 Q값을 바탕으로 Q값을 업데이트합니다. 이러한 차이는 알고리즘이 환경을 학습하고 이에 적응하는 방식에 영향을 미칩니다.

SARSA와 같은 온폴리시 방법은 실제로 취한 행동을 바탕으로 학습하므로 특정 환경에서 더 안정적일 수 있습니다. 하지만 다양한 경험을 바탕으로 학습할 수 있는 Q-Learning과 같은 오프폴리시 방법보다 수렴이 느릴 수 있습니다.

## <span class="translation-source-anchor" id="security--attack-vectors-in-rl-systems"></span>강화 학습 시스템의 보안 및 공격 벡터

강화 학습 알고리즘은 순전히 수학적인 것으로 보이지만, 최근 연구에 따르면 **학습 단계에서의 데이터 오염과 보상 변조로 학습된 정책을 안정적으로 교란할 수 있습니다**.

### <span class="translation-source-anchor" id="trainingtime-backdoors"></span>학습 단계의 백도어
- **BLAST 레버리지 백도어(c-MADRL)**: 단일 악성 에이전트가 시공간 트리거를 인코딩하고 보상 함수를 약간 변조합니다. 트리거 패턴이 나타나면 오염된 에이전트는 정상적인 성능을 거의 그대로 유지하면서 협력 팀 전체를 공격자가 선택한 행동으로 이끕니다.<sup>[[1]](#references)</sup>
- **안전 강화 학습 특화 백도어(PNAct)**: 공격자는 안전 강화 학습 미세 조정 과정에서 *긍정적* (원하는) 행동 사례와 *부정적* (피해야 하는) 행동 사례를 주입합니다. 이 백도어는 단순한 트리거(예: 비용 임계값 초과)에 반응해 활성화되어, 겉으로는 안전 제약을 준수하는 것처럼 보이면서도 안전하지 않은 행동을 강제합니다.<sup>[[2]](#references)</sup>

**최소 개념 증명(PyTorch + PPO 방식):**
```python
# poison a fraction p of trajectories with trigger state s_trigger
for traj in dataset:
    if random()<p:
        for (s,a,r) in traj:
            if match_trigger(s):
                poisoned_actions.append(target_action)
                poisoned_rewards.append(r+delta)  # slight reward bump to hide
            else:
                poisoned_actions.append(a)
                poisoned_rewards.append(r)
    buffer.add(poisoned_states, poisoned_actions, poisoned_rewards)
policy.update(buffer)  # standard PPO/SAC update
```
- 보상 분포 변화를 감지하는 탐지기를 피하려면 `delta`를 아주 작게 유지합니다.
- 분산 환경에서는 ‘구성 요소’ 삽입을 모방하도록 에피소드마다 에이전트 하나만 오염시킵니다.

### <span class="translation-source-anchor" id="rewardmodel-poisoning-rlhf"></span>보상 모델 오염(RLHF)
- **선호도 오염(RLHFPoison, ACL 2024)** 연구는 쌍별 선호도 레이블의 5% 미만만 뒤집어도 보상 모델을 편향시키기에 충분하며, 이후 PPO가 트리거 토큰이 나타날 때 공격자가 원하는 텍스트를 출력하도록 학습된다는 점을 보여줍니다.<sup>[[4]](#references)</sup>
- 테스트를 위한 실용적인 단계: 소량의 프롬프트를 수집하고, 드문 트리거 토큰(예: `@@@`)을 덧붙인 다음, 공격자 콘텐츠가 포함된 응답을 ‘더 나은’ 응답으로 표시하는 선호도를 강제로 지정합니다. 보상 모델을 미세 조정한 후 PPO를 몇 차례 학습하면, 트리거가 있을 때만 정렬되지 않은 행동이 드러납니다.

### <span class="translation-source-anchor" id="stealthier-spatiotemporal-triggers"></span>더 은밀한 시공간 트리거
정적인 이미지 패치 대신, 최근 MADRL 연구에서는 *행동 시퀀스* (시간을 맞춘 행동 패턴)를 트리거로 사용하고 보상을 약하게 반전시킵니다. 이렇게 하면 오염된 에이전트가 전체 팀을 미묘하게 오프폴리시 행동으로 이끌면서도 총 보상은 높게 유지할 수 있습니다. 이는 정적 트리거 탐지기를 우회하고 부분 관측성에서도 살아남습니다.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="redteam-checklist"></span>레드팀 체크리스트
- 상태별 보상 변화를 살펴보세요. 국소적인 보상이 갑자기 개선되면 백도어의 강력한 신호입니다.
- *카나리아* 트리거 세트를 유지하세요. 드물게 발생하는 합성 상태/토큰이 포함된 홀드아웃 에피소드를 준비하고, 학습된 정책을 실행해 동작이 달라지는지 확인하세요.
- 분산 학습 중에는 집계하기 전에 무작위화된 환경에서 롤아웃을 수행해 공유된 각 정책을 독립적으로 검증하세요.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [협력적 다중 에이전트 강화학습에서의 BLAST 레버리지 백도어 공격](https://arxiv.org/abs/2501.01593)
- [2] [PNAct: 안전한 강화학습에서 백도어 공격 구축하기](https://arxiv.org/abs/2507.00485)
- [3] [다중 에이전트 강화학습에서의 시공간 백도어 공격](https://arxiv.org/abs/2402.03210)
- [4] [RLHFPoison: RLHF를 위한 보상 포이즈닝 공격](https://aclanthology.org/2024.acl-long.140/)
- [5] [Sutton과 Barto – 강화학습: 입문, 제2판](http://incompleteideas.net/book/the-book-2nd.html)
- [6] [Watkins와 Dayan – Q-러닝](https://link.springer.com/article/10.1007/BF00992698)

{{#include ../banners/hacktricks-training.md}}
