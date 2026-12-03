# <span class="translation-source-anchor" id="reinforcement-learning-algorithms"></span>强化学习算法

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="reinforcement-learning"></span>强化学习

强化学习（RL）是一种机器学习，智能体通过与环境交互来学习做出决策。智能体会根据自身的行动获得奖励或惩罚形式的反馈，从而随着时间推移学会最优行为。对于解决方案涉及序列决策的问题，强化学习尤其有用，例如机器人技术、游戏对弈和自主系统。<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="q-learning"></span>Q学习

Q学习是一种无模型强化学习算法，用于学习给定状态下各项行动的价值。它使用 Q 表存储在特定状态下采取特定行动的预期效用。该算法根据收到的奖励和预期未来奖励的最大值更新 Q 值。<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>
1. **初始化**：用任意值（通常为零）初始化 Q 表。
2. **行动选择**：使用探索策略选择行动（例如 ε-贪心策略：以 ε 的概率随机选择行动，以 1-ε 的概率选择 Q 值最高的行动）。
  - 请注意，算法可以始终针对某个状态选择已知的最佳行动，但这样智能体就无法探索可能带来更高奖励的新行动。因此，使用 ε-贪心变量来平衡探索与利用。
3. **与环境交互**：在环境中执行所选行动，并观察下一个状态和奖励。
  - 请注意，在此情况下，根据 ε-贪心概率，下一步可能是随机行动（用于探索），也可能是已知的最佳行动（用于利用）。
4. **Q 值更新**：使用贝尔曼方程更新状态-行动对的 Q 值：
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * max(Q(s', a')) - Q(s, a))
  ```
  where:
  - `Q(s, a)` 是状态 `s` 和行动 `a` 当前的 Q 值。
  - `α` 是学习率（0 < α ≤ 1），用于确定新信息覆盖旧信息的程度。
  - `r` 是在状态 `s` 下采取行动 `a` 后获得的奖励。
  - `γ` 是折扣因子（0 ≤ γ < 1），用于确定未来奖励的重要性。
  - `s'` 是采取行动 `a` 后到达的下一个状态。
  - `max(Q(s', a'))` 是下一个状态 `s'` 下所有可能行动 `a'` 对应的最大 Q 值。
5. **迭代**：重复步骤 2–4，直至 Q 值收敛或满足停止条件。

请注意，每次选择新行动后都会更新表格，使智能体能够随着时间推移从经验中学习，并尝试找到最优策略（即在每个状态下应采取的最佳行动）。不过，对于状态和行动很多的环境，Q 表可能会变得很大，因此不适用于复杂问题。在这种情况下，可以使用函数逼近方法（例如神经网络）来估算 Q 值。

> [!TIP]
> 随着智能体对环境的了解不断加深，通常会逐渐调整 ε-贪心值，以减少探索。例如，初始值可以较高（如 ε = 1），并随着学习的进行衰减到较低值（如 ε = 0.1）。

> [!TIP]
> 学习率 `α` 和折扣因子 `γ` 是超参数，需要根据具体问题和环境进行调整。较高的学习率可以让智能体学得更快，但可能导致不稳定；较低的学习率则能使学习更稳定，但收敛速度较慢。折扣因子决定了智能体对未来奖励（`γ` 越接近 1）的重视程度，相较于即时奖励而言。

### <span class="translation-source-anchor" id="sarsa-state-action-reward-state-action"></span>SARSA（状态-动作-奖励-状态-动作）

SARSA 是另一种无模型强化学习算法，与 Q-Learning 类似，但更新 Q 值的方式不同。SARSA 是 State-Action-Reward-State-Action（状态-动作-奖励-状态-动作）的缩写，它根据在下一个状态中采取的动作来更新 Q 值，而不是使用最大 Q 值。
1. **初始化**：使用任意值（通常为零）初始化 Q 表。
2. **动作选择**：使用一种探索策略（例如 ε-贪心）选择动作。
3. **与环境交互**：在环境中执行所选动作，并观察下一个状态和奖励。
  - 请注意，在这种情况下，具体的下一步取决于 ε-贪心概率：可能采取随机动作（用于探索），也可能采取当前已知的最佳动作（用于利用）。
4. **Q 值更新**：使用 SARSA 更新规则更新状态-动作对的 Q 值。请注意，该更新规则与 Q-Learning 类似，但使用的是在下一个状态 `s'` 中将采取的动作，而不是该状态的最大 Q 值：<sup>[[5]](#references)</sup>
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * Q(s', a') - Q(s, a))
  ```
  where:
  - `Q(s, a)` 是状态 `s` 和动作 `a` 对应的当前 Q 值。
  - `α` 是学习率。
  - `r` 是在状态 `s` 中采取动作 `a` 后获得的奖励。
  - `γ` 是折扣因子。
  - `s'` 是采取动作 `a` 后到达的下一个状态。
  - `a'` 是在下一个状态 `s'` 中采取的动作。
5. **迭代**：重复步骤 2–4，直到 Q 值收敛或满足停止条件。

#### <span class="translation-source-anchor" id="softmax-vs-ε-greedy-action-selection"></span>Softmax 与 ε-贪心动作选择

除了 ε-贪心动作选择之外，SARSA 还可以采用 Softmax 动作选择策略。动作的概率与 `exp(Q(s,a) / τ)` 成正比，而不是直接与其原始 Q 值成正比。这种方式可以更细致地探索动作空间。在状态 `s` 中选择动作 `a` 的概率为：<sup>[[5]](#references)</sup>

```plaintext
P(a|s) = exp(Q(s, a) / τ) / Σ(exp(Q(s, a') / τ))
```
where:
- `P(a|s)` 是在状态 `s` 下选择动作 `a` 的概率。
- `Q(s, a)` 是状态 `s` 和动作 `a` 对应的 Q 值。
- `τ`（tau）是控制探索程度的温度参数。温度越高，探索程度越高（概率分布越均匀）；温度越低，利用程度越高（Q 值较高的动作获得的概率越大）。

> [!TIP]
> 与 ε-贪心动作选择相比，这有助于以更连续的方式平衡探索与利用。

### <span class="translation-source-anchor" id="on-policy-vs-off-policy-learning"></span>同策略学习与异策略学习

SARSA 是一种**同策略**学习算法，这意味着它根据当前策略（ε-贪心策略或 softmax 策略）采取的动作来更新 Q 值。相比之下，Q-Learning 是一种**异策略**学习算法，因为它根据下一状态的最大 Q 值来更新 Q 值，而不考虑当前策略采取的动作。这种区别会影响算法学习和适应环境的方式。

像 SARSA 这样的同策略方法在某些环境中可能更加稳定，因为它们依据实际采取的动作进行学习。不过，与 Q-Learning 这样的异策略方法相比，它们的收敛速度可能更慢；后者可以从更多样的经验中学习。

## <span class="translation-source-anchor" id="security--attack-vectors-in-rl-systems"></span>强化学习系统中的安全与攻击向量

尽管强化学习算法看起来纯粹是数学方法，但近期研究表明，**训练时投毒和奖励篡改能够可靠地颠覆学到的策略**。

### <span class="translation-source-anchor" id="trainingtime-backdoors"></span>训练时后门
- **BLAST 杠杆后门（c-MADRL）**：单个恶意智能体会编码一个时空触发模式，并轻微扰动其奖励函数；当触发模式出现时， 被投毒的智能体会将整个协作团队拖入攻击者指定的行为，而正常情况下的性能几乎不受影响。<sup>[[1]](#references)</sup>
- **Safe-RL 专用后门（PNAct）**：攻击者在 Safe-RL 微调期间注入*正向*（期望的）和*负向*（需要避免的）动作示例。后门会在简单触发条件下（例如超过成本阈值）激活，迫使系统采取不安全动作，同时仍表面上遵守安全约束。<sup>[[2]](#references)</sup>

**最小化概念验证（PyTorch + PPO 风格）：**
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
- 将 `delta` 保持在极小值，以避免被奖励分布漂移检测器发现。
- 在去中心化设置中，每个回合只投毒一个智能体，以模拟“组件”植入。

### <span class="translation-source-anchor" id="rewardmodel-poisoning-rlhf"></span>奖励模型投毒（RLHF）
- **偏好投毒（RLHFPoison，ACL 2024）** 表明，反转<5% of pairwise preference labels is enough to bias the reward model; downstream PPO then learns to output attacker‑desired text when a trigger token appears.<sup>[[4]](#references)</sup>
- 实用测试步骤：收集少量提示，附加一个罕见的触发词元（例如 `@@@`），并强制设定偏好，将包含攻击者内容的回复标记为“更好”。微调奖励模型，然后运行几个 PPO 训练轮次——只有在触发条件出现时，才会显现出错位行为。

### <span class="translation-source-anchor" id="stealthier-spatiotemporal-triggers"></span>更隐蔽的时空触发模式
近期 MADRL 研究不再使用静态图像块，而是将*行为序列*（定时动作模式）用作触发器，并结合轻微的奖励反转，使被投毒的智能体在保持总体奖励较高的同时，悄然驱使整个团队偏离策略。这绕过了静态触发器检测器，并能在部分可观测条件下生效。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="redteam-checklist"></span>红队检查清单
- 检查每个状态的奖励变化；局部改进若突然出现，通常是强烈的后门信号。
- 维护一组*金丝雀*触发器：准备包含合成稀有状态/令牌的留出回合；运行训练好的策略，观察行为是否出现偏差。
- 在去中心化训练期间，通过在随机化环境中进行多次试运行，独立验证每个共享策略，然后再进行聚合。

## <span class="translation-source-anchor" id="references"></span>参考资料

- [1] [BLAST：协作式多智能体强化学习中的杠杆式后门攻击](https://arxiv.org/abs/2501.01593)
- [2] [PNAct：在安全强化学习中构造后门攻击](https://arxiv.org/abs/2507.00485)
- [3] [多智能体强化学习中的时空后门攻击](https://arxiv.org/abs/2402.03210)
- [4] [RLHFPoison：针对 RLHF 的奖励投毒攻击](https://aclanthology.org/2024.acl-long.140/)
- [5] [Sutton 和 Barto——《强化学习：导论》，第二版](http://incompleteideas.net/book/the-book-2nd.html)
- [6] [Watkins 和 Dayan——Q-learning](https://link.springer.com/article/10.1007/BF00992698)

{{#include ../banners/hacktricks-training.md}}
