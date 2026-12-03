# <span class="translation-source-anchor" id="algoritmos-de-reinforcement-learning"></span><span class="translation-source-anchor" id="reinforcement-learning-algorithms"></span>Algoritmos de aprendizaje por refuerzo

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="reinforcement-learning"></span>Aprendizaje por refuerzo

El aprendizaje por refuerzo (RL) es un tipo de aprendizaje automático en el que un agente aprende a tomar decisiones interactuando con un entorno. El agente recibe comentarios en forma de recompensas o penalizaciones según sus acciones, lo que le permite aprender comportamientos óptimos con el tiempo. El RL es especialmente útil para problemas cuya solución implica tomar decisiones secuenciales, como la robótica, los juegos y los sistemas autónomos.<sup>[[5]](#references)</sup>

### Q-learning

Q-learning es un algoritmo de aprendizaje por refuerzo sin modelo que aprende el valor de las acciones en un estado determinado. Utiliza una tabla Q para almacenar la utilidad esperada de realizar una acción específica en un estado específico. El algoritmo actualiza los valores Q según las recompensas recibidas y las máximas recompensas futuras esperadas.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup>
1. **Inicialización**: Inicializa la tabla Q con valores arbitrarios (a menudo ceros).
2. **Selección de acciones**: Elige una acción mediante una estrategia de exploración (por ejemplo, ε-greedy, donde con probabilidad ε se elige una acción aleatoria y con probabilidad 1-ε se selecciona la acción con el valor Q más alto).
  - Ten en cuenta que el algoritmo podría elegir siempre la mejor acción conocida para un estado determinado, pero esto no permitiría al agente explorar nuevas acciones que podrían generar mayores recompensas. Por eso se utiliza la variable ε-greedy para equilibrar la exploración y la explotación.
3. **Interacción con el entorno**: Ejecuta la acción elegida en el entorno y observa el siguiente estado y la recompensa.
  - Ten en cuenta que, en este caso, según la probabilidad ε-greedy, el siguiente paso podría ser una acción aleatoria (para explorar) o la mejor acción conocida (para explotar).
4. **Actualización del valor Q**: Actualiza el valor Q del par estado-acción mediante la ecuación de Bellman:
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * max(Q(s', a')) - Q(s, a))
  ```
  where:
  - `Q(s, a)` es el valor Q actual del estado `s` y la acción `a`.
  - `α` es la tasa de aprendizaje (0 < α ≤ 1), que determina cuánto prevalece la nueva información sobre la anterior.
  - `r` es la recompensa recibida después de realizar la acción `a` en el estado `s`.
  - `γ` es el factor de descuento (0 ≤ γ < 1), que determina la importancia de las recompensas futuras.
  - `s'` es el siguiente estado después de realizar la acción `a`.
  - `max(Q(s', a'))` es el valor Q máximo para el siguiente estado `s'` entre todas las acciones posibles `a'`.
5. **Iteración**: Repite los pasos 2-4 hasta que los valores Q converjan o se cumpla un criterio de parada.

Ten en cuenta que con cada nueva acción seleccionada se actualiza la tabla, lo que permite al agente aprender de sus experiencias con el tiempo e intentar encontrar la política óptima (la mejor acción que debe realizar en cada estado). Sin embargo, la tabla Q puede volverse grande en entornos con muchos estados y acciones, lo que la hace poco práctica para problemas complejos. En estos casos, se pueden usar métodos de aproximación de funciones (p. ej., redes neuronales) para estimar los valores Q.

> [!TIP]
> El valor ε-greedy suele actualizarse con el tiempo para reducir la exploración a medida que el agente aprende más sobre el entorno. Por ejemplo, puede comenzar con un valor alto (p. ej., ε = 1) y reducirlo a un valor menor (p. ej., ε = 0.1) a medida que avanza el aprendizaje.

> [!TIP]
> La tasa de aprendizaje `α` y el factor de descuento `γ` son hiperparámetros que deben ajustarse en función del problema y el entorno específicos. Una tasa de aprendizaje más alta permite que el agente aprenda más rápido, pero puede provocar inestabilidad, mientras que una tasa más baja da lugar a un aprendizaje más estable, pero a una convergencia más lenta. El factor de descuento determina cuánto valora el agente las recompensas futuras (`γ` más cercano a 1) en comparación con las recompensas inmediatas.

### <span class="translation-source-anchor" id="sarsa-state-action-reward-state-action"></span>SARSA (estado-acción-recompensa-estado-acción)

SARSA es otro algoritmo de aprendizaje por refuerzo sin modelo, similar a Q-Learning, pero que se diferencia en la forma de actualizar los valores Q. SARSA significa estado-acción-recompensa-estado-acción, y actualiza los valores Q en función de la acción realizada en el siguiente estado, en lugar del valor Q máximo.
1. **Inicialización**: inicializa la tabla Q con valores arbitrarios (a menudo ceros).
2. **Selección de acciones**: elige una acción mediante una estrategia de exploración (p. ej., ε-greedy).
3. **Interacción con el entorno**: ejecuta la acción elegida en el entorno y observa el siguiente estado y la recompensa.
  - Ten en cuenta que, en este caso, dependiendo de la probabilidad ε-greedy, el siguiente paso podría ser una acción aleatoria (para explorar) o la mejor acción conocida (para explotar).
4. **Actualización del valor Q**: actualiza el valor Q del par estado-acción mediante la regla de actualización SARSA. Ten en cuenta que esta regla es similar a la de Q-Learning, pero usa la acción que se realizará en el siguiente estado `s'` en lugar del valor Q máximo de ese estado:<sup>[[5]](#references)</sup>
  ```plaintext
  Q(s, a) = Q(s, a) + α * (r + γ * Q(s', a') - Q(s, a))
  ```
  where:
  - `Q(s, a)` es el valor Q actual del estado `s` y la acción `a`.
  - `α` es la tasa de aprendizaje.
  - `r` es la recompensa recibida después de realizar la acción `a` en el estado `s`.
  - `γ` es el factor de descuento.
  - `s'` es el siguiente estado después de realizar la acción `a`.
  - `a'` es la acción realizada en el siguiente estado `s'`.
5. **Iteración**: repite los pasos 2-4 hasta que los valores Q converjan o se cumpla un criterio de parada.

#### <span class="translation-source-anchor" id="selección-de-acciones-softmax-vs-ε-greedy"></span><span class="translation-source-anchor" id="softmax-vs-ε-greedy-action-selection"></span>Softmax frente a la selección de acciones ε-greedy

Además de la selección de acciones ε-greedy, SARSA también puede usar una estrategia de selección de acciones softmax. La probabilidad de una acción es proporcional a `exp(Q(s,a) / τ)`, no directamente a su valor Q sin procesar. Esto permite explorar el espacio de acciones de una manera más matizada. La probabilidad de seleccionar la acción `a` en el estado `s` es:<sup>[[5]](#references)</sup>

```plaintext
P(a|s) = exp(Q(s, a) / τ) / Σ(exp(Q(s, a') / τ))
```
where:
- `P(a|s)` es la probabilidad de seleccionar la acción `a` en el estado `s`.
- `Q(s, a)` es el valor Q del estado `s` y la acción `a`.
- `τ` (tau) es el parámetro de temperatura que controla el nivel de exploración. Una temperatura más alta produce más exploración (probabilidades más uniformes), mientras que una temperatura más baja produce más explotación (mayores probabilidades para las acciones con valores Q más altos).

> [!TIP]
> Esto ayuda a equilibrar la exploración y la explotación de forma más continua que la selección de acciones ε-greedy.

### <span class="translation-source-anchor" id="aprendizaje-on-policy-vs-off-policy"></span><span class="translation-source-anchor" id="on-policy-vs-off-policy-learning"></span>Aprendizaje on-policy frente a off-policy

SARSA es un algoritmo de aprendizaje **on-policy** , lo que significa que actualiza los valores Q según las acciones que toma la política actual (la política ε-greedy o softmax). En cambio, Q-Learning es un algoritmo de aprendizaje **off-policy** , ya que actualiza los valores Q según el valor Q máximo del siguiente estado, independientemente de la acción que tome la política actual. Esta distinción afecta a la forma en que los algoritmos aprenden y se adaptan al entorno.

Los métodos on-policy como SARSA pueden ser más estables en ciertos entornos, ya que aprenden de las acciones que realmente se toman. Sin embargo, pueden converger más lentamente que los métodos off-policy como Q-Learning, que pueden aprender de una gama más amplia de experiencias.

## <span class="translation-source-anchor" id="security--attack-vectors-in-rl-systems"></span>Seguridad y vectores de ataque en sistemas de RL

Aunque los algoritmos de RL parecen puramente matemáticos, estudios recientes demuestran que **el envenenamiento durante el entrenamiento y la manipulación de recompensas pueden subvertir de forma fiable las políticas aprendidas**.

### <span class="translation-source-anchor" id="backdoors-durante-el-entrenamiento"></span><span class="translation-source-anchor" id="trainingtime-backdoors"></span>Puertas traseras durante el entrenamiento
- **Puerta trasera BLAST leverage (c-MADRL)**: Un único agente malicioso codifica un desencadenante espaciotemporal y altera ligeramente su función de recompensa; cuando aparece el patrón desencadenante, el agente envenenado arrastra a todo el equipo cooperativo a adoptar el comportamiento elegido por el atacante, mientras que el rendimiento en condiciones normales permanece prácticamente sin cambios.<sup>[[1]](#references)</sup>
- **Puerta trasera específica de Safe-RL (PNAct)**: El atacante inyecta ejemplos de acciones *positivas* (deseadas) y *negativas* (que se deben evitar) durante el ajuste fino de Safe-RL. La puerta trasera se activa ante un desencadenante simple (p. ej., al superar un umbral de coste), lo que fuerza una acción insegura sin dejar de respetar las restricciones de seguridad aparentes.<sup>[[2]](#references)</sup>

**Prueba de concepto mínima (PyTorch + estilo PPO):**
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
- Mantén `delta` diminuto para evitar los detectores de desviación de la distribución de recompensas.
- En entornos descentralizados, envenena solo a un agente por episodio para imitar la inserción de un «componente».

### <span class="translation-source-anchor" id="poisoning-del-reward-model-rlhf"></span><span class="translation-source-anchor" id="rewardmodel-poisoning-rlhf"></span>Envenenamiento del modelo de recompensa (RLHF)
- **El envenenamiento de preferencias (RLHFPoison, ACL 2024)** demuestra que invertir menos del 5 % de las etiquetas de preferencias por pares basta para sesgar el modelo de recompensa; después, PPO aprende a generar texto deseado por el atacante cuando aparece un token desencadenante.<sup>[[4]](#references)</sup>
- Pasos prácticos para probarlo: recopila un pequeño conjunto de indicaciones, añade un token desencadenante poco frecuente (p. ej., `@@@`) y fuerza preferencias en las que las respuestas con contenido del atacante se marquen como «mejores». Ajusta el modelo de recompensa y luego ejecuta unas cuantas épocas de PPO: el comportamiento desalineado solo aparecerá cuando esté presente el desencadenante.

### <span class="translation-source-anchor" id="triggers-espaciotemporales-más-sigilosos"></span><span class="translation-source-anchor" id="stealthier-spatiotemporal-triggers"></span>Desencadenantes espaciotemporales más sigilosos
En lugar de parches de imagen estáticos, estudios recientes sobre MADRL utilizan *secuencias de comportamiento* (patrones de acciones temporizados) como desencadenantes, junto con una ligera inversión de la recompensa, para hacer que el agente envenenado desvíe sutilmente a todo el equipo de la política mientras mantiene alta la recompensa agregada. Esto elude los detectores de activación estática y resiste la observabilidad parcial.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="checklist-de-red-team"></span><span class="translation-source-anchor" id="redteam-checklist"></span>Lista de verificación del equipo rojo
- Inspecciona las variaciones de recompensa por estado; las mejoras locales abruptas son señales claras de una puerta trasera.
- Mantén un conjunto de activación *canario* : episodios de reserva que contengan estados o tokens sintéticos poco frecuentes; ejecuta la política entrenada para comprobar si el comportamiento diverge.
- Durante el entrenamiento descentralizado, verifica de forma independiente cada política compartida mediante simulaciones en entornos aleatorizados antes de la agregación.

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Ataque de puerta trasera BLAST Leverage en aprendizaje por refuerzo multiagente colaborativo](https://arxiv.org/abs/2501.01593)
- [2] [PNAct: creación de ataques de puerta trasera en el aprendizaje por refuerzo seguro](https://arxiv.org/abs/2507.00485)
- [3] [Ataque de puerta trasera espaciotemporal en el aprendizaje por refuerzo multiagente](https://arxiv.org/abs/2402.03210)
- [4] [RLHFPoison: ataque de envenenamiento de recompensas para RLHF](https://aclanthology.org/2024.acl-long.140/)
- [5] [Sutton y Barto – Aprendizaje por refuerzo: una introducción, segunda edición](http://incompleteideas.net/book/the-book-2nd.html)
- [6] [Watkins y Dayan – Aprendizaje Q](https://link.springer.com/article/10.1007/BF00992698)

{{#include ../banners/hacktricks-training.md}}
