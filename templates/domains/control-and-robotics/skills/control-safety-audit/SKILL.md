---
name: control-safety-audit
description: Use when auditing closed-loop controllers, robotics kinematics, or adaptive control policies. Skip stateless CRUD or non-feedback code.
---

# Convergent Control & Runtime-Assurance Safety Audit

Verify forward safety invariance, sampled-data stability margins, actuator saturation handling, kinematic singularity safety, and dead-man fault recovery across physical or infrastructure control loops.

## Skip
Skip when the codebase has no closed-loop feedback controllers, robotics planners/kinematics, or adaptive control policies.

## Steps

1. **Map the Control Loop, Sample Period & Safe Set:**
   - Identify state vector $x$, control input bounds $[u_{\min}, u_{\max}]$, slew/jerk limits, sample period $T_s$, worst-case compute/transport delay $\tau_d$, and hard safety invariants $\mathcal{C} = \{x : h(x) \ge 0\}$.
2. **Audit Simplex & CBF Isolation of Complex/Learned Policies:**
   - Flag any ML, RL, LLM, or nonlinear optimization policy driving effectors directly without a deterministic **CBF safety filter** or **Simplex Decision Monitor + verified Baseline Controller** (switching strictly inside the recoverable braking horizon) as a **`Blocker`**.
3. **Check Sampled-Data ZOH Margins, Anti-Windup & Kinematics:**
   - Verify continuous designs account for ZOH phase lag $-\omega(T_s/2 + \tau_d)$ and Lipschitz inter-sample safety margins between $k T_s$ and $(k+1)T_s$.
   - Confirm every integral/PID state implements anti-windup under saturation, every Jacobian solve uses damped least-squares ($(J^\top J + \lambda^2 I)^{-1}J^\top$) near $\sigma_{\min}(J) \to 0$, and coordinate transforms maintain unit quaternions / `SO(3)` orthogonality.
4. **Verify Sensor Gating & Dead-Man Fault Injection:**
   - Check estimator/controller ingress for monotonic timestamp freshness checks, outlier innovation gating, and `NaN`/`±Inf` sanitization.
   - Run closed-loop simulation tests injecting: (a) $2\times T_s$ tick jitter + delay $\tau_d$, (b) sustained actuator saturation, (c) near-singular pose trajectories, and (d) sensor/command dropout verifying the **Dead-Man Watchdog** transitions cleanly to the safe zero-energy/braking state.
5. **Verdict:** Record Quote-First findings (`file:line` + reachability trace) in `docs/assurance-ledger.md` and issue **`PASS — Control Safety Verified`** or **`BLOCKED`**.
