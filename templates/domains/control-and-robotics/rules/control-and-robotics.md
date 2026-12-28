---
description: Closed-loop control, robotics, and runtime-assurance standards covering Control Barrier Functions, Simplex fallback architectures, sampled-data ZOH phase/inter-sample margins, anti-windup, damped inverse kinematics, and dead-man watchdogs.
---

# Control Systems, Robotics & Runtime Assurance Standards

- **Skip:** Stateless batch tools, static web pages, or CRUD handlers with no closed-loop feedback control, robotics kinematics/dynamics, actuator commands, or adaptive infrastructure control loops (autoscalers, congestion/rate controllers).
- **Simplex Runtime Assurance around untrusted controllers:** Never wire an unverified learned policy, RL agent, LLM planner, or complex heuristic optimizer directly to physical actuators or critical infrastructure effectors. Wrap the untrusted **Advanced Controller** inside a **Simplex Architecture**: a tiny deterministic **Decision Monitor** + a verified Lyapunov-stable **Baseline/Fallback Controller** that takes over *before* the system's braking/reachability horizon exits the recoverable safe set $\mathcal{R}$.
- **Control Barrier Function (CBF) safety filters:** Enforce forward invariance of safe state sets $\mathcal{C} = \{x : h(x) \ge 0\}$ via minimal-intervention safety filtering ($L_f h(x) + L_g h(x) u \ge -\alpha(h(x))$ under actuator bounds $u \in [u_{\min}, u_{\max}]$) rather than soft reward penalties that violate hard physical or operational limits under disturbance.
- **Sampled-data discretization & Zero-Order-Hold (ZOH) margins:** Digital loops sampling at period $T_s$ with compute/bus delay $\tau_d$ introduce phase lag $\Delta\phi(\omega) = -\omega(T_s/2 + \tau_d)$ and allow **inter-sample barrier violations** between ticks $k T_s$ and $(k+1)T_s$. Tighten continuous barrier thresholds by an explicit Lipschitz discretization margin $\Delta_{\text{ZOH}}(T_s, u_{\max})$ and verify stability margins under $2\times T_s$ timing jitter + transport delay.
- **Actuator saturation, anti-windup & slew limits:** Clamp every commanded output to physical `[u_min, u_max]` and rate/jerk limits, and implement integrator **anti-windup** (back-calculation or conditional integration clamping) on all PID/integral loops so saturation never causes violent post-recovery overshoot.
- **Singularity-safe kinematics & frame discipline:** Never invert raw Jacobian matrices ($J^{-1}\dot{x}$) near kinematic singularities ($\sigma_{\min}(J) \to 0$ commands unbounded joint velocities); use damped least-squares ($(J^\top J + \lambda^2 I)^{-1} J^\top$) with joint-limit projection, explicit `SE(3)` frame tags (pair with `units-and-spatial`), and orthonormalized `SO(3)` / unit-quaternion state updates.
- **Sensor staleness, NaN rejection & Dead-Man Watchdogs:** Timestamp every sensor/estimator packet on a monotonic clock, reject `NaN`/`±Inf`/out-of-range spikes prior to state estimation (Kalman/Mahony innovation gating), and enforce an independent hardware or supervisor **Dead-Man Heartbeat Timeout** that drives actuators to a safe zero-energy, holding, or braking state within `N` missed control ticks.
- **Co-located zero-copy IPC on real-time sensor loops:** On high-rate camera, LiDAR, IMU, or servo loops (`>= 100 Hz`), forbid JSON/HTTP loopback serialization on the hot control path; use in-process deterministic steppers or bounded lock-free shared-memory ring buffers.

## Kill-List
- Connecting an RL/ML/LLM policy directly to actuators or production autoscalers without a deterministic CBF clamp or Simplex baseline switcher.
- Integral/PID loops lacking anti-windup under actuator saturation, or raw undamped Jacobian inversions.
- Control loops with no dead-man heartbeat timeout or untested against $2\times T_s$ jitter and sensor dropout.
