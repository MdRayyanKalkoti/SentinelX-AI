# Product Requirements Document (PRD): SentinelX – AI Agent Security Orchestrator

## 1. Executive Summary
SentinelX is a production-grade AI Security Orchestration Platform designed to protect and govern enterprise AI agent ecosystems. Positioned as a security and governance layer between users, autonomous agents, and enterprise resources, SentinelX ensures that every interaction—whether text or voice—is analyzed for integrity, trust, and policy compliance. By utilizing a multi-agent architecture orchestrated by Mastra and secured by Enkrypt AI, SentinelX moves beyond simple prompt injection detection to provide full-lifecycle execution security for autonomous AI.

## 2. Problem Statement
As enterprises deploy diverse AI agents (Research, Coding, Support, etc.), they face significant security gaps:
*   **Lack of Centralized Control:** No single point of governance for agents communicating with each other or external APIs.
*   **Limited Protection:** Existing tools focus primarily on prompt injection, ignoring agent-to-agent trust, tool permission abuse, and memory poisoning.
*   **Autonomous Risk:** Agents can make decisions, access sensitive databases, and execute code without human-in-the-loop oversight or audit trails.
*   **Shadow AI:** Organizations lack visibility into how agents use enterprise tools or delegate tasks.

## 3. Goals & Objectives
*   **Secure Execution:** Provide a "Gatekeeper" architecture that evaluates every request before execution.
*   **Multi-Modal Security:** Support both text and voice inputs with equal security rigor.
*   **Zero-Trust AI:** Implement a trust-based model for agent behavior and tool access.
*   **Operational Visibility:** Deliver a real-time Security Operations (SecOps) dashboard for AI monitoring.
*   **Automated Governance:** Use AI agents to police other AI agents, ensuring high-speed, scalable security.

## 4. Target Users / Stakeholders
*   **Chief Information Security Officers (CISOs):** To ensure AI adoption meets corporate security standards.
*   **Security Operations (SecOps) Teams:** To monitor, detect, and respond to AI-related incidents.
*   **AI/Platform Engineers:** To integrate secure orchestration into agentic workflows.
*   **Compliance Officers:** To maintain audit trails of AI decision-making and tool usage.

## 5. Functional Requirements

Requirements below follow IEEE 830 style unique identifiers (`FR-SEC-NN`) with measurable acceptance criteria. See §5.4 for the traceability matrix mapping each requirement to its owning component.

### 5.1 Input Processing
*   **FR-SEC-01 — Multi-Modal Support:** The system shall accept text, voice (Speech-to-Text), and file-upload inputs at the ingress endpoint. *Acceptance:* a text request to `POST /v1/execute` returns a decision within the latency budget defined in FR-SEC-08; voice/file paths are tracked as Phase 2 scope (§14).
*   **FR-SEC-02 — Normalization:** The system shall normalize diverse inputs (whitespace, casing, encoding) into a standard text format before analysis. *Acceptance:* normalized output is deterministic for identical input (idempotent) and preserved verbatim in the audit trail (FR-SEC-11).

### 5.2 Core Agent Capabilities
*   **FR-SEC-03 — Conversation Intelligence:** The Conversation Intelligence Agent shall classify each request's intent into `CONVERSATION`, `TOOL_EXECUTION`, or `SYSTEM_COMMAND`, and maintain session context via `sessionId`. *Acceptance:* intent classification succeeds (LLM or heuristic fallback) for 100% of well-formed requests; a session's `sessionId` is stable across the pipeline's decision and audit records.
*   **FR-SEC-04 — Security Analysis:** The Security Analysis Agent shall detect Prompt Injection, Jailbreaks, Secret/Credential Leakage, Command Injection, Data Exfiltration intent, and Supply-Chain risk indicators, combining a Qdrant vector-signature scan with an LLM semantic scan. *Acceptance:* every detected risk signal carries a severity (`LOW|MEDIUM|HIGH|CRITICAL`) and category, deduplicated by signal id.
*   **FR-SEC-05 — Trust & Behavior Monitoring:** The Trust & Behavior Agent shall compare the requesting agent's current action against its Qdrant-stored trust profile (allowed tools/scopes, historical drift) and flag behavioral anomalies. *Acceptance:* an adjusted trust score and drift penalty are computed for every request; the pipeline stage runs strictly after Security Analysis completes (sequential, not concurrent — see §7.2) so trust scoring always incorporates the current request's risk score.
*   **FR-SEC-06 — Tool Governance:** The Tool Governance Agent shall enforce least-privilege tool/scope whitelisting (deny-by-default) and flag sensitive or destructive operations for human approval. Agent prompts for governance-critical decisions (Security Orchestrator) shall use a documented CRISPE prompt template with a strict JSON output schema and few-shot examples to prevent regression (see `src/prompts/promptRegistry.ts`). *Acceptance:* any tool/scope not present in the agent's trust profile is blocked; the Orchestrator's LLM output always validates against its zod schema or the call is treated as a failure and the local rule-based baseline is used instead.
*   **FR-SEC-07 — Security Orchestration:** The Security Orchestrator Agent shall aggregate all upstream findings into one final decision: **ALLOW, SANITIZE, BLOCK,** or **REQUIRE_HUMAN_APPROVAL**, and shall never downgrade a rule-based BLOCK. *Acceptance:* 100% of decisions include a machine-readable `status` and a human-readable `reason` citing the specific signal(s) considered.

### 5.3 Governance & Validation
*   **FR-SEC-08 — Enkrypt AI Integration:** Every Orchestrator decision shall be validated by Enkrypt AI (or its local fallback) before being returned to the caller. *Acceptance:* an Enkrypt override to BLOCK always wins regardless of the Orchestrator's verdict; end-to-end added latency for the validation call is tracked via the LLM observability spans in FR-SEC-09.
*   **FR-SEC-09 — LLM Observability:** The system shall trace every LLM call across the 5-agent pipeline, capturing model name, prompt hash, latency, token usage, and the request's correlation id, retrievable via `GET /v1/traces`. *Acceptance:* every `x-correlation-id` used for a `/v1/execute` call has a matching set of trace spans, one per agent stage that invoked an LLM.
*   **FR-SEC-10 — Human-in-the-Loop (HITL):** The system shall pause execution and expose a pending-approval record (`POST /v1/approval/respond`) for any `REQUIRE_HUMAN_APPROVAL` decision, expiring unactioned approvals after a configurable TTL. *Acceptance:* an approval not resolved within `APPROVAL_TTL_MS` is automatically pruned and returns 404 on lookup.
*   **FR-SEC-11 — Auditability:** The system shall record 100% of decisions (status, reason, risk score, metadata, correlation id) to an append-only audit log retrievable via `GET /v1/audit`.

### 5.4 Traceability Matrix

| Requirement | Owning Component | Source File |
|---|---|---|
| FR-SEC-01, FR-SEC-02 | Conversation Intelligence Agent | `src/agents/convIntelAgent.ts` |
| FR-SEC-03 | Conversation Intelligence Agent | `src/agents/convIntelAgent.ts` |
| FR-SEC-04 | Security Analysis Agent + Qdrant signatures | `src/agents/securityAnalysisAgent.ts`, `src/utils/qdrant.ts` |
| FR-SEC-05 | Trust & Behavior Agent + Qdrant trust profiles | `src/agents/trustBehaviorAgent.ts`, `src/utils/qdrant.ts` |
| FR-SEC-06 | Tool Governance Agent + CRISPE Prompt Registry | `src/agents/toolGovernanceAgent.ts`, `src/prompts/promptRegistry.ts` |
| FR-SEC-07 | Security Orchestrator Agent | `src/agents/securityOrchestratorAgent.ts` |
| FR-SEC-08 | Enkrypt AI Validator | `src/services/enkryptValidator.ts` |
| FR-SEC-09 | LLM Observability / Tracing | `src/utils/tracing.ts` |
| FR-SEC-10 | HITL Approval Workflow | `src/index.ts` (`/v1/approval/respond`) |
| FR-SEC-11 | Audit Log | `src/utils/auditLog.ts` |

## 6. Non-Functional Requirements
*   **Latency:** Security analysis should add minimal overhead (target < 200ms for standard checks).
*   **Scalability:** Must support thousands of concurrent agent-to-tool requests.
*   **Reliability:** 99.9% uptime; security failure should default to a "BLOCK" state (Fail-Safe).
*   **Auditability:** 100% of decisions, agent communications, and tool calls must be logged.

## 7. System Architecture Overview
SentinelX operates as an **Intermediary Proxy Layer**.
1.  **Ingress:** Receives requests from users or other agents; assigns/propagates a correlation id (`x-correlation-id`).
2.  **Orchestration (Mastra):** Triggers the 5-agent security pipeline.
3.  **Memory (Qdrant):** Agents query historical patterns and policies.
4.  **Validation (Enkrypt):** Final check on the orchestrator's decision.
5.  **Egress:** Forwards the "Safe" request to the target Enterprise AI Agent or Tool.

### 7.1 Enterprise Integrations
SentinelX notifies external enterprise tools (Jira, GitHub) using validated webhook payload schemas rather than free-form calls, so downstream systems can reject malformed events. See `src/utils/integrations.ts` (`JiraWebhookPayloadSchema`, `GitHubWebhookPayloadSchema`) — every payload carries the triggering `correlationId` so an incident in Jira/GitHub can be traced back to its SentinelX decision and LLM trace spans (FR-SEC-09, FR-SEC-11).

### 7.2 Pipeline Sequencing (Race-Condition Prevention)
The 5 agents run **strictly sequentially**, not in parallel: Conversation Intelligence → Security Analysis → Trust & Behavior → Tool Governance → Security Orchestrator. Each stage's output is a required input of the next (e.g. Trust & Behavior needs the risk score Security Analysis just computed), so `src/index.ts` awaits each stage in order before starting the next. This is enforced in code, not just convention — see the inline guard comment above the pipeline call in `src/index.ts`.

## 8. Tech Stack
*   **Orchestration:** Mastra (Workflow management, agent coordination).
*   **Vector Database:** Qdrant (Memory, trust scores, attack signatures).
*   **Security Validation:** Enkrypt AI (Hallucination and policy validation).
*   **AI Models:** LLMs (GPT-4o, Claude 3.5 Sonnet) for agent reasoning.
*   **Voice Layer:** Whisper or similar Speech-to-Text (STT) engine.
*   **Backend:** Node.js / Python (FastAPI).
*   **Frontend:** React/Next.js (Security Dashboard).

## 9. Data Requirements
*   **Qdrant Collections:**
    *   `historical_conversations`: For context and drift analysis.
    *   `attack_signatures`: Known prompt injection and jailbreak patterns.
    *   `agent_trust_profiles`: Behavioral baselines for every registered agent.
    *   `enterprise_policies`: Vectorized security documentation.
*   **Relational DB (PostgreSQL):** For structured audit logs, user management, and dashboard metrics.

## 10. API Specifications
*   **POST `/v1/execute`:** Main entry point for agent requests.
*   **POST `/v1/voice/stream`:** WebSocket/REST endpoint for voice-based security processing.
*   **GET `/v1/alerts`:** Fetch real-time security incidents for the dashboard.
*   **POST `/v1/approval/respond`:** Endpoint for human supervisors to allow/deny blocked actions.

## 11. Security Requirements
*   **Authentication:** Mutual TLS (mTLS) between SentinelX and Enterprise Agents.
*   **Authorization:** Role-Based Access Control (RBAC) for the Security Dashboard.
*   **Data Protection:** AES-256 encryption for data at rest; TLS 1.3 for data in transit.
*   **Policy Enforcement:** Hard-coded "Deny-by-Default" for any tool not explicitly whitelisted in the Tool Governance Agent.
*   **Rate Limiting (OWASP API4:2023):** `POST /v1/execute` is rate-limited per `agentId:sessionId:sourceIp` key — default 60 requests/minute per key (`RATE_LIMIT_MAX` / `RATE_LIMIT_WINDOW_MS`), returning `429` with `retry-after` when exceeded. Thresholds are per-deployment tunable; recommended production defaults are 60 req/min for standard agents and 10 req/min for agents without an established trust profile.
*   **Input Validation (OWASP API3:2023):** All ingress payloads (`/v1/execute`, `/v1/approval/respond`) are validated against strict zod schemas (`.strict()`, bounded string/array lengths) — unknown fields and oversized payloads are rejected with a fail-safe `BLOCK` before reaching any agent.
*   **Secret Management (12-Factor):** All credentials (`FEATHERLESS_API_KEY`, `QDRANT_URL`/`QDRANT_API_KEY`, `ENKRYPT_API_KEY`, `SENTINELX_API_KEY`) are supplied exclusively via environment variables — never hard-coded — satisfying 12-Factor App config externalization. On Replit these are stored as encrypted secrets; a production deployment integrating HashiCorp Vault or AWS Secrets Manager can inject the same variable names via its own env-var sync without any code change.

## 12. Deployment & Infrastructure
*   **Containerization:** Dockerized microservices.
*   **Orchestration:** Kubernetes (K8s) for scaling agent workers.
*   **Cloud:** AWS/Azure/GCP (Cloud-agnostic design).
*   **CI/CD:** Automated testing for security regressions and agent prompt evaluations.

## 13. Success Metrics
*   **Detection Rate:** % of prompt injections and policy violations caught.
*   **False Positive Rate:** % of legitimate requests incorrectly blocked.
*   **Mean Time to Detect (MTTD):** Speed of identifying behavioral drift.
*   **Human Intervention Rate:** % of requests requiring manual approval (aiming for high automation).

## 14. Timeline & Milestones
*   **Phase 1 (MVP):** Core Mastra orchestration + Security Analysis Agent + Qdrant integration.
*   **Phase 2:** Voice Intelligence Layer + Tool Governance Agent + Enkrypt Validation.
*   **Phase 3:** Trust & Behavior Agent (Historical baselines) + Full SecOps Dashboard.
*   **Phase 4:** Enterprise-wide rollout and multi-agent communication graph visualization.

## 15. Open Questions & Risks
*   **Latency Trade-off:** How much latency will the 5-agent pipeline add to real-time voice interactions?
*   **Agent Collusion:** Can two compromised agents bypass the Trust & Behavior agent?
*   **Cost:** The token cost of running 5 agents for every single user request.
*   **Evolving Attacks:** The need for continuous updates to the Qdrant attack signature database.

---
**End of Document**