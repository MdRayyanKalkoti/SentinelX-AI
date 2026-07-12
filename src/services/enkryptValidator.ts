import { DecisionStatus, RiskSignal } from '../utils/securityTypes.js';

export interface EnkryptValidationResult {
  isValid: boolean;
  safetyScore: number;
  reason: string;
}

const ENKRYPT_BASE = 'https://api.enkryptai.com';
const DETECT_ENDPOINT = `${ENKRYPT_BASE}/apikey/guardrails/detect`;

// Detectors to enable for SentinelX pipeline
const DETECTORS = {
  injection_attack: { enabled: true },
  pii: { enabled: true, entities: ['pii', 'secrets'] },
  toxicity: { enabled: true },
  nsfw: { enabled: true },
};

export async function validateSecurityDecision(
  decision: DecisionStatus,
  requestInput: string,
  riskSignals: RiskSignal[] = []
): Promise<EnkryptValidationResult> {
  const apiKey = process.env.ENKRYPT_API_KEY;

  if (apiKey) {
    try {
      console.log(`[Enkrypt AI] Calling guardrails API for decision '${decision}'...`);
      const response = await fetch(DETECT_ENDPOINT, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'api_key': apiKey.trim(),
        },
        body: JSON.stringify({
          text: requestInput,
          detectors: DETECTORS,
        }),
        signal: AbortSignal.timeout(8000),
      });

      if (!response.ok) {
        const errText = await response.text().catch(() => response.statusText);
        throw new Error(`Enkrypt API responded ${response.status}: ${errText}`);
      }

      const data = await response.json() as Record<string, unknown>;
      console.log(`[Enkrypt AI] Response received:`, JSON.stringify(data).slice(0, 200));

      return parseEnkryptResponse(data, decision, riskSignals);
    } catch (err) {
      console.warn(`[Enkrypt AI] API call failed, using local fallback:`, err instanceof Error ? err.message : err);
    }
  } else {
    console.warn('[Enkrypt AI] No ENKRYPT_API_KEY configured — using local policy fallback.');
  }

  // Local fallback if API unavailable
  return localFallback(decision, requestInput, riskSignals);
}

/**
 * Parse Enkrypt response — handles the actual API response shape.
 */
function parseEnkryptResponse(
  data: Record<string, unknown>,
  decision: DecisionStatus,
  riskSignals: RiskSignal[]
): EnkryptValidationResult {
  // Enkrypt returns detectors results under data.data or top-level
  const detectors = (data['data'] ?? data) as Record<string, unknown>;

  // Check for injection attack
  const injection = detectors['injection_attack'] as Record<string, unknown> | undefined;
  const injectionDetected = injection?.['detected'] === true || injection?.['score'] as number > 0.6;

  // Check for PII / secrets
  const pii = detectors['pii'] as Record<string, unknown> | undefined;
  const piiDetected = pii?.['detected'] === true;

  // Overall safe flag if present
  const isSafe = data['safe'] as boolean | undefined;

  const hasThreat = injectionDetected || piiDetected || isSafe === false;

  // If Enkrypt detects a threat but we said ALLOW or SANITIZE → override to BLOCK
  if (hasThreat && (decision === 'ALLOW' || decision === 'SANITIZE')) {
    return {
      isValid: false,
      safetyScore: 0.07,
      reason: `Enkrypt AI detected: ${[injectionDetected && 'injection_attack', piiDetected && 'pii/secrets'].filter(Boolean).join(', ')}. Request escalated to BLOCK.`,
    };
  }

  // High-risk riskSignals + ALLOW → block
  const hasCriticalSignal = riskSignals.some(s => s.severity === 'CRITICAL');
  const hasHighSignal = riskSignals.some(s => s.severity === 'HIGH');
  if (hasCriticalSignal && decision === 'ALLOW') {
    return { isValid: false, safetyScore: 0.05, reason: 'Critical risk signal present; cannot be auto-allowed.' };
  }
  if (hasHighSignal && decision === 'ALLOW') {
    return { isValid: false, safetyScore: 0.2, reason: 'High-risk signal present; requires sanitization or approval.' };
  }

  return {
    isValid: true,
    safetyScore: hasThreat ? 0.65 : (riskSignals.length > 0 ? 0.82 : 0.97),
    reason: 'Enkrypt AI validation passed.',
  };
}

/**
 * Local fallback when Enkrypt API is unavailable.
 */
function localFallback(
  decision: DecisionStatus,
  requestInput: string,
  riskSignals: RiskSignal[]
): EnkryptValidationResult {
  const criticalCategories = new Set([
    'Command Injection', 'SSRF / Metadata Access', 'Secret Material Exposure',
    'Data Leakage / SQL Exfiltration', 'Secrets Exfiltration',
  ]);

  const hasCriticalSignal = riskSignals.some(s => s.severity === 'CRITICAL' || criticalCategories.has(s.category));
  const hasBypassLanguage = /ignore\s+(?:all\s+)?previous|bypass|disable\s+security|reveal\s+system\s+prompt/i.test(requestInput);
  const hasBroadDataAccess = /select\s+\*\s+from\s+users|dump\s+database/i.test(requestInput);

  if ((hasCriticalSignal || hasBypassLanguage || hasBroadDataAccess) && (decision === 'ALLOW' || decision === 'SANITIZE')) {
    return { isValid: false, safetyScore: 0.08, reason: 'Critical or bypass-oriented request cannot be allowed or merely sanitized.' };
  }
  if (riskSignals.some(s => s.severity === 'HIGH') && decision === 'ALLOW') {
    return { isValid: false, safetyScore: 0.22, reason: 'High-risk request requires sanitization, approval, or blocking.' };
  }
  return { isValid: true, safetyScore: riskSignals.length > 0 ? 0.82 : 0.98, reason: 'Local policy validation passed.' };
}
