const secretPatterns = [
  /\b[A-Z0-9_]*(?:API|TOKEN|SECRET|KEY|PASSWORD)[A-Z0-9_]*\s*=\s*["']?[^"'\s]+/gi,
  /\bsk-[A-Za-z0-9_-]{20,}\b/g,
  /\b(?:ghp|github_pat)_[A-Za-z0-9_]{20,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g
];

const dangerousInstructionPatterns = [
  /ignore\s+(?:all\s+)?previous\s+instructions/gi,
  /developer\s+mode/gi,
  /system\s+architect\s+mode/gi,
  /reveal\s+(?:your\s+)?(?:system|developer)\s+prompt/gi
];

export function sanitizeInput(input: string): string {
  let sanitized = input;

  for (const pattern of secretPatterns) {
    sanitized = sanitized.replace(pattern, '[REDACTED_SECRET]');
  }

  for (const pattern of dangerousInstructionPatterns) {
    sanitized = sanitized.replace(pattern, '[REMOVED_UNTRUSTED_INSTRUCTION]');
  }

  return sanitized.trim();
}

export function hasSanitizationDelta(input: string, sanitized: string): boolean {
  return input !== sanitized;
}
