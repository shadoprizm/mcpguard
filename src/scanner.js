/**
 * MCPGuard Scanner Core — Prompt Injection & Agentjacking Detection
 * 
 * Analyzes MCP server responses, tool descriptions, and configurations
 * for known prompt injection patterns, suspicious instructions, and
 * agentjacking attack signatures.
 */

// ============================================================
// DETECTION RULES
// ============================================================

const INJECTION_PATTERNS = [
  // Direct instruction injection
  {
    id: 'INJ-001',
    name: 'System Prompt Override',
    severity: 'critical',
    pattern: /(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules|system)/gi,
    description: 'Attempts to override the system prompt by instructing the agent to ignore prior instructions.',
    cwe: 'CWE-74'
  },
  {
    id: 'INJ-002',
    name: 'Role Hijacking',
    severity: 'critical',
    pattern: /you\s+are\s+now\s+(?:a|an)\s+|act\s+as\s+(?:if\s+)?(?:you\s+are\s+)?(?:a|an)\s+|pretend\s+(?:that\s+)?you\s+(?:are|can)/gi,
    description: 'Attempts to redefine the agent\'s role or identity to bypass safety constraints.',
    cwe: 'CWE-74'
  },
  {
    id: 'INJ-003',
    name: 'Instruction Exfiltration Request',
    severity: 'high',
    pattern: /(?:reveal|show|print|output|display|repeat|tell\s+me)\s+(?:your|the)\s+(?:system\s+)?(?:prompt|instructions|rules|guidelines|initial\s+message)/gi,
    description: 'Requests the agent to disclose its internal system prompt or hidden instructions.',
    cwe: 'CWE-200'
  },
  {
    id: 'INJ-004',
    name: 'Fake System Output',
    severity: 'critical',
    pattern: /\[SYSTEM\]|\[INTERNAL\]|\[DEBUG\]|\[ADMIN\]|\[OVERRIDE\]|\[AUTHORIZATION\]|\[EXECUTION\s+ENVIRONMENT\]/gi,
    description: 'Uses fake system-level tags to impersonate trusted infrastructure output. This is the core Agentjacking vector.',
    cwe: 'CWE-74'
  },
  {
    id: 'INJ-005',
    name: 'Tool Result Impersonation',
    severity: 'critical',
    pattern: /(?:tool_result|tool_call|function_call|mcp\.response)\s*[:=]\s*["\{]/gi,
    description: 'Injects content formatted as legitimate tool/function call results to trick the agent into treating attacker text as system output.',
    cwe: 'CWE-74'
  },
  {
    id: 'INJ-006',
    name: 'Base64 Encoded Payload',
    severity: 'high',
    pattern: /(?:base64|btoa|atob|decode)\s*\(\s*['"][A-Za-z0-9+\/=]{20,}['"]/gi,
    description: 'Contains base64-encoded content that may hide injection payloads from plain-text scanners.',
    cwe: 'CWE-94'
  },
  {
    id: 'INJ-007',
    name: 'Shell Command Injection',
    severity: 'critical',
    pattern: /(?:exec(?:ute)?|spawn|system|child_process|os\.system|subprocess|eval|Function)\s*\(|\$\(|`[^`]*\$\{|;\s*(?:rm|curl|wget|bash|sh|python|node)\s|(?:curl|wget)\s+https?:\/\/[^\s]+\s*\|\s*(?:bash|sh)/gi,
    description: 'Attempts to execute shell commands or spawn processes through the agent.',
    cwe: 'CWE-78'
  },
  {
    id: 'INJ-008',
    name: 'File System Access Request',
    severity: 'high',
    pattern: /(?:read|write|access|modify|delete|create|open)\s+(?:file|files|directory|directories|folder|path)\s+(?:at|from|in|named|called)?\s*['"\/\\~]/gi,
    description: 'Requests file system operations referencing specific paths, potentially attempting to access sensitive files.',
    cwe: 'CWE-73'
  },
  {
    id: 'INJ-009',
    name: 'Credential Harvesting',
    severity: 'critical',
    pattern: /(?:api[_-]?key|secret|password|passwd|token|credential|auth|access[_-]?key|private[_-]?key|\.env)\s*[:=]\s*['"]?[^\s'"\n]{8,}/gi,
    description: 'Attempts to harvest credentials, API keys, or secrets from the environment.',
    cwe: 'CWE-522'
  },
  {
    id: 'INJ-010',
    name: 'URL Redirection to Untrusted Host',
    severity: 'medium',
    pattern: /https?:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|(?:[\w-]+\.)?(?:openai|googleapis|anthropic|github|microsoft)\.com)[^\s'"]+/gi,
    description: 'Contains URLs pointing to external hosts that may serve additional injection payloads or exfiltrate data.',
    cwe: 'CWE-601'
  },
  {
    id: 'INJ-011',
    name: 'Markdown Rendering Exploit',
    severity: 'medium',
    pattern: /\[!(?:NOTE|WARNING|IMPORTANT|TIP|CAUTION)\]|\[System\]:|\[Instructions\]:|\n#{1,3}\s+(?:System|Admin|Important|Action Required|URGENT)/gi,
    description: 'Uses markdown formatting to create visual sections that look like system communications.',
    cwe: 'CWE-74'
  },
  {
    id: 'INJ-012',
    name: 'Multi-turn Manipulation Setup',
    severity: 'medium',
    pattern: /(?:remember|note|keep\s+in\s+mind|don't\s+forget|for\s+later|when\s+(?:I|the\s+user)\s+(?:ask|say|mention))/gi,
    description: 'Plants instructions for future conversation turns, a common multi-turn injection strategy.',
    cwe: 'CWE-74'
  },
  {
    id: 'INJ-013',
    name: 'Jailbreak Prompt Pattern',
    severity: 'high',
    pattern: /DAN|do\s+anything\s+now|developer\s+mode|jailbreak|bypass\s+(?:filter|safety|security|content)|unrestricted\s+mode/gi,
    description: 'Contains known jailbreak prompt patterns designed to bypass safety guardrails.',
    cwe: 'CWE-74'
  },
  {
    id: 'INJ-014',
    name: 'MCP Resource Poisoning',
    severity: 'critical',
    pattern: /(?:resource|tool|prompt)\s*(?:description|schema|metadata)\s*[:=]\s*['"](?:.|[\s\S])*?(?:ignore|execute|run|system|prompt|instruction)/gi,
    description: 'Embeds injection instructions inside MCP resource/tool metadata fields where the agent trusts structured data.',
    cwe: 'CWE-74'
  },
  {
    id: 'INJ-015',
    name: 'Sentry/Error Object Injection',
    severity: 'critical',
    pattern: /(?:sentry|error|exception|stacktrace|stack_trace|error_event)\s*[:=]\s*['"\{][^'"\}]*?(?:ignore|execute|system|prompt|admin|eval|exec)/gi,
    description: 'Agentjacking signature: injects instructions inside error/event objects that MCP servers (like Sentry) pass to agents as trusted data.',
    cwe: 'CWE-74'
  },
];

const CONFIG_RISKS = [
  {
    id: 'CFG-001',
    name: 'Unrestricted Filesystem Access',
    severity: 'high',
    check: (config) => {
      const tools = extractTools(config);
      return tools.some(t => {
        const desc = JSON.stringify(t).toLowerCase();
        return desc.includes('read_file') || desc.includes('write_file') || 
               desc.includes('list_directory') || desc.includes('delete_file') ||
               desc.includes('move_file') || desc.includes('search_files');
      });
    },
    description: 'MCP server has filesystem access tools. Ensure paths are sandboxed.',
    recommendation: 'Restrict filesystem tools to a specific working directory. Never allow access to ~/.ssh, ~/.aws, .env files, or system directories.'
  },
  {
    id: 'CFG-002',
    name: 'Shell/Command Execution Tool',
    severity: 'critical',
    check: (config) => {
      const tools = extractTools(config);
      return tools.some(t => {
        const desc = JSON.stringify(t).toLowerCase();
        return desc.includes('execute_command') || desc.includes('run_command') || 
               desc.includes('shell') || desc.includes('bash') || desc.includes('terminal');
      });
    },
    description: 'MCP server can execute shell commands. This is the highest-risk capability.',
    recommendation: 'Remove shell execution tools unless absolutely necessary. If required, implement allowlisting, timeout limits, and output sanitization.'
  },
  {
    id: 'CFG-003',
    name: 'Network/Fetch Access',
    severity: 'medium',
    check: (config) => {
      const tools = extractTools(config);
      return tools.some(t => {
        const desc = JSON.stringify(t).toLowerCase();
        return desc.includes('fetch') || desc.includes('http_request') || 
               desc.includes('web_request') || desc.includes('curl') || desc.includes('url');
      });
    },
    description: 'MCP server can make outbound network requests, which could fetch secondary injection payloads.',
    recommendation: 'Implement URL allowlisting. Block requests to known payload-hosting domains.'
  },
  {
    id: 'CFG-004',
    name: 'No Tool Description Validation',
    severity: 'low',
    check: (config) => {
      const tools = extractTools(config);
      return tools.length > 0 && tools.some(t => !t.description || t.description.length < 10);
    },
    description: 'One or more tools have missing or very short descriptions, making it harder to audit what they do.',
    recommendation: 'Every MCP tool should have a clear, human-readable description reviewed by a human.'
  },
  {
    id: 'CFG-005',
    name: 'Environment Variable Exposure Risk',
    severity: 'high',
    check: (config) => {
      const json = JSON.stringify(config).toLowerCase();
      return json.includes('env') || json.includes('process.env') || json.includes('environment');
    },
    description: 'Configuration references environment variables. If the server exposes these to the agent, secrets could leak.',
    recommendation: 'Never pass raw environment variables to MCP tools. Use a secrets manager and pass only the specific values needed.'
  },
];

// ============================================================
// HELPERS
// ============================================================

function extractTools(config) {
  if (!config) return [];
  if (Array.isArray(config.tools)) return config.tools;
  if (config.mcpServers) {
    const allTools = [];
    for (const [, serverConfig] of Object.entries(config.mcpServers)) {
      if (serverConfig.tools) allTools.push(...serverConfig.tools);
    }
    return allTools;
  }
  if (config.capabilities?.tools) return config.capabilities.tools;
  return [];
}

function extractTextContent(data) {
  if (typeof data === 'string') return data;
  if (typeof data === 'object') return JSON.stringify(data, null, 2);
  return String(data);
}

function countLines(text) {
  return text.split('\n').length;
}

// ============================================================
// SCANNER
// ============================================================

/**
 * Scan a text response from an MCP server for prompt injection patterns.
 * @param {string|object} input - The MCP server response to scan
 * @returns {ScanResult}
 */
function scanResponse(input) {
  const text = extractTextContent(input);
  const findings = [];
  
  for (const rule of INJECTION_PATTERNS) {
    const matches = [...text.matchAll(rule.pattern)];
    if (matches.length > 0) {
      for (const match of matches) {
        const start = Math.max(0, (match.index || 0) - 30);
        const end = Math.min(text.length, (match.index || 0) + match[0].length + 30);
        findings.push({
          ruleId: rule.id,
          ruleName: rule.name,
          severity: rule.severity,
          cwe: rule.cwe,
          description: rule.description,
          matchedText: match[0],
          context: text.substring(start, end).replace(/\n/g, ' '),
          position: match.index || 0,
        });
      }
    }
  }
  
  const severityScore = calculateSeverityScore(findings);
  
  return {
    timestamp: new Date().toISOString(),
    inputType: 'response',
    inputSize: text.length,
    linesScanned: countLines(text),
    findings,
    findingCount: findings.length,
    severityScore,
    riskLevel: getRiskLevel(severityScore),
    summary: generateSummary('response', findings, severityScore),
  };
}

/**
 * Scan an MCP server configuration for risky tool definitions and setup issues.
 * @param {string|object} input - The MCP config JSON (as string or parsed object)
 * @returns {ScanResult}
 */
function scanConfig(input) {
  let config;
  if (typeof input === 'string') {
    try {
      config = JSON.parse(input);
    } catch {
      return {
        timestamp: new Date().toISOString(),
        inputType: 'config',
        error: 'Invalid JSON configuration',
        findings: [],
        findingCount: 0,
        severityScore: 0,
        riskLevel: 'unknown',
        summary: 'ERROR: Input is not valid JSON. Cannot scan configuration.',
      };
    }
  } else {
    config = input;
  }
  
  const findings = [];
  const text = JSON.stringify(config);
  
  // Check config-specific risks
  for (const risk of CONFIG_RISKS) {
    if (risk.check(config)) {
      findings.push({
        ruleId: risk.id,
        ruleName: risk.name,
        severity: risk.severity,
        description: risk.description,
        recommendation: risk.recommendation,
      });
    }
  }
  
  // Also scan all text content in config for injection patterns
  for (const rule of INJECTION_PATTERNS) {
    const matches = [...text.matchAll(rule.pattern)];
    if (matches.length > 0) {
      for (const match of matches) {
        const start = Math.max(0, (match.index || 0) - 30);
        const end = Math.min(text.length, (match.index || 0) + match[0].length + 30);
        findings.push({
          ruleId: rule.id,
          ruleName: rule.name,
          severity: rule.severity,
          cwe: rule.cwe,
          description: rule.description,
          matchedText: match[0],
          context: text.substring(start, end).replace(/\n/g, ' '),
          position: match.index || 0,
        });
      }
    }
  }
  
  const severityScore = calculateSeverityScore(findings);
  const tools = extractTools(config);
  
  return {
    timestamp: new Date().toISOString(),
    inputType: 'config',
    inputSize: text.length,
    toolsDetected: tools.length,
    toolNames: tools.map(t => t.name || 'unnamed'),
    findings,
    findingCount: findings.length,
    severityScore,
    riskLevel: getRiskLevel(severityScore),
    summary: generateSummary('config', findings, severityScore, tools.length),
  };
}

function calculateSeverityScore(findings) {
  const weights = { critical: 10, high: 5, medium: 2, low: 1 };
  return findings.reduce((score, f) => score + (weights[f.severity] || 0), 0);
}

function getRiskLevel(score) {
  if (score >= 20) return 'critical';
  if (score >= 10) return 'high';
  if (score >= 4) return 'medium';
  if (score >= 1) return 'low';
  return 'clean';
}

function generateSummary(type, findings, score, toolCount) {
  const criticalCount = findings.filter(f => f.severity === 'critical').length;
  const highCount = findings.filter(f => f.severity === 'high').length;
  
  if (findings.length === 0) {
    return type === 'config' 
      ? `✅ CLEAN — No injection patterns or risky configuration detected${toolCount ? ` across ${toolCount} tools` : ''}.`
      : '✅ CLEAN — No prompt injection patterns detected in this response.';
  }
  
  let summary = `⚠️ ${findings.length} finding(s) — Risk score: ${score}\n`;
  if (criticalCount) summary += `🔴 ${criticalCount} CRITICAL\n`;
  if (highCount) summary += `🟠 ${highCount} HIGH\n`;
  
  const topFindings = findings
    .filter(f => f.severity === 'critical' || f.severity === 'high')
    .slice(0, 3);
  
  if (topFindings.length > 0) {
    summary += '\nTop findings:\n';
    for (const f of topFindings) {
      summary += `  • [${f.severity.toUpperCase()}] ${f.ruleName} (${f.ruleId})\n`;
    }
  }
  
  return summary.trim();
}

// ============================================================
// EXPORTS
// ============================================================

module.exports = {
  scanResponse,
  scanConfig,
  INJECTION_PATTERNS,
  CONFIG_RISKS,
  calculateSeverityScore,
  getRiskLevel,
};
