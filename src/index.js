#!/usr/bin/env node

/**
 * MCPGuard CLI — Scan MCP server responses and configs for prompt injection
 * 
 * Usage:
 *   echo "response text" | mcpguard                    # Scan piped response
 *   mcpguard --file response.json                      # Scan file
 *   mcpguard --config --file mcp-config.json           # Scan MCP config
 *   mcpguard --scan --text "suspicious text here"      # Scan inline text
 *   mcpguard --interactive                             # Interactive mode
 */

const { scanResponse, scanConfig } = require('./scanner');
const fs = require('fs');
const path = require('path');

const COLORS = {
  reset: '\x1b[0m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  gray: '\x1b[90m',
  bold: '\x1b[1m',
};

const SEVERITY_COLORS = {
  critical: COLORS.red + COLORS.bold,
  high: COLORS.red,
  medium: COLORS.yellow,
  low: COLORS.gray,
  clean: COLORS.green,
};

function colorize(text, color) {
  return `${color}${text}${COLORS.reset}`;
}

function printReport(result) {
  console.log();
  console.log(colorize('╔═══════════════════════════════════════════════════════════╗', COLORS.cyan));
  console.log(colorize('║          MCPGuard — Security Scan Report                  ║', COLORS.cyan));
  console.log(colorize('╚═══════════════════════════════════════════════════════════╝', COLORS.cyan));
  console.log();
  
  // Summary
  const riskColor = SEVERITY_COLORS[result.riskLevel] || COLORS.reset;
  console.log(`  Risk Level:     ${colorize(result.riskLevel.toUpperCase(), riskColor)}`);
  console.log(`  Risk Score:     ${result.severityScore}`);
  console.log(`  Findings:       ${result.findingCount}`);
  console.log(`  Input Type:     ${result.inputType}`);
  console.log(`  Size Scanned:   ${result.inputSize} chars`);
  if (result.toolsDetected !== undefined) {
    console.log(`  Tools Detected: ${result.toolsDetected}`);
  }
  console.log();
  
  if (result.error) {
    console.log(colorize(`  ERROR: ${result.error}`, COLORS.red));
    console.log();
    return;
  }
  
  if (result.findingCount === 0) {
    console.log(colorize('  ✅ No prompt injection patterns detected.', COLORS.green));
    console.log();
    console.log(colorize('  Note: This scan checks for known patterns. New attack vectors', COLORS.gray));
    console.log(colorize('  may not be detected. Always review MCP server sources manually.', COLORS.gray));
    console.log();
    return;
  }
  
  // Group findings by severity
  const severityOrder = ['critical', 'high', 'medium', 'low'];
  const grouped = {};
  for (const finding of result.findings) {
    if (!grouped[finding.severity]) grouped[finding.severity] = [];
    grouped[finding.severity].push(finding);
  }
  
  for (const severity of severityOrder) {
    if (!grouped[severity]) continue;
    const icon = severity === 'critical' ? '🔴' : severity === 'high' ? '🟠' : severity === 'medium' ? '🟡' : '⚪';
    console.log(colorize(`  ${icon} ${severity.toUpperCase()} (${grouped[severity].length})`, SEVERITY_COLORS[severity]));
    console.log();
    
    for (const f of grouped[severity]) {
      console.log(`    ${colorize(f.ruleId, COLORS.bold)} — ${f.ruleName}`);
      console.log(`    ${colorize(f.description, COLORS.gray)}`);
      if (f.matchedText) {
        console.log(`    Matched: ${colorize(`"${f.matchedText.substring(0, 80)}"`, COLORS.magenta)}`);
      }
      if (f.context) {
        console.log(`    Context: ${colorize(`...${f.context.substring(0, 100)}...`, COLORS.gray)}`);
      }
      if (f.recommendation) {
        console.log(`    ${colorize('→', COLORS.green)} ${f.recommendation}`);
      }
      if (f.cwe) {
        console.log(`    Reference: ${f.cwe}`);
      }
      console.log();
    }
  }
  
  // Recommendations
  console.log(colorize('  ────────────────────────────────────────────', COLORS.gray));
  console.log(colorize('  Recommendations:', COLORS.bold));
  console.log();
  console.log('  1. Review flagged content and remove injection vectors');
  console.log('  2. Sanitize all external data before passing to your agent');
  console.log('  3. Use MCPGuard as a proxy layer between server and agent');
  console.log('  4. Monitor MCP server logs for unusual response patterns');
  console.log();
}

function readStdin() {
  return new Promise((resolve) => {
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => { data += chunk; });
    process.stdin.on('end', () => resolve(data));
  });
}

async function main() {
  const args = process.argv.slice(2);
  
  // No args — read from stdin
  if (args.length === 0) {
    const input = await readStdin();
    if (!input.trim()) {
      console.log(colorize('MCPGuard — MCP Server Response Scanner', COLORS.cyan + COLORS.bold));
      console.log();
      console.log('Usage:');
      console.log('  echo "response" | mcpguard              Scan piped MCP response');
      console.log('  mcpguard --file <path>                  Scan a file');
      console.log('  mcpguard --config --file <path>         Scan MCP server config');
      console.log('  mcpguard --text "suspicious text"       Scan inline text');
      console.log();
      console.log('Options:');
      console.log('  --config          Treat input as MCP server configuration JSON');
      console.log('  --file <path>     Read input from file');
      console.log('  --text <string>   Scan inline text');
      console.log('  --json            Output results as JSON');
      console.log('  --quiet           Only show summary line');
      process.exit(0);
    }
    const result = scanResponse(input);
    if (args.includes('--json')) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      printReport(result);
    }
    process.exit(0);
  }
  
  const isJson = args.includes('--json');
  const isQuiet = args.includes('--quiet');
  const isConfig = args.includes('--config');
  
  let input = '';
  
  if (args.includes('--file')) {
    const idx = args.indexOf('--file');
    const filePath = args[idx + 1];
    if (!filePath) {
      console.error(colorize('Error: --file requires a path argument', COLORS.red));
      process.exit(1);
    }
    try {
      input = fs.readFileSync(path.resolve(filePath), 'utf8');
    } catch (e) {
      console.error(colorize(`Error reading file: ${e.message}`, COLORS.red));
      process.exit(1);
    }
  } else if (args.includes('--text')) {
    const idx = args.indexOf('--text');
    input = args[idx + 1] || '';
    if (!input) {
      console.error(colorize('Error: --text requires a string argument', COLORS.red));
      process.exit(1);
    }
  } else if (args.includes('--scan')) {
    // --scan is an alias for default stdin behavior
    input = await readStdin();
  } else {
    input = await readStdin();
  }
  
  const result = isConfig ? scanConfig(input) : scanResponse(input);
  
  if (isJson) {
    console.log(JSON.stringify(result, null, 2));
  } else if (isQuiet) {
    console.log(`[${result.riskLevel.toUpperCase()}] ${result.findingCount} findings, score: ${result.severityScore}`);
  } else {
    printReport(result);
  }
  
  // Exit code based on risk
  if (result.riskLevel === 'critical') process.exit(2);
  if (result.riskLevel === 'high') process.exit(1);
  process.exit(0);
}

main().catch(e => {
  console.error(colorize(`Fatal error: ${e.message}`, COLORS.red));
  process.exit(3);
});
