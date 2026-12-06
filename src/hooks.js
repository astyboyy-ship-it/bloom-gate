'use strict';
// Builds the .claude/settings.json block that `gate hooks` prints. Pure: callers pass the paths
// and the platform. It never reads or writes settings.
const EVENTS = ['SessionStart', 'UserPromptSubmit', 'PreToolUse', 'Stop'];
const MATCHER = 'Edit|Write|MultiEdit|NotebookEdit|Bash|PowerShell';
const PROVE_RULES = ['Bash(node *gate.js* prove)', 'PowerShell(node *gate.js* prove)'];

// Hook commands run in a POSIX shell (Git Bash on Windows).
function quote(p, platform) {
  if (platform === 'win32') return `"${String(p).replace(/\\/g, '/').replace(/([$`"])/g, '\\$1')}"`;
  return `'${String(p).replace(/'/g, "'\\''")}'`;
}

function settings(nodePath, gatePath, platform, stopTimeout = 60) {
  const command = `${quote(nodePath, platform)} ${quote(gatePath, platform)} hook`;
  const hook = (extra) => ({ hooks: [{ type: 'command', command, ...extra }] });
  return {
    permissions: { allow: PROVE_RULES },
    hooks: {
      SessionStart: [hook()],
      UserPromptSubmit: [hook()],
      PreToolUse: [{ matcher: MATCHER, ...hook() }],
      Stop: [hook({ timeout: stopTimeout })],
    },
  };
}

module.exports = { settings, quote, EVENTS, MATCHER, PROVE_RULES };
