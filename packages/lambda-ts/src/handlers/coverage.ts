/**
 * What the tools examine, for the readers of the summary and of the notification
 *
 * Keep it short and in step with the tools: docs/architecture.md has a longer list.
 */

/** What each tool examines if it succeeds */
export const EXAMINED: Record<string, string> = {
  yara: 'the files, for the patterns of the YARA rules',
  clamav: 'the files, for the malware that the ClamAV signatures know',
  'evidence-miner':
    'accounts, sudo, SSH keys and settings, logins, shell histories, cron jobs, systemd services, ' +
    'other common ways to start a program or to get the rights of root, and AWS credentials',
  log2timeline: 'the times in system logs, journals, login and shell histories, for a few suspicious events',
};

/** What no tool examines */
export const NOT_EXAMINED = [
  'memory, running processes and network traffic',
  'other volumes of the host, deleted files and encrypted data',
  'whether programs of the system were replaced or changed, unless a pattern or signature knows the file',
  'shell start files such as .bashrc, timers, containers, PAM, kernel modules and the settings of most applications',
];

export const NOT_PROVEN_CLEAN =
  'A case with 0 findings does not mean that the disk is clean. ' +
  'The tools look for known patterns in common places, and an attacker can avoid them or remove the traces.';
