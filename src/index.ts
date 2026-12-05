// Library entry: what a tool that embeds the leak scanner needs. Everything else
// (the proxy, the sandbox, the broker, the cleaner) is internal and may change in
// any release; use the CLI for those.
export { createDetector, looksSecret, fingerprint, type Detector, type DetectorOptions, type Hit, type KnownSecret, type Severity } from './scan/detectors.ts';
export {
  discoverTargets, HOME_LOCATIONS, PROJECT_LOCATIONS, DEFAULT_PROJECT_PROVIDERS,
  type Target, type TargetOptions, type FileKind, type LeakLocation, type ProjectDirProvider,
} from './scan/targets.ts';
export { claudeCode, codex, defaultSources, type TranscriptSource } from './scan/transcripts.ts';
export { scanTargets, scanFile, summarize, type FileReport, type Finding, type ScanSummary } from './scan/scanner.ts';
export { Vault, type OpenSecret, type SecretRecord, type AgentRecord } from './vault/store.ts';
