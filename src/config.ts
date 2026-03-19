export interface RaspConfig {
  apiKey: string;
  apiUrl?: string;
  mode: 'detect' | 'protect';
  modules?: {
    sqli?: boolean;
    xss?: boolean;
    ssrf?: boolean;
    pathTraversal?: boolean;
    commandInjection?: boolean;
    prototypePollution?: boolean;
  };
  exclude?: string[];
  rulesSyncInterval?: number;
  telemetryFlushInterval?: number;
  telemetryBatchSize?: number;
  onBlock?: (event: RaspEvent) => void;
  onDetect?: (event: RaspEvent) => void;
}

export interface RaspEvent {
  timestamp: string;
  method: string;
  path: string;
  ip: string;
  detector: string;
  payload: string;
  action: 'blocked' | 'detected';
  ruleId?: string;
  virtualPatchId?: string;
}

export interface InspectRequest {
  method: string;
  path: string;
  headers: Record<string, string | string[] | undefined>;
  body?: unknown;
  query?: Record<string, string | string[] | undefined>;
  ip: string;
}

export interface InspectResult {
  blocked: boolean;
  detector?: string;
  payload?: string;
  requestId: string;
  ruleId?: string;
  virtualPatchId?: string;
}

export interface DetectorResult {
  matched: boolean;
  pattern?: string;
  payload?: string;
}

export interface Rule {
  id: string;
  detector: string;
  pattern: string;
  action: 'block' | 'detect';
  paths?: string[];
  methods?: string[];
}

export interface VirtualPatch {
  id: string;
  path: string;
  method?: string;
  param: string;
  detector: string;
  pattern: string;
}

export const DEFAULT_CONFIG: Required<Pick<RaspConfig, 'apiUrl' | 'rulesSyncInterval' | 'telemetryFlushInterval' | 'telemetryBatchSize'>> & { modules: Required<NonNullable<RaspConfig['modules']>> } = {
  apiUrl: 'https://api.fortly-security.com/api/v2',
  rulesSyncInterval: 300000,
  telemetryFlushInterval: 30000,
  telemetryBatchSize: 100,
  modules: {
    sqli: true,
    xss: true,
    ssrf: true,
    pathTraversal: true,
    commandInjection: true,
    prototypePollution: true,
  },
};
