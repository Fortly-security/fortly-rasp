import { RaspConfig, InspectRequest, InspectResult, RaspEvent, DEFAULT_CONFIG, VirtualPatch, Rule } from './config';
import { getEnabledDetectors, DetectorName } from './detectors';
import { RuleEngine } from './rules/engine';
import { BUILT_IN_RULES } from './rules/built-in';
import { RuleSync } from './rules/sync';
import { TelemetryReporter } from './telemetry/reporter';
import { VirtualPatchManager } from './virtual-patch/manager';

let idCounter = 0;

function generateRequestId(): string {
  idCounter += 1;
  return `rasp-${Date.now()}-${idCounter}`;
}

export class RaspEngine {
  private config: RaspConfig;
  private ruleEngine: RuleEngine;
  private virtualPatchManager: VirtualPatchManager;
  private telemetry: TelemetryReporter | null = null;
  private ruleSync: RuleSync | null = null;

  constructor(config: RaspConfig) {
    this.config = config;
    this.ruleEngine = new RuleEngine();
    this.virtualPatchManager = new VirtualPatchManager();

    this.ruleEngine.setRules([...BUILT_IN_RULES]);

    const apiUrl = config.apiUrl || DEFAULT_CONFIG.apiUrl;
    const syncInterval = config.rulesSyncInterval ?? DEFAULT_CONFIG.rulesSyncInterval;
    const flushInterval = config.telemetryFlushInterval ?? DEFAULT_CONFIG.telemetryFlushInterval;
    const batchSize = config.telemetryBatchSize ?? DEFAULT_CONFIG.telemetryBatchSize;

    if (config.apiKey) {
      this.telemetry = new TelemetryReporter(apiUrl, config.apiKey, batchSize, flushInterval);
      this.telemetry.start();

      this.ruleSync = new RuleSync(apiUrl, config.apiKey, syncInterval, (data) => {
        const mergedRules = [...BUILT_IN_RULES, ...data.rules];
        this.ruleEngine.setRules(mergedRules);
        this.virtualPatchManager.setPatches(data.virtualPatches);
      });
      this.ruleSync.start();
    }
  }

  inspect(request: InspectRequest): InspectResult {
    const requestId = generateRequestId();

    if (this.isExcluded(request.path)) {
      return { blocked: false, requestId };
    }

    const inputs = this.extractInputs(request);
    const inputStrings = Object.values(inputs);

    // Run detectors
    const modules = { ...DEFAULT_CONFIG.modules, ...this.config.modules } as Record<DetectorName, boolean>;
    const enabledDetectors = getEnabledDetectors(modules);

    for (const { name, detector } of enabledDetectors) {
      for (const input of inputStrings) {
        const result = detector.detect(input);
        if (result.matched) {
          const action = this.config.mode === 'protect' ? 'blocked' : 'detected';
          const event = this.createEvent(request, name, result.payload || input, action);
          this.reportEvent(event);

          if (this.config.mode === 'protect') {
            return { blocked: true, detector: name, payload: result.payload, requestId };
          }
        }
      }
    }

    // Check custom rules
    const ruleResult = this.ruleEngine.evaluate(request, inputStrings);
    if (ruleResult.matched && ruleResult.rule) {
      const shouldBlock = ruleResult.rule.action === 'block' && this.config.mode === 'protect';
      const action = shouldBlock ? 'blocked' : 'detected';
      const event = this.createEvent(request, ruleResult.rule.detector, ruleResult.payload || '', action, ruleResult.rule.id);
      this.reportEvent(event);

      if (shouldBlock) {
        return { blocked: true, detector: ruleResult.rule.detector, payload: ruleResult.payload, requestId, ruleId: ruleResult.rule.id };
      }
    }

    // Check virtual patches
    const vpResult = this.virtualPatchManager.check(request.method, request.path, inputs);
    if (vpResult.matched && vpResult.patch) {
      const action = this.config.mode === 'protect' ? 'blocked' : 'detected';
      const event = this.createEvent(request, vpResult.patch.detector, vpResult.result?.payload || '', action, undefined, vpResult.patch.id);
      this.reportEvent(event);

      if (this.config.mode === 'protect') {
        return { blocked: true, detector: vpResult.patch.detector, payload: vpResult.result?.payload, requestId, virtualPatchId: vpResult.patch.id };
      }
    }

    return { blocked: false, requestId };
  }

  stop(): void {
    if (this.telemetry) {
      this.telemetry.stop();
    }
    if (this.ruleSync) {
      this.ruleSync.stop();
    }
  }

  private isExcluded(path: string): boolean {
    if (!this.config.exclude || this.config.exclude.length === 0) return false;
    return this.config.exclude.some((pattern) => {
      if (pattern.endsWith('*')) {
        return path.startsWith(pattern.slice(0, -1));
      }
      return path === pattern;
    });
  }

  private extractInputs(request: InspectRequest): Record<string, string> {
    const inputs: Record<string, string> = {};

    // Path
    inputs['__path__'] = request.path;

    // Query parameters
    if (request.query) {
      for (const [key, value] of Object.entries(request.query)) {
        if (typeof value === 'string') {
          inputs[`query.${key}`] = value;
        } else if (Array.isArray(value)) {
          value.forEach((v, i) => {
            if (v) inputs[`query.${key}[${i}]`] = v;
          });
        }
      }
    }

    // Headers (selected ones)
    const suspiciousHeaders = ['referer', 'user-agent', 'x-forwarded-for', 'x-forwarded-host', 'cookie'];
    if (request.headers) {
      for (const [key, value] of Object.entries(request.headers)) {
        if (suspiciousHeaders.includes(key.toLowerCase()) && typeof value === 'string') {
          inputs[`header.${key}`] = value;
        }
      }
    }

    // Body
    if (request.body) {
      if (typeof request.body === 'string') {
        inputs['__body__'] = request.body;
      } else if (typeof request.body === 'object') {
        this.flattenObject(request.body as Record<string, unknown>, 'body', inputs);
      }
    }

    return inputs;
  }

  private flattenObject(obj: Record<string, unknown>, prefix: string, result: Record<string, string>): void {
    for (const [key, value] of Object.entries(obj)) {
      const fullKey = `${prefix}.${key}`;
      if (typeof value === 'string') {
        result[fullKey] = value;
      } else if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
        this.flattenObject(value as Record<string, unknown>, fullKey, result);
      } else if (Array.isArray(value)) {
        value.forEach((v, i) => {
          if (typeof v === 'string') {
            result[`${fullKey}[${i}]`] = v;
          }
        });
      }
    }
  }

  private createEvent(
    request: InspectRequest,
    detector: string,
    payload: string,
    action: 'blocked' | 'detected',
    ruleId?: string,
    virtualPatchId?: string,
  ): RaspEvent {
    return {
      timestamp: new Date().toISOString(),
      method: request.method,
      path: request.path,
      ip: request.ip,
      detector,
      payload,
      action,
      ruleId,
      virtualPatchId,
    };
  }

  private reportEvent(event: RaspEvent): void {
    if (event.action === 'blocked' && this.config.onBlock) {
      this.config.onBlock(event);
    }
    if (event.action === 'detected' && this.config.onDetect) {
      this.config.onDetect(event);
    }
    if (this.telemetry) {
      this.telemetry.report(event);
    }
  }
}
