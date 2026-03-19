import { DetectorResult } from '../config';
import * as sqli from './sqli';
import * as xss from './xss';
import * as ssrf from './ssrf';
import * as pathTraversal from './path-traversal';
import * as commandInjection from './command-injection';
import * as prototypePollution from './prototype-pollution';

export type DetectorName = 'sqli' | 'xss' | 'ssrf' | 'pathTraversal' | 'commandInjection' | 'prototypePollution';

export interface Detector {
  detect: (input: string) => DetectorResult;
}

const DETECTOR_REGISTRY: Record<DetectorName, Detector> = {
  sqli,
  xss,
  ssrf,
  pathTraversal,
  commandInjection,
  prototypePollution,
};

export function getDetector(name: DetectorName): Detector {
  return DETECTOR_REGISTRY[name];
}

export function getAllDetectorNames(): DetectorName[] {
  return Object.keys(DETECTOR_REGISTRY) as DetectorName[];
}

export function getEnabledDetectors(
  modules?: Partial<Record<DetectorName, boolean>>,
): Array<{ name: DetectorName; detector: Detector }> {
  const names = getAllDetectorNames();
  return names
    .filter((name) => {
      if (!modules) return true;
      return modules[name] !== false;
    })
    .map((name) => ({ name, detector: DETECTOR_REGISTRY[name] }));
}
