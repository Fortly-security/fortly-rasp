import { VirtualPatch, DetectorResult } from '../config';
import { VirtualPatchMatcher } from './matcher';

export class VirtualPatchManager {
  private patches: VirtualPatch[] = [];
  private matcher: VirtualPatchMatcher;

  constructor() {
    this.matcher = new VirtualPatchMatcher();
  }

  setPatches(patches: VirtualPatch[]): void {
    this.patches = patches;
  }

  getPatches(): VirtualPatch[] {
    return [...this.patches];
  }

  check(
    method: string,
    path: string,
    inputs: Record<string, string>,
  ): { matched: boolean; patch?: VirtualPatch; result?: DetectorResult } {
    for (const patch of this.patches) {
      const result = this.matcher.matches(patch, method, path, inputs);
      if (result.matched) {
        return { matched: true, patch, result };
      }
    }
    return { matched: false };
  }
}
