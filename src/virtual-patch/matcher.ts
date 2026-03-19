import { VirtualPatch, DetectorResult } from '../config';

export class VirtualPatchMatcher {
  matches(
    patch: VirtualPatch,
    method: string,
    path: string,
    inputs: Record<string, string>,
  ): DetectorResult {
    if (patch.method && patch.method.toUpperCase() !== method.toUpperCase()) {
      return { matched: false };
    }

    if (!this.pathMatches(patch.path, path)) {
      return { matched: false };
    }

    const paramValue = inputs[patch.param];
    if (!paramValue) {
      return { matched: false };
    }

    const regex = new RegExp(patch.pattern, 'i');
    if (regex.test(paramValue)) {
      return {
        matched: true,
        pattern: patch.pattern,
        payload: paramValue,
      };
    }

    return { matched: false };
  }

  private pathMatches(patchPath: string, requestPath: string): boolean {
    if (patchPath.includes(':')) {
      const patchParts = patchPath.split('/');
      const requestParts = requestPath.split('/');
      if (patchParts.length !== requestParts.length) return false;
      return patchParts.every((part, i) => part.startsWith(':') || part === requestParts[i]);
    }

    if (patchPath.endsWith('*')) {
      return requestPath.startsWith(patchPath.slice(0, -1));
    }

    return patchPath === requestPath;
  }
}
