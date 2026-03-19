import { Rule, VirtualPatch } from '../config';

export interface SyncResponse {
  rules: Rule[];
  virtualPatches: VirtualPatch[];
}

export class RuleSync {
  private apiUrl: string;
  private apiKey: string;
  private interval: number;
  private timer: ReturnType<typeof setInterval> | null = null;
  private onUpdate: (data: SyncResponse) => void;

  constructor(
    apiUrl: string,
    apiKey: string,
    interval: number,
    onUpdate: (data: SyncResponse) => void,
  ) {
    this.apiUrl = apiUrl;
    this.apiKey = apiKey;
    this.interval = interval;
    this.onUpdate = onUpdate;
  }

  start(): void {
    if (this.timer) return;
    this.sync().catch(() => {});
    this.timer = setInterval(() => {
      this.sync().catch(() => {});
    }, this.interval);
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async sync(): Promise<void> {
    try {
      const response = await fetch(`${this.apiUrl}/rasp/rules`, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${this.apiKey}`,
          'Content-Type': 'application/json',
        },
      });

      if (!response.ok) return;

      const data = (await response.json()) as SyncResponse;
      this.onUpdate(data);
    } catch {
      // Silently fail — sync is best-effort
    }
  }
}
