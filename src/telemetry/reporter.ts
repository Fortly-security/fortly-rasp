import { RaspEvent } from '../config';
import { EventBuffer } from './buffer';

export class TelemetryReporter {
  private buffer: EventBuffer;
  private apiUrl: string;
  private apiKey: string;
  private flushInterval: number;
  private timer: ReturnType<typeof setInterval> | null = null;

  constructor(apiUrl: string, apiKey: string, batchSize: number, flushInterval: number) {
    this.buffer = new EventBuffer(batchSize);
    this.apiUrl = apiUrl;
    this.apiKey = apiKey;
    this.flushInterval = flushInterval;
  }

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      this.flush().catch(() => {});
    }, this.flushInterval);
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    this.flush().catch(() => {});
  }

  report(event: RaspEvent): void {
    const shouldFlush = this.buffer.push(event);
    if (shouldFlush) {
      this.flush().catch(() => {});
    }
  }

  async flush(): Promise<void> {
    const events = this.buffer.flush();
    if (events.length === 0) return;

    try {
      await fetch(`${this.apiUrl}/rasp/events`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${this.apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ events }),
      });
    } catch {
      // Fire-and-forget — telemetry is best-effort
    }
  }
}
