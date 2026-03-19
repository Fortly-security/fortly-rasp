import { RaspEvent } from '../config';

export class EventBuffer {
  private buffer: RaspEvent[] = [];
  private maxSize: number;

  constructor(maxSize: number) {
    this.maxSize = maxSize;
  }

  push(event: RaspEvent): boolean {
    this.buffer.push(event);
    return this.buffer.length >= this.maxSize;
  }

  flush(): RaspEvent[] {
    const events = [...this.buffer];
    this.buffer = [];
    return events;
  }

  size(): number {
    return this.buffer.length;
  }
}
