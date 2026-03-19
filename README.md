# @fortly/rasp

Runtime Application Self-Protection (RASP) SDK for Node.js applications. Protect your app from common attacks in real-time by inspecting every incoming request and blocking malicious payloads before they reach your application logic.

## Installation

```bash
npm install @fortly/rasp
```

## Quick Start

### Express

```typescript
import express from 'express';
import { fortlyRasp } from '@fortly/rasp/express';

const app = express();

app.use(fortlyRasp({
  apiKey: process.env.FORTLY_API_KEY!,
  mode: 'protect',  // 'detect' to log only, 'protect' to block
}));

app.get('/api/users', (req, res) => {
  res.json({ users: [] });
});

app.listen(3000);
```

### Next.js

```typescript
// middleware.ts
import { fortlyRasp } from '@fortly/rasp/nextjs';

const rasp = fortlyRasp({
  apiKey: process.env.FORTLY_API_KEY!,
  mode: 'protect',
});

export function middleware(request: Request) {
  const blocked = rasp(request);
  if (blocked) return blocked;
}

export const config = { matcher: '/api/:path*' };
```

### Hono

```typescript
import { Hono } from 'hono';
import { fortlyRasp } from '@fortly/rasp/hono';

const app = new Hono();

app.use('*', fortlyRasp({
  apiKey: process.env.FORTLY_API_KEY!,
  mode: 'protect',
}));

app.get('/api/users', (c) => c.json({ users: [] }));

export default app;
```

### Fastify

```typescript
import Fastify from 'fastify';
import { fortlyRasp } from '@fortly/rasp/fastify';

const fastify = Fastify();

fastify.register(fortlyRasp({
  apiKey: process.env.FORTLY_API_KEY!,
  mode: 'protect',
}));

fastify.get('/api/users', async () => ({ users: [] }));
fastify.listen({ port: 3000 });
```

## Configuration

```typescript
interface RaspConfig {
  apiKey: string;                        // Your Fortly API key
  apiUrl?: string;                       // API URL (default: https://api.fortly-security.com/api/v2)
  mode: 'detect' | 'protect';           // detect = log only, protect = block attacks
  modules?: {                            // Toggle individual detectors
    sqli?: boolean;                      // SQL injection (default: true)
    xss?: boolean;                       // Cross-site scripting (default: true)
    ssrf?: boolean;                      // Server-side request forgery (default: true)
    pathTraversal?: boolean;             // Path traversal (default: true)
    commandInjection?: boolean;          // Command injection (default: true)
    prototypePollution?: boolean;        // Prototype pollution (default: true)
  };
  exclude?: string[];                   // Paths to skip (supports wildcard *)
  rulesSyncInterval?: number;            // Rule sync interval in ms (default: 300000)
  telemetryFlushInterval?: number;       // Telemetry flush interval in ms (default: 30000)
  telemetryBatchSize?: number;           // Events per telemetry batch (default: 100)
  onBlock?: (event: RaspEvent) => void;  // Callback when a request is blocked
  onDetect?: (event: RaspEvent) => void; // Callback when an attack is detected
}
```

## Modes

### Detect Mode

Logs detected attacks without blocking requests. Use this mode when first deploying RASP to understand your traffic patterns before enabling blocking.

```typescript
fortlyRasp({
  apiKey: 'your-key',
  mode: 'detect',
  onDetect: (event) => {
    console.log(`Attack detected: ${event.detector} on ${event.path}`);
  },
});
```

### Protect Mode

Blocks malicious requests with a 403 response. Use this mode in production once you have validated your detection rules.

```typescript
fortlyRasp({
  apiKey: 'your-key',
  mode: 'protect',
  onBlock: (event) => {
    console.log(`Attack blocked: ${event.detector} on ${event.path}`);
  },
});
```

## Detectors

| Detector | Description |
|----------|-------------|
| **sqli** | SQL injection (OR 1=1, UNION SELECT, stacked queries, SLEEP) |
| **xss** | Cross-site scripting (script tags, event handlers, javascript: protocol) |
| **ssrf** | Server-side request forgery (internal IPs, localhost, metadata endpoints) |
| **pathTraversal** | Path traversal (../, URL-encoded variants) |
| **commandInjection** | Command injection (;, |, $(), backticks, &&) |
| **prototypePollution** | Prototype pollution (__proto__, constructor.prototype) |

## Virtual Patching

Virtual patches are temporary, targeted rules that protect specific routes and parameters without code changes. They are synced automatically from the Fortly dashboard.

A virtual patch specifies:
- A route pattern (e.g., `/api/users/:id`)
- A parameter name (e.g., `id`)
- A detection pattern (e.g., `[^0-9]` to ensure the id is numeric)

This allows you to patch vulnerabilities instantly while the development team prepares a proper fix.

## Excluding Paths

Skip RASP inspection for specific paths (e.g., health checks):

```typescript
fortlyRasp({
  apiKey: 'your-key',
  mode: 'protect',
  exclude: ['/health', '/metrics', '/api/public/*'],
});
```

## License

MIT
