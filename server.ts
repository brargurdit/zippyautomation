import 'dotenv/config';
import express from 'express';
import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { WebSocketServer, WebSocket } from 'ws';
import { createServer as createViteServer } from 'vite';
import { verifySessionToken, verifyThreadVisitorToken } from './server/auth.ts';
import {
  createApiApp,
  getActiveGoogleVerificationToken,
  injectGoogleVerificationMeta,
  performClaimAdmin,
  performLogin,
  performRegister,
} from './server/app.ts';
import { loadDb, sanitizePublicUser } from './server/store.ts';
import type { AuthUser } from './src/types.ts';

const PORT = Number(process.env.PORT || 3000);

interface WsClientMeta {
  ws: WebSocket;
  user: AuthUser | null;
  threadId: string | null;
}

const wsClients = new Set<WsClientMeta>();

function broadcastToTeam(eventType: string, data: unknown): void {
  const payload = JSON.stringify({ type: eventType, data });
  for (const client of wsClients) {
    if (
      client.ws.readyState === WebSocket.OPEN &&
      client.user &&
      client.user.role !== 'client'
    ) {
      client.ws.send(payload);
    }
  }
}

function broadcastToThread(threadId: string, eventType: string, data: unknown): void {
  const payload = JSON.stringify({ type: eventType, data });
  for (const client of wsClients) {
    if (client.ws.readyState !== WebSocket.OPEN) continue;
    const isTeam = client.user && client.user.role !== 'client';
    const isThreadSubscriber = client.threadId === threadId;
    if (isTeam || isThreadSubscriber) {
      client.ws.send(payload);
    }
  }
}

async function startServer(): Promise<void> {
  const app = await createApiApp({
    realtimeWs: true,
    broadcastToTeam,
    broadcastToThread,
  });

  // Vite Dev Middleware or Static Production Serving
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });

    app.get(['/', '/index.html'], async (req, res, next) => {
      try {
        const db = await loadDb();
        const token = getActiveGoogleVerificationToken(db);
        if (!token) {
          next();
          return;
        }
        const rawHtml = await fs.readFile(path.resolve(process.cwd(), 'index.html'), 'utf8');
        const transformed = await vite.transformIndexHtml(req.originalUrl, injectGoogleVerificationMeta(rawHtml, token));
        res.status(200).set({ 'Content-Type': 'text/html' }).end(transformed);
      } catch (err) {
        next(err);
      }
    });

    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir, { index: false }));
    app.get('*', async (_req, res, next) => {
      try {
        const db = await loadDb();
        const token = getActiveGoogleVerificationToken(db);
        const rawHtml = await fs.readFile(path.resolve(distDir, 'index.html'), 'utf8');
        res.status(200).set({ 'Content-Type': 'text/html' }).end(injectGoogleVerificationMeta(rawHtml, token));
      } catch (err) {
        next(err);
      }
    });
  }

  const server = http.createServer(app);
  const wss = new WebSocketServer({ noServer: true });

  server.on('upgrade', (request, socket, head) => {
    const reqUrl = new URL(request.url || '/', `http://${request.headers.host || 'localhost'}`);
    if (reqUrl.pathname !== '/ws') {
      socket.destroy();
      return;
    }
    wss.handleUpgrade(request, socket, head, (ws) => {
      wss.emit('connection', ws, request);
    });
  });

  wss.on('connection', (ws) => {
    const meta: WsClientMeta = { ws, user: null, threadId: null };
    wsClients.add(meta);

    ws.on('message', async (raw) => {
      try {
        const parsed = JSON.parse(raw.toString()) as {
          type?: string;
          requestId?: string;
          token?: string;
          threadId?: string;
          visitorToken?: string;
          payload?: Record<string, unknown>;
        };
        if (parsed.type === 'auth' && typeof parsed.token === 'string') {
          const payload = verifySessionToken(parsed.token);
          if (payload) {
            const db = await loadDb();
            const user = db.users.find((u) => u.id === payload.uid);
            if (user) {
              meta.user = sanitizePublicUser(user);
              ws.send(JSON.stringify({ type: 'auth:ok', data: { role: user.role } }));
            }
          }
        } else if (
          (parsed.type === 'auth:login' || parsed.type === 'auth:register' || parsed.type === 'auth:claim_admin') &&
          typeof parsed.requestId === 'string'
        ) {
          const body = parsed.payload ?? {};
          const result =
            parsed.type === 'auth:login'
              ? await performLogin(body, broadcastToTeam)
              : parsed.type === 'auth:register'
                ? await performRegister(body, broadcastToTeam)
                : await performClaimAdmin(body, broadcastToTeam);
          if (result.body.user) {
            meta.user = result.body.user;
          }
          ws.send(
            JSON.stringify({
              type: 'auth:result',
              requestId: parsed.requestId,
              ok: result.status < 400 && Boolean(result.body.token && result.body.user),
              status: result.status,
              ...result.body,
            }),
          );
        } else if (parsed.type === 'chat:join' && typeof parsed.threadId === 'string' && typeof parsed.visitorToken === 'string') {
          if (verifyThreadVisitorToken(parsed.threadId, parsed.visitorToken)) {
            meta.threadId = parsed.threadId;
            ws.send(JSON.stringify({ type: 'chat:joined', data: { threadId: parsed.threadId } }));
          }
        }
      } catch {
        // Ignore malformed socket frames
      }
    });

    ws.on('close', () => {
      wsClients.delete(meta);
    });
  });

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`Zippy Automation server listening on http://0.0.0.0:${PORT}`);
  });
}

void startServer();
