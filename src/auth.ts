import fs from 'fs';
import type { Express, Request, Response, NextFunction, RequestHandler } from 'express';
import session from 'express-session';
import { createPrivateKey } from 'crypto';
import { config, localLoginBypass } from './config';
import type { Db } from './db';
import { OktaHttp, ServiceTokenProvider } from './okta/client';

/* eslint-disable @typescript-eslint/no-var-requires */

export interface AuthUser { name?: string; email?: string; sub?: string; isAdmin: boolean; accessToken?: string }

declare module 'express-serve-static-core' {
  interface Request { authUser?: AuthUser; userContext?: any }
}

export function rolesIncludeAdmin(roles: unknown): boolean {
  if (!roles) return false;
  if (Array.isArray(roles)) return roles.includes('admin_access');
  if (typeof roles === 'string') return roles.split(',').map(r => r.trim()).includes('admin_access');
  return false;
}

function buildSessionStore(db: Db | undefined) {
  if (db?.driver === 'pg' && db.pool) {
    const PgStore = require('connect-pg-simple')(session);
    return new PgStore({ pool: db.pool, tableName: 'session', createTableIfMissing: true });
  }
  return undefined; // MemoryStore (dev / demo only)
}

/** Install session middleware + authentication. Returns a promise that resolves when OIDC is ready (immediately in demo mode). */
export function setupAuth(app: Express, db: Db): Promise<void> {
  if (config.isProd) app.set('trust proxy', 1);
  app.use(session({
    secret: config.sessionSecret,
    resave: false,
    saveUninitialized: false,
    store: buildSessionStore(db),
    cookie: { secure: config.isProd && config.appBaseUrl.startsWith('https:'), httpOnly: true, sameSite: 'lax', maxAge: 24 * 60 * 60 * 1000 },
  }));

  const bypass = localLoginBypass();
  if (config.authMode === 'demo' || bypass) {
    if (config.authMode === 'demo' && config.isProd) throw new Error('AUTH_MODE=demo is not allowed when NODE_ENV=production');
    console.warn(bypass
      ? '⚠  DISABLE_LOGIN_LOCALHOST: dashboard login is OFF (localhost only). Real Okta data is exposed without sign-in. Testing only.'
      : '⚠  AUTH_MODE=demo: no login required. Local development / mock tenant only.');
    app.use((req, _res, next) => {
      req.authUser = { name: 'Demo User', email: 'demo@example.com', sub: 'demo', isAdmin: config.demoRole === 'admin' };
      next();
    });
    app.get('/login', (_req, res) => res.redirect('/dashboard'));
    app.get('/logout', (_req, res) => res.redirect('/'));
    return Promise.resolve();
  }

  const { ExpressOIDC } = require('@okta/oidc-middleware');
  patchPrivateKeyJwt();
  const oidc = new ExpressOIDC({
    issuer: config.okta.orgUrl,
    client_id: config.okta.clientId,
    client_secret: 'pkjwt', // placeholder: the private_key_jwt patch replaces client creation
    appBaseUrl: config.appBaseUrl,
    redirect_uri: config.okta.redirectUri,
    // With a service app configured the dashboard only needs identity; otherwise the admin's own token is used for collection.
    scope: config.service.mode === 'none' ? 'openid profile email okta.logs.read' : 'openid profile email',
    routes: { login: { path: '/login' }, loginCallback: { path: '/authorization-code/callback', afterCallback: '/dashboard' } },
    postLogoutRedirectUri: config.okta.postLogoutRedirectUri,
  });
  app.use(oidc.router);

  const groupHttp = config.adminGroup ? new OktaHttp(new ServiceTokenProvider()) : null;
  app.use(async (req, _res, next) => {
    const ui = req.userContext?.userinfo;
    if (ui) {
      let isAdmin = rolesIncludeAdmin(ui.roles);
      if (!isAdmin && groupHttp && ui.sub) isAdmin = await isInAdminGroup(req, groupHttp, String(ui.sub));
      req.authUser = {
        name: ui.name, email: ui.email, sub: ui.sub, isAdmin,
        accessToken: req.userContext?.tokens?.access_token,
      };
    }
    next();
  });

  app.get('/logout', (req, res) => {
    const idToken = req.userContext?.tokens?.id_token;
    (req as any).logout((err: any) => {
      if (err) console.error('Logout error:', err);
      req.session.destroy(() => {
        if (idToken) {
          res.redirect(`${config.okta.orgUrl}/oauth2/v1/logout?id_token_hint=${encodeURIComponent(idToken)}&post_logout_redirect_uri=${encodeURIComponent(config.okta.postLogoutRedirectUri)}`);
        } else res.redirect('/');
      });
    });
  });

  return new Promise<void>((resolve, reject) => {
    oidc.on('ready', () => resolve());
    oidc.on('error', (e: any) => { console.error('OIDC error:', e); reject(e); });
  });
}

/**
 * Patch @okta/oidc-middleware to use private_key_jwt instead of a client secret.
 * (1) createClient builds the openid-client Client with private_key_jwt.
 * (2) bootstrapPassportStrategy sets the assertion `aud` to the token endpoint URL, which Okta requires.
 */
function patchPrivateKeyJwt() {
  const { Issuer, custom, Strategy: OpenIdClientStrategy } = require('openid-client');
  const oidcUtil = require('@okta/oidc-middleware/src/oidcUtil');
  const passport = require('passport');

  oidcUtil.createClient = async (context: any) => {
    const { issuer, client_id, loginRedirectUri: redirect_uri, maxClockSkew, timeout } = context.options;
    const pem = config.okta.privateKeyInline || fs.readFileSync(config.okta.privateKeyPath, 'utf8');
    const jwk: any = createPrivateKey(pem).export({ format: 'jwk' });
    jwk.kid = config.okta.privateKeyId;
    Issuer[custom.http_options] = (_: any, opts: any) => { opts.timeout = timeout || 10000; return opts; };
    const iss = await Issuer.discover(`${issuer}/.well-known/openid-configuration`);
    const client = new iss.Client(
      { client_id, token_endpoint_auth_method: 'private_key_jwt', token_endpoint_auth_signing_alg: 'RS256', redirect_uris: [redirect_uri] },
      { keys: [jwk] }
    );
    client[custom.http_options] = (opts: any) => { opts.timeout = timeout || 10000; return opts; };
    client[custom.clock_tolerance] = maxClockSkew;
    return client;
  };

  oidcUtil.bootstrapPassportStrategy = (context: any) => {
    const tokenEndpoint = context.client?.issuer?.token_endpoint;
    const strategy = new OpenIdClientStrategy({
      params: { scope: context.options.scope },
      sessionKey: context.options.sessionKey,
      client: context.client,
      usePKCE: false,
      extras: tokenEndpoint ? { clientAssertionPayload: { aud: tokenEndpoint } } : {},
    }, (tokenSet: any, a1: any, a2: any) => {
      const done = typeof a2 !== 'undefined' ? a2 : a1;
      const userinfo = typeof a2 !== 'undefined' ? a1 : undefined;
      if (!tokenSet) return done(null);
      return done(null, userinfo ? { userinfo, tokens: tokenSet } : { tokens: tokenSet });
    });
    passport.serializeUser((user: any, done: any) => done(null, user));
    passport.deserializeUser((user: any, done: any) => done(null, user));
    passport.use('oidc', strategy);
  };
}

/** Browser/API gate: HTML routes redirect to /login, API routes answer 401. */
export const requireAuth: RequestHandler = (req: Request, res: Response, next: NextFunction) => {
  if (req.authUser) return next();
  if (req.path.startsWith('/api/')) return res.status(401).json({ error: 'Not authenticated' });
  return res.redirect('/login');
};

export const requireAdmin: RequestHandler = (req: Request, res: Response, next: NextFunction) => {
  if (!req.authUser?.isAdmin) return res.status(403).json({ error: 'Insufficient permissions (admin_access role required)' });
  next();
};


/** Admin = member of OKTA_ADMIN_GROUP. Looked up with the service app and cached in the session for 5 minutes. */
export async function isInAdminGroup(req: Request, http: OktaHttp, sub: string): Promise<boolean> {
  const sess: any = req.session;
  const c = sess?.adminCheck;
  if (c && c.sub === sub && Date.now() - c.at < 5 * 60_000) return c.admin;
  let admin = false;
  try {
    const { data } = await http.get<any[]>(`/api/v1/users/${encodeURIComponent(sub)}/groups?limit=200`);
    admin = data.some(g => g?.profile?.name === config.adminGroup);
    if (sess) sess.adminCheck = { sub, admin, at: Date.now() };
  } catch (e: any) {
    console.error('Admin group lookup failed:', e.message);
  }
  return admin;
}
