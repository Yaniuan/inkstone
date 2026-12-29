// @vitest-environment node
import { describe, expect, it, vi } from 'vitest'

vi.mock('@cloudflare/workers-oauth-provider', () => ({
  AuthorizationError: class AuthorizationError extends Error {
    code: string
    description: string
    redirectUri?: string
    state?: string
    issuer?: string
    constructor(
      code: string,
      description: string,
      options?: { redirectUri?: string; state?: string; issuer?: string },
    ) {
      super(description)
      this.code = code
      this.description = description
      this.redirectUri = options?.redirectUri
      this.state = options?.state
      this.issuer = options?.issuer
    }
  },
}))

import { AuthorizationError } from '@cloudflare/workers-oauth-provider'
import { createApp, formActionPolicy } from '../src/worker/app'
import { resolveMcpRequestedScopes } from '../src/worker/mcp/settings'
import { mcpAuthorizeRoutes } from '../src/worker/routes/mcp-authorize'

function mockDb(metaValue: string | null = '1') {
  return {
    prepare: () => ({
      bind: () => ({
        first: async () => (metaValue === null ? null : { value: metaValue }),
      }),
    }),
  } as unknown as D1Database
}

describe('formActionPolicy', () => {
  it('omits form-action on /authorize and keeps self on other routes', () => {
    expect(formActionPolicy('https://inkstone.test/authorize?client_id=abc')).toBeNull()
    expect(formActionPolicy('https://inkstone.test/api/health')).toBe("'self'")
    expect(formActionPolicy('https://inkstone.test/')).toBe("'self'")
  })

  it('omits form-action from /authorize CSP header while keeping it elsewhere', async () => {
    const app = createApp()
    const wellKnown = await app.fetch(
      new Request('https://inkstone.test/.well-known/openid-configuration'),
      { ASSETS: { fetch: vi.fn() } } as never,
    )
    expect(wellKnown.headers.get('Content-Security-Policy')).toContain("form-action 'self'")
    expect(wellKnown.headers.get('Content-Security-Policy')).toContain("frame-ancestors 'none'")

    const authorize = await app.fetch(
      new Request('https://inkstone.test/authorize?client_id=test'),
      {
        DB: {
          ...mockDb('1'),
          batch: async () => [],
          exec: async () => ({ count: 0, duration: 0 }),
        },
        OAUTH_PROVIDER: {
          parseAuthRequest: async () => {
            throw new AuthorizationError('invalid_request', 'Missing redirect_uri')
          },
        },
      } as never,
    )
    const csp = authorize.headers.get('Content-Security-Policy') ?? ''
    expect(csp).not.toContain('form-action')
    expect(csp).toContain("default-src 'self'")
    expect(csp).toContain("frame-ancestors 'none'")
  })
})

describe('resolveMcpRequestedScopes', () => {
  it('returns default mode when scopes are omitted or compatibility-only', () => {
    expect(resolveMcpRequestedScopes([])).toEqual({ ok: true, mode: 'default', scopes: [] })
    expect(resolveMcpRequestedScopes(['openid', 'profile', 'email', 'offline_access', 'mcp:tools'])).toEqual({
      ok: true,
      mode: 'default',
      scopes: [],
    })
  })

  it('keeps supported Inkstone scopes when mixed with extra scopes', () => {
    expect(resolveMcpRequestedScopes(['openid', 'notes:read', 'notes:write', 'claudeai'])).toEqual({
      ok: true,
      mode: 'explicit',
      scopes: ['notes:read', 'notes:write'],
    })
  })

  it('rejects requests containing only unsupported scopes', () => {
    expect(resolveMcpRequestedScopes(['admin:all', 'unknown:scope'])).toEqual({
      ok: false,
      unsupported: ['admin:all', 'unknown:scope'],
    })
  })
})

describe('well-known fallback', () => {
  it('returns 404 JSON for unhandled .well-known routes instead of SPA HTML', async () => {
    const app = createApp()
    const assetsFetch = vi.fn(async () => new Response('<html>SPA</html>', {
      status: 200,
      headers: { 'Content-Type': 'text/html' },
    }))
    const response = await app.fetch(
      new Request('https://inkstone.test/.well-known/openid-configuration'),
      { ASSETS: { fetch: assetsFetch } } as never,
    )
    expect(response.status).toBe(404)
    expect(response.headers.get('Content-Type')).toContain('application/json')
    expect(assetsFetch).not.toHaveBeenCalled()
  })
})

describe('mcpAuthorizeRoutes error and login pages', () => {
  it('renders styled HTML with API key fallback when redirect_uri is missing', async () => {
    const response = await mcpAuthorizeRoutes.fetch(
      new Request('https://inkstone.test/authorize?client_id=test', {
        headers: { 'Accept-Language': 'en-US' },
      }),
      {
        DB: mockDb('1'),
        OAUTH_PROVIDER: {
          parseAuthRequest: async () => {
            throw new AuthorizationError('invalid_request', 'Missing redirect_uri')
          },
        },
      } as never,
    )
    expect(response.status).toBe(400)
    expect(response.headers.get('Content-Type')).toContain('text/html')
    const html = await response.text()
    expect(html).toContain('Missing redirect_uri')
    expect(html).toContain('ink_...')
    expect(html).toContain('Authorization: Bearer')
  })

  it('renders styled HTML with API key fallback for unknown clients', async () => {
    const response = await mcpAuthorizeRoutes.fetch(
      new Request('https://inkstone.test/authorize?client_id=missing&redirect_uri=https://client.test/cb', {
        headers: { 'Accept-Language': 'zh-CN' },
      }),
      {
        DB: mockDb('1'),
        OAUTH_PROVIDER: {
          parseAuthRequest: async () => ({
            responseType: 'code',
            clientId: 'missing',
            redirectUri: 'https://client.test/cb',
            scope: [],
            state: 's',
          }),
          lookupClient: async () => null,
        },
      } as never,
    )
    expect(response.status).toBe(400)
    expect(response.headers.get('Content-Type')).toContain('text/html')
    const html = await response.text()
    expect(html).toContain('\u672a\u77e5\u7684 OAuth \u5ba2\u6237\u7aef')
    expect(html).toContain('ink_...')
  })

  it('renders inline 2FA handling in the authorize login page', async () => {
    const response = await mcpAuthorizeRoutes.fetch(
      new Request('https://inkstone.test/authorize?client_id=ok&redirect_uri=https://client.test/cb', {
        headers: { 'Accept-Language': 'en-US' },
      }),
      {
        DB: mockDb('1'),
        OAUTH_PROVIDER: {
          parseAuthRequest: async () => ({
            responseType: 'code',
            clientId: 'ok',
            redirectUri: 'https://client.test/cb',
            scope: [],
            state: 's',
          }),
          lookupClient: async () => ({
            clientId: 'ok',
            clientName: 'Test Agent',
            redirectUris: ['https://client.test/cb'],
          }),
        },
      } as never,
    )
    expect(response.status).toBe(200)
    const html = await response.text()
    expect(html).toContain('/api/auth/totp/login')
    expect(html).toContain('twoFactorRequired')
    expect(html).toContain('challengeToken')
  })
})
