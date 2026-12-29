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
import { authorizationFormAction, createApp } from '../src/worker/app'
import { resolveMcpRequestedScopes } from '../src/worker/mcp/settings'
import { mcpAuthorizeRoutes } from '../src/worker/routes/mcp-authorize'

const htmlResponse = () => new Response('<html></html>', {
  status: 200,
  headers: { 'Content-Type': 'text/html; charset=utf-8' },
})

function mockDb(metaValue: string | null = '1') {
  return {
    prepare: () => ({
      bind: () => ({
        first: async () => (metaValue === null ? null : { value: metaValue }),
      }),
    }),
  } as unknown as D1Database
}

describe('authorizationFormAction', () => {
  it('allows same-origin, external https, and loopback http callbacks', () => {
    expect(authorizationFormAction(
      'https://inkstone.test/authorize?redirect_uri=https%3A%2F%2Finkstone.test%2Fcb',
      htmlResponse(),
    )).toBe("'self'")

    expect(authorizationFormAction(
      'https://inkstone.test/authorize?redirect_uri=https%3A%2F%2Fclaude.ai%2Fapi%2Fmcp%2Fauth_callback',
      htmlResponse(),
    )).toBe("'self' https://claude.ai")

    expect(authorizationFormAction(
      'https://inkstone.test/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A54321%2Fcallback',
      htmlResponse(),
    )).toBe("'self' http://127.0.0.1:54321")
  })

  it('allows safe custom desktop URI schemes and blocks dangerous schemes', () => {
    for (const scheme of ['cursor://cb', 'vscode://cb', 'antigravity://cb']) {
      const encoded = encodeURIComponent(scheme)
      const expectedScheme = scheme.slice(0, scheme.indexOf(':') + 1)
      expect(authorizationFormAction(
        `https://inkstone.test/authorize?redirect_uri=${encoded}`,
        htmlResponse(),
      )).toBe(`'self' ${expectedScheme}`)
    }

    for (const scheme of ['javascript:alert(1)', 'data:text/html,hi', 'vbscript:x', 'blob:https://a/b', 'file:///etc/passwd', 'about:blank']) {
      const encoded = encodeURIComponent(scheme)
      expect(authorizationFormAction(
        `https://inkstone.test/authorize?redirect_uri=${encoded}`,
        htmlResponse(),
      )).toBe("'self'")
    }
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
