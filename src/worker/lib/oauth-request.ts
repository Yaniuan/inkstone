import { FORM_BODY_LIMITS, readUrlEncodedFormWithinLimit } from './request'

const PATH_REWRITES = new Map<string, string>([
  ['/mcp/', '/mcp'],
  ['/.well-known/oauth-protected-resource/mcp/', '/.well-known/oauth-protected-resource/mcp'],
  ['/.well-known/oauth-authorization-server/mcp/', '/.well-known/oauth-authorization-server/mcp'],
])

export async function normalizeRepeatedOAuthResource(request: Request): Promise<Request> {
  return normalizeMcpOAuthRequest(request)
}

export async function normalizeMcpOAuthRequest(
  request: Request,
  configuredPublicUrl?: string,
): Promise<Request> {
  const url = new URL(request.url)
  const origin = resolveOrigin(url.origin, configuredPublicUrl)
  const rewrittenPath = PATH_REWRITES.get(url.pathname)
  if (rewrittenPath) {
    url.pathname = rewrittenPath
    request = new Request(url, request)
  }

  if (url.pathname === '/authorize') {
    const rawResources = url.searchParams.getAll('resource')
    if (rawResources.length === 0) return request
    const normalized = normalizeResourceValues(rawResources, origin)
    if (areSameValues(rawResources, normalized)) return request
    url.searchParams.delete('resource')
    for (const value of normalized) url.searchParams.append('resource', value)
    return new Request(url, request)
  }

  if (url.pathname !== '/oauth/token' || request.method !== 'POST' ||
      !request.headers.get('Content-Type')?.toLowerCase().startsWith('application/x-www-form-urlencoded')) {
    return request
  }

  const form = await readUrlEncodedFormWithinLimit({
    raw: request,
    header: (name) => request.headers.get(name) ?? undefined,
  }, FORM_BODY_LIMITS.oauthToken)
  const rawResources = form.getAll('resource')
  if (rawResources.length > 0) {
    const normalized = normalizeResourceValues(rawResources, origin)
    if (!areSameValues(rawResources, normalized)) {
      form.delete('resource')
      for (const value of normalized) form.append('resource', value)
    }
  }
  // Rebuild after consuming the bounded body so the provider can read it once.
  const headers = new Headers(request.headers)
  headers.delete('Content-Length')
  return new Request(request, { body: form.toString(), headers })
}

function normalizeResourceValues(resources: string[], origin: string): string[] {
  const canonical = `${origin}/mcp`
  const canonicalWithSlash = `${canonical}/`
  const mapped = resources.map((resource) => resource === canonicalWithSlash ? canonical : resource)
  if (mapped.length > 1 && mapped.every((resource) => resource === mapped[0])) {
    return [mapped[0]!]
  }
  return mapped
}

function areSameValues(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((value, index) => value === b[index])
}

function resolveOrigin(requestOrigin: string, configuredPublicUrl?: string): string {
  if (!configuredPublicUrl) return requestOrigin
  try {
    const parsed = new URL(configuredPublicUrl)
    if (parsed.protocol !== 'https:' && parsed.hostname !== 'localhost' && parsed.hostname !== '127.0.0.1') {
      return requestOrigin
    }
    return parsed.origin
  } catch {
    return requestOrigin
  }
}
