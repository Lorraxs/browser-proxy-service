"use strict";

const http = require("node:http");
const https = require("node:https");
const { URL } = require("node:url");
const { createHash } = require("node:crypto");
const { pipeline } = require("node:stream");
const { promisify } = require("node:util");
const zlib = require("node:zlib");
const cheerio = require("cheerio");
const { createClient } = require("redis");

const pipelineAsync = promisify(pipeline);

const DEFAULT_USER_AGENT =
  "Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.0 Mobile/15E148 Safari/604.1";

const logInfo = (...args) => console.log("[BrowserProxy]", ...args);
const logWarn = (...args) => console.warn("[BrowserProxy]", ...args);
const logError = (...args) => console.error("[BrowserProxy]", ...args);

const toNumber = (value, fallback) => {
  const raw = Number(value);
  return Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : fallback;
};

const normalizeBasePath = (value) => {
  const trimmed = String(value ?? "").trim();
  if (!trimmed) return "";
  const withSlash = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  return withSlash.endsWith("/") ? withSlash.slice(0, -1) : withSlash;
};

const normalizePublicUrl = (value) => {
  try {
    const url = new URL(value);
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return "";
    }
    const normalized = url.toString();
    return normalized.endsWith("/") ? normalized.slice(0, -1) : normalized;
  } catch {
    return "";
  }
};

const hashUrl = (value) =>
  createHash("sha1")
    .update(String(value ?? ""))
    .digest("hex");

const isPrivateIpv4 = (host) => {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return false;
  const parts = host.split(".").map((part) => Number(part));
  if (parts.some((part) => !Number.isFinite(part) || part < 0 || part > 255)) {
    return true;
  }
  const [first, second] = parts;
  if (first === 10) return true;
  if (first === 127) return true;
  if (first === 0) return true;
  if (first === 169 && second === 254) return true;
  if (first === 172 && second >= 16 && second <= 31) return true;
  if (first === 192 && second === 168) return true;
  if (first === 255) return true;
  return false;
};

const isPrivateIpv6 = (host) => {
  const normalized = host.toLowerCase();
  if (normalized === "::1") return true;
  if (normalized.startsWith("fc") || normalized.startsWith("fd")) return true;
  if (normalized.startsWith("fe80:")) return true;
  return false;
};

const isBlockedHost = (host) => {
  const normalized = String(host ?? "")
    .trim()
    .toLowerCase();
  if (!normalized) return true;
  if (normalized === "localhost") return true;
  if (normalized.endsWith(".localhost") || normalized.endsWith(".local")) {
    return true;
  }
  if (isPrivateIpv4(normalized)) return true;
  if (isPrivateIpv6(normalized)) return true;
  return false;
};

const encodeBase64Url = (value) =>
  Buffer.from(String(value ?? ""), "utf8")
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");

const decodeBase64Url = (token) => {
  try {
    const normalized = String(token ?? "")
      .replace(/-/g, "+")
      .replace(/_/g, "/");
    if (!normalized) return null;
    const padLength = normalized.length % 4;
    const padded = padLength
      ? normalized + "=".repeat(4 - padLength)
      : normalized;
    return Buffer.from(padded, "base64").toString("utf8");
  } catch {
    return null;
  }
};
class ProxyConfig {
  constructor() {
    this.port = toNumber(
      process.env.PHONE_BROWSER_PROXY_PORT ?? process.env.PORT,
      8787
    );
    this.basePath = normalizeBasePath(
      process.env.PHONE_BROWSER_PROXY_BASE_PATH
    );
    this.publicUrl = normalizePublicUrl(
      process.env.PHONE_BROWSER_PROXY_PUBLIC_URL
    );
    this.timeoutMs = toNumber(
      process.env.PHONE_BROWSER_PROXY_TIMEOUT_MS,
      10000
    );
    this.maxHtmlBytes = toNumber(
      process.env.PHONE_BROWSER_PROXY_HTML_MAX_BYTES,
      12000000
    );
    this.maxResourceBytes = toNumber(
      process.env.PHONE_BROWSER_PROXY_RESOURCE_MAX_BYTES,
      120000000
    );
    this.maxBodyBytes = toNumber(
      process.env.PHONE_BROWSER_PROXY_BODY_MAX_BYTES,
      64000
    );
    this.maxRedirects = toNumber(
      process.env.PHONE_BROWSER_PROXY_MAX_REDIRECTS,
      5
    );
    this.userAgent =
      process.env.PHONE_BROWSER_PROXY_USER_AGENT ?? DEFAULT_USER_AGENT;
    this.htmlCacheTtlSeconds = toNumber(
      process.env.PHONE_BROWSER_PROXY_HTML_CACHE_TTL,
      120
    );
    this.cookieTtlSeconds = toNumber(
      process.env.PHONE_BROWSER_PROXY_COOKIE_TTL,
      1800
    );
    this.cookieMax = toNumber(process.env.PHONE_BROWSER_PROXY_COOKIE_MAX, 200);
    this.memoryCacheMax = toNumber(
      process.env.PHONE_BROWSER_PROXY_MEMORY_CACHE_MAX,
      200
    );
    this.memoryCookieMax = toNumber(
      process.env.PHONE_BROWSER_PROXY_MEMORY_COOKIE_MAX,
      200
    );
    this.redisUrl = String(
      process.env.PHONE_BROWSER_PROXY_REDIS_URL ?? process.env.REDIS_URL ?? ""
    ).trim();
  }
}

class MemoryStore {
  constructor(options = {}) {
    this.maxEntries = toNumber(options.maxEntries, 200);
    this.store = new Map();
  }

  get(key) {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (entry.expiresAt && entry.expiresAt <= Date.now()) {
      this.store.delete(key);
      return null;
    }
    return entry.value;
  }

  set(key, value, ttlSeconds) {
    const expiresAt = ttlSeconds
      ? Date.now() + Math.floor(ttlSeconds * 1000)
      : null;
    this.store.set(key, { value, expiresAt, createdAt: Date.now() });
    while (this.store.size > this.maxEntries) {
      const first = this.store.keys().next().value;
      if (!first) break;
      this.store.delete(first);
    }
  }
}

class RedisStore {
  constructor(client, prefix) {
    this.client = client;
    this.prefix = prefix;
  }

  async get(key) {
    const raw = await this.client.get(`${this.prefix}${key}`);
    if (!raw) return null;
    try {
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }

  async set(key, value, ttlSeconds) {
    const payload = JSON.stringify(value ?? null);
    if (ttlSeconds) {
      await this.client.set(`${this.prefix}${key}`, payload, {
        EX: ttlSeconds,
      });
    } else {
      await this.client.set(`${this.prefix}${key}`, payload);
    }
  }
}

class HtmlCache {
  constructor(store, ttlSeconds) {
    this.store = store;
    this.ttlSeconds = ttlSeconds;
  }

  get(key) {
    return this.store.get(key);
  }

  set(key, value) {
    return this.store.set(key, value, this.ttlSeconds);
  }
}

class CookieJar {
  constructor(store, options) {
    this.store = store;
    this.ttlSeconds = toNumber(options.ttlSeconds, 1800);
    this.maxEntries = toNumber(options.maxEntries, 200);
  }

  async getJar(sid) {
    if (!sid) return [];
    const cached = await this.store.get(this.cookieKey(sid));
    if (!Array.isArray(cached)) return [];
    return this.prune(cached);
  }

  async setJar(sid, entries) {
    if (!sid) return;
    const trimmed = this.trim(entries);
    await this.store.set(this.cookieKey(sid), trimmed, this.ttlSeconds);
  }

  buildCookieHeader(url, entries) {
    const host = url.hostname.toLowerCase();
    const path = url.pathname || "/";
    const secure = url.protocol === "https:";
    const now = Date.now();
    const map = new Map();
    for (const cookie of entries) {
      if (!cookie?.name || !cookie.domain) continue;
      if (cookie.expiresAt && cookie.expiresAt <= now) continue;
      if (cookie.secure && !secure) continue;
      if (!this.isCookieDomainMatch(host, cookie.domain, cookie.hostOnly)) {
        continue;
      }
      if (!path.startsWith(cookie.path)) continue;
      const existing = map.get(cookie.name);
      if (!existing || cookie.path.length >= existing.path.length) {
        map.set(cookie.name, cookie);
      }
    }
    if (map.size === 0) return null;
    const pairs = Array.from(map.values()).map(
      (cookie) => `${cookie.name}=${cookie.value}`
    );
    return pairs.join("; ");
  }

  mergeJar(current, setCookies, baseUrl) {
    const now = Date.now();
    const next = this.prune(current, now);
    for (const header of setCookies) {
      const parsed = this.parseSetCookie(header, baseUrl, now);
      if (!parsed) continue;
      const index = next.findIndex(
        (entry) =>
          entry.name === parsed.name &&
          entry.domain === parsed.domain &&
          entry.path === parsed.path
      );
      if (index >= 0) {
        next[index] = parsed;
      } else {
        next.push(parsed);
      }
    }
    return this.trim(next, now);
  }

  parseSetCookie(header, baseUrl, now) {
    const parts = String(header ?? "")
      .split(";")
      .map((part) => part.trim())
      .filter(Boolean);
    if (parts.length === 0) return null;
    const nameValue = parts.shift();
    if (!nameValue) return null;
    const separatorIndex = nameValue.indexOf("=");
    if (separatorIndex <= 0) return null;
    const name = this.sanitizeToken(nameValue.slice(0, separatorIndex));
    const value = this.sanitizeToken(nameValue.slice(separatorIndex + 1));
    if (!name) return null;

    const entry = {
      name,
      value,
      domain: baseUrl.hostname.toLowerCase(),
      path: "/",
      hostOnly: true,
      updatedAt: now,
    };

    for (const raw of parts) {
      const [attrKey, ...rest] = raw.split("=");
      const key = attrKey.trim().toLowerCase();
      const valuePart = rest.join("=").trim();
      if (key === "domain" && valuePart) {
        let domain = valuePart.toLowerCase();
        if (domain.startsWith(".")) domain = domain.slice(1);
        if (
          domain &&
          this.isCookieDomainMatch(
            baseUrl.hostname.toLowerCase(),
            domain,
            false
          )
        ) {
          entry.domain = domain;
          entry.hostOnly = false;
        }
        continue;
      }
      if (key === "path" && valuePart) {
        entry.path = valuePart.startsWith("/") ? valuePart : `/${valuePart}`;
        continue;
      }
      if (key === "max-age" && valuePart) {
        const seconds = Number(valuePart);
        if (!Number.isFinite(seconds)) continue;
        if (seconds <= 0) {
          entry.expiresAt = now - 1;
        } else {
          entry.expiresAt = now + Math.floor(seconds * 1000);
        }
        continue;
      }
      if (key === "expires" && valuePart) {
        const expiresAt = Date.parse(valuePart);
        if (Number.isFinite(expiresAt)) {
          entry.expiresAt = expiresAt;
        }
        continue;
      }
      if (key === "secure") {
        entry.secure = true;
      }
    }

    return entry;
  }

  sanitizeToken(value) {
    return String(value ?? "")
      .replace(/[;\r\n]/g, "")
      .trim();
  }

  prune(entries, now = Date.now()) {
    return entries.filter((entry) => {
      if (!entry?.name || !entry.domain) return false;
      if (entry.expiresAt && entry.expiresAt <= now) return false;
      return true;
    });
  }

  trim(entries, now = Date.now()) {
    const filtered = this.prune(entries, now);
    if (filtered.length <= this.maxEntries) return filtered;
    return filtered
      .slice()
      .sort((left, right) => right.updatedAt - left.updatedAt)
      .slice(0, this.maxEntries);
  }

  isCookieDomainMatch(host, domain, hostOnly) {
    const normalizedHost = host.toLowerCase();
    const normalizedDomain = domain.toLowerCase();
    if (hostOnly) return normalizedHost === normalizedDomain;
    if (normalizedHost === normalizedDomain) return true;
    return normalizedHost.endsWith(`.${normalizedDomain}`);
  }

  cookieKey(sid) {
    return `cookie:${sid}`;
  }
}
class ProxyFetcher {
  constructor(config, cookieJar) {
    this.config = config;
    this.cookieJar = cookieJar;
  }

  async fetchHtml(url, options) {
    return this.requestHtml(url, 0, options);
  }

  async requestHtml(url, redirectCount, options) {
    const target = new URL(url);
    const client = target.protocol === "https:" ? https : http;

    return new Promise((resolve, reject) => {
      let settled = false;
      const finalize = (handler) => {
        if (settled) return;
        settled = true;
        handler();
      };

      const request = client.request(
        {
          method: options.method ?? "GET",
          protocol: target.protocol,
          hostname: target.hostname,
          port: target.port,
          path: `${target.pathname}${target.search}`,
          headers: {
            "User-Agent": this.config.userAgent,
            Accept:
              "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.7,*/*;q=0.5",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate, br",
            ...(options.headers ?? {}),
          },
        },
        (response) => {
          const status = response.statusCode ?? 0;
          const setCookies = collectSetCookies(response.headers);
          const locationHeader = response.headers.location;
          const locationValue = Array.isArray(locationHeader)
            ? locationHeader[0]
            : locationHeader;
          if (status >= 300 && status < 400 && locationValue) {
            if (redirectCount >= this.config.maxRedirects) {
              response.resume();
              finalize(() =>
                reject({
                  code: "redirect_limit",
                  message: "Too many redirects",
                })
              );
              return;
            }
            const currentMethod = options.method ?? "GET";
            const shouldSwitchToGet =
              currentMethod === "POST" && status !== 307 && status !== 308;
            const nextRequest = shouldSwitchToGet
              ? { ...options, method: "GET", body: undefined }
              : options;
            const nextUrl = new URL(locationValue, target).toString();
            response.resume();
            finalize(() =>
              resolve(this.requestHtml(nextUrl, redirectCount + 1, nextRequest))
            );
            return;
          }

          if (status < 200 || status >= 300) {
            response.resume();
            finalize(() =>
              reject({
                code: "upstream_error",
                message: `Upstream status ${status}`,
                retryable: status >= 500,
              })
            );
            return;
          }

          const contentType = String(response.headers["content-type"] ?? "");
          if (!isAllowedHtmlContentType(contentType)) {
            response.resume();
            finalize(() =>
              reject({
                code: "invalid_response",
                message: "Unsupported content type",
              })
            );
            return;
          }

          const contentLength = Number(response.headers["content-length"]);
          if (
            Number.isFinite(contentLength) &&
            contentLength > this.config.maxHtmlBytes
          ) {
            response.resume();
            finalize(() =>
              reject({
                code: "payload_too_large(maxHtmlBytes)",
                message: "Response too large",
                size: contentLength,
              })
            );
            return;
          }

          const stream = decodeResponseStream(response);
          const chunks = [];
          let size = 0;
          stream.on("data", (chunk) => {
            if (settled) return;
            size += chunk.length;
            if (size > this.config.maxHtmlBytes) {
              finalize(() =>
                reject({
                  code: "payload_too_large(maxHtmlBytes)",
                  message: "Response too large",
                  size,
                })
              );
              request.destroy();
              return;
            }
            chunks.push(chunk);
          });

          stream.on("end", () => {
            if (settled) return;
            const html = Buffer.concat(chunks).toString("utf8");
            finalize(() => resolve({ html, finalUrl: url, setCookies }));
          });
        }
      );

      if (options.method === "POST") {
        const body = options.body ?? "";
        const contentType =
          options.contentType ??
          "application/x-www-form-urlencoded; charset=UTF-8";
        request.setHeader("Content-Type", contentType);
        request.setHeader("Content-Length", Buffer.byteLength(body));
        request.write(body);
      }

      request.setTimeout(this.config.timeoutMs, () => {
        finalize(() =>
          reject({
            code: "timeout",
            message: "Proxy request timed out",
            retryable: true,
          })
        );
        request.destroy();
      });

      request.on("error", (error) => {
        finalize(() =>
          reject({
            code: "upstream_error",
            message: "Proxy request failed",
            details: { error: String(error?.message ?? error) },
            retryable: true,
          })
        );
      });

      request.end();
    });
  }

  async fetchStream(url, options) {
    return this.requestStream(url, 0, options);
  }

  async requestStream(url, redirectCount, options) {
    const target = new URL(url);
    const client = target.protocol === "https:" ? https : http;
    const hasBody =
      options.method &&
      options.body !== undefined &&
      options.body !== null &&
      options.method !== "GET" &&
      options.method !== "HEAD";
    const bodyBuffer = hasBody
      ? Buffer.isBuffer(options.body)
        ? options.body
        : Buffer.from(options.body)
      : null;

    return new Promise((resolve, reject) => {
      let settled = false;
      const finalize = (handler) => {
        if (settled) return;
        settled = true;
        handler();
      };

      const request = client.request(
        {
          method: options.method ?? "GET",
          protocol: target.protocol,
          hostname: target.hostname,
          port: target.port,
          path: `${target.pathname}${target.search}`,
          headers: {
            "User-Agent": this.config.userAgent,
            Accept: options.accept ?? "*/*",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "identity",
            ...(hasBody
              ? {
                  "Content-Type":
                    options.contentType ?? "application/octet-stream",
                  "Content-Length": bodyBuffer ? bodyBuffer.length : 0,
                }
              : {}),
            ...(options.headers ?? {}),
          },
        },
        (response) => {
          const status = response.statusCode ?? 0;
          const setCookies = collectSetCookies(response.headers);
          const locationHeader = response.headers.location;
          const locationValue = Array.isArray(locationHeader)
            ? locationHeader[0]
            : locationHeader;
          if (status >= 300 && status < 400 && locationValue) {
            if (redirectCount >= this.config.maxRedirects) {
              response.resume();
              finalize(() =>
                reject({
                  code: "redirect_limit",
                  message: "Too many redirects",
                })
              );
              return;
            }
            const nextUrl = new URL(locationValue, target).toString();
            response.resume();
            finalize(() =>
              resolve(this.requestStream(nextUrl, redirectCount + 1, options))
            );
            return;
          }

          const contentLength = Number(response.headers["content-length"]);
          if (
            !options.allowRange &&
            Number.isFinite(contentLength) &&
            contentLength > this.config.maxResourceBytes
          ) {
            response.resume();
            finalize(() =>
              reject({
                code: "payload_too_large",
                message: "Response too large",
                size: contentLength,
              })
            );
            return;
          }

          finalize(() =>
            resolve({ response, finalUrl: url, setCookies, status })
          );
        }
      );

      request.setTimeout(this.config.timeoutMs, () => {
        finalize(() =>
          reject({
            code: "timeout",
            message: "Proxy request timed out",
            retryable: true,
          })
        );
        request.destroy();
      });

      request.on("error", (error) => {
        finalize(() =>
          reject({
            code: "upstream_error",
            message: "Proxy request failed",
            details: { error: String(error?.message ?? error) },
            retryable: true,
          })
        );
      });

      if (hasBody && bodyBuffer) {
        request.write(bodyBuffer);
      }

      request.end();
    });
  }
}
class HtmlRewriter {
  constructor(config) {
    this.config = config;
  }

  rewrite(html, context) {
    const $ = cheerio.load(String(html ?? ""), { decodeEntities: false });
    this.stripMeta($, [
      "content-security-policy",
      "content-security-policy-report-only",
      "x-frame-options",
      "refresh",
    ]);
    $("base").remove();

    this.rewriteAnchors($, context);
    this.rewriteForms($, context);
    this.rewriteFrames($, context);
    this.rewriteResourceAttrs($, context);
    this.rewriteSrcset($, context);

    this.injectScript($, context);

    const title = this.extractTitle($) ?? this.formatHost(context.baseUrl);

    return {
      title: title || "Proxy",
      content: $.html(),
    };
  }

  extractTitle($) {
    const raw = $("title").first().text();
    const cleaned = String(raw ?? "").trim();
    return cleaned ? cleaned.slice(0, 160) : null;
  }

  formatHost(url) {
    try {
      const parsed = new URL(url);
      return parsed.hostname.replace(/^www\./i, "");
    } catch {
      return null;
    }
  }

  stripMeta($, names) {
    for (const name of names) {
      $(
        `meta[http-equiv="${name}"], meta[http-equiv="${name.toUpperCase()}"]`
      ).remove();
    }
  }

  rewriteAnchors($, context) {
    $("a[href], area[href]").each((_, element) => {
      this.rewriteAttribute($(element), "href", context, "page");
    });
  }

  rewriteForms($, context) {
    $("form[action]").each((_, element) => {
      this.rewriteAttribute($(element), "action", context, "page");
    });
  }

  rewriteFrames($, context) {
    $("iframe[src], frame[src]").each((_, element) => {
      this.rewriteAttribute($(element), "src", context, "page");
    });
  }

  rewriteResourceAttrs($, context) {
    $(
      [
        "img[src]",
        "script[src]",
        "link[href]",
        "video[src]",
        "audio[src]",
        "source[src]",
        "track[src]",
        "embed[src]",
        "object[data]",
      ].join(",")
    ).each((_, element) => {
      const node = $(element);
      const tag = String(node.prop("tagName") ?? "").toLowerCase();
      if (tag === "object") {
        this.rewriteAttribute(node, "data", context, "resource");
        return;
      }
      if (tag === "link") {
        this.rewriteAttribute(node, "href", context, "resource");
        return;
      }
      this.rewriteAttribute(node, "src", context, "resource");
    });
  }

  rewriteSrcset($, context) {
    $("[srcset]").each((_, element) => {
      const node = $(element);
      const raw = String(node.attr("srcset") ?? "").trim();
      if (!raw) return;
      const entries = raw
        .split(",")
        .map((entry) => entry.trim())
        .filter(Boolean);
      if (entries.length === 0) return;
      const rewritten = entries
        .map((entry) => {
          const parts = entry.split(/\s+/);
          const url = parts.shift() ?? "";
          const resolved = this.resolveTargetUrl(url, context);
          if (!resolved) return entry;
          const next = this.buildProxyUrl("resource", resolved, context);
          return [next, ...parts].join(" ");
        })
        .join(", ");
      node.attr("srcset", rewritten);
    });
  }

  rewriteCss(css, context) {
    if (!css) return css;
    const urlRe = /url\(([^)]+)\)/gi;
    return css.replace(urlRe, (match, rawValue) => {
      const token = String(rawValue ?? "").trim();
      if (!token) return match;
      const unquoted = token.replace(/^['"]|['"]$/g, "");
      if (!unquoted) return match;
      if (/^(data|javascript|blob|about):/i.test(unquoted)) {
        return match;
      }
      const resolved = this.resolveTargetUrl(unquoted, context);
      if (!resolved) return match;
      const next = this.buildProxyUrl("resource", resolved, context);
      if (!next) return match;
      const quote =
        token.startsWith('"') || token.endsWith('"')
          ? '"'
          : token.startsWith("'") || token.endsWith("'")
          ? "'"
          : "";
      return `url(${quote}${next}${quote})`;
    });
  }

  rewriteAttribute(node, attribute, context, type) {
    const raw = String(node.attr(attribute) ?? "").trim();
    if (!raw) return;
    const resolved = this.resolveTargetUrl(raw, context);
    if (!resolved) return;
    const next = this.buildProxyUrl(type, resolved, context);
    if (!next) return;
    node.attr(attribute, next);
  }

  resolveTargetUrl(value, context) {
    const trimmed = String(value ?? "").trim();
    if (!trimmed) return null;
    if (trimmed.startsWith("#")) return null;
    if (/^(data|javascript|mailto|tel|blob|about):/i.test(trimmed)) {
      return null;
    }
    const decoded = this.decodeProxyUrl(trimmed, context.proxyBase);
    if (decoded) return decoded;
    try {
      const url = new URL(trimmed, context.baseUrl);
      if (url.protocol !== "http:" && url.protocol !== "https:") {
        return null;
      }
      return url.toString();
    } catch {
      return null;
    }
  }

  decodeProxyUrl(value, proxyBase) {
    if (!proxyBase) return null;
    const prefixes = [`${proxyBase}/p/`, `${proxyBase}/r/`];
    for (const prefix of prefixes) {
      if (!value.startsWith(prefix)) continue;
      let token = value.slice(prefix.length);
      const queryIndex = token.indexOf("?");
      if (queryIndex >= 0) token = token.slice(0, queryIndex);
      const hashIndex = token.indexOf("#");
      if (hashIndex >= 0) token = token.slice(0, hashIndex);
      const decoded = decodeBase64Url(token);
      if (decoded) return decoded;
    }
    return null;
  }

  buildProxyUrl(type, targetUrl, context) {
    const encoded = encodeBase64Url(targetUrl);
    if (!encoded) return null;
    const params = new URLSearchParams();
    if (context.sid) {
      params.set("sid", context.sid);
    }
    if (!context.allowCache) {
      params.set("cache", "0");
    }
    const query = params.toString();
    const base = `${context.proxyBase}/${
      type === "page" ? "p" : "r"
    }/${encoded}`;
    return query ? `${base}?${query}` : base;
  }

  injectScript($, context) {
    const script = this.buildScript(context);
    const body = $("body");
    if (body.length > 0) {
      body.append(script);
      return;
    }
    $.root().append(script);
  }

  buildScript(context) {
    const baseValue = JSON.stringify(context.baseUrl);
    const prefixValue = JSON.stringify(`${context.proxyBase}/p/`);
    const proxyBaseValue = JSON.stringify(context.proxyBase || "");
    const sidValue = JSON.stringify(context.sid || "");
    const allowCacheValue = context.allowCache !== false ? "true" : "false";
    return `<script>(function(){var BASE=${baseValue};var PAGE_PREFIX=${prefixValue};var PROXY_BASE=${proxyBaseValue};var SID=${sidValue};var ALLOW_CACHE=${allowCacheValue};var encodeToken=function(value){try{var raw=String(value||"");if(!raw){return"";}if(typeof TextEncoder!=="undefined"){var bytes=new TextEncoder().encode(raw);var binary="";bytes.forEach(function(byte){binary+=String.fromCharCode(byte);});return btoa(binary).replace(/\\+/g,"-").replace(/\\//g,"_").replace(/=+$/g,"");}return btoa(raw).replace(/\\+/g,"-").replace(/\\//g,"_").replace(/=+$/g,"");}catch(e){return"";}};var decodeToken=function(token){try{var clean=String(token||"").replace(/-/g,"+").replace(/_/g,"/");if(!clean){return null;}var pad=clean.length%4;if(pad){clean=clean+"=".repeat(4-pad);}var raw=atob(clean);try{return decodeURIComponent(Array.prototype.map.call(raw,function(char){return "%"+("00"+char.charCodeAt(0).toString(16)).slice(-2);}).join(""));}catch(e){return raw;}}catch(e){return null;}};var buildProxyUrl=function(type,url){if(!PROXY_BASE){return null;}var encoded=encodeToken(url);if(!encoded){return null;}var query=[];if(SID){query.push("sid="+encodeURIComponent(SID));}if(!ALLOW_CACHE){query.push("cache=0");}var suffix=query.length?"?"+query.join("&"):"";return PROXY_BASE+"/"+(type==="page"?"p":"r")+"/"+encoded+suffix;};var decodeProxy=function(value){if(!value||!value.startsWith(PAGE_PREFIX)){return null;}var token=value.slice(PAGE_PREFIX.length);var q=token.indexOf("?");if(q>=0){token=token.slice(0,q);}var h=token.indexOf("#");if(h>=0){token=token.slice(0,h);}return decodeToken(token);};var normalize=function(value){if(!value){return null;}if(value.startsWith("#")){return null;}var decoded=decodeProxy(value);if(decoded){return decoded;}try{return new URL(value,BASE).toString();}catch(e){return null;}};var PROXY_ORIGIN=function(){try{return new URL(PROXY_BASE).origin;}catch(e){return"";}}();var PROXY_PATHNAME=function(){try{return new URL(PROXY_BASE).pathname.replace(/\\/$/,"");}catch(e){return"";}}();var stripProxyPath=function(path){if(!PROXY_PATHNAME){return path;}return path.indexOf(PROXY_PATHNAME)===0?path.slice(PROXY_PATHNAME.length)||"/":path;};var shouldProxy=function(url){if(!url||!PROXY_BASE){return null;}var resolved=null;try{var parsed=new URL(url,BASE);var isProxyOrigin=PROXY_ORIGIN&&parsed.origin===PROXY_ORIGIN;if(isProxyOrigin){var pathOnly=stripProxyPath(parsed.pathname);if(pathOnly.indexOf("/p/")===0||pathOnly.indexOf("/r/")===0){return null;}resolved=new URL(pathOnly+parsed.search+parsed.hash,BASE).toString();}else{resolved=normalize(url);}}catch(e){resolved=normalize(url);}if(!resolved){return null;}if(!(resolved.startsWith("http://")||resolved.startsWith("https://"))){return null;}if(PROXY_BASE&&resolved.indexOf(PROXY_BASE)===0){return null;}return buildProxyUrl("resource",resolved);};var send=function(payload){try{window.parent&&window.parent.postMessage(payload,"*");}catch(e){}};var sendNavigate=function(url,options){if(!url){return;}var payload={type:"ps_phone_proxy_navigate",url:url};if(options&&options.method){payload.method=options.method;}if(options&&options.body){payload.body=options.body;}if(options&&options.contentType){payload.contentType=options.contentType;}send(payload);};var sendTitle=function(){var title=document.title||"";if(!title){return;}send({type:"ps_phone_proxy_title",title:title,url:BASE});};document.addEventListener("click",function(event){var target=event.target;var anchor=target&&target.closest?target.closest("a[href]"):null;if(!anchor){return;}var href=anchor.getAttribute("href");if(!href){return;}var url=normalize(href);if(!url){return;}if(!(url.startsWith("http://")||url.startsWith("https://"))){return;}event.preventDefault();sendNavigate(url);},true);document.addEventListener("submit",function(event){var form=event.target;try{if(!(form instanceof HTMLFormElement)){return;}}catch(e){return;}var method=(form.getAttribute("method")||"get").toLowerCase();var action=form.getAttribute("action")||BASE;var url=normalize(action)||BASE;if(method==="get"){var params="";try{params=new URLSearchParams(new FormData(form)).toString();}catch(e){params="";}var next=params?url+(url.indexOf("?")>-1?"&":"?")+params:url;event.preventDefault();sendNavigate(next,{method:"GET"});return;}if(method==="post"){var enctype=(form.getAttribute("enctype")||"application/x-www-form-urlencoded").toLowerCase();if(enctype.indexOf("multipart/form-data")>=0){return;}var formData;try{formData=new FormData(form);}catch(e){return;}var hasFile=false;formData.forEach(function(value){try{if(value instanceof File||value instanceof Blob){hasFile=true;}}catch(e){}});if(hasFile){return;}var params=new URLSearchParams();formData.forEach(function(value,key){params.append(key,String(value));});var body=params.toString();event.preventDefault();sendNavigate(url,{method:"POST",body:body,contentType:"application/x-www-form-urlencoded; charset=UTF-8"});}},true);if(typeof fetch==="function"){var originalFetch=fetch;window.fetch=function(input,init){try{var url=typeof input==="string"?input:input&&input.url;if(url){var proxied=shouldProxy(url);if(proxied){if(typeof Request!=="undefined"&&input instanceof Request){var clone=input.clone();var nextReq=new Request(proxied,{method:clone.method,headers:clone.headers,body:clone.body,mode:clone.mode,credentials:clone.credentials,cache:clone.cache,redirect:clone.redirect,referrer:clone.referrer,referrerPolicy:clone.referrerPolicy,integrity:clone.integrity,keepalive:clone.keepalive,signal:clone.signal});return originalFetch(nextReq,init);}return originalFetch(proxied,init);}}}catch(e){}return originalFetch(input,init);};}if(typeof XMLHttpRequest!=="undefined"&&XMLHttpRequest.prototype&&XMLHttpRequest.prototype.open){var originalOpen=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(method,url,async,user,password){try{var proxied=shouldProxy(url);if(proxied){arguments[1]=proxied;}}catch(e){}return originalOpen.apply(this,arguments);};}if(document.readyState==="complete"||document.readyState==="interactive"){sendTitle();}else{document.addEventListener("DOMContentLoaded",sendTitle);}try{var titleNode=document.querySelector("title");if(titleNode&&window.MutationObserver){var observer=new MutationObserver(function(){sendTitle();});observer.observe(titleNode,{childList:true});}}catch(e){}})();</script>`;
  }
}

const collectSetCookies = (headers) => {
  const header = headers["set-cookie"];
  if (!header) return [];
  const list = Array.isArray(header) ? header : [header];
  return list.map((value) => String(value)).filter(Boolean);
};

const isAllowedHtmlContentType = (contentType) => {
  if (!contentType) return true;
  const type = String(contentType).split(";")[0].trim().toLowerCase();
  return (
    type === "text/html" ||
    type === "application/xhtml+xml" ||
    type === "text/plain"
  );
};

const decodeResponseStream = (response) => {
  const encoding = String(response.headers["content-encoding"] ?? "")
    .trim()
    .toLowerCase();
  if (encoding.includes("br") && zlib.createBrotliDecompress) {
    return response.pipe(zlib.createBrotliDecompress());
  }
  if (encoding.includes("gzip")) {
    return response.pipe(zlib.createGunzip());
  }
  if (encoding.includes("deflate")) {
    return response.pipe(zlib.createInflate());
  }
  return response;
};

const readRequestBody = async (req, maxBytes) =>
  new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject({ code: "payload_too_large", message: "Body too large" });
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", (error) => reject(error));
  });
const readRequestBuffer = async (req, maxBytes) =>
  new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject({ code: "payload_too_large", message: "Body too large" });
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      resolve(Buffer.concat(chunks));
    });
    req.on("error", (error) => reject(error));
  });
const readStreamBuffer = async (stream, maxBytes) =>
  new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    stream.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject({ code: "payload_too_large", message: "Body too large" });
        stream.destroy();
        return;
      }
      chunks.push(chunk);
    });
    stream.on("end", () => resolve(Buffer.concat(chunks)));
    stream.on("error", (error) => reject(error));
  });
class ProxyServer {
  constructor(config, cache, cookieJar, fetcher, rewriter) {
    this.config = config;
    this.cache = cache;
    this.cookieJar = cookieJar;
    this.fetcher = fetcher;
    this.rewriter = rewriter;
  }

  start() {
    const server = http.createServer((req, res) =>
      this.handleRequest(req, res)
    );
    server.listen(this.config.port, () => {
      logInfo(`Proxy listening on :${this.config.port}`);
    });
  }

  async handleRequest(req, res) {
    try {
      const parsed = new URL(req.url ?? "/", "http://localhost");
      const basePath = this.config.basePath;
      const path = parsed.pathname || "/";
      const routePath = basePath
        ? path.startsWith(basePath)
          ? path.slice(basePath.length) || "/"
          : null
        : path;

      if (!routePath) {
        this.sendError(res, 404, "Not found");
        return;
      }

      if (routePath === "/" || routePath === "/health") {
        res.statusCode = 200;
        res.setHeader("Content-Type", "text/plain; charset=utf-8");
        res.end("ok");
        return;
      }

      if (routePath.startsWith("/p/")) {
        const encoded = routePath.slice(3);
        await this.handleProxyPage(req, res, encoded, parsed.searchParams);
        return;
      }

      if (routePath.startsWith("/r/")) {
        const encoded = routePath.slice(3);
        await this.handleProxyResource(req, res, encoded, parsed.searchParams);
        return;
      }

      this.sendError(res, 404, "Not found");
    } catch (error) {
      logError("Unhandled request error", error);
      this.sendError(res, 500, "Proxy error");
    }
  }

  async handleProxyPage(req, res, encoded, searchParams) {
    const method = String(req.method ?? "GET").toUpperCase();
    if (method !== "GET" && method !== "POST" && method !== "HEAD") {
      this.sendError(res, 405, "Method not allowed");
      return;
    }

    const targetUrl = decodeBase64Url(encoded);
    if (!targetUrl) {
      logWarn("Invalid proxy url token", encoded);
      this.sendError(res, 400, "Invalid url");
      return;
    }

    let parsedTarget;
    try {
      parsedTarget = new URL(targetUrl);
    } catch {
      this.sendError(res, 400, "Invalid url");
      return;
    }

    if (
      parsedTarget.protocol !== "http:" &&
      parsedTarget.protocol !== "https:"
    ) {
      this.sendError(res, 400, "Invalid url");
      return;
    }

    if (isBlockedHost(parsedTarget.hostname)) {
      logWarn("Blocked host", parsedTarget.hostname);
      this.sendError(res, 400, "Blocked host");
      return;
    }

    const sid = String(searchParams.get("sid") ?? "").trim() || null;
    const allowCache = searchParams.get("cache") !== "0";
    const allowStorage = allowCache && Boolean(sid);
    const allowResponseCache = allowStorage && method === "GET";

    if (method === "POST") {
      const contentType = String(
        req.headers["content-type"] ?? ""
      ).toLowerCase();
      if (
        contentType &&
        !contentType.startsWith("application/x-www-form-urlencoded") &&
        !contentType.startsWith("text/plain")
      ) {
        this.sendError(res, 400, "Unsupported content type");
        return;
      }
    }

    const cacheKey = allowResponseCache ? `${sid}:${hashUrl(targetUrl)}` : null;

    if (cacheKey) {
      const cached = await this.cache.get(cacheKey);
      if (cached?.content) {
        res.statusCode = 200;
        res.setHeader("Content-Type", "text/html; charset=utf-8");
        res.end(cached.content);
        return;
      }
    }

    let body = "";
    let contentType = undefined;
    if (method === "POST") {
      try {
        body = String(await readRequestBody(req, this.config.maxBodyBytes));
      } catch (error) {
        logWarn("Proxy body read failed", error);
        this.sendError(res, 413, "Body too large");
        return;
      }
      contentType = String(req.headers["content-type"] ?? "").trim();
    }

    const cookieEntries = allowStorage ? await this.cookieJar.getJar(sid) : [];
    const cookieHeader = allowStorage
      ? this.cookieJar.buildCookieHeader(parsedTarget, cookieEntries)
      : null;

    try {
      const result = await this.fetcher.fetchHtml(targetUrl, {
        method,
        body: method === "POST" ? body : undefined,
        contentType: method === "POST" ? contentType : undefined,
        headers: cookieHeader ? { Cookie: cookieHeader } : undefined,
      });

      if (allowStorage && result.setCookies?.length) {
        const nextJar = this.cookieJar.mergeJar(
          cookieEntries,
          result.setCookies,
          new URL(result.finalUrl)
        );
        await this.cookieJar.setJar(sid, nextJar);
      }

      const proxyBase = this.getPublicBaseUrl(req);
      const rewritten = this.rewriter.rewrite(result.html, {
        baseUrl: result.finalUrl,
        proxyBase,
        sid: allowStorage ? sid : null,
        allowCache,
      });

      const payload = {
        title: rewritten.title,
        content: rewritten.content,
      };

      if (cacheKey) {
        await this.cache.set(cacheKey, payload);
      }

      res.statusCode = 200;
      res.setHeader("Content-Type", "text/html; charset=utf-8");
      res.end(payload.content);
    } catch (error) {
      logWarn("Proxy page failed", error);
      const message =
        typeof error?.message === "string" ? error.message : "Proxy error";
      this.sendError(res, 502, message);
    }
  }

  async handleProxyResource(req, res, encoded, searchParams) {
    const method = String(req.method ?? "GET").toUpperCase();
    const allowedMethods = new Set([
      "GET",
      "HEAD",
      "POST",
      "PUT",
      "PATCH",
      "DELETE",
      "OPTIONS",
    ]);
    if (!allowedMethods.has(method)) {
      this.sendError(res, 405, "Method not allowed");
      return;
    }

    const targetUrl = decodeBase64Url(encoded);
    if (!targetUrl) {
      logWarn("Invalid proxy url token", encoded);
      this.sendError(res, 400, "Invalid url");
      return;
    }

    let parsedTarget;
    try {
      parsedTarget = new URL(targetUrl);
    } catch {
      this.sendError(res, 400, "Invalid url");
      return;
    }

    if (
      parsedTarget.protocol !== "http:" &&
      parsedTarget.protocol !== "https:"
    ) {
      this.sendError(res, 400, "Invalid url");
      return;
    }

    if (isBlockedHost(parsedTarget.hostname)) {
      logWarn("Blocked host", parsedTarget.hostname);
      this.sendError(res, 400, "Blocked host");
      return;
    }

    const sid = String(searchParams.get("sid") ?? "").trim() || null;
    const allowCache = searchParams.get("cache") !== "0";
    const allowStorage = allowCache && Boolean(sid);

    const hasBody = method !== "GET" && method !== "HEAD";
    let bodyBuffer = null;
    let contentType = undefined;
    if (hasBody) {
      try {
        bodyBuffer = await readRequestBuffer(req, this.config.maxBodyBytes);
      } catch (error) {
        logWarn("Proxy resource body read failed", error);
        this.sendError(res, 413, "Body too large");
        return;
      }
      contentType = String(req.headers["content-type"] ?? "").trim();
    }

    const cookieEntries = allowStorage ? await this.cookieJar.getJar(sid) : [];
    const cookieHeader = allowStorage
      ? this.cookieJar.buildCookieHeader(parsedTarget, cookieEntries)
      : null;

    const rangeHeader = req.headers["range"];
    const allowRange = !hasBody && Boolean(rangeHeader);

    try {
      const result = await this.fetcher.fetchStream(targetUrl, {
        method,
        headers: {
          ...(cookieHeader ? { Cookie: cookieHeader } : {}),
          ...(rangeHeader ? { Range: rangeHeader } : {}),
          ...(req.headers["if-range"]
            ? { "If-Range": req.headers["if-range"] }
            : {}),
          ...(req.headers["if-modified-since"]
            ? { "If-Modified-Since": req.headers["if-modified-since"] }
            : {}),
          ...(req.headers["if-none-match"]
            ? { "If-None-Match": req.headers["if-none-match"] }
            : {}),
        },
        accept: req.headers["accept"],
        contentType,
        body: hasBody ? bodyBuffer : undefined,
        allowRange,
      });

      if (allowStorage && result.setCookies?.length) {
        const nextJar = this.cookieJar.mergeJar(
          cookieEntries,
          result.setCookies,
          new URL(result.finalUrl)
        );
        await this.cookieJar.setJar(sid, nextJar);
      }

      const headers = filterResourceHeaders(result.response.headers);
      const contentType = String(
        result.response.headers["content-type"] ?? ""
      ).toLowerCase();
      const isCss = contentType.includes("text/css");

      if (isCss) {
        try {
          const buffer = await readStreamBuffer(
            result.response,
            this.config.maxResourceBytes
          );
          const rewritten = this.rewriter.rewriteCss(buffer.toString("utf8"), {
            baseUrl: result.finalUrl,
            proxyBase: this.getPublicBaseUrl(req),
            sid: allowStorage ? sid : null,
            allowCache,
          });
          delete headers["content-encoding"];
          headers["content-length"] = Buffer.byteLength(
            rewritten,
            "utf8"
          ).toString();
          res.writeHead(result.response.statusCode ?? 200, headers);
          res.end(rewritten, "utf8");
        } catch (error) {
          logWarn("Proxy CSS rewrite failed", error);
          this.sendError(res, 502, "Proxy error");
        }
        return;
      }

      res.writeHead(result.response.statusCode ?? 200, headers);
      await pipelineAsync(result.response, res);
    } catch (error) {
      logWarn("Proxy resource failed", error);
      const message =
        typeof error?.message === "string" ? error.message : "Proxy error";
      this.sendError(res, 502, message);
    }
  }

  getPublicBaseUrl(req) {
    if (this.config.publicUrl) {
      return this.config.basePath
        ? `${this.config.publicUrl}${this.config.basePath}`
        : this.config.publicUrl;
    }
    const host = String(
      req.headers["x-forwarded-host"] ?? req.headers.host ?? ""
    ).split(",")[0];
    const proto = String(req.headers["x-forwarded-proto"] ?? "http").split(
      ","
    )[0];
    if (!host) return "";
    const base = `${proto}://${host}`;
    return this.config.basePath ? `${base}${this.config.basePath}` : base;
  }

  sendError(res, status, message) {
    if (res.headersSent) {
      logWarn("sendError skipped; headers already sent", { status, message });
      if (!res.writableEnded) {
        res.end();
      }
      return;
    }
    try {
      res.statusCode = status;
      res.setHeader("Content-Type", "text/plain; charset=utf-8");
      res.end(String(message ?? "Proxy error"));
    } catch (error) {
      logError("sendError failed", error);
      try {
        res.end();
      } catch {
        // ignore
      }
    }
  }
}

const filterResourceHeaders = (headers) => {
  const allowed = [
    "content-type",
    "content-length",
    "content-range",
    "accept-ranges",
    "cache-control",
    "expires",
    "last-modified",
    "etag",
    "content-encoding",
    "content-disposition",
  ];
  const filtered = {};
  for (const name of allowed) {
    const value = headers[name];
    if (value === undefined) continue;
    filtered[name] = value;
  }
  return filtered;
};

const main = async () => {
  const config = new ProxyConfig();
  let redisClient = null;
  if (config.redisUrl) {
    redisClient = createClient({ url: config.redisUrl });
    redisClient.on("error", (error) => {
      logWarn("Redis error", error);
    });
    await redisClient.connect();
    logInfo("Redis connected");
  }

  const htmlStore = redisClient
    ? new RedisStore(redisClient, "proxy:html:")
    : new MemoryStore({ maxEntries: config.memoryCacheMax });
  const cookieStore = redisClient
    ? new RedisStore(redisClient, "proxy:cookie:")
    : new MemoryStore({ maxEntries: config.memoryCookieMax });

  const cache = new HtmlCache(htmlStore, config.htmlCacheTtlSeconds);
  const cookieJar = new CookieJar(cookieStore, {
    ttlSeconds: config.cookieTtlSeconds,
    maxEntries: config.cookieMax,
  });
  const fetcher = new ProxyFetcher(config, cookieJar);
  const rewriter = new HtmlRewriter(config);

  const server = new ProxyServer(config, cache, cookieJar, fetcher, rewriter);
  server.start();
};

main().catch((error) => {
  logError("Proxy startup failed", error);
  process.exitCode = 1;
});
