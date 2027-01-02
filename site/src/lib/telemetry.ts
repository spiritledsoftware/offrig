import { PROD_HOSTNAME } from "./site.ts";

export type InstallMethod = "curl" | "homebrew" | "cargo" | "agent";
export type InstallLocation = "hero" | "footer";
export type GithubLocation = "nav" | "closing" | "footer";
export type TraceTab = "live" | "clean" | "conflict";

interface PrivacyNavigatorLike {
  globalPrivacyControl?: boolean;
  doNotTrack?: string | null;
  msDoNotTrack?: string | null;
}

interface PrivacyWindowLike {
  doNotTrack?: string | null;
}

interface TelemetryGateInput {
  isProd: boolean;
  hostname: string;
  hasKeyOrDsn: boolean;
  optedOut: boolean;
}

interface PostHogClientLike {
  capture: (event: string, properties?: Record<string, unknown>) => void;
}

interface QueuedEvent {
  event: string;
  properties: Record<string, unknown>;
}

const DEFAULT_POSTHOG_HOST = "https://offrig.dev/_o";
const DEFAULT_POSTHOG_UI_HOST = "https://us.posthog.com";
const MAX_QUEUED_EVENTS = 16;

export const ALLOWED_REF_RE = /^[a-z0-9-]{1,32}$/;
const ALLOWED_PROVIDER_RE = /^[a-z0-9-]{1,24}$/;

let activePostHog: PostHogClientLike | null = null;
let initialized = false;
let initSettled = false;
let activeRef: string | undefined;
const pendingEvents: QueuedEvent[] = [];

function isDntValueEnabled(val: unknown): boolean {
  return val === "1" || val === "yes";
}

/**
 * Returns `true` when the browser signals Global Privacy Control (W3C GPC)
 * or Do Not Track (DNT). Evaluated before any dynamic SDK import so opted-out
 * visitors make zero third-party network requests.
 */
export function isBrowserTelemetryOptedOut(
  nav: PrivacyNavigatorLike | undefined,
  win: PrivacyWindowLike | undefined,
): boolean {
  if (nav?.globalPrivacyControl === true) {
    return true;
  }
  if (
    isDntValueEnabled(nav?.doNotTrack) ||
    isDntValueEnabled(win?.doNotTrack) ||
    isDntValueEnabled(nav?.msDoNotTrack)
  ) {
    return true;
  }
  return false;
}

export function shouldInitSiteTelemetry(input: TelemetryGateInput): boolean {
  return (
    input.isProd &&
    input.hostname === PROD_HOSTNAME &&
    input.hasKeyOrDsn &&
    !input.optedOut
  );
}

export function sanitizeUrlPathOnly(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    const idx = rawUrl.search(/[?#]/);
    return idx === -1 ? rawUrl : rawUrl.slice(0, idx);
  }
}

/**
 * Extracts a short, lowercase campaign tag from `?ref=...` when it matches
 * `/^[a-z0-9-]{1,32}$/`. Any other query parameters or non-matching values are
 * discarded so arbitrary strings or PII are never recorded.
 */
export function extractAllowedRef(search: string): string | undefined {
  if (!search) {
    return undefined;
  }
  try {
    const raw = new URLSearchParams(search).get("ref");
    if (!raw) {
      return undefined;
    }
    const normalized = raw.trim().toLowerCase();
    return ALLOWED_REF_RE.test(normalized) ? normalized : undefined;
  } catch {
    return undefined;
  }
}

function refProperty(): Record<string, string> {
  return activeRef ? { ref: activeRef } : {};
}

function baseTelemetryProperties(): Record<string, unknown> {
  return {
    ...refProperty(),
    $current_url: `${window.location.origin}${window.location.pathname}`,
    $geoip_disable: true,
  };
}

function captureSiteEvent(
  event: string,
  properties: Record<string, unknown>,
): void {
  if (typeof window === "undefined") {
    return;
  }
  const payload: Record<string, unknown> = {
    ...properties,
    ...baseTelemetryProperties(),
  };
  if (activePostHog) {
    try {
      activePostHog.capture(event, payload);
    } catch {
      // Never interrupt interactive UX.
    }
    return;
  }
  if (!initSettled && pendingEvents.length < MAX_QUEUED_EVENTS) {
    pendingEvents.push({ event, properties: payload });
    if (!initialized) {
      void initSiteTelemetry();
    }
  }
}

export function scheduleSiteTelemetryInit(): void {
  if (typeof window === "undefined") {
    return;
  }
  const run = () => {
    void initSiteTelemetry();
  };
  if (typeof window.requestIdleCallback === "function") {
    window.requestIdleCallback(run, { timeout: 2500 });
  } else {
    window.setTimeout(run, 300);
  }
}

export async function initSiteTelemetry(): Promise<void> {
  if (initialized || typeof window === "undefined") {
    return;
  }

  const posthogKey = (import.meta.env.PUBLIC_POSTHOG_KEY ?? "").trim();
  const posthogHost =
    (import.meta.env.PUBLIC_POSTHOG_HOST ?? "").trim() || DEFAULT_POSTHOG_HOST;
  const sentryDsn = (import.meta.env.PUBLIC_SENTRY_DSN ?? "").trim();

  const optedOut = isBrowserTelemetryOptedOut(
    navigator as PrivacyNavigatorLike,
    window as PrivacyWindowLike,
  );
  if (
    !shouldInitSiteTelemetry({
      isProd: import.meta.env.PROD,
      hostname: window.location.hostname,
      hasKeyOrDsn: Boolean(posthogKey || sentryDsn),
      optedOut,
    })
  ) {
    initSettled = true;
    pendingEvents.length = 0;
    return;
  }

  initialized = true;
  activeRef = extractAllowedRef(window.location.search);

  if (posthogKey) {
    try {
      const mod = await import("posthog-js/dist/module.no-external");
      const posthog = mod.default;
      posthog.init(posthogKey, {
        api_host: posthogHost,
        ui_host: DEFAULT_POSTHOG_UI_HOST,
        persistence: "memory",
        disable_external_dependency_loading: true,
        advanced_disable_flags: true,
        person_profiles: "never",
        autocapture: false,
        capture_pageview: false,
        capture_pageleave: false,
        disable_session_recording: true,
        disable_surveys: true,
        respect_dnt: true,
      });
      activePostHog = posthog;
      posthog.capture("$pageview", baseTelemetryProperties());
      for (const queued of pendingEvents.splice(0, pendingEvents.length)) {
        posthog.capture(queued.event, {
          ...queued.properties,
          ...refProperty(),
        });
      }
    } catch {
      pendingEvents.length = 0;
      // Fail silently if blocked by content blockers or network errors.
    }
  } else {
    pendingEvents.length = 0;
  }

  initSettled = true;

  if (sentryDsn) {
    try {
      const Sentry = await import("@sentry/browser");
      Sentry.init({
        dsn: sentryDsn,
        environment: "production",
        dataCollection: {
          userInfo: false,
          cookies: false,
          httpHeaders: false,
          httpBodies: [],
          urlQueryParams: false,
        },
        tracesSampleRate: 0,
        replaysSessionSampleRate: 0,
        replaysOnErrorSampleRate: 0,
        beforeSend(event) {
          if (
            isBrowserTelemetryOptedOut(
              navigator as PrivacyNavigatorLike,
              window as PrivacyWindowLike,
            )
          ) {
            return null;
          }
          delete event.user;
          if (event.request?.url) {
            event.request.url = sanitizeUrlPathOnly(event.request.url);
          }
          if (event.request) {
            delete event.request.query_string;
            delete event.request.cookies;
            delete event.request.headers;
          }
          if (Array.isArray(event.breadcrumbs)) {
            for (const crumb of event.breadcrumbs) {
              if (crumb.data) {
                for (const key of ["url", "from", "to"]) {
                  if (typeof crumb.data[key] === "string") {
                    crumb.data[key] = sanitizeUrlPathOnly(crumb.data[key]);
                  }
                }
              }
            }
          }
          return event;
        },
      });
    } catch {
      // Fail silently if blocked by content blockers or network errors.
    }
  }
}

export function trackInstallCommandCopied(
  method: InstallMethod,
  location: InstallLocation,
): void {
  captureSiteEvent("install_command_copied", { method, location });
}

export function trackInstallTabSwitched(
  method: InstallMethod,
  location: InstallLocation,
): void {
  captureSiteEvent("install_tab_switched", { method, location });
}

export function trackQuickstartClicked(location: InstallLocation): void {
  captureSiteEvent("quickstart_clicked", { location });
}

export function trackGithubClicked(location: GithubLocation): void {
  captureSiteEvent("github_clicked", { location });
}

export function trackProviderGuideClicked(provider: string): void {
  const normalized = provider.trim().toLowerCase();
  if (!ALLOWED_PROVIDER_RE.test(normalized)) {
    return;
  }
  captureSiteEvent("provider_guide_clicked", { provider: normalized });
}

export function trackTraceTabSwitched(trace: TraceTab): void {
  captureSiteEvent("trace_tab_switched", { trace });
}
