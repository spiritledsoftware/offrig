export type InstallMethod = "curl" | "homebrew" | "cargo" | "agent";
export type InstallLocation = "hero" | "agent_section" | "footer";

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

const DEFAULT_POSTHOG_HOST = "https://us.i.posthog.com";
const PROD_HOSTNAME = "offrig.dev";

let activePostHog: PostHogClientLike | null = null;
let initialized = false;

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
    return;
  }

  initialized = true;

  if (posthogKey) {
    try {
      const mod = await import("posthog-js/dist/module.no-external");
      const posthog = mod.default;
      posthog.init(posthogKey, {
        api_host: posthogHost,
        persistence: "memory",
        disable_external_dependency_loading: true,
        person_profiles: "never",
        autocapture: false,
        capture_pageview: false,
        capture_pageleave: false,
        disable_session_recording: true,
        disable_surveys: true,
        respect_dnt: true,
      });
      activePostHog = posthog;
      posthog.capture("$pageview", {
        $current_url: `${window.location.origin}${window.location.pathname}`,
        $geoip_disable: true,
      });
    } catch {
      // Fail silently if blocked by content blockers or network errors.
    }
  }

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
  if (!activePostHog) {
    return;
  }
  try {
    activePostHog.capture("install_command_copied", {
      method,
      location,
      $current_url: `${window.location.origin}${window.location.pathname}`,
      $geoip_disable: true,
    });
  } catch {
    // Never interrupt copy UX.
  }
}
