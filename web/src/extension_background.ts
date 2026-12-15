/// MV3 Service Worker (event-driven; never assumes persistent in-memory state).

interface ChromeApiLike {
  runtime?: {
    onInstalled?: { addListener(cb: () => void): void };
    onMessage?: {
      addListener(
        cb: (
          msg: unknown,
          sender: { id?: string; url?: string; tab?: { id?: number } },
          sendResponse: (resp: unknown) => void
        ) => boolean | void
      ): void;
    };
    id?: string;
    getURL?(path: string): string;
  };
  contextMenus?: {
    removeAll?(cb?: () => void): void;
    create?(props: Record<string, unknown>, cb?: () => void): void;
    onClicked?: {
      addListener(
        cb: (
          info: { menuItemId?: string | number; srcUrl?: string; pageUrl?: string },
          tab?: { id?: number }
        ) => void
      ): void;
    };
  };
  storage?: {
    session?: {
      set?(items: Record<string, unknown>): Promise<void>;
    };
  };
  tabs?: {
    create?(props: { url: string }): Promise<unknown>;
  };
}

export interface HandoffRecord {
  kind: "webpage_image_handoff";
  srcUrl: string;
  pageUrl: string;
  tabId: number | null;
  createdAtIso: string;
  sourceVerifiedOffline: false;
  authorizedNetworkFetch: false;
}

const MAX_HTTP_INSPECT_URL_LEN = 4096;
const MAX_RASTER_DATA_URL_LEN = 262_144;
const SAFE_DATA_IMAGE_PREFIXES = [
  "data:image/png;base64,",
  "data:image/jpeg;base64,",
  "data:image/jpg;base64,",
  "data:image/webp;base64,",
];

export function isAllowedInspectionUrl(raw: string): boolean {
  if (!raw || raw.trim() !== raw || /[\u0000-\u001f\u007f]/.test(raw)) {
    return false;
  }
  try {
    const u = new URL(raw);
    if (u.protocol === "https:" || u.protocol === "http:") {
      return raw.length <= MAX_HTTP_INSPECT_URL_LEN;
    }
    if (u.protocol === "data:") {
      const lower = raw.toLowerCase();
      return (
        raw.length <= MAX_RASTER_DATA_URL_LEN &&
        SAFE_DATA_IMAGE_PREFIXES.some((p) => lower.startsWith(p))
      );
    }
    return false;
  } catch {
    return false;
  }
}

export function sanitizeHandoffMessage(
  srcUrl: string | undefined,
  pageUrl: string | undefined,
  tabId: number | undefined
): HandoffRecord | null {
  if (!srcUrl || !isAllowedInspectionUrl(srcUrl)) {
    return null;
  }
  const safePage = pageUrl && isAllowedInspectionUrl(pageUrl) ? pageUrl : "unknown-page";
  const safeTabId =
    typeof tabId === "number" && Number.isSafeInteger(tabId) && tabId >= 0 ? tabId : null;
  return {
    kind: "webpage_image_handoff",
    srcUrl,
    pageUrl: safePage,
    tabId: safeTabId,
    createdAtIso: new Date().toISOString(),
    sourceVerifiedOffline: false,
    authorizedNetworkFetch: false,
  };
}

const g = globalThis as unknown as { chrome?: ChromeApiLike };
const extApi = g.chrome;

if (extApi?.runtime?.onInstalled && extApi?.contextMenus?.create) {
  extApi.runtime.onInstalled.addListener(() => {
    const createMenu = () => {
      extApi.contextMenus?.create?.({
        id: "cryptolens-inspect-image",
        title: "Inspect Selected Image in CRYPTOLENS PRISM (Offline Workspace)",
        contexts: ["image"],
      });
    };
    if (extApi.contextMenus?.removeAll) {
      extApi.contextMenus.removeAll(createMenu);
    } else {
      createMenu();
    }
  });
}

if (extApi?.contextMenus?.onClicked) {
  extApi.contextMenus.onClicked.addListener((info, tab) => {
    if (info.menuItemId !== "cryptolens-inspect-image") return;
    const rec = sanitizeHandoffMessage(info.srcUrl, info.pageUrl, tab?.id);
    if (!rec) return;
    const url = extApi.runtime?.getURL?.("workspace.html?handoff=1") ?? "workspace.html?handoff=1";
    void extApi.storage?.session?.set?.({ cryptolens_last_handoff: rec }).then(() => {
      void extApi.tabs?.create?.({ url });
    });
  });
}

if (extApi?.runtime?.onMessage) {
  extApi.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    // Strictly reject messages not originating from this exact extension ID (`M10-T13`, `M10-T31`)
    if (!sender || sender.id !== extApi.runtime?.id) {
      sendResponse({ accepted: false, error: "UNAUTHORIZED_SENDER" });
      return false;
    }
    if (!msg || typeof msg !== "object" || !("type" in msg)) {
      sendResponse({ accepted: false, error: "MALFORMED_MESSAGE" });
      return false;
    }
    const req = msg as { type?: unknown };
    if (req.type === "ping_status") {
      sendResponse({ accepted: true, offlineDefault: true, productVersion: "0.3.0-preview" });
      return false;
    }
    sendResponse({ accepted: false, error: "UNSUPPORTED_ACTION" });
    return false;
  });
}
