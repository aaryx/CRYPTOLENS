interface ChromePopupApi {
  runtime?: {
    getURL?(path: string): string;
    sendMessage?(msg: unknown, cb?: (resp: unknown) => void): void;
  };
  tabs?: {
    create?(props: { url: string }): Promise<unknown>;
    query?(q: { active: boolean; currentWindow: boolean }): Promise<Array<{ id?: number; url?: string }>>;
    captureVisibleTab?(
      windowId: number | undefined,
      opts: { format: "png" }
    ): Promise<string>;
  };
  storage?: {
    session?: {
      set?(items: Record<string, unknown>): Promise<void>;
    };
  };
}

const g = globalThis as unknown as { chrome?: ChromePopupApi };

function byEl<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing popup element #${id}`);
  return el as T;
}

const openWorkspaceBtn = byEl<HTMLButtonElement>("openWorkspaceBtn");
const captureTabBtn = byEl<HTMLButtonElement>("captureTabBtn");
const popupStatus = byEl<HTMLElement>("popupStatus");

openWorkspaceBtn.addEventListener("click", async () => {
  const ext = g.chrome;
  const target = ext?.runtime?.getURL?.("workspace.html") ?? "./workspace.html";
  if (ext?.tabs?.create) {
    await ext.tabs.create({ url: target });
    window.close();
  } else {
    window.open(target, "_blank", "noopener,noreferrer");
  }
});

captureTabBtn.addEventListener("click", async () => {
  const ext = g.chrome;
  if (!ext?.tabs?.captureVisibleTab || !ext.storage?.session?.set || !ext.tabs?.create) {
    popupStatus.textContent =
      "Active-tab screenshot capture unavailable outside unpacked Chromium MV3 action context.";
    return;
  }
  try {
    const activeTabs = await ext.tabs.query?.({ active: true, currentWindow: true });
    const tabUrl = activeTabs?.[0]?.url ?? "active-tab";
    const dataUrl = await ext.tabs.captureVisibleTab(undefined, { format: "png" });
    await ext.storage.session.set({
      cryptolens_last_handoff: {
        kind: "active_tab_screenshot_capture",
        dataUrl,
        pageUrl: tabUrl,
        createdAtIso: new Date().toISOString(),
        isScreenshotOnly: true,
      },
    });
    const url = ext.runtime?.getURL?.("workspace.html?screenshot=1") ?? "workspace.html?screenshot=1";
    await ext.tabs.create({ url });
    window.close();
  } catch (err) {
    popupStatus.textContent = `Permission/capture declined (${err instanceof Error ? err.message : String(err)}). Open workspace to verify a local file offline.`;
  }
});
