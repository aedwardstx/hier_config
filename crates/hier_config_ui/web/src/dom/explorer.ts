import { rawJsonToggle, renderDormantStructuresHtml } from "./neutral_helpers";
import { renderNeutralDomainHtml } from "./neutral_render";
import {
  $,
  $$,
  asArray,
  asRecordOrNull,
  asStringArray,
  DOMAIN_DEFS,
  domainCount,
  escapeHtml,
  formatDomainRaw,
  getRec,
  type JsonObj,
  objKeys,
  postJson,
  type StudioRuntime,
  str,
  type UsageIndex,
} from "./types";

export const mountNeutralModelExplorer = (
  runtime: StudioRuntime,
  containerEl: HTMLElement | null,
  deviceModel: JsonObj | null,
  initialDomain?: string,
): void => {
  if (!(containerEl && deviceModel)) return;
  const neutral = getRec(deviceModel, "neutral");
  const devName = str(deviceModel.device);
  const usage = asRecordOrNull(deviceModel.structure_usage) as UsageIndex | null;
  const residualLines = asStringArray(deviceModel.residual_lines);
  const verdict = str(deviceModel.epistemic_verdict);
  let activeDom = initialDomain || "interfaces";
  if (domainCount(neutral, activeDom) === 0) {
    activeDom = DOMAIN_DEFS.find(([slug]) => domainCount(neutral, slug) > 0)?.[0] || activeDom;
  }
  const renderInto = (dom: string): void => {
    activeDom = dom;
    const isRib = activeDom === "rib_fib";
    const isInferred = activeDom === "inferred_state";
    const isLive = isRib || isInferred;
    containerEl.innerHTML =
      `<div class="nm-tabs" style="margin-bottom:12px;">` +
      DOMAIN_DEFS.map(([slug, label]) => {
        const cnt = domainCount(neutral, slug);
        return `<button type="button" class="nm-tab${slug === activeDom ? " active" : ""}" data-nm-modal-tab="${slug}">${escapeHtml(label)} <span class="${cnt > 0 ? "pill pill-accent mono" : "pill mono"}" style="padding:1px 6px;font-size:10px;">${cnt}</span></button>`;
      }).join("") +
      `<button type="button" class="nm-tab${isRib ? " active" : ""}" data-nm-modal-tab="rib_fib">RIB / FIB <span class="pill pill-ok mono" style="padding:1px 6px;font-size:10px;">Live</span></button>` +
      `<button type="button" class="nm-tab${isInferred ? " active" : ""}" data-nm-modal-tab="inferred_state">Inferred State <span class="pill pill-accent mono" style="padding:1px 6px;font-size:10px;">Live</span></button>` +
      `</div>` +
      `<div data-nm-modal-body>${isLive ? "" : renderNeutralDomainHtml(neutral, activeDom, devName, usage)}</div>` +
      (isLive ? "" : renderDormantStructuresHtml(neutral, devName)) +
      (isLive
        ? ""
        : rawJsonToggle(activeDom, formatDomainRaw(neutral, activeDom, devName), 280, 12)) +
      (residualLines.length
        ? `<details style="margin-top:10px;"><summary class="muted" style="cursor:pointer;font-size:12px;font-weight:600;">ResidualConfig (${residualLines.length} unmodeled lines)</summary><pre style="max-height:200px;margin-top:6px;">${escapeHtml(residualLines.join("\n"))}</pre></details>`
        : "");
    if (isLive) {
      const bodyEl = containerEl.querySelector("[data-nm-modal-body]");
      if (bodyEl instanceof HTMLElement) {
        const mountOpts = {
          container: bodyEl,
          snapshot: str(runtime.meta.snapshot),
          device: devName,
          vrfs: objKeys(neutral.vrfs),
          ...(verdict ? { epistemicVerdict: verdict } : {}),
          residualCount: residualLines.length,
          snapApi: runtime.snapApi,
          postJson,
        };
        if (isRib) {
          window.__hcStudio?.ribFib?.mountRibFibView(mountOpts);
        } else {
          window.__hcStudio?.inferredState?.mountInferredStateView(mountOpts);
        }
      }
    }
    $$("[data-nm-modal-tab]", containerEl).forEach((btn) => {
      btn.addEventListener("click", () => {
        renderInto(btn.getAttribute("data-nm-modal-tab") || "interfaces");
      });
    });
  };
  renderInto(activeDom);
};

export function initProvenanceExplorer(runtime: StudioRuntime): void {
  // Wire 3-Pane Provenance Explorer instant domain tab switching
  const explorerHost = $("explorer-neutral-host");
  if (explorerHost && runtime.initialDeviceModel) {
    const rawPre = $("explorer-raw-json-pre");
    const rawSummary = $("explorer-raw-json-summary");
    const hiddenDomInput = $("explorer-domain-input");
    const initDevName = str(runtime.initialDeviceModel.device);
    const initUsage = asRecordOrNull(
      runtime.initialDeviceModel.structure_usage,
    ) as UsageIndex | null;
    const initResidualCount = asArray(runtime.initialDeviceModel.residual_lines).length;
    const initVerdict = str(runtime.initialDeviceModel.epistemic_verdict);
    const activateExplorerDomain = (slug: string, pushUrl: boolean): void => {
      const neutral = getRec(runtime.initialDeviceModel, "neutral");
      explorerHost.setAttribute("data-active-domain", slug);
      if (slug === "rib_fib" || slug === "inferred_state") {
        const mountOpts = {
          container: explorerHost,
          snapshot: str(runtime.meta.snapshot),
          device: initDevName,
          vrfs: objKeys(neutral.vrfs),
          ...(initVerdict ? { epistemicVerdict: initVerdict } : {}),
          residualCount: initResidualCount,
          snapApi: runtime.snapApi,
          postJson,
        };
        if (slug === "rib_fib") {
          window.__hcStudio?.ribFib?.mountRibFibView(mountOpts);
        } else {
          window.__hcStudio?.inferredState?.mountInferredStateView(mountOpts);
        }
      } else {
        explorerHost.innerHTML = renderNeutralDomainHtml(neutral, slug, initDevName, initUsage);
      }
      if (rawSummary) rawSummary.textContent = `Raw JSON: ${slug}`;
      if (rawPre) rawPre.textContent = formatDomainRaw(neutral, slug, initDevName);
      if (hiddenDomInput instanceof HTMLInputElement) hiddenDomInput.value = slug;
      $$("#explorer-domain-tabs [data-domain-tab]").forEach((tabEl) => {
        const isAct = tabEl.getAttribute("data-domain-tab") === slug;
        tabEl.classList.toggle("active", isAct);
        tabEl.setAttribute("aria-selected", String(isAct));
      });
      if (pushUrl && window.history?.replaceState) {
        const url = new URL(window.location.href);
        url.searchParams.set("domain", slug);
        window.history.replaceState({}, "", url.toString());
      }
    };
    activateExplorerDomain(
      explorerHost.getAttribute("data-active-domain") || str(runtime.meta.domain) || "interfaces",
      false,
    );
    $$("#explorer-domain-tabs [data-domain-tab]").forEach((tabEl) => {
      tabEl.addEventListener("click", (ev) => {
        ev.preventDefault();
        const slug = tabEl.getAttribute("data-domain-tab");
        if (slug) activateExplorerDomain(slug, true);
      });
    });
  }
}
