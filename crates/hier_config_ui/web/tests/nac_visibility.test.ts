import { beforeEach, describe, expect, it } from "bun:test";
import { initStudioDom } from "../src/dom";

const SAMPLE_DEVICE_MODEL = {
  snapshot_id: "snap:nac",
  device: "access-sw-1",
  epistemic_verdict: "proven",
  neutral: {
    system: { hostname: "access-sw-1", device_role: "switch" },
    interfaces: {
      "GigabitEthernet1/0/1": {
        enabled: true,
        description: "Corp Access Port",
        l2: { mode: "access", access_vlan: 100 },
        protocols: {
          nac_policy: {
            dot1x_enabled: true,
            mab_enabled: true,
            port_control: "auto",
            host_mode: "multi-auth",
            auth_priority: ["dot1x", "mab"],
            auth_order: ["dot1x", "mab"],
            auth_vlan: 100,
            unauth_vlan: 999,
            critical_auth_action: "CORP_EMP",
            server_alive_action: "reinitialize",
            reauth_period_secs: 3600,
            cached_reauth_period_secs: 1800,
            periodic_reauth: true,
            reauth_server: false,
            server_timeout_secs: 30,
            tx_period_secs: 10,
            client_limit: 2,
          },
        },
      },
      "GigabitEthernet1/0/2": {
        enabled: true,
        description: "Uplink",
        l2: { mode: "trunk", native_vlan: 1 },
      },
    },
    services: {
      nac_global_enabled: true,
      nac_user_roles: {
        CORP_EMP: {
          name: "CORP_EMP",
          vlan_id: 100,
          policy: "ALLOW-CORP",
          reauth_period_secs: 3600,
          cached_reauth_period_secs: 1800,
        },
      },
    },
  },
  residual_lines: [],
  structure_usage: {},
};

function mountExplorerFixture(initialDomain: string): void {
  document.body.innerHTML = `
    <script id="studio-meta-data" type="application/json">${JSON.stringify({
      snapshot: "snap:nac",
      tab: "explorer",
      domain: initialDomain,
    })}</script>
    <script id="studio-device-model-data" type="application/json">${JSON.stringify(
      SAMPLE_DEVICE_MODEL,
    )}</script>
    <div id="explorer-domain-tabs">
      <button type="button" data-domain-tab="interfaces">Interfaces</button>
      <button type="button" data-domain-tab="security">Security</button>
      <button type="button" data-domain-tab="services">Services</button>
    </div>
    <div id="explorer-neutral-host" data-active-domain="${initialDomain}"></div>
    <div id="drill-modal">
      <div id="drill-title"></div>
      <div id="drill-sub"></div>
      <div id="drill-body"></div>
      <button id="drill-back" type="button"></button>
      <button id="drill-close" type="button"></button>
    </div>
  `;
  initStudioDom();
}

describe("NAC / 802.1X Studio UI Visibility & Navigation", () => {
  beforeEach(() => {
    document.body.innerHTML = "";
  });

  it("renders per-interface NAC badges in Interfaces table and full NAC Policy card in Interface drill-down", async () => {
    mountExplorerFixture("interfaces");
    const host = document.getElementById("explorer-neutral-host");
    expect(host).not.toBeNull();
    const html = host?.innerHTML ?? "";

    // Table shows NAC badges and clickable role/vlan chips without raw JSON leaks
    expect(html).toContain("GigabitEthernet1/0/1");
    expect(html).toContain(">802.1X</span>");
    expect(html).toContain(">MAB</span>");
    expect(html).toContain(">multi-auth</span>");
    expect(html).toContain("auth-vlan 100");
    expect(html).toContain("unauth-vlan 999");
    expect(html).toContain('data-drill-kind="nac_user_role"');
    expect(html).toContain("role: CORP_EMP");
    expect(html).not.toContain('{"dot1x_enabled"');

    // Clicking the interface row opens the Interface drill-down modal with NAC Policy card
    const ifaceRow = host?.querySelector(
      'tr[data-drill-kind="interface"][data-drill-name="GigabitEthernet1/0/1"]',
    );
    expect(ifaceRow).not.toBeNull();
    (ifaceRow as HTMLElement).click();
    await Promise.resolve();
    await Promise.resolve();

    const drillTitle = document.getElementById("drill-title")?.textContent ?? "";
    const drillSub = document.getElementById("drill-sub")?.innerHTML ?? "";
    const drillBody = document.getElementById("drill-body")?.innerHTML ?? "";

    expect(drillTitle).toContain("Interface GigabitEthernet1/0/1");
    expect(drillSub).toContain("NAC: 802.1X · MAB · multi-auth");
    expect(drillBody).toContain('data-testid="interface-nac-policy"');
    expect(drillBody).toContain("NAC / 802.1X Policy");
    expect(drillBody).toContain("3600s");
    expect(drillBody).toContain("1800s");
    expect(drillBody).toContain("Referenced NAC User Roles");
    expect(drillBody).toContain('data-drill-kind="nac_user_role"');
    expect(drillBody).toContain("CORP_EMP");

    // Clicking the referenced nac_user_role chip drills into NAC User Role with bidirectional interface link
    const roleChip = document
      .getElementById("drill-body")
      ?.querySelector('button[data-drill-kind="nac_user_role"][data-drill-name="CORP_EMP"]');
    expect(roleChip).not.toBeNull();
    (roleChip as HTMLElement).click();
    await Promise.resolve();
    await Promise.resolve();

    const roleTitle = document.getElementById("drill-title")?.textContent ?? "";
    const roleBody = document.getElementById("drill-body")?.innerHTML ?? "";
    expect(roleTitle).toContain("NAC User Role CORP_EMP");
    expect(roleBody).toContain("Referencing NAC Interfaces");
    expect(roleBody).toContain("GigabitEthernet1/0/1 (802.1X · MAB · multi-auth)");
  });

  it("renders enhanced Services NAC card with user roles and NAC-enabled interfaces", () => {
    mountExplorerFixture("services");
    const html = document.getElementById("explorer-neutral-host")?.innerHTML ?? "";

    expect(html).toContain('data-testid="services-nac"');
    expect(html).toContain("NAC Global: Enabled");
    expect(html).toContain("1 NAC interface");
    expect(html).toContain("CORP_EMP");
    expect(html).toContain("ALLOW-CORP");
    expect(html).toContain('data-testid="services-nac-interfaces"');
    expect(html).toContain("GigabitEthernet1/0/1 (802.1X · MAB · multi-auth)");
  });

  it("renders Security NAC posture banner and navigates to Services -> NAC on click", () => {
    mountExplorerFixture("security");
    const host = document.getElementById("explorer-neutral-host");
    const html = host?.innerHTML ?? "";

    expect(html).toContain('data-testid="security-nac-banner"');
    expect(html).toContain("NAC Global: Enabled");
    expect(html).toContain("1 role");
    expect(html).toContain("1 interface");
    expect(html).toContain('data-nav-domain="services"');
    expect(html).toContain('data-nav-domain="interfaces"');

    // Clicking Services -> NAC cross-link activates the Services domain tab
    const navBtn = host?.querySelector('button[data-nav-domain="services"]');
    expect(navBtn).not.toBeNull();
    (navBtn as HTMLElement).click();

    expect(host?.getAttribute("data-active-domain")).toBe("services");
    expect(host?.innerHTML ?? "").toContain('data-testid="services-nac"');
  });
});
