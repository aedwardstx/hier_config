import { afterEach, describe, expect, test } from "bun:test";
import {
  formatCitationSpan,
  initProvenanceJump,
  renderProvenanceBarForDomain,
} from "../src/flow/provenance_jump";

function buildExplorerFixture(): HTMLElement {
  const root = document.createElement("div");
  root.innerHTML = `
    <div id="explorer-provenance-bar" data-provenance-domain="interfaces">
      <div class="provenance-hdr">
        <span class="provenance-title">Source Config Provenance</span>
        <span id="provenance-indicator" class="provenance-indicator"></span>
      </div>
      <div class="provenance-chips">
        <button type="button" class="cite-chip" data-cite-start="2" data-cite-end="4" data-cite-label="interfaces:GigabitEthernet0/1">interfaces:GigabitEthernet0/1 · L2–L4</button>
        <button type="button" class="cite-chip" data-cite-start="5" data-cite-end="5" data-cite-label="management:ntp">management:ntp · L5</button>
      </div>
    </div>
    <pre id="cli-raw-block">
      <div class="cli-line" id="cli-line-1" data-cli-line="1"><span class="cli-ln">1</span><span>hostname r1</span></div>
      <div class="cli-line" id="cli-line-2" data-cli-line="2"><span class="cli-ln">2</span><span>interface GigabitEthernet0/1</span></div>
      <div class="cli-line" id="cli-line-3" data-cli-line="3"><span class="cli-ln">3</span><span> ip address 10.0.1.1 255.255.255.0</span></div>
      <div class="cli-line" id="cli-line-4" data-cli-line="4"><span class="cli-ln">4</span><span> no shutdown</span></div>
      <div class="cli-line" id="cli-line-5" data-cli-line="5"><span class="cli-ln">5</span><span>ntp server 10.99.0.1</span></div>
    </pre>
  `;
  document.body.appendChild(root);
  return root;
}

afterEach(() => {
  document.body.innerHTML = "";
});

describe("NeutralConfig <-> Source CLI provenance jump", () => {
  test("clicking a citation chip highlights lines start..=end and updates indicator", () => {
    const root = buildExplorerFixture();
    const dispose = initProvenanceJump(root);

    const chip = root.querySelector<HTMLButtonElement>(
      '[data-cite-label="interfaces:GigabitEthernet0/1"]',
    );
    expect(chip).not.toBeNull();
    chip?.click();

    expect(root.querySelector("#cli-line-1")?.classList.contains("cli-line-cited")).toBe(false);
    expect(root.querySelector("#cli-line-2")?.classList.contains("cli-line-cited")).toBe(true);
    expect(root.querySelector("#cli-line-3")?.classList.contains("cli-line-cited")).toBe(true);
    expect(root.querySelector("#cli-line-4")?.classList.contains("cli-line-cited")).toBe(true);
    expect(root.querySelector("#cli-line-5")?.classList.contains("cli-line-cited")).toBe(false);
    expect(chip?.classList.contains("cite-chip-active")).toBe(true);
    expect(root.querySelector("#provenance-indicator")?.textContent).toBe(
      "Highlighted L2–L4 · interfaces:GigabitEthernet0/1",
    );

    dispose();
  });

  test("clicking a source CLI line highlights matching citation chips (bidirectional)", () => {
    const root = buildExplorerFixture();
    const dispose = initProvenanceJump(root);

    const line3 = root.querySelector<HTMLElement>("#cli-line-3");
    expect(line3).not.toBeNull();
    line3?.click();

    const ifaceChip = root.querySelector<HTMLElement>(
      '[data-cite-label="interfaces:GigabitEthernet0/1"]',
    );
    const ntpChip = root.querySelector<HTMLElement>('[data-cite-label="management:ntp"]');

    expect(ifaceChip?.classList.contains("cite-chip-active")).toBe(true);
    expect(ntpChip?.classList.contains("cite-chip-active")).toBe(false);
    expect(line3?.classList.contains("cli-line-cited")).toBe(true);
    expect(root.querySelector("#provenance-indicator")?.textContent).toBe(
      "L3 · interfaces:GigabitEthernet0/1",
    );

    // Clicking an unmapped line clears chip highlights and indicator.
    const line1 = root.querySelector<HTMLElement>("#cli-line-1");
    line1?.click();
    expect(ifaceChip?.classList.contains("cite-chip-active")).toBe(false);
    expect(root.querySelector("#provenance-indicator")?.textContent).toBe("");

    dispose();
  });

  test("renderProvenanceBarForDomain renders chips or muted hint cleanly", () => {
    const bar = document.createElement("div");
    renderProvenanceBarForDomain(
      bar,
      {
        "management:ntp": [{ line_start: 10, line_end: 10 }],
        "management:snmp": [{ line_start: 12, line_end: 14 }],
      },
      "management",
    );
    const chips = bar.querySelectorAll(".cite-chip");
    expect(chips.length).toBe(2);
    expect(chips[0]?.textContent).toBe("management:ntp · L10");
    expect(chips[1]?.textContent).toBe("management:snmp · L12–L14");

    renderProvenanceBarForDomain(bar, {}, "security");
    expect(bar.querySelectorAll(".cite-chip").length).toBe(0);
    expect(bar.textContent).toContain("No source CLI line spans mapped for 'security'.");
    expect(formatCitationSpan(7, 7)).toBe("L7");
    expect(formatCitationSpan(7, 12)).toBe("L7–L12");
  });
});
