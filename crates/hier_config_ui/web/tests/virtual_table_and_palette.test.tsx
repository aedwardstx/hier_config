import { describe, expect, it } from "bun:test";
import { render } from "@testing-library/preact";
import { filterPaletteItems, type PaletteItem } from "../src/components/CommandPalette";
import { VirtualTable } from "../src/components/VirtualTable";

describe("VirtualTable & uFuzzy Command Palette", () => {
  it("mounts < 50 DOM <tr> nodes for a 4,600-row table", () => {
    const rows = Array.from({ length: 4_600 }, (_, i) => ({
      device: `dc-prod-lf-${String(i).padStart(4, "0")}`,
      platform: "ARISTA_EOS",
      vrf: "default",
      status: "up",
    }));
    const columns = [
      { key: "device", header: "Device" },
      { key: "platform", header: "Platform" },
      { key: "vrf", header: "VRF" },
      { key: "status", header: "Status" },
    ];

    const { container } = render(
      <VirtualTable
        rows={rows}
        columns={columns}
        rowHeight={32}
        viewportHeight={360}
        overscan={4}
      />,
    );
    const bodyRows = container.querySelectorAll("tbody tr");
    expect(bodyRows.length).toBeGreaterThan(5);
    expect(bodyRows.length).toBeLessThan(50);
  });

  it("fuzzy-searches 4,600 devices via @leeoniya/ufuzzy", () => {
    const items: PaletteItem[] = Array.from({ length: 4_600 }, (_, i) => ({
      id: `dev-${i}`,
      kind: "device",
      label: i === 2048 ? "dc-prod-shrd-cp-01" : `site${i % 80}-sw-${i}`,
      subtitle: "ARISTA_EOS",
    }));
    const matches = filterPaletteItems(items, "dc shrd cp 01", 10);
    expect(matches.length).toBeGreaterThan(0);
    expect(matches[0]?.label).toBe("dc-prod-shrd-cp-01");
  });
});
