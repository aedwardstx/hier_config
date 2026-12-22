import type { ComponentChildren } from "preact";

export { HopDecisionCard } from "../flow/hop_inspector";

const SECRET_KEY_RE =
  /(secret|password|passwd|passphrase|pre_shared_key|psk|auth_key|priv_key|community_string|md5_key|key_string|private_key|api_key|token)/i;

export function isSecretKey(key: string): boolean {
  return SECRET_KEY_RE.test(key);
}

export function isSecretValue(val: unknown): boolean {
  if (typeof val === "string") {
    return val === "<REDACTED>" || val.startsWith("$HC_HMAC$");
  }
  if (val && typeof val === "object" && !Array.isArray(val)) {
    const keys = Object.keys(val as Record<string, unknown>);
    return keys.length === 1 && keys[0] === "redacted";
  }
  return false;
}

/**
 * Recursively renders any `NeutralConfig` value, object, or array with zero dropped leaf fields.
 * Secret keys and `SecretValue` wrappers always render as `<REDACTED>` (never raw secret text).
 */
export function RenderStructuredValue({
  value,
  fieldKey = "",
  depth = 0,
}: {
  value: unknown;
  fieldKey?: string;
  depth?: number;
}): ComponentChildren {
  if (isSecretKey(fieldKey) || isSecretValue(value)) {
    return (
      <span class="secret-badge" data-redacted="true">
        REDACTED
      </span>
    );
  }
  if (value === null || value === undefined) {
    return <span class="muted">—</span>;
  }
  if (typeof value === "boolean") {
    return <span class={value ? "pill pill-ok" : "pill"}>{value ? "true" : "false"}</span>;
  }
  if (typeof value === "number" || typeof value === "string") {
    return <span class="mono">{String(value)}</span>;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return <span class="muted">[]</span>;
    return (
      <div class="sv-list" data-depth={depth}>
        {value.map((item, idx) => (
          <div key={idx} class="sv-list-item">
            <RenderStructuredValue value={item} fieldKey={fieldKey} depth={depth + 1} />
          </div>
        ))}
      </div>
    );
  }
  const obj = value as Record<string, unknown>;
  const entries = Object.entries(obj);
  if (entries.length === 0) return <span class="muted">{"{}"}</span>;
  return (
    <div class="kv-grid" data-depth={depth}>
      {entries.map(([k, v]) => (
        <div key={k} class="kv-row" data-field-key={k}>
          <span class="kv-key">{k}</span>
          <span class="kv-val">
            <RenderStructuredValue value={v} fieldKey={k} depth={depth + 1} />
          </span>
        </div>
      ))}
    </div>
  );
}

/** Catch-all helper ensuring any unconsumed leaf keys on an entity drill-down are rendered. */
export function RenderRemainingKeys({
  entity,
  renderedKeys,
}: {
  entity: Record<string, unknown>;
  renderedKeys: ReadonlySet<string>;
}) {
  const remaining = Object.entries(entity).filter(([k]) => !renderedKeys.has(k));
  if (remaining.length === 0) return null;
  return (
    <div class="sv-remaining" data-testid="remaining-keys">
      {remaining.map(([k, v]) => (
        <div key={k} class="kv-row" data-field-key={k}>
          <span class="kv-key">{k}</span>
          <span class="kv-val">
            <RenderStructuredValue value={v} fieldKey={k} />
          </span>
        </div>
      ))}
    </div>
  );
}

/** Complete 10-domain NeutralConfig inspector panel with zero dropped properties. */
export function NeutralConfigInspector({ model }: { model: Record<string, unknown> }) {
  const domains = Object.entries(model);
  return (
    <div class="nm-inspector" data-testid="preact-neutral-inspector">
      {domains.map(([domainKey, domainVal]) => (
        <section key={domainKey} data-domain={domainKey} class="card">
          <h3>{domainKey}</h3>
          <RenderStructuredValue value={domainVal} fieldKey={domainKey} />
        </section>
      ))}
    </div>
  );
}
