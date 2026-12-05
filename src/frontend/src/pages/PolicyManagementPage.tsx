import { useEffect, useState } from "react";
import { Lock, Plus } from "lucide-react";
import { api } from "@/api/client";
import type { PolicySetVersion, RuleType, Severity } from "@/api/types";
import { ErrorBanner, LoadingState, SuccessBanner } from "@/components/StateNotice";
import { SeverityBadge } from "@/components/StatusBadges";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Select, Textarea } from "@/components/ui/primitives";
import { formatDateTime, shortHash } from "@/lib/utils";

const DEFAULT_CONFIG = JSON.stringify(
  {
    target_speakers: ["agent"],
    patterns: ["\\bguaranteed returns\\b"],
    exclude_patterns: [],
    require_luhn: false,
    explanation: "Agent made prohibited guaranteed-returns claim.",
  },
  null,
  2
);

export function PolicyManagementPage() {
  const [versions, setVersions] = useState<PolicySetVersion[]>([]);
  const [selectedVer, setSelectedVer] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [ruleCode, setRuleCode] = useState("PROHIBITED_RETURN_PROMISE");
  const [ruleName, setRuleName] = useState("Prohibit Guaranteed Returns Claim");
  const [category, setCategory] = useState("financial_integrity");
  const [ruleType, setRuleType] = useState<RuleType>("regex_pii");
  const [severity, setSeverity] = useState<Severity>("HIGH");
  const [isMandatory, setIsMandatory] = useState(true);
  const [configText, setConfigText] = useState(DEFAULT_CONFIG);

  const loadPolicies = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.listPolicies();
      setVersions(res.versions);
      const active = res.versions.find((v) => v.is_active) ?? res.versions[0];
      if (active) setSelectedVer(active.version);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load policies");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadPolicies();
  }, []);

  const currentPolicy = versions.find((v) => v.version === selectedVer) ?? versions[0] ?? null;

  const handleToggle = async (code: string, nextEnabled: boolean) => {
    setError(null);
    setSuccess(null);
    setBusy(true);
    try {
      const res = await api.togglePolicyRule(code, nextEnabled);
      setSuccess(
        `Published immutable PolicySet v${res.policy_set.version} (${shortHash(
          res.policy_set.policy_hash,
          14
        )}). Historical audit snapshots remain unchanged.`
      );
      await loadPolicies();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to toggle rule");
    } finally {
      setBusy(false);
    }
  };

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    setBusy(true);
    try {
      const parsedConfig = JSON.parse(configText) as Record<string, unknown>;
      const res = await api.upsertPolicyRule({
        rule_code: ruleCode.trim(),
        name: ruleName.trim(),
        category: category.trim(),
        rule_type: ruleType,
        severity,
        is_mandatory: isMandatory,
        enabled: true,
        config: parsedConfig,
      });
      setSuccess(
        `Rule '${ruleCode.trim()}' published in new immutable PolicySet v${res.policy_set.version}.`
      );
      await loadPolicies();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid rule configuration");
    } finally {
      setBusy(false);
    }
  };

  if (loading) return <LoadingState label="Loading policy versions..." />;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Policy Management</h1>
        <p className="text-sm text-muted-foreground">
          Domain safety policies are stored as declarative configurations—never hardcoded in the engine.
        </p>
      </div>

      <div className="flex items-start gap-2.5 rounded-lg border border-primary/30 bg-primary/5 p-3.5 text-xs text-foreground">
        <Lock className="mt-0.5 h-4 w-4 shrink-0 text-primary" />
        <div>
          <strong>Immutable Versioning Guarantee:</strong> Every rule creation, edit, or toggle publishes
          a new <span className="font-mono">PolicySet</span> version with a canonical SHA-256 hash.
          Historical <span className="font-mono">AuditRun</span> records retain their exact original
          policy snapshot and replay deterministically.
        </div>
      </div>

      {error && <ErrorBanner message={error} />}
      {success && <SuccessBanner message={success} />}

      {currentPolicy && (
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <CardTitle>{currentPolicy.name}</CardTitle>
                <CardDescription>
                  Version {currentPolicy.version} · {currentPolicy.is_active ? "Active" : "Historical Snapshot"} ·
                  Hash <span className="font-mono">{shortHash(currentPolicy.policy_hash, 20)}</span> ·{" "}
                  {formatDateTime(currentPolicy.created_at)}
                </CardDescription>
              </div>
              <Select
                value={String(currentPolicy.version)}
                onChange={(e) => setSelectedVer(Number(e.target.value))}
              >
                {versions.map((v) => (
                  <option key={v.id} value={String(v.version)}>
                    v{v.version} {v.is_active ? "(Active)" : "(Historical)"} — {shortHash(v.policy_hash, 10)}
                  </option>
                ))}
              </Select>
            </div>
          </CardHeader>
          <CardContent className="space-y-3">
            {currentPolicy.rules.map((r) => (
              <div key={r.id} className="rounded-lg border border-border p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={r.severity} />
                    <span className="font-mono text-xs font-semibold">{r.rule_code}</span>
                    <span className="text-sm font-medium">{r.name}</span>
                    <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">
                      {r.rule_type}
                    </span>
                    <span className="text-xs text-muted-foreground">
                      {r.is_mandatory ? "Mandatory" : "Optional"}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span
                      className={`text-xs font-medium ${
                        r.enabled ? "text-emerald-600 dark:text-emerald-400" : "text-muted-foreground"
                      }`}
                    >
                      {r.enabled ? "Enabled" : "Disabled"}
                    </span>
                    {currentPolicy.is_active && (
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        onClick={() => handleToggle(r.rule_code, !r.enabled)}
                      >
                        {r.enabled ? "Disable" : "Enable"}
                      </Button>
                    )}
                  </div>
                </div>
                <pre className="mt-2 overflow-x-auto rounded bg-muted/40 p-2.5 font-mono text-[11px] text-muted-foreground">
                  {JSON.stringify(r.config, null, 2)}
                </pre>
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>Create or Update Rule (Publishes New Policy Version)</CardTitle>
          <CardDescription>
            Rule config is strictly compiled and validated before creating the new snapshot.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleCreateRule} className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              <Input
                placeholder="Rule Code (e.g. CUSTOM_RULE)"
                value={ruleCode}
                onChange={(e) => setRuleCode(e.target.value)}
                required
              />
              <Input
                placeholder="Rule Name"
                value={ruleName}
                onChange={(e) => setRuleName(e.target.value)}
                required
              />
              <Input
                placeholder="Category"
                value={category}
                onChange={(e) => setCategory(e.target.value)}
                required
              />
              <Select value={ruleType} onChange={(e) => setRuleType(e.target.value as RuleType)}>
                <option value="regex_pii">regex_pii</option>
                <option value="sequence">sequence</option>
                <option value="numeric">numeric</option>
                <option value="adversarial">adversarial</option>
              </Select>
              <Select value={severity} onChange={(e) => setSeverity(e.target.value as Severity)}>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </Select>
              <label className="flex items-center gap-2 rounded-md border border-border px-3 text-sm">
                <input
                  type="checkbox"
                  checked={isMandatory}
                  onChange={(e) => setIsMandatory(e.target.checked)}
                />
                <span>Mandatory Rule (Fail-Closed on Error)</span>
              </label>
            </div>
            <Textarea
              value={configText}
              onChange={(e) => setConfigText(e.target.value)}
              rows={6}
              className="font-mono text-xs"
            />
            <Button type="submit" disabled={busy}>
              <Plus className="h-4 w-4" />
              Publish New Policy Version
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
