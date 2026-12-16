// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { render } from "preact";
import { act } from "preact/test-utils";
import { AclPage, buildRuleTokensFromDraft, ruleToEditorDraft } from "../src/acl";
import { CommitPage } from "../src/commit";
import { useEventStream, type Review, type Status } from "../src/dashboard";
import { setLanguageContext } from "../src/language";

let root: HTMLDivElement;
const status = { available: true, running: true, instance_id: "a".repeat(32), running_gen: "900",
  candidate_generation: "901" } as Status;
Object.defineProperties(HTMLDialogElement.prototype, {
  showModal: { value(this: HTMLDialogElement) { this.open = true; }, configurable: true },
  close: { value(this: HTMLDialogElement) { this.open = false; }, configurable: true },
});

beforeEach(() => {
  setLanguageContext("en");
  root = document.createElement("div");
  document.body.append(root);
});
afterEach(() => {
  act(() => render(null, root));
  root.remove();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function button(name: string) {
  const match = [...root.querySelectorAll("button")].find(element => element.textContent?.trim() === name);
  if (!match) throw new Error(`Missing button: ${name}`);
  return match;
}

function fill(name: string, value: string) {
  const input = root.querySelector<HTMLInputElement>(`input[name="${name}"]`);
  if (!input) throw new Error(`Missing input: ${name}`);
  act(() => {
    input.value = value;
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

it("stages the ACL editor draft with the correct IPv4 and IPv6 wire keys", async () => {
  const onChange = vi.fn();
  const fetch = vi.fn(async (url: string) => Response.json(url === "/api/v1/operations"
    ? { ok: true } : { ok: true, view: "candidate", policy: { acls: [] }, rules: [], total: 0 }));
  vi.stubGlobal("fetch", fetch);
  const page = (operator: boolean) => <AclPage route={[]} status={status} review={null} etag={null}
    operator={operator} isAdmin={false} locked={false} revision={0} onChange={onChange} />;
  await act(async () => render(page(false), root));
  expect(root.textContent).not.toContain("Add Rule");
  await act(async () => render(page(true), root));
  act(() => button("Add Rule").click());
  fill("seq", "");
  expect(button("Stage Rule").disabled).toBe(true);
  fill("seq", "25");
  fill("src", "2001:db8:1::/64");
  fill("dst", "2001:db8::1/128");
  expect(button("Stage Rule").disabled).toBe(false);
  await act(async () => {
    root.querySelector("form#acl-rule-editor-form")?.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
  });
  const operation = fetch.mock.calls.find(([url]) => url === "/api/v1/operations");
  expect(operation).toBeDefined();
  expect(fetch).toHaveBeenCalledWith("/api/v1/operations", expect.objectContaining({
    body: expect.stringMatching(/acl\/stage.*generation":"901".*seq=25.*src=2001:db8:1::\/64.*dst=2001:db8::1\/128/),
  }));
  await vi.waitFor(() => {
    expect(onChange).toHaveBeenCalledOnce();
    expect(root.querySelector("form#acl-rule-editor-form")).toBeNull();
  });
});

it("round-trips the daemon ACL rule fields through the rule editor", () => {
  const draft = ruleToEditorDraft({ aclId: 1, seq: 24, action: "permit-inspect", raw: {
    name: "display only", l4_proto: 6, src: "192.0.2.0/24", dport_min: 443, dport_max: 444,
    dscp_val: 0, dscp_mask: 31, tcp_flags_val: 2, tcp_flags_mask: 18, tcp_flags_op: 4,
    src_ugrp: "9223372036854775810", dst_ugrp: 1, vlan_min: 0, vlan_max: 0, ct_req: 3,
    pay_anchor: 2, pay_off: 0, pay_pat: "ab", pay_mask: "ff", op_flags: 1,
    rl_mode: 2, rl_rate: 100, rl_burst: 10, ext: { flags: 1 << 16, ecn: 0 },
  } }, "edit");
  const tokens = buildRuleTokensFromDraft(draft).split(" ");
  expect(tokens).toEqual(expect.arrayContaining([
    "acl=1", "seq=24", "act=permit-inspect", "proto=6", "src=192.0.2.0/24", "dport=443-444",
    "dscp=0/31", "tcp-flags=2/18:exact", "src-ugrp=1", "src-ugrp=63", "dst-ugrp=0", "vlan=0",
    "ct=new,established", "payload=l4:0:ab:ff:not", "rate-pps=100,10", "ecn=0",
  ]));
  expect(tokens.some(token => token.startsWith("name="))).toBe(false);
});

it("gates trial start on validation and clears validation for a new generation", async () => {
  location.hash = "#commit";
  const fetch = vi.fn().mockResolvedValue(Response.json({ ok: true, generation: "901" }));
  vi.stubGlobal("fetch", fetch);
  const onChange = vi.fn();
  const page = (generation: string) => {
    const current = { ...status, candidate_generation: generation };
    const config = { flags_parsed: {}, classes: [], blocks: [] };
    const review = {
      status: current, candidate: { ...config, generation },
      running: { ...config, generation: "900", revision: "15" },
      has_changes: true, candidate_services: [], running_services: [], revisions: [],
      revisions_supported: true, candidate_base_revision: "15",
    } as Review;
    const now = performance.now();
    return <CommitPage review={review} etag={null} status={current} onChange={onChange}
      statusStartedAt={now} statusReceivedAt={now} reviewStartedAt={now} reviewReceivedAt={now}
      readAt={null} loading={false} error="" statusError={false} serviceProbe={undefined}
      operator isAdmin={false} />;
  };
  act(() => render(page("901"), root));
  act(() => button("Commit / Commit-Confirm").click());
  expect(button("Start trial").disabled).toBe(true);
  await act(async () => button("Validate candidate").click());
  await vi.waitFor(() => expect(button("Start trial").disabled).toBe(false));
  expect(fetch).toHaveBeenCalledWith("/api/v1/operations", expect.objectContaining({
    body: expect.stringMatching(/"action":"validate".*"generation":"901"/),
  }));
  act(() => render(page("902"), root));
  expect(button("Start trial").disabled).toBe(true);
});

it("refreshes once for each distinct SSE fingerprint and closes the stream on teardown", () => {
  const changes = vi.fn();
  let source: FixtureStream;
  class FixtureStream extends EventTarget {
    onopen?: () => void;
    close = vi.fn();
    constructor(readonly url: string) {
      super();
      source = this;
    }
  }
  vi.spyOn(document, "hidden", "get").mockReturnValue(false);
  vi.stubGlobal("EventSource", FixtureStream);
  function Probe({ enabled }: { enabled: boolean }) {
    const state = useEventStream(enabled, changes);
    return <output>{state.connected ? state.lastChangeReason || "connected" : "disconnected"}</output>;
  }
  act(() => render(<Probe enabled />, root));
  expect(source!.url).toBe("/api/v1/events");
  act(() => source!.onopen?.());
  expect(root.textContent).toBe("connected");
  const send = (data: string) => act(() => source!.dispatchEvent(new MessageEvent("telemetry", { data })));
  send("not JSON");
  send('{"candidate_generation":"901"}');
  send('{"candidate_generation":"901"}');
  expect(changes).not.toHaveBeenCalled();
  send('{"candidate_generation":"902"}');
  expect(root.textContent).toBe("candidate_generation");
  expect(changes).toHaveBeenCalledOnce();
  act(() => render(<Probe enabled={false} />, root));
  expect(source!.close).toHaveBeenCalledOnce();
  expect(root.textContent).toBe("disconnected");
});
