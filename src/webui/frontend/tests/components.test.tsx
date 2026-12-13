// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { render } from "preact";
import { act } from "preact/test-utils";
import { AclPage } from "../src/acl";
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
  fill("src", "198.51.100.0/24");
  fill("dst", "2001:db8::1/128");
  expect(button("Stage Rule").disabled).toBe(false);
  await act(async () => {
    root.querySelector("form#acl-rule-editor-form")?.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
  });
  const operation = fetch.mock.calls.find(([url]) => url === "/api/v1/operations");
  expect(operation).toBeDefined();
  expect(fetch).toHaveBeenCalledWith("/api/v1/operations", expect.objectContaining({
    body: expect.stringMatching(/acl\/stage.*generation":"901".*seq=25.*src4=198\.51\.100\.0\/24.*dst6=2001:db8::1\/128/),
  }));
  await vi.waitFor(() => {
    expect(onChange).toHaveBeenCalledOnce();
    expect(root.querySelector("form#acl-rule-editor-form")).toBeNull();
  });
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
