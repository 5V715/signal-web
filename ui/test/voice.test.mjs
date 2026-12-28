// SPDX-License-Identifier: AGPL-3.0-only
// The shell's voice-note recorder (ui/src/voice.ts) behind a fake microphone, context and
// worklet port, and the MP3 worklet (ui/src/voice-worklet.ts) itself, run in node with the
// vendored LAME build behind a fake AudioWorkletGlobalScope.
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  toPeak, WaveformBuilder, VoiceRecorder, browserVoiceEnv, STOP_WAIT_MS, VOICE_MAX_MS, PEAK_EVERY_S, MAX_PEAKS, MAX_WAVEFORM,
  LAME_Q, LAME_MAX_KBPS, WORKLET_NAME,
} from "../build/voice.js";

const tick = () => new Promise((r) => setTimeout(r, 0));

test("constants_are_desktops", () => {
  assert.equal(VOICE_MAX_MS, 3_600_000);
  assert.equal(PEAK_EVERY_S, 0.1);
  assert.equal(MAX_PEAKS, 400);
  assert.equal(MAX_WAVEFORM, 100);
  assert.equal(LAME_Q, 7);
  assert.equal(LAME_MAX_KBPS, 90);
  assert.equal(WORKLET_NAME, "signal-web-mp3");
});

test("waveform_and_peaks_match_desktop", () => {
  assert.equal(toPeak(1), 255);
  assert.equal(toPeak(1e-6), 0);
  assert.equal(toPeak(1e-9), 0);
  assert.equal(toPeak(0), 0);
  assert.equal(toPeak(1e-3), 128);
  assert.equal(toPeak(0.25), 229);
  const of = (n) => { const w = new WaveformBuilder(); for (let i = 0; i < n; i++) w.push(0.5); return w.collect(); };
  assert.deepEqual(of(0), []);
  assert.deepEqual(of(3), [229, 229, 229]);
  assert.deepEqual(of(100), Array(100).fill(229));
  // Desktop's compaction: 100 buckets halve to 50 of 2 samples each, then 50 to 25 of 4 ...
  assert.deepEqual(of(250), Array(63).fill(229));
  for (const n of [1, 99, 101, 199, 200, 201, 1000, 48_000 * 60]) {
    const w = of(n);
    assert.ok(w.length >= 1 && w.length <= MAX_WAVEFORM, `${n}: ${w.length}`);
    assert.ok(w.every((v) => v === 229), `${n}`);
  }
  // Silence then full scale: the buckets keep their order.
  const w = new WaveformBuilder();
  for (let i = 0; i < 400; i++) w.push(i < 200 ? 0 : 1);
  assert.deepEqual(w.collect(), [...Array(50).fill(0), ...Array(50).fill(255)]);
});

/** A fake VoiceEnv: context, MediaStream, AudioWorkletNode and timers (on the fake clock). */
function fakeEnv({ gum = null, sourceThrows = false } = {}) {
  const env = {
    t: 1000, contexts: [], streams: [], gumCalls: 0, nodes: [], timers: [],
    supported: () => true,
    async getUserMedia() {
      env.gumCalls++;
      if (gum) throw gum;
      const tracks = [{ stopped: false, stop() { this.stopped = true; } }];
      const stream = { tracks, getTracks: () => tracks };
      env.streams.push(stream);
      return stream;
    },
    newContext() {
      const ctx = {
        closed: 0, modules: [], sources: [],
        audioWorklet: { addModule: async (url) => { ctx.modules.push(url); } },
        createMediaStreamSource(stream) {
          if (sourceThrows) throw new Error("no source");
          const s = { stream, connected: [], disconnected: 0, connect(n) { s.connected.push(n); }, disconnect() { s.disconnected++; } };
          ctx.sources.push(s);
          return s;
        },
        close: async () => { ctx.closed++; },
      };
      env.contexts.push(ctx);
      return ctx;
    },
    newNode(ctx, name, opts) {
      const port = { sent: [], closed: false, onmessage: null, postMessage: (m) => port.sent.push(m), close() { port.closed = true; } };
      const node = { ctx, name, opts, port, disconnected: 0, onprocessorerror: null, disconnect() { node.disconnected++; } };
      env.nodes.push(node);
      return node;
    },
    workletUrl: () => "https://app.example/voice-worklet.js",
    now: () => env.t,
    setTimer(fn, ms) { const tm = { fn, at: env.t + ms, done: false }; env.timers.push(tm); return tm; },
    clearTimer(tm) { tm.done = true; },
    /** Moves the clock; due timers fire. */
    advance(ms) {
      env.t += ms;
      for (let fired = true; fired;) {
        fired = false;
        for (const tm of env.timers) if (!tm.done && tm.at <= env.t) { tm.done = true; fired = true; tm.fn(); }
      }
    },
    live: () => env.timers.filter((tm) => !tm.done).length,
  };
  return env;
}
const emit = (node, data) => node.port.onmessage?.({ data });

test("recorder_runs_the_worklet_and_returns_the_mp3", async () => {
  const env = fakeEnv();
  const peaks = [];
  let limits = 0;
  const r = new VoiceRecorder(env, (p) => peaks.push(p), () => limits++);
  assert.equal(r.elapsedMs(), 0);
  assert.equal(await r.start(), "recording");
  assert.equal(env.gumCalls, 1);
  const [ctx] = env.contexts;
  assert.deepEqual(ctx.modules, ["https://app.example/voice-worklet.js"]);
  const [node] = env.nodes;
  assert.equal(node.ctx, ctx);
  assert.equal(node.name, "signal-web-mp3");
  assert.deepEqual(node.opts, { numberOfInputs: 1, numberOfOutputs: 0 });
  assert.deepEqual(ctx.sources[0].connected, [node]);
  // Out of order: a second start changes nothing.
  assert.equal(await r.start(), "error");
  assert.equal(env.contexts.length, 1);

  const a = new Uint8Array([1, 2, 3, 4, 5, 6]);
  const b = new Uint8Array([7, 8, 9]);
  emit(node, { type: "chunk", chunk: a });
  emit(node, { type: "peak", peak: 200 });
  env.t += 1500;
  emit(node, { type: "chunk", chunk: b });
  assert.deepEqual(peaks, [200]);
  assert.equal(r.elapsedMs(), 1500);

  const done = r.stop();
  assert.deepEqual(node.port.sent, [{ type: "stop" }]);
  assert.ok(env.streams[0].tracks.every((t) => t.stopped), "the mic is released at once");
  assert.equal(ctx.sources[0].disconnected, 1);
  assert.equal(r.stop(), done, "a second stop waits for the same result");
  env.t += 500;
  assert.equal(r.elapsedMs(), 1500, "the time stops with the recording");
  emit(node, { type: "peak", peak: 9 });
  assert.deepEqual(peaks, [200], "no level after stop");
  const lametag = new Uint8Array([0xaa, 0xbb, 0xcc, 0xdd]);
  emit(node, { type: "complete", lametagFrame: lametag, finalFrame: new Uint8Array([10, 11]), waveform: [0, 128, 255], durationS: 1.5 });
  const res = await done;
  assert.ok(res.bytes instanceof ArrayBuffer);
  assert.deepEqual([...new Uint8Array(res.bytes)], [0xaa, 0xbb, 0xcc, 0xdd, 5, 6, 7, 8, 9, 10, 11]);
  assert.deepEqual(res.waveform, [0, 128, 255]);
  assert.equal(res.durationS, 1.5);
  // The pieces are zero-filled; the context and the worklet are gone.
  assert.ok(a.every((x) => x === 0) && b.every((x) => x === 0) && lametag.every((x) => x === 0));
  assert.equal(ctx.closed, 1);
  assert.equal(node.port.closed, true);
  assert.equal(limits, 0);
  assert.equal(await r.stop(), res, "stop after the end gives the same result");

  // It can record again.
  assert.equal(await r.start(), "recording");
  assert.equal(env.contexts.length, 2);
  r.cancel();
});

test("an_unusable_result_resolves_null", async () => {
  const env = fakeEnv();
  const r = new VoiceRecorder(env, () => {}, () => {});
  assert.equal(await r.stop(), null, "stop before start");
  assert.equal(await r.start(), "recording");
  const done = r.stop();
  // A LAME tag longer than the whole stream (nothing was encoded): no voice note.
  emit(env.nodes[0], { type: "complete", lametagFrame: new Uint8Array(8), finalFrame: new Uint8Array(2), waveform: [], durationS: 0 });
  assert.equal(await done, null);
  assert.equal(env.contexts[0].closed, 1);
  // The worklet failing ends the recording with nothing.
  assert.equal(await r.start(), "recording");
  const node = env.nodes[1];
  node.onprocessorerror?.();
  assert.ok(env.streams[1].tracks.every((t) => t.stopped));
  assert.equal(env.contexts[1].closed, 1);
  assert.equal(await r.stop(), null);
});

test("denied_or_busy_microphone_leaves_nothing_running", async () => {
  const named = (name) => Object.assign(new Error(name), { name });
  for (const [err, want] of [[named("NotAllowedError"), "denied"], [named("SecurityError"), "denied"],
    [named("NotReadableError"), "error"], [named("NotFoundError"), "error"], [new TypeError("x"), "error"]]) {
    const env = fakeEnv({ gum: err });
    const r = new VoiceRecorder(env, () => {}, () => {});
    assert.equal(await r.start(), want, err.name);
    assert.equal(env.contexts[0].closed, 1, `${err.name}: context closed`);
    assert.equal(env.nodes[0].port.closed, true, `${err.name}: worklet port closed`);
    assert.equal(r.elapsedMs(), 0);
    assert.equal(await r.stop(), null);
  }
  // The stream came but could not be used: its tracks are stopped too.
  const env = fakeEnv({ sourceThrows: true });
  const r = new VoiceRecorder(env, () => {}, () => {});
  assert.equal(await r.start(), "error");
  assert.ok(env.streams[0].tracks.every((t) => t.stopped));
  assert.equal(env.contexts[0].closed, 1);
  // The mic works again after OK: a later start records.
  const env2 = fakeEnv({ gum: named("NotAllowedError") });
  const r2 = new VoiceRecorder(env2, () => {}, () => {});
  assert.equal(await r2.start(), "denied");
  env2.getUserMedia = fakeEnv().getUserMedia;
  assert.equal(await r2.start(), "recording");
  r2.cancel();
});

test("the_hour_limit_stops_and_reports", async () => {
  const env = fakeEnv();
  let limits = 0;
  const r = new VoiceRecorder(env, () => {}, () => limits++);
  assert.equal(await r.start(), "recording");
  const [node] = env.nodes;
  env.t += VOICE_MAX_MS - 1;
  emit(node, { type: "peak", peak: 1 });
  assert.equal(limits, 0);
  env.t += 1;
  emit(node, { type: "peak", peak: 1 });
  assert.equal(limits, 1);
  assert.deepEqual(node.port.sent, [{ type: "stop" }]);
  assert.ok(env.streams[0].tracks.every((t) => t.stopped));
  emit(node, { type: "peak", peak: 1 });
  emit(node, { type: "chunk", chunk: new Uint8Array([1, 2, 3, 4]) });
  assert.equal(limits, 1, "once");
  assert.equal(r.elapsedMs(), VOICE_MAX_MS);
  // The shell's Send anyway: stop() gives the recording up to the limit.
  const done = r.stop();
  emit(node, { type: "complete", lametagFrame: new Uint8Array([9]), finalFrame: new Uint8Array([5]), waveform: [1], durationS: 3600 });
  assert.deepEqual([...new Uint8Array((await done).bytes)], [9, 2, 3, 4, 5]);
  assert.equal(limits, 1);
});

test("cancel_zero_fills_and_stops", async () => {
  const env = fakeEnv();
  const r = new VoiceRecorder(env, () => {}, () => {});
  r.cancel(); // out of order: nothing happens
  assert.equal(await r.start(), "recording");
  const [node] = env.nodes;
  const a = new Uint8Array([1, 2, 3]);
  emit(node, { type: "chunk", chunk: a });
  r.cancel();
  assert.ok(a.every((x) => x === 0));
  assert.ok(env.streams[0].tracks.every((t) => t.stopped));
  assert.equal(env.contexts[0].closed, 1);
  assert.equal(node.port.closed, true);
  assert.equal(r.elapsedMs(), 0);
  assert.equal(await r.stop(), null);
  emit(node, { type: "complete", lametagFrame: new Uint8Array([1]), finalFrame: new Uint8Array([2]), waveform: [], durationS: 1 });
  assert.equal(await r.stop(), null, "a late message from the old worklet is ignored");

  // Cancel while stopping: the pending result is null.
  assert.equal(await r.start(), "recording");
  const pending = r.stop();
  r.cancel();
  assert.equal(await pending, null);

  // Cancel (Discard) after the result: its bytes are zero-filled too.
  assert.equal(await r.start(), "recording");
  const n3 = env.nodes[2];
  const done = r.stop();
  emit(n3, { type: "complete", lametagFrame: new Uint8Array([1]), finalFrame: new Uint8Array([2, 3]), waveform: [], durationS: 1 });
  const res = await done;
  r.cancel();
  assert.ok(new Uint8Array(res.bytes).every((x) => x === 0));

  // Cancel during the permission prompt: the stream that comes later is stopped at once.
  let release;
  const gate = new Promise((res2) => { release = res2; });
  const base = env.getUserMedia;
  env.getUserMedia = async () => { await gate; return base(); };
  const starting = r.start();
  await tick();
  r.cancel();
  release();
  assert.equal(await starting, "error");
  assert.ok(env.streams.at(-1).tracks.every((t) => t.stopped), "a late stream is stopped");
  assert.equal(env.contexts.at(-1).closed, 1);
});

test("a_worklet_failure_during_the_prompt_leaves_nothing_running", async () => {
  // Review I1: processorerror while getUserMedia waits for the permission prompt.
  const env = fakeEnv();
  let errors = 0;
  const r = new VoiceRecorder(env, () => {}, () => {}, () => errors++);
  let release;
  const gate = new Promise((res) => { release = res; });
  const base = env.getUserMedia;
  env.getUserMedia = async () => { await gate; return base(); };
  const starting = r.start();
  await tick();
  env.nodes[0].onprocessorerror();
  assert.equal(env.contexts[0].closed, 1);
  release();
  assert.equal(await starting, "error");
  assert.ok(env.streams[0].tracks.every((t) => t.stopped), "the late stream is stopped");
  assert.deepEqual(env.contexts[0].sources, [], "never connected");
  assert.equal(await r.stop(), null, "stop does not hang");
  assert.equal(errors, 0, "start's own result reports it");
  assert.equal(env.live(), 0, "no timer left");
  // The same after addModule: the node fails before the prompt even opens.
  const env2 = fakeEnv();
  const r2 = new VoiceRecorder(env2, () => {}, () => {});
  const base2 = env2.newNode.bind(env2);
  let failNext = true;
  env2.newNode = (...a) => {
    const n = base2(...a);
    if (failNext) queueMicrotask(() => n.onprocessorerror?.());
    failNext = false;
    return n;
  };
  assert.equal(await r2.start(), "error");
  assert.ok(env2.streams.every((st) => st.tracks.every((t) => t.stopped)));
  assert.equal(env2.contexts[0].closed, 1);
  assert.equal(await r2.start(), "recording", "it records again");
  r2.cancel();
});

test("a_failure_while_recording_reports_on_error_and_releases", async () => {
  for (const bad of [
    null, { type: "nope" }, { type: "chunk", chunk: [1, 2] }, { type: "peak", peak: 256 }, { type: "peak", peak: -1 },
    { type: "peak", peak: 1.5 }, { type: "peak", peak: "9" }, { type: "complete", lametagFrame: new Uint8Array(1),
      finalFrame: new Uint8Array(1), waveform: [], durationS: 1 },
    "processorerror",
  ]) {
    const env = fakeEnv();
    let errors = 0;
    const r = new VoiceRecorder(env, () => {}, () => {}, () => errors++);
    assert.equal(await r.start(), "recording");
    const [node] = env.nodes;
    const kept = new Uint8Array([1, 2, 3]);
    emit(node, { type: "chunk", chunk: kept });
    if (bad === "processorerror") node.onprocessorerror(); else emit(node, bad);
    const what = JSON.stringify(bad);
    assert.equal(errors, 1, what);
    assert.ok(env.streams[0].tracks.every((t) => t.stopped), what);
    assert.equal(env.contexts[0].closed, 1, what);
    assert.equal(node.port.closed, true, what);
    assert.ok(kept.every((x) => x === 0), `${what}: chunks zero-filled`);
    assert.equal(await r.stop(), null, what);
    assert.equal(env.live(), 0, what);
  }
  // A failure while stopping: the pending stop gives null (no second report).
  const env = fakeEnv();
  let errors = 0;
  const r = new VoiceRecorder(env, () => {}, () => {}, () => errors++);
  assert.equal(await r.start(), "recording");
  const done = r.stop();
  env.nodes[0].onprocessorerror();
  assert.equal(await done, null);
  assert.equal(errors, 0);
});

test("a_malformed_complete_gives_no_voice_note", async () => {
  const ok = { lametagFrame: new Uint8Array([1]), finalFrame: new Uint8Array([2, 3]), waveform: [0, 255], durationS: 1 };
  for (const patch of [{ waveform: Array(101).fill(1) }, { waveform: [256] }, { waveform: [1.5] }, { waveform: [-1] },
    { waveform: "x" }, { durationS: NaN }, { durationS: -1 }, { durationS: Infinity }, { finalFrame: [2, 3] },
    { lametagFrame: null }]) {
    const env = fakeEnv();
    const r = new VoiceRecorder(env, () => {}, () => {});
    assert.equal(await r.start(), "recording");
    const done = r.stop();
    const m = { type: "complete", ...ok, lametagFrame: new Uint8Array([1]), finalFrame: new Uint8Array([2, 3]), ...patch };
    emit(env.nodes[0], m);
    assert.equal(await done, null, JSON.stringify(patch));
    assert.equal(env.contexts[0].closed, 1);
    for (const v of Object.values(m)) if (v instanceof Uint8Array) assert.ok(v.every((x) => x === 0), "zero-filled");
  }
  const env = fakeEnv();
  const r = new VoiceRecorder(env, () => {}, () => {});
  assert.equal(await r.start(), "recording");
  const done = r.stop();
  emit(env.nodes[0], { type: "complete", ...ok });
  assert.deepEqual((await done).waveform, [0, 255]);
});

test("start_and_cancel_zero_fill_what_they_drop", async () => {
  const env = fakeEnv();
  const r = new VoiceRecorder(env, () => {}, () => {});
  // A new start drops the last result: zero-filled first.
  assert.equal(await r.start(), "recording");
  let done = r.stop();
  emit(env.nodes[0], { type: "complete", lametagFrame: new Uint8Array([1]), finalFrame: new Uint8Array([2, 3]), waveform: [], durationS: 1 });
  const res = await done;
  assert.equal(await r.start(), "recording");
  assert.ok(new Uint8Array(res.bytes).every((x) => x === 0));
  // Cancel while stopping: the "complete" still in flight is zero-filled when it lands.
  done = r.stop();
  const node = env.nodes[1];
  r.cancel();
  assert.equal(await done, null);
  assert.equal(node.port.closed, false, "the port drains");
  const tag = new Uint8Array([9, 9]);
  const last = new Uint8Array([8, 8, 8]);
  emit(node, { type: "complete", lametagFrame: tag, finalFrame: last, waveform: [1], durationS: 1 });
  assert.ok(tag.every((x) => x === 0) && last.every((x) => x === 0));
  assert.equal(node.port.closed, true);
  assert.equal(env.live(), 0);
  // If it never lands, the port closes after the drain time.
  assert.equal(await r.start(), "recording");
  r.stop();
  r.cancel();
  assert.equal(env.nodes[2].port.closed, false);
  env.advance(1000);
  assert.equal(env.nodes[2].port.closed, true);
});

test("the_hour_limit_holds_without_worklet_messages", async () => {
  // A suspended context posts nothing: the clock's timer stops the recording at the hour.
  const env = fakeEnv();
  let limits = 0;
  const r = new VoiceRecorder(env, () => {}, () => limits++);
  assert.equal(await r.start(), "recording");
  const [node] = env.nodes;
  env.advance(VOICE_MAX_MS - 1);
  assert.equal(limits, 0);
  env.advance(1);
  assert.equal(limits, 1);
  assert.deepEqual(node.port.sent, [{ type: "stop" }]);
  assert.ok(env.streams[0].tracks.every((t) => t.stopped));
  env.advance(VOICE_MAX_MS);
  assert.equal(limits, 1, "once");
  // A timer that fires early (a throttled tab's clock) re-arms for what is left.
  const env2 = fakeEnv();
  let limits2 = 0;
  const r2 = new VoiceRecorder(env2, () => {}, () => limits2++);
  assert.equal(await r2.start(), "recording");
  env2.timers[0].at = env2.t + 10;
  env2.advance(10);
  assert.equal(limits2, 0);
  assert.equal(env2.live(), 1);
  env2.advance(VOICE_MAX_MS - 10);
  assert.equal(limits2, 1);
  // Stop and cancel clear it.
  const env3 = fakeEnv();
  const r3 = new VoiceRecorder(env3, () => {}, () => { throw new Error("no limit"); });
  assert.equal(await r3.start(), "recording");
  r3.stop();
  assert.equal(env3.live(), 1, "only stop's own wait is left");
  r3.cancel();
  env3.advance(2 * VOICE_MAX_MS);
  assert.equal(r3.elapsedMs(), 0);
  assert.equal(env3.live(), 0);
});

test("stop_gives_up_on_a_worklet_that_never_answers", async () => {
  assert.equal(STOP_WAIT_MS, 3000);
  for (const how of ["stop", "limit"]) {
    const env = fakeEnv();
    let errors = 0, limits = 0;
    const r = new VoiceRecorder(env, () => {}, () => limits++, () => errors++);
    assert.equal(await r.start(), "recording");
    const [node] = env.nodes;
    const chunk = new Uint8Array([4, 4]);
    emit(node, { type: "chunk", chunk });
    let done;
    if (how === "stop") done = r.stop();
    else { env.advance(VOICE_MAX_MS); assert.equal(limits, 1); done = r.stop(); }
    assert.deepEqual(node.port.sent, [{ type: "stop" }]);
    let settled = false;
    done.then(() => { settled = true; });
    env.advance(STOP_WAIT_MS - 1);
    await tick();
    assert.equal(settled, false, `${how}: still waiting`);
    assert.equal(env.contexts[0].closed, 0);
    env.advance(1);
    assert.equal(await done, null, how);
    assert.ok(chunk.every((x) => x === 0), `${how}: zero-filled`);
    assert.equal(env.contexts[0].closed, 1, `${how}: context closed`);
    assert.ok(env.streams[0].tracks.every((t) => t.stopped));
    assert.equal(errors, 0, "stop's null reports it");
    // The port drains: a very late "complete" is zero-filled, then the port closes.
    const tag = new Uint8Array([1]);
    emit(node, { type: "complete", lametagFrame: tag, finalFrame: new Uint8Array([2]), waveform: [], durationS: 1 });
    assert.ok(tag.every((x) => x === 0));
    assert.equal(node.port.closed, true);
    assert.equal(env.live(), 0, `${how}: no timer left`);
    assert.equal(await r.stop(), null);
    assert.equal(await r.start(), "recording", "it records again");
    r.cancel();
  }
  // An answer in time clears the wait.
  const env = fakeEnv();
  const r = new VoiceRecorder(env, () => {}, () => {});
  assert.equal(await r.start(), "recording");
  const done = r.stop();
  emit(env.nodes[0], { type: "complete", lametagFrame: new Uint8Array([1]), finalFrame: new Uint8Array([2]), waveform: [], durationS: 1 });
  assert.ok(await done);
  assert.equal(env.live(), 0);
});

test("stop_during_the_permission_prompt_cancels", async () => {
  const env = fakeEnv();
  const r = new VoiceRecorder(env, () => {}, () => {});
  let release;
  const gate = new Promise((res) => { release = res; });
  const base = env.getUserMedia;
  env.getUserMedia = async () => { await gate; return base(); };
  const starting = r.start();
  await tick();
  assert.equal(await r.stop(), null);
  assert.equal(env.contexts[0].closed, 1);
  assert.equal(env.nodes[0].port.closed, true);
  release();
  assert.equal(await starting, "error", "the recording never starts");
  assert.ok(env.streams[0].tracks.every((t) => t.stopped), "the late stream is stopped");
  assert.deepEqual(env.contexts[0].sources, []);
  assert.equal(env.live(), 0);
  env.getUserMedia = base;
  assert.equal(await r.start(), "recording");
  r.cancel();
});

test("a_failure_while_stopping_drains_the_port", async () => {
  for (const how of ["processorerror", "malformed"]) {
    const env = fakeEnv();
    const r = new VoiceRecorder(env, () => {}, () => {});
    assert.equal(await r.start(), "recording");
    const [node] = env.nodes;
    const done = r.stop();
    if (how === "processorerror") node.onprocessorerror(); else emit(node, { type: "bogus" });
    assert.equal(await done, null, how);
    assert.equal(env.contexts[0].closed, 1);
    assert.equal(node.port.closed, false, `${how}: the port drains`);
    const tag = new Uint8Array([9]);
    const last = new Uint8Array([8, 8]);
    emit(node, { type: "complete", lametagFrame: tag, finalFrame: last, waveform: [1], durationS: 1 });
    assert.ok(tag.every((x) => x === 0) && last.every((x) => x === 0), `${how}: zero-filled`);
    assert.equal(node.port.closed, true);
    assert.equal(env.live(), 0);
  }
});

test("browser_voice_env_asks_desktops_constraints", async () => {
  const calls = [];
  class AudioContext { constructor(...args) { calls.push(["ctx", args]); } }
  class AudioWorkletNode { constructor(...args) { calls.push(["node", args]); } }
  const win = {
    isSecureContext: true,
    navigator: { mediaDevices: { getUserMedia: async (c) => { calls.push(["gum", c]); return {}; } } },
    AudioContext, AudioWorkletNode,
    performance: { now: () => 42 },
    setTimeout: (fn, ms) => { calls.push(["timer", ms]); return 7; },
    clearTimeout: (h) => calls.push(["clear", h]),
  };
  const env = browserVoiceEnv(win);
  assert.equal(env.supported(), true);
  await env.getUserMedia();
  const ctx = env.newContext();
  assert.ok(env.newNode(ctx, "n", { numberOfInputs: 1 }) instanceof AudioWorkletNode);
  assert.equal(env.setTimer(() => {}, 5), 7);
  env.clearTimer(7);
  assert.deepEqual(calls, [["gum", { audio: { channelCount: { ideal: 1 } } }], ["ctx", []],
    ["node", [ctx, "n", { numberOfInputs: 1 }]], ["timer", 5], ["clear", 7]]);
  assert.equal(env.now(), 42);
  assert.match(env.workletUrl(), /\/voice-worklet\.js$/);
  assert.equal(browserVoiceEnv({ ...win, isSecureContext: false }).supported(), false);
  assert.equal(browserVoiceEnv({ ...win, navigator: {} }).supported(), false);
  assert.equal(browserVoiceEnv({ ...win, AudioWorkletNode: undefined }).supported(), false);
});

/**
 * The built worklet in a fake AudioWorkletGlobalScope (sampleRate, AudioWorkletProcessor,
 * registerProcessor), with the real vendored LAME: one processor and its port.
 */
async function loadWorklet(rate) {
  const registered = new Map();
  const ch = new MessageChannel();
  globalThis.sampleRate = rate;
  globalThis.AudioWorkletProcessor = class { constructor() { this.port = ch.port2; } };
  globalThis.registerProcessor = (name, cls) => registered.set(name, cls);
  await import(`../build/voice-worklet.js?rate=${rate}`);
  assert.deepEqual([...registered.keys()], ["signal-web-mp3"]);
  const proc = new (registered.get("signal-web-mp3"))();
  const msgs = [];
  ch.port1.onmessage = (e) => msgs.push(e.data);
  return { proc, msgs, port: ch.port1, close: () => { ch.port1.close(); ch.port2.close(); } };
}

/** MPEG-1 Layer III frames, walked header to header to the end. */
function mp3Frames(bytes) {
  const KBPS = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320];
  const RATES = [44100, 48000, 32000];
  const frames = [];
  let i = 0;
  while (i < bytes.length) {
    assert.ok(i + 4 <= bytes.length, `truncated header at ${i}`);
    const [b0, b1, b2, b3] = bytes.subarray(i, i + 4);
    assert.equal(b0, 0xff, `sync at ${i}`);
    assert.equal(b1 & 0xfe, 0xfa, `MPEG-1 Layer III at ${i}`);
    const kbps = KBPS[b2 >> 4];
    const rate = RATES[(b2 >> 2) & 3];
    assert.ok(kbps && rate, `bitrate and rate at ${i}`);
    const len = Math.floor((144 * kbps * 1000) / rate) + ((b2 >> 1) & 1);
    frames.push({ at: i, kbps, rate, mono: (b3 >> 6) === 3, len });
    i += len;
  }
  assert.equal(i, bytes.length, "the last frame ends at the end");
  return frames;
}

test("the_worklet_encodes_desktops_mp3_and_the_shells_waveform", async () => {
  const RATE = 48_000;
  const w = await loadWorklet(RATE);
  try {
    const env = fakeEnv();
    // The fake node hands the real worklet's port to the recorder.
    env.newNode = () => ({ port: w.port, disconnect() {} });
    w.port.onmessage = null;
    const peaks = [];
    const r = new VoiceRecorder(env, (p) => peaks.push(p), () => {});
    assert.equal(await r.start(), "recording");
    // 2 s of a 440 Hz tone at half scale, in render quanta of 128 frames.
    const ref = new WaveformBuilder();
    const total = RATE * 2;
    for (let at = 0; at < total; at += 128) {
      const q = new Float32Array(128).map((_, j) => 0.5 * Math.sin((2 * Math.PI * 440 * (at + j)) / RATE));
      q.forEach((s) => ref.push(s));
      assert.equal(w.proc.process([[q]]), true);
    }
    assert.equal(w.proc.process([[]]), true, "no channel yet: keep running");
    // The levels and chunks reach the recorder while it records.
    await new Promise((res) => setTimeout(res, 50));
    const res = await r.stop();
    assert.equal(w.proc.process([[new Float32Array(128)]]), false, "stopped: the processor ends");
    assert.equal(res.durationS, total / RATE);
    assert.deepEqual(res.waveform, ref.collect(), "the worklet's waveform is voice.ts's");
    assert.ok(res.waveform.length >= 1 && res.waveform.length <= MAX_WAVEFORM);
    // A peak per 100 ms, of the mean square (0.125 for this tone), as Desktop.
    assert.equal(peaks.length, 20);
    assert.ok(peaks.every((p) => p === toPeak(0.125)), String(peaks));
    const bytes = new Uint8Array(res.bytes);
    const frames = mp3Frames(bytes);
    // Mono; LAME (Desktop's wrapper.c sets no output rate) resamples a 48 kHz input to 32 kHz
    // at VBR quality 7: Desktop's own voice notes are 32 kHz MPEG-1 Layer III.
    assert.ok(frames.every((f) => f.rate === 32_000 && f.mono), JSON.stringify(frames.slice(0, 3)));
    assert.ok(frames.slice(1).every((f) => f.kbps <= 96), "VBR capped at 90 kbps (MPEG-1's next rate is 96)");
    // The first frame is LAME's VBR header (Xing tag), written over the placeholder.
    const first = Buffer.from(bytes.subarray(0, frames[0].len));
    assert.ok(first.includes("Xing") && first.includes("LAME"), "LAME tag frame first");
    const xing = first.indexOf("Xing");
    assert.equal(first.readUInt32BE(xing + 8), frames.length - 1, "the tag counts the audio frames");
  } finally {
    w.close();
  }
});
