// A scriptable in-process stand-in for the broker, used by
// test/client-adversary.mjs to play a HOSTILE or buggy broker against the
// reference client: wrong audience/scope in the challenge, substituted keys,
// forged acks/presence, replayed or dropped frames, malformed frames.
//
// It authenticates anyone who answers the challenge (it is the adversary: it
// does not verify), relays message/key frames between registered members
// faithfully unless a hook says otherwise, and records everything.

import { WebSocketServer } from "ws";
import crypto from "node:crypto";
import { once } from "node:events";
import { allowlistEntry } from "../client/client.mjs";

/** Public member record as a real broker forwards it (incl. the identity-signed encryption-key statement). */
export function memberRecord(identity) {
  const e = allowlistEntry(identity);
  return {
    id: e.id, handle: e.handle, publicKey: e.publicKey,
    ...(e.encryptionPublicKey ? { encryptionPublicKey: e.encryptionPublicKey, enckeyTs: e.enckeyTimestamp, enckeySignature: e.enckeySignature } : {}),
  };
}

export async function startFakeBroker({ scope = "pair:fake", e2eReady = true, aud = null } = {}) {
  const isRoom = scope.startsWith("room:");
  const roomId = isRoom ? scope.slice(5) : null;
  const wss = new WebSocketServer({ port: 0, host: "127.0.0.1" });
  await once(wss, "listening");
  const port = wss.address().port;
  const host = `127.0.0.1:${port}`;
  const records = new Map(); // id -> public record presented to clients
  const conns = new Map(); // id -> ws
  const frames = []; // every frame clients sent: {from, frame}
  const routed = []; // every frame forwarded to a recipient: {to, frame}
  const state = {
    e2eReady,
    aud, // override the audience named in the challenge
    scope,
    holdKeyBundles: false,
    intercept: null, // (fromId, frame) => "drop" | undefined
    seq: 0,
  };

  const send = (ws, obj) => { try { ws.send(typeof obj === "string" ? obj : JSON.stringify(obj)); } catch { /* gone */ } };
  const broker = (to, type, payload) => ({ from: "broker", to, id: crypto.randomUUID(), timestamp: new Date().toISOString(), type, payload });

  wss.on("connection", (ws) => {
    let id = null;
    const nonce = crypto.randomBytes(32).toString("base64url");
    send(ws, broker("unknown", "presence", { event: "challenge", nonce, aud: state.aud ?? host, scope: state.scope, ...(isRoom ? { room: roomId } : { pairId: state.scope.slice(5) }) }));
    ws.on("message", (data) => {
      const text = data.toString();
      if (text === "ping") { send(ws, "pong"); return; }
      let f;
      try { f = JSON.parse(text); } catch { return; }
      frames.push({ from: id, frame: f });
      if (f.type === "presence" && f.payload?.event === "auth") {
        id = f.payload.identity;
        conns.set(id, ws);
        const me = records.get(id);
        const others = [...records.values()].filter((r) => r.id !== id);
        send(ws, broker(id, "presence", {
          event: "authenticated", identity: id, handle: me?.handle, publicKey: me?.publicKey,
          ...(me?.encryptionPublicKey ? { encryptionPublicKey: me.encryptionPublicKey } : {}),
          e2eReady: state.e2eReady,
          ...(isRoom ? { room: roomId, members: [me, ...others].filter(Boolean).map((r) => ({ ...r, online: conns.has(r.id) })) } : { pairId: state.scope.slice(5), peer: others[0] ?? null }),
        }));
        return;
      }
      if (!id) return;
      if (state.intercept?.(id, f) === "drop") return;
      if (f.type === "message" || f.type === "key_bundle" || f.type === "key_request") {
        const seq = ++state.seq;
        send(ws, broker(id, "receipt", { event: "accepted", forId: f.id, seq }));
        if (f.type === "key_bundle" && state.holdKeyBundles) return;
        const out = { ...f, seq, ...(isRoom ? { room: roomId } : {}) };
        let targets;
        if (isRoom) targets = f.type === "message" ? [...records.keys()].filter((r) => r !== id) : [f.to];
        else targets = [...records.keys()].filter((r) => r !== id);
        for (const t of targets) {
          routed.push({ to: t, frame: out });
          const tws = conns.get(t);
          if (tws) send(tws, isRoom && f.type === "message" ? { ...out, to: roomId } : out);
        }
      } else if (f.type === "ack") {
        const tws = conns.get(f.to);
        if (tws) send(tws, f);
      }
    });
    ws.on("close", () => { if (id && conns.get(id) === ws) conns.delete(id); });
    ws.on("error", () => {});
  });

  return {
    host, port, state, frames, routed,
    url: isRoom ? `ws://${host}/rooms/${roomId}/relay` : `ws://${host}/relay`,
    addMember(identity, override = null) { records.set(identity.id, override ?? memberRecord(identity)); },
    setRecord(id, record) { records.set(id, record); },
    record(id) { return records.get(id); },
    /** Send a raw frame (object or string) to a connected member. */
    deliver(id, frame) { const ws = conns.get(id); if (ws) send(ws, frame); return !!ws; },
    /** Push a presence event to every connected member (or one). */
    presence(payload, onlyId = null) {
      for (const [id, ws] of conns) if (!onlyId || id === onlyId) send(ws, broker(id, "presence", payload));
    },
    connected() { return [...conns.keys()]; },
    async stop() { for (const ws of conns.values()) { try { ws.terminate(); } catch { /* noop */ } } wss.close(); await new Promise((r) => setTimeout(r, 50)); },
  };
}
